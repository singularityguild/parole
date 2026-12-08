//! The phone approver end to end against a tiny in-process relay (a stand-in for the parole.sh
//! Worker) over real HTTP: pairing, the approval gate, and a relay that lies.
//!
//! The "phone" here is a software P-256 passkey that decrypts the request with K, recomputes the
//! challenge from the plaintext the way the phone page does, and signs it.

use parole_core::approval::ApprovalPolicy;
use parole_core::phone_approver::{
    self as pa, b64u, challenge_for, derive_phone_token, pair_aad, req_aad, seal, token_hash, unb64u, Assertion,
    Pairing, PairingStart, ORIGIN, RP_ID,
};
use parole_core::remote_approver::{ApproverKind, Fallback, HttpTransport};
use parole_core::touchid::{TouchIdGate, TouchIdMode, TouchIdOutcome};
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn temp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("parole-pa-{}-{}", tag, uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

const SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48,
    0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

struct Phone {
    key: EcdsaKeyPair,
    cred: Vec<u8>,
}

impl Phone {
    fn new() -> Self {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
        Self { key, cred: uuid::Uuid::new_v4().as_bytes().to_vec() }
    }
    fn spki(&self) -> Vec<u8> {
        let mut v = SPKI_PREFIX.to_vec();
        v.extend_from_slice(self.key.public_key().as_ref());
        v
    }
    fn sign(&self, challenge: &[u8], origin: &str, counter: u32) -> Assertion {
        let cdj = json!({"type": "webauthn.get", "challenge": b64u(challenge), "origin": origin}).to_string();
        let mut ad = Sha256::digest(RP_ID.as_bytes()).to_vec();
        ad.push(0x05); // UP | UV
        ad.extend_from_slice(&counter.to_be_bytes());
        let mut msg = ad.clone();
        msg.extend_from_slice(&Sha256::digest(cdj.as_bytes()));
        let sig = self.key.sign(&ring::rand::SystemRandom::new(), &msg).unwrap();
        Assertion {
            credential_id: b64u(&self.cred),
            authenticator_data: b64u(&ad),
            client_data_json: b64u(cdj.as_bytes()),
            signature: b64u(sig.as_ref()),
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// The phone approves what it decrypted.
    Approve,
    Deny,
    Pending,
    /// The relay says "approved" with no assertion.
    ApprovedNoAssertion,
    /// The relay replays an assertion the phone made for an earlier request.
    Replay,
    /// The relay hands the phone a different challenge from the one the Mac made (the phone
    /// page refuses this; here the "phone" signs it anyway, and the Mac must still refuse).
    SwapChallenge,
    /// The assertion was made on another origin.
    WrongOrigin,
    /// Not JSON.
    Garbage,
}

struct Relay {
    mode: Mode,
    k: [u8; 32],
    phone: Phone,
    counter: u32,
    requests: HashMap<String, Value>,
    last_assertion: Option<Assertion>,
    auth_seen: Vec<String>,
    bodies_seen: Vec<String>,
    // pairing
    pair_phone_hash: Option<String>,
    pair_reply: Option<(Vec<u8>, Vec<u8>)>,
}

/// Plays both the relay and the phone. Returns the base URL.
async fn serve(relay: Arc<Mutex<Relay>>) -> String {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            let relay = relay.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 8192];
                loop {
                    let n = s.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..pos]).to_lowercase();
                        let len = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0)))
                            .unwrap_or(0);
                        if buf.len() >= pos + 4 + len {
                            break;
                        }
                    }
                }
                let req = String::from_utf8_lossy(&buf).to_string();
                let (head, body) = req.split_once("\r\n\r\n").unwrap_or((&req, ""));
                let first = head.lines().next().unwrap_or("").to_string();
                let mut parts = first.split(' ');
                let method = parts.next().unwrap_or("").to_string();
                let path = parts.next().unwrap_or("").to_string();
                let payload = {
                    let mut r = relay.lock().unwrap();
                    for line in head.lines() {
                        if line.to_ascii_lowercase().starts_with("authorization:") {
                            r.auth_seen.push(line.to_string());
                        }
                    }
                    r.bodies_seen.push(body.to_string());
                    handle(&mut r, &method, &path, body)
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    base
}

fn handle(r: &mut Relay, method: &str, path: &str, body: &str) -> String {
    let v: Value = serde_json::from_str(body).unwrap_or(json!({}));
    match (method, path) {
        ("POST", "/api/approve/pair") => {
            r.pair_phone_hash = v["phone_token_hash"].as_str().map(str::to_string);
            // The auth header is "Bearer <pid>.<token>"; echo the pairing id.
            let auth = r.auth_seen.last().cloned().unwrap_or_default();
            let pid = auth.split_once("Bearer ").map(|x| x.1).unwrap_or("").split('.').next().unwrap_or("").trim().to_string();
            json!({"pairing_id": pid, "status": "waiting"}).to_string()
        }
        ("GET", "/api/approve/pair") => match &r.pair_reply {
            None => json!({"status": "waiting"}).to_string(),
            Some((n, ct)) => json!({"status": "paired", "nonce": b64u(n), "ct": b64u(ct)}).to_string(),
        },
        ("POST", "/api/approve/req") => {
            let id = v["id"].as_str().unwrap_or("").to_string();
            r.requests.insert(id.clone(), v);
            json!({"id": id, "status": "pending"}).to_string()
        }
        ("GET", p) if p.starts_with("/api/approve/req/") => {
            if r.mode == Mode::Garbage {
                return "<html>not json</html>".into();
            }
            let id = p.trim_start_matches("/api/approve/req/").to_string();
            let Some(stored) = r.requests.get(&id).cloned() else {
                return json!({"error": "not found"}).to_string();
            };
            // The phone: decrypt, recompute the challenge from the plaintext, compare.
            let nonce = unb64u(stored["nonce"].as_str().unwrap()).unwrap();
            let ct = unb64u(stored["ct"].as_str().unwrap()).unwrap();
            let pairing_id = r.auth_seen.last().unwrap().split("Bearer ").nth(1).unwrap().split('.').next().unwrap().to_string();
            let pt = pa::open(&r.k, &req_aad(&pairing_id, &id), &nonce, &ct).expect("phone can decrypt");
            let pv: Value = serde_json::from_slice(&pt).unwrap();
            assert_eq!(pv["id"], json!(id));
            assert_eq!(pv["action"], json!("Delete bucket prod"));
            let rnd: [u8; 32] = unb64u(pv["nonce"].as_str().unwrap()).unwrap().try_into().unwrap();
            let ch = challenge_for(&id, &pt, &rnd);
            assert_eq!(b64u(&ch), stored["challenge"].as_str().unwrap(), "relay stored the Mac's challenge");
            r.counter += 1;
            let c = r.counter;
            let (status, assertion) = match r.mode {
                Mode::Approve => ("approved", Some(r.phone.sign(&ch, ORIGIN, c))),
                Mode::Deny => ("denied", None),
                Mode::Pending => ("pending", None),
                Mode::ApprovedNoAssertion => ("approved", None),
                Mode::Replay => ("approved", r.last_assertion.clone()),
                Mode::SwapChallenge => ("approved", Some(r.phone.sign(&[7u8; 32], ORIGIN, c))),
                Mode::WrongOrigin => ("approved", Some(r.phone.sign(&ch, "https://parole.sh.evil.example", c))),
                Mode::Garbage => unreachable!(),
            };
            if let Some(a) = &assertion {
                r.last_assertion = Some(a.clone());
            }
            let mut out = json!({"id": id, "status": status});
            if let Some(a) = assertion {
                out["assertion"] = serde_json::to_value(a).unwrap();
            }
            out.to_string()
        }
        _ => json!({"error": "no route"}).to_string(),
    }
}

fn relay_state(mode: Mode, k: [u8; 32]) -> Arc<Mutex<Relay>> {
    Arc::new(Mutex::new(Relay {
        mode,
        k,
        phone: Phone::new(),
        counter: 0,
        requests: HashMap::new(),
        last_assertion: None,
        auth_seen: vec![],
        bodies_seen: vec![],
        pair_phone_hash: None,
        pair_reply: None,
    }))
}

/// Pairs through the relay exactly as `parole approver pair` does, and stores the pairing in a
/// fresh vault. Returns the home.
async fn paired_home(state: &Arc<Mutex<Relay>>, base: &str) -> PathBuf {
    let start = PairingStart::new(base).unwrap();
    let t = HttpTransport;
    start.register(&t).await.unwrap();
    assert!(start.poll(&t).await.unwrap().is_none(), "waiting until the phone answers");
    // The phone reads K and the id from the fragment.
    let url = start.url();
    let frag = url.split_once('#').unwrap().1;
    let (pid, kb) = frag.split_once('.').unwrap();
    let k: [u8; 32] = unb64u(kb).unwrap().try_into().unwrap();
    {
        let mut r = state.lock().unwrap();
        // The relay only ever learned the hash of the phone token, never K.
        assert_eq!(r.pair_phone_hash.as_deref(), Some(token_hash(&derive_phone_token(&k)).as_str()));
        assert!(r.bodies_seen.iter().all(|b| !b.contains(kb)));
        r.k = k;
        let reg = json!({"v": 1, "alg": -7, "credential_id": b64u(&r.phone.cred), "public_key": b64u(&r.phone.spki())});
        r.pair_reply = Some(seal(&k, &pair_aad(pid), reg.to_string().as_bytes()));
    }
    let pairing = start.poll(&t).await.unwrap().expect("paired");
    assert_eq!(pairing.pairing_id, pid);
    let home = temp("home");
    pa::save_pairing(&home, &pairing).unwrap();
    home
}

fn policy() -> ApprovalPolicy {
    let mut p = ApprovalPolicy::default();
    p.approver = ApproverKind::Phone;
    p.phone.timeout_secs = 4;
    p.phone.poll_interval_secs = 1;
    p
}

async fn ask(home: &PathBuf, p: &ApprovalPolicy) -> (TouchIdOutcome, Vec<String>) {
    let gate = TouchIdGate::new(TouchIdMode::Native).with_home(home);
    let log = Arc::new(Mutex::new(Vec::new()));
    let l2 = log.clone();
    gate.set_audit_sink(Arc::new(move |e| l2.lock().unwrap().push(serde_json::to_string(&e).unwrap())));
    let out = gate.prompt("aws:delete:s3:prod", "Delete bucket prod", 0, p).await;
    let v = log.lock().unwrap().clone();
    (out, v)
}

async fn setup(mode: Mode) -> (Arc<Mutex<Relay>>, PathBuf) {
    let state = relay_state(mode, [0u8; 32]);
    let base = serve(state.clone()).await;
    let home = paired_home(&state, &base).await;
    (state, home)
}

#[tokio::test(flavor = "multi_thread")]
async fn phone_approval_is_verified_on_the_mac() {
    let (state, home) = setup(Mode::Approve).await;
    let (out, log) = ask(&home, &policy()).await;
    assert_eq!(out, TouchIdOutcome::Approved);
    assert!(log[0].contains("remote_approval_requested") && log[1].contains("remote_approved"));
    assert!(log[1].contains("method=passkey"));
    // The relay saw ciphertext only: the action text never crossed it.
    let r = state.lock().unwrap();
    assert!(r.bodies_seen.iter().all(|b| !b.contains("Delete bucket") && !b.contains("aws:delete")));
    drop(r);
    // The counter was stored; a second approval moves it again.
    let p: Pairing = pa::load_pairing(&home).unwrap().unwrap();
    assert_eq!(p.sign_count, 1);
    assert_eq!(ask(&home, &policy()).await.0, TouchIdOutcome::Approved);
    assert_eq!(pa::load_pairing(&home).unwrap().unwrap().sign_count, 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn denial_blocks() {
    let (_, home) = setup(Mode::Deny).await;
    let (out, log) = ask(&home, &policy()).await;
    assert_eq!(out, TouchIdOutcome::Denied);
    assert!(log[1].contains("remote_denied"));
}

#[tokio::test(flavor = "multi_thread")]
async fn timeout_blocks() {
    let (_, home) = setup(Mode::Pending).await;
    let (out, log) = ask(&home, &policy()).await;
    assert_ne!(out, TouchIdOutcome::Approved);
    assert!(log[1].contains("expired"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lying_relay_cannot_approve() {
    for mode in [Mode::ApprovedNoAssertion, Mode::SwapChallenge, Mode::WrongOrigin, Mode::Garbage] {
        let (_, home) = setup(mode).await;
        let (out, log) = ask(&home, &policy()).await;
        assert_eq!(out, TouchIdOutcome::Unavailable, "mode must not approve");
        assert!(log[1].contains("remote_denied"));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn replayed_assertion_is_refused() {
    let (state, home) = setup(Mode::Approve).await;
    assert_eq!(ask(&home, &policy()).await.0, TouchIdOutcome::Approved);
    // The relay keeps the phone's last real assertion and offers it for the next request.
    state.lock().unwrap().mode = Mode::Replay;
    let (out, log) = ask(&home, &policy()).await;
    assert_eq!(out, TouchIdOutcome::Unavailable);
    assert!(log[1].contains("did not verify"));
}

#[tokio::test(flavor = "multi_thread")]
async fn fallback_never_follows_a_denial_and_unpaired_blocks() {
    // No pairing in the vault: blocked, nothing sent.
    let home = temp("unpaired");
    let (out, log) = ask(&home, &policy()).await;
    assert_eq!(out, TouchIdOutcome::Unavailable);
    assert!(log.is_empty() || log.iter().all(|l| !l.contains("remote_approved")));
    // Fallback only after "no answer"; a denial stays a denial.
    let (_, home) = setup(Mode::Deny).await;
    let mut p = policy();
    p.phone.fallback = Fallback::Touchid;
    assert_eq!(ask(&home, &p).await.0, TouchIdOutcome::Denied);
}

#[test]
fn config_parses_and_project_cannot_switch_to_phone() {
    use parole_core::policy::ParolePolicyConfig;
    let home = temp("cfg");
    std::fs::write(home.join("parole.toml"), "[approval]\napprover = \"phone\"\n[approval.phone]\ntimeout_secs = 120\n").unwrap();
    let c = ParolePolicyConfig::load_merged(&home, None);
    assert_eq!(c.approval.approver, ApproverKind::Phone);
    assert_eq!(c.approval.phone.timeout_secs, 120);
    assert_eq!(c.approval.phone.fallback, Fallback::None);

    let home = temp("glob");
    std::fs::write(home.join("parole.toml"), "[approval]\napprover = \"touchid\"\n").unwrap();
    let proj = temp("proj").join("parole.toml");
    std::fs::write(&proj, "[approval]\napprover = \"phone\"\n[approval.phone]\nfallback = \"touchid\"\n").unwrap();
    parole_core::policy::trust_policy_file(&home, &proj).expect("trust");
    let c = ParolePolicyConfig::load_merged(&home, Some(&proj));
    assert_eq!(c.approval.approver, ApproverKind::Touchid);
    assert_eq!(c.approval.phone.fallback, Fallback::None);
}

#[test]
fn pairing_is_sealed_in_the_vault() {
    let home = temp("vault");
    let pk = Phone::new();
    let start = PairingStart::new("https://parole.sh").unwrap();
    let url = start.url();
    let k: [u8; 32] = unb64u(url.split_once('#').unwrap().1.split_once('.').unwrap().1).unwrap().try_into().unwrap();
    let reg = json!({"v": 1, "alg": -7, "credential_id": b64u(&pk.cred), "public_key": b64u(&pk.spki())});
    let (n, ct) = seal(&k, &pair_aad(&start.pairing_id), reg.to_string().as_bytes());
    let p = start.complete(&n, &ct).unwrap();
    pa::save_pairing(&home, &p).unwrap();
    let raw = std::fs::read_to_string(home.join("vault").join("phone_approver.enc")).unwrap();
    assert!(!raw.contains(&p.key) && !raw.contains(&p.mac_token) && !raw.contains(&p.pairing_id));
    assert_eq!(pa::load_pairing(&home).unwrap().unwrap(), p);
    // Not a vault secret: no phantom, nothing an agent could have injected.
    let vault = parole_core::vault::VaultStore::open(&home).unwrap();
    assert!(vault.list_secrets().unwrap().is_empty());
    assert!(pa::remove_pairing(&home).unwrap());
    assert!(pa::load_pairing(&home).unwrap().is_none());
}
