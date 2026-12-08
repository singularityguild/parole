//! Phone approver: approve from your phone through parole.sh, which only relays.
//!
//! Design (docs/approvals.md, "Approve from your phone"; THREAT_MODEL.md, "Phone approver"):
//! * **Pairing.** `parole approver pair` makes a random 32-byte key K, a pairing id and a bearer
//!   token, and shows `https://parole.sh/approve/#<id>.<K>`. The fragment never reaches the
//!   server. The phone creates a passkey (rpId `parole.sh`, user verification required) and sends
//!   its public key back sealed under K. The pairing lives in the vault (`vault/phone_approver.enc`).
//! * **Requests** are sealed under K (AES-256-GCM, AAD bound to pairing and request id). The relay
//!   stores ciphertext and sends a payload-less push. The WebAuthn challenge is
//!   `SHA-256(request id ‖ SHA-256(plaintext) ‖ r)` with `r` random and inside the plaintext, so
//!   the phone recomputes it from what it decrypted and shows: the relay cannot pair one request's
//!   text with another request's challenge.
//! * **Verification happens here**, against the paired public key: signature over
//!   `authenticatorData ‖ SHA-256(clientDataJSON)`, type `webauthn.get`, our challenge, origin
//!   `https://parole.sh`, rpId hash, user present and user verified, signature counter. The relay's
//!   own "approved" means nothing without a valid assertion.
//! * **Fail closed**, as in [`crate::remote_approver`]: timeout, a lying or unreachable relay, a
//!   malformed reply, or an assertion that does not verify all block the action.

use crate::events::{EventVerdict, WiretapEvent};
use crate::remote_approver::{self as ra, ApprovalAsk, ApprovalTransport, Fallback, RemoteOutcome, Timing};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::{Duration, Instant};
use zeroize::Zeroize;

/// WebAuthn relying party of the phone page.
pub const RP_ID: &str = "parole.sh";
/// The only origin whose assertions count.
pub const ORIGIN: &str = "https://parole.sh";
pub const DEFAULT_RELAY: &str = "https://parole.sh";
/// Name of the sealed pairing in the vault (`vault/phone_approver.enc`).
pub const PAIRING_BLOB: &str = "phone_approver";
/// How long `parole approver pair` waits for the phone.
pub const PAIRING_WAIT_SECS: u64 = 600;
/// Longest a request may stay open at the relay.
pub const MAX_TIMEOUT_SECS: u64 = 3600;
const MAX_CONSECUTIVE_POLL_ERRORS: u32 = 3;
const SOURCE: &str = "parole";

/// DER prefix of a P-256 `SubjectPublicKeyInfo` with an uncompressed point.
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48,
    0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// `[approval.phone]`. Global policy only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PhoneApproverConfig {
    /// Give up (and block) after this many seconds. Default 300, at most 3600.
    pub timeout_secs: u64,
    /// Seconds between polls of the relay. Default 2.
    pub poll_interval_secs: u64,
    /// `none` (default) or `touchid`: only when no answer could be obtained, never after a denial.
    pub fallback: Fallback,
}

impl Default for PhoneApproverConfig {
    fn default() -> Self {
        Self { timeout_secs: 300, poll_interval_secs: 2, fallback: Fallback::None }
    }
}

impl PhoneApproverConfig {
    pub fn timing(&self) -> Timing {
        Timing {
            timeout: Duration::from_secs(self.timeout_secs.clamp(1, MAX_TIMEOUT_SECS)),
            poll_interval: Duration::from_secs(self.poll_interval_secs.max(1)),
        }
    }
}

pub fn b64u(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

pub fn unb64u(s: &str) -> Result<Vec<u8>, String> {
    URL_SAFE_NO_PAD.decode(s.as_bytes()).map_err(|_| "not base64url".to_string())
}

fn random<const N: usize>() -> [u8; N] {
    use ring::rand::SecureRandom;
    let mut b = [0u8; N];
    ring::rand::SystemRandom::new().fill(&mut b).expect("system RNG");
    b
}

fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

/// The relay URL must be https (plain http only for loopback, for tests and local development).
pub fn validate_relay(relay: &str) -> Result<(), String> {
    let u = url::Url::parse(relay).map_err(|_| "relay is not a valid URL".to_string())?;
    if !u.username().is_empty() || u.password().is_some() || u.query().is_some() || u.fragment().is_some() {
        return Err("relay URL must not carry credentials, a query or a fragment".into());
    }
    let host = u.host_str().unwrap_or("").trim_matches(|c| c == '[' || c == ']').to_string();
    let loopback = host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1";
    match u.scheme() {
        "https" => Ok(()),
        "http" if loopback => Ok(()),
        _ => Err("relay must be https (http only for loopback)".into()),
    }
}

/// A paired phone, as stored (sealed) in the vault. `key` and `mac_token` never leave this Mac
/// except: the token as the `Authorization` header to the relay.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pairing {
    pub version: u32,
    pub relay: String,
    pub pairing_id: String,
    /// K, base64url.
    pub key: String,
    /// Bearer token for this Mac's calls to the relay.
    pub mac_token: String,
    /// Passkey credential id, base64url.
    pub credential_id: String,
    /// Passkey public key: DER `SubjectPublicKeyInfo` (P-256), base64url.
    pub public_key: String,
    /// Highest signature counter seen (0 for passkeys that do not count).
    pub sign_count: u32,
    pub paired_at: DateTime<Utc>,
}

impl Drop for Pairing {
    fn drop(&mut self) {
        self.key.zeroize();
        self.mac_token.zeroize();
    }
}

impl std::fmt::Debug for Pairing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pairing")
            .field("relay", &self.relay)
            .field("pairing_id", &self.pairing_id)
            .field("key", &"[REDACTED]")
            .field("mac_token", &"[REDACTED]")
            .field("credential_id", &self.credential_id)
            .field("sign_count", &self.sign_count)
            .field("paired_at", &self.paired_at)
            .finish()
    }
}

impl Pairing {
    fn key_bytes(&self) -> Result<[u8; 32], String> {
        let v = unb64u(&self.key)?;
        v.as_slice().try_into().map_err(|_| "pairing key has the wrong length".to_string())
    }

    fn auth_header(&self) -> (String, String) {
        ("authorization".into(), format!("Bearer {}.{}", self.pairing_id, self.mac_token))
    }
}

/// Bearer token the phone uses, derived from K so it never has to travel separately:
/// `HKDF-SHA-256(K, salt = none, info = "parole-approve/v1/phone-token")`.
pub fn derive_phone_token(k: &[u8; 32]) -> String {
    let hk = hkdf::Hkdf::<Sha256>::new(None, k);
    let mut out = [0u8; 32];
    hk.expand(b"parole-approve/v1/phone-token", &mut out).expect("32 bytes is a valid HKDF length");
    let s = b64u(&out);
    out.zeroize();
    s
}

/// What the relay stores to check a token: lowercase hex SHA-256 of the token string.
pub fn token_hash(token: &str) -> String {
    hex::encode(sha256(token.as_bytes()))
}

pub fn pair_aad(pairing_id: &str) -> Vec<u8> {
    format!("parole-approve/v1/pair/{}", pairing_id).into_bytes()
}

pub fn req_aad(pairing_id: &str, request_id: &str) -> Vec<u8> {
    format!("parole-approve/v1/req/{}/{}", pairing_id, request_id).into_bytes()
}

/// AES-256-GCM with a random 96-bit nonce. Returns (nonce, ciphertext‖tag).
pub fn seal(k: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let cipher = Aes256Gcm::new_from_slice(k).expect("32-byte key");
    let nonce: [u8; 12] = random();
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext, aad })
        .expect("AES-GCM encryption");
    (nonce.to_vec(), ct)
}

pub fn open(k: &[u8; 32], aad: &[u8], nonce: &[u8], ct: &[u8]) -> Result<Vec<u8>, String> {
    if nonce.len() != 12 {
        return Err("bad nonce length".into());
    }
    let cipher = Aes256Gcm::new_from_slice(k).map_err(|_| "bad key".to_string())?;
    cipher
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad })
        .map_err(|_| "ciphertext did not authenticate".to_string())
}

/// `SHA-256(request_id ‖ SHA-256(plaintext) ‖ r)`. The phone computes the same from what it
/// decrypted, so the passkey signs exactly the request it showed.
pub fn challenge_for(request_id: &str, plaintext: &[u8], r: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(request_id.as_bytes());
    h.update(sha256(plaintext));
    h.update(r);
    h.finalize().into()
}

/// The 65-byte uncompressed point inside a P-256 SPKI, or an error for anything else.
pub fn p256_point_from_spki(spki: &[u8]) -> Result<&[u8], String> {
    if spki.len() != P256_SPKI_PREFIX.len() + 65 || spki[..P256_SPKI_PREFIX.len()] != P256_SPKI_PREFIX {
        return Err("public key is not a P-256 SubjectPublicKeyInfo".into());
    }
    let pt = &spki[P256_SPKI_PREFIX.len()..];
    if pt[0] != 0x04 {
        return Err("public key is not an uncompressed P-256 point".into());
    }
    Ok(pt)
}

/// A WebAuthn assertion as the phone posts it (every field base64url, no padding).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assertion {
    pub credential_id: String,
    pub authenticator_data: String,
    pub client_data_json: String,
    pub signature: String,
}

/// Checks a passkey assertion against the pairing and the challenge this Mac made. Returns the
/// new signature counter. Any doubt is an `Err`.
pub fn verify_assertion(pairing: &Pairing, challenge: &[u8; 32], a: &Assertion) -> Result<u32, String> {
    let field = |s: &str, max: usize, what: &str| -> Result<Vec<u8>, String> {
        if s.len() > max * 4 / 3 + 4 {
            return Err(format!("{} is too large", what));
        }
        unb64u(s).map_err(|_| format!("{} is not base64url", what))
    };
    let cred = field(&a.credential_id, 1024, "credential id")?;
    let auth_data = field(&a.authenticator_data, 1024, "authenticator data")?;
    let cdj = field(&a.client_data_json, 4096, "client data")?;
    let sig = field(&a.signature, 128, "signature")?;

    if cred != unb64u(&pairing.credential_id)? {
        return Err("assertion came from a passkey that is not the paired one".into());
    }

    // clientDataJSON
    let cd: Value = serde_json::from_slice(&cdj).map_err(|_| "client data is not JSON".to_string())?;
    if cd.get("type").and_then(Value::as_str) != Some("webauthn.get") {
        return Err("client data type is not webauthn.get".into());
    }
    if cd.get("challenge").and_then(Value::as_str) != Some(b64u(challenge).as_str()) {
        return Err("assertion signs a different challenge".into());
    }
    if cd.get("origin").and_then(Value::as_str) != Some(ORIGIN) {
        return Err("assertion was made on a different origin".into());
    }
    if cd.get("crossOrigin").and_then(Value::as_bool) == Some(true) || cd.get("topOrigin").is_some() {
        return Err("assertion was made inside a cross-origin frame".into());
    }

    // authenticatorData: rpIdHash(32) flags(1) signCount(4) …
    if auth_data.len() < 37 {
        return Err("authenticator data is too short".into());
    }
    if auth_data[..32] != sha256(RP_ID.as_bytes()) {
        return Err("assertion is for a different relying party".into());
    }
    let flags = auth_data[32];
    if flags & 0x01 == 0 {
        return Err("user presence flag missing".into());
    }
    if flags & 0x04 == 0 {
        return Err("user verification flag missing (no Face ID, fingerprint or PIN)".into());
    }
    let counter = u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);

    // Signature over authenticatorData ‖ SHA-256(clientDataJSON).
    let spki = unb64u(&pairing.public_key)?;
    let point = p256_point_from_spki(&spki)?;
    let mut msg = auth_data.clone();
    msg.extend_from_slice(&sha256(&cdj));
    ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_ASN1, point)
        .verify(&msg, &sig)
        .map_err(|_| "passkey signature did not verify".to_string())?;

    if (counter != 0 || pairing.sign_count != 0) && counter <= pairing.sign_count {
        return Err(format!(
            "signature counter did not move forward ({} after {}): replay or cloned passkey",
            counter, pairing.sign_count
        ));
    }
    Ok(counter)
}

// ---------------------------------------------------------------------------------------------
// Pairing

/// A pairing in progress (before the phone has answered).
pub struct PairingStart {
    pub relay: String,
    pub pairing_id: String,
    key: [u8; 32],
    mac_token: String,
}

impl Drop for PairingStart {
    fn drop(&mut self) {
        self.key.zeroize();
        self.mac_token.zeroize();
    }
}

impl PairingStart {
    pub fn new(relay: &str) -> Result<Self, String> {
        validate_relay(relay)?;
        Ok(Self {
            relay: relay.trim_end_matches('/').to_string(),
            pairing_id: b64u(&random::<16>()),
            key: random(),
            mac_token: b64u(&random::<32>()),
        })
    }

    /// What the phone opens. Everything after `#` stays on the phone.
    pub fn url(&self) -> String {
        format!("{}/approve/#{}.{}", self.relay, self.pairing_id, b64u(&self.key))
    }

    fn headers(&self) -> Vec<(String, String)> {
        vec![
            ("authorization".into(), format!("Bearer {}.{}", self.pairing_id, self.mac_token)),
            ("content-type".into(), "application/json".into()),
            ("accept".into(), "application/json".into()),
        ]
    }

    /// Registers the pairing with the relay (it learns the id and the hashes of both tokens).
    pub async fn register(&self, transport: &dyn ApprovalTransport) -> Result<(), String> {
        let body = json!({ "phone_token_hash": token_hash(&derive_phone_token(&self.key)) });
        let (st, bytes) = transport
            .send(
                "POST",
                format!("{}/api/approve/pair", self.relay),
                self.headers(),
                Some(body.to_string().into_bytes()),
                Duration::from_secs(15),
            )
            .await?;
        let v = parse_json(st, &bytes, "pairing")?;
        if v.get("pairing_id").and_then(Value::as_str) != Some(self.pairing_id.as_str()) {
            return Err("relay answered for a different pairing".into());
        }
        Ok(())
    }

    /// One poll. `Ok(None)` while the phone has not answered.
    pub async fn poll(&self, transport: &dyn ApprovalTransport) -> Result<Option<Pairing>, String> {
        let (st, bytes) = transport
            .send("GET", format!("{}/api/approve/pair", self.relay), self.headers(), None, Duration::from_secs(15))
            .await?;
        let v = parse_json(st, &bytes, "pairing")?;
        match v.get("status").and_then(Value::as_str) {
            Some("waiting") => Ok(None),
            Some("paired") => {
                let nonce = unb64u(v.get("nonce").and_then(Value::as_str).ok_or("no nonce")?)?;
                let ct = unb64u(v.get("ct").and_then(Value::as_str).ok_or("no ciphertext")?)?;
                self.complete(&nonce, &ct).map(Some)
            }
            _ => Err("relay sent an unknown pairing status".into()),
        }
    }

    /// Opens the phone's sealed reply and builds the pairing. Only a reply sealed under K (which
    /// the relay never sees) is accepted.
    pub fn complete(&self, nonce: &[u8], ct: &[u8]) -> Result<Pairing, String> {
        if ct.len() > 8192 {
            return Err("phone reply is too large".into());
        }
        let pt = open(&self.key, &pair_aad(&self.pairing_id), nonce, ct)?;
        let v: Value = serde_json::from_slice(&pt).map_err(|_| "phone reply is not JSON".to_string())?;
        if v.get("v").and_then(Value::as_u64) != Some(1) {
            return Err("phone reply has an unknown version".into());
        }
        if v.get("alg").and_then(Value::as_i64) != Some(-7) {
            return Err("the passkey is not ES256".into());
        }
        let cred = v.get("credential_id").and_then(Value::as_str).ok_or("no credential id")?;
        let cred_bytes = unb64u(cred)?;
        if cred_bytes.is_empty() || cred_bytes.len() > 1023 {
            return Err("credential id has a bad length".into());
        }
        let pk = v.get("public_key").and_then(Value::as_str).ok_or("no public key")?;
        let spki = unb64u(pk)?;
        // (ring checks that the point is on the curve each time it verifies.)
        p256_point_from_spki(&spki)?;
        Ok(Pairing {
            version: 1,
            relay: self.relay.clone(),
            pairing_id: self.pairing_id.clone(),
            key: b64u(&self.key),
            mac_token: self.mac_token.clone(),
            credential_id: b64u(&cred_bytes),
            public_key: b64u(&spki),
            sign_count: 0,
            paired_at: Utc::now(),
        })
    }
}

/// Tells the relay to forget the pairing and its requests.
pub async fn unpair(pairing: &Pairing, transport: &dyn ApprovalTransport) -> Result<(), String> {
    let (st, bytes) = transport
        .send(
            "DELETE",
            format!("{}/api/approve/pair", pairing.relay),
            vec![pairing.auth_header(), ("accept".into(), "application/json".into())],
            None,
            Duration::from_secs(15),
        )
        .await?;
    parse_json(st, &bytes, "unpair").map(|_| ())
}

// ---------------------------------------------------------------------------------------------
// Vault

pub fn load_pairing(home: &Path) -> Result<Option<Pairing>, String> {
    let vault = crate::vault::VaultStore::open(home).map_err(|_| "vault is not readable".to_string())?;
    let Some(mut raw) = vault.open_blob(PAIRING_BLOB).map_err(|_| "phone pairing is not readable".to_string())? else {
        return Ok(None);
    };
    let p = serde_json::from_slice::<Pairing>(&raw).map_err(|_| "phone pairing is corrupt".to_string());
    raw.zeroize();
    p.map(Some)
}

pub fn save_pairing(home: &Path, p: &Pairing) -> Result<(), String> {
    let vault = crate::vault::VaultStore::open(home).map_err(|_| "vault is not readable".to_string())?;
    let mut raw = serde_json::to_vec(p).map_err(|_| "could not encode the pairing".to_string())?;
    let r = vault.seal_blob(PAIRING_BLOB, &raw).map_err(|e| format!("could not save the pairing: {}", e));
    raw.zeroize();
    r
}

pub fn remove_pairing(home: &Path) -> Result<bool, String> {
    let vault = crate::vault::VaultStore::open(home).map_err(|_| "vault is not readable".to_string())?;
    vault.remove_blob(PAIRING_BLOB).map_err(|e| format!("could not remove the pairing: {}", e))
}

// ---------------------------------------------------------------------------------------------
// Requests

fn parse_json(status: u16, body: &[u8], what: &str) -> Result<Value, String> {
    if !(200..300).contains(&status) {
        return Err(format!("{} returned HTTP {}", what, status));
    }
    let v: Value = serde_json::from_slice(body).map_err(|_| format!("{} reply is not valid JSON", what))?;
    if !v.is_object() {
        return Err(format!("{} reply is not a JSON object", what));
    }
    Ok(v)
}

fn event(verdict: EventVerdict, status: u16, ask: &ApprovalAsk, reason: String) -> WiretapEvent {
    WiretapEvent {
        timestamp: Utc::now(),
        verdict,
        method: "APPROVAL".into(),
        host: "phone-approver".into(),
        path: ask.action.chars().take(120).collect(),
        status_code: status,
        latency_ms: 0,
        secrets_used: Vec::new(),
        sigv4_signed: false,
        response_scrubbed: false,
        reason,
        lease_id: None,
        upstream_kx: None,
        agent: None,
    }
}

/// The question, built like the remote approver's: summary cleaned and every vaulted value
/// removed (it is encrypted anyway, but the phone screen is not a place for secrets either).
pub fn ask_for_scope(
    summary: &str,
    scope_key: &str,
    risk: &str,
    secrets: &[crate::vault::SecretRecord],
) -> ApprovalAsk {
    let mut cfg = ra::RemoteApproverConfig::default();
    cfg.source = SOURCE.into();
    ra::ask_for_scope(&cfg, summary, scope_key, risk, secrets)
}

/// Result of a phone request. `sign_count` is the passkey counter to store after an approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhoneResult {
    pub outcome: RemoteOutcome,
    pub sign_count: Option<u32>,
}

/// Sends the sealed question to the relay and waits for the phone. Never approves on error.
pub async fn request_approval(
    pairing: &Pairing,
    transport: &dyn ApprovalTransport,
    ask: &ApprovalAsk,
    timing: Timing,
    sink: &(dyn Fn(WiretapEvent) + Send + Sync),
) -> PhoneResult {
    let hash = ra::action_hash(ask);
    sink(event(
        EventVerdict::RemoteApprovalRequested,
        202,
        ask,
        format!("phone approval requested: risk={} action_hash={} action={:?}", ask.risk, hash, ask.action),
    ));
    let started = Instant::now();
    let result = run(pairing, transport, ask, &hash, timing, started).await;
    let (status, label) = match &result.outcome {
        RemoteOutcome::Approved { .. } => (200, "approved"),
        RemoteOutcome::Denied => (403, "denied"),
        RemoteOutcome::Expired => (408, "expired"),
        RemoteOutcome::Failed(_) => (502, "failed"),
    };
    let detail = match &result.outcome {
        RemoteOutcome::Approved { .. } => " method=passkey".to_string(),
        RemoteOutcome::Failed(r) => format!(" reason={}", r),
        _ => String::new(),
    };
    let verdict = if result.outcome.is_approved() { EventVerdict::RemoteApproved } else { EventVerdict::RemoteDenied };
    let mut ev = event(verdict, status, ask, format!("phone approval {}: action_hash={}{}", label, hash, detail));
    ev.latency_ms = started.elapsed().as_millis() as u64;
    sink(ev);
    result
}

fn failed(r: impl Into<String>) -> PhoneResult {
    PhoneResult { outcome: RemoteOutcome::Failed(r.into()), sign_count: None }
}

async fn run(
    pairing: &Pairing,
    transport: &dyn ApprovalTransport,
    ask: &ApprovalAsk,
    hash: &str,
    timing: Timing,
    started: Instant,
) -> PhoneResult {
    if let Err(e) = validate_relay(&pairing.relay) {
        return failed(e);
    }
    let key = match pairing.key_bytes() {
        Ok(k) => k,
        Err(e) => return failed(e),
    };
    if ask.action.is_empty() || ask.action.chars().count() > ra::MAX_ACTION_CHARS || ask.action.contains('\n') {
        return failed("action must be one line of 1-300 characters");
    }
    if !ra::valid_risk(&ask.risk) {
        return failed("risk must be low, medium, high or critical");
    }
    let call_timeout = |started: Instant| {
        timing.timeout.saturating_sub(started.elapsed()).min(Duration::from_secs(15)).max(Duration::from_millis(50))
    };
    let headers = vec![
        pairing.auth_header(),
        ("content-type".to_string(), "application/json".to_string()),
        ("accept".to_string(), "application/json".to_string()),
    ];

    let request_id = b64u(&random::<16>());
    let mut r: [u8; 32] = random();
    let now = Utc::now().timestamp();
    let expires_in = timing.timeout.as_secs().clamp(1, MAX_TIMEOUT_SECS);
    let plaintext = json!({
        "v": 1,
        "id": request_id,
        "source": ask.source,
        "action": ask.action,
        "details": ask.details,
        "risk": ask.risk,
        "action_hash": hash,
        "created_at": now,
        "expires_at": now + expires_in as i64,
        "nonce": b64u(&r),
    })
    .to_string()
    .into_bytes();
    let challenge = challenge_for(&request_id, &plaintext, &r);
    r.zeroize();
    let (nonce, ct) = seal(&key, &req_aad(&pairing.pairing_id, &request_id), &plaintext);
    let body = json!({
        "id": request_id,
        "nonce": b64u(&nonce),
        "ct": b64u(&ct),
        "challenge": b64u(&challenge),
        "expires_in": expires_in,
    });
    let base = format!("{}/api/approve/req", pairing.relay);
    let (st, bytes) = match transport
        .send("POST", base.clone(), headers.clone(), Some(body.to_string().into_bytes()), call_timeout(started))
        .await
    {
        Ok(r) => r,
        Err(e) => return failed(format!("could not reach the relay: {}", e)),
    };
    match parse_json(st, &bytes, "create") {
        Ok(v) if v.get("id").and_then(Value::as_str) == Some(request_id.as_str()) => {}
        Ok(_) => return failed("relay answered for a different request"),
        Err(e) => return failed(e),
    }

    let poll_url = format!("{}/{}", base, request_id);
    let mut errors = 0u32;
    loop {
        if started.elapsed() >= timing.timeout {
            return PhoneResult { outcome: RemoteOutcome::Expired, sign_count: None };
        }
        let wait = timing.poll_interval.min(timing.timeout.saturating_sub(started.elapsed()));
        tokio::time::sleep(wait).await;
        let reply = match transport.send("GET", poll_url.clone(), headers.clone(), None, call_timeout(started)).await {
            Ok((st, bytes)) => parse_json(st, &bytes, "poll"),
            Err(e) => {
                errors += 1;
                if errors >= MAX_CONSECUTIVE_POLL_ERRORS {
                    return failed(format!("relay unreachable while waiting: {}", e));
                }
                continue;
            }
        };
        let v = match reply {
            Ok(v) => v,
            Err(e) => return failed(e),
        };
        errors = 0;
        if v.get("id").and_then(Value::as_str) != Some(request_id.as_str()) {
            return failed("relay answered for a different request");
        }
        match v.get("status").and_then(Value::as_str) {
            Some("pending") => continue,
            Some("denied") => return PhoneResult { outcome: RemoteOutcome::Denied, sign_count: None },
            Some("expired") => return PhoneResult { outcome: RemoteOutcome::Expired, sign_count: None },
            Some("approved") => {
                let a: Assertion = match v.get("assertion").cloned().map(serde_json::from_value) {
                    Some(Ok(a)) => a,
                    _ => return failed("relay said approved without a passkey assertion"),
                };
                return match verify_assertion(pairing, &challenge, &a) {
                    Ok(n) => PhoneResult {
                        outcome: RemoteOutcome::Approved { method: Some("passkey".into()) },
                        sign_count: Some(n),
                    },
                    Err(e) => failed(format!("phone approval did not verify: {}", e)),
                };
            }
            _ => return failed("relay sent an unknown status"),
        }
    }
}

#[cfg(test)]
pub(crate) mod testkit {
    //! A software passkey that makes assertions the way a phone browser does.
    use super::*;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

    pub struct SoftPasskey {
        pub key: EcdsaKeyPair,
        pub credential_id: Vec<u8>,
    }

    impl SoftPasskey {
        pub fn new() -> Self {
            let rng = ring::rand::SystemRandom::new();
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
            let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
            Self { key, credential_id: random::<16>().to_vec() }
        }

        pub fn spki(&self) -> Vec<u8> {
            let mut v = P256_SPKI_PREFIX.to_vec();
            v.extend_from_slice(self.key.public_key().as_ref());
            v
        }

        /// The phone's pairing reply (plaintext JSON).
        pub fn registration(&self) -> Vec<u8> {
            json!({"v": 1, "alg": -7, "credential_id": b64u(&self.credential_id), "public_key": b64u(&self.spki())})
                .to_string()
                .into_bytes()
        }

        /// An assertion with every knob a test may want to turn.
        pub fn assert_with(&self, challenge: &[u8], origin: &str, rp_id: &str, flags: u8, counter: u32, typ: &str) -> Assertion {
            let cdj = json!({"type": typ, "challenge": b64u(challenge), "origin": origin, "crossOrigin": false})
                .to_string()
                .into_bytes();
            let mut ad = sha256(rp_id.as_bytes()).to_vec();
            ad.push(flags);
            ad.extend_from_slice(&counter.to_be_bytes());
            let mut msg = ad.clone();
            msg.extend_from_slice(&sha256(&cdj));
            let sig = self.key.sign(&ring::rand::SystemRandom::new(), &msg).unwrap();
            Assertion {
                credential_id: b64u(&self.credential_id),
                authenticator_data: b64u(&ad),
                client_data_json: b64u(&cdj),
                signature: b64u(sig.as_ref()),
            }
        }

        pub fn assert(&self, challenge: &[u8], counter: u32) -> Assertion {
            self.assert_with(challenge, ORIGIN, RP_ID, 0x05, counter, "webauthn.get")
        }
    }

    /// A finished pairing for this passkey.
    pub fn pairing_for(pk: &SoftPasskey, relay: &str) -> (Pairing, [u8; 32]) {
        let start = PairingStart::new(relay).unwrap();
        let (nonce, ct) = seal(&start.key, &pair_aad(&start.pairing_id), &pk.registration());
        let k = start.key;
        (start.complete(&nonce, &ct).unwrap(), k)
    }
}

#[cfg(test)]
mod tests {
    use super::testkit::*;
    use super::*;

    fn setup() -> (SoftPasskey, Pairing) {
        let pk = SoftPasskey::new();
        let (p, _) = pairing_for(&pk, DEFAULT_RELAY);
        (pk, p)
    }

    #[test]
    fn valid_assertion_verifies_and_returns_counter() {
        let (pk, p) = setup();
        let ch: [u8; 32] = random();
        assert_eq!(verify_assertion(&p, &ch, &pk.assert(&ch, 0)), Ok(0));
        assert_eq!(verify_assertion(&p, &ch, &pk.assert(&ch, 7)), Ok(7));
    }

    #[test]
    fn wrong_challenge_is_refused() {
        let (pk, p) = setup();
        let ch: [u8; 32] = random();
        let other: [u8; 32] = random();
        // An old assertion for another request (replay) signs another challenge.
        assert!(verify_assertion(&p, &ch, &pk.assert(&other, 0)).unwrap_err().contains("challenge"));
    }

    #[test]
    fn wrong_origin_type_or_rp_is_refused() {
        let (pk, p) = setup();
        let ch: [u8; 32] = random();
        let e = verify_assertion(&p, &ch, &pk.assert_with(&ch, "https://evil.example", RP_ID, 0x05, 0, "webauthn.get"));
        assert!(e.unwrap_err().contains("origin"));
        let e = verify_assertion(&p, &ch, &pk.assert_with(&ch, "http://parole.sh", RP_ID, 0x05, 0, "webauthn.get"));
        assert!(e.unwrap_err().contains("origin"));
        let e = verify_assertion(&p, &ch, &pk.assert_with(&ch, ORIGIN, "evil.example", 0x05, 0, "webauthn.get"));
        assert!(e.unwrap_err().contains("relying party"));
        let e = verify_assertion(&p, &ch, &pk.assert_with(&ch, ORIGIN, RP_ID, 0x05, 0, "webauthn.create"));
        assert!(e.unwrap_err().contains("webauthn.get"));
    }

    #[test]
    fn missing_uv_or_up_is_refused() {
        let (pk, p) = setup();
        let ch: [u8; 32] = random();
        let e = verify_assertion(&p, &ch, &pk.assert_with(&ch, ORIGIN, RP_ID, 0x01, 0, "webauthn.get"));
        assert!(e.unwrap_err().contains("verification"));
        let e = verify_assertion(&p, &ch, &pk.assert_with(&ch, ORIGIN, RP_ID, 0x04, 0, "webauthn.get"));
        assert!(e.unwrap_err().contains("presence"));
    }

    #[test]
    fn bad_signature_or_other_key_is_refused() {
        let (pk, p) = setup();
        let ch: [u8; 32] = random();
        // Tamper with the signed data after signing.
        let mut a = pk.assert(&ch, 3);
        let mut ad = unb64u(&a.authenticator_data).unwrap();
        ad[36] ^= 1;
        a.authenticator_data = b64u(&ad);
        assert!(verify_assertion(&p, &ch, &a).unwrap_err().contains("signature"));
        // Garbage signature.
        let mut a = pk.assert(&ch, 3);
        a.signature = b64u(&[0x30, 0x00]);
        assert!(verify_assertion(&p, &ch, &a).is_err());
        // A different key claiming the paired credential id.
        let mut other = SoftPasskey::new();
        other.credential_id = pk.credential_id.clone();
        assert!(verify_assertion(&p, &ch, &other.assert(&ch, 3)).unwrap_err().contains("signature"));
        // A different credential id.
        let other = SoftPasskey::new();
        assert!(verify_assertion(&p, &ch, &other.assert(&ch, 3)).unwrap_err().contains("paired"));
    }

    #[test]
    fn replayed_counter_is_refused() {
        let (pk, mut p) = setup();
        let ch: [u8; 32] = random();
        p.sign_count = 5;
        assert!(verify_assertion(&p, &ch, &pk.assert(&ch, 5)).unwrap_err().contains("counter"));
        assert!(verify_assertion(&p, &ch, &pk.assert(&ch, 4)).unwrap_err().contains("counter"));
        // A counter that falls back to 0 after counting is refused too.
        assert!(verify_assertion(&p, &ch, &pk.assert(&ch, 0)).is_err());
        assert_eq!(verify_assertion(&p, &ch, &pk.assert(&ch, 6)), Ok(6));
    }

    #[test]
    fn malformed_assertions_are_refused() {
        let (pk, p) = setup();
        let ch: [u8; 32] = random();
        let good = pk.assert(&ch, 1);
        for f in 0..4 {
            let mut a = good.clone();
            let s = match f {
                0 => &mut a.credential_id,
                1 => &mut a.authenticator_data,
                2 => &mut a.client_data_json,
                _ => &mut a.signature,
            };
            *s = "!!not base64!!".into();
            assert!(verify_assertion(&p, &ch, &a).is_err());
        }
        let mut a = good.clone();
        a.authenticator_data = b64u(&[0u8; 10]);
        assert!(verify_assertion(&p, &ch, &a).is_err());
        let mut a = good;
        a.client_data_json = b64u(b"not json");
        assert!(verify_assertion(&p, &ch, &a).is_err());
    }

    #[test]
    fn encryption_round_trip_and_binding() {
        let k: [u8; 32] = random();
        let aad = req_aad("pid", "r1");
        let (n, ct) = seal(&k, &aad, b"hello phone");
        assert_eq!(open(&k, &aad, &n, &ct).unwrap(), b"hello phone");
        // Wrong key, other request's AAD, tampered ciphertext: refused.
        let k2: [u8; 32] = random();
        assert!(open(&k2, &aad, &n, &ct).is_err());
        assert!(open(&k, &req_aad("pid", "r2"), &n, &ct).is_err());
        let mut bad = ct.clone();
        bad[0] ^= 1;
        assert!(open(&k, &aad, &n, &bad).is_err());
        assert!(open(&k, &aad, &n[..8], &ct).is_err());
        // Nonces are fresh.
        assert_ne!(seal(&k, &aad, b"x").0, seal(&k, &aad, b"x").0);
    }

    #[test]
    fn challenge_binds_request_plaintext_and_randomness() {
        let r: [u8; 32] = random();
        let c = challenge_for("a", b"pt", &r);
        assert_ne!(c, challenge_for("b", b"pt", &r));
        assert_ne!(c, challenge_for("a", b"pt2", &r));
        assert_ne!(c, challenge_for("a", b"pt", &random()));
    }

    #[test]
    fn pairing_only_accepts_a_reply_sealed_under_k() {
        let pk = SoftPasskey::new();
        let start = PairingStart::new(DEFAULT_RELAY).unwrap();
        assert!(start.url().starts_with("https://parole.sh/approve/#"));
        assert!(start.url().ends_with(&b64u(&start.key)));
        // The relay cannot forge it.
        let other: [u8; 32] = random();
        let (n, ct) = seal(&other, &pair_aad(&start.pairing_id), &pk.registration());
        assert!(start.complete(&n, &ct).is_err());
        // Nor reuse one from another pairing.
        let (n, ct) = seal(&start.key, &pair_aad("other"), &pk.registration());
        assert!(start.complete(&n, &ct).is_err());
        // Wrong algorithm / not a P-256 key.
        let bad = json!({"v":1,"alg":-8,"credential_id":"AA","public_key": b64u(&pk.spki())}).to_string();
        let (n, ct) = seal(&start.key, &pair_aad(&start.pairing_id), bad.as_bytes());
        assert!(start.complete(&n, &ct).is_err());
        let bad = json!({"v":1,"alg":-7,"credential_id":"AA","public_key": b64u(&[1u8; 91])}).to_string();
        let (n, ct) = seal(&start.key, &pair_aad(&start.pairing_id), bad.as_bytes());
        assert!(start.complete(&n, &ct).is_err());
        let (n, ct) = seal(&start.key, &pair_aad(&start.pairing_id), &pk.registration());
        let p = start.complete(&n, &ct).unwrap();
        assert_eq!(unb64u(&p.credential_id).unwrap(), pk.credential_id);
        assert!(!format!("{:?}", p).contains(&p.key));
    }

    #[test]
    fn phone_token_is_derived_and_relay_checks() {
        let k: [u8; 32] = random();
        assert_eq!(derive_phone_token(&k), derive_phone_token(&k));
        assert_ne!(derive_phone_token(&k), derive_phone_token(&random()));
        assert_eq!(derive_phone_token(&k).len(), 43);
        assert!(validate_relay("https://parole.sh").is_ok());
        assert!(validate_relay("http://127.0.0.1:8787").is_ok());
        assert!(validate_relay("http://parole.sh").is_err());
        assert!(validate_relay("https://u:p@parole.sh").is_err());
    }

    /// Known-answer test for the phone-token derivation, so the JavaScript side can be checked
    /// against the same vector (K = 32 bytes of 0x01).
    #[test]
    fn phone_token_known_answer() {
        let t = derive_phone_token(&[1u8; 32]);
        assert_eq!(t, PHONE_TOKEN_KAT);
    }
    /// Same value from WebCrypto HKDF (salt empty) in the phone page.
    pub const PHONE_TOKEN_KAT: &str = "1XMTkuxLtNHFv6kKFzj4kiipe4afEruqpeT9K4Vyk00";
}
