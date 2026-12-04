//! Remote/container agents: the authenticated remote listener (`parole daemon --listen`,
//! `parole docker`). Runs the real proxy on an ephemeral loopback port with curl as client.

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use parole_core::agents::{add_agent, agent_tokens_path, hash_agent_token, MAX_AUTH_FAILURES};
use parole_core::audit::verify_audit_ledger;
use parole_core::events::{EventVerdict, WiretapEvent};
use parole_core::policy::{EgressMode, ParolePolicyConfig};
use parole_core::proxy::{serve_proxy_listener, serve_remote_proxy_listener, BrokerState};
use parole_core::tls::MitmCertificateAuthority;
use parole_core::touchid::{TouchIdGate, TouchIdMode};
use parole_core::vault::VaultStore;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tokio::sync::broadcast;

const REAL_A: &str = "real_alpha_value_0123456789abcdef";
const REAL_B: &str = "real_beta_value_0123456789abcdef";

fn tmp_home(tag: &str) -> PathBuf {
    let short = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let p = std::env::temp_dir().join(format!("pt-{}-{}", tag, short));
    fs::create_dir_all(&p).unwrap();
    p.canonicalize().unwrap()
}

/// Plain-HTTP upstream that records every Authorization header it receives.
async fn recording_upstream() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen_c = seen.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let seen_i = seen_c.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let seen_r = seen_i.clone();
                    async move {
                        let auth = req
                            .headers()
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        seen_r.lock().unwrap().push(auth);
                        Ok::<_, hyper::Error>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from("upstream_ok")))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    (addr, seen)
}

struct Harness {
    home: PathBuf,
    state: Arc<BrokerState>,
    remote_port: u16,
    phantom_a: String,
    phantom_b: String,
    ci_token: String,
    full_token: String,
    strict_token: String,
    seen: Arc<Mutex<Vec<String>>>,
    upstream: SocketAddr,
    _shutdown: broadcast::Sender<()>,
}

async fn harness(tag: &str) -> Harness {
    std::env::set_var("PAROLE_DISABLE_KEYCHAIN", "1");
    let home = tmp_home(tag);
    let vault = VaultStore::open(&home).unwrap();
    let a = vault
        .upsert_secret("ALPHA_KEY", REAL_A, Some(vec!["api.alpha.test".into()]), None)
        .unwrap();
    let b = vault
        .upsert_secret("BETA_KEY", REAL_B, Some(vec!["api.beta.test".into()]), None)
        .unwrap();

    let (_, ci_token) = add_agent(&home, "ci", Some(vec!["ALPHA_KEY".into()]), None).unwrap();
    let (_, full_token) = add_agent(&home, "full", None, None).unwrap();
    let (_, strict_token) =
        add_agent(&home, "strict", None, Some(EgressMode::TouchidUnknown)).unwrap();

    let ca = MitmCertificateAuthority::load_or_init(&home).unwrap();
    let mut policy = ParolePolicyConfig::default();
    policy.egress.mode = EgressMode::Open;
    let state = Arc::new(
        BrokerState::new(
            home.clone(),
            ca,
            vault.list_secrets().unwrap(),
            policy,
            TouchIdGate::new(TouchIdMode::AutoApprove),
            Vec::new(),
        )
        .unwrap(),
    );

    let (upstream, seen) = recording_upstream().await;
    for h in ["api.alpha.test", "api.beta.test", "other.test"] {
        state.dns_overrides.write().insert(h.into(), upstream);
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let remote_port = listener.local_addr().unwrap().port();
    let (shutdown, rx) = broadcast::channel::<()>(2);
    tokio::spawn(serve_remote_proxy_listener(listener, state.clone(), rx));

    Harness {
        home,
        state,
        remote_port,
        phantom_a: a.phantom_token.clone(),
        phantom_b: b.phantom_token.clone(),
        ci_token,
        full_token,
        strict_token,
        seen,
        upstream,
        _shutdown: shutdown,
    }
}

/// `curl` through the proxy; returns (status, body).
fn curl(port: u16, creds: Option<&str>, url: &str, auth_header: Option<&str>) -> (u16, String) {
    let mut c = std::process::Command::new("curl");
    c.args(["-s", "-o", "-", "-w", "\n%{http_code}", "-x", &format!("http://127.0.0.1:{}", port)]);
    if let Some(u) = creds {
        c.args(["--proxy-user", u]);
    }
    if let Some(h) = auth_header {
        c.args(["-H", &format!("Authorization: Bearer {}", h)]);
    }
    c.arg(url);
    let out = c.output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let (body, code) = text.rsplit_once('\n').unwrap_or(("", "0"));
    (code.trim().parse().unwrap_or(0), body.to_string())
}

fn drain(rx: &mut broadcast::Receiver<WiretapEvent>) -> Vec<WiretapEvent> {
    let mut v = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        v.push(ev);
    }
    v
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remote_listener_requires_valid_agent_credentials() {
    let h = harness("rauth").await;
    let url = "http://api.alpha.test/v1/ping";

    let (code, body) = curl(h.remote_port, None, url, Some(&h.phantom_a));
    assert_eq!(code, 407, "no credentials: {}", body);
    assert!(body.contains("parole_proxy_auth_required"));

    let (code, _) = curl(h.remote_port, Some("ci:pagt_wrongtoken"), url, Some(&h.phantom_a));
    assert_eq!(code, 407);
    // Right token, wrong agent name.
    let (code, _) = curl(h.remote_port, Some(&format!("full:{}", h.ci_token)), url, None);
    assert_eq!(code, 407);
    let (code, _) = curl(h.remote_port, Some(&format!("nobody:{}", h.ci_token)), url, None);
    assert_eq!(code, 407);
    assert!(h.seen.lock().unwrap().is_empty(), "rejected requests reached upstream");

    let mut rx = h.state.event_tx.subscribe();
    let (code, body) = curl(
        h.remote_port,
        Some(&format!("ci:{}", h.ci_token)),
        url,
        Some(&h.phantom_a),
    );
    assert_eq!(code, 200, "{}", body);
    assert_eq!(body, "upstream_ok");
    assert_eq!(
        h.seen.lock().unwrap().last().unwrap(),
        &format!("Bearer {}", REAL_A),
        "phantom was not swapped for the pinned host"
    );

    let evs = drain(&mut rx);
    let ev = evs
        .iter()
        .find(|e| e.host == "api.alpha.test")
        .expect("no event for the proxied request");
    assert_eq!(ev.agent.as_deref(), Some("ci"));
    assert_eq!(ev.verdict, EventVerdict::Allowed);
    assert_eq!(ev.secrets_used, vec!["ALPHA_KEY".to_string()]);

    // The signed audit log carries the agent name and still verifies.
    let audit = fs::read_to_string(h.home.join("audit.jsonl")).unwrap();
    assert!(audit.contains("\"agent\":\"ci\""));
    assert!(!audit.contains(&h.ci_token));
    verify_audit_ledger(&h.home).unwrap();

    let _ = fs::remove_dir_all(&h.home);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connect_tunnels_need_credentials_too() {
    let h = harness("rconn").await;
    let ca_bundle = h.home.join("ca-bundle.pem");
    let run = |creds: Option<String>| {
        let mut c = std::process::Command::new("curl");
        c.args([
            "-s",
            "-o",
            "/dev/null",
            "-w",
            "%{http_connect}",
            "-x",
            &format!("http://127.0.0.1:{}", h.remote_port),
            "--cacert",
            &ca_bundle.to_string_lossy(),
        ]);
        if let Some(u) = creds {
            c.args(["--proxy-user", &u]);
        }
        c.arg("https://api.alpha.test/v1/ping");
        String::from_utf8_lossy(&c.output().unwrap().stdout).trim().to_string()
    };
    assert_eq!(run(None), "407");
    assert_eq!(run(Some("ci:pagt_nope".into())), "407");
    assert_eq!(run(Some(format!("ci:{}", h.ci_token))), "200");
    let _ = fs::remove_dir_all(&h.home);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agent_restricted_to_one_secret_cannot_use_another() {
    let h = harness("rsec").await;
    let mut rx = h.state.event_tx.subscribe();

    // `ci` may use ALPHA_KEY only: BETA_KEY's phantom is refused even on BETA's pinned host.
    let (code, body) = curl(
        h.remote_port,
        Some(&format!("ci:{}", h.ci_token)),
        "http://api.beta.test/v1/items",
        Some(&h.phantom_b),
    );
    assert_eq!(code, 403, "{}", body);
    assert!(body.contains("parole_secret_not_permitted"), "{}", body);
    assert!(
        h.seen.lock().unwrap().iter().all(|a| !a.contains(REAL_B)),
        "real BETA_KEY reached upstream"
    );
    let evs = drain(&mut rx);
    let ev = evs.iter().find(|e| e.host == "api.beta.test").unwrap();
    assert_eq!(ev.agent.as_deref(), Some("ci"));
    assert_eq!(ev.verdict, EventVerdict::BlockedPolicy);
    assert_eq!(ev.secrets_used, vec!["BETA_KEY".to_string()]);

    // An unrestricted agent can use it.
    let (code, _) = curl(
        h.remote_port,
        Some(&format!("full:{}", h.full_token)),
        "http://api.beta.test/v1/items",
        Some(&h.phantom_b),
    );
    assert_eq!(code, 200);
    assert_eq!(h.seen.lock().unwrap().last().unwrap(), &format!("Bearer {}", REAL_B));
    let _ = fs::remove_dir_all(&h.home);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remote_agents_cannot_reach_host_loopback_or_metadata() {
    let h = harness("rloop").await;
    let creds = format!("full:{}", h.full_token);
    for url in [
        format!("http://127.0.0.1:{}/", h.upstream.port()),
        "http://localhost:47110/".to_string(),
        "http://169.254.169.254/latest/meta-data/".to_string(),
    ] {
        let (code, body) = curl(h.remote_port, Some(&creds), &url, None);
        assert_eq!(code, 403, "{} -> {}", url, body);
        assert!(body.contains("parole_remote_destination_denied"), "{}", body);
    }
    assert!(h.seen.lock().unwrap().is_empty());
    let _ = fs::remove_dir_all(&h.home);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agent_egress_override_tightens_and_touchid_names_the_agent() {
    let h = harness("regress").await;
    // Global egress is open; `strict` is touchid_unknown, so an unknown host needs approval
    // (auto-approved here) and the lease is scoped to and labelled with the agent.
    let (code, _) = curl(
        h.remote_port,
        Some(&format!("strict:{}", h.strict_token)),
        "http://other.test/",
        None,
    );
    assert_eq!(code, 200);
    let leases = h.state.leases.list_active();
    let lease = leases
        .iter()
        .find(|l| l.scope_key.contains("other.test"))
        .expect("no Touch ID lease minted for the agent");
    assert!(lease.scope_key.starts_with("agent:strict|"), "{}", lease.scope_key);
    assert!(lease.summary.contains("remote agent 'strict'"), "{}", lease.summary);

    // An agent without the override is not prompted (global mode is open).
    let before = h.state.leases.list_active().len();
    let (code, _) = curl(
        h.remote_port,
        Some(&format!("full:{}", h.full_token)),
        "http://other.test/",
        None,
    );
    assert_eq!(code, 200);
    assert_eq!(h.state.leases.list_active().len(), before);
    let _ = fs::remove_dir_all(&h.home);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_auth_is_rate_limited() {
    let h = harness("rrate").await;
    for _ in 0..MAX_AUTH_FAILURES {
        let (code, _) = curl(h.remote_port, Some("ci:pagt_bad"), "http://api.alpha.test/", None);
        assert_eq!(code, 407);
    }
    // Even the right token is refused until the window passes.
    let (code, body) = curl(
        h.remote_port,
        Some(&format!("ci:{}", h.ci_token)),
        "http://api.alpha.test/",
        None,
    );
    assert_eq!(code, 429, "{}", body);
    let _ = fs::remove_dir_all(&h.home);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remote_listener_refuses_to_start_without_agents() {
    std::env::set_var("PAROLE_DISABLE_KEYCHAIN", "1");
    let home = tmp_home("rnone");
    let vault = VaultStore::open(&home).unwrap();
    let ca = MitmCertificateAuthority::load_or_init(&home).unwrap();
    let state = Arc::new(
        BrokerState::new(
            home.clone(),
            ca,
            vault.list_secrets().unwrap(),
            ParolePolicyConfig::default(),
            TouchIdGate::new(TouchIdMode::AutoDeny),
            Vec::new(),
        )
        .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (_tx, rx) = broadcast::channel::<()>(1);
    let err = serve_remote_proxy_listener(listener, state.clone(), rx)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("without agent tokens"));

    // The loopback listener keeps working without any agent or credentials.
    let (up, seen) = recording_upstream().await;
    state.dns_overrides.write().insert("local.test".into(), up);
    let local = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = local.local_addr().unwrap().port();
    let (_tx2, rx2) = broadcast::channel::<()>(1);
    tokio::spawn(serve_proxy_listener(local, state, rx2));
    let (code, body) = curl(port, None, "http://local.test/", None);
    assert_eq!((code, body.as_str()), (200, "upstream_ok"));
    assert_eq!(seen.lock().unwrap().len(), 1);
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn token_file_stores_only_hashes_with_private_permissions() {
    let home = tmp_home("rtok");
    let (rec, token) = add_agent(&home, "ci", Some(vec!["ALPHA_KEY".into()]), None).unwrap();
    assert!(token.starts_with("pagt_"));
    let path = agent_tokens_path(&home);
    let raw = fs::read_to_string(&path).unwrap();
    assert!(!raw.contains(&token), "plaintext token stored");
    assert!(!raw.contains(token.trim_start_matches("pagt_")));
    assert!(raw.contains(&hash_agent_token(&token)));
    assert_eq!(rec.token_sha384.len(), 96);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }
    // Duplicate names are refused (the old token stays valid, nothing is silently rotated).
    assert!(add_agent(&home, "ci", None, None).is_err());
    assert!(parole_core::agents::verify_agent_token(&home, "ci", &token).unwrap());
    assert!(!parole_core::agents::verify_agent_token(&home, "ci", "pagt_x").unwrap());
    assert!(parole_core::agents::remove_agent(&home, "ci").unwrap());
    assert!(!parole_core::agents::verify_agent_token(&home, "ci", &token).unwrap());
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn old_events_without_agent_field_still_parse_and_round_trip() {
    let old = r#"{"timestamp":"2026-01-01T00:00:00Z","verdict":"allowed","method":"GET",
        "host":"api.example.com","path":"/","status_code":200,"latency_ms":1,
        "secrets_used":[],"sigv4_signed":false,"response_scrubbed":false,"reason":"ok",
        "lease_id":null}"#;
    let ev: WiretapEvent = serde_json::from_str(old).unwrap();
    assert_eq!(ev.agent, None);
    // Local events serialize exactly as before, so older signed audit entries still verify.
    let out = serde_json::to_string(&ev).unwrap();
    assert!(!out.contains("agent"));

    let mut remote = ev.clone();
    remote.agent = Some("ci".into());
    let back: WiretapEvent =
        serde_json::from_str(&serde_json::to_string(&remote).unwrap()).unwrap();
    assert_eq!(back.agent.as_deref(), Some("ci"));
}
