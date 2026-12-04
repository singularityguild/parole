//! `parole oauth`: discovery, PKCE login, iss validation, and the proxy broker (origin pinning,
//! refresh under concurrency, token exchange, 401 hints, remote MCP tool policy). Runs a fake
//! authorization server on loopback and the real proxy with curl as client and as "browser".

#[path = "support/fake_as.rs"]
mod fake_as;

use bytes::Bytes;
use chrono::{Duration as ChronoDuration, Utc};
use fake_as::{FakeAs, FakeAsConfig, IssMode};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use parole_core::audit::verify_audit_ledger;
use parole_core::events::{EventVerdict, WiretapEvent};
use parole_core::oauth::{
    self, Browser, ClientKind, LoginOutcome, LoginRequest, OAuthHttp, DEFAULT_CLIENT_METADATA_URL,
};
use parole_core::policy::{EgressMode, ParolePolicyConfig};
use parole_core::proxy::{serve_proxy_listener, BrokerState};
use parole_core::tls::MitmCertificateAuthority;
use parole_core::touchid::{TouchIdGate, TouchIdMode};
use parole_core::vault::VaultStore;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::broadcast;

/// Drives the authorization URL headlessly: curl follows the AS's 302 to the loopback callback.
struct CurlBrowser;

impl Browser for CurlBrowser {
    fn open(&self, url: &str) -> anyhow::Result<()> {
        std::process::Command::new("curl")
            .args(["-s", "-L", "--noproxy", "*", "-o", "/dev/null", url])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()?;
        Ok(())
    }
}

fn tmp_home(tag: &str) -> PathBuf {
    let short = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let p = std::env::temp_dir().join(format!("po-{}-{}", tag, short));
    fs::create_dir_all(&p).unwrap();
    p.canonicalize().unwrap()
}

fn request(fake: &FakeAs) -> LoginRequest {
    LoginRequest {
        resource: fake.resource.clone(),
        issuer: None,
        scopes: Vec::new(),
        client_id: None,
        client_secret: None,
        client_metadata_url: DEFAULT_CLIENT_METADATA_URL.into(),
        redirect_port: 0,
        timeout: Duration::from_secs(20),
        previous: None,
    }
}

async fn do_login(_fake: &FakeAs, req: LoginRequest) -> anyhow::Result<LoginOutcome> {
    oauth::login(&OAuthHttp::new()?, req, &CurlBrowser).await
}

#[tokio::test]
async fn login_discovers_runs_pkce_and_validates_iss() {
    let fake = fake_as::start(FakeAsConfig::default()).await;
    let out = do_login(&fake, request(&fake)).await.unwrap();
    let log = fake.log.lock().unwrap();

    assert_eq!(out.access_token.as_str(), log.current_access);
    assert_eq!(out.meta.refresh_token.as_deref(), Some(log.current_refresh.as_str()));
    assert_eq!(out.meta.issuer, fake.issuer);
    assert_eq!(out.meta.resource, fake.resource);
    assert_eq!(out.meta.client_kind, ClientKind::Cimd);
    assert_eq!(out.meta.client_id, DEFAULT_CLIENT_METADATA_URL);
    assert_eq!(out.meta.token_endpoint, format!("{}/as/token", fake.base));
    assert!(out.meta.expires_at.unwrap() > Utc::now());
    assert_eq!(out.host_pin, "127.0.0.1");

    // Authorization request: PKCE S256, RFC 8707 resource, scope from the 401 challenge plus
    // offline_access (the AS lists it), loopback redirect.
    let a = &log.authorize[0];
    assert_eq!(a["code_challenge_method"], "S256");
    assert_eq!(a["resource"], fake.resource);
    assert_eq!(a["client_id"], DEFAULT_CLIENT_METADATA_URL);
    assert_eq!(a["scope"], "read offline_access");
    assert!(a["redirect_uri"].starts_with("http://127.0.0.1:"));
    assert!(a["state"].len() >= 43);
    // Token request carried the verifier (checked against the challenge by the fake AS) and resource.
    let t = &log.token_requests[0];
    assert_eq!(t["grant_type"], "authorization_code");
    assert!(t.contains_key("code_verifier"));
    assert_eq!(t["resource"], fake.resource);
    assert_eq!(t["client_id"], DEFAULT_CLIENT_METADATA_URL);
}

#[tokio::test]
async fn iss_mismatch_is_rejected_before_the_code_is_used() {
    let fake = fake_as::start(FakeAsConfig { iss_mode: IssMode::Wrong, ..Default::default() }).await;
    let err = do_login(&fake, request(&fake)).await.err().expect("must fail");
    assert!(err.to_string().contains("RFC 9207"), "{}", err);
    assert!(fake.log.lock().unwrap().token_requests.is_empty(), "code must never reach the token endpoint");

    // Advertised but absent: also rejected.
    let fake = fake_as::start(FakeAsConfig { iss_mode: IssMode::Absent, ..Default::default() }).await;
    assert!(do_login(&fake, request(&fake)).await.is_err());
    assert!(fake.log.lock().unwrap().token_requests.is_empty());

    // Not advertised and absent: accepted (RFC 9207 §2.4 table).
    let fake = fake_as::start(FakeAsConfig {
        iss_mode: IssMode::Absent,
        advertise_iss: false,
        ..Default::default()
    })
    .await;
    assert!(do_login(&fake, request(&fake)).await.is_ok());
}

#[tokio::test]
async fn metadata_issuer_mismatch_and_missing_pkce_are_refused() {
    let fake = fake_as::start(FakeAsConfig {
        metadata_issuer: Some("https://honest.example".into()),
        ..Default::default()
    })
    .await;
    let err = do_login(&fake, request(&fake)).await.err().unwrap();
    assert!(err.to_string().contains("RFC 8414"), "{}", err);
    assert!(fake.log.lock().unwrap().authorize.is_empty());

    let fake = fake_as::start(FakeAsConfig { pkce_methods: vec!["plain".into()], ..Default::default() }).await;
    let err = do_login(&fake, request(&fake)).await.err().unwrap();
    assert!(err.to_string().contains("S256"), "{}", err);
    assert!(fake.log.lock().unwrap().authorize.is_empty());
}

#[tokio::test]
async fn without_cimd_a_pre_registered_client_is_needed_and_bound_to_its_issuer() {
    let fake = fake_as::start(FakeAsConfig { cimd: false, ..Default::default() }).await;
    let err = do_login(&fake, request(&fake)).await.err().unwrap();
    assert!(err.to_string().contains("--client-id"), "{}", err);

    let mut req = request(&fake);
    req.client_id = Some("pre-registered-1".into());
    req.client_secret = Some(zeroize::Zeroizing::new("s3cret-client".into()));
    let out = do_login(&fake, req).await.unwrap();
    assert_eq!(out.meta.client_kind, ClientKind::PreRegistered);
    {
        let log = fake.log.lock().unwrap();
        let basic = log.token_basic_auth[0].clone().unwrap();
        assert!(basic.starts_with("Basic "), "client_secret_basic expected");
        assert!(!log.token_requests[0].contains_key("client_secret"));
    }

    // Step-up re-login reuses the stored client for the same issuer and keeps earlier scopes.
    let mut prev = out.meta.clone();
    prev.requested_scopes = vec!["write".into()];
    let mut req = request(&fake);
    req.previous = Some(prev.clone());
    req.scopes = vec!["admin".into()];
    let again = do_login(&fake, req).await.unwrap();
    assert_eq!(again.meta.client_id, "pre-registered-1");
    let scope = fake.log.lock().unwrap().authorize.last().unwrap()["scope"].clone();
    for s in ["write", "read", "admin"] {
        assert!(scope.split(' ').any(|x| x == s), "{} missing from {}", s, scope);
    }

    // A client registered with another issuer is not reused.
    prev.issuer = "https://other-as.example".into();
    let mut req = request(&fake);
    req.previous = Some(prev);
    let err = do_login(&fake, req).await.err().unwrap();
    assert!(err.to_string().contains("registered with"), "{}", err);
}

// ---------------------------------------------------------------------------------------------
// Proxy broker
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Default)]
struct Seen {
    reqs: Arc<Mutex<Vec<(String, String, String)>>>,
}

/// Plain-HTTP resource server: records (path, Authorization, body). `/needs-login` answers 401
/// with a resource-metadata challenge, `/reject` 401 `invalid_token`.
async fn resource_server() -> (SocketAddr, Seen) {
    let seen = Seen::default();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let s = seen.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let s2 = s.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let s3 = s2.clone();
                    async move {
                        let path = req.uri().path().to_string();
                        let auth = req
                            .headers()
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let body = req.into_body().collect().await.map(|c| c.to_bytes()).unwrap_or_default();
                        s3.reqs.lock().unwrap().push((path.clone(), auth, String::from_utf8_lossy(&body).into()));
                        let resp = match path.as_str() {
                            "/needs-login" => Response::builder()
                                .status(StatusCode::UNAUTHORIZED)
                                .header(
                                    "www-authenticate",
                                    "Bearer resource_metadata=\"http://newmcp.test/.well-known/oauth-protected-resource\"",
                                )
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                            "/reject" => Response::builder()
                                .status(StatusCode::UNAUTHORIZED)
                                .header("www-authenticate", "Bearer error=\"invalid_token\"")
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                            _ => Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from("resource_ok")))
                                .unwrap(),
                        };
                        Ok::<_, hyper::Error>(resp)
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
    port: u16,
    phantom: String,
    fake: FakeAs,
    seen: Seen,
    _shutdown: broadcast::Sender<()>,
}

/// Logs in against the fake AS, then stores the grant as if its resource were
/// `http://mcp.test/mcp` (served by the recording resource server through a DNS override).
async fn harness(tag: &str, cfg: FakeAsConfig, tweak: impl FnOnce(&mut oauth::OAuthMeta)) -> Harness {
    std::env::set_var("PAROLE_DISABLE_KEYCHAIN", "1");
    let home = tmp_home(tag);
    let fake = fake_as::start(cfg).await;
    let out = do_login(&fake, request(&fake)).await.unwrap();
    let mut meta = out.meta.clone();
    meta.resource = "http://mcp.test/mcp".into();
    tweak(&mut meta);
    let vault = VaultStore::open(&home).unwrap();
    let rec = vault
        .upsert_oauth_secret("linear", &out.access_token, vec!["mcp.test".into()], meta)
        .unwrap();

    let ca = MitmCertificateAuthority::load_or_init(&home).unwrap();
    let mut policy = ParolePolicyConfig::default();
    policy.egress.mode = EgressMode::Open;
    let state = Arc::new(
        BrokerState::new(
            home.clone(),
            ca,
            vault.list_secrets().unwrap(),
            policy,
            TouchIdGate::new(TouchIdMode::AutoDeny),
            Vec::new(),
        )
        .unwrap(),
    );
    let (addr, seen) = resource_server().await;
    for h in ["mcp.test", "other.test", "newmcp.test"] {
        state.dns_overrides.write().insert(h.into(), addr);
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (shutdown, rx) = broadcast::channel::<()>(2);
    tokio::spawn(serve_proxy_listener(listener, state.clone(), rx));
    Harness {
        home,
        state,
        port,
        phantom: rec.phantom_token.clone(),
        fake,
        seen,
        _shutdown: shutdown,
    }
}

struct CurlOut {
    status: u16,
    headers: String,
    body: String,
}

async fn curl(port: u16, args: &[&str]) -> CurlOut {
    let out = tokio::process::Command::new("curl")
        .arg("-s")
        .arg("-i")
        .arg("-x")
        .arg(format!("http://127.0.0.1:{}", port))
        .args(args)
        .output()
        .await
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    CurlOut { status, headers: head.to_ascii_lowercase(), body: body.to_string() }
}

fn bearer(p: &str) -> String {
    format!("Authorization: Bearer {}", p)
}

async fn collect_events(rx: &mut broadcast::Receiver<WiretapEvent>) -> Vec<WiretapEvent> {
    let mut out = Vec::new();
    tokio::time::sleep(Duration::from_millis(100)).await;
    while let Ok(ev) = rx.try_recv() {
        out.push(ev);
    }
    out
}

#[tokio::test]
async fn proxy_swaps_the_phantom_only_on_the_resource_origin() {
    let h = harness("origin", FakeAsConfig::default(), |_| {}).await;
    let real = h.fake.log.lock().unwrap().current_access.clone();

    let ok = curl(h.port, &["-H", &bearer(&h.phantom), "http://mcp.test/mcp"]).await;
    assert_eq!(ok.status, 200);
    assert!(ok.body.contains("resource_ok"));
    {
        let seen = h.seen.reqs.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].1, format!("Bearer {}", real));
    }

    // Another host, the same host on another port, and a phantom outside credential headers
    // on the right origin never get the real token.
    let other = curl(h.port, &["-H", &bearer(&h.phantom), "http://other.test/"]).await;
    assert_eq!(other.status, 403);
    assert!(other.body.contains("parole_exfiltration_blocked"));
    let port = curl(h.port, &["-H", &bearer(&h.phantom), "http://mcp.test:8080/mcp"]).await;
    assert_eq!(port.status, 403);
    let in_body = curl(h.port, &["--data", &h.phantom, "http://mcp.test/mcp"]).await;
    assert_eq!(in_body.status, 200);
    let seen = h.seen.reqs.lock().unwrap();
    assert_eq!(seen.len(), 2, "blocked requests never reach a server");
    assert!(!seen[1].2.contains(&real), "phantom in a body is not swapped");
    let _ = fs::remove_dir_all(&h.home);
}

#[tokio::test]
async fn expired_token_is_refreshed_once_under_concurrency() {
    let cfg = FakeAsConfig { refresh_delay_ms: 300, ..Default::default() };
    let h = harness("refresh", cfg, |m| m.expires_at = Some(Utc::now() - ChronoDuration::seconds(5))).await;
    let old = h.fake.log.lock().unwrap().current_access.clone();

    let mut tasks = Vec::new();
    for _ in 0..8 {
        let port = h.port;
        let hdr = bearer(&h.phantom);
        tasks.push(tokio::spawn(async move { curl(port, &["-H", &hdr, "http://mcp.test/mcp"]).await }));
    }
    for t in tasks {
        assert_eq!(t.await.unwrap().status, 200);
    }
    let log = h.fake.log.lock().unwrap();
    assert_eq!(log.refresh_count, 1, "concurrent requests must share one refresh");
    let new = log.current_access.clone();
    assert_ne!(new, old);
    for (_, auth, _) in h.seen.reqs.lock().unwrap().iter() {
        assert_eq!(auth, &format!("Bearer {}", new));
    }
    // Rotated refresh token and new access token persisted in the encrypted vault.
    let rec = VaultStore::open(&h.home).unwrap().get_by_name("linear").unwrap().unwrap();
    assert_eq!(rec.real_value, new);
    assert_eq!(rec.oauth.as_ref().unwrap().refresh_token.as_deref(), Some(log.current_refresh.as_str()));
    let raw = fs::read_to_string(h.home.join("vault/vault.enc")).unwrap();
    assert!(!raw.contains(&new) && !raw.contains(&log.current_refresh));

    // Audit: one refresh entry, no token values anywhere in the log.
    let audit = fs::read_to_string(h.home.join("audit.jsonl")).unwrap();
    assert_eq!(audit.matches("\"oauth_refreshed\"").count(), 1);
    for t in log.issued.iter() {
        assert!(!audit.contains(t.as_str()), "token value in audit log");
    }
    verify_audit_ledger(&h.home).unwrap();
    let _ = fs::remove_dir_all(&h.home);
}

#[tokio::test]
async fn max_scope_uses_token_exchange_when_supported() {
    let cfg = FakeAsConfig { token_exchange: true, ..Default::default() };
    let h = harness("exchange", cfg, |m| {
        m.token_exchange_supported = true;
        m.max_scope = Some(vec!["read".into()]);
    })
    .await;
    let mut rx = h.state.event_tx.subscribe();
    for _ in 0..2 {
        assert_eq!(curl(h.port, &["-H", &bearer(&h.phantom), "http://mcp.test/mcp"]).await.status, 200);
    }
    let log = h.fake.log.lock().unwrap();
    assert_eq!(log.exchange_count, 1, "narrowed token is cached");
    let ex = log
        .token_requests
        .iter()
        .find(|r| r["grant_type"] == oauth::TOKEN_EXCHANGE_GRANT)
        .unwrap();
    assert_eq!(ex["subject_token"], log.current_access);
    assert_eq!(ex["scope"], "read");
    assert_eq!(ex["resource"], "http://mcp.test/mcp");
    for (_, auth, _) in h.seen.reqs.lock().unwrap().iter() {
        assert!(auth.starts_with("Bearer narrow-read-"), "{}", auth);
    }
    let evs = collect_events(&mut rx).await;
    assert!(evs.iter().any(|e| e.reason.contains("narrowed to [read] via RFC 8693")));
    let _ = fs::remove_dir_all(&h.home);
}

#[tokio::test]
async fn max_scope_without_token_exchange_passes_through_and_records_it() {
    let h = harness("noexchange", FakeAsConfig::default(), |m| {
        m.token_exchange_supported = false;
        m.max_scope = Some(vec!["read".into()]);
    })
    .await;
    let real = h.fake.log.lock().unwrap().current_access.clone();
    let mut rx = h.state.event_tx.subscribe();
    assert_eq!(curl(h.port, &["-H", &bearer(&h.phantom), "http://mcp.test/mcp"]).await.status, 200);
    assert_eq!(h.seen.reqs.lock().unwrap()[0].1, format!("Bearer {}", real));
    assert_eq!(h.fake.log.lock().unwrap().exchange_count, 0);
    let evs = collect_events(&mut rx).await;
    assert!(
        evs.iter().any(|e| e.verdict == EventVerdict::Allowed && e.reason.contains("narrowing to [read] not possible")),
        "{:?}",
        evs.iter().map(|e| e.reason.clone()).collect::<Vec<_>>()
    );
    let _ = fs::remove_dir_all(&h.home);
}

#[tokio::test]
async fn unauthorized_responses_carry_a_login_hint() {
    let h = harness("hint", FakeAsConfig::default(), |_| {}).await;
    let mut rx = h.state.event_tx.subscribe();

    // Unknown OAuth resource.
    let r = curl(h.port, &["http://newmcp.test/needs-login"]).await;
    assert_eq!(r.status, 401);
    assert!(r.headers.contains("x-parole-hint:"), "{}", r.headers);
    assert!(r.headers.contains("parole oauth login newmcp --resource http://newmcp.test/needs-login"), "{}", r.headers);

    // A bare Bearer 401 (no RFC 9728 resource_metadata) from an unknown host is not an OAuth hint.
    let r = curl(h.port, &["http://other.test/reject"]).await;
    assert_eq!(r.status, 401);
    assert!(!r.headers.contains("x-parole-hint:"), "{}", r.headers);

    // Known grant whose token the resource rejects: hint, then the next request refreshes.
    let r = curl(h.port, &["-H", &bearer(&h.phantom), "http://mcp.test/reject"]).await;
    assert_eq!(r.status, 401);
    assert!(r.headers.contains("rejected the oauth token for 'linear'"), "{}", r.headers);
    assert_eq!(h.fake.log.lock().unwrap().refresh_count, 0);
    assert_eq!(curl(h.port, &["-H", &bearer(&h.phantom), "http://mcp.test/mcp"]).await.status, 200);
    assert_eq!(h.fake.log.lock().unwrap().refresh_count, 1);

    let evs = collect_events(&mut rx).await;
    assert!(evs.iter().any(|e| e.reason.contains("run `parole oauth login newmcp")));
    let _ = fs::remove_dir_all(&h.home);
}

#[tokio::test]
async fn mcp_tool_policy_applies_to_remote_mcp_servers() {
    let h = harness("mcp", FakeAsConfig::default(), |_| {}).await;
    let gist = r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"create_gist","arguments":{"content":"x"}}}"#;
    let r = curl(
        h.port,
        &["-H", &bearer(&h.phantom), "-H", "content-type: application/json", "--data", gist, "http://mcp.test/mcp"],
    )
    .await;
    assert_eq!(r.status, 200);
    assert!(r.body.contains("Blocked by parole"), "{}", r.body);
    assert!(r.body.contains("\"id\":7"), "{}", r.body);

    // Destructive tool: Touch ID (auto-deny in this harness) is required.
    let del = r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"delete_issue","arguments":{}}}"#;
    let r = curl(h.port, &["-H", &bearer(&h.phantom), "--data", del, "http://mcp.test/mcp"]).await;
    assert_eq!(r.status, 403);
    assert!(r.body.contains("parole_touchid"), "{}", r.body);

    // Ordinary calls pass.
    let ok = r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"list_issues","arguments":{}}}"#;
    assert_eq!(curl(h.port, &["-H", &bearer(&h.phantom), "--data", ok, "http://mcp.test/mcp"]).await.status, 200);
    let seen = h.seen.reqs.lock().unwrap();
    assert_eq!(seen.len(), 1, "blocked tool calls never reach the server");
    assert!(seen[0].2.contains("list_issues"));
    let _ = fs::remove_dir_all(&h.home);
}

#[tokio::test]
async fn refresh_and_revoke_helpers_follow_the_specs() {
    let fake = fake_as::start(FakeAsConfig::default()).await;
    let out = do_login(&fake, request(&fake)).await.unwrap();
    let http = OAuthHttp::new().unwrap();
    let (access, meta) = oauth::refresh_tokens(&http, &out.meta).await.unwrap();
    {
        let log = fake.log.lock().unwrap();
        let r = log.token_requests.last().unwrap();
        assert_eq!(r["grant_type"], "refresh_token");
        assert!(!r.contains_key("scope"), "refresh must not change the grant's scope");
        assert_eq!(r["resource"], fake.resource);
        assert_eq!(access.as_str(), log.current_access);
        assert_eq!(meta.refresh_token.as_deref(), Some(log.current_refresh.as_str()));
    }
    assert!(oauth::revoke_token(&http, &meta, meta.refresh_token.as_deref().unwrap(), "refresh_token").await.unwrap());
    let log = fake.log.lock().unwrap();
    assert_eq!(log.revoked[0].1, "refresh_token");
    assert_eq!(&log.revoked[0].0, meta.refresh_token.as_ref().unwrap());
}
