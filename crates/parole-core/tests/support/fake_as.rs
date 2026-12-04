//! A fake OAuth authorization server + MCP resource on one loopback port, for `parole oauth`
//! tests (shared by `parole-core/tests/oauth.rs` and `parole/tests/oauth_cli.rs`).
#![allow(dead_code)]

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine as _};
use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rand::Rng;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum IssMode {
    Correct,
    Wrong,
    Absent,
}

#[derive(Clone)]
pub struct FakeAsConfig {
    pub iss_mode: IssMode,
    pub advertise_iss: bool,
    pub pkce_methods: Vec<String>,
    /// Issuer written into the metadata document (to test a mismatch)
    pub metadata_issuer: Option<String>,
    pub cimd: bool,
    pub token_exchange: bool,
    pub revocation: bool,
    pub access_ttl: i64,
    pub rotate_refresh: bool,
    pub refresh_delay_ms: u64,
    pub scopes_supported: Vec<String>,
}

impl Default for FakeAsConfig {
    fn default() -> Self {
        Self {
            iss_mode: IssMode::Correct,
            advertise_iss: true,
            pkce_methods: vec!["S256".into()],
            metadata_issuer: None,
            cimd: true,
            token_exchange: false,
            revocation: true,
            access_ttl: 3600,
            rotate_refresh: true,
            refresh_delay_ms: 0,
            scopes_supported: vec!["read".into(), "write".into(), "offline_access".into()],
        }
    }
}

#[derive(Default)]
pub struct FakeLog {
    pub authorize: Vec<HashMap<String, String>>,
    pub token_requests: Vec<HashMap<String, String>>,
    pub token_basic_auth: Vec<Option<String>>,
    pub refresh_count: usize,
    pub exchange_count: usize,
    pub revoked: Vec<(String, String)>,
    pub current_access: String,
    pub current_refresh: String,
    /// Every access token issued (to check none leaks)
    pub issued: Vec<String>,
    codes: HashMap<String, HashMap<String, String>>,
}

#[derive(Clone)]
pub struct FakeAs {
    pub base: String,
    pub issuer: String,
    pub resource: String,
    pub log: Arc<Mutex<FakeLog>>,
    pub cfg: Arc<Mutex<FakeAsConfig>>,
}

fn rand_token(prefix: &str) -> String {
    let mut rng = rand::thread_rng();
    let s: String = (0..40)
        .map(|_| rng.sample(rand::distributions::Alphanumeric) as char)
        .collect();
    format!("{}{}", prefix, s)
}

fn json(status: StatusCode, v: serde_json::Value) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(v.to_string())))
        .unwrap()
}

fn form(body: &[u8]) -> HashMap<String, String> {
    url::form_urlencoded::parse(body).into_owned().collect()
}

pub async fn start(cfg: FakeAsConfig) -> FakeAs {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let fake = FakeAs {
        issuer: format!("{}/as", base),
        resource: format!("{}/mcp", base),
        base,
        log: Arc::new(Mutex::new(FakeLog::default())),
        cfg: Arc::new(Mutex::new(cfg)),
    };
    let f = fake.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let f2 = f.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let f3 = f2.clone();
                    async move { Ok::<_, hyper::Error>(handle(f3, req).await) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    fake
}

async fn handle(f: FakeAs, req: Request<Incoming>) -> Response<Full<Bytes>> {
    let path = req.uri().path().to_string();
    let query: HashMap<String, String> = url::form_urlencoded::parse(req.uri().query().unwrap_or("").as_bytes())
        .into_owned()
        .collect();
    let basic = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let body = req.into_body().collect().await.map(|c| c.to_bytes()).unwrap_or_default();
    let cfg = f.cfg.lock().unwrap().clone();
    match path.as_str() {
        "/mcp" => Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header(
                "www-authenticate",
                format!(
                    "Bearer resource_metadata=\"{}/.well-known/oauth-protected-resource/mcp\", scope=\"read\"",
                    f.base
                ),
            )
            .body(Full::new(Bytes::new()))
            .unwrap(),
        "/.well-known/oauth-protected-resource/mcp" => json(
            StatusCode::OK,
            serde_json::json!({
                "resource": f.resource,
                "authorization_servers": [f.issuer],
                "scopes_supported": ["read", "write"],
            }),
        ),
        "/.well-known/oauth-authorization-server/as" => {
            let mut grants = vec!["authorization_code", "refresh_token"];
            if cfg.token_exchange {
                grants.push("urn:ietf:params:oauth:grant-type:token-exchange");
            }
            let mut m = serde_json::json!({
                "issuer": cfg.metadata_issuer.clone().unwrap_or(f.issuer.clone()),
                "authorization_endpoint": format!("{}/as/authorize", f.base),
                "token_endpoint": format!("{}/as/token", f.base),
                "code_challenge_methods_supported": cfg.pkce_methods,
                "grant_types_supported": grants,
                "response_types_supported": ["code"],
                "scopes_supported": cfg.scopes_supported,
                "authorization_response_iss_parameter_supported": cfg.advertise_iss,
                "client_id_metadata_document_supported": cfg.cimd,
                "token_endpoint_auth_methods_supported": ["none", "client_secret_basic"],
            });
            if cfg.revocation {
                m["revocation_endpoint"] = serde_json::json!(format!("{}/as/revoke", f.base));
            }
            json(StatusCode::OK, m)
        }
        "/as/authorize" => {
            let mut log = f.log.lock().unwrap();
            log.authorize.push(query.clone());
            if query.get("code_challenge_method").map(|s| s.as_str()) != Some("S256") {
                return json(StatusCode::BAD_REQUEST, serde_json::json!({"error": "invalid_request"}));
            }
            let code = rand_token("code-");
            log.codes.insert(code.clone(), query.clone());
            let mut loc = url::Url::parse(&query["redirect_uri"]).unwrap();
            {
                let mut q = loc.query_pairs_mut();
                q.append_pair("code", &code);
                q.append_pair("state", &query["state"]);
                match cfg.iss_mode {
                    IssMode::Correct => {
                        q.append_pair("iss", &f.issuer);
                    }
                    IssMode::Wrong => {
                        q.append_pair("iss", "https://evil.example");
                    }
                    IssMode::Absent => {}
                }
            }
            Response::builder()
                .status(StatusCode::FOUND)
                .header("location", loc.to_string())
                .body(Full::new(Bytes::new()))
                .unwrap()
        }
        "/as/token" => {
            if cfg.refresh_delay_ms > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(cfg.refresh_delay_ms)).await;
            }
            let p = form(&body);
            let mut log = f.log.lock().unwrap();
            log.token_requests.push(p.clone());
            log.token_basic_auth.push(basic);
            match p.get("grant_type").map(|s| s.as_str()) {
                Some("authorization_code") => {
                    let Some(auth) = p.get("code").and_then(|c| log.codes.remove(c)) else {
                        return json(StatusCode::BAD_REQUEST, serde_json::json!({"error": "invalid_grant"}));
                    };
                    let verifier = p.get("code_verifier").cloned().unwrap_or_default();
                    let challenge = B64URL.encode(Sha256::digest(verifier.as_bytes()));
                    if challenge != auth["code_challenge"]
                        || p.get("redirect_uri") != auth.get("redirect_uri")
                        || p.get("resource") != auth.get("resource")
                    {
                        return json(
                            StatusCode::BAD_REQUEST,
                            serde_json::json!({"error": "invalid_grant", "error_description": "PKCE or redirect mismatch"}),
                        );
                    }
                    let at = rand_token("at-");
                    let rt = rand_token("rt-");
                    log.current_access = at.clone();
                    log.current_refresh = rt.clone();
                    log.issued.push(at.clone());
                    log.issued.push(rt.clone());
                    json(
                        StatusCode::OK,
                        serde_json::json!({
                            "access_token": at, "token_type": "Bearer", "expires_in": cfg.access_ttl,
                            "refresh_token": rt, "scope": auth.get("scope").cloned().unwrap_or_default(),
                        }),
                    )
                }
                Some("refresh_token") => {
                    log.refresh_count += 1;
                    if p.get("refresh_token") != Some(&log.current_refresh) {
                        return json(StatusCode::BAD_REQUEST, serde_json::json!({"error": "invalid_grant"}));
                    }
                    let at = rand_token("at-");
                    log.current_access = at.clone();
                    log.issued.push(at.clone());
                    let mut r = serde_json::json!({"access_token": at, "token_type": "Bearer", "expires_in": cfg.access_ttl});
                    if cfg.rotate_refresh {
                        let rt = rand_token("rt-");
                        log.current_refresh = rt.clone();
                        log.issued.push(rt.clone());
                        r["refresh_token"] = serde_json::json!(rt);
                    }
                    json(StatusCode::OK, r)
                }
                Some("urn:ietf:params:oauth:grant-type:token-exchange") => {
                    log.exchange_count += 1;
                    if !cfg.token_exchange || p.get("subject_token") != Some(&log.current_access) {
                        return json(StatusCode::BAD_REQUEST, serde_json::json!({"error": "invalid_grant"}));
                    }
                    let scope = p.get("scope").cloned().unwrap_or_default();
                    let at = rand_token(&format!("narrow-{}-", scope.replace(' ', "_")));
                    log.issued.push(at.clone());
                    json(
                        StatusCode::OK,
                        serde_json::json!({
                            "access_token": at, "token_type": "Bearer", "expires_in": 300, "scope": scope,
                            "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
                        }),
                    )
                }
                _ => json(StatusCode::BAD_REQUEST, serde_json::json!({"error": "unsupported_grant_type"})),
            }
        }
        "/as/revoke" => {
            let p = form(&body);
            f.log.lock().unwrap().revoked.push((
                p.get("token").cloned().unwrap_or_default(),
                p.get("token_type_hint").cloned().unwrap_or_default(),
            ));
            Response::builder().status(StatusCode::OK).body(Full::new(Bytes::new())).unwrap()
        }
        _ => Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    }
}
