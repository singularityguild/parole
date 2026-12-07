//! Shared harness for the proxy feature tests (tripwires, minted secrets, taint): a real
//! `BrokerState` + loopback proxy listener on an ephemeral port, a local recording upstream
//! reached through `dns_overrides`, a temporary Parole home, and curl as the client.
#![allow(dead_code)]

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use parole_core::events::WiretapEvent;
use parole_core::policy::ParolePolicyConfig;
use parole_core::proxy::{serve_proxy_listener, BrokerState};
use parole_core::tls::MitmCertificateAuthority;
use parole_core::touchid::{TouchIdGate, TouchIdMode};
use parole_core::vault::{SecretRecord, VaultStore};
use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tokio::sync::broadcast;

pub fn tmp_home(tag: &str) -> PathBuf {
    let short = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let p = std::env::temp_dir().join(format!("pt-{}-{}", tag, short));
    fs::create_dir_all(&p).unwrap();
    p.canonicalize().unwrap()
}

#[derive(Debug, Clone)]
pub struct Seen {
    pub method: String,
    pub host: String,
    pub path: String,
    pub authorization: String,
    pub security_token: String,
    pub body: String,
}

#[derive(Clone)]
pub struct Route {
    pub status: u16,
    pub content_type: String,
    pub body: Vec<u8>,
    pub content_encoding: Option<String>,
}

pub fn route(content_type: &str, body: &str) -> Route {
    Route {
        status: 200,
        content_type: content_type.into(),
        body: body.as_bytes().to_vec(),
        content_encoding: None,
    }
}

pub type Routes = Arc<Mutex<HashMap<String, Route>>>;

/// Plain-HTTP upstream: answers `routes[path]` (default `200 upstream_ok`) and records requests.
pub async fn recording_upstream(routes: Routes) -> (SocketAddr, Arc<Mutex<Vec<Seen>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen_c = seen.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let seen_i = seen_c.clone();
            let routes_i = routes.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let seen_r = seen_i.clone();
                    let routes_r = routes_i.clone();
                    async move {
                        let h = |n: &str| {
                            req.headers()
                                .get(n)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_string()
                        };
                        let (method, host, path) =
                            (req.method().to_string(), h("host"), req.uri().path().to_string());
                        let (authorization, security_token) =
                            (h("authorization"), h("x-amz-security-token"));
                        let body = req.into_body().collect().await.map(|c| c.to_bytes()).unwrap_or_default();
                        seen_r.lock().unwrap().push(Seen {
                            method,
                            host,
                            path: path.clone(),
                            authorization,
                            security_token,
                            body: String::from_utf8_lossy(&body).to_string(),
                        });
                        let r = routes_r.lock().unwrap().get(&path).cloned();
                        let resp = match r {
                            Some(r) => {
                                let mut b = Response::builder()
                                    .status(StatusCode::from_u16(r.status).unwrap())
                                    .header("content-type", r.content_type);
                                if let Some(enc) = r.content_encoding {
                                    b = b.header("content-encoding", enc);
                                }
                                b.body(Full::new(Bytes::from(r.body))).unwrap()
                            }
                            None => Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from("upstream_ok")))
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

pub struct Harness {
    pub home: PathBuf,
    pub state: Arc<BrokerState>,
    pub port: u16,
    pub secrets: Vec<SecretRecord>,
    pub routes: Routes,
    pub seen: Arc<Mutex<Vec<Seen>>>,
    pub upstream: SocketAddr,
    _shutdown: broadcast::Sender<()>,
}

impl Harness {
    pub fn phantom(&self, name: &str) -> String {
        self.secrets
            .iter()
            .find(|s| s.name == name)
            .unwrap_or_else(|| panic!("no secret {}", name))
            .phantom_token
            .clone()
    }

    pub fn set_route(&self, path: &str, r: Route) {
        self.routes.lock().unwrap().insert(path.into(), r);
    }

    pub fn cleanup(&self) {
        let _ = fs::remove_dir_all(&self.home);
    }
}

/// `secrets`: (name, real value, pinned hosts). `hosts`: names routed to the local upstream.
pub async fn harness(
    tag: &str,
    secrets: &[(&str, &str, &[&str])],
    hosts: &[&str],
    mode: TouchIdMode,
    policy: ParolePolicyConfig,
) -> Harness {
    harness_with_gate(tag, secrets, hosts, move |_| TouchIdGate::new(mode), policy).await
}

/// [`harness`] with an approval gate built for the test's Parole home (enrolled factors live there).
pub async fn harness_with_gate(
    tag: &str,
    secrets: &[(&str, &str, &[&str])],
    hosts: &[&str],
    gate: impl FnOnce(&std::path::Path) -> TouchIdGate,
    policy: ParolePolicyConfig,
) -> Harness {
    std::env::set_var("PAROLE_DISABLE_KEYCHAIN", "1");
    let home = tmp_home(tag);
    let vault = VaultStore::open(&home).unwrap();
    for (name, real, pins) in secrets {
        vault
            .upsert_secret(name, real, Some(pins.iter().map(|s| s.to_string()).collect()), None)
            .unwrap();
    }
    let all = vault.list_secrets().unwrap();
    let ca = MitmCertificateAuthority::load_or_init(&home).unwrap();
    let state = Arc::new(
        BrokerState::new(home.clone(), ca, all.clone(), policy, gate(&home), Vec::new())
            .unwrap(),
    );
    let routes: Routes = Arc::new(Mutex::new(HashMap::new()));
    let (upstream, seen) = recording_upstream(routes.clone()).await;
    for h in hosts {
        state.dns_overrides.write().insert(h.to_string(), upstream);
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (shutdown, rx) = broadcast::channel::<()>(2);
    tokio::spawn(serve_proxy_listener(listener, state.clone(), rx));
    Harness {
        home,
        state,
        port,
        secrets: all,
        routes,
        seen,
        upstream,
        _shutdown: shutdown,
    }
}

/// curl through the proxy: returns (status, body).
pub fn curl(port: u16, method: &str, url: &str, headers: &[String], data: Option<&str>) -> (u16, String) {
    let mut c = std::process::Command::new("curl");
    c.args([
        "-s",
        "-o",
        "-",
        "-w",
        "\n%{http_code}",
        "-x",
        &format!("http://127.0.0.1:{}", port),
        "-X",
        method,
    ]);
    for h in headers {
        c.args(["-H", h]);
    }
    if let Some(d) = data {
        c.args(["--data-binary", d]);
    }
    c.arg(url);
    let out = c.output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let (body, code) = text.rsplit_once('\n').unwrap_or(("", "0"));
    (code.trim().parse().unwrap_or(0), body.to_string())
}

pub fn bearer(token: &str) -> Vec<String> {
    vec![format!("Authorization: Bearer {}", token)]
}

pub fn drain(rx: &mut broadcast::Receiver<WiretapEvent>) -> Vec<WiretapEvent> {
    let mut v = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        v.push(ev);
    }
    v
}

/// A webhook receiver: records every POST body.
pub async fn webhook_sink() -> (String, Arc<Mutex<Vec<String>>>) {
    let routes: Routes = Arc::new(Mutex::new(HashMap::new()));
    let (addr, seen) = recording_upstream(routes).await;
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let b = bodies.clone();
    tokio::spawn(async move {
        loop {
            {
                let s = seen.lock().unwrap();
                let mut out = b.lock().unwrap();
                while out.len() < s.len() {
                    let i = out.len();
                    out.push(s[i].body.clone());
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    });
    (format!("http://{}/hook", addr), bodies)
}

/// Waits up to 5 s for `f` to hold.
pub async fn eventually(mut f: impl FnMut() -> bool) -> bool {
    for _ in 0..250 {
        if f() {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    f()
}
