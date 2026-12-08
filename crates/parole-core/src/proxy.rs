use crate::agents::{
    is_forbidden_remote_host, is_forbidden_remote_ip, AgentIdentity, AgentRegistry, AuthOutcome,
};
use crate::alerts::{notify_macos, payload_for, post_webhook, AlertDeduper, WebhookClient};
use crate::audit::AuditLedger;
use crate::events::{EventVerdict, WiretapEvent};
use crate::policy::{
    evaluate_egress_policy, evaluate_l7_policy, LeaseManager, MutationRateTracker,
    OutboundSecretMode, ParolePolicyConfig, PolicyVerdict,
};
use crate::pq::{probe_host_with, probe_roots, PqHostCache, ProbeChange};
use crate::pqc::{parole_tls_provider, KxPreference};
use crate::signer::{
    inspect_and_inject_request_with, scrub_response, scrub_text_slice, CredentialTransform,
};
use crate::minted::{find_minted, replace_value, AwsRole};
use crate::policy::ResponsePolicy;
use crate::taint::{classify_read, classify_risky, TaintTracker};
use crate::tls::MitmCertificateAuthority;
use crate::touchid::{ScopedApproval, TouchIdGate, TouchIdMode};
use crate::vault::{SecretRecord, VaultStore};
use anyhow::{Context, Result};
use bytes::Bytes;
use chrono::Utc;
use futures_util::stream;
use http::{Method, Request, Response, StatusCode, Uri};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::client::legacy::{connect::HttpConnector, Client};
use hyper_util::rt::{TokioExecutor, TokioIo};
use parking_lot::RwLock;
use rustls::pki_types::CertificateDer;
use rustls::RootCertStore;
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, error, warn};

/// Maximum buffered HTTP request body inspected in-memory (32 MiB DoS protection).
pub const MAX_REQUEST_BODY_BYTES: usize = 32 * 1024 * 1024;

type ProxyBody = BoxBody<Bytes, Infallible>;
type UpstreamReqBody = Full<Bytes>;
type UpstreamClient = Client<hyper_rustls::HttpsConnector<HttpConnector>, UpstreamReqBody>;

fn full_body(bytes: Bytes) -> ProxyBody {
    Full::new(bytes).boxed()
}

pub struct BrokerState {
    pub parole_home: PathBuf,
    pub ca: MitmCertificateAuthority,
    pub secrets: RwLock<Vec<SecretRecord>>,
    pub policy: RwLock<ParolePolicyConfig>,
    pub leases: LeaseManager,
    pub mutation_rate: MutationRateTracker,
    /// `[[limits]]` counts (rate limits and spending caps), persisted in the vault directory.
    pub limits: crate::limits::LimitTracker,
    pub touchid: TouchIdGate,
    pub audit: AuditLedger,
    pub event_tx: broadcast::Sender<WiretapEvent>,
    pub upstream_client: UpstreamClient,
    /// Optional host -> SocketAddr overrides for local testing & `parole demo`
    pub dns_overrides: RwLock<BTreeMap<String, SocketAddr>>,
    /// Key exchange each upstream host negotiates (see `pq.rs`)
    pub pq_hosts: PqHostCache,
    pq_probe_roots: Arc<RootCertStore>,
    /// Upstream key-exchange order, fixed at startup from `[tls] prefer_cnsa`
    pub kx_preference: KxPreference,
    /// Remote agents allowed on authenticated remote listeners (`agents.rs`)
    pub agents: AgentRegistry,
    /// OAuth refresh locks, token-exchange cache and AS client (`oauth.rs`)
    pub oauth: crate::oauth::OAuthBroker,
    /// Rate limiting for tripwire notifications and webhooks
    pub alerts: AlertDeduper,
    /// Which clients have read untrusted content (`taint.rs`)
    pub taint: TaintTracker,
    /// Serialises vault writes for minted credentials and caps how many are vaulted per hour
    mint_log: parking_lot::Mutex<std::collections::VecDeque<Instant>>,
}

/// At most this many minted credentials are vaulted per hour; beyond it they are redacted
/// (the agent still never sees them).
pub const MAX_MINTED_PER_HOUR: usize = 200;
/// At most this many minted credentials are vaulted from one response.
pub const MAX_MINTED_PER_RESPONSE: usize = 16;

struct UpstreamWebhook(UpstreamClient);

impl WebhookClient for UpstreamWebhook {
    fn send(
        &self,
        req: Request<Full<Bytes>>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<u16, String>> + Send>> {
        let c = self.0.clone();
        Box::pin(async move {
            c.request(req)
                .await
                .map(|r| r.status().as_u16())
                .map_err(|e| e.to_string())
        })
    }
}

/// Hosts a secret may be sent to: its pins plus `host_overrides` for its name or provider.
fn effective_hosts(rec: &SecretRecord, overrides: &BTreeMap<String, Vec<String>>) -> Vec<String> {
    let mut h = rec.allowed_hosts.clone();
    if let Some(x) = overrides.get(&rec.name) {
        h.extend(x.iter().cloned());
    }
    if let Some(x) = overrides.get(rec.provider.as_str()) {
        h.extend(x.iter().cloned());
    }
    h
}

/// Is `host` pinned to any vaulted secret?
pub fn is_pinned_host(
    host: &str,
    secrets: &[SecretRecord],
    overrides: &BTreeMap<String, Vec<String>>,
) -> bool {
    let clean = host.split(':').next().unwrap_or(host);
    secrets.iter().any(|s| {
        effective_hosts(s, overrides)
            .iter()
            .any(|p| crate::vault::host_matches_pattern(clean, p))
    })
}

/// Decompressed UTF-8 text of a response body (gzip/deflate/identity), or `None` when it is
/// not text, cannot be decoded, or exceeds `cap` bytes. The flag says it was compressed.
fn decoded_text(headers: &http::HeaderMap, body: &Bytes, cap: usize) -> Option<(String, bool)> {
    use std::io::Read;
    let enc = headers
        .get(http::header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let take = cap as u64 + 1;
    let raw: Vec<u8> = match enc.as_str() {
        "" | "identity" => {
            if body.len() > cap {
                return None;
            }
            return std::str::from_utf8(body).ok().map(|s| (s.to_string(), false));
        }
        "gzip" | "x-gzip" => {
            let mut out = Vec::new();
            flate2::read::GzDecoder::new(&body[..])
                .take(take)
                .read_to_end(&mut out)
                .ok()?;
            out
        }
        "deflate" => {
            let mut out = Vec::new();
            flate2::read::DeflateDecoder::new(&body[..])
                .take(take)
                .read_to_end(&mut out)
                .ok()?;
            out
        }
        _ => return None,
    };
    if raw.len() > cap {
        return None;
    }
    String::from_utf8(raw).ok().map(|s| (s, true))
}

/// Replaces a response body with `text`, dropping any content encoding.
fn set_text_body(headers: &mut http::HeaderMap, body: &mut Bytes, text: String, was_compressed: bool) {
    *body = Bytes::from(text);
    if was_compressed {
        headers.remove(http::header::CONTENT_ENCODING);
        headers.remove(http::header::TRANSFER_ENCODING);
    }
    if was_compressed || headers.contains_key(http::header::CONTENT_LENGTH) {
        if let Ok(cl) = http::HeaderValue::from_str(&body.len().to_string()) {
            headers.insert(http::header::CONTENT_LENGTH, cl);
        }
    }
}

impl BrokerState {
    pub fn new(
        parole_home: PathBuf,
        ca: MitmCertificateAuthority,
        secrets: Vec<SecretRecord>,
        policy: ParolePolicyConfig,
        touchid: TouchIdGate,
        extra_upstream_roots: Vec<CertificateDer<'static>>,
    ) -> Result<Self> {
        let mut probe_extra = extra_upstream_roots.clone();
        probe_extra.push(ca.ca_cert_der());
        let pq_probe_roots = probe_roots(&probe_extra);
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for cert in extra_upstream_roots {
            root_store
                .add(cert)
                .context("failed to add custom root cert to upstream client")?;
        }

        // Post-quantum hybrid TLS 1.3: `TLS13_AES_256_GCM_SHA384` with `X25519MLKEM768` and
        // `SecP384r1MLKEM1024` (order from `[tls] prefer_cnsa`), classical ECDHE as fallback.
        let kx_preference = policy.tls.kx_preference();
        let tls_cfg = rustls::ClientConfig::builder_with_provider(parole_tls_provider(kx_preference))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(root_store)
            .with_no_client_auth();

        let https = HttpsConnectorBuilder::new()
            .with_tls_config(tls_cfg)
            .https_or_http()
            .enable_http1()
            .enable_http2()
            .build();

        let upstream_client = Client::builder(TokioExecutor::new()).build(https);
        let audit = AuditLedger::open(&parole_home)?;
        let limits = crate::limits::LimitTracker::open(&parole_home);
        let agents = AgentRegistry::load(&parole_home);
        let (event_tx, _) = broadcast::channel(1024);

        Ok(Self {
            parole_home,
            ca,
            secrets: RwLock::new(secrets),
            policy: RwLock::new(policy),
            leases: LeaseManager::new(),
            mutation_rate: MutationRateTracker::new(),
            limits,
            touchid,
            audit,
            event_tx,
            upstream_client,
            dns_overrides: RwLock::new(BTreeMap::new()),
            pq_hosts: PqHostCache::new(),
            pq_probe_roots,
            kx_preference,
            agents,
            oauth: crate::oauth::OAuthBroker::new()?,
            alerts: AlertDeduper::default(),
            taint: TaintTracker::new(),
            mint_log: parking_lot::Mutex::new(std::collections::VecDeque::new()),
        })
    }

    /// Sends tripwire alerts (macOS notification, `[alerts] webhook_url`) for `ev`. Alerts for
    /// the same host, secrets and path go out at most once a minute; test alerts always do.
    /// Returns `(webhook url used, notification shown)`.
    pub fn dispatch_tripwire(&self, ev: &WiretapEvent, test: bool) -> (Option<String>, bool) {
        let alerts = self.policy.read().alerts.clone();
        let key = format!("{}|{}|{}", ev.host, ev.secrets_used.join(","), ev.path);
        if !test && !self.alerts.should_send(&key) {
            return (None, false);
        }
        let secrets = self.secrets.read().clone();
        let payload = payload_for(ev, &secrets, test);
        let notified = alerts.notify
            && self.touchid.mode() == TouchIdMode::Native
            && std::env::var_os("PAROLE_DISABLE_NOTIFICATIONS").is_none()
            && notify_macos(
                if test { "Parole tripwire (test)" } else { "Parole tripwire" },
                &payload.reason,
            );
        let webhook = alerts.webhook_url.filter(|u| {
            post_webhook(UpstreamWebhook(self.upstream_client.clone()), u, &payload)
        });
        (webhook, notified)
    }

    /// `parole tripwire test`: a harmless TRIPWIRE event that goes through the real alert path.
    pub fn fire_test_tripwire(&self) -> (Option<String>, bool) {
        let ev = WiretapEvent {
            timestamp: Utc::now(),
            verdict: EventVerdict::Tripwire,
            method: "TEST".into(),
            host: "parole.test".into(),
            path: "/tripwire".into(),
            status_code: 0,
            latency_ms: 0,
            secrets_used: Vec::new(),
            sigv4_signed: false,
            response_scrubbed: false,
            reason: "TEST: `parole tripwire test` fired a harmless test alert. No key leaked."
                .into(),
            lease_id: None,
            upstream_kx: None,
            agent: None,
        };
        if let Err(e) = self.audit.append(&ev) {
            warn!("failed to append audit entry: {}", e);
        }
        let _ = self.event_tx.send(ev.clone());
        self.dispatch_tripwire(&ev, true)
    }

    /// Records that `client` read a response; taints it if the content was untrusted.
    #[allow(clippy::too_many_arguments)]
    fn note_read(
        &self,
        client: &Option<String>,
        policy: &ParolePolicyConfig,
        method: &str,
        host: &str,
        path_and_query: &str,
        status: u16,
        content_type: &str,
        pinned: bool,
    ) {
        let Some(what) = classify_read(
            &policy.taint,
            method,
            host,
            path_and_query,
            status,
            content_type,
            pinned,
        ) else {
            return;
        };
        let path = path_only(path_and_query);
        let clean = host.split(':').next().unwrap_or(host).to_string();
        if let Some(t) = self.taint.mark(client, &clean, &path, &what) {
            self.emit(WiretapEvent {
                timestamp: Utc::now(),
                verdict: EventVerdict::Tainted,
                method: method.to_string(),
                host: clean,
                path,
                status_code: status,
                latency_ms: 0,
                secrets_used: Vec::new(),
                sigv4_signed: false,
                response_scrubbed: false,
                reason: format!(
                    "Session tainted {}: risky calls now need Touch ID until the session ends or `parole taint clear`",
                    t.describe()
                ),
                lease_id: None,
                upstream_kx: None,
                agent: client.clone(),
            });
        }
    }

    /// Phantoms of secrets not pinned to `host` showing up in its response: the fake key is
    /// out in the world (a committed `.env`, a paste, a public issue). Emits a TRIPWIRE per
    /// secret; the response itself is passed on (a phantom is worthless).
    #[allow(clippy::too_many_arguments)]
    fn check_response_tripwires(
        &self,
        client: &Option<String>,
        overrides: &BTreeMap<String, Vec<String>>,
        secrets: &[SecretRecord],
        method: &str,
        host: &str,
        path_and_query: &str,
        status: u16,
        text: &str,
    ) {
        let clean = host.split(':').next().unwrap_or(host);
        for rec in secrets {
            if effective_hosts(rec, overrides)
                .iter()
                .any(|p| crate::vault::host_matches_pattern(clean, p))
            {
                continue;
            }
            let sigs = crate::signer::generate_evasion_signatures(&rec.phantom_token);
            if let Some((enc, _)) = sigs
                .iter()
                .find(|(_, sig)| !sig.is_empty() && text.contains(sig.as_str()))
            {
                self.emit(WiretapEvent {
                    timestamp: Utc::now(),
                    verdict: EventVerdict::Tripwire,
                    method: method.to_string(),
                    host: clean.to_string(),
                    path: path_only(path_and_query),
                    status_code: status,
                    latency_ms: 0,
                    secrets_used: vec![rec.name.clone()],
                    sigv4_signed: false,
                    response_scrubbed: false,
                    reason: format!(
                        "Tripwire: the phantom of '{}' ({}) appeared in a response from '{}', which it is not pinned to. The fake key (and the file that held it) has probably leaked publicly; rotate the real key",
                        rec.name, enc, clean
                    ),
                    lease_id: None,
                    upstream_kx: None,
                    agent: client.clone(),
                });
            }
        }
    }

    /// Vaults credentials minted in a response from a pinned host and swaps phantoms in.
    /// Returns the names vaulted. Fails closed: a credential that cannot be vaulted is redacted.
    #[allow(clippy::too_many_arguments)]
    fn vault_minted(
        &self,
        client: &Option<String>,
        cfg: &ResponsePolicy,
        method: &str,
        host: &str,
        path_and_query: &str,
        status: u16,
        inherit_hosts: Vec<String>,
        headers: &mut http::HeaderMap,
        body: &mut Bytes,
    ) -> Vec<String> {
        if !cfg.vault_minted_secrets || body.is_empty() {
            return Vec::new();
        }
        let Some((mut text, compressed)) = decoded_text(headers, body, cfg.max_scan_bytes) else {
            return Vec::new();
        };
        let ct = headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let clean = host.split(':').next().unwrap_or(host).to_ascii_lowercase();
        let mut cands = find_minted(&text, &ct, &clean);
        if cands.is_empty() {
            return Vec::new();
        }
        // Secret keys first so their access key ids can be paired with them.
        cands.sort_by_key(|c| match c.aws {
            Some(AwsRole::SecretAccessKey) => 0,
            Some(AwsRole::AccessKeyId) => 2,
            _ => 1,
        });
        let hosts = if inherit_hosts.is_empty() {
            vec![clean.clone()]
        } else {
            inherit_hosts
        };

        let mut log = self.mint_log.lock();
        while log
            .front()
            .map(|t| t.elapsed() > std::time::Duration::from_secs(3600))
            .unwrap_or(false)
        {
            log.pop_front();
        }
        let mut vault: Option<Result<VaultStore>> = None;
        let mut names: Vec<String> = Vec::new();
        let mut aws_secret_name: Option<String> = None;
        let short = uuid::Uuid::new_v4().simple().to_string()[..8].to_string();
        for (i, cand) in cands.iter().enumerate() {
            let existing = self
                .secrets
                .read()
                .iter()
                .find(|s| s.real_value == cand.value)
                .map(|s| (s.name.clone(), s.phantom_token.clone()));
            let (name, replacement, note) = if let Some((n, ph)) = existing {
                (n, ph, "already vaulted")
            } else if i >= MAX_MINTED_PER_RESPONSE || log.len() >= MAX_MINTED_PER_HOUR {
                (
                    String::new(),
                    "[REDACTED_BY_PAROLE]".to_string(),
                    "redacted (mint cap reached)",
                )
            } else {
                let base = format!("{}_MINTED_{}", cand.base_name, short);
                let name = if names.contains(&base) {
                    format!("{}_{}", base, i)
                } else {
                    base
                };
                let paired = match cand.aws {
                    Some(AwsRole::AccessKeyId) => aws_secret_name.clone(),
                    _ => None,
                };
                if vault.is_none() {
                    vault = Some(VaultStore::open(&self.parole_home));
                }
                let stored = match vault.as_ref() {
                    Some(Ok(v)) => v.upsert_secret(&name, &cand.value, Some(hosts.clone()), paired),
                    Some(Err(e)) => Err(anyhow::anyhow!("{}", e)),
                    None => Err(anyhow::anyhow!("vault unavailable")),
                };
                match stored {
                    Ok(rec) => {
                        log.push_back(Instant::now());
                        if cand.aws == Some(AwsRole::SecretAccessKey) {
                            aws_secret_name = Some(rec.name.clone());
                        }
                        let ph = rec.phantom_token.clone();
                        self.secrets.write().push(rec);
                        (name, ph, "vaulted")
                    }
                    Err(e) => {
                        warn!("could not vault minted credential: {}", e);
                        (
                            String::new(),
                            "[REDACTED_BY_PAROLE]".to_string(),
                            "redacted (vault write failed)",
                        )
                    }
                }
            };
            text = replace_value(&text, &cand.value, &replacement);
            let label = if name.is_empty() {
                cand.base_name.clone()
            } else {
                name.clone()
            };
            self.emit(WiretapEvent {
                timestamp: Utc::now(),
                verdict: EventVerdict::SecretMinted,
                method: method.to_string(),
                host: clean.clone(),
                path: path_only(path_and_query),
                status_code: status,
                latency_ms: 0,
                secrets_used: if name.is_empty() { Vec::new() } else { vec![name.clone()] },
                sigv4_signed: false,
                response_scrubbed: true,
                reason: format!(
                    "Newly minted credential ({}) {} as {}, pinned to {:?}; the agent got a phantom",
                    cand.matched, note, label, hosts
                ),
                lease_id: None,
                upstream_kx: None,
                agent: client.clone(),
            });
            if !name.is_empty() && !names.contains(&name) {
                names.push(name);
            }
        }
        drop(log);
        set_text_body(headers, body, text, compressed);
        names
    }

    /// Key-exchange group for `host`, probing it if unknown or stale. The first request to a
    /// host waits for the probe; later refreshes run in the background. A host that stops
    /// negotiating post-quantum key exchange raises a `PqDowngrade` event.
    pub async fn upstream_kx_for(
        self: &Arc<Self>,
        host: &str,
        addr: Option<SocketAddr>,
    ) -> Option<String> {
        let known = self.pq_hosts.get(host);
        if self.pq_hosts.claim_probe(host) {
            let state = self.clone();
            let host_owned = host.to_string();
            let roots = self.pq_probe_roots.clone();
            let pref = self.kx_preference;
            let task = async move {
                let probe = probe_host_with(&host_owned, addr, roots, pref).await;
                if let ProbeChange::Downgraded { from, to } = state.pq_hosts.record(probe) {
                    state.emit(WiretapEvent {
                        timestamp: Utc::now(),
                        verdict: EventVerdict::PqDowngrade,
                        method: "TLS".into(),
                        host: host_owned.clone(),
                        path: String::new(),
                        status_code: 0,
                        latency_ms: 0,
                        secrets_used: Vec::new(),
                        sigv4_signed: false,
                        response_scrubbed: false,
                        reason: format!(
                            "{} used to negotiate post-quantum key exchange ({}) and now negotiates {}",
                            host_owned, from, to
                        ),
                        lease_id: None,
                        upstream_kx: Some(to),
                        agent: None,
                    });
                }
            };
            if known.is_none() {
                task.await;
            } else {
                tokio::spawn(task);
            }
        }
        self.pq_hosts
            .get(host)
            .or(known)
            .and_then(|p| p.group)
    }

    pub fn reload_from_disk(&self, project_config: Option<&std::path::Path>) -> Result<usize> {
        let vault = VaultStore::open(&self.parole_home)?;
        let loaded = vault.list_secrets()?;
        let count = loaded.len();
        *self.secrets.write() = loaded;
        *self.policy.write() = ParolePolicyConfig::load_merged(&self.parole_home, project_config);
        self.agents.reload();
        Ok(count)
    }

    /// Broadcasts an event to live wiretap subscribers AND appends a `SHA-384` + `ML-DSA-87`
    /// post-quantum signed entry to `audit.jsonl`.
    pub fn emit(&self, ev: WiretapEvent) {
        if let Err(e) = self.audit.append(&ev) {
            warn!("failed to append ML-DSA-87 audit entry: {}", e);
        }
        if ev.verdict == EventVerdict::Tripwire {
            let test = ev.method == "TEST";
            self.dispatch_tripwire(&ev, test);
        }
        let _ = self.event_tx.send(ev);
    }
}

/// Who is on the other end of a proxy connection.
#[derive(Clone)]
struct ClientCtx {
    /// Port of the listener the request arrived on (self-loop protection)
    local_port: u16,
    /// Address of a remote listener (self-loop protection for non-loopback binds)
    local_ip: Option<IpAddr>,
    /// Authenticated remote agent; `None` on the loopback listener
    agent: Option<Arc<AgentIdentity>>,
}

impl ClientCtx {
    fn agent_name(&self) -> Option<String> {
        self.agent.as_ref().map(|a| a.name.clone())
    }
}

/// The local (loopback) listener: no client authentication, exactly as before remote agents.
pub async fn serve_proxy_listener(
    listener: TcpListener,
    state: Arc<BrokerState>,
    shutdown_rx: broadcast::Receiver<()>,
) -> Result<()> {
    serve_listener(listener, state, shutdown_rx, false).await
}

/// An authenticated listener for remote agents (containers, VMs, other machines). Every
/// CONNECT and plain-HTTP request must carry `Proxy-Authorization: Basic
/// base64(<agent>:<token>)` for an agent in `vault/agent_tokens.json`; anything else gets
/// `407`. Refuses to start when no agent exists.
pub async fn serve_remote_proxy_listener(
    listener: TcpListener,
    state: Arc<BrokerState>,
    shutdown_rx: broadcast::Receiver<()>,
) -> Result<()> {
    if state.agents.is_empty() {
        anyhow::bail!(
            "refusing to start a remote listener without agent tokens; create one with `parole agents add <name>`"
        );
    }
    serve_listener(listener, state, shutdown_rx, true).await
}

fn proxy_auth_required() -> Response<ProxyBody> {
    let mut resp = json_error_response(
        StatusCode::PROXY_AUTHENTICATION_REQUIRED,
        "parole_proxy_auth_required",
        "This Parole listener requires Proxy-Authorization: Basic <agent>:<token> (see `parole agents env`)",
    );
    resp.headers_mut().insert(
        http::header::PROXY_AUTHENTICATE,
        http::HeaderValue::from_static("Basic realm=\"parole\""),
    );
    resp
}

async fn serve_listener(
    listener: TcpListener,
    state: Arc<BrokerState>,
    mut shutdown_rx: broadcast::Receiver<()>,
    remote: bool,
) -> Result<()> {
    let local = listener.local_addr().ok();
    let local_port = local.map(|a| a.port()).unwrap_or(0);
    let local_ip = if remote { local.map(|a| a.ip()) } else { None };
    loop {
        tokio::select! {
            _ = shutdown_rx.recv() => {
                break;
            }
            accept_res = listener.accept() => {
                let (stream, peer) = match accept_res {
                    Ok(v) => v,
                    Err(e) => {
                        warn!("proxy accept error: {}", e);
                        continue;
                    }
                };
                let st = state.clone();
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let st_inner = st.clone();
                        async move {
                            let mut ctx = ClientCtx { local_port, local_ip, agent: None };
                            if remote {
                                let auth = req.headers().get(http::header::PROXY_AUTHORIZATION);
                                match st_inner.agents.authenticate(auth, peer.ip()) {
                                    AuthOutcome::Authenticated(id) => ctx.agent = Some(id),
                                    AuthOutcome::RateLimited => {
                                        return Ok(json_error_response(
                                            StatusCode::TOO_MANY_REQUESTS,
                                            "parole_auth_rate_limited",
                                            "Too many failed proxy authentications from this address; try again later",
                                        ));
                                    }
                                    AuthOutcome::Invalid => {
                                        warn!(
                                            "remote proxy: rejected invalid agent credentials from {}",
                                            peer.ip()
                                        );
                                        return Ok(proxy_auth_required());
                                    }
                                    AuthOutcome::Missing => return Ok(proxy_auth_required()),
                                }
                            }
                            handle_outer_proxy_request(req, st_inner, ctx).await
                        }
                    });
                    if let Err(err) = hyper::server::conn::http1::Builder::new()
                        .preserve_header_case(true)
                        .title_case_headers(true)
                        .serve_connection(io, svc)
                        .with_upgrades()
                        .await
                    {
                        debug!("outer proxy connection closed: {}", err);
                    }
                });
            }
        }
    }
    Ok(())
}

fn targets_own_listener(authority: &str, ctx: &ClientCtx) -> bool {
    let local_port = ctx.local_port;
    if local_port == 0 {
        return false;
    }
    let lower = authority.trim().to_ascii_lowercase();
    let expected_suffix = format!(":{}", local_port);
    if let Some(host_part) = lower.strip_suffix(&expected_suffix) {
        matches!(host_part, "127.0.0.1" | "localhost" | "[::1]" | "::1" | "0.0.0.0")
            || ctx
                .local_ip
                .map(|ip| host_part.trim_start_matches('[').trim_end_matches(']') == ip.to_string())
                .unwrap_or(false)
    } else {
        false
    }
}

/// Host part of `host[:port]` / `[v6]:port`.
fn authority_host(authority: &str) -> &str {
    let a = authority.trim();
    if let Some(rest) = a.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest);
    }
    match a.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') && p.chars().all(|c| c.is_ascii_digit()) => h,
        _ => a,
    }
}

async fn handle_outer_proxy_request(
    req: Request<Incoming>,
    state: Arc<BrokerState>,
    ctx: ClientCtx,
) -> Result<Response<ProxyBody>, hyper::Error> {
    if req.method() == Method::CONNECT {
        let authority = req
            .uri()
            .authority()
            .map(|a| a.as_str().to_string())
            .unwrap_or_default();

        if authority.is_empty() {
            return Ok(json_error_response(
                StatusCode::BAD_REQUEST,
                "parole_bad_connect",
                "CONNECT request missing host:port authority",
            ));
        }

        if targets_own_listener(&authority, &ctx) {
            return Ok(json_error_response(
                StatusCode::BAD_REQUEST,
                "parole_self_loop_blocked",
                "Refusing CONNECT tunnel to paroled's own listener port",
            ));
        }

        if ctx.agent.is_some() && is_forbidden_remote_host(authority_host(&authority)) {
            return Ok(remote_destination_denied(&state, &ctx, "CONNECT", &authority));
        }

        tokio::spawn(async move {
            match hyper::upgrade::on(req).await {
                Ok(upgraded) => {
                    if let Err(e) = serve_mitm_tunnel(upgraded, authority, state, ctx).await {
                        debug!("MITM tunnel finished: {}", e);
                    }
                }
                Err(e) => warn!("CONNECT upgrade failed: {}", e),
            }
        });

        return Ok(Response::builder()
            .status(StatusCode::OK)
            .body(full_body(Bytes::new()))
            .unwrap());
    }

    let is_origin_form = req.uri().scheme().is_none() && req.uri().authority().is_none();
    let scheme = req.uri().scheme_str().unwrap_or("http").to_string();
    let authority = req
        .uri()
        .authority()
        .map(|a| a.as_str().to_string())
        .or_else(|| {
            req.headers()
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string())
        })
        .unwrap_or_default();

    // RFC 9110 §7.1: HTTP/1.1 forward-proxy requests MUST use absolute-form (`GET http://host/path`)
    // or `CONNECT`. Rejecting origin-form (`GET /path`) also blocks browser DNS-rebinding attacks
    // against `127.0.0.1:<proxy_port>` and prevents recursive self-proxying.
    if is_origin_form || authority.is_empty() || targets_own_listener(&authority, &ctx) {
        if req.method() == Method::GET && req.uri().path() == "/health" {
            let body = Bytes::from_static(br#"{"status":"ok","service":"paroled"}"#);
            return Ok(Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(full_body(body))
                .unwrap());
        }
        return Ok(json_error_response(
            StatusCode::BAD_REQUEST,
            "parole_direct_request_not_proxy",
            "paroled is an HTTP/HTTPS forward proxy; set HTTP_PROXY/HTTPS_PROXY rather than calling its port directly",
        ));
    }

    Ok(process_l7_request(req, &scheme, &authority, state, ctx).await)
}

/// Remote agents never reach the host's loopback, link-local or unspecified addresses
/// through the proxy (the local listener on loopback is unauthenticated).
fn remote_destination_denied(
    state: &Arc<BrokerState>,
    ctx: &ClientCtx,
    method: &str,
    host: &str,
) -> Response<ProxyBody> {
    let reason = format!(
        "Remote agent '{}' may not reach loopback, link-local or unspecified address '{}' through Parole",
        ctx.agent_name().unwrap_or_default(),
        host
    );
    state.emit(WiretapEvent {
        timestamp: Utc::now(),
        verdict: EventVerdict::BlockedPolicy,
        method: method.to_string(),
        host: host.to_string(),
        path: String::new(),
        status_code: 403,
        latency_ms: 0,
        secrets_used: Vec::new(),
        sigv4_signed: false,
        response_scrubbed: false,
        reason: reason.clone(),
        lease_id: None,
        upstream_kx: None,
        agent: ctx.agent_name(),
    });
    json_error_response(StatusCode::FORBIDDEN, "parole_remote_destination_denied", &reason)
}

/// Resolves `host` and reports whether any address is forbidden for remote agents. Hosts
/// with a configured DNS override (tests, `parole demo`) are trusted as configured.
async fn remote_host_resolves_forbidden(state: &Arc<BrokerState>, host: &str, port: u16) -> bool {
    let clean = authority_host(host).to_ascii_lowercase();
    if is_forbidden_remote_host(&clean) {
        return true;
    }
    if state.dns_overrides.read().contains_key(&clean) {
        return false;
    }
    if clean.parse::<IpAddr>().is_ok() {
        return false;
    }
    let resolved = tokio::net::lookup_host(format!("{}:{}", clean, port)).await;
    match resolved {
        Ok(mut addrs) => addrs.any(|a| is_forbidden_remote_ip(a.ip())),
        // Unresolvable: the upstream request fails on its own.
        Err(_) => false,
    }
}


async fn serve_mitm_tunnel(
    upgraded: hyper::upgrade::Upgraded,
    authority: String,
    state: Arc<BrokerState>,
    ctx: ClientCtx,
) -> Result<()> {
    let host_only = authority.split(':').next().unwrap_or(&authority);
    let server_cfg = state.ca.server_config_for_host(host_only)?;
    let acceptor = TlsAcceptor::from(server_cfg);

    let tls_stream = acceptor
        .accept(TokioIo::new(upgraded))
        .await
        .with_context(|| format!("TLS handshake with local client failed for {}", authority))?;

    let io = TokioIo::new(tls_stream);
    let auth_clone = authority.clone();
    let svc = service_fn(move |req: Request<Incoming>| {
        let st = state.clone();
        let auth = auth_clone.clone();
        let c = ctx.clone();
        async move { Ok::<_, hyper::Error>(process_l7_request(req, "https", &auth, st, c).await) }
    });

    hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
        .serve_connection_with_upgrades(io, svc)
        .await
        .map_err(|e| anyhow::anyhow!("inner HTTPS connection error: {}", e))?;

    Ok(())
}

async fn process_l7_request(
    mut req: Request<Incoming>,
    scheme: &str,
    tunnel_authority: &str,
    state: Arc<BrokerState>,
    ctx: ClientCtx,
) -> Response<ProxyBody> {
    let started = Instant::now();
    let agent_name = ctx.agent_name();
    let method = req.method().as_str().to_string();
    let host = if !tunnel_authority.is_empty() {
        tunnel_authority.to_string()
    } else {
        req.headers()
            .get(http::header::HOST)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("unknown")
            .to_string()
    };

    let mut path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());

    if authority_host(&host).eq_ignore_ascii_case(crate::touchid::APPROVALS_HOST) {
        return approvals_endpoint(&method, &path_and_query, &state, &ctx).await;
    }

    let is_websocket_upgrade = req
        .headers()
        .get(http::header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false);

    // Extract client upgrade handle BEFORE consuming body if WebSocket
    let client_upgrade = if is_websocket_upgrade {
        Some(hyper::upgrade::on(&mut req))
    } else {
        None
    };

    let mut headers = req.headers().clone();
    headers.remove("proxy-connection");
    headers.remove(http::header::PROXY_AUTHORIZATION);

    let mut body = if is_websocket_upgrade {
        Bytes::new()
    } else {
        let limited = Limited::new(req.into_body(), MAX_REQUEST_BODY_BYTES);
        match limited.collect().await {
            Ok(c) => c.to_bytes(),
            Err(e) => {
                let msg = format!("{}", e);
                if msg.contains("length limit exceeded") {
                    return json_error_response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "parole_payload_too_large",
                        "Request body exceeds 32 MiB inspection limit",
                    );
                }
                return json_error_response(
                    StatusCode::BAD_GATEWAY,
                    "parole_body_read_error",
                    &format!("failed to read request body: {}", e),
                );
            }
        }
    };

    // Every vaulted secret is still scrubbed from responses; a remote agent can only have
    // its permitted subset injected.
    let mut all_secrets = state.secrets.read().clone();
    let mut policy_snapshot = state.policy.read().clone();
    let (mut secrets_snapshot, denied_secrets): (Vec<SecretRecord>, Vec<SecretRecord>) =
        match &ctx.agent {
            Some(agent) => all_secrets
                .iter()
                .cloned()
                .partition(|s| agent.permits_secret(&s.name)),
            None => (all_secrets.clone(), Vec::new()),
        };

    if let Some(agent) = &ctx.agent {
        // A per-agent egress mode can only tighten the global one.
        if let Some(m) = agent.egress_mode {
            if crate::policy::egress_rank(m) > crate::policy::egress_rank(policy_snapshot.egress.mode)
            {
                policy_snapshot.egress.mode = m;
            }
        }

        let default_port = if scheme == "https" { 443 } else { 80 };
        let port = host
            .rsplit_once(':')
            .and_then(|(_, p)| p.parse::<u16>().ok())
            .unwrap_or(default_port);
        if remote_host_resolves_forbidden(&state, &host, port).await {
            return remote_destination_denied(&state, &ctx, &method, &host);
        }

        // Detect phantoms of secrets this agent may not use, in every encoding the
        // exfiltration scanner knows, by scanning copies with those secrets pinned to no host.
        if !denied_secrets.is_empty() {
            let mut probe_pq = path_and_query.clone();
            let mut probe_headers = headers.clone();
            let mut probe_body = body.clone();
            let mut unpinned = denied_secrets.clone();
            for s in unpinned.iter_mut() {
                s.allowed_hosts.clear();
            }
            let hit = inspect_and_inject_request_with(
                &method,
                &host,
                &mut probe_pq,
                &mut probe_headers,
                &mut probe_body,
                &unpinned,
                &BTreeMap::new(),
                &policy_snapshot.injection,
            );
            if let Ok(CredentialTransform::ExfiltrationBlocked { secret_name, .. }) = hit {
                let reason = format!(
                    "Remote agent '{}' is not permitted to use secret '{}'",
                    agent.name, secret_name
                );
                state.emit(WiretapEvent {
                    timestamp: Utc::now(),
                    verdict: EventVerdict::BlockedPolicy,
                    method,
                    host: host.clone(),
                    path: path_only(&path_and_query),
                    status_code: 403,
                    latency_ms: started.elapsed().as_millis() as u64,
                    secrets_used: vec![secret_name],
                    sigv4_signed: false,
                    response_scrubbed: false,
                    reason: reason.clone(),
                    lease_id: None,
                    upstream_kx: None,
                    agent: agent_name.clone(),
                });
                return json_error_response(
                    StatusCode::FORBIDDEN,
                    "parole_secret_not_permitted",
                    &reason,
                );
            }
        }
    }

    // Step 0: OAuth brokering. An OAuth phantom is only ever swapped on its resource's exact
    // origin (scheme, host, port); anywhere else it counts as exfiltration. On the origin the
    // token is refreshed if it is about to expire and narrowed by token exchange if a
    // `--max-scope` policy is set.
    let mut injection_overrides = policy_snapshot.host_overrides.clone();
    injection_overrides.remove(crate::vault::ProviderKind::Oauth.as_str());
    let mut oauth_notes: Vec<String> = Vec::new();
    let mut oauth_on_origin: Vec<(String, String)> = Vec::new();
    for i in 0..secrets_snapshot.len() {
        let Some(meta) = secrets_snapshot[i].oauth.clone() else {
            continue;
        };
        let name = secrets_snapshot[i].name.clone();
        injection_overrides.remove(&name);
        let on_origin = crate::oauth::Origin::of(&meta.resource)
            .map(|o| o.matches_request(scheme, &host))
            .unwrap_or(false);
        if !on_origin {
            secrets_snapshot[i].allowed_hosts.clear();
            continue;
        }
        oauth_on_origin.push((name.clone(), meta.resource.clone()));
        let phantom = secrets_snapshot[i].phantom_token.clone();
        let carries_phantom = headers.iter().any(|(_, v)| {
            v.to_str().map(|t| t.contains(phantom.as_str())).unwrap_or(false)
        });
        if !carries_phantom {
            continue;
        }
        if meta.needs_refresh(Utc::now()) {
            match crate::oauth::ensure_fresh(&state, &name, false).await {
                Ok(_) => {
                    let fresh = state.secrets.read().iter().find(|s| s.name == name).cloned();
                    if let Some(fresh) = fresh {
                        let pins = std::mem::take(&mut secrets_snapshot[i].allowed_hosts);
                        secrets_snapshot[i] = fresh;
                        secrets_snapshot[i].allowed_hosts = pins;
                    }
                }
                Err(e) => oauth_notes.push(format!("refresh of '{}' failed: {}", name, e)),
            }
            all_secrets = state.secrets.read().clone();
        }
        match crate::oauth::narrowed_token(&state, &secrets_snapshot[i]).await {
            Ok(crate::oauth::Narrowing::NotRequested) => {
                oauth_notes.push(format!("OAuth token '{}' brokered", name));
            }
            Ok(crate::oauth::Narrowing::Narrowed { token, scopes }) => {
                let mut scrub = secrets_snapshot[i].clone();
                scrub.real_value = token.to_string();
                all_secrets.push(scrub);
                secrets_snapshot[i].real_value = token.to_string();
                oauth_notes.push(format!(
                    "OAuth token '{}' narrowed to [{}] via RFC 8693 token exchange",
                    name,
                    scopes.join(" ")
                ));
            }
            Ok(crate::oauth::Narrowing::NotPossible) => {
                oauth_notes.push(format!(
                    "OAuth token '{}' brokered; narrowing to [{}] not possible (authorization server does not support RFC 8693 token exchange), stored token passed through",
                    name,
                    meta.max_scope.clone().unwrap_or_default().join(" ")
                ));
            }
            Err(e) => {
                let reason = format!(
                    "OAuth token exchange for '{}' failed ({}); refusing to send the broader token its --max-scope policy excludes",
                    name, e
                );
                state.emit(WiretapEvent {
                    timestamp: Utc::now(),
                    verdict: EventVerdict::OauthError,
                    method,
                    host: host.clone(),
                    path: path_only(&path_and_query),
                    status_code: 502,
                    latency_ms: started.elapsed().as_millis() as u64,
                    secrets_used: vec![name],
                    sigv4_signed: false,
                    response_scrubbed: false,
                    reason: reason.clone(),
                    lease_id: None,
                    upstream_kx: None,
                    agent: agent_name.clone(),
                });
                return json_error_response(
                    StatusCode::BAD_GATEWAY,
                    "parole_oauth_narrowing_failed",
                    &reason,
                );
            }
        }
    }
    // Refresh tokens, client secrets and cached narrowed tokens are scrubbed from responses too.
    let mut oauth_scrub: Vec<SecretRecord> = Vec::new();
    for s in all_secrets.iter() {
        if let Some(m) = &s.oauth {
            for v in [m.refresh_token.as_ref(), m.client_secret.as_ref()].into_iter().flatten() {
                let mut c = s.clone();
                c.real_value = v.clone();
                oauth_scrub.push(c);
            }
        }
    }
    for (name, tok) in state.oauth.narrowed_values() {
        if let Some(base) = all_secrets.iter().find(|s| s.name == name) {
            let mut c = base.clone();
            c.real_value = tok;
            oauth_scrub.push(c);
        }
    }
    all_secrets.extend(oauth_scrub);

    // Step 0b: secrets in the agent's own conversation. A token the agent read from a file
    // (~/.pgpass, .mcp.json, a keychain dump) and put in its context goes to the model provider
    // with every later turn. Redact it before it leaves the machine. Phantoms and vaulted
    // values are left alone, so the model still sees the fakes it works with.
    let mut model_note: Option<String> = None;
    {
        let known: Vec<&str> = all_secrets
            .iter()
            .flat_map(|s| [s.phantom_token.as_str(), s.real_value.as_str()])
            .collect();
        let content_encoding = headers
            .get(http::header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        if let Some(scan) = crate::outbound::scan_model_request(
            &policy_snapshot.model,
            &method,
            &host,
            &path_and_query,
            content_encoding.as_deref(),
            &body,
            &known,
        ) {
            let clean_host = authority_host(&host).to_ascii_lowercase();
            if let Some(enc) = &scan.undecodable {
                model_note = Some(format!(
                    "model request to {} not checked for secrets (content-encoding {})",
                    clean_host, enc
                ));
            } else {
                let what = crate::outbound::OutboundHit {
                    mode: crate::policy::OutboundSecretMode::Log,
                    endpoint: scan.endpoint,
                    findings: scan.findings.clone(),
                }
                .describe();
                match policy_snapshot.model.secrets {
                    crate::policy::ModelSecretMode::Block => {
                        let reason = format!(
                            "Model secret guard ([model] secrets = \"block\"): request to {} ({}) contains what looks like a secret Parole does not manage: {}",
                            scan.endpoint, clean_host, what
                        );
                        state.emit(WiretapEvent {
                            timestamp: Utc::now(),
                            verdict: EventVerdict::BlockedPolicy,
                            method,
                            host,
                            path: path_only(&path_and_query),
                            status_code: 403,
                            latency_ms: started.elapsed().as_millis() as u64,
                            secrets_used: vec![],
                            sigv4_signed: false,
                            response_scrubbed: false,
                            reason: reason.clone(),
                            lease_id: None,
                            upstream_kx: None,
                            agent: agent_name.clone(),
                        });
                        return json_error_response(
                            StatusCode::FORBIDDEN,
                            "parole_model_secret_blocked",
                            &reason,
                        );
                    }
                    crate::policy::ModelSecretMode::Redact => {
                        if let Some(new_body) = scan.redacted_body {
                            body = Bytes::from(new_body);
                            headers.remove(http::header::CONTENT_ENCODING);
                            headers.insert(
                                http::header::CONTENT_LENGTH,
                                http::HeaderValue::from(body.len()),
                            );
                            model_note = Some(format!("redacted before the model saw it: {}", what));
                        }
                    }
                    _ => {
                        model_note = Some(format!("secret sent to the model (logged): {}", what));
                    }
                }
            }
        }
    }

    // Phantoms in a request to a model API are the agent's own conversation (it ran `cat .env`),
    // which contains phantoms by design and is worthless off their pinned host. Hide them from
    // the exfiltration scan so the next turn isn't refused; the body sent is unchanged.
    let model_body_original: Option<Bytes> = {
        let clean = authority_host(&host).to_ascii_lowercase();
        let p = path_only(&path_and_query);
        let is_model = crate::outbound::model_endpoint(&method, &clean, &p).is_some()
            || policy_snapshot.model.extra_endpoints.iter().any(|r| {
                r.matches(&method, &clean, &crate::policy::normalize_http_path(&p))
            });
        if is_model && !body.is_empty() {
            let mut masked = body.to_vec();
            let mut changed = false;
            for rec in secrets_snapshot.iter() {
                let ph = rec.phantom_token.as_bytes();
                if ph.len() < 8 {
                    continue;
                }
                let mut i = 0;
                while i + ph.len() <= masked.len() {
                    if &masked[i..i + ph.len()] == ph {
                        masked[i..i + ph.len()].fill(b'#');
                        changed = true;
                        i += ph.len();
                    } else {
                        i += 1;
                    }
                }
            }
            if changed {
                let original = body.clone();
                body = Bytes::from(masked);
                Some(original)
            } else {
                None
            }
        } else {
            None
        }
    };
    let masked_body_sent = model_body_original.as_ref().map(|_| body.clone());

    // Step 1: Credential inspection, multi-encoding exfil scan, & SigV4 / Basic / Bearer injection
    let transform = match inspect_and_inject_request_with(
        &method,
        &host,
        &mut path_and_query,
        &mut headers,
        &mut body,
        &secrets_snapshot,
        &injection_overrides,
        &policy_snapshot.injection,
    ) {
        Ok(t) => t,
        Err(e) => {
            error!("credential signing error: {}", e);
            return json_error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "parole_signing_error",
                &e.to_string(),
            );
        }
    };

    if let (Some(original), Some(masked)) = (model_body_original, masked_body_sent) {
        // Put the conversation back unless the inspection rewrote the body itself.
        if body == masked {
            body = original;
        }
    }
    let (secrets_used, providers_used, sigv4_signed) = match transform {
        CredentialTransform::ExfiltrationBlocked {
            secret_name,
            attempted_host,
            allowed_hosts,
            encoding_detected,
            ..
        } => {
            let reason = format!(
                "Blocked {} exfiltration of '{}' to unauthorized host '{}' (pinned to {:?})",
                encoding_detected, secret_name, attempted_host, allowed_hosts
            );
            state.emit(WiretapEvent {
                timestamp: Utc::now(),
                verdict: EventVerdict::BlockedExfil,
                method: method.clone(),
                host: host.clone(),
                path: path_only(&path_and_query),
                status_code: 403,
                latency_ms: started.elapsed().as_millis() as u64,
                secrets_used: vec![secret_name.clone()],
                sigv4_signed: false,
                response_scrubbed: false,
                reason: reason.clone(),
                lease_id: None,
                upstream_kx: None,
                agent: agent_name.clone(),
            });
            // The phantom is a tripwire: it only reaches an unpinned host if the agent (or
            // whatever read the file holding it) is trying to use it elsewhere.
            state.emit(WiretapEvent {
                timestamp: Utc::now(),
                verdict: EventVerdict::Tripwire,
                method,
                host: host.clone(),
                path: path_only(&path_and_query),
                status_code: 403,
                latency_ms: started.elapsed().as_millis() as u64,
                secrets_used: vec![secret_name.clone()],
                sigv4_signed: false,
                response_scrubbed: false,
                reason: format!(
                    "Tripwire: the phantom of '{}' was sent ({}) to '{}', which it is not pinned to (blocked). Something is trying to use a key it should not have",
                    secret_name, encoding_detected, attempted_host
                ),
                lease_id: None,
                upstream_kx: None,
                agent: agent_name.clone(),
            });
            return json_error_response(
                StatusCode::FORBIDDEN,
                "parole_exfiltration_blocked",
                &reason,
            );
        }
        CredentialTransform::Passthrough => (Vec::new(), Vec::new(), false),
        CredentialTransform::Injected {
            secret_names,
            providers,
            sigv4_signed,
        } => (secret_names, providers, sigv4_signed),
    };

    // MCP handshake and listing calls: their responses are the server's own metadata, so reading
    // them does not taint the session (tool results still do).
    let mcp_metadata_only = crate::taint::is_mcp_metadata_request(&body);
    let mcp_jsonrpc = crate::taint::is_jsonrpc(&body);

    // Step 1b: MCP tool policy on JSON-RPC bodies sent to a remote MCP server's OAuth origin
    // (Streamable HTTP), the same rules `parole mcp` applies to stdio servers.
    let mut mcp_touch: Option<PolicyVerdict> = None;
    if !oauth_on_origin.is_empty() && method.eq_ignore_ascii_case("POST") {
        for (id, tool, args) in crate::oauth::mcp_tool_calls(&body) {
            match crate::mcp::evaluate_mcp_tool_call(&policy_snapshot, &tool, &args) {
                PolicyVerdict::Allow { .. } => {}
                PolicyVerdict::Deny { reason } => {
                    state.emit(WiretapEvent {
                        timestamp: Utc::now(),
                        verdict: EventVerdict::BlockedPolicy,
                        method,
                        host: host.clone(),
                        path: format!("{}#tools/{}", path_only(&path_and_query), tool),
                        status_code: 200,
                        latency_ms: started.elapsed().as_millis() as u64,
                        secrets_used,
                        sigv4_signed,
                        response_scrubbed: false,
                        reason: reason.clone(),
                        lease_id: None,
                        upstream_kx: None,
                        agent: agent_name.clone(),
                    });
                    let line = crate::mcp::build_mcp_blocked_response(
                        &id,
                        "parole_mcp_policy_denied",
                        &reason,
                    );
                    return Response::builder()
                        .status(StatusCode::OK)
                        .header(http::header::CONTENT_TYPE, "application/json")
                        .header("x-parole-blocked", "parole_mcp_policy_denied")
                        .body(full_body(Bytes::from(line)))
                        .unwrap();
                }
                PolicyVerdict::RequireTouchId {
                    scope_key,
                    human_prompt,
                    reason,
                } => {
                    if mcp_touch.is_none() {
                        let origin_host = authority_host(&host).to_ascii_lowercase();
                        mcp_touch = Some(PolicyVerdict::RequireTouchId {
                            scope_key: format!("mcp-remote:{}|{}", origin_host, scope_key),
                            human_prompt: format!("[remote MCP {}] {}", origin_host, human_prompt),
                            reason,
                        });
                    }
                }
            }
        }
    }

    // Step 2: Evaluate Host Egress Policy (Little Snitch / Allowlist / Blocklist) + L7 AST Policy
    let pinned_hosts: Vec<String> = secrets_snapshot
        .iter()
        .flat_map(|s| s.allowed_hosts.iter().cloned())
        .collect();
    let egress_verdict = evaluate_egress_policy(&policy_snapshot, &host, &pinned_hosts);

    let is_mutation = !matches!(method.to_ascii_uppercase().as_str(), "GET" | "HEAD" | "OPTIONS");
    let rate_exceeded = !secrets_used.is_empty()
        && is_mutation
        && !state
            .mutation_rate
            .check_and_record(policy_snapshot.max_mutations_per_minute);

    let l7_verdict = match egress_verdict {
        PolicyVerdict::Deny { reason } => PolicyVerdict::Deny { reason },
        PolicyVerdict::RequireTouchId {
            scope_key,
            human_prompt,
            reason,
        } => PolicyVerdict::RequireTouchId {
            scope_key,
            human_prompt,
            reason,
        },
        PolicyVerdict::Allow { .. } => {
            let v = evaluate_l7_policy(
                &policy_snapshot,
                &providers_used,
                &method,
                &host,
                &path_and_query,
                &body,
            );
            if matches!(v, PolicyVerdict::Allow { .. }) && rate_exceeded {
                PolicyVerdict::RequireTouchId {
                    scope_key: "rate:mutation_burst".into(),
                    human_prompt: format!(
                        "Runaway loop guard: >{} API writes/min ({} {})",
                        policy_snapshot.max_mutations_per_minute, method, host
                    ),
                    reason: format!(
                        "Exceeded max_mutations_per_minute ({})",
                        policy_snapshot.max_mutations_per_minute
                    ),
                }
            } else {
                v
            }
        }
    };

    let l7_verdict = match (l7_verdict, mcp_touch) {
        (PolicyVerdict::Allow { .. }, Some(t)) => t,
        (v, _) => v,
    };

    // Step 2b: outgoing-message check. Real-looking secrets Parole does not manage (a token
    // read from ~/.pgpass, the keychain, .mcp.json) in a Slack/Discord/email/GitHub comment
    // body. Phantoms and vaulted values are excluded; only masked fingerprints are reported.
    let mut outbound_note: Option<String> = None;
    let l7_verdict = if matches!(l7_verdict, PolicyVerdict::Deny { .. }) {
        l7_verdict
    } else {
        let known: Vec<&str> = all_secrets
            .iter()
            .flat_map(|s| [s.phantom_token.as_str(), s.real_value.as_str()])
            .collect();
        let content_encoding = headers
            .get(http::header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok());
        match crate::outbound::check_request(
            &policy_snapshot.outbound,
            &method,
            &host,
            &path_and_query,
            content_encoding,
            &body,
            &known,
        ) {
            None => l7_verdict,
            Some(hit) => {
                let clean_host = authority_host(&host).to_ascii_lowercase();
                let what = format!(
                    "{} to {} contains what looks like a secret Parole does not manage: {}",
                    hit.endpoint,
                    clean_host,
                    hit.describe()
                );
                match hit.mode {
                    OutboundSecretMode::Block => PolicyVerdict::Deny {
                        reason: format!("Outbound secret guard ([outbound] secrets = \"block\"): {}", what),
                    },
                    OutboundSecretMode::Log | OutboundSecretMode::Off => {
                        outbound_note = Some(format!("outbound secret logged: {}", what));
                        l7_verdict
                    }
                    OutboundSecretMode::Touchid => {
                        let scope = hit.scope(&clean_host);
                        match l7_verdict {
                            PolicyVerdict::RequireTouchId {
                                scope_key,
                                human_prompt,
                                reason,
                            } => PolicyVerdict::RequireTouchId {
                                scope_key: format!("{}|{}", scope_key, scope),
                                human_prompt: format!("{}. Also: {}", human_prompt, what),
                                reason: format!("{}; {}", reason, what),
                            },
                            _ => PolicyVerdict::RequireTouchId {
                                scope_key: scope,
                                human_prompt: format!("Send a message: {}", what),
                                reason: format!(
                                    "Outbound secret guard ([outbound] secrets = \"touchid\"): {}",
                                    what
                                ),
                            },
                        }
                    }
                }
            }
        }
    };
    // Step 2c: rate limits and spending caps (`[[limits]]`).
    let limit_now = Utc::now().timestamp();
    let l7_verdict = if matches!(l7_verdict, PolicyVerdict::Deny { .. })
        || policy_snapshot.limits.is_empty()
    {
        l7_verdict
    } else {
        let hits = state.limits.check(
            &policy_snapshot.limits,
            &method,
            &host,
            &path_and_query,
            &body,
            limit_now,
        );
        if hits.is_empty() {
            l7_verdict
        } else if let Some(h) = hits
            .iter()
            .find(|h| h.action == crate::policy::LimitAction::Block)
        {
            PolicyVerdict::Deny {
                reason: format!("{} (action = \"block\")", h.describe),
            }
        } else {
            let what = hits.iter().map(|h| h.describe.clone()).collect::<Vec<_>>().join("; ");
            let scope = hits.iter().map(|h| h.scope.clone()).collect::<Vec<_>>().join("|");
            match l7_verdict {
                PolicyVerdict::RequireTouchId {
                    scope_key,
                    human_prompt,
                    reason,
                } => PolicyVerdict::RequireTouchId {
                    scope_key: format!("{}|{}", scope_key, scope),
                    human_prompt: format!("{}. Also: {}", human_prompt, what),
                    reason: format!("{}; {}", reason, what),
                },
                _ => PolicyVerdict::RequireTouchId {
                    scope_key: scope,
                    human_prompt: format!("Go over a limit: {} ({} {})", what, method, authority_host(&host)),
                    reason: what,
                },
            }
        }
    };
    // Taint: after untrusted content, risky calls need Touch ID even if a lease exists. The
    // taint epoch in the scope keeps leases from before the taint from applying.
    let pinned = is_pinned_host(&host, &all_secrets, &policy_snapshot.host_overrides);
    let mut taint_ttl: Option<u64> = None;
    let l7_verdict = match state.taint.get(&agent_name) {
        Some(t)
            if policy_snapshot.taint.enabled
                && !matches!(l7_verdict, PolicyVerdict::Deny { .. }) =>
        {
            match classify_risky(
                &policy_snapshot.taint,
                &method,
                &host,
                &path_and_query,
                &secrets_used,
                pinned,
                &t,
            ) {
                None => l7_verdict,
                Some(r) => {
                    let (scope_key, human_prompt, reason, ttl) = match l7_verdict {
                        PolicyVerdict::RequireTouchId {
                            scope_key,
                            human_prompt,
                            reason,
                        } => (
                            format!("taint:{}:{}", t.epoch, scope_key),
                            format!("{} ({})", human_prompt, t.describe()),
                            format!("{} (session tainted {})", reason, t.describe()),
                            policy_snapshot.lease_ttl_secs,
                        ),
                        _ => (
                            format!("taint:{}:{}", t.epoch, r.scope),
                            format!("{} ({})", r.label, t.describe()),
                            format!("Risky call while tainted: {} ({})", r.label, t.describe()),
                            if r.per_action {
                                policy_snapshot.lease_ttl_secs
                            } else {
                                policy_snapshot.taint.approval_ttl_secs
                            },
                        ),
                    };
                    taint_ttl = Some(ttl);
                    PolicyVerdict::RequireTouchId {
                        scope_key,
                        human_prompt,
                        reason,
                    }
                }
            }
        }
        _ => l7_verdict,
    };

    let mut active_verdict = if secrets_used.is_empty() {
        EventVerdict::AllowedPassthrough
    } else {
        EventVerdict::Allowed
    };
    let verdict_reason: String;
    let mut active_lease_id: Option<String> = None;

    match l7_verdict {
        PolicyVerdict::Allow { reason } => {
            verdict_reason = reason;
        }
        PolicyVerdict::Deny { reason } => {
            state.emit(WiretapEvent {
                timestamp: Utc::now(),
                verdict: EventVerdict::BlockedPolicy,
                method,
                host,
                path: path_only(&path_and_query),
                status_code: 403,
                latency_ms: started.elapsed().as_millis() as u64,
                secrets_used,
                sigv4_signed,
                response_scrubbed: false,
                reason: reason.clone(),
                lease_id: None,
                upstream_kx: None,
                agent: agent_name.clone(),
            });
            return json_error_response(StatusCode::FORBIDDEN, "parole_policy_denied", &reason);
        }
        PolicyVerdict::RequireTouchId {
            scope_key,
            human_prompt,
            reason,
        } => {
            // Leases from one client never cover another: a Touch ID approval for the local
            // agent must not authorise a remote one, and vice versa.
            let (scope_key, human_prompt) = match &ctx.agent {
                Some(a) => (
                    format!("agent:{}|{}", a.name, scope_key),
                    format!("[remote agent '{}'] {}", a.name, human_prompt),
                ),
                None => (scope_key, human_prompt),
            };
            // A new host is approved for hours; risky actions only for the short lease.
            let ttl = taint_ttl.unwrap_or_else(|| {
                crate::policy::approval_ttl_for_scope(&policy_snapshot, &scope_key)
            });
            {
                match state
                    .touchid
                    .prompt_for_scope(
                        &scope_key,
                        &human_prompt,
                        ttl,
                        &state.leases,
                        &policy_snapshot.approval,
                    )
                    .await
                {
                    ScopedApproval::Existing(existing) => {
                        active_verdict = EventVerdict::AllowedLease;
                        active_lease_id = Some(existing.id.clone());
                        verdict_reason = format!("Covered by active capability lease #{}", existing.id);
                    }
                    ScopedApproval::Granted(lease) => {
                        active_verdict = EventVerdict::ApprovedTouchId;
                        active_lease_id = Some(lease.id.clone());
                        verdict_reason = format!(
                            "Approved via TouchID (minted {}s lease #{})",
                            ttl, lease.id
                        );
                    }
                    ScopedApproval::Denied => {
                        let msg = format!("TouchID approval denied: {}", reason);
                        state.emit(WiretapEvent {
                            timestamp: Utc::now(),
                            verdict: EventVerdict::DeniedTouchId,
                            method,
                            host,
                            path: path_only(&path_and_query),
                            status_code: 403,
                            latency_ms: started.elapsed().as_millis() as u64,
                            secrets_used,
                            sigv4_signed,
                            response_scrubbed: false,
                            reason: msg.clone(),
                            lease_id: None,
                            upstream_kx: None,
                            agent: agent_name.clone(),
                        });
                        return json_error_response(
                            StatusCode::FORBIDDEN,
                            "parole_touchid_denied",
                            &msg,
                        );
                    }
                    ScopedApproval::Pending(p) => {
                        let msg = format!("Approval pending ({}): {}", p.id, reason);
                        state.emit(WiretapEvent {
                            timestamp: Utc::now(),
                            verdict: EventVerdict::ApprovalPending,
                            method,
                            host,
                            path: path_only(&path_and_query),
                            status_code: 423,
                            latency_ms: started.elapsed().as_millis() as u64,
                            secrets_used,
                            sigv4_signed,
                            response_scrubbed: false,
                            reason: msg,
                            lease_id: None,
                            upstream_kx: None,
                            agent: agent_name.clone(),
                        });
                        return approval_pending_response(&p);
                    }
                    ScopedApproval::Unavailable => {
                        let msg = format!(
                            "TouchID hardware/session unavailable — failing closed for high-risk action: {}",
                            reason
                        );
                        state.emit(WiretapEvent {
                            timestamp: Utc::now(),
                            verdict: EventVerdict::DeniedTouchId,
                            method,
                            host,
                            path: path_only(&path_and_query),
                            status_code: 403,
                            latency_ms: started.elapsed().as_millis() as u64,
                            secrets_used,
                            sigv4_signed,
                            response_scrubbed: false,
                            reason: msg.clone(),
                            lease_id: None,
                            upstream_kx: None,
                            agent: agent_name.clone(),
                        });
                        return json_error_response(
                            StatusCode::FORBIDDEN,
                            "parole_touchid_unavailable",
                            &msg,
                        );
                    }
                }
            }
        }
    }

    let verdict_reason = if oauth_notes.is_empty() {
        verdict_reason
    } else {
        format!("{} | {}", verdict_reason, oauth_notes.join("; "))
    };
    let verdict_reason = match outbound_note {
        Some(n) => format!("{} | {}", verdict_reason, n),
        None => verdict_reason,
    };

    let verdict_reason = match model_note {
        Some(n) => format!("{} | {}", verdict_reason, n),
        None => verdict_reason,
    };
    // Everything that gets this far is forwarded: count it against its limits.
    if !policy_snapshot.limits.is_empty() {
        state.limits.record(
            &policy_snapshot.limits,
            &method,
            &host,
            &path_and_query,
            &body,
            limit_now,
        );
    }

    // Step 3: Forward upstream
    if targets_own_listener(&host, &ctx) {
        return json_error_response(
            StatusCode::BAD_REQUEST,
            "parole_self_loop_blocked",
            "Refusing to forward request to paroled's own listener port",
        );
    }

    // Normalize Accept-Encoding so upstream servers never reply with Brotli (`br`) or `zstd`,
    // which would bypass `scrub_response`'s gzip/deflate decompression.
    if !is_websocket_upgrade {
        if let Some(ae) = headers
            .get(http::header::ACCEPT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_ascii_lowercase())
        {
            if !ae.is_empty() && ae != "identity" {
                headers.insert(
                    http::header::ACCEPT_ENCODING,
                    http::HeaderValue::from_static("gzip, deflate"),
                );
            }
        }
    }

    let clean_host = host.split(':').next().unwrap_or(&host).to_ascii_lowercase();
    let override_addr = state.dns_overrides.read().get(&clean_host).copied();

    let upstream_kx = if scheme == "https" {
        state.upstream_kx_for(&clean_host, override_addr).await
    } else {
        Some("PLAINTEXT".to_string())
    };

    let upstream_resp = if let Some(sock_addr) = override_addr {
        forward_to_override_addr(
            scheme,
            &clean_host,
            sock_addr,
            &method,
            &path_and_query,
            headers,
            body,
            &state,
        )
        .await
    } else {
        let target_uri_str = format!("{}://{}{}", scheme, host, path_and_query);
        let target_uri: Uri = match target_uri_str.parse() {
            Ok(u) => u,
            Err(e) => {
                return json_error_response(
                    StatusCode::BAD_REQUEST,
                    "parole_invalid_upstream_uri",
                    &e.to_string(),
                );
            }
        };

        let mut builder = Request::builder().method(method.as_str()).uri(target_uri);
        if let Some(h_map) = builder.headers_mut() {
            *h_map = headers;
            let host_hdr = normalize_host_header(scheme, &host);
            if let Ok(hv) = http::HeaderValue::from_str(&host_hdr) {
                h_map.insert(http::header::HOST, hv);
            }
        }
        match builder.body(Full::new(body)) {
            Ok(out_req) => state
                .upstream_client
                .request(out_req)
                .await
                .map_err(|e| anyhow::anyhow!("upstream request error: {}", e)),
            Err(e) => Err(anyhow::anyhow!("failed to build upstream request: {}", e)),
        }
    };

    match upstream_resp {
        Ok(mut resp) => {
            let status = resp.status();
            let verdict_reason = match oauth_login_hint(
                &state,
                status,
                resp.headers(),
                scheme,
                &host,
                &path_and_query,
                &oauth_on_origin,
                &secrets_used,
            ) {
                Some(hint) => {
                    warn!("{}", hint);
                    if let Ok(hv) = http::HeaderValue::from_str(&hint) {
                        resp.headers_mut().insert("x-parole-hint", hv);
                    }
                    format!("{} | {}", verdict_reason, hint)
                }
                None => verdict_reason,
            };

            let resp_ct = resp
                .headers()
                .get(http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();

            // Handle WebSocket 101 Switching Protocols bidirectional bridge
            if status == StatusCode::SWITCHING_PROTOCOLS && is_websocket_upgrade {
                if !crate::taint::skip_read_for_protocol_noise(mcp_metadata_only, mcp_jsonrpc, method.as_str(), status.as_u16()) {
                    state.note_read(
                        &agent_name,
                        &policy_snapshot,
                        &method,
                        &host,
                        &path_and_query,
                        status.as_u16(),
                        &resp_ct,
                        pinned,
                    );
                }
                let mut resp_headers = resp.headers().clone();
                let mut empty = Bytes::new();
                let scrubbed = scrub_response(&mut resp_headers, &mut empty, &all_secrets);

                if let Some(client_upg_fut) = client_upgrade {
                    let upstream_upg_fut = hyper::upgrade::on(&mut resp);
                    tokio::spawn(async move {
                        if let (Ok(c_io), Ok(u_io)) =
                            tokio::join!(client_upg_fut, upstream_upg_fut)
                        {
                            let mut c_tok = TokioIo::new(c_io);
                            let mut u_tok = TokioIo::new(u_io);
                            let _ = tokio::io::copy_bidirectional(&mut c_tok, &mut u_tok).await;
                        }
                    });
                }

                state.emit(WiretapEvent {
                    timestamp: Utc::now(),
                    verdict: active_verdict,
                    method,
                    host,
                    path: path_only(&path_and_query),
                    status_code: status.as_u16(),
                    latency_ms: started.elapsed().as_millis() as u64,
                    secrets_used,
                    sigv4_signed,
                    response_scrubbed: scrubbed,
                    reason: format!("{} (WebSocket upgraded)", verdict_reason),
                    lease_id: active_lease_id,
                    upstream_kx: upstream_kx.clone(),
                    agent: agent_name.clone(),
                });

                let mut out = Response::builder().status(status);
                if let Some(hm) = out.headers_mut() {
                    *hm = resp_headers;
                }
                return out.body(full_body(Bytes::new())).unwrap();
            }

            let mut resp_headers = resp.headers().clone();
            let is_sse = resp_headers
                .get(http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(|ct| ct.to_ascii_lowercase().starts_with("text/event-stream"))
                .unwrap_or(false);
            let has_compression = resp_headers.contains_key(http::header::CONTENT_ENCODING);

            // Step 4A: Zero-stall line-by-line streaming scrubber for SSE (`text/event-stream`)
            if is_sse && !has_compression {
                if !crate::taint::skip_read_for_protocol_noise(mcp_metadata_only, mcp_jsonrpc, method.as_str(), status.as_u16()) {
                    state.note_read(
                        &agent_name,
                        &policy_snapshot,
                        &method,
                        &host,
                        &path_and_query,
                        status.as_u16(),
                        &resp_ct,
                        pinned,
                    );
                }
                let mut empty = Bytes::new();
                let hdr_scrubbed =
                    scrub_response(&mut resp_headers, &mut empty, &all_secrets);

                state.emit(WiretapEvent {
                    timestamp: Utc::now(),
                    verdict: active_verdict,
                    method,
                    host,
                    path: path_only(&path_and_query),
                    status_code: status.as_u16(),
                    latency_ms: started.elapsed().as_millis() as u64,
                    secrets_used,
                    sigv4_signed,
                    response_scrubbed: hdr_scrubbed,
                    reason: format!("{} (SSE stream)", verdict_reason),
                    lease_id: active_lease_id,
                    upstream_kx: upstream_kx.clone(),
                    agent: agent_name.clone(),
                });

                let stream_body =
                    build_sse_scrubbing_stream(resp.into_body(), all_secrets);
                let mut out = Response::builder().status(status);
                if let Some(hm) = out.headers_mut() {
                    *hm = resp_headers;
                }
                return out.body(stream_body).unwrap();
            }

            // Step 4B: Standard buffered + gzip/deflate-aware response scrubber
            let mut resp_body = match Limited::new(resp.into_body(), MAX_REQUEST_BODY_BYTES)
                .collect()
                .await
            {
                Ok(c) => c.to_bytes(),
                Err(e) => {
                    return json_error_response(
                        StatusCode::BAD_GATEWAY,
                        "parole_upstream_body_error",
                        &format!("{}", e),
                    );
                }
            };

            let mut scrubbed = scrub_response(&mut resp_headers, &mut resp_body, &all_secrets);

            // Credentials minted by a pinned host: vault them, give the agent phantoms.
            if pinned {
                let mut inherit: Vec<String> = Vec::new();
                for s in secrets_snapshot.iter().filter(|s| secrets_used.contains(&s.name)) {
                    for h in effective_hosts(s, &policy_snapshot.host_overrides) {
                        if !inherit.contains(&h) {
                            inherit.push(h);
                        }
                    }
                }
                let minted = state.vault_minted(
                    &agent_name,
                    &policy_snapshot.responses,
                    &method,
                    &host,
                    &path_and_query,
                    status.as_u16(),
                    inherit,
                    &mut resp_headers,
                    &mut resp_body,
                );
                if !minted.is_empty() {
                    scrubbed = true;
                }
            }
            if !all_secrets.is_empty() && !resp_body.is_empty() {
                // Phantoms in a response from a host they are not pinned to: the fake key is
                // out in the world. (Each secret is checked against its own pins.)
                if let Some((text, _)) =
                    decoded_text(&resp_headers, &resp_body, MAX_REQUEST_BODY_BYTES)
                {
                    state.check_response_tripwires(
                        &agent_name,
                        &policy_snapshot.host_overrides,
                        &all_secrets,
                        &method,
                        &host,
                        &path_and_query,
                        status.as_u16(),
                        &text,
                    );
                }
            }
            if !resp_body.is_empty() {
                if !crate::taint::skip_read_for_protocol_noise(mcp_metadata_only, mcp_jsonrpc, method.as_str(), status.as_u16()) {
                    state.note_read(
                        &agent_name,
                        &policy_snapshot,
                        &method,
                        &host,
                        &path_and_query,
                        status.as_u16(),
                        &resp_ct,
                        pinned,
                    );
                }
            }

            state.emit(WiretapEvent {
                timestamp: Utc::now(),
                verdict: active_verdict,
                method,
                host,
                path: path_only(&path_and_query),
                status_code: status.as_u16(),
                latency_ms: started.elapsed().as_millis() as u64,
                secrets_used,
                sigv4_signed,
                response_scrubbed: scrubbed,
                reason: verdict_reason,
                lease_id: active_lease_id,
                upstream_kx: upstream_kx.clone(),
                agent: agent_name.clone(),
            });

            let mut out = Response::builder().status(status);
            if let Some(hm) = out.headers_mut() {
                *hm = resp_headers;
            }
            out.body(full_body(resp_body)).unwrap()
        }
        Err(e) => {
            state.emit(WiretapEvent {
                timestamp: Utc::now(),
                verdict: active_verdict,
                method,
                host,
                path: path_only(&path_and_query),
                status_code: 502,
                latency_ms: started.elapsed().as_millis() as u64,
                secrets_used,
                sigv4_signed,
                response_scrubbed: false,
                reason: format!("Upstream connection failed: {}", e),
                lease_id: active_lease_id,
                upstream_kx: upstream_kx.clone(),
                agent: agent_name.clone(),
            });
            json_error_response(StatusCode::BAD_GATEWAY, "parole_upstream_error", &e.to_string())
        }
    }
}

/// A clear next step when a resource answers 401 (or 403 `insufficient_scope`) with a Bearer
/// challenge: re-login (or step up) for a known OAuth secret, or log in for an unknown one.
#[allow(clippy::too_many_arguments)]
fn oauth_login_hint(
    state: &BrokerState,
    status: StatusCode,
    headers: &http::HeaderMap,
    scheme: &str,
    host: &str,
    path_and_query: &str,
    oauth_on_origin: &[(String, String)],
    secrets_used: &[String],
) -> Option<String> {
    if status != StatusCode::UNAUTHORIZED && status != StatusCode::FORBIDDEN {
        return None;
    }
    let challenge = headers
        .get_all(http::header::WWW_AUTHENTICATE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(crate::oauth::parse_bearer_challenge)?;
    let step_up = challenge.error.as_deref() == Some("insufficient_scope");
    if status == StatusCode::FORBIDDEN && !step_up {
        return None;
    }
    if let Some((name, resource)) = oauth_on_origin.first() {
        if step_up {
            let scope = challenge.scope.clone().unwrap_or_default();
            return Some(format!(
                "{} needs more OAuth scope ({}) for '{}': run `parole oauth login {} --resource {} --scope \"{}\"` (earlier scopes are kept)",
                host, scope, name, name, resource, scope
            ));
        }
        if secrets_used.iter().any(|s| s == name) {
            crate::oauth::mark_stale(state, name);
            return Some(format!(
                "{} rejected the OAuth token for '{}'; Parole will refresh it on the next request if it holds a refresh token, otherwise run `parole oauth login {} --resource {}`",
                host, name, name, resource
            ));
        }
        return Some(format!(
            "{} requires OAuth: send the phantom for '{}' as `Authorization: Bearer <phantom>` (see `parole oauth list`), or run `parole oauth login {} --resource {}`",
            host, name, name, resource
        ));
    }
    // Unknown origin: only an RFC 9728 challenge (`resource_metadata`) marks an OAuth resource
    // Parole could broker; a bare Bearer 401 from an API keyed by a static token is not one.
    challenge.resource_metadata.as_ref()?;
    let clean = authority_host(host).to_ascii_lowercase();
    let suggested = clean
        .split('.')
        .find(|l| !matches!(*l, "www" | "api" | "mcp"))
        .unwrap_or("service")
        .to_string();
    let path = path_only(path_and_query);
    let path = if path == "/" { String::new() } else { path };
    Some(format!(
        "{} requires OAuth{}: run `parole oauth login {} --resource {}://{}{}` so Parole holds the tokens and the agent only gets a phantom",
        host,
        challenge
            .resource_metadata
            .as_ref()
            .map(|m| format!(" (resource metadata {})", m))
            .unwrap_or_default(),
        suggested,
        scheme,
        host,
        path
    ))
}

/// Streams `text/event-stream` chunks immediately on newline boundaries while scrubbing any
/// echoed secrets across TCP packet splits.
fn build_sse_scrubbing_stream(
    incoming: Incoming,
    secrets: Vec<SecretRecord>,
) -> ProxyBody {
    struct SseState {
        body: Incoming,
        pending: Vec<u8>,
        secrets: Vec<SecretRecord>,
        done: bool,
    }

    let init = SseState {
        body: incoming,
        pending: Vec::new(),
        secrets,
        done: false,
    };

    let s = stream::unfold(init, |mut st| async move {
        if st.done {
            return None;
        }
        loop {
            match st.body.frame().await {
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        st.pending.extend_from_slice(&data);
                        // Flush up through last '\n' immediately so SSE events have 0ms stall
                        if let Some(last_nl) = st.pending.iter().rposition(|&b| b == b'\n') {
                            let complete: Vec<u8> = st.pending.drain(..=last_nl).collect();
                            let out_bytes = if let Ok(txt) = std::str::from_utf8(&complete) {
                                let (scrubbed_txt, _) = scrub_text_slice(txt, &st.secrets);
                                Bytes::from(scrubbed_txt)
                            } else {
                                Bytes::from(complete)
                            };
                            return Some((Ok::<_, Infallible>(Frame::data(out_bytes)), st));
                        }
                        // Safety flush if a line exceeds 64 KiB without newline, keeping a 256-byte
                        // UTF-8-aligned overlap tail so a secret straddling the boundary is still scrubbed.
                        if st.pending.len() > 65536 {
                            let mut split_at = st.pending.len().saturating_sub(256);
                            while split_at > 0
                                && std::str::from_utf8(&st.pending[..split_at]).is_err()
                            {
                                split_at -= 1;
                            }
                            if split_at == 0 {
                                split_at = st.pending.len();
                            }
                            let head: Vec<u8> = st.pending.drain(..split_at).collect();
                            let out_bytes = if let Ok(txt) = std::str::from_utf8(&head) {
                                let (scrubbed_txt, _) = scrub_text_slice(txt, &st.secrets);
                                Bytes::from(scrubbed_txt)
                            } else {
                                Bytes::from(head)
                            };
                            return Some((Ok::<_, Infallible>(Frame::data(out_bytes)), st));
                        }
                    }
                }
                Some(Err(_)) | None => {
                    st.done = true;
                    if !st.pending.is_empty() {
                        let tail = std::mem::take(&mut st.pending);
                        let out_bytes = if let Ok(txt) = std::str::from_utf8(&tail) {
                            let (scrubbed_txt, _) = scrub_text_slice(txt, &st.secrets);
                            Bytes::from(scrubbed_txt)
                        } else {
                            Bytes::from(tail)
                        };
                        return Some((Ok::<_, Infallible>(Frame::data(out_bytes)), st));
                    }
                    return None;
                }
            }
        }
    });

    StreamBody::new(s).boxed()
}

#[allow(clippy::too_many_arguments)]
async fn forward_to_override_addr(
    scheme: &str,
    sni_host: &str,
    addr: SocketAddr,
    method: &str,
    path_and_query: &str,
    mut headers: http::HeaderMap,
    body: Bytes,
    state: &Arc<BrokerState>,
) -> Result<Response<Incoming>> {
    let tcp = tokio::net::TcpStream::connect(addr).await?;
    if let Ok(hv) = http::HeaderValue::from_str(sni_host) {
        headers.insert(http::header::HOST, hv);
    }

    let mut req_builder = Request::builder().method(method).uri(path_and_query);
    if let Some(hm) = req_builder.headers_mut() {
        *hm = headers;
    }
    let out_req = req_builder.body(Full::new(body))?;

    if scheme == "https" {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        root_store.add(state.ca.ca_cert_der())?;

        let tls_cfg = rustls::ClientConfig::builder_with_provider(parole_tls_provider(
            state.kx_preference,
        ))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(root_store)
            .with_no_client_auth();

        let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
        let server_name = rustls::pki_types::ServerName::try_from(sni_host.to_string())?;
        let tls_stream = connector.connect(server_name, tcp).await?;

        let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
            .preserve_header_case(true)
            .handshake(TokioIo::new(tls_stream))
            .await?;
        tokio::spawn(async move {
            let _ = conn.with_upgrades().await;
        });
        Ok(sender.send_request(out_req).await?)
    } else {
        let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
            .preserve_header_case(true)
            .handshake(TokioIo::new(tcp))
            .await?;
        tokio::spawn(async move {
            let _ = conn.with_upgrades().await;
        });
        Ok(sender.send_request(out_req).await?)
    }
}

fn path_only(pq: &str) -> String {
    pq.split('?').next().unwrap_or(pq).to_string()
}

fn normalize_host_header(scheme: &str, host: &str) -> String {
    if scheme == "https" {
        host.strip_suffix(":443").unwrap_or(host).to_string()
    } else if scheme == "http" {
        host.strip_suffix(":80").unwrap_or(host).to_string()
    } else {
        host.to_string()
    }
}

/// HTTP 423 for a request whose approval nobody has answered yet. The body tells the agent, in
/// plain words, to keep working and retry; `Retry-After` gives HTTP clients a hint.
fn approval_pending_response(p: &crate::touchid::PendingApproval) -> Response<ProxyBody> {
    let payload = serde_json::json!({
        "error": {
            "code": "parole_approval_pending",
            "message": p.agent_message(),
            "approval_id": p.id,
            "status_url": format!("http://{}/{}", crate::touchid::APPROVALS_HOST, p.id),
            "enforced_by": "parole"
        }
    });
    let bytes = Bytes::from(serde_json::to_vec_pretty(&payload).unwrap_or_default());
    Response::builder()
        .status(StatusCode::LOCKED)
        .header(http::header::CONTENT_TYPE, "application/json")
        .header(http::header::RETRY_AFTER, "60")
        .header("x-parole-blocked", "parole_approval_pending")
        .header("x-parole-approval-id", p.id.as_str())
        .body(full_body(bytes))
        .unwrap()
}

/// `http://approvals.parole.invalid/` answered by the proxy itself: the calling agent's pending
/// approvals (`GET /`) or one of them (`GET /<id>?wait=<secs>`, waiting up to 600 s for an answer).
/// Read-only: nothing here can approve anything.
async fn approvals_endpoint(
    method: &str,
    path_and_query: &str,
    state: &Arc<BrokerState>,
    ctx: &ClientCtx,
) -> Response<ProxyBody> {
    if method != "GET" {
        return json_error_response(
            StatusCode::METHOD_NOT_ALLOWED,
            "parole_approvals_read_only",
            "Approvals can only be read here; the user answers them on the Mac.",
        );
    }
    let agent = ctx.agent_name();
    let (path, query) = path_and_query.split_once('?').unwrap_or((path_and_query, ""));
    let id = path.trim_matches('/');
    let body = if id.is_empty() {
        let list = state.touchid.pending(Some(agent.as_deref()));
        let items: Vec<_> = list
            .iter()
            .map(|p| serde_json::json!({"approval": p, "message": p.agent_message()}))
            .collect();
        serde_json::json!({ "pending": items })
    } else {
        let wait = query
            .split('&')
            .find_map(|kv| kv.strip_prefix("wait="))
            .and_then(|v| v.parse::<u64>().ok())
            .map(|w| std::time::Duration::from_secs(w.min(600)));
        match state.touchid.pending_by_id(id, wait).await {
            Some(p) if p.belongs_to(agent.as_deref()) => {
                serde_json::json!({"approval": p, "message": p.agent_message()})
            }
            _ => {
                return json_error_response(
                    StatusCode::NOT_FOUND,
                    "parole_approval_unknown",
                    "No such approval for this agent: it was already used by a retry, or it expired. Retry the original request.",
                )
            }
        }
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(full_body(Bytes::from(serde_json::to_vec_pretty(&body).unwrap_or_default())))
        .unwrap()
}

fn json_error_response(status: StatusCode, code: &str, message: &str) -> Response<ProxyBody> {
    let payload = serde_json::json!({
        "error": {
            "code": code,
            "message": message,
            "enforced_by": "parole"
        }
    });
    let bytes = Bytes::from(serde_json::to_vec_pretty(&payload).unwrap_or_default());
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json")
        .header("x-parole-blocked", code)
        .body(full_body(bytes))
        .unwrap()
}
