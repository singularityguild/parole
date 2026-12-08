//! Remote approver: ask a human through an HTTPS approval service instead of the local Touch ID
//! sheet. Protocol: `docs/remote-approval-spec.md`.
//!
//! Design rules (see THREAT_MODEL.md, "Remote approver"):
//! * **Fail closed.** Only an authentic reply with `status == "approved"` approves. Unreachable
//!   service, timeout, denial, expiry, malformed or mismatching reply, missing credential, bad
//!   configuration: all of them block the action. Nothing here ever auto-approves.
//! * **Hash binding.** The request carries the SHA-256 of the exact action
//!   (`source \n action \n details \n risk`). The service must echo it on create and on every
//!   poll; a different hash, id or echoed field is a refusal.
//! * **Credential by name.** The config names a secret in Parole's own vault. Its value is read
//!   only to build the `Authorization` header and is never logged, audited or returned.
//! * **Audit.** Every request and every outcome goes through the audit sink.

use crate::alerts::redact_secrets;
use crate::events::{EventVerdict, WiretapEvent};
use crate::vault::SecretRecord;
use bytes::Bytes;
use chrono::Utc;
use http_body_util::{BodyExt, Full, Limited};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::time::{Duration, Instant};

pub const DEFAULT_TIMEOUT_SECS: u64 = 300;
pub const DEFAULT_POLL_INTERVAL_SECS: u64 = 3;
pub const MAX_ACTION_CHARS: usize = 300;
const MAX_REPLY_BYTES: usize = 64 * 1024;
const MAX_CONSECUTIVE_POLL_ERRORS: u32 = 3;

/// Which backend answers approvals (`[approval] approver`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ApproverKind {
    /// The macOS prompt (Touch ID, Apple Watch, login password). Default.
    #[default]
    Touchid,
    /// An HTTPS approval service (`[approval.remote]`).
    Remote,
    /// Your phone, paired with `parole approver pair`, through the parole.sh relay. The Mac
    /// verifies the phone's passkey assertion itself (`[approval.phone]`).
    Phone,
}

/// What to do when the remote service cannot give an answer (unreachable, timeout, bad reply).
/// A denial is never retried locally.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Fallback {
    /// Block the action. Default.
    #[default]
    None,
    /// Ask the local Touch ID prompt instead. Only when the user says so.
    Touchid,
}

/// `[approval.remote]`. Read from the global policy only: a project file cannot point approvals
/// at a different service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RemoteApproverConfig {
    /// Collection endpoint, e.g. `https://approvals.example.com/api/approvals`. `https` only
    /// (plain `http` is accepted for loopback hosts, for local services and tests).
    pub url: Option<String>,
    /// NAME of a secret in Parole's vault holding the bearer token. Never the token itself.
    pub credential: Option<String>,
    /// Give up (and block) after this many seconds. Default 300.
    pub timeout_secs: u64,
    /// Seconds between polls. Default 3.
    pub poll_interval_secs: u64,
    /// `none` (default) or `touchid`, used only when no answer could be obtained.
    pub fallback: Fallback,
    /// `source` field sent to the service. Default `parole`.
    pub source: String,
    /// Non-secret static headers the service wants (never put a token here).
    pub extra_headers: BTreeMap<String, String>,
    /// If not empty, the reply's `method` must be one of these (e.g. `["passkey"]`); a reply with
    /// another or no method is refused.
    pub accepted_methods: Vec<String>,
    /// `parole_request_approval` limit: requests per rolling hour.
    pub mcp_max_per_hour: u32,
    /// `parole_request_approval` limit: minimum seconds between requests.
    pub mcp_min_interval_secs: u64,
}

impl Default for RemoteApproverConfig {
    fn default() -> Self {
        Self {
            url: None,
            credential: None,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            poll_interval_secs: DEFAULT_POLL_INTERVAL_SECS,
            fallback: Fallback::None,
            source: "parole".into(),
            extra_headers: BTreeMap::new(),
            accepted_methods: Vec::new(),
            mcp_max_per_hour: 6,
            mcp_min_interval_secs: 30,
        }
    }
}

impl RemoteApproverConfig {
    /// Checks the settings that decide whether a request may even be sent.
    pub fn validate(&self) -> Result<(), String> {
        let url = self.url.as_deref().ok_or("[approval.remote] url is not set")?;
        let (https, host) = split_url(url).ok_or("[approval.remote] url is not a valid http(s) URL")?;
        if !https && !is_loopback_host(&host) {
            return Err("[approval.remote] url must be https (http is only allowed for loopback)".into());
        }
        match self.credential.as_deref() {
            Some(c) if !c.trim().is_empty() => {}
            _ => return Err("[approval.remote] credential (a vault secret NAME) is not set".into()),
        }
        if self.timeout_secs == 0 {
            return Err("[approval.remote] timeout_secs must be above 0".into());
        }
        Ok(())
    }
}

fn split_url(url: &str) -> Option<(bool, String)> {
    let u = url::Url::parse(url).ok()?;
    let https = match u.scheme() {
        "https" => true,
        "http" => false,
        _ => return None,
    };
    if !u.username().is_empty() || u.password().is_some() {
        return None; // credentials never go in the URL
    }
    Some((https, u.host_str()?.to_string()))
}

fn is_loopback_host(h: &str) -> bool {
    let h = h.trim_matches(|c| c == '[' || c == ']');
    h.eq_ignore_ascii_case("localhost") || h == "127.0.0.1" || h == "::1"
}

/// How the question is answered, as far as the caller is concerned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteOutcome {
    Approved { method: Option<String> },
    Denied,
    Expired,
    /// No trustworthy answer (unreachable, malformed, mismatching hash…). The string is a
    /// short reason without secrets. Treated as "not approved".
    Failed(String),
}

impl RemoteOutcome {
    pub fn is_approved(&self) -> bool {
        matches!(self, RemoteOutcome::Approved { .. })
    }
}

/// What gets asked. `details` is shown to the human and hashed with everything else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalAsk {
    pub source: String,
    pub action: String,
    pub details: String,
    pub risk: String,
}

/// `sha256(source \n action \n details \n risk)` as lowercase hex: the binding between the
/// question and the answer.
pub fn action_hash(a: &ApprovalAsk) -> String {
    let mut h = Sha256::new();
    h.update(format!("{}\n{}\n{}\n{}", a.source, a.action, a.details, a.risk).as_bytes());
    hex::encode(h.finalize())
}

pub fn valid_risk(r: &str) -> bool {
    matches!(r, "low" | "medium" | "high" | "critical")
}

/// One line, at most [`MAX_ACTION_CHARS`] characters, control characters removed.
pub fn clean_action(s: &str) -> String {
    let one: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if one.chars().count() <= MAX_ACTION_CHARS {
        one
    } else {
        let mut t: String = one.chars().take(MAX_ACTION_CHARS - 1).collect();
        t.push('…');
        t
    }
}

type BoxFut<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// HTTP used by the approver; tests replace it.
pub trait ApprovalTransport: Send + Sync {
    /// `method` is `POST` or `GET`. Returns the status and the (size-capped) body.
    fn send(
        &self,
        method: &'static str,
        url: String,
        headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
        timeout: Duration,
    ) -> BoxFut<Result<(u16, Vec<u8>), String>>;
}

/// Real transport: hyper + rustls (webpki roots). Does not follow redirects, so the token is
/// only ever sent to the configured URL.
pub struct HttpTransport;

impl ApprovalTransport for HttpTransport {
    fn send(
        &self,
        method: &'static str,
        url: String,
        headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
        timeout: Duration,
    ) -> BoxFut<Result<(u16, Vec<u8>), String>> {
        Box::pin(async move {
            let connector = hyper_rustls::HttpsConnectorBuilder::new()
                .with_webpki_roots()
                .https_or_http()
                .enable_http1()
                .build();
            let client: hyper_util::client::legacy::Client<_, Full<Bytes>> =
                hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
                    .build(connector);
            let mut req = http::Request::builder().method(method).uri(&url);
            for (k, v) in &headers {
                req = req.header(k, v);
            }
            let req = req
                .body(Full::new(Bytes::from(body.unwrap_or_default())))
                .map_err(|_| "could not build the request".to_string())?;
            let fut = async {
                let resp = client.request(req).await.map_err(|_| "connection failed".to_string())?;
                let status = resp.status().as_u16();
                let collected = Limited::new(resp.into_body(), MAX_REPLY_BYTES)
                    .collect()
                    .await
                    .map_err(|_| "reply too large or unreadable".to_string())?;
                Ok::<_, String>((status, collected.to_bytes().to_vec()))
            };
            tokio::time::timeout(timeout, fut).await.map_err(|_| "request timed out".to_string())?
        })
    }
}

/// Timing knobs, separate from the config so tests can use milliseconds.
#[derive(Debug, Clone, Copy)]
pub struct Timing {
    pub timeout: Duration,
    pub poll_interval: Duration,
}

impl Timing {
    pub fn from_config(c: &RemoteApproverConfig) -> Self {
        Self {
            timeout: Duration::from_secs(c.timeout_secs),
            poll_interval: Duration::from_secs(c.poll_interval_secs.max(1)),
        }
    }
}

fn event(verdict: EventVerdict, status: u16, ask: &ApprovalAsk, reason: String) -> WiretapEvent {
    WiretapEvent {
        timestamp: Utc::now(),
        verdict,
        method: "APPROVAL".into(),
        host: "remote-approver".into(),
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

fn id_string(v: &Value) -> Option<String> {
    let s = match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => return None,
    };
    let ok = !s.is_empty() && s.len() <= 64 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    ok.then_some(s)
}

enum Status {
    Pending,
    Approved(Option<String>),
    Denied,
    Expired,
}

/// Checks a create or poll reply against what was asked. Any doubt is an `Err`.
fn check_reply(
    reply: &Value,
    ask: &ApprovalAsk,
    hash: &str,
    expected_id: Option<&str>,
    cfg: &RemoteApproverConfig,
) -> Result<(String, Status), String> {
    let obj = reply.as_object().ok_or("reply is not a JSON object")?;
    let id = id_string(obj.get("id").ok_or("reply has no id")?).ok_or("reply id is malformed")?;
    if let Some(e) = expected_id {
        if e != id {
            return Err("reply id does not match the request".into());
        }
    }
    let got = obj.get("action_hash").and_then(Value::as_str).ok_or("reply has no action_hash")?;
    if !got.eq_ignore_ascii_case(hash) {
        return Err("reply action_hash does not match the action that was asked".into());
    }
    // Fields the service echoes must be exactly what was sent.
    for (k, want) in [("source", &ask.source), ("action", &ask.action), ("risk", &ask.risk)] {
        if let Some(v) = obj.get(k) {
            if v.as_str() != Some(want.as_str()) {
                return Err(format!("reply {} does not match the request", k));
            }
        }
    }
    if let Some(d) = obj.get("details") {
        if !d.is_null() && d.as_str() != Some(ask.details.as_str()) {
            return Err("reply details do not match the request".into());
        }
    }
    let status = obj.get("status").and_then(Value::as_str).ok_or("reply has no status")?;
    let st = match status {
        "pending" => Status::Pending,
        "denied" => Status::Denied,
        "expired" => Status::Expired,
        "approved" => {
            let method = obj.get("method").and_then(Value::as_str).map(str::to_string);
            if !cfg.accepted_methods.is_empty() {
                match &method {
                    Some(m) if cfg.accepted_methods.iter().any(|a| a == m) => {}
                    _ => return Err("approval method is not one this configuration accepts".into()),
                }
            }
            Status::Approved(method)
        }
        _ => return Err("reply status is not recognised".into()),
    };
    Ok((id, st))
}

fn parse_json(status: u16, body: &[u8], what: &str) -> Result<Value, String> {
    if !(200..300).contains(&status) {
        return Err(format!("{} returned HTTP {}", what, status));
    }
    serde_json::from_slice(body).map_err(|_| format!("{} reply is not valid JSON", what))
}

/// Asks the service and waits for the human. Never panics, never approves on error.
///
/// `token` is the bearer token (already read from the vault). `sink` receives the audit events
/// (one for the request, one for the outcome).
pub async fn request_approval(
    cfg: &RemoteApproverConfig,
    token: &str,
    transport: &dyn ApprovalTransport,
    ask: &ApprovalAsk,
    timing: Timing,
    sink: &(dyn Fn(WiretapEvent) + Send + Sync),
) -> RemoteOutcome {
    let hash = action_hash(ask);
    sink(event(
        EventVerdict::RemoteApprovalRequested,
        202,
        ask,
        format!("remote approval requested: risk={} action_hash={} action={:?}", ask.risk, hash, ask.action),
    ));
    let started = Instant::now();
    let outcome = run(cfg, token, transport, ask, &hash, timing, started).await;
    let (status, label) = match &outcome {
        RemoteOutcome::Approved { .. } => (200, "approved"),
        RemoteOutcome::Denied => (403, "denied"),
        RemoteOutcome::Expired => (408, "expired"),
        RemoteOutcome::Failed(_) => (502, "failed"),
    };
    let detail = match &outcome {
        RemoteOutcome::Approved { method } => format!(" method={}", method.as_deref().unwrap_or("unknown")),
        RemoteOutcome::Failed(r) => format!(" reason={}", r),
        _ => String::new(),
    };
    let verdict = if outcome.is_approved() {
        EventVerdict::RemoteApproved
    } else {
        EventVerdict::RemoteDenied
    };
    let mut ev = event(
        verdict,
        status,
        ask,
        format!("remote approval {}: action_hash={}{}", label, hash, detail),
    );
    ev.latency_ms = started.elapsed().as_millis() as u64;
    sink(ev);
    outcome
}

async fn run(
    cfg: &RemoteApproverConfig,
    token: &str,
    transport: &dyn ApprovalTransport,
    ask: &ApprovalAsk,
    hash: &str,
    timing: Timing,
    started: Instant,
) -> RemoteOutcome {
    if let Err(e) = cfg.validate() {
        return RemoteOutcome::Failed(e);
    }
    if token.is_empty() {
        return RemoteOutcome::Failed("the credential is empty".into());
    }
    if ask.action.is_empty() || ask.action.chars().count() > MAX_ACTION_CHARS || ask.action.contains('\n') {
        return RemoteOutcome::Failed("action must be one line of 1-300 characters".into());
    }
    if !valid_risk(&ask.risk) {
        return RemoteOutcome::Failed("risk must be low, medium, high or critical".into());
    }
    let base = cfg.url.clone().unwrap_or_default().trim_end_matches('/').to_string();
    let mut headers = vec![
        ("authorization".to_string(), format!("Bearer {}", token)),
        ("content-type".to_string(), "application/json".to_string()),
        ("accept".to_string(), "application/json".to_string()),
    ];
    for (k, v) in &cfg.extra_headers {
        if !k.eq_ignore_ascii_case("authorization") {
            headers.push((k.clone(), v.clone()));
        }
    }
    let call_timeout = |started: Instant| {
        timing
            .timeout
            .saturating_sub(started.elapsed())
            .min(Duration::from_secs(15))
            .max(Duration::from_millis(50))
    };

    let body = json!({
        "source": ask.source,
        "action": ask.action,
        "details": ask.details,
        "risk": ask.risk,
        "expires_in": timing.timeout.as_secs().max(1),
        "action_hash": hash,
    });
    let (st, bytes) = match transport
        .send("POST", base.clone(), headers.clone(), Some(body.to_string().into_bytes()), call_timeout(started))
        .await
    {
        Ok(r) => r,
        Err(e) => return RemoteOutcome::Failed(format!("could not create the approval: {}", e)),
    };
    let created = match parse_json(st, &bytes, "create").and_then(|v| check_reply(&v, ask, hash, None, cfg)) {
        Ok(c) => c,
        Err(e) => return RemoteOutcome::Failed(e),
    };
    let (id, mut status) = created;
    let poll_url = format!("{}/{}", base, id);
    let mut errors = 0u32;
    loop {
        match status {
            Status::Approved(method) => return RemoteOutcome::Approved { method },
            Status::Denied => return RemoteOutcome::Denied,
            Status::Expired => return RemoteOutcome::Expired,
            Status::Pending => {}
        }
        if started.elapsed() >= timing.timeout {
            return RemoteOutcome::Expired;
        }
        let wait = timing.poll_interval.min(timing.timeout.saturating_sub(started.elapsed()));
        tokio::time::sleep(wait).await;
        match transport.send("GET", poll_url.clone(), headers.clone(), None, call_timeout(started)).await {
            Ok((st, bytes)) => {
                match parse_json(st, &bytes, "poll").and_then(|v| check_reply(&v, ask, hash, Some(&id), cfg)) {
                    Ok((_, s)) => {
                        errors = 0;
                        status = s;
                    }
                    // A malformed or mismatching reply is never retried.
                    Err(e) => return RemoteOutcome::Failed(e),
                }
            }
            Err(e) => {
                errors += 1;
                if errors >= MAX_CONSECUTIVE_POLL_ERRORS {
                    return RemoteOutcome::Failed(format!("approval service unreachable while waiting: {}", e));
                }
            }
        }
    }
}

/// Reads the credential named by the config from Parole's vault, plus every vaulted secret (so
/// text bound for the service can be redacted). Fails closed.
pub fn load_credential(home: &Path, name: &str) -> Result<(String, Vec<SecretRecord>), String> {
    let vault = crate::vault::VaultStore::open(home).map_err(|_| "vault is not readable".to_string())?;
    let secrets = vault.list_secrets().map_err(|_| "vault is not readable".to_string())?;
    let rec = secrets
        .iter()
        .find(|s| s.name == name)
        .ok_or_else(|| format!("credential '{}' is not in the vault", name))?;
    Ok((rec.real_value.clone(), secrets))
}

/// Every vaulted secret, so text bound for an approver can be redacted. Fails closed.
pub fn load_all_secrets(home: &Path) -> Result<Vec<SecretRecord>, String> {
    let vault = crate::vault::VaultStore::open(home).map_err(|_| "vault is not readable".to_string())?;
    vault.list_secrets().map_err(|_| "vault is not readable".to_string())
}

/// Builds the question for a gate prompt: the summary is cleaned, and every vaulted value is
/// removed from it before it leaves the machine.
pub fn ask_for_scope(
    cfg: &RemoteApproverConfig,
    summary: &str,
    scope_key: &str,
    risk: &str,
    secrets: &[SecretRecord],
) -> ApprovalAsk {
    ApprovalAsk {
        source: cfg.source.clone(),
        action: clean_action(&redact_secrets(summary, secrets)),
        details: clean_action(&redact_secrets(&format!("scope: {}", scope_key), secrets)),
        risk: risk.to_string(),
    }
}

/// Persistent rate limit for `parole_request_approval`: at most `max_per_hour` requests in a
/// rolling hour and `min_interval` between two. State lives in a small file so restarting the
/// MCP server does not reset it. Any I/O problem refuses the request.
pub struct RateLimiter {
    pub path: std::path::PathBuf,
    pub max_per_hour: u32,
    pub min_interval_secs: u64,
}

impl RateLimiter {
    /// Records a request at `now` (unix seconds) or says how many seconds to wait.
    pub fn check_and_record(&self, now: u64) -> Result<(), u64> {
        let mut times: Vec<u64> = match std::fs::read_to_string(&self.path) {
            Ok(s) => serde_json::from_str(&s).map_err(|_| 3600u64)?, // corrupt state: refuse
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(_) => return Err(3600),
        };
        times.retain(|t| now.saturating_sub(*t) < 3600);
        if self.max_per_hour == 0 {
            return Err(3600);
        }
        if let Some(last) = times.iter().max() {
            let since = now.saturating_sub(*last);
            if since < self.min_interval_secs {
                return Err(self.min_interval_secs - since);
            }
        }
        if times.len() as u32 >= self.max_per_hour {
            let oldest = *times.iter().min().unwrap_or(&now);
            return Err((3600 - now.saturating_sub(oldest)).max(1));
        }
        times.push(now);
        let data = serde_json::to_string(&times).map_err(|_| 3600u64)?;
        if let Some(dir) = self.path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        std::fs::write(&self.path, data).map_err(|_| 3600u64)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use parking_lot::Mutex;
    use std::sync::Arc;

    fn cfg() -> RemoteApproverConfig {
        RemoteApproverConfig {
            url: Some("https://approve.example.com/api/approvals".into()),
            credential: Some("APPROVER_TOKEN".into()),
            ..Default::default()
        }
    }

    fn ask() -> ApprovalAsk {
        ApprovalAsk { source: "parole".into(), action: "Delete bucket prod".into(), details: "scope: aws:delete:s3".into(), risk: "high".into() }
    }

    fn timing() -> Timing {
        Timing { timeout: Duration::from_millis(400), poll_interval: Duration::from_millis(10) }
    }

    /// Scripted service: each call pops the next reply; records what it saw.
    struct Script {
        replies: Mutex<Vec<Result<(u16, Value), String>>>,
        seen: Mutex<Vec<(String, String, Vec<(String, String)>)>>,
    }
    impl Script {
        fn new(r: Vec<Result<(u16, Value), String>>) -> Arc<Self> {
            Arc::new(Self { replies: Mutex::new(r), seen: Mutex::new(vec![]) })
        }
    }
    impl ApprovalTransport for Arc<Script> {
        fn send(&self, method: &'static str, url: String, headers: Vec<(String, String)>, _b: Option<Vec<u8>>, _t: Duration) -> BoxFut<Result<(u16, Vec<u8>), String>> {
            self.seen.lock().push((method.into(), url, headers));
            let mut q = self.replies.lock();
            let r = if q.len() > 1 { q.remove(0) } else { q.first().cloned().unwrap_or(Err("no reply".into())) };
            Box::pin(async move { r.map(|(s, v)| (s, v.to_string().into_bytes())) })
        }
    }

    fn reply(status: &str) -> Value {
        json!({"id": 17, "status": status, "action_hash": action_hash(&ask())})
    }

    async fn go(s: &Arc<Script>, c: &RemoteApproverConfig) -> (RemoteOutcome, Vec<WiretapEvent>) {
        let evs = Arc::new(Mutex::new(Vec::new()));
        let e2 = evs.clone();
        let out = request_approval(c, "tok-SECRET", s, &ask(), timing(), &move |e| e2.lock().push(e)).await;
        let v = evs.lock().clone();
        (out, v)
    }

    #[tokio::test]
    async fn approved_flow_and_audit() {
        let s = Script::new(vec![Ok((201, reply("pending"))), Ok((200, reply("pending"))), Ok((200, {
            let mut r = reply("approved");
            r["method"] = json!("passkey");
            r
        }))]);
        let (out, evs) = go(&s, &cfg()).await;
        assert_eq!(out, RemoteOutcome::Approved { method: Some("passkey".into()) });
        assert_eq!(evs.len(), 2);
        assert_eq!(evs[0].verdict, EventVerdict::RemoteApprovalRequested);
        assert_eq!(evs[1].verdict, EventVerdict::RemoteApproved);
        assert!(evs[0].reason.contains(&action_hash(&ask())));
        // The token is sent as a header and appears nowhere in the audit trail.
        for e in &evs {
            assert!(!serde_json::to_string(e).unwrap().contains("tok-SECRET"));
        }
        let seen = s.seen.lock();
        assert_eq!(seen[0].0, "POST");
        assert_eq!(seen[1].1, "https://approve.example.com/api/approvals/17");
        assert!(seen[0].2.iter().any(|(k, v)| k == "authorization" && v == "Bearer tok-SECRET"));
    }

    #[tokio::test]
    async fn denied_and_expired_block() {
        let s = Script::new(vec![Ok((201, reply("pending"))), Ok((200, reply("denied")))]);
        let (out, evs) = go(&s, &cfg()).await;
        assert_eq!(out, RemoteOutcome::Denied);
        assert_eq!(evs[1].verdict, EventVerdict::RemoteDenied);
        let s = Script::new(vec![Ok((201, reply("expired")))]);
        assert_eq!(go(&s, &cfg()).await.0, RemoteOutcome::Expired);
    }

    #[tokio::test]
    async fn timeout_is_expired_not_approved() {
        let s = Script::new(vec![Ok((201, reply("pending")))]); // pending forever
        let (out, evs) = go(&s, &cfg()).await;
        assert_eq!(out, RemoteOutcome::Expired);
        assert_eq!(evs[1].verdict, EventVerdict::RemoteDenied);
    }

    #[tokio::test]
    async fn unreachable_service_fails_closed() {
        let s = Script::new(vec![Err("connection failed".into())]);
        let (out, evs) = go(&s, &cfg()).await;
        assert!(matches!(out, RemoteOutcome::Failed(_)));
        assert_eq!(evs[1].verdict, EventVerdict::RemoteDenied);
        // Poll errors: blocked after repeated failures.
        let s = Script::new(vec![Ok((201, reply("pending"))), Err("connection failed".into())]);
        assert!(matches!(go(&s, &cfg()).await.0, RemoteOutcome::Failed(_)));
    }

    #[tokio::test]
    async fn malformed_and_http_errors_fail_closed() {
        for r in [
            Ok((500, json!({}))),
            Ok((401, reply("approved"))),
            Ok((200, json!("approved"))),
            Ok((200, json!({"id": 17, "status": "approved"}))), // no hash
            Ok((200, json!({"id": 17, "action_hash": action_hash(&ask())}))), // no status
            Ok((200, json!({"id": "../x", "status": "approved", "action_hash": action_hash(&ask())}))),
            Ok((200, reply("granted"))), // unknown status
        ] {
            let s = Script::new(vec![r]);
            assert!(matches!(go(&s, &cfg()).await.0, RemoteOutcome::Failed(_)));
        }
    }

    #[tokio::test]
    async fn hash_binding_is_enforced() {
        // Wrong hash on create.
        let mut bad = reply("approved");
        bad["action_hash"] = json!(action_hash(&ApprovalAsk { action: "Something harmless".into(), ..ask() }));
        let s = Script::new(vec![Ok((201, bad.clone()))]);
        assert!(matches!(go(&s, &cfg()).await.0, RemoteOutcome::Failed(_)));
        // Right on create, swapped on the poll that says "approved".
        let s = Script::new(vec![Ok((201, reply("pending"))), Ok((200, bad))]);
        assert!(matches!(go(&s, &cfg()).await.0, RemoteOutcome::Failed(_)));
        // The service echoes a different action text with a valid-looking hash.
        let mut echo = reply("approved");
        echo["action"] = json!("Delete bucket staging");
        let s = Script::new(vec![Ok((201, echo))]);
        assert!(matches!(go(&s, &cfg()).await.0, RemoteOutcome::Failed(_)));
        // A different approval id on poll.
        let mut other = reply("approved");
        other["id"] = json!(99);
        let s = Script::new(vec![Ok((201, reply("pending"))), Ok((200, other))]);
        assert!(matches!(go(&s, &cfg()).await.0, RemoteOutcome::Failed(_)));
        // Hash covers every field.
        let a = ask();
        for b in [
            ApprovalAsk { source: "x".into(), ..a.clone() },
            ApprovalAsk { details: "x".into(), ..a.clone() },
            ApprovalAsk { risk: "low".into(), ..a.clone() },
        ] {
            assert_ne!(action_hash(&a), action_hash(&b));
        }
    }

    #[tokio::test]
    async fn accepted_methods_are_enforced() {
        let mut c = cfg();
        c.accepted_methods = vec!["passkey".into()];
        let mut r = reply("approved");
        r["method"] = json!("session");
        assert!(matches!(go(&Script::new(vec![Ok((201, r))]), &c).await.0, RemoteOutcome::Failed(_)));
        assert!(matches!(go(&Script::new(vec![Ok((201, reply("approved")))]), &c).await.0, RemoteOutcome::Failed(_)));
    }

    #[tokio::test]
    async fn bad_config_and_inputs_never_send() {
        let mut c = cfg();
        c.url = Some("http://approve.example.com/a".into());
        let s = Script::new(vec![Ok((201, reply("approved")))]);
        assert!(matches!(go(&s, &c).await.0, RemoteOutcome::Failed(_)));
        assert!(s.seen.lock().is_empty());
        for bad in [None, Some("ftp://x/y".to_string()), Some("https://user:pw@x/y".to_string())] {
            let mut c = cfg();
            c.url = bad;
            assert!(c.validate().is_err());
        }
        let mut c = cfg();
        c.credential = None;
        assert!(c.validate().is_err());
        c.credential = Some("  ".into());
        assert!(c.validate().is_err());
        // loopback http is fine
        let mut c = cfg();
        c.url = Some("http://127.0.0.1:8787/api/approvals".into());
        assert!(c.validate().is_ok());
        // invalid risk / empty token
        let s = Script::new(vec![Ok((201, reply("approved")))]);
        let out = request_approval(&cfg(), "", &s, &ask(), timing(), &|_| {}).await;
        assert!(matches!(out, RemoteOutcome::Failed(_)));
        let out = request_approval(&cfg(), "t", &s, &ApprovalAsk { risk: "urgent".into(), ..ask() }, timing(), &|_| {}).await;
        assert!(matches!(out, RemoteOutcome::Failed(_)));
        assert!(s.seen.lock().is_empty());
    }

    #[test]
    fn summaries_are_cleaned_and_redacted() {
        assert_eq!(clean_action("a\nb\t c"), "a b c");
        assert_eq!(clean_action(&"x".repeat(1000)).chars().count(), MAX_ACTION_CHARS);
    }

    #[test]
    fn rate_limiter_enforces_interval_and_hourly_cap() {
        let dir = std::env::temp_dir().join(format!("parole-rl-{}", uuid::Uuid::new_v4()));
        let rl = RateLimiter { path: dir.join("rate.json"), max_per_hour: 3, min_interval_secs: 30 };
        assert!(rl.check_and_record(1000).is_ok());
        assert!(rl.check_and_record(1010).is_err()); // too soon
        assert!(rl.check_and_record(1040).is_ok());
        assert!(rl.check_and_record(1080).is_ok());
        let wait = rl.check_and_record(1200).unwrap_err(); // cap reached
        assert!(wait > 0 && wait <= 3600);
        // Persisted: a new limiter on the same file still refuses.
        let rl2 = RateLimiter { path: dir.join("rate.json"), max_per_hour: 3, min_interval_secs: 30 };
        assert!(rl2.check_and_record(1300).is_err());
        // Window slides.
        assert!(rl2.check_and_record(1000 + 3700).is_ok());
        // Corrupt state or zero cap refuses.
        std::fs::write(dir.join("rate.json"), "garbage").unwrap();
        assert!(rl.check_and_record(9999).is_err());
        let zero = RateLimiter { path: dir.join("z.json"), max_per_hour: 0, min_interval_secs: 0 };
        assert!(zero.check_and_record(1).is_err());
    }
}
