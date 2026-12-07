//! Taint mode (after CaMeL, arXiv 2503.18813, and FIDES, arXiv 2505.23643): once an agent has
//! read untrusted content through the proxy (a GitHub issue, a web page, a raw file, any host no
//! secret is pinned to), a prompt injection in it may be steering the agent. From then on risky
//! calls (mutations of pinned hosts, credentialed calls to other hosts, deletes, merges,
//! payments) need Touch ID even when a lease exists, and the prompt says what was read.
//!
//! Taint is per client: all local `parole run` agents share one state (they share the loopback
//! listener), each remote agent has its own. It clears when the last local session ends, or with
//! `parole taint clear`. Approvals coalesce per scope through `TouchIdGate::prompt_for_scope`,
//! and each taint period has its own epoch so leases from before the taint never apply.

use crate::events::TaintEntry;
use crate::policy::{normalize_http_path, TaintPolicy};
use crate::vault::host_matches_pattern;
use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Clone)]
pub struct TaintState {
    pub source_host: String,
    pub source_path: String,
    /// "an issue", "a web page", …
    pub what: String,
    pub since: DateTime<Utc>,
    pub epoch: u64,
}

impl TaintState {
    pub fn describe(&self) -> String {
        format!("after reading {} from {}{}", self.what, self.source_host, self.source_path)
    }
}

#[derive(Default)]
pub struct TaintTracker {
    by_client: Mutex<HashMap<Option<String>, TaintState>>,
    epoch: AtomicU64,
    sessions: Mutex<BTreeSet<u32>>,
}

impl TaintTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, client: &Option<String>) -> Option<TaintState> {
        self.by_client.lock().get(client).cloned()
    }

    /// Marks `client` tainted. Returns the new state if it was clean before (the first source
    /// is kept until the taint clears).
    pub fn mark(&self, client: &Option<String>, host: &str, path: &str, what: &str) -> Option<TaintState> {
        let mut m = self.by_client.lock();
        if m.contains_key(client) {
            return None;
        }
        let st = TaintState {
            source_host: host.to_string(),
            source_path: path.to_string(),
            what: what.to_string(),
            since: Utc::now(),
            epoch: self.epoch.fetch_add(1, Ordering::SeqCst) + 1,
        };
        m.insert(client.clone(), st.clone());
        Some(st)
    }

    pub fn clear(&self, client: &Option<String>) -> bool {
        self.by_client.lock().remove(client).is_some()
    }

    pub fn clear_all(&self) -> usize {
        let mut m = self.by_client.lock();
        let n = m.len();
        m.clear();
        n
    }

    pub fn list(&self) -> Vec<TaintEntry> {
        self.by_client
            .lock()
            .iter()
            .map(|(k, v)| TaintEntry {
                agent: k.clone(),
                source: v.describe(),
                since: v.since,
            })
            .collect()
    }

    pub fn session_start(&self, pid: u32) {
        self.sessions.lock().insert(pid);
    }

    /// Ends a `parole run` session. When no live local session remains, local taint clears.
    /// Returns true if it cleared.
    pub fn session_end(&self, pid: u32) -> bool {
        let mut s = self.sessions.lock();
        s.remove(&pid);
        s.retain(|p| pid_alive(*p));
        if s.is_empty() {
            drop(s);
            return self.clear(&None);
        }
        false
    }
}

#[cfg(unix)]
fn pid_alive(pid: u32) -> bool {
    // SAFETY: kill(pid, 0) only checks for existence/permission. EPERM means it exists.
    let r = unsafe { libc::kill(pid as libc::pid_t, 0) };
    r == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[cfg(not(unix))]
fn pid_alive(_pid: u32) -> bool {
    true
}

fn clean_host(host: &str) -> String {
    host.split(':').next().unwrap_or(host).to_ascii_lowercase()
}

/// JSON-RPC methods whose responses carry only a remote MCP server's own metadata (capabilities,
/// tool and prompt lists), not content a third party can write.
const MCP_METADATA_METHODS: &[&str] = &[
    "initialize",
    "ping",
    "tools/list",
    "prompts/list",
    "resources/list",
    "resources/templates/list",
    "logging/setLevel",
    // MCP 2026-07-28: capability discovery and the server-to-client notification stream.
    "server/discover",
    "subscriptions/listen",
];

/// True when `body` is a JSON-RPC message (or batch) to an MCP server made only of handshake,
/// listing and notification calls. Reading the response then does not taint the session; a
/// `tools/call`, `resources/read` or `prompts/get` response still does. A client connecting to
/// its configured remote MCP servers at startup would otherwise taint every session.
pub fn is_mcp_metadata_request(body: &[u8]) -> bool {
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(body) else {
        return false;
    };
    let items: Vec<serde_json::Value> = match v {
        serde_json::Value::Array(a) if !a.is_empty() => a,
        serde_json::Value::Array(_) => return false,
        other => vec![other],
    };
    items.iter().all(|m| {
        if m.get("jsonrpc").and_then(|x| x.as_str()) != Some("2.0") {
            return false;
        }
        match m.get("method").and_then(|x| x.as_str()) {
            Some(method) => method.starts_with("notifications/") || MCP_METADATA_METHODS.contains(&method),
            // A JSON-RPC response sent by the client (e.g. to a server's ping) carries no method.
            None => m.get("result").is_some() || m.get("error").is_some(),
        }
    })
}

/// True when `body` parses as a JSON-RPC 2.0 message or non-empty batch.
pub fn is_jsonrpc(body: &[u8]) -> bool {
    match serde_json::from_slice::<serde_json::Value>(body) {
        Ok(serde_json::Value::Array(a)) => {
            !a.is_empty() && a.iter().all(|m| m.get("jsonrpc").and_then(|x| x.as_str()) == Some("2.0"))
        }
        Ok(m) => m.get("jsonrpc").and_then(|x| x.as_str()) == Some("2.0"),
        Err(_) => false,
    }
}

/// Responses that never taint, whatever the host: an MCP server's own metadata
/// ([`is_mcp_metadata_request`]), a server's error reply to a JSON-RPC call (4xx/5xx), and
/// `405 Method Not Allowed` to a GET (an MCP server without a server-to-client stream answers a
/// client's stream request this way).
pub fn skip_read_for_protocol_noise(mcp_metadata_only: bool, jsonrpc: bool, method: &str, status: u16) -> bool {
    mcp_metadata_only || (jsonrpc && status >= 400) || (method.eq_ignore_ascii_case("GET") && status == 405)
}

/// If reading this response taints the session, what was read ("an issue", "a web page", …).
pub fn classify_read(
    cfg: &TaintPolicy,
    method: &str,
    host: &str,
    path_and_query: &str,
    status: u16,
    content_type: &str,
    pinned: bool,
) -> Option<String> {
    if !cfg.enabled {
        return None;
    }
    let m = method.to_ascii_uppercase();
    if m == "HEAD" || m == "OPTIONS" || status == 204 || status == 304 {
        return None;
    }
    let h = clean_host(host);
    if cfg.trusted_read_hosts.iter().any(|p| host_matches_pattern(&h, p)) {
        return None;
    }
    let raw_path = path_and_query.split('?').next().unwrap_or(path_and_query);
    let path = normalize_http_path(raw_path).to_ascii_lowercase();
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();

    // Issue/PR/comment text is attacker-writable. Only reads count: the response to the
    // agent's own POST mostly echoes what it sent. (GraphQL reads are POSTs.)
    if h == "api.github.com" && path == "/graphql" {
        return Some("GitHub GraphQL data (issues, pull requests)".into());
    }
    if h == "api.github.com" && m == "GET" {
        if segs.len() >= 4 && segs[0] == "repos" {
            match segs[3] {
                "issues" => return Some("an issue".into()),
                "pulls" => return Some("a pull request".into()),
                "comments" => return Some("a comment".into()),
                "discussions" => return Some("a discussion".into()),
                _ => {}
            }
        }
        if segs.first() == Some(&"gists") {
            return Some("a gist".into());
        }
        if path.starts_with("/search/issues") || path.starts_with("/notifications") {
            return Some("issues".into());
        }
    }
    if matches!(
        h.as_str(),
        "raw.githubusercontent.com" | "gist.githubusercontent.com" | "gist.github.com"
    ) {
        return Some("raw repository content".into());
    }
    if cfg.untrusted_reads.iter().any(|r| r.matches(&m, &h, &path)) {
        return Some("untrusted content".into());
    }
    if content_type.to_ascii_lowercase().contains("text/html") {
        return Some("a web page".into());
    }
    if !pinned {
        return Some("content".into());
    }
    None
}

/// A risky call while tainted: `(scope class, label, short lease?)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiskyCall {
    /// Coalescing scope (without the taint epoch), e.g. `write:api.github.com`.
    pub scope: String,
    pub label: String,
    /// Per-action scopes (delete/merge/payment) use the short `lease_ttl_secs`; per-host scopes
    /// use `taint.approval_ttl_secs`.
    pub per_action: bool,
}

pub fn classify_risky(
    cfg: &TaintPolicy,
    method: &str,
    host: &str,
    path_and_query: &str,
    secrets_used: &[String],
    pinned: bool,
    taint: &TaintState,
) -> Option<RiskyCall> {
    if !cfg.enabled {
        return None;
    }
    let m = method.to_ascii_uppercase();
    let h = clean_host(host);
    if cfg.exempt_hosts.iter().any(|p| host_matches_pattern(&h, p)) {
        return None;
    }
    let raw_path = path_and_query.split('?').next().unwrap_or(path_and_query);
    let path = normalize_http_path(raw_path);
    let low = path.to_ascii_lowercase();
    let credentialed = !secrets_used.is_empty();

    if m == "DELETE" && (credentialed || pinned) {
        return Some(RiskyCall {
            scope: format!("delete:{}{}", h, path),
            label: format!("DELETE {}{}", h, path),
            per_action: true,
        });
    }
    if m != "GET" && m != "HEAD" && (low.ends_with("/merge") || low.ends_with("/merges")) {
        return Some(RiskyCall {
            scope: format!("merge:{}{}", h, path),
            label: format!("merge via {} {}{}", m, h, path),
            per_action: true,
        });
    }
    if m == "POST"
        && (h == "api.stripe.com" || h.ends_with(".stripe.com"))
        && [
            "/v1/refunds",
            "/v1/payouts",
            "/v1/transfers",
            "/v1/charges",
            "/v1/payment_intents",
            "/v1/subscriptions",
            "/v1/invoices",
        ]
        .iter()
        .any(|p| low == *p || low.starts_with(&format!("{}/", p)))
    {
        return Some(RiskyCall {
            scope: format!("payment:{}{}", h, path),
            label: format!("payment call {} {}{}", m, h, path),
            per_action: true,
        });
    }
    if cfg.risky.iter().any(|r| r.matches(&m, &h, &path)) {
        return Some(RiskyCall {
            scope: format!("rule:{}:{}{}", m, h, path),
            label: format!("{} {}{}", m, h, path),
            per_action: true,
        });
    }
    if pinned && cfg.risky_methods.iter().any(|x| x.eq_ignore_ascii_case(&m)) {
        return Some(RiskyCall {
            scope: format!("write:{}", h),
            label: format!("{} {}{}", m, h, path),
            per_action: false,
        });
    }
    if credentialed && h != clean_host(&taint.source_host) {
        return Some(RiskyCall {
            scope: format!("cred:{}", h),
            label: format!("{} {}{} with {}", m, h, path, secrets_used.join(", ")),
            per_action: false,
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_handshake_and_listing_do_not_count_as_reads_but_tool_calls_do() {
        assert!(is_mcp_metadata_request(br#"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{}}"#));
        assert!(is_mcp_metadata_request(br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#));
        assert!(is_mcp_metadata_request(br#"{"jsonrpc":"2.0","id":"p1","method":"server/discover","params":{}}"#));
        assert!(is_mcp_metadata_request(br#"{"jsonrpc":"2.0","id":"listen:0","method":"subscriptions/listen","params":{}}"#));
        assert!(is_mcp_metadata_request(br#"[{"jsonrpc":"2.0","id":1,"method":"tools/list"},{"jsonrpc":"2.0","id":2,"method":"prompts/list"}]"#));
        assert!(!is_mcp_metadata_request(br#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search"}}"#));
        assert!(!is_mcp_metadata_request(br#"[{"jsonrpc":"2.0","id":1,"method":"tools/list"},{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"x"}}]"#));
        assert!(!is_mcp_metadata_request(br#"{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"x"}}"#));
        assert!(!is_mcp_metadata_request(br#"{"method":"tools/list"}"#));
        assert!(!is_mcp_metadata_request(b"[]"));
        assert!(!is_mcp_metadata_request(b""));
        assert!(!is_mcp_metadata_request(b"not json"));
    }

    #[test]
    fn mcp_error_replies_and_stream_405_do_not_taint() {
        assert!(is_jsonrpc(br#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{}}"#));
        assert!(!is_jsonrpc(br#"{"query":"x"}"#));
        assert!(skip_read_for_protocol_noise(false, true, "POST", 400));
        assert!(!skip_read_for_protocol_noise(false, true, "POST", 200));
        assert!(skip_read_for_protocol_noise(false, false, "GET", 405));
        assert!(!skip_read_for_protocol_noise(false, false, "GET", 404));
        assert!(!skip_read_for_protocol_noise(false, false, "POST", 400));
        assert!(skip_read_for_protocol_noise(true, true, "POST", 200));
    }

    #[test]
    fn github_issue_reads_taint_but_repo_reads_do_not() {
        let cfg = TaintPolicy::default();
        let r = |p: &str| classify_read(&cfg, "GET", "api.github.com", p, 200, "application/json", true);
        assert_eq!(r("/repos/o/r/issues/1").as_deref(), Some("an issue"));
        assert_eq!(r("/repos/o/r/pulls/2/comments").as_deref(), Some("a pull request"));
        assert!(r("/repos/o/r/git/refs").is_none());
        assert!(classify_read(&cfg, "GET", "api.anthropic.com", "/v1/messages", 200, "application/json", false).is_none());
        assert_eq!(
            classify_read(&cfg, "GET", "evil.example", "/", 200, "text/plain", false).as_deref(),
            Some("content")
        );
    }

    #[test]
    fn risky_calls() {
        let cfg = TaintPolicy::default();
        let t = TaintState {
            source_host: "api.github.com".into(),
            source_path: "/repos/o/r/issues/1".into(),
            what: "an issue".into(),
            since: Utc::now(),
            epoch: 1,
        };
        let s = vec!["GITHUB_TOKEN".to_string()];
        assert!(classify_risky(&cfg, "GET", "api.github.com", "/user", &s, true, &t).is_none());
        assert_eq!(
            classify_risky(&cfg, "POST", "api.github.com", "/repos/o/r/issues", &s, true, &t)
                .unwrap()
                .scope,
            "write:api.github.com"
        );
        let stripe = vec!["STRIPE_KEY".to_string()];
        assert_eq!(
            classify_risky(&cfg, "GET", "api.stripe.com", "/v1/customers", &stripe, true, &t)
                .unwrap()
                .scope,
            "cred:api.stripe.com"
        );
    }
}
