use crate::policy::{CapabilityLease, EgressMode};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventVerdict {
    Allowed,
    AllowedPassthrough,
    AllowedLease,
    ApprovedTouchId,
    DeniedTouchId,
    /// Nobody answered the approval prompt in time: the agent was told to carry on and retry
    /// (HTTP 423). The prompt stays up.
    ApprovalPending,
    /// A question went to the remote approval service (`[approval] approver = "remote"`).
    RemoteApprovalRequested,
    /// The remote approver said yes and its reply was bound to the exact action.
    RemoteApproved,
    /// The remote approver said no, or no trustworthy answer arrived (expired, unreachable,
    /// malformed): the action is blocked.
    RemoteDenied,
    BlockedPolicy,
    BlockedExfil,
    /// A host that used to negotiate post-quantum key exchange no longer does
    PqDowngrade,
    /// `parole oauth login` stored a new OAuth grant (never the token values)
    OauthIssued,
    /// An OAuth access token was refreshed (by the proxy or `parole oauth refresh`)
    OauthRefreshed,
    /// An OAuth grant was revoked at the authorization server or removed locally
    OauthRevoked,
    /// Refresh, token exchange or revocation failed, or a resource asked for a new login
    OauthError,
    /// High severity: a phantom showed up where it never should (sent to an unpinned host, in a
    /// response from another host, or in a file `parole check` scanned). The fake key has
    /// probably leaked; alerts fire (`[alerts]`).
    Tripwire,
    /// A file agents use to escape the sandbox (git hooks/config, editor tasks, agent hooks,
    /// `package.json` scripts, shell rc files) changed during a `parole run` session.
    ConfigChanged,
    /// An upstream response carried a newly minted credential; it was vaulted and the agent got
    /// a phantom instead.
    SecretMinted,
    /// The agent read untrusted content; risky calls now need Touch ID until the taint clears.
    Tainted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WiretapEvent {
    pub timestamp: DateTime<Utc>,
    pub verdict: EventVerdict,
    pub method: String,
    pub host: String,
    pub path: String,
    pub status_code: u16,
    pub latency_ms: u64,
    pub secrets_used: Vec<String>,
    pub sigv4_signed: bool,
    pub response_scrubbed: bool,
    pub reason: String,
    pub lease_id: Option<String>,
    /// Key-exchange group the upstream server negotiates (e.g. `X25519MLKEM768`), when known.
    /// Omitted from JSON when unknown so older signed audit entries still verify.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_kx: Option<String>,
    /// Remote agent that made the request (`parole agents`). `None` for local clients on the
    /// loopback listener; omitted from JSON then, so older signed audit entries still verify.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum ControlRequest {
    Ping,
    SubscribeEvents,
    ListLeases,
    RevokeLease { id: String },
    RevokeAllLeases,
    ReloadVault,
    SetEgressMode { mode: EgressMode },
    AllowHost { host: String },
    BlockHost { host: String },
    RecordExternalEvent { event: WiretapEvent },
    EvaluateMcpToolCall {
        server_label: String,
        tool_name: String,
        arguments: serde_json::Value,
    },
    /// Start (or reuse) an authenticated remote listener on `listen` (`ip:port`).
    EnsureRemoteListener { listen: String },
    /// Refresh the OAuth secret `name` now (`parole oauth refresh`), through the same lock the
    /// proxy uses so a concurrent request never refreshes twice.
    OauthRefresh { name: String },
    /// Fire a harmless test tripwire (`parole tripwire test`).
    TripwireTest,
    /// `parole run` started / ended (taint clears when the last local session ends).
    SessionStart { pid: u32 },
    SessionEnd { pid: u32 },
    /// Clear taint for the local client (`agent = None`), one remote agent, or all (`all`).
    TaintClear {
        #[serde(default)]
        agent: Option<String>,
        #[serde(default)]
        all: bool,
    },
    TaintStatus,
    /// Approvals whose request already got "pending" (`parole approval pending`).
    ListApprovals,
    /// Show a refused, failed or timed-out approval's prompt again (`parole approval retry`).
    RetryApproval { id: String },
    Shutdown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlResponse {
    Pong {
        pid: u32,
        proxy_addr: String,
        secrets_loaded: usize,
        active_leases: usize,
        crypto_suite: String,
        egress_mode: EgressMode,
        /// Authenticated remote listeners (`parole daemon --listen`, `parole docker`)
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        remote_listeners: Vec<String>,
    },
    RemoteListener {
        addr: String,
    },
    Leases {
        leases: Vec<CapabilityLease>,
    },
    Revoked {
        count: usize,
    },
    Reloaded {
        secrets_loaded: usize,
    },
    Event {
        event: WiretapEvent,
    },
    McpVerdict {
        allowed: bool,
        code_tag: String,
        reason: String,
    },
    TripwireFired {
        webhook: Option<String>,
        notified: bool,
    },
    Taint {
        entries: Vec<TaintEntry>,
    },
    Approvals {
        approvals: Vec<crate::touchid::PendingApproval>,
    },
    Ok,
    Error {
        message: String,
    },
}

/// One tainted client, as reported by `parole taint status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaintEntry {
    /// `None` = local agents on the loopback listener.
    pub agent: Option<String>,
    pub source: String,
    pub since: DateTime<Utc>,
}
