use crate::policy::CapabilityLease;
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
    BlockedPolicy,
    BlockedExfil,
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
    RecordExternalEvent { event: WiretapEvent },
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
    Ok,
    Error {
        message: String,
    },
}
