//! Post-quantum exposure tracking.
//!
//! Parole's upstream TLS offers hybrid `X25519MLKEM768` first (then `SecP384r1MLKEM1024`,
//! or the reverse with `[tls] prefer_cnsa = true`), but whether a connection is
//! actually post-quantum depends on the server. This module finds out, per host, which key
//! exchange the server picks with Parole's exact TLS settings, so that:
//! - every audit event records the key exchange its request travelled over,
//! - `parole pq report` can say which vaulted keys still cross classical key exchange,
//! - `parole pq scan` can test any list of hosts (the data behind the public readiness page),
//! - a host that used to negotiate post-quantum and stops is flagged as a downgrade.
//!
//! The probe is a separate handshake (one per host per [`PROBE_TTL`]) with the same provider
//! as the proxy's upstream client, rather than instrumenting pooled connections.

use crate::pqc::{parole_tls_provider, KxPreference};
use chrono::{DateTime, Utc};
use parking_lot::RwLock;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::RootCertStore;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How long a probe result is reused before the host is probed again.
pub const PROBE_TTL: Duration = Duration::from_secs(3600);
const PROBE_TIMEOUT: Duration = Duration::from_secs(8);

/// API hosts coding agents commonly reach; the default list for `parole pq scan`.
pub const AGENT_API_HOSTS: &[&str] = &[
    "api.anthropic.com",
    "api.openai.com",
    "generativelanguage.googleapis.com",
    "api.mistral.ai",
    "api.groq.com",
    "openrouter.ai",
    "huggingface.co",
    "api.github.com",
    "github.com",
    "uploads.github.com",
    "gitlab.com",
    "api.stripe.com",
    "sts.amazonaws.com",
    "s3.us-east-1.amazonaws.com",
    "secretsmanager.us-east-1.amazonaws.com",
    "api.cloudflare.com",
    "api.vercel.com",
    "api.supabase.com",
    "api.slack.com",
    "hooks.slack.com",
    "api.linear.app",
    "api.notion.com",
    "api.twilio.com",
    "api.sendgrid.com",
    "registry.npmjs.org",
    "pypi.org",
    "files.pythonhosted.org",
    "index.crates.io",
];

/// Result of one handshake against one host.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KxProbe {
    pub host: String,
    /// IANA name of the negotiated key-exchange group, e.g. `X25519MLKEM768` or `X25519`
    pub group: Option<String>,
    pub post_quantum: bool,
    pub tls_version: Option<String>,
    pub error: Option<String>,
    pub checked_at: DateTime<Utc>,
}

/// IANA codepoints of post-quantum key-exchange groups, for logs that recorded a raw `0x....`
/// code: ML-KEM-512/768/1024 (0x0200-0x0202), SecP256r1MLKEM768 (0x11eb), X25519MLKEM768
/// (0x11ec), SecP384r1MLKEM1024 (0x11ed).
const PQ_GROUP_CODES: &[&str] = &["0x0200", "0x0201", "0x0202", "0x11eb", "0x11ec", "0x11ed"];

/// True for groups whose shared secret survives a quantum attacker (hybrid or pure ML-KEM):
/// X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM768/1024, and their codepoints.
pub fn is_post_quantum_group(name: &str) -> bool {
    let n = name.trim().to_ascii_lowercase();
    n.contains("mlkem") || PQ_GROUP_CODES.contains(&n.as_str())
}

/// True for the groups built only from algorithms in NSA's CNSA suites: `SecP384r1MLKEM1024`
/// (ECDH P-384 + ML-KEM-1024) and pure `MLKEM1024`. This describes algorithm choice; it is not
/// a certification claim.
pub fn is_cnsa_group(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "secp384r1mlkem1024" | "0x11ed" | "mlkem1024" | "0x0202"
    )
}

/// IANA name of a key-exchange group (`SecP384r1MLKEM1024`, `X25519MLKEM768`, `X25519`, ...).
pub fn group_name(g: rustls::NamedGroup) -> String {
    use rustls::NamedGroup as G;
    match g {
        G::Unknown(0x11ed) => "SecP384r1MLKEM1024".into(),
        G::secp256r1MLKEM768 => "SecP256r1MLKEM768".into(),
        G::Unknown(code) => format!("0x{:04x}", code),
        other => format!("{:?}", other),
    }
}

/// Builds the trust store used for probes: public roots plus any extra roots (tests, demo).
pub fn probe_roots(extra: &[CertificateDer<'static>]) -> Arc<RootCertStore> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for c in extra {
        let _ = roots.add(c.clone());
    }
    Arc::new(roots)
}

/// Handshakes with `host:443` (or `addr`, if given) using Parole's upstream TLS provider and
/// reports the negotiated key exchange. Never returns an error: failures are in `error`.
pub async fn probe_host(
    host: &str,
    addr: Option<SocketAddr>,
    roots: Arc<RootCertStore>,
) -> KxProbe {
    probe_host_with(host, addr, roots, KxPreference::Compatible).await
}

/// [`probe_host`] with an explicit group preference. With [`KxPreference::CnsaOnly`] only
/// `SecP384r1MLKEM1024` and `MLKEM1024` are offered, so a server that accepts neither shows up
/// as a failed handshake.
pub async fn probe_host_with(
    host: &str,
    addr: Option<SocketAddr>,
    roots: Arc<RootCertStore>,
    pref: KxPreference,
) -> KxProbe {
    let host = host.split(':').next().unwrap_or(host).to_ascii_lowercase();
    let result = tokio::time::timeout(PROBE_TIMEOUT, handshake(&host, addr, roots, pref)).await;
    let (group, tls_version, error) = match result {
        Ok(Ok((g, v))) => (Some(g), Some(v), None),
        Ok(Err(e)) => (None, None, Some(e.to_string())),
        Err(_) => (None, None, Some("timed out".into())),
    };
    KxProbe {
        post_quantum: group.as_deref().map(is_post_quantum_group).unwrap_or(false),
        host,
        group,
        tls_version,
        error,
        checked_at: Utc::now(),
    }
}

async fn handshake(
    host: &str,
    addr: Option<SocketAddr>,
    roots: Arc<RootCertStore>,
    pref: KxPreference,
) -> anyhow::Result<(String, String)> {
    let cfg = rustls::ClientConfig::builder_with_provider(parole_tls_provider(pref))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let tcp = match addr {
        Some(a) => tokio::net::TcpStream::connect(a).await?,
        None => tokio::net::TcpStream::connect((host, 443)).await?,
    };
    let name = ServerName::try_from(host.to_string())?;
    let tls = connector.connect(name, tcp).await?;
    let (_, conn) = tls.get_ref();
    let group = conn
        .negotiated_key_exchange_group()
        .map(|g| group_name(g.name()))
        .ok_or_else(|| anyhow::anyhow!("no key exchange group negotiated"))?;
    let version = conn
        .protocol_version()
        .map(|v| format!("{:?}", v))
        .unwrap_or_default();
    Ok((group, version))
}

/// What a fresh probe means relative to the previous one for the same host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeChange {
    /// First result for this host, or no change in post-quantum status
    Unchanged,
    /// The host negotiated post-quantum before and does not now
    Downgraded { from: String, to: String },
    /// The host now negotiates post-quantum and did not before
    Upgraded { from: String, to: String },
}

/// Per-host cache of probe results, shared by the proxy.
#[derive(Default)]
pub struct PqHostCache {
    entries: RwLock<HashMap<String, (KxProbe, Instant)>>,
    in_flight: RwLock<std::collections::HashSet<String>>,
}

impl PqHostCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Latest known probe for `host` (fresh or stale).
    pub fn get(&self, host: &str) -> Option<KxProbe> {
        self.entries.read().get(host).map(|(p, _)| p.clone())
    }

    /// True when `host` has no result younger than [`PROBE_TTL`] and no probe is running.
    /// Marks the host as in flight when it returns true.
    pub fn claim_probe(&self, host: &str) -> bool {
        if let Some((_, at)) = self.entries.read().get(host) {
            if at.elapsed() < PROBE_TTL {
                return false;
            }
        }
        self.in_flight.write().insert(host.to_string())
    }

    /// Stores a probe result and reports how it compares with the previous one. Failed
    /// probes never overwrite a good result and never count as a downgrade.
    pub fn record(&self, probe: KxProbe) -> ProbeChange {
        self.in_flight.write().remove(&probe.host);
        if probe.group.is_none() {
            return ProbeChange::Unchanged;
        }
        let mut entries = self.entries.write();
        let change = match entries.get(&probe.host) {
            Some((prev, _)) if prev.group.is_some() => {
                let from = prev.group.clone().unwrap_or_default();
                let to = probe.group.clone().unwrap_or_default();
                match (prev.post_quantum, probe.post_quantum) {
                    (true, false) => ProbeChange::Downgraded { from, to },
                    (false, true) => ProbeChange::Upgraded { from, to },
                    _ => ProbeChange::Unchanged,
                }
            }
            _ => ProbeChange::Unchanged,
        };
        entries.insert(probe.host.clone(), (probe, Instant::now()));
        change
    }
}

// ── Exposure report over the audit log ─────────────────────────────────────────────────────

use crate::audit::SignedAuditEntry;
use crate::events::EventVerdict;
use std::collections::BTreeMap;

/// How one request's upstream key exchange is classified.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KxClass {
    PostQuantum,
    Classical,
    Unknown,
}

pub fn classify_kx(kx: Option<&str>) -> KxClass {
    match kx {
        Some(g) if is_post_quantum_group(g) => KxClass::PostQuantum,
        Some(_) => KxClass::Classical,
        None => KxClass::Unknown,
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KeyExposure {
    pub name: String,
    pub requests: u64,
    pub post_quantum: u64,
    pub classical: u64,
    pub unknown: u64,
    /// host -> last key-exchange group seen ("unknown" when not recorded)
    pub hosts: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HostExposure {
    pub host: String,
    pub group: String,
    pub class: Option<KxClass>,
    pub requests: u64,
    pub keyed_requests: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExposureReport {
    pub keys: Vec<KeyExposure>,
    pub hosts: Vec<HostExposure>,
    pub keyed_requests: u64,
    pub keyed_post_quantum: u64,
    pub keyed_classical: u64,
    pub downgrades: Vec<String>,
}

/// Aggregates signed audit entries into per-key and per-host post-quantum exposure. Only
/// requests that were forwarded upstream count (blocked requests never left the machine).
pub fn exposure_report(entries: &[SignedAuditEntry]) -> ExposureReport {
    let mut keys: BTreeMap<String, KeyExposure> = BTreeMap::new();
    let mut hosts: BTreeMap<String, HostExposure> = BTreeMap::new();
    let mut rep = ExposureReport::default();

    for e in entries {
        let ev = &e.event;
        match ev.verdict {
            EventVerdict::PqDowngrade => {
                rep.downgrades
                    .push(format!("{} {}", ev.timestamp.format("%Y-%m-%d %H:%M"), ev.reason));
                continue;
            }
            // Only requests that actually went upstream have a key exchange. Everything else
            // (blocks, refusals, tripwires, config changes, minted secrets, taint, OAuth
            // bookkeeping) is a record about a request, not a connection.
            EventVerdict::Allowed
            | EventVerdict::AllowedPassthrough
            | EventVerdict::AllowedLease
            | EventVerdict::ApprovedTouchId => {}
            _ => continue,
        }
        if ev.method == "MCP" || ev.host.is_empty() {
            continue;
        }
        let host = ev.host.split(':').next().unwrap_or(&ev.host).to_ascii_lowercase();
        let class = classify_kx(ev.upstream_kx.as_deref());
        let group = ev.upstream_kx.clone().unwrap_or_else(|| "unknown".into());

        let h = hosts.entry(host.clone()).or_insert_with(|| HostExposure {
            host: host.clone(),
            ..Default::default()
        });
        h.requests += 1;
        if class != KxClass::Unknown || h.class.is_none() {
            h.group = group.clone();
            h.class = Some(class);
        }

        if ev.secrets_used.is_empty() {
            continue;
        }
        h.keyed_requests += 1;
        rep.keyed_requests += 1;
        match class {
            KxClass::PostQuantum => rep.keyed_post_quantum += 1,
            KxClass::Classical => rep.keyed_classical += 1,
            KxClass::Unknown => {}
        }
        for name in &ev.secrets_used {
            let k = keys.entry(name.clone()).or_insert_with(|| KeyExposure {
                name: name.clone(),
                ..Default::default()
            });
            k.requests += 1;
            match class {
                KxClass::PostQuantum => k.post_quantum += 1,
                KxClass::Classical => k.classical += 1,
                KxClass::Unknown => k.unknown += 1,
            }
            if class != KxClass::Unknown || !k.hosts.contains_key(&host) {
                k.hosts.insert(host.clone(), group.clone());
            }
        }
    }
    rep.keys = keys.into_values().collect();
    rep.hosts = hosts.into_values().collect();
    rep
}
