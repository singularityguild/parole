//! Remote agents: named proxy clients that reach `paroled` over a non-loopback listener
//! (containers, VMs, CI runners). Each agent authenticates with
//! `Proxy-Authorization: Basic base64(<name>:<token>)`.
//!
//! Tokens are 256-bit random values shown once by `parole agents add`. Only their SHA-384
//! hash is stored, in `<parole_home>/vault/agent_tokens.json` (0600, inside the vault
//! directory the local sandbox cannot read). A fast hash is enough because the token is a
//! full-entropy random value, not a password: there is nothing to brute-force offline.

use crate::policy::EgressMode;
use crate::pqc::sha384_bytes;
use anyhow::{anyhow, bail, Context, Result};
use base64::{
    engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL},
    Engine as _,
};
use chrono::{DateTime, Utc};
use parking_lot::{Mutex, RwLock};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::IpAddr;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Default port for the authenticated remote listener (`parole docker`, `parole agents env`).
pub const DEFAULT_REMOTE_PORT: u16 = 47111;

/// Prefix on every agent token, so secret scanners and humans can recognise one.
pub const AGENT_TOKEN_PREFIX: &str = "pagt_";

/// Failed authentications allowed per client IP inside `FAILURE_WINDOW` before further
/// attempts from that IP are refused without checking.
pub const MAX_AUTH_FAILURES: u32 = 10;
pub const FAILURE_WINDOW: Duration = Duration::from_secs(60);

/// How often in-memory "last used" times are written to disk.
const LAST_USED_FLUSH: Duration = Duration::from_secs(30);

pub fn agent_tokens_path(parole_home: &Path) -> PathBuf {
    parole_home.join("vault").join("agent_tokens.json")
}

/// Written only by the daemon, so it never races `parole agents add/rm` on the tokens file.
pub fn agent_last_used_path(parole_home: &Path) -> PathBuf {
    parole_home.join("vault").join("agent_last_used.json")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentRecord {
    pub name: String,
    /// Hex SHA-384 of the token. The token itself is never stored.
    pub token_sha384: String,
    pub created_at: DateTime<Utc>,
    /// Secret names this agent may use. `None` = every vaulted secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_secrets: Option<Vec<String>>,
    /// Egress mode for this agent. Only ever tightens the global mode, never loosens it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_mode: Option<EgressMode>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct AgentTokenFile {
    version: u32,
    agents: BTreeMap<String, AgentRecord>,
}

/// Agent names appear in the `Proxy-Authorization` user field (no `:`), audit events and
/// Touch ID prompts, so keep them short and plain.
pub fn validate_agent_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .next()
            .map(|c| c.is_ascii_alphanumeric())
            .unwrap_or(false)
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if !ok {
        bail!(
            "invalid agent name '{}': use 1-64 letters, digits, '-', '_' or '.', starting with a letter or digit",
            name
        );
    }
    Ok(())
}

/// A new 256-bit token from the OS CSPRNG.
pub fn generate_agent_token() -> String {
    let mut raw = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    format!("{}{}", AGENT_TOKEN_PREFIX, B64URL.encode(raw))
}

pub fn hash_agent_token(token: &str) -> String {
    hex::encode(sha384_bytes(token.as_bytes()))
}

/// Constant-time byte comparison (length is not secret: both sides are SHA-384 digests).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

pub fn load_agents(parole_home: &Path) -> Result<BTreeMap<String, AgentRecord>> {
    let path = agent_tokens_path(parole_home);
    if !path.exists() {
        return Ok(BTreeMap::new());
    }
    let raw = fs::read_to_string(&path)
        .with_context(|| format!("cannot read {}", path.display()))?;
    let file: AgentTokenFile = serde_json::from_str(&raw)
        .with_context(|| format!("{} is not a valid agent token file", path.display()))?;
    Ok(file.agents)
}

fn write_private_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| anyhow!("no parent directory for {}", path.display()))?;
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    let tmp = dir.join(format!(
        ".{}.tmp-{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("agents"),
        uuid::Uuid::new_v4().simple()
    ));
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        use std::io::Write;
        f.write_all(serde_json::to_string_pretty(value)?.as_bytes())?;
        f.sync_all()?;
    }
    #[cfg(unix)]
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    fs::rename(&tmp, path)?;
    Ok(())
}

fn save_agents(parole_home: &Path, agents: &BTreeMap<String, AgentRecord>) -> Result<()> {
    write_private_json(
        &agent_tokens_path(parole_home),
        &AgentTokenFile {
            version: 1,
            agents: agents.clone(),
        },
    )
}

/// Creates an agent and returns its record plus the plaintext token. The token is returned
/// exactly once; callers show it to the user and drop it.
pub fn add_agent(
    parole_home: &Path,
    name: &str,
    allowed_secrets: Option<Vec<String>>,
    egress_mode: Option<EgressMode>,
) -> Result<(AgentRecord, String)> {
    validate_agent_name(name)?;
    let mut agents = load_agents(parole_home)?;
    if agents.contains_key(name) {
        bail!(
            "agent '{}' already exists (its token was shown when it was created). Remove it with `parole agents rm {}` to issue a new one.",
            name,
            name
        );
    }
    let token = generate_agent_token();
    let rec = AgentRecord {
        name: name.to_string(),
        token_sha384: hash_agent_token(&token),
        created_at: Utc::now(),
        allowed_secrets: allowed_secrets.map(|mut v| {
            v.retain(|s| !s.trim().is_empty());
            v.iter_mut().for_each(|s| *s = s.trim().to_string());
            v
        }),
        egress_mode,
    };
    agents.insert(name.to_string(), rec.clone());
    save_agents(parole_home, &agents)?;
    Ok((rec, token))
}

pub fn remove_agent(parole_home: &Path, name: &str) -> Result<bool> {
    let mut agents = load_agents(parole_home)?;
    let hit = agents.remove(name).is_some();
    if hit {
        save_agents(parole_home, &agents)?;
    }
    Ok(hit)
}

/// Checks a plaintext token against the stored hash for `name` (used by `parole agents env`
/// and `parole docker --agent`).
pub fn verify_agent_token(parole_home: &Path, name: &str, token: &str) -> Result<bool> {
    let agents = load_agents(parole_home)?;
    Ok(match agents.get(name) {
        Some(rec) => {
            let want = hex::decode(&rec.token_sha384).unwrap_or_default();
            ct_eq(&sha384_bytes(token.as_bytes()), &want)
        }
        None => false,
    })
}

pub fn load_last_used(parole_home: &Path) -> BTreeMap<String, DateTime<Utc>> {
    fs::read_to_string(agent_last_used_path(parole_home))
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

/// The authenticated identity attached to every request on a remote listener.
#[derive(Debug, Clone)]
pub struct AgentIdentity {
    pub name: String,
    pub allowed_secrets: Option<Vec<String>>,
    pub egress_mode: Option<EgressMode>,
}

impl AgentIdentity {
    pub fn permits_secret(&self, secret_name: &str) -> bool {
        match &self.allowed_secrets {
            None => true,
            Some(list) => list.iter().any(|s| s == secret_name),
        }
    }
}

#[derive(Debug, Clone)]
pub enum AuthOutcome {
    Authenticated(Arc<AgentIdentity>),
    /// No `Proxy-Authorization` header (clients often try once without it).
    Missing,
    /// Malformed header, unknown agent or wrong token.
    Invalid,
    /// Too many recent failures from this IP; not checked.
    RateLimited,
}

/// In-daemon view of `agent_tokens.json`, plus failed-auth rate limiting.
pub struct AgentRegistry {
    parole_home: PathBuf,
    agents: RwLock<BTreeMap<String, AgentRecord>>,
    failures: Mutex<HashMap<IpAddr, (u32, Instant)>>,
    last_used: Mutex<BTreeMap<String, DateTime<Utc>>>,
    last_flush: Mutex<Option<Instant>>,
}

impl AgentRegistry {
    /// Loads agents from disk. A missing file means no agents; an unreadable or corrupt file
    /// also yields none (logged), so a bad file can only disable remote access, never the
    /// local proxy.
    pub fn load(parole_home: &Path) -> Self {
        let agents = match load_agents(parole_home) {
            Ok(a) => a,
            Err(e) => {
                tracing::warn!("remote agents disabled: {:#}", e);
                BTreeMap::new()
            }
        };
        Self {
            parole_home: parole_home.to_path_buf(),
            agents: RwLock::new(agents),
            failures: Mutex::new(HashMap::new()),
            last_used: Mutex::new(load_last_used(parole_home)),
            last_flush: Mutex::new(None),
        }
    }

    pub fn reload(&self) {
        match load_agents(&self.parole_home) {
            Ok(a) => *self.agents.write() = a,
            Err(e) => {
                tracing::warn!("remote agents disabled: {:#}", e);
                self.agents.write().clear();
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.agents.read().is_empty()
    }

    pub fn len(&self) -> usize {
        self.agents.read().len()
    }

    fn rate_limited(&self, peer: IpAddr) -> bool {
        let mut f = self.failures.lock();
        match f.get(&peer) {
            Some((count, since)) if since.elapsed() < FAILURE_WINDOW => *count >= MAX_AUTH_FAILURES,
            Some(_) => {
                f.remove(&peer);
                false
            }
            None => false,
        }
    }

    fn record_failure(&self, peer: IpAddr) {
        let mut f = self.failures.lock();
        if f.len() > 4096 {
            f.retain(|_, (_, since)| since.elapsed() < FAILURE_WINDOW);
        }
        let entry = f.entry(peer).or_insert((0, Instant::now()));
        if entry.1.elapsed() >= FAILURE_WINDOW {
            *entry = (0, Instant::now());
        }
        entry.0 = entry.0.saturating_add(1);
    }

    /// Checks a `Proxy-Authorization` header value. Never logs or returns the token.
    pub fn authenticate(&self, header: Option<&http::HeaderValue>, peer: IpAddr) -> AuthOutcome {
        if self.rate_limited(peer) {
            return AuthOutcome::RateLimited;
        }
        let Some(raw) = header else {
            return AuthOutcome::Missing;
        };
        match self.check_credentials(raw.as_bytes()) {
            Some(id) => {
                self.failures.lock().remove(&peer);
                self.touch(&id.name);
                AuthOutcome::Authenticated(id)
            }
            None => {
                self.record_failure(peer);
                AuthOutcome::Invalid
            }
        }
    }

    fn check_credentials(&self, raw: &[u8]) -> Option<Arc<AgentIdentity>> {
        let s = std::str::from_utf8(raw).ok()?.trim();
        let (scheme, rest) = s.split_once(' ')?;
        if !scheme.eq_ignore_ascii_case("basic") {
            return None;
        }
        let decoded = B64.decode(rest.trim()).ok()?;
        let decoded = String::from_utf8(decoded).ok()?;
        let (name, token) = decoded.split_once(':')?;

        // Always hash and compare, even for unknown names, so response time does not reveal
        // which agent names exist.
        let presented = sha384_bytes(token.as_bytes());
        let agents = self.agents.read();
        let rec = agents.get(name);
        let want = rec
            .and_then(|r| hex::decode(&r.token_sha384).ok())
            .unwrap_or_else(|| vec![0u8; 48]);
        let matched = ct_eq(&presented, &want);
        match (matched, rec) {
            (true, Some(r)) if !token.is_empty() => Some(Arc::new(AgentIdentity {
                name: r.name.clone(),
                allowed_secrets: r.allowed_secrets.clone(),
                egress_mode: r.egress_mode,
            })),
            _ => None,
        }
    }

    fn touch(&self, name: &str) {
        let snapshot = {
            let mut lu = self.last_used.lock();
            lu.insert(name.to_string(), Utc::now());
            let mut lf = self.last_flush.lock();
            let due = lf.map(|t| t.elapsed() >= LAST_USED_FLUSH).unwrap_or(true);
            if !due {
                return;
            }
            *lf = Some(Instant::now());
            lu.clone()
        };
        if let Err(e) = write_private_json(&agent_last_used_path(&self.parole_home), &snapshot) {
            tracing::debug!("could not record agent last-used times: {}", e);
        }
    }
}

/// True for destinations a remote agent must never reach through the proxy: the host's own
/// loopback (where the unauthenticated local listener and other private services live),
/// link-local (cloud metadata at 169.254.169.254), unspecified and multicast addresses.
pub fn is_forbidden_remote_ip(ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    };
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.octets()[0] == 0
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Literal-name check for remote destinations (before any DNS lookup).
pub fn is_forbidden_remote_host(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let h = h.trim_start_matches('[').trim_end_matches(']');
    if h == "localhost" || h.ends_with(".localhost") {
        return true;
    }
    match h.parse::<IpAddr>() {
        Ok(ip) => is_forbidden_remote_ip(ip),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_validated() {
        assert!(validate_agent_name("ci").is_ok());
        assert!(validate_agent_name("docker-1a2b.x_y").is_ok());
        assert!(validate_agent_name("").is_err());
        assert!(validate_agent_name("a:b").is_err());
        assert!(validate_agent_name("-x").is_err());
        assert!(validate_agent_name(&"a".repeat(65)).is_err());
    }

    #[test]
    fn tokens_are_256_bit_and_unique() {
        let a = generate_agent_token();
        let b = generate_agent_token();
        assert_ne!(a, b);
        let raw = B64URL.decode(a.strip_prefix(AGENT_TOKEN_PREFIX).unwrap()).unwrap();
        assert_eq!(raw.len(), 32);
    }

    #[test]
    fn forbidden_destinations() {
        for h in ["localhost", "127.0.0.1", "127.9.9.9", "[::1]", "0.0.0.0", "169.254.169.254", "::ffff:127.0.0.1", "fe80::1", "foo.localhost"] {
            assert!(is_forbidden_remote_host(h), "{h}");
        }
        for h in ["api.openai.com", "10.0.0.5", "172.17.0.1", "8.8.8.8"] {
            assert!(!is_forbidden_remote_host(h), "{h}");
        }
    }
}
