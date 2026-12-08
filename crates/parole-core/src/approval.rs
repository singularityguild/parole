//! Approval levels and second factors.
//!
//! Every gated action has a scope key (`github:push:acme`, `stripe:/v1/refunds:5000`, …). This
//! module gives each scope a [`Severity`] and lets the user choose, per severity, what an approval
//! needs (`[approval]` in `parole.toml`):
//!
//! ```toml
//! [approval]
//! low      = "local"                      # Touch ID, Apple Watch or login password (default)
//! medium   = "local"
//! high     = "security_key"               # touch a FIDO2 key (YubiKey etc.)
//! critical = ["security_key", "local"]    # both
//!
//! [approval.scopes]                       # raise a scope's level (never lower it)
//! "github:push:" = "high"
//! ```
//!
//! The factors are checked by `paroled`, outside the agent's sandbox:
//!
//! * `local`: the LocalAuthentication prompt (Touch ID, then Apple Watch, then password).
//! * `security_key`: a FIDO2 assertion over a fresh random challenge, verified here against the
//!   public key stored at enrolment (`parole approval add-key`). Needs a physical touch.
//! * `totp`: a 6-digit authenticator-app code typed into a system dialog shown by `paroled`
//!   (never into the agent's terminal). Each code is accepted once.
//!
//! Enrolled factors live in `<parole_home>/vault/approval_factors.json` (0600), which the sandbox
//! can neither read nor write. A project `parole.toml` may raise requirements, never lower them.

use anyhow::{anyhow, Context, Result};
use chrono::{DateTime, Utc};
use ring::{digest, hmac, signature};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Relying-party ID Parole registers security-key credentials under.
pub const RP_ID: &str = "parole.sh";

// ---------------------------------------------------------------------------------------------
// Severity
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub const ALL: [Severity; 4] = [Self::Low, Self::Medium, Self::High, Self::Critical];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "low" => Some(Self::Low),
            "medium" | "med" => Some(Self::Medium),
            "high" => Some(Self::High),
            "critical" | "crit" => Some(Self::Critical),
            _ => None,
        }
    }
}

/// Built-in severity of one scope part (no `|`), by prefix. Unknown scopes are `Medium`.
pub fn default_severity(part: &str) -> Severity {
    const TABLE: &[(&str, Severity)] = &[
        // Account takeover, supply chain, money leaving through a new route.
        ("github:admin:", Severity::Critical),
        ("aws:iam:", Severity::Critical),
        ("publish:", Severity::Critical),
        ("stripe:payout_destination:", Severity::Critical),
        ("stripe:webhook_endpoints:", Severity::Critical),
        // Money, deletes, merges, CI changes, destructive tools.
        ("stripe:", Severity::High),
        ("aws:delete:", Severity::High),
        ("delete:", Severity::High),
        ("github:merge:", Severity::High),
        ("github:workflow:", Severity::High),
        ("mcp:finance:", Severity::High),
        ("mcp:destructive:", Severity::High),
        ("mcp:sql:", Severity::High),
        ("supabase:unbounded:", Severity::High),
        ("outbound:", Severity::High),
        // Writes to places not yet listed in the policy.
        ("github:push:", Severity::Medium),
        ("aws:s3:bucket:", Severity::Medium),
        ("slack:channel:", Severity::Medium),
        ("webhook:", Severity::Medium),
        ("custom:", Severity::Medium),
        ("rate:", Severity::Medium),
        ("mcp-remote:", Severity::Medium),
        // A host the agent has not used before.
        ("egress:host:", Severity::Low),
    ];
    TABLE
        .iter()
        .find(|(p, _)| part.starts_with(p))
        .map(|(_, s)| *s)
        .unwrap_or(Severity::Medium)
}

/// Strips wrappers that do not change what the action is: `agent:<name>` (a remote agent's own
/// lease namespace) and `taint:<epoch>:` (an approval needed again after untrusted input).
fn strip_wrappers(part: &str) -> Option<&str> {
    if part.starts_with("agent:") {
        return None;
    }
    let mut p = part;
    while let Some(rest) = p.strip_prefix("taint:") {
        p = rest.split_once(':').map(|(_, r)| r).unwrap_or("");
    }
    Some(p)
}

// ---------------------------------------------------------------------------------------------
// Factors and requirements
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Factor {
    /// No prompt: approved and logged.
    None,
    /// LocalAuthentication: Touch ID, Apple Watch or login password.
    Local,
    /// A FIDO2 security key enrolled with `parole approval add-key`.
    SecurityKey,
    /// An authenticator-app code (RFC 6238) set up with `parole approval totp-setup`.
    Totp,
}

impl Factor {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "none" | "off" => Some(Self::None),
            "local" | "touchid" | "touch_id" | "password" | "watch" => Some(Self::Local),
            "security_key" | "key" | "fido2" | "fido" | "yubikey" | "webauthn" => {
                Some(Self::SecurityKey)
            }
            "totp" | "authenticator" | "code" | "2fa" => Some(Self::Totp),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Local => "local",
            Self::SecurityKey => "security_key",
            Self::Totp => "totp",
        }
    }

    pub fn describe(&self) -> &'static str {
        match self {
            Self::None => "no prompt",
            Self::Local => "Touch ID / Apple Watch / password",
            Self::SecurityKey => "security key",
            Self::Totp => "authenticator code",
        }
    }
}

/// What one approval needs: every listed factor, in the order Local, SecurityKey, Totp.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Requirement(Vec<Factor>);

impl Requirement {
    pub fn new(mut factors: Vec<Factor>) -> Self {
        factors.sort();
        factors.dedup();
        if factors.len() > 1 {
            factors.retain(|f| *f != Factor::None);
        }
        if factors.is_empty() {
            factors.push(Factor::None);
        }
        Self(factors)
    }

    pub fn local() -> Self {
        Self(vec![Factor::Local])
    }

    pub fn factors(&self) -> &[Factor] {
        &self.0
    }

    pub fn is_none(&self) -> bool {
        self.0.iter().all(|f| *f == Factor::None)
    }

    pub fn needs(&self, f: Factor) -> bool {
        self.0.contains(&f)
    }

    /// Both requirements at once (used when a project policy adds to the global one).
    pub fn union(&self, other: &Requirement) -> Requirement {
        Self::new(self.0.iter().chain(other.0.iter()).copied().collect())
    }

    /// "security key + Touch ID / Apple Watch / password".
    pub fn describe(&self) -> String {
        self.0.iter().map(|f| f.describe()).collect::<Vec<_>>().join(" + ")
    }
}

impl Serialize for Requirement {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        if self.0.len() == 1 {
            s.serialize_str(self.0[0].as_str())
        } else {
            let v: Vec<&str> = self.0.iter().map(|f| f.as_str()).collect();
            v.serialize(s)
        }
    }
}

impl<'de> Deserialize<'de> for Requirement {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            One(String),
            Many(Vec<String>),
        }
        let names = match Raw::deserialize(d)? {
            Raw::One(s) => vec![s],
            Raw::Many(v) => v,
        };
        let mut out = Vec::new();
        for n in names {
            out.push(Factor::parse(&n).ok_or_else(|| {
                serde::de::Error::custom(format!(
                    "unknown approval factor {:?} (use none, local, security_key or totp)",
                    n
                ))
            })?);
        }
        Ok(Requirement::new(out))
    }
}

/// `[approval]` in `parole.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ApprovalPolicy {
    pub low: Requirement,
    pub medium: Requirement,
    pub high: Requirement,
    pub critical: Requirement,
    /// Scope prefix → severity. Raises the built-in level of matching scopes; never lowers it.
    pub scopes: BTreeMap<String, Severity>,
    /// How long a request waits for an answer before the agent is told "pending, carry on and
    /// retry later" (HTTP 423). The prompt stays up. 0 = hold the request until answered.
    pub wait_secs: u64,
    /// How long an answer given after the request gave up is kept for the agent's retry.
    pub retry_window_secs: u64,
    /// Who answers the `local` factor: `touchid` (default) or `remote` (an HTTPS approval
    /// service, `[approval.remote]`). Global policy only.
    pub approver: crate::remote_approver::ApproverKind,
    /// The remote approval service. Global policy only: a project file cannot redirect approvals.
    pub remote: crate::remote_approver::RemoteApproverConfig,
    /// The paired phone (`approver = "phone"`). Global policy only.
    pub phone: crate::phone_approver::PhoneApproverConfig,
}

pub const DEFAULT_APPROVAL_WAIT_SECS: u64 = 10;
pub const DEFAULT_RETRY_WINDOW_SECS: u64 = 30 * 60;

impl Default for ApprovalPolicy {
    fn default() -> Self {
        Self {
            low: Requirement::local(),
            medium: Requirement::local(),
            high: Requirement::local(),
            critical: Requirement::local(),
            scopes: BTreeMap::new(),
            wait_secs: DEFAULT_APPROVAL_WAIT_SECS,
            retry_window_secs: DEFAULT_RETRY_WINDOW_SECS,
            approver: Default::default(),
            remote: Default::default(),
            phone: Default::default(),
        }
    }
}

impl ApprovalPolicy {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    pub fn requirement(&self, sev: Severity) -> &Requirement {
        match sev {
            Severity::Low => &self.low,
            Severity::Medium => &self.medium,
            Severity::High => &self.high,
            Severity::Critical => &self.critical,
        }
    }

    /// Severity of a full scope key. Compound scopes (`a|b`) take the highest part.
    pub fn severity_for_scope(&self, scope_key: &str) -> Severity {
        let mut best: Option<Severity> = None;
        for raw in scope_key.split('|') {
            let Some(part) = strip_wrappers(raw) else {
                continue;
            };
            let mut sev = default_severity(part);
            for (prefix, s) in &self.scopes {
                if part.starts_with(prefix.as_str()) && *s > sev {
                    sev = *s;
                }
            }
            best = Some(best.map_or(sev, |b| b.max(sev)));
        }
        best.unwrap_or(Severity::Medium)
    }

    pub fn requirement_for_scope(&self, scope_key: &str) -> (Severity, &Requirement) {
        let sev = self.severity_for_scope(scope_key);
        (sev, self.requirement(sev))
    }

    /// The global policy plus what a trusted project policy asks for. The result is never weaker
    /// than `self`: each level needs both sets of factors, and scope overrides take the higher.
    pub fn merged_with_project(&self, project: &ApprovalPolicy) -> ApprovalPolicy {
        let mut scopes = self.scopes.clone();
        for (k, v) in &project.scopes {
            let e = scopes.entry(k.clone()).or_insert(*v);
            if *v > *e {
                *e = *v;
            }
        }
        let pick = |g: &Requirement, p: &Requirement| {
            // A level the project file leaves at the default inherits the global one unchanged
            // (so a project without `[approval]` changes nothing); "none" adds nothing.
            if *p == Requirement::local() {
                g.clone()
            } else {
                g.union(p)
            }
        };
        ApprovalPolicy {
            low: pick(&self.low, &project.low),
            medium: pick(&self.medium, &project.medium),
            high: pick(&self.high, &project.high),
            critical: pick(&self.critical, &project.critical),
            scopes,
            // Global only: a project file cannot make prompts hold requests longer, and can only
            // shorten how long a late answer is kept.
            wait_secs: self.wait_secs,
            retry_window_secs: if project.retry_window_secs == DEFAULT_RETRY_WINDOW_SECS {
                self.retry_window_secs
            } else {
                self.retry_window_secs.min(project.retry_window_secs)
            },
            // Global only: where approvals go is the user's decision, never a project's.
            approver: self.approver,
            remote: self.remote.clone(),
            phone: self.phone.clone(),
        }
    }

    /// Factors this policy needs that are not enrolled yet.
    pub fn missing_factors(&self, store: &FactorStore) -> Vec<(Severity, Factor)> {
        let mut out = Vec::new();
        for sev in Severity::ALL {
            let req = self.requirement(sev);
            if req.needs(Factor::SecurityKey) && store.security_keys.is_empty() {
                out.push((sev, Factor::SecurityKey));
            }
            if req.needs(Factor::Totp) && store.totp.is_none() {
                out.push((sev, Factor::Totp));
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------------------------
// Enrolled factors
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyAlg {
    Es256,
    Ed25519,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityKeyRecord {
    pub name: String,
    /// Base64 (standard) credential ID.
    pub credential_id: String,
    pub alg: KeyAlg,
    /// Base64 public key: uncompressed SEC1 point for ES256, raw 32 bytes for Ed25519.
    pub public_key: String,
    #[serde(default)]
    pub sign_count: u32,
    pub added_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TotpRecord {
    /// Base32 (RFC 4648, no padding) shared secret.
    pub secret: String,
    #[serde(default = "default_digits")]
    pub digits: u32,
    #[serde(default = "default_period")]
    pub period: u64,
    /// Highest time step accepted so far; codes at or below it are refused (no replay).
    #[serde(default)]
    pub last_step: u64,
    pub added_at: DateTime<Utc>,
}

fn default_digits() -> u32 {
    6
}
fn default_period() -> u64 {
    30
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FactorStore {
    #[serde(default)]
    pub security_keys: Vec<SecurityKeyRecord>,
    #[serde(default)]
    pub totp: Option<TotpRecord>,
}

impl FactorStore {
    pub fn path(parole_home: &Path) -> PathBuf {
        parole_home.join("vault").join("approval_factors.json")
    }

    pub fn load(parole_home: &Path) -> Result<Self> {
        let p = Self::path(parole_home);
        match std::fs::read_to_string(&p) {
            Ok(raw) => serde_json::from_str(&raw).with_context(|| format!("reading {}", p.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e).with_context(|| format!("reading {}", p.display())),
        }
    }

    /// Atomic write, mode 0600.
    pub fn save(&self, parole_home: &Path) -> Result<()> {
        let p = Self::path(parole_home);
        let dir = p.parent().ok_or_else(|| anyhow!("bad factor path"))?;
        std::fs::create_dir_all(dir)?;
        let tmp = dir.join(format!(".approval_factors.{}.tmp", std::process::id()));
        {
            use std::io::Write;
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp)?;
            f.write_all(serde_json::to_string_pretty(self)?.as_bytes())?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, &p)?;
        Ok(())
    }

    pub fn credential_ids(&self) -> Vec<Vec<u8>> {
        self.security_keys
            .iter()
            .filter_map(|k| b64().decode(&k.credential_id).ok())
            .collect()
    }
}

fn b64() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}
use base64::Engine as _;

// ---------------------------------------------------------------------------------------------
// Security keys
// ---------------------------------------------------------------------------------------------

pub struct NewCredential {
    pub credential_id: Vec<u8>,
    pub alg: KeyAlg,
    pub public_key: Vec<u8>,
}

pub struct RawAssertion {
    /// May be empty when the request allowed a single credential.
    pub credential_id: Vec<u8>,
    pub auth_data: Vec<u8>,
    pub signature: Vec<u8>,
}

/// A FIDO2 authenticator. The hardware implementation talks CTAP2 over USB HID; tests use a
/// software key.
pub trait KeyDevice: Send + Sync {
    fn register(&self, rp_id: &str, challenge: &[u8], pin: Option<&str>) -> Result<NewCredential>;
    fn assert(&self, rp_id: &str, challenge: &[u8], credential_ids: &[Vec<u8>]) -> Result<RawAssertion>;
}

/// Builds the record stored at enrolment.
pub fn record_from_credential(name: &str, c: &NewCredential) -> SecurityKeyRecord {
    SecurityKeyRecord {
        name: name.to_string(),
        credential_id: b64().encode(&c.credential_id),
        alg: c.alg,
        public_key: b64().encode(&c.public_key),
        sign_count: 0,
        added_at: Utc::now(),
    }
}

/// Checks an assertion against the enrolled keys: right relying party, user present, valid
/// signature over `authData || SHA-256(challenge)`, and a signature counter that moved forward
/// (when the key keeps one). Updates the stored counter. Returns the key's index.
pub fn verify_assertion(
    keys: &mut [SecurityKeyRecord],
    challenge: &[u8],
    a: &RawAssertion,
) -> std::result::Result<usize, String> {
    let ad = &a.auth_data;
    if ad.len() < 37 {
        return Err("authenticator data too short".into());
    }
    let rp_hash = digest::digest(&digest::SHA256, RP_ID.as_bytes());
    if &ad[..32] != rp_hash.as_ref() {
        return Err("assertion is for a different relying party".into());
    }
    if ad[32] & 0x01 == 0 {
        return Err("the key did not register a touch (user presence flag missing)".into());
    }
    let counter = u32::from_be_bytes([ad[33], ad[34], ad[35], ad[36]]);
    let mut msg = ad.clone();
    msg.extend_from_slice(digest::digest(&digest::SHA256, challenge).as_ref());

    let candidates: Vec<usize> = if a.credential_id.is_empty() {
        (0..keys.len()).collect()
    } else {
        let id = b64().encode(&a.credential_id);
        keys.iter()
            .enumerate()
            .filter(|(_, k)| k.credential_id == id)
            .map(|(i, _)| i)
            .collect()
    };
    if candidates.is_empty() {
        return Err("assertion came from a key that is not enrolled".into());
    }
    for i in candidates {
        let k = &keys[i];
        let Ok(pk) = b64().decode(&k.public_key) else {
            continue;
        };
        let alg: &dyn signature::VerificationAlgorithm = match k.alg {
            KeyAlg::Es256 => &signature::ECDSA_P256_SHA256_ASN1,
            KeyAlg::Ed25519 => &signature::ED25519,
        };
        if signature::UnparsedPublicKey::new(alg, &pk)
            .verify(&msg, &a.signature)
            .is_ok()
        {
            if (counter != 0 || k.sign_count != 0) && counter <= k.sign_count {
                return Err(format!(
                    "signature counter went backwards on key '{}' ({} after {}): possible cloned key",
                    k.name, counter, k.sign_count
                ));
            }
            keys[i].sign_count = counter;
            return Ok(i);
        }
    }
    Err("security key signature did not verify".into())
}

/// Fresh 32-byte challenge.
pub fn challenge() -> [u8; 32] {
    use ring::rand::SecureRandom;
    let mut c = [0u8; 32];
    ring::rand::SystemRandom::new()
        .fill(&mut c)
        .expect("system RNG");
    c
}

/// The USB/NFC-over-HID key on this Mac (macOS only).
pub struct HidKeyDevice;

#[cfg(target_os = "macos")]
impl KeyDevice for HidKeyDevice {
    fn register(&self, rp_id: &str, challenge: &[u8], pin: Option<&str>) -> Result<NewCredential> {
        use ctap_hid_fido2::fidokey::MakeCredentialArgsBuilder;
        use ctap_hid_fido2::public_key::PublicKeyType;
        let dev = open_hid_key()?;
        let mut b = MakeCredentialArgsBuilder::new(rp_id, challenge);
        b = match pin {
            Some(p) => b.pin(p),
            None => b.without_pin_and_uv(),
        };
        let att = dev.make_credential_with_args(&b.build())?;
        let alg = match att.credential_publickey.key_type {
            PublicKeyType::Ecdsa256 => KeyAlg::Es256,
            PublicKeyType::Ed25519 => KeyAlg::Ed25519,
            PublicKeyType::Unknown => return Err(anyhow!("the key returned an unsupported key type")),
        };
        Ok(NewCredential {
            credential_id: att.credential_descriptor.id.clone(),
            alg,
            public_key: att.credential_publickey.der.clone(),
        })
    }

    fn assert(&self, rp_id: &str, challenge: &[u8], credential_ids: &[Vec<u8>]) -> Result<RawAssertion> {
        use ctap_hid_fido2::fidokey::GetAssertionArgsBuilder;
        let dev = open_hid_key()?;
        let mut b = GetAssertionArgsBuilder::new(rp_id, challenge).without_pin_and_uv();
        for id in credential_ids {
            b = b.add_credential_id(id);
        }
        let mut out = dev.get_assertion_with_args(&b.build())?;
        let a = out
            .drain(..)
            .next()
            .ok_or_else(|| anyhow!("the key returned no assertion"))?;
        Ok(RawAssertion {
            credential_id: a.credential_id,
            auth_data: a.auth_data,
            signature: a.signature,
        })
    }
}

#[cfg(target_os = "macos")]
fn open_hid_key() -> Result<ctap_hid_fido2::FidoKeyHid> {
    let mut cfg = ctap_hid_fido2::Cfg::init();
    cfg.enable_keep_alive_msg = false;
    ctap_hid_fido2::FidoKeyHidFactory::create(&cfg).map_err(|e| {
        let m = e.to_string();
        if m.contains("not found") {
            anyhow!("no security key found: plug one in")
        } else if m.contains("Multiple") {
            anyhow!("more than one security key is plugged in: leave just one")
        } else {
            e
        }
    })
}

#[cfg(not(target_os = "macos"))]
impl KeyDevice for HidKeyDevice {
    fn register(&self, _: &str, _: &[u8], _: Option<&str>) -> Result<NewCredential> {
        Err(anyhow!("security keys are supported on macOS only"))
    }
    fn assert(&self, _: &str, _: &[u8], _: &[Vec<u8>]) -> Result<RawAssertion> {
        Err(anyhow!("security keys are supported on macOS only"))
    }
}

// ---------------------------------------------------------------------------------------------
// TOTP (RFC 6238, HMAC-SHA1, as every authenticator app implements it)
// ---------------------------------------------------------------------------------------------

pub fn new_totp_secret() -> Vec<u8> {
    use ring::rand::SecureRandom;
    let mut s = vec![0u8; 20];
    ring::rand::SystemRandom::new().fill(&mut s).expect("system RNG");
    s
}

pub fn totp_code(secret: &[u8], step: u64, digits: u32) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let tag = hmac::sign(&key, &step.to_be_bytes());
    let h = tag.as_ref();
    let off = (h[h.len() - 1] & 0x0f) as usize;
    let bin = (u32::from(h[off] & 0x7f) << 24)
        | (u32::from(h[off + 1]) << 16)
        | (u32::from(h[off + 2]) << 8)
        | u32::from(h[off + 3]);
    let m = 10u32.pow(digits.min(9));
    format!("{:0width$}", bin % m, width = digits as usize)
}

/// Accepts a code for the current step or one either side, once. Updates `last_step`.
pub fn verify_totp(rec: &mut TotpRecord, code: &str, now_unix: u64) -> bool {
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if code.len() != rec.digits as usize || !code.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let Some(secret) = base32_decode(&rec.secret) else {
        return false;
    };
    let now = now_unix / rec.period.max(1);
    for step in [now.saturating_sub(1), now, now + 1] {
        if step <= rec.last_step {
            continue;
        }
        let want = totp_code(&secret, step, rec.digits);
        let diff = want
            .bytes()
            .zip(code.bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b));
        if diff == 0 {
            rec.last_step = step;
            return true;
        }
    }
    false
}

/// `otpauth://` URI for authenticator apps.
pub fn totp_uri(secret_b32: &str, account: &str) -> String {
    format!(
        "otpauth://totp/Parole:{}?secret={}&issuer=Parole&algorithm=SHA1&digits=6&period=30",
        urlencoding::encode(account),
        secret_b32
    )
}

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for &b in data {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            out.push(B32[((buf >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(B32[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for c in s.chars().filter(|c| *c != '=' && !c.is_whitespace() && *c != '-') {
        let v = B32.iter().position(|x| *x as char == c.to_ascii_uppercase())? as u32;
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            out.push((buf >> (bits - 8)) as u8);
            bits -= 8;
        }
        buf &= (1 << bits) - 1;
    }
    Some(out)
}

// ---------------------------------------------------------------------------------------------
// Code entry
// ---------------------------------------------------------------------------------------------

/// Where `paroled` asks for an authenticator code.
pub trait CodeAsker: Send + Sync {
    /// The typed code, or `None` if cancelled; `Err` when no dialog can be shown.
    fn ask(&self, prompt: &str) -> Result<Option<String>>;
}

/// A system dialog shown by `osascript` from `paroled` (outside the sandbox, which cannot send
/// AppleEvents). Times out after 90 seconds.
pub struct DialogCodeAsker;

impl CodeAsker for DialogCodeAsker {
    fn ask(&self, prompt: &str) -> Result<Option<String>> {
        #[cfg(target_os = "macos")]
        {
            let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
            let script = format!(
                "set r to display dialog \"{}\" default answer \"\" with hidden answer with title \"Parole\" with icon caution buttons {{\"Deny\", \"Allow\"}} default button \"Allow\" cancel button \"Deny\" giving up after 90\nif gave up of r then return \"\"\nreturn \"ok:\" & (text returned of r)",
                esc(prompt)
            );
            let out = std::process::Command::new("/usr/bin/osascript")
                .arg("-e")
                .arg(script)
                .output()
                .context("running osascript")?;
            if !out.status.success() {
                let err = String::from_utf8_lossy(&out.stderr);
                if err.contains("-128") {
                    return Ok(None); // Deny pressed
                }
                return Err(anyhow!("could not show the code dialog: {}", err.trim()));
            }
            let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
            Ok(text.strip_prefix("ok:").map(|s| s.to_string()))
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = prompt;
            Err(anyhow!("authenticator-code dialogs are supported on macOS only"))
        }
    }
}

/// Posts a banner (used to say "touch your security key"). Best effort.
pub fn notify(title: &str, body: &str) {
    #[cfg(target_os = "macos")]
    {
        let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
        let _ = std::process::Command::new("/usr/bin/osascript")
            .arg("-e")
            .arg(format!(
                "display notification \"{}\" with title \"{}\"",
                esc(body),
                esc(title)
            ))
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (title, body);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

    /// A software FIDO2 key for tests.
    pub struct SoftKey {
        pub pkcs8: Vec<u8>,
        pub id: Vec<u8>,
        pub counter: std::sync::atomic::AtomicU32,
        pub present: bool,
        pub rp: &'static str,
    }

    impl SoftKey {
        pub fn new() -> Self {
            let rng = ring::rand::SystemRandom::new();
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
                .unwrap()
                .as_ref()
                .to_vec();
            Self {
                pkcs8,
                id: challenge().to_vec(),
                counter: 0.into(),
                present: true,
                rp: RP_ID,
            }
        }
        fn pair(&self) -> EcdsaKeyPair {
            EcdsaKeyPair::from_pkcs8(
                &ECDSA_P256_SHA256_ASN1_SIGNING,
                &self.pkcs8,
                &ring::rand::SystemRandom::new(),
            )
            .unwrap()
        }
    }

    impl KeyDevice for SoftKey {
        fn register(&self, _rp: &str, _c: &[u8], _pin: Option<&str>) -> Result<NewCredential> {
            Ok(NewCredential {
                credential_id: self.id.clone(),
                alg: KeyAlg::Es256,
                public_key: self.pair().public_key().as_ref().to_vec(),
            })
        }
        fn assert(&self, _rp: &str, challenge: &[u8], ids: &[Vec<u8>]) -> Result<RawAssertion> {
            if !ids.iter().any(|i| *i == self.id) {
                return Err(anyhow!("no credentials"));
            }
            let n = self.counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            let mut ad = digest::digest(&digest::SHA256, self.rp.as_bytes()).as_ref().to_vec();
            ad.push(if self.present { 0x01 } else { 0x00 });
            ad.extend_from_slice(&n.to_be_bytes());
            let mut msg = ad.clone();
            msg.extend_from_slice(digest::digest(&digest::SHA256, challenge).as_ref());
            let sig = self
                .pair()
                .sign(&ring::rand::SystemRandom::new(), &msg)
                .unwrap()
                .as_ref()
                .to_vec();
            Ok(RawAssertion {
                credential_id: self.id.clone(),
                auth_data: ad,
                signature: sig,
            })
        }
    }

    #[test]
    fn severity_defaults_and_compound_scopes() {
        let p = ApprovalPolicy::default();
        assert_eq!(p.severity_for_scope("egress:host:example.com"), Severity::Low);
        assert_eq!(p.severity_for_scope("github:push:acme"), Severity::Medium);
        assert_eq!(p.severity_for_scope("stripe:/v1/refunds:5000"), Severity::High);
        assert_eq!(p.severity_for_scope("github:admin:acme:hooks"), Severity::Critical);
        assert_eq!(p.severity_for_scope("publish:npm:left-pad"), Severity::Critical);
        assert_eq!(
            p.severity_for_scope("stripe:payout_destination:/v1/account/external_accounts"),
            Severity::Critical
        );
        // Wrappers do not hide the action; a compound scope takes its highest part.
        assert_eq!(p.severity_for_scope("agent:ci|taint:3:github:merge:acme"), Severity::High);
        assert_eq!(
            p.severity_for_scope("slack:channel:C1|outbound:slack.com:abcd"),
            Severity::High
        );
        assert_eq!(p.severity_for_scope("something:new"), Severity::Medium);
    }

    #[test]
    fn scope_overrides_only_raise() {
        let mut p = ApprovalPolicy::default();
        p.scopes.insert("github:push:".into(), Severity::Critical);
        p.scopes.insert("publish:".into(), Severity::Low);
        assert_eq!(p.severity_for_scope("github:push:acme"), Severity::Critical);
        assert_eq!(p.severity_for_scope("publish:npm:x"), Severity::Critical);
    }

    #[test]
    fn parses_strings_and_arrays() {
        #[derive(Deserialize)]
        struct W {
            approval: ApprovalPolicy,
        }
        let w: W = toml::from_str(
            r#"[approval]
low = "none"
high = "yubikey"
critical = ["security-key", "touchid", "totp"]
[approval.scopes]
"github:push:" = "high"
"#,
        )
        .unwrap();
        let a = w.approval;
        assert!(a.low.is_none());
        assert_eq!(a.medium, Requirement::local());
        assert_eq!(a.high.factors(), &[Factor::SecurityKey]);
        assert_eq!(
            a.critical.factors(),
            &[Factor::Local, Factor::SecurityKey, Factor::Totp]
        );
        assert_eq!(a.severity_for_scope("github:push:x"), Severity::High);
        let bad: std::result::Result<W, _> = toml::from_str("[approval]\nhigh = \"retina\"\n");
        assert!(bad.is_err());
    }

    #[test]
    fn project_policy_cannot_weaken_global() {
        let mut g = ApprovalPolicy::default();
        g.high = Requirement::new(vec![Factor::SecurityKey]);
        g.scopes.insert("github:push:".into(), Severity::High);
        let mut proj = ApprovalPolicy::default();
        proj.low = Requirement::new(vec![Factor::None]);
        proj.critical = Requirement::new(vec![Factor::Totp]);
        proj.scopes.insert("github:push:".into(), Severity::Low);
        let m = g.merged_with_project(&proj);
        assert_eq!(m.low, Requirement::local(), "'none' in a project file is ignored");
        assert_eq!(m.high.factors(), &[Factor::SecurityKey], "an omitted level keeps the global one");
        assert_eq!(m.critical.factors(), &[Factor::Local, Factor::Totp]);
        assert_eq!(m.severity_for_scope("github:push:x"), Severity::High);
    }

    #[test]
    fn security_key_assertions_verify_and_reject_replays_and_other_keys() {
        let key = SoftKey::new();
        let cred = key.register(RP_ID, &challenge(), None).unwrap();
        let mut keys = vec![record_from_credential("yubi", &cred)];
        let ch = challenge();
        let a = key.assert(RP_ID, &ch, &[key.id.clone()]).unwrap();
        assert_eq!(verify_assertion(&mut keys, &ch, &a), Ok(0));
        assert_eq!(keys[0].sign_count, 1);
        // The same assertion again: counter did not move.
        assert!(verify_assertion(&mut keys, &ch, &a).is_err());
        // Signed over a different challenge.
        let a2 = key.assert(RP_ID, &challenge(), &[key.id.clone()]).unwrap();
        assert!(verify_assertion(&mut keys, &ch, &a2).is_err());
        // A different (not enrolled) key with the same credential ID.
        let other = SoftKey { id: key.id.clone(), ..SoftKey::new() };
        let a3 = other.assert(RP_ID, &ch, &[key.id.clone()]).unwrap();
        assert!(verify_assertion(&mut keys, &ch, &a3).is_err());
    }

    #[test]
    fn security_key_needs_touch_and_right_rp() {
        let ch = challenge();
        let mut no_touch = SoftKey::new();
        no_touch.present = false;
        let mut keys = vec![record_from_credential(
            "k",
            &no_touch.register(RP_ID, &ch, None).unwrap(),
        )];
        let a = no_touch.assert(RP_ID, &ch, &[no_touch.id.clone()]).unwrap();
        assert!(verify_assertion(&mut keys, &ch, &a).unwrap_err().contains("touch"));

        let mut wrong_rp = SoftKey::new();
        wrong_rp.rp = "evil.example";
        let mut keys = vec![record_from_credential(
            "k",
            &wrong_rp.register(RP_ID, &ch, None).unwrap(),
        )];
        let a = wrong_rp.assert(RP_ID, &ch, &[wrong_rp.id.clone()]).unwrap();
        assert!(verify_assertion(&mut keys, &ch, &a).unwrap_err().contains("relying party"));
    }

    #[test]
    fn totp_matches_rfc6238_and_refuses_reuse() {
        // RFC 6238 appendix B, SHA-1, 8 digits.
        let secret = b"12345678901234567890";
        assert_eq!(totp_code(secret, 59 / 30, 8), "94287082");
        assert_eq!(totp_code(secret, 1111111109 / 30, 8), "07081804");
        assert_eq!(totp_code(secret, 20000000000 / 30, 8), "65353130");

        let mut rec = TotpRecord {
            secret: base32_encode(secret),
            digits: 6,
            period: 30,
            last_step: 0,
            added_at: Utc::now(),
        };
        let now = 1_765_000_000u64;
        let code = totp_code(secret, now / 30, 6);
        assert!(!verify_totp(&mut rec, "000000x", now));
        assert!(verify_totp(&mut rec, &code, now));
        assert!(!verify_totp(&mut rec, &code, now), "a code works once");
        let next = totp_code(secret, now / 30 + 1, 6);
        assert!(verify_totp(&mut rec, &next, now + 30));
        let old = totp_code(secret, now / 30 - 5, 6);
        assert!(!verify_totp(&mut rec, &old, now + 30));
    }

    #[test]
    fn base32_round_trips() {
        for len in 0..25 {
            let d: Vec<u8> = (0..len as u8).map(|i| i.wrapping_mul(37)).collect();
            assert_eq!(base32_decode(&base32_encode(&d)).unwrap(), d);
        }
        assert_eq!(base32_encode(b"foobar"), "MZXW6YTBOI");
        assert!(base32_decode("not base32!").is_none());
    }

    #[test]
    fn missing_factors_are_reported() {
        let mut p = ApprovalPolicy::default();
        p.critical = Requirement::new(vec![Factor::SecurityKey, Factor::Totp]);
        let store = FactorStore::default();
        assert_eq!(
            p.missing_factors(&store),
            vec![
                (Severity::Critical, Factor::SecurityKey),
                (Severity::Critical, Factor::Totp)
            ]
        );
    }
}
