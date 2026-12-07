use std::collections::HashMap;
use std::ffi::CString;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration as StdDuration, Instant};
use tokio::sync::Mutex;

use crate::approval::{
    self, ApprovalPolicy, CodeAsker, DialogCodeAsker, Factor, FactorStore, HidKeyDevice, KeyDevice,
};
use crate::policy::{CapabilityLease, LeaseManager};

/// After a prompt is cancelled, other requests for the same scope are refused for this long without
/// asking again, so one "Cancel" covers a burst of queued connections.
const DENIAL_MEMORY: StdDuration = StdDuration::from_secs(30);

/// Result of [`TouchIdGate::prompt_for_scope`].
#[derive(Debug, Clone)]
pub enum ScopedApproval {
    /// An approval granted earlier (possibly while this request waited in line) still covers the scope.
    Existing(CapabilityLease),
    /// The user approved just now; a lease was granted.
    Granted(CapabilityLease),
    /// The user cancelled (now, or within the last few seconds for the same scope).
    Denied,
    /// Touch ID could not be shown; callers fail closed.
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TouchIdOutcome {
    Approved,
    Denied,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TouchIdMode {
    Native,
    AutoApprove,
    AutoDeny,
}

impl TouchIdMode {
    pub fn from_env() -> Self {
        match std::env::var("PAROLE_TOUCHID_MODE")
            .unwrap_or_default()
            .to_ascii_lowercase()
            .as_str()
        {
            "approve" | "auto_approve" | "allow" => Self::AutoApprove,
            "deny" | "auto_deny" | "block" => Self::AutoDeny,
            _ => Self::Native,
        }
    }
}

/// Where the second factors come from. `home` locates the enrolled factors
/// (`vault/approval_factors.json`); without it, levels that need a key or a code fail closed.
pub struct FactorBackends {
    pub home: Option<PathBuf>,
    pub key: Arc<dyn KeyDevice>,
    pub code: Arc<dyn CodeAsker>,
}

impl Default for FactorBackends {
    fn default() -> Self {
        Self {
            home: None,
            key: Arc::new(HidKeyDevice),
            code: Arc::new(DialogCodeAsker),
        }
    }
}

/// Asks for approvals. Despite the name it handles every factor: what a prompt needs comes from
/// the scope's severity and `[approval]` in the policy (see [`crate::approval`]).
pub struct TouchIdGate {
    mode: TouchIdMode,
    prompt_lock: Mutex<()>,
    recent_denials: parking_lot::Mutex<HashMap<String, Instant>>,
    prompts_shown: std::sync::atomic::AtomicUsize,
    backends: FactorBackends,
}

impl TouchIdGate {
    pub fn new(mode: TouchIdMode) -> Self {
        Self {
            mode,
            prompt_lock: Mutex::new(()),
            recent_denials: parking_lot::Mutex::new(HashMap::new()),
            prompts_shown: std::sync::atomic::AtomicUsize::new(0),
            backends: FactorBackends::default(),
        }
    }

    /// Reads enrolled security keys and the authenticator secret from `<parole_home>/vault/`.
    pub fn with_home(mut self, parole_home: impl Into<PathBuf>) -> Self {
        self.backends.home = Some(parole_home.into());
        self
    }

    /// Replaces the factor backends (tests use a software key and a scripted code source).
    pub fn with_backends(mut self, backends: FactorBackends) -> Self {
        self.backends = backends;
        self
    }

    /// Ask once per scope. Concurrent requests for the same scope wait in line; when their turn comes they
    /// reuse an approval granted meanwhile, or a denial from the last [`DENIAL_MEMORY`], instead of
    /// showing another prompt.
    pub async fn prompt_for_scope(
        &self,
        scope_key: &str,
        action_summary: &str,
        lease_ttl_secs: u64,
        leases: &LeaseManager,
        approval: &ApprovalPolicy,
    ) -> ScopedApproval {
        let _guard = self.prompt_lock.lock().await;
        if let Some(existing) = leases.find_active(scope_key) {
            return ScopedApproval::Existing(existing);
        }
        {
            let mut denials = self.recent_denials.lock();
            denials.retain(|_, at| at.elapsed() < DENIAL_MEMORY);
            if denials.contains_key(scope_key) {
                return ScopedApproval::Denied;
            }
        }
        match self
            .prompt_unlocked(scope_key, action_summary, lease_ttl_secs, approval)
            .await
        {
            TouchIdOutcome::Approved => ScopedApproval::Granted(leases.grant(
                scope_key.to_string(),
                action_summary.to_string(),
                lease_ttl_secs,
            )),
            TouchIdOutcome::Denied => {
                self.recent_denials.lock().insert(scope_key.to_string(), Instant::now());
                ScopedApproval::Denied
            }
            TouchIdOutcome::Unavailable => ScopedApproval::Unavailable,
        }
    }

    /// One approval for `scope_key` without lease bookkeeping (callers keep their own leases).
    pub async fn prompt(
        &self,
        scope_key: &str,
        action_summary: &str,
        lease_ttl_secs: u64,
        approval: &ApprovalPolicy,
    ) -> TouchIdOutcome {
        // Serialize prompts so multiple concurrent tool calls never stack overlapping OS sheets
        let _guard = self.prompt_lock.lock().await;
        self.prompt_unlocked(scope_key, action_summary, lease_ttl_secs, approval)
            .await
    }

    pub fn mode(&self) -> TouchIdMode {
        self.mode
    }

    /// How many prompts (or automatic answers) this gate has produced; for tests and the audit view.
    pub fn prompts_shown(&self) -> usize {
        self.prompts_shown.load(std::sync::atomic::Ordering::SeqCst)
    }

    async fn prompt_unlocked(
        &self,
        scope_key: &str,
        action_summary: &str,
        lease_ttl_secs: u64,
        approval: &ApprovalPolicy,
    ) -> TouchIdOutcome {
        let (severity, req) = approval.requirement_for_scope(scope_key);
        let req = req.clone();
        if req.is_none() {
            // `[approval] <level> = "none"`: approved without asking (still audited and leased).
            return TouchIdOutcome::Approved;
        }
        self.prompts_shown.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        match self.mode {
            TouchIdMode::AutoApprove => return TouchIdOutcome::Approved,
            TouchIdMode::AutoDeny => return TouchIdOutcome::Denied,
            TouchIdMode::Native => {}
        }
        // 0 = a one-off approval (e.g. enrolling a factor), not a lease.
        let lasts = if lease_ttl_secs == 0 {
            String::new()
        } else {
            human_duration(lease_ttl_secs)
        };
        for factor in req.factors() {
            let outcome = match factor {
                Factor::None => TouchIdOutcome::Approved,
                Factor::Local => self.local_prompt(action_summary, &lasts).await,
                Factor::SecurityKey => self.security_key_prompt(action_summary, severity).await,
                Factor::Totp => self.totp_prompt(action_summary, severity, &lasts).await,
            };
            if outcome != TouchIdOutcome::Approved {
                return outcome;
            }
        }
        TouchIdOutcome::Approved
    }

    async fn security_key_prompt(
        &self,
        action_summary: &str,
        severity: approval::Severity,
    ) -> TouchIdOutcome {
        let Some(home) = self.backends.home.clone() else {
            tracing::warn!("security key required but no Parole home configured: refusing");
            return TouchIdOutcome::Unavailable;
        };
        let key = self.backends.key.clone();
        approval::notify(
            &format!("Parole: touch your security key ({})", severity.as_str()),
            action_summary,
        );
        tokio::task::spawn_blocking(move || {
            let mut store = match FactorStore::load(&home) {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!("cannot read enrolled security keys: {:#}", e);
                    return TouchIdOutcome::Unavailable;
                }
            };
            if store.security_keys.is_empty() {
                tracing::warn!(
                    "approval needs a security key but none is enrolled (`parole approval add-key`)"
                );
                return TouchIdOutcome::Unavailable;
            }
            let ch = approval::challenge();
            let a = match key.assert(approval::RP_ID, &ch, &store.credential_ids()) {
                Ok(a) => a,
                Err(e) => {
                    let m = format!("{:#}", e);
                    tracing::warn!("security key approval failed: {}", m);
                    return if m.contains("no security key found")
                        || m.contains("more than one security key")
                    {
                        TouchIdOutcome::Unavailable
                    } else {
                        TouchIdOutcome::Denied
                    };
                }
            };
            match approval::verify_assertion(&mut store.security_keys, &ch, &a) {
                Ok(_) => {
                    if let Err(e) = store.save(&home) {
                        tracing::warn!("could not record security key counter: {:#}", e);
                    }
                    TouchIdOutcome::Approved
                }
                Err(e) => {
                    tracing::warn!("security key assertion rejected: {}", e);
                    TouchIdOutcome::Denied
                }
            }
        })
        .await
        .unwrap_or(TouchIdOutcome::Unavailable)
    }

    async fn totp_prompt(
        &self,
        action_summary: &str,
        severity: approval::Severity,
        lasts: &str,
    ) -> TouchIdOutcome {
        let Some(home) = self.backends.home.clone() else {
            tracing::warn!("authenticator code required but no Parole home configured: refusing");
            return TouchIdOutcome::Unavailable;
        };
        let asker = self.backends.code.clone();
        let prompt = format!(
            "Allow: {}\n\nSeverity: {}.{}\n\nEnter the code from your authenticator app.",
            action_summary,
            severity.as_str(),
            if lasts.is_empty() {
                String::new()
            } else {
                format!(" Approval lasts {}.", lasts)
            }
        );
        tokio::task::spawn_blocking(move || {
            match FactorStore::load(&home) {
                Ok(s) if s.totp.is_some() => {}
                Ok(_) => {
                    tracing::warn!(
                        "approval needs an authenticator code but none is set up (`parole approval totp-setup`)"
                    );
                    return TouchIdOutcome::Unavailable;
                }
                Err(e) => {
                    tracing::warn!("cannot read authenticator settings: {:#}", e);
                    return TouchIdOutcome::Unavailable;
                }
            }
            let code = match asker.ask(&prompt) {
                Ok(Some(c)) => c,
                Ok(None) => return TouchIdOutcome::Denied,
                Err(e) => {
                    tracing::warn!("cannot ask for an authenticator code: {:#}", e);
                    return TouchIdOutcome::Unavailable;
                }
            };
            // Re-read after the wait so a code used meanwhile (another prompt) is not reused.
            let mut store = match FactorStore::load(&home) {
                Ok(s) => s,
                Err(_) => return TouchIdOutcome::Unavailable,
            };
            let Some(rec) = store.totp.as_mut() else {
                return TouchIdOutcome::Unavailable;
            };
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            if approval::verify_totp(rec, &code, now) {
                if let Err(e) = store.save(&home) {
                    // Without the saved step the code could be replayed: refuse.
                    tracing::warn!("could not record authenticator code use: {:#}", e);
                    return TouchIdOutcome::Unavailable;
                }
                TouchIdOutcome::Approved
            } else {
                tracing::warn!("wrong or reused authenticator code");
                TouchIdOutcome::Denied
            }
        })
        .await
        .unwrap_or(TouchIdOutcome::Unavailable)
    }

    async fn local_prompt(&self, action_summary: &str, lasts: &str) -> TouchIdOutcome {
        let reason = if lasts.is_empty() {
            format!("allow this: {}", action_summary)
        } else {
            format!("allow this: {} (approval lasts {})", action_summary, lasts)
        };

        #[cfg(target_os = "macos")]
        {
            let reason_clean = reason.replace('\0', "");
            let res = tokio::task::spawn_blocking(move || {
                let c_str = match CString::new(reason_clean) {
                    Ok(s) => s,
                    Err(_) => return -1,
                };
                // SAFETY: `c_str` is a valid NUL-terminated UTF-8 string that outlives the synchronous call.
                unsafe { parole_touchid_authenticate(c_str.as_ptr()) }
            })
            .await
            .unwrap_or(-1);

            match res {
                1 => TouchIdOutcome::Approved,
                0 => TouchIdOutcome::Denied,
                _ => TouchIdOutcome::Unavailable,
            }
        }

        #[cfg(not(target_os = "macos"))]
        {
            let _ = reason;
            TouchIdOutcome::Unavailable
        }
    }
}

#[cfg(target_os = "macos")]
extern "C" {
    fn parole_touchid_authenticate(reason_utf8: *const std::os::raw::c_char) -> std::os::raw::c_int;
    fn parole_approval_method() -> std::os::raw::c_int;
}

/// How approval prompts are answered on this Mac. Prompts always use the best one available:
/// Touch ID, then a paired Apple Watch, then the login password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalMethod {
    TouchId,
    AppleWatch,
    Password,
    /// No prompt can be shown (no GUI session, or not macOS): gated requests are refused.
    Unavailable,
}

impl ApprovalMethod {
    /// Asks LocalAuthentication without showing anything.
    pub fn detect() -> Self {
        #[cfg(target_os = "macos")]
        {
            // SAFETY: takes no arguments and only queries LocalAuthentication.
            match unsafe { parole_approval_method() } {
                3 => Self::TouchId,
                2 => Self::AppleWatch,
                1 => Self::Password,
                _ => Self::Unavailable,
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            Self::Unavailable
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::TouchId => "touch_id",
            Self::AppleWatch => "apple_watch",
            Self::Password => "password",
            Self::Unavailable => "unavailable",
        }
    }
}

/// "60 seconds", "5 minutes", "8 hours".
pub fn human_duration(secs: u64) -> String {
    let (n, unit) = if secs >= 3600 && secs % 3600 == 0 {
        (secs / 3600, "hour")
    } else if secs >= 60 && secs % 60 == 0 {
        (secs / 60, "minute")
    } else {
        (secs, "second")
    };
    format!("{} {}{}", n, unit, if n == 1 { "" } else { "s" })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    async fn burst(mode: TouchIdMode) -> (Arc<TouchIdGate>, Vec<ScopedApproval>) {
        let gate = Arc::new(TouchIdGate::new(mode));
        let leases = Arc::new(LeaseManager::new());
        let mut tasks = Vec::new();
        for _ in 0..10 {
            let (g, l) = (gate.clone(), leases.clone());
            tasks.push(tokio::spawn(async move {
                g.prompt_for_scope("egress:host:example.com", "connect", 3600, &l, &ApprovalPolicy::default())
                    .await
            }));
        }
        let mut out = Vec::new();
        for t in tasks {
            out.push(t.await.unwrap());
        }
        (gate, out)
    }

    #[tokio::test]
    async fn concurrent_requests_for_one_host_prompt_once_when_approved() {
        let (gate, out) = burst(TouchIdMode::AutoApprove).await;
        assert_eq!(gate.prompts_shown(), 1);
        assert_eq!(out.iter().filter(|o| matches!(o, ScopedApproval::Granted(_))).count(), 1);
        assert_eq!(out.iter().filter(|o| matches!(o, ScopedApproval::Existing(_))).count(), 9);
    }

    #[tokio::test]
    async fn concurrent_requests_for_one_host_prompt_once_when_cancelled() {
        let (gate, out) = burst(TouchIdMode::AutoDeny).await;
        assert_eq!(gate.prompts_shown(), 1);
        assert!(out.iter().all(|o| matches!(o, ScopedApproval::Denied)));
    }

    #[tokio::test]
    async fn different_hosts_still_each_prompt() {
        let gate = TouchIdGate::new(TouchIdMode::AutoApprove);
        let leases = LeaseManager::new();
        gate.prompt_for_scope("egress:host:a.com", "a", 60, &leases, &ApprovalPolicy::default()).await;
        gate.prompt_for_scope("egress:host:b.com", "b", 60, &leases, &ApprovalPolicy::default()).await;
        gate.prompt_for_scope("egress:host:a.com", "a", 60, &leases, &ApprovalPolicy::default()).await;
        assert_eq!(gate.prompts_shown(), 2);
    }

    struct Codes(parking_lot::Mutex<Vec<Option<String>>>);
    impl CodeAsker for Codes {
        fn ask(&self, _prompt: &str) -> anyhow::Result<Option<String>> {
            Ok(self.0.lock().remove(0))
        }
    }

    fn tiered_gate(home: &std::path::Path, key: Arc<dyn KeyDevice>, codes: Vec<Option<String>>) -> TouchIdGate {
        TouchIdGate::new(TouchIdMode::Native).with_backends(FactorBackends {
            home: Some(home.to_path_buf()),
            key,
            code: Arc::new(Codes(parking_lot::Mutex::new(codes))),
        })
    }

    fn policy(high: Vec<Factor>, critical: Vec<Factor>) -> ApprovalPolicy {
        ApprovalPolicy {
            low: approval::Requirement::new(vec![Factor::None]),
            high: approval::Requirement::new(high),
            critical: approval::Requirement::new(critical),
            ..ApprovalPolicy::default()
        }
    }

    #[tokio::test]
    async fn none_level_approves_without_prompting() {
        let tmp = tempdir();
        let gate = tiered_gate(&tmp, Arc::new(approval::tests::SoftKey::new()), vec![]);
        let leases = LeaseManager::new();
        let p = policy(vec![Factor::SecurityKey], vec![Factor::SecurityKey]);
        let r = gate.prompt_for_scope("egress:host:x.com", "connect", 60, &leases, &p).await;
        assert!(matches!(r, ScopedApproval::Granted(_)));
        assert_eq!(gate.prompts_shown(), 0);
    }

    #[tokio::test]
    async fn security_key_level_needs_an_enrolled_key_and_a_valid_assertion() {
        let tmp = tempdir();
        let key = Arc::new(approval::tests::SoftKey::new());
        let gate = tiered_gate(&tmp, key.clone(), vec![]);
        let leases = LeaseManager::new();
        let p = policy(vec![Factor::SecurityKey], vec![Factor::SecurityKey]);
        // Nothing enrolled: fail closed.
        let r = gate.prompt_for_scope("stripe:/v1/refunds:9000", "refund", 60, &leases, &p).await;
        assert!(matches!(r, ScopedApproval::Unavailable));

        let cred = key.register(approval::RP_ID, &approval::challenge(), None).unwrap();
        let mut store = FactorStore::default();
        store.security_keys.push(approval::record_from_credential("soft", &cred));
        store.save(&tmp).unwrap();
        let r = gate.prompt_for_scope("stripe:/v1/refunds:9000", "refund", 60, &leases, &p).await;
        assert!(matches!(r, ScopedApproval::Granted(_)));
        assert_eq!(FactorStore::load(&tmp).unwrap().security_keys[0].sign_count, 1);

        // A different key, not enrolled, is refused.
        let gate2 = tiered_gate(&tmp, Arc::new(approval::tests::SoftKey::new()), vec![]);
        let r = gate2.prompt_for_scope("github:admin:acme:x", "admin", 60, &leases, &p).await;
        assert!(matches!(r, ScopedApproval::Denied));
    }

    #[tokio::test]
    async fn totp_level_accepts_a_fresh_code_once() {
        let tmp = tempdir();
        let secret = approval::new_totp_secret();
        let mut store = FactorStore::default();
        store.totp = Some(approval::TotpRecord {
            secret: approval::base32_encode(&secret),
            digits: 6,
            period: 30,
            last_step: 0,
            added_at: chrono::Utc::now(),
        });
        store.save(&tmp).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let code = approval::totp_code(&secret, now / 30, 6);
        let gate = tiered_gate(
            &tmp,
            Arc::new(approval::tests::SoftKey::new()),
            vec![Some("123".into()), None, Some(code.clone()), Some(code)],
        );
        let p = policy(vec![Factor::Totp], vec![Factor::Totp]);
        let ask = |scope: &'static str| {
            let (g, p) = (&gate, &p);
            async move { g.prompt(scope, "x", 60, p).await }
        };
        assert_eq!(ask("aws:delete:a").await, TouchIdOutcome::Denied, "wrong code");
        assert_eq!(ask("aws:delete:b").await, TouchIdOutcome::Denied, "cancelled");
        assert_eq!(ask("aws:delete:c").await, TouchIdOutcome::Approved);
        assert_eq!(ask("aws:delete:d").await, TouchIdOutcome::Denied, "replayed code");
    }

    #[tokio::test]
    async fn every_factor_of_a_level_must_pass() {
        let tmp = tempdir();
        let key = Arc::new(approval::tests::SoftKey::new());
        let cred = key.register(approval::RP_ID, &approval::challenge(), None).unwrap();
        let mut store = FactorStore::default();
        store.security_keys.push(approval::record_from_credential("soft", &cred));
        store.save(&tmp).unwrap();
        // Key passes, but no authenticator is set up: the whole approval fails closed.
        let gate = tiered_gate(&tmp, key, vec![]);
        let p = policy(vec![Factor::SecurityKey], vec![Factor::SecurityKey, Factor::Totp]);
        let leases = LeaseManager::new();
        assert!(matches!(
            gate.prompt_for_scope("aws:iam:mutation", "iam", 60, &leases, &p).await,
            ScopedApproval::Unavailable
        ));
        assert!(leases.find_active("aws:iam:mutation").is_none());
    }

    fn tempdir() -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("parole-approval-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn durations_read_naturally() {
        assert_eq!(human_duration(60), "1 minute");
        assert_eq!(human_duration(28800), "8 hours");
        assert_eq!(human_duration(45), "45 seconds");
    }
}
