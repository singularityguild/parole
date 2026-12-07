use std::collections::HashMap;
use std::ffi::CString;
use std::time::{Duration as StdDuration, Instant};
use tokio::sync::Mutex;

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

pub struct TouchIdGate {
    mode: TouchIdMode,
    prompt_lock: Mutex<()>,
    recent_denials: parking_lot::Mutex<HashMap<String, Instant>>,
    prompts_shown: std::sync::atomic::AtomicUsize,
}

impl TouchIdGate {
    pub fn new(mode: TouchIdMode) -> Self {
        Self {
            mode,
            prompt_lock: Mutex::new(()),
            recent_denials: parking_lot::Mutex::new(HashMap::new()),
            prompts_shown: std::sync::atomic::AtomicUsize::new(0),
        }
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
        match self.prompt_unlocked(action_summary, lease_ttl_secs).await {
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

    pub async fn prompt(&self, action_summary: &str, lease_ttl_secs: u64) -> TouchIdOutcome {
        // Serialize prompts so multiple concurrent tool calls never stack overlapping OS sheets
        let _guard = self.prompt_lock.lock().await;
        self.prompt_unlocked(action_summary, lease_ttl_secs).await
    }

    pub fn mode(&self) -> TouchIdMode {
        self.mode
    }

    /// How many prompts (or automatic answers) this gate has produced; for tests and the audit view.
    pub fn prompts_shown(&self) -> usize {
        self.prompts_shown.load(std::sync::atomic::Ordering::SeqCst)
    }

    async fn prompt_unlocked(&self, action_summary: &str, lease_ttl_secs: u64) -> TouchIdOutcome {
        self.prompts_shown.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        match self.mode {
            TouchIdMode::AutoApprove => return TouchIdOutcome::Approved,
            TouchIdMode::AutoDeny => return TouchIdOutcome::Denied,
            TouchIdMode::Native => {}
        }

        let reason = format!(
            "allow this: {} (approval lasts {})",
            action_summary,
            human_duration(lease_ttl_secs)
        );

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
                g.prompt_for_scope("egress:host:example.com", "connect", 3600, &l).await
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
        gate.prompt_for_scope("egress:host:a.com", "a", 60, &leases).await;
        gate.prompt_for_scope("egress:host:b.com", "b", 60, &leases).await;
        gate.prompt_for_scope("egress:host:a.com", "a", 60, &leases).await;
        assert_eq!(gate.prompts_shown(), 2);
    }

    #[test]
    fn durations_read_naturally() {
        assert_eq!(human_duration(60), "1 minute");
        assert_eq!(human_duration(28800), "8 hours");
        assert_eq!(human_duration(45), "45 seconds");
    }
}
