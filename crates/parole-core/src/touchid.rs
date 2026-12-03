use std::ffi::CString;
use tokio::sync::Mutex;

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
}

impl TouchIdGate {
    pub fn new(mode: TouchIdMode) -> Self {
        Self {
            mode,
            prompt_lock: Mutex::new(()),
        }
    }

    pub async fn prompt(&self, action_summary: &str, lease_ttl_secs: u64) -> TouchIdOutcome {
        // Serialize prompts so multiple concurrent tool calls never stack overlapping OS sheets
        let _guard = self.prompt_lock.lock().await;

        match self.mode {
            TouchIdMode::AutoApprove => return TouchIdOutcome::Approved,
            TouchIdMode::AutoDeny => return TouchIdOutcome::Denied,
            TouchIdMode::Native => {}
        }

        let reason = format!(
            "parole: {} ({}s lease)",
            action_summary, lease_ttl_secs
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
}
