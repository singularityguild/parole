//! Tripwire alerts. Phantoms are worthless off the proxy, which makes them good tripwires: a
//! phantom sent to an unpinned host, seen in another host's response, or found by `parole check`
//! means the fake key (and whatever file held it) has leaked. Every `Tripwire` event is audited
//! like any other; this module adds a macOS notification and an optional webhook
//! (`[alerts] webhook_url` in the global policy) carrying a JSON summary without secret values.

use crate::events::WiretapEvent;
use crate::vault::SecretRecord;
use bytes::Bytes;
use http::Request;
use http_body_util::Full;
use parking_lot::Mutex;
use serde::Serialize;
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// The same tripwire (host + secrets + path) alerts at most once per window; the audit log
/// still records every occurrence.
const ALERT_DEDUPE_WINDOW: Duration = Duration::from_secs(60);

#[derive(Default)]
pub struct AlertDeduper {
    recent: Mutex<HashMap<String, Instant>>,
}

impl AlertDeduper {
    /// True if an alert for `key` should go out now.
    pub fn should_send(&self, key: &str) -> bool {
        let mut m = self.recent.lock();
        m.retain(|_, at| at.elapsed() < ALERT_DEDUPE_WINDOW);
        if m.contains_key(key) {
            return false;
        }
        m.insert(key.to_string(), Instant::now());
        true
    }
}

/// Webhook body. Names of secrets only, never values; phantoms in the path are replaced by
/// `[PHANTOM:<name>]`.
#[derive(Debug, Clone, Serialize)]
pub struct TripwirePayload {
    pub event: &'static str,
    pub test: bool,
    pub timestamp: String,
    pub host: String,
    pub method: String,
    pub path: String,
    pub secrets: Vec<String>,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
}

/// Removes every phantom and real value of `secrets` from `s`.
pub fn redact_secrets(s: &str, secrets: &[SecretRecord]) -> String {
    let mut out = s.to_string();
    for rec in secrets {
        if rec.real_value.len() >= 6 && out.contains(&rec.real_value) {
            out = out.replace(&rec.real_value, "[REDACTED_BY_PAROLE]");
        }
        if !rec.phantom_token.is_empty() && out.contains(&rec.phantom_token) {
            out = out.replace(&rec.phantom_token, &format!("[PHANTOM:{}]", rec.name));
        }
    }
    out
}

pub fn payload_for(ev: &WiretapEvent, secrets: &[SecretRecord], test: bool) -> TripwirePayload {
    TripwirePayload {
        event: "parole.tripwire",
        test,
        timestamp: ev.timestamp.to_rfc3339(),
        host: redact_secrets(&ev.host, secrets),
        method: ev.method.clone(),
        path: redact_secrets(&ev.path, secrets),
        secrets: ev.secrets_used.clone(),
        reason: redact_secrets(&ev.reason, secrets),
        agent: ev.agent.clone(),
    }
}

/// Shows a macOS notification (`osascript`). Never blocks the caller.
pub fn notify_macos(title: &str, message: &str) -> bool {
    if !cfg!(target_os = "macos") {
        return false;
    }
    let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
    let script = format!(
        "display notification \"{}\" with title \"{}\" sound name \"Basso\"",
        esc(&message.chars().take(300).collect::<String>()),
        esc(title)
    );
    std::thread::spawn(move || {
        let _ = std::process::Command::new("/usr/bin/osascript")
            .arg("-e")
            .arg(script)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    });
    true
}

/// Sends `payload` to `url` in the background with the given client. Returns false if the URL
/// is not http(s) or no async runtime is available.
pub fn post_webhook<C>(client: C, url: &str, payload: &TripwirePayload) -> bool
where
    C: WebhookClient + Send + 'static,
{
    let lower = url.to_ascii_lowercase();
    if !(lower.starts_with("https://") || lower.starts_with("http://")) {
        tracing::warn!("ignoring [alerts] webhook_url: only http(s) URLs are supported");
        return false;
    }
    let Ok(body) = serde_json::to_vec(payload) else {
        return false;
    };
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return false;
    };
    let req = match Request::builder()
        .method("POST")
        .uri(url)
        .header(http::header::CONTENT_TYPE, "application/json")
        .header(http::header::USER_AGENT, "parole-tripwire/1")
        .body(Full::new(Bytes::from(body)))
    {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!("invalid [alerts] webhook_url: {}", e);
            return false;
        }
    };
    handle.spawn(async move {
        match tokio::time::timeout(Duration::from_secs(10), client.send(req)).await {
            Ok(Ok(status)) if status < 400 => {}
            Ok(Ok(status)) => tracing::warn!("tripwire webhook answered HTTP {}", status),
            Ok(Err(e)) => tracing::warn!("tripwire webhook failed: {}", e),
            Err(_) => tracing::warn!("tripwire webhook timed out"),
        }
    });
    true
}

/// Minimal client abstraction so the proxy's upstream client can deliver webhooks.
pub trait WebhookClient {
    fn send(
        &self,
        req: Request<Full<Bytes>>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<u16, String>> + Send>>;
}
