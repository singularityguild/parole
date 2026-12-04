//! Key rotation: where each provider's keys are managed, the order to rotate in, and which
//! vaulted keys are stale.
//!
//! A key's age is counted from when its current value was vaulted (`rotated_at`, else
//! `created_at`): Parole cannot know how old a key was before `parole init` saw it. Keys that
//! crossed a classical (non-post-quantum) TLS key exchange, according to `parole pq report`'s
//! audit data, get a shorter limit: traffic recorded today could be decrypted later, so a shorter
//! lifetime bounds what a future quantum attacker could use.
//!
//! `[rotation]` is read from the global `<parole_home>/parole.toml` only (a cloned repo's policy
//! cannot make keys look fresh). It is parsed separately from `ParolePolicyConfig`, which ignores
//! the table.

use parole_core::vault::SecretRecord;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// The order that avoids an outage and a window where both keys are dead.
pub const ROTATION_RULE: &str =
    "Create the new key, switch to it, confirm it works, then revoke the old one.";

/// `[rotation]` in the global policy.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct RotationPolicy {
    /// Warn about keys whose current value is older than this many days (0 = never).
    pub max_age_days: u32,
    /// Shorter limit for keys `parole pq report` saw cross a classical key exchange (0 = same
    /// as `max_age_days`).
    pub classical_kx_max_age_days: u32,
}

impl Default for RotationPolicy {
    fn default() -> Self {
        Self {
            max_age_days: 90,
            classical_kx_max_age_days: 30,
        }
    }
}

impl RotationPolicy {
    pub fn load(parole_home: &Path) -> Self {
        #[derive(Deserialize, Default)]
        struct Only {
            #[serde(default)]
            rotation: RotationPolicy,
        }
        std::fs::read_to_string(parole_home.join("parole.toml"))
            .ok()
            .and_then(|raw| toml::from_str::<Only>(&raw).ok())
            .unwrap_or_default()
            .rotation
    }

    fn limit(&self, classical: bool) -> Option<i64> {
        let base = self.max_age_days as i64;
        let c = self.classical_kx_max_age_days as i64;
        match (classical, base, c) {
            (true, _, c) if c > 0 => Some(if base > 0 { c.min(base) } else { c }),
            (_, b, _) if b > 0 => Some(b),
            _ => None,
        }
    }
}

/// Key-management page for a provider (vault provider names and `parole check` key shapes).
pub fn rotation_url(provider_or_shape: &str) -> Option<&'static str> {
    let p = provider_or_shape.to_ascii_lowercase();
    let url = if p.starts_with("github") {
        "https://github.com/settings/tokens"
    } else if p.starts_with("openai") {
        "https://platform.openai.com/api-keys"
    } else if p.starts_with("anthropic") {
        "https://console.anthropic.com/settings/keys"
    } else if p.starts_with("stripe") {
        "https://dashboard.stripe.com/apikeys"
    } else if p.starts_with("aws") {
        "https://console.aws.amazon.com/iam/home#/security_credentials"
    } else if p.starts_with("slack") {
        "https://api.slack.com/apps"
    } else if p.starts_with("google") || p.starts_with("gcp") {
        "https://console.cloud.google.com/apis/credentials"
    } else if p.starts_with("linear") {
        "https://linear.app/settings/account/security"
    } else if p.starts_with("resend") {
        "https://resend.com/api-keys"
    } else if p.starts_with("supabase") {
        "https://supabase.com/dashboard/account/tokens"
    } else if p.starts_with("gitlab") {
        "https://gitlab.com/-/user_settings/personal_access_tokens"
    } else if p.starts_with("npm") {
        "https://docs.npmjs.com/revoking-access-tokens"
    } else if p.starts_with("huggingface") {
        "https://huggingface.co/settings/tokens"
    } else {
        return None;
    };
    Some(url)
}

/// One sentence on how to rotate a key of this provider/shape.
pub fn rotation_advice(provider_or_shape: &str) -> String {
    let p = provider_or_shape.to_ascii_lowercase();
    if p == "private_key_pem" {
        return format!(
            "Generate a new key pair, install the new public key wherever the old one is trusted, \
             confirm it works, then remove the old public key. {ROTATION_RULE}"
        );
    }
    if p.starts_with("postgres") || p.starts_with("mysql") || p.contains("connection") {
        return format!(
            "Change the database user's password (ALTER USER … PASSWORD …). {ROTATION_RULE}"
        );
    }
    match rotation_url(&p) {
        Some(u) => format!("Rotate at {u}. {ROTATION_RULE}"),
        None => format!("Rotate it wherever it was issued. {ROTATION_RULE}"),
    }
}

/// A vaulted key past its limit.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct StaleKey {
    pub name: String,
    pub provider: String,
    pub age_days: i64,
    pub limit_days: i64,
    /// True when the shorter classical-key-exchange limit applied.
    pub classical_kx: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rotate_url: Option<&'static str>,
}

/// Names of keys that `parole pq report` saw sent over a classical key exchange.
pub fn classical_kx_keys(parole_home: &Path) -> Vec<String> {
    let entries = crate::pq_cmd::read_audit_entries(parole_home).unwrap_or_default();
    parole_core::pq::exposure_report(&entries)
        .keys
        .into_iter()
        .filter(|k| k.classical > 0)
        .map(|k| k.name)
        .collect()
}

/// Keys whose current value is older than the policy allows, oldest first. OAuth grants are
/// skipped (paroled refreshes their access tokens).
pub fn stale_keys(
    secrets: &[SecretRecord],
    policy: &RotationPolicy,
    classical: &[String],
    now: chrono::DateTime<chrono::Utc>,
) -> Vec<StaleKey> {
    let mut out: Vec<StaleKey> = secrets
        .iter()
        .filter(|s| s.oauth.is_none())
        .filter_map(|s| {
            let is_classical = classical.iter().any(|n| n == &s.name);
            let limit = policy.limit(is_classical)?;
            let age = s.age_days(now);
            (age > limit).then(|| StaleKey {
                name: s.name.clone(),
                provider: s.provider.as_str().to_string(),
                age_days: age,
                limit_days: limit,
                classical_kx: is_classical
                    && policy.classical_kx_max_age_days > 0
                    && (policy.max_age_days == 0
                        || policy.classical_kx_max_age_days < policy.max_age_days),
                rotate_url: rotation_url(s.provider.as_str()),
            })
        })
        .collect();
    out.sort_by(|a, b| b.age_days.cmp(&a.age_days));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration, Utc};
    use parole_core::vault::VaultStore;

    #[test]
    fn urls_cover_the_main_providers_and_the_rule_is_in_every_advice() {
        for p in [
            "github", "github_token", "openai", "openai_api_key", "anthropic", "anthropic_api_key",
            "stripe", "stripe_live_key", "aws_access_key", "aws_secret_access_key", "slack",
            "slack_token", "google_api_key", "linear", "resend", "supabase",
        ] {
            assert!(rotation_url(p).is_some(), "{p}");
            assert!(rotation_advice(p).contains(ROTATION_RULE));
        }
        assert!(rotation_url("generic").is_none());
        assert!(rotation_advice("private_key_pem").contains("public key"));
        assert!(rotation_advice("generic_secret_assignment").contains(ROTATION_RULE));
    }

    #[test]
    fn policy_parses_from_global_toml_and_defaults_otherwise() {
        let home = crate::check_cmd::tests::temp_dir("rotpol");
        assert_eq!(RotationPolicy::load(&home), RotationPolicy::default());
        std::fs::write(
            home.join("parole.toml"),
            "[egress]\nmode = \"open\"\n\n[rotation]\nmax_age_days = 30\nclassical_kx_max_age_days = 7\n",
        )
        .unwrap();
        let p = RotationPolicy::load(&home);
        assert_eq!((p.max_age_days, p.classical_kx_max_age_days), (30, 7));
        // The main policy still parses with the extra table.
        let cfg = parole_core::policy::ParolePolicyConfig::load_merged(&home, None);
        assert_eq!(cfg.egress.mode, parole_core::policy::EgressMode::Open);
    }

    #[test]
    fn stale_keys_use_rotated_at_and_the_shorter_classical_limit() {
        let home = crate::check_cmd::tests::temp_dir("stale");
        let v = VaultStore::open(&home).unwrap();
        v.upsert_secret("OLD_GH", "ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", None, None).unwrap();
        v.upsert_secret("FRESH", "sk_live_aaaaaaaaaaaaaaaaaaaaaaaa", None, None).unwrap();
        v.upsert_secret("PQ_EXPOSED", "xoxb-aaaaaaaaaaaaaaaaaaaaaaaa", None, None).unwrap();
        let secrets = v.list_secrets().unwrap();
        let p = RotationPolicy::default();
        let now = Utc::now();
        // Nothing stale today.
        assert!(stale_keys(&secrets, &p, &[], now).is_empty());
        // 45 days on: only the key that crossed a classical key exchange (limit 30).
        let later = now + Duration::days(45);
        let s = stale_keys(&secrets, &p, &["PQ_EXPOSED".into()], later);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].name, "PQ_EXPOSED");
        assert!(s[0].classical_kx);
        assert_eq!(s[0].limit_days, 30);
        assert_eq!(s[0].rotate_url, Some("https://api.slack.com/apps"));
        // 100 days on: all three; rotating one resets its age but keeps created_at.
        let much_later = now + Duration::days(100);
        assert_eq!(stale_keys(&secrets, &p, &[], much_later).len(), 3);
        let created = secrets.iter().find(|s| s.name == "OLD_GH").unwrap().created_at;
        v.upsert_secret("OLD_GH", "ghp_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", None, None).unwrap();
        let r = v.get_by_name("OLD_GH").unwrap().unwrap();
        assert_eq!(r.created_at, created);
        assert!(r.rotated_at.is_some());
        // The same value again is not a rotation.
        v.upsert_secret("FRESH", "sk_live_aaaaaaaaaaaaaaaaaaaaaaaa", None, None).unwrap();
        assert!(v.get_by_name("FRESH").unwrap().unwrap().rotated_at.is_none());
        // max_age_days = 0 turns the check off (classical limit still applies when set).
        let off = RotationPolicy { max_age_days: 0, classical_kx_max_age_days: 0 };
        assert!(stale_keys(&v.list_secrets().unwrap(), &off, &[], much_later).is_empty());
    }
}
