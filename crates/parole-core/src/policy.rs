use crate::vault::{host_matches_pattern, ProviderKind};
use chrono::{DateTime, Duration, Utc};
use parking_lot::RwLock;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ParolePolicyConfig {
    pub lease_ttl_secs: u64,
    pub default_touchid_on_delete: bool,
    pub github: GithubPolicy,
    pub stripe: StripePolicy,
    pub aws: AwsPolicy,
    pub slack: SlackPolicy,
    /// Extra allowed hosts per secret name or provider (useful for staging/enterprise/demo endpoints)
    pub host_overrides: BTreeMap<String, Vec<String>>,
    #[serde(rename = "rules")]
    pub custom_rules: Vec<CustomRule>,
}

impl Default for ParolePolicyConfig {
    fn default() -> Self {
        Self {
            lease_ttl_secs: 60,
            default_touchid_on_delete: true,
            github: GithubPolicy::default(),
            stripe: StripePolicy::default(),
            aws: AwsPolicy::default(),
            slack: SlackPolicy::default(),
            host_overrides: BTreeMap::new(),
            custom_rules: Vec::new(),
        }
    }
}

impl ParolePolicyConfig {
    pub fn load_merged(parole_home: &Path, project_config: Option<&Path>) -> Self {
        let mut cfg = Self::default();
        let global_path = parole_home.join("parole.toml");
        if let Some(p) = project_config {
            if p.exists() {
                if let Ok(raw) = fs::read_to_string(p) {
                    if let Ok(parsed) = toml::from_str::<ParolePolicyConfig>(&raw) {
                        return parsed;
                    }
                }
            }
        }
        if global_path.exists() {
            if let Ok(raw) = fs::read_to_string(&global_path) {
                if let Ok(parsed) = toml::from_str::<ParolePolicyConfig>(&raw) {
                    cfg = parsed;
                }
            }
        }
        cfg
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GithubPolicy {
    pub allowed_orgs: Vec<String>,
    pub block_gists: bool,
    pub touchid_on_merge_and_admin: bool,
}

impl Default for GithubPolicy {
    fn default() -> Self {
        Self {
            allowed_orgs: Vec::new(),
            block_gists: true,
            touchid_on_merge_and_admin: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct StripePolicy {
    /// Refunds/payouts/transfers >= this cent threshold trigger TouchID (0 = always require TouchID)
    pub touchid_amount_threshold_cents: u64,
    pub touchid_on_delete: bool,
}

impl Default for StripePolicy {
    fn default() -> Self {
        Self {
            touchid_amount_threshold_cents: 0,
            touchid_on_delete: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AwsPolicy {
    pub allowed_s3_buckets: Vec<String>,
    pub touchid_on_iam_and_delete: bool,
}

impl Default for AwsPolicy {
    fn default() -> Self {
        Self {
            allowed_s3_buckets: Vec::new(),
            touchid_on_iam_and_delete: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SlackPolicy {
    pub allowed_channels: Vec<String>,
}

impl Default for SlackPolicy {
    fn default() -> Self {
        Self {
            allowed_channels: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    Allow,
    Deny,
    Touchid,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomRule {
    pub host: String,
    #[serde(default)]
    pub methods: Vec<String>,
    #[serde(default)]
    pub path_regex: Option<String>,
    pub action: RuleAction,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyVerdict {
    Allow {
        reason: String,
    },
    Deny {
        reason: String,
    },
    RequireTouchId {
        scope_key: String,
        human_prompt: String,
        reason: String,
    },
}

pub fn evaluate_l7_policy(
    cfg: &ParolePolicyConfig,
    providers: &[ProviderKind],
    method: &str,
    host: &str,
    path_and_query: &str,
    body: &[u8],
) -> PolicyVerdict {
    let method_up = method.to_ascii_uppercase();
    let clean_host = host.split(':').next().unwrap_or(host).to_ascii_lowercase();
    let path = path_and_query.split('?').next().unwrap_or(path_and_query);

    // 1. Evaluate explicit custom rules first (highest priority)
    for rule in &cfg.custom_rules {
        if !host_matches_pattern(&clean_host, &rule.host) {
            continue;
        }
        if !rule.methods.is_empty()
            && !rule
                .methods
                .iter()
                .any(|m| m.eq_ignore_ascii_case(&method_up))
        {
            continue;
        }
        if let Some(re_str) = &rule.path_regex {
            if let Ok(re) = Regex::new(re_str) {
                if !re.is_match(path) {
                    continue;
                }
            }
        }
        return match rule.action {
            RuleAction::Allow => PolicyVerdict::Allow {
                reason: rule.reason.clone(),
            },
            RuleAction::Deny => PolicyVerdict::Deny {
                reason: rule.reason.clone(),
            },
            RuleAction::Touchid => PolicyVerdict::RequireTouchId {
                scope_key: format!("custom:{}:{}:{}", clean_host, method_up, path),
                human_prompt: format!(
                    "Allow {} {}{} ({})",
                    method_up, clean_host, path, rule.reason
                ),
                reason: rule.reason.clone(),
            },
        };
    }

    // 2. GitHub Semantic AST Rules
    if providers.contains(&ProviderKind::Github) || clean_host == "api.github.com" {
        if cfg.github.block_gists
            && (path == "/gists" || path.starts_with("/gists/"))
            && method_up != "GET"
            && method_up != "HEAD"
        {
            return PolicyVerdict::Deny {
                reason: "Same-host exfiltration guard: GitHub Gist creation/mutation is blocked"
                    .into(),
            };
        }

        // Check repo/org tenant pinning on mutations: /repos/{owner}/{repo}... or /orgs/{owner}...
        if !cfg.github.allowed_orgs.is_empty() && !matches!(method_up.as_str(), "GET" | "HEAD") {
            if let Some(owner) = extract_github_owner(path) {
                let allowed = cfg
                    .github
                    .allowed_orgs
                    .iter()
                    .any(|o| o.eq_ignore_ascii_case(&owner));
                if !allowed {
                    return PolicyVerdict::Deny {
                        reason: format!(
                            "Cross-tenant exfiltration guard: write to foreign GitHub org/user '{}' blocked (allowed: {:?})",
                            owner, cfg.github.allowed_orgs
                        ),
                    };
                }
            }
        }

        if cfg.github.touchid_on_merge_and_admin {
            if method_up == "PUT" && path.contains("/pulls/") && path.ends_with("/merge") {
                return PolicyVerdict::RequireTouchId {
                    scope_key: format!("github:merge:{}", path),
                    human_prompt: format!("Merge GitHub Pull Request ({})", path),
                    reason: "Merging pull requests requires TouchID approval".into(),
                };
            }
            if method_up != "GET"
                && (path.starts_with("/user/keys")
                    || path.contains("/actions/secrets")
                    || path.contains("/hooks"))
            {
                return PolicyVerdict::RequireTouchId {
                    scope_key: format!("github:admin:{}:{}", method_up, path),
                    human_prompt: format!("Modify GitHub security/admin resource ({} {})", method_up, path),
                    reason: "GitHub admin/secret/SSH mutation requires TouchID".into(),
                };
            }
        }
    }

    // 3. Stripe Semantic AST Rules (decodes form-urlencoded & JSON amounts!)
    if providers.contains(&ProviderKind::Stripe) || clean_host == "api.stripe.com" {
        if method_up == "POST"
            && (path == "/v1/refunds"
                || path.starts_with("/v1/refunds/")
                || path == "/v1/transfers"
                || path == "/v1/payouts")
        {
            let cents = extract_amount_cents(body);
            let formatted_amt = match cents {
                Some(c) => format!("${:.2}", (c as f64) / 100.0),
                None => "unspecified amount".to_string(),
            };
            let exceeds = cents
                .map(|c| c >= cfg.stripe.touchid_amount_threshold_cents)
                .unwrap_or(true);
            if exceeds {
                let action_noun = if path.contains("refund") {
                    "Stripe Refund"
                } else if path.contains("transfer") {
                    "Stripe Transfer"
                } else {
                    "Stripe Payout"
                };
                return PolicyVerdict::RequireTouchId {
                    scope_key: format!("stripe:{}:{}", path, cents.unwrap_or(0)),
                    human_prompt: format!("Issue {} for {}", action_noun, formatted_amt),
                    reason: format!(
                        "{} ({}) requires TouchID lease",
                        action_noun, formatted_amt
                    ),
                };
            }
        }

        if cfg.stripe.touchid_on_delete && method_up == "DELETE" {
            return PolicyVerdict::RequireTouchId {
                scope_key: format!("stripe:delete:{}", path),
                human_prompt: format!("DELETE Stripe resource {}", path),
                reason: "Deleting Stripe objects requires TouchID".into(),
            };
        }
    }

    // 4. AWS S3 & IAM Semantic Rules
    if providers.contains(&ProviderKind::AwsAccessKey)
        || clean_host.ends_with(".amazonaws.com")
        || clean_host == "amazonaws.com"
    {
        if !cfg.aws.allowed_s3_buckets.is_empty()
            && !matches!(method_up.as_str(), "GET" | "HEAD")
        {
            if let Some(bucket) = extract_s3_bucket(&clean_host, path) {
                let ok = cfg
                    .aws
                    .allowed_s3_buckets
                    .iter()
                    .any(|b| b.eq_ignore_ascii_case(&bucket));
                if !ok {
                    return PolicyVerdict::Deny {
                        reason: format!(
                            "S3 dead-drop exfiltration guard: write to unapproved bucket '{}' blocked",
                            bucket
                        ),
                    };
                }
            }
        }

        if cfg.aws.touchid_on_iam_and_delete {
            let body_str = std::str::from_utf8(body).unwrap_or("");
            if clean_host.starts_with("iam.")
                && method_up == "POST"
                && (body_str.contains("Action=Create")
                    || body_str.contains("Action=Delete")
                    || body_str.contains("Action=Attach")
                    || body_str.contains("Action=Put"))
            {
                return PolicyVerdict::RequireTouchId {
                    scope_key: "aws:iam:mutation".into(),
                    human_prompt: "Execute AWS IAM privilege mutation".into(),
                    reason: "AWS IAM mutations require TouchID".into(),
                };
            }
            if method_up == "DELETE" {
                return PolicyVerdict::RequireTouchId {
                    scope_key: format!("aws:delete:{}{}", clean_host, path),
                    human_prompt: format!("DELETE AWS resource {}{}", clean_host, path),
                    reason: "AWS DELETE operation requires TouchID".into(),
                };
            }
        }
    }

    // 5. Slack Channel Pinning
    if (providers.contains(&ProviderKind::Slack) || clean_host.ends_with("slack.com"))
        && path == "/api/chat.postMessage"
        && !cfg.slack.allowed_channels.is_empty()
    {
        if let Some(ch) = extract_field_str(body, "channel") {
            if !cfg.slack.allowed_channels.iter().any(|c| c == &ch) {
                return PolicyVerdict::Deny {
                    reason: format!(
                        "Slack exfiltration guard: posting to unapproved channel '{}' blocked",
                        ch
                    ),
                };
            }
        }
    }

    // 6. Global safety net for credentialed DELETE calls
    if !providers.is_empty() && cfg.default_touchid_on_delete && method_up == "DELETE" {
        return PolicyVerdict::RequireTouchId {
            scope_key: format!("delete:{}:{}", clean_host, path),
            human_prompt: format!("DELETE {}{}", clean_host, path),
            reason: "Destructive DELETE call requires TouchID".into(),
        };
    }

    PolicyVerdict::Allow {
        reason: "Permitted by L7 capability policy".into(),
    }
}

fn extract_github_owner(path: &str) -> Option<String> {
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if segs.len() >= 2 && (segs[0] == "repos" || segs[0] == "orgs") {
        return Some(segs[1].to_string());
    }
    None
}

fn extract_s3_bucket(host: &str, path: &str) -> Option<String> {
    // Virtual-hosted-style: my-bucket.s3.us-east-1.amazonaws.com or my-bucket.s3.amazonaws.com
    if let Some((prefix, _rest)) = host.split_once(".s3.") {
        if !prefix.is_empty() {
            return Some(prefix.to_string());
        }
    }
    // Path-style: s3.us-east-1.amazonaws.com/my-bucket/key
    if host.starts_with("s3.") || host == "s3.amazonaws.com" {
        if let Some(first_seg) = path.split('/').find(|s| !s.is_empty()) {
            return Some(first_seg.to_string());
        }
    }
    None
}

fn extract_amount_cents(body: &[u8]) -> Option<u64> {
    if let Ok(json) = serde_json::from_slice::<serde_json::Value>(body) {
        if let Some(n) = json.get("amount").and_then(|v| v.as_u64()) {
            return Some(n);
        }
        if let Some(s) = json.get("amount").and_then(|v| v.as_str()) {
            if let Ok(n) = s.parse::<u64>() {
                return Some(n);
            }
        }
    }
    if let Ok(s) = std::str::from_utf8(body) {
        for pair in s.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "amount" {
                    if let Ok(n) = v.trim().parse::<u64>() {
                        return Some(n);
                    }
                }
            }
        }
    }
    None
}

fn extract_field_str(body: &[u8], field: &str) -> Option<String> {
    if let Ok(json) = serde_json::from_slice::<serde_json::Value>(body) {
        if let Some(s) = json.get(field).and_then(|v| v.as_str()) {
            return Some(s.to_string());
        }
    }
    if let Ok(s) = std::str::from_utf8(body) {
        for pair in s.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == field {
                    return Some(urlencoding::decode(v).ok()?.into_owned());
                }
            }
        }
    }
    None
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityLease {
    pub id: String,
    pub scope_key: String,
    pub summary: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked: bool,
}

impl CapabilityLease {
    pub fn is_active(&self, now: DateTime<Utc>) -> bool {
        !self.revoked && self.expires_at > now
    }
}

#[derive(Default)]
pub struct LeaseManager {
    leases: RwLock<Vec<CapabilityLease>>,
}

impl LeaseManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn find_active(&self, scope_key: &str) -> Option<CapabilityLease> {
        let now = Utc::now();
        self.leases
            .read()
            .iter()
            .find(|l| l.scope_key == scope_key && l.is_active(now))
            .cloned()
    }

    pub fn grant(&self, scope_key: String, summary: String, ttl_secs: u64) -> CapabilityLease {
        let now = Utc::now();
        let short_id = Uuid::new_v4().simple().to_string()[..8].to_string();
        let lease = CapabilityLease {
            id: short_id,
            scope_key,
            summary,
            created_at: now,
            expires_at: now + Duration::seconds(ttl_secs as i64),
            revoked: false,
        };
        self.leases.write().push(lease.clone());
        lease
    }

    pub fn list_active(&self) -> Vec<CapabilityLease> {
        let now = Utc::now();
        self.leases
            .read()
            .iter()
            .filter(|l| l.is_active(now))
            .cloned()
            .collect()
    }

    pub fn revoke(&self, id: &str) -> bool {
        let mut guard = self.leases.write();
        let mut hit = false;
        for l in guard.iter_mut() {
            if l.id == id && !l.revoked {
                l.revoked = true;
                hit = true;
            }
        }
        hit
    }

    pub fn revoke_all(&self) -> usize {
        let now = Utc::now();
        let mut guard = self.leases.write();
        let mut count = 0;
        for l in guard.iter_mut() {
            if l.is_active(now) {
                l.revoked = true;
                count += 1;
            }
        }
        count
    }
}
