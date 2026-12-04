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
    /// Maximum credentialed mutating calls (POST/PUT/PATCH/DELETE) per minute before tripping TouchID (0 = unlimited)
    pub max_mutations_per_minute: u32,
    pub egress: EgressPolicy,
    pub github: GithubPolicy,
    pub stripe: StripePolicy,
    pub aws: AwsPolicy,
    pub slack: SlackPolicy,
    pub supabase: SupabasePolicy,
    pub resend: ResendPolicy,
    /// Extra allowed hosts per secret name or provider (useful for staging/enterprise/demo endpoints)
    pub host_overrides: BTreeMap<String, Vec<String>>,
    #[serde(rename = "rules")]
    pub custom_rules: Vec<CustomRule>,
    /// Where real values may be swapped in (default: credential headers only)
    pub injection: InjectionPolicy,
    /// Authenticated listener for remote/container agents. Read from the global
    /// `<parole_home>/parole.toml` only: a project policy can never open a network listener.
    #[serde(default, skip_serializing_if = "RemotePolicy::is_unset")]
    pub remote: RemotePolicy,
    /// Upstream TLS key-exchange preference (`[tls]`)
    pub tls: TlsPolicy,
    /// Files agents use to escape the sandbox (git hooks/config, editor tasks, agent hooks, shell
    /// rc files). A project policy may add `protect_paths`, never remove them (`allow_paths` is
    /// read from the global policy only).
    pub sandbox: SandboxPolicy,
    /// Where tripwire alerts go. Global policy only.
    pub alerts: AlertPolicy,
    /// Credentials minted by upstream APIs are vaulted and replaced with phantoms. Global only.
    pub responses: ResponsePolicy,
    /// Escalate risky calls to Touch ID after the agent read untrusted content. Global only.
    pub taint: TaintPolicy,
}

/// `[tls]` in `parole.toml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct TlsPolicy {
    /// Offer `SecP384r1MLKEM1024` (ECDH P-384 + ML-KEM-1024) before `X25519MLKEM768` on
    /// upstream connections. Servers that support only X25519MLKEM768 still work (one extra
    /// round trip). Read when `paroled` starts; restart it (`parole stop`) after changing it.
    pub prefer_cnsa: bool,
}

impl TlsPolicy {
    pub fn kx_preference(&self) -> crate::pqc::KxPreference {
        if self.prefer_cnsa {
            crate::pqc::KxPreference::PreferCnsa
        } else {
            crate::pqc::KxPreference::Compatible
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SandboxPolicy {
    /// Extra paths the agent may not write (relative = project, `~/` = home, or absolute),
    /// on top of `guard::DEFAULT_PROTECTED_PROJECT_PATHS` / `DEFAULT_PROTECTED_HOME_PATHS`.
    pub protect_paths: Vec<String>,
    /// Default protected paths to leave writable (same spelling as the defaults), and hidden
    /// credential/history paths to leave readable (`"~/.npmrc"`). Only honoured in the global
    /// `<parole_home>/parole.toml`.
    pub allow_paths: Vec<String>,
    /// macOS: let the agent read the user's keychains (denied by default; see
    /// `sandbox::keychain_rules`). Only honoured in the global policy.
    pub allow_keychain: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AlertPolicy {
    /// POSTed a JSON summary (never a secret value) for every tripwire. http(s) only.
    pub webhook_url: Option<String>,
    /// Show a macOS notification for tripwires (skipped when Touch ID is in a test mode).
    pub notify: bool,
}

impl Default for AlertPolicy {
    fn default() -> Self {
        Self {
            webhook_url: None,
            notify: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ResponsePolicy {
    /// Vault credentials that pinned hosts mint in their responses and hand the agent a phantom.
    pub vault_minted_secrets: bool,
    /// Responses larger than this (after decompression) are not scanned for minted credentials.
    pub max_scan_bytes: usize,
}

impl Default for ResponsePolicy {
    fn default() -> Self {
        Self {
            vault_minted_secrets: true,
            max_scan_bytes: 1024 * 1024,
        }
    }
}

/// Model APIs and package registries: reading from them does not taint a session.
pub const DEFAULT_TRUSTED_READ_HOSTS: &[&str] = &[
    "api.anthropic.com",
    "statsig.anthropic.com",
    "api.openai.com",
    "chatgpt.com",
    "generativelanguage.googleapis.com",
    "*.sentry.io",
    "registry.npmjs.org",
    "pypi.org",
    "files.pythonhosted.org",
    "crates.io",
    "index.crates.io",
    "static.crates.io",
    "proxy.golang.org",
    "sum.golang.org",
];

/// Model APIs: taint never escalates calls to them.
pub const DEFAULT_TAINT_EXEMPT_HOSTS: &[&str] = &[
    "api.anthropic.com",
    "api.openai.com",
    "generativelanguage.googleapis.com",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TaintPolicy {
    pub enabled: bool,
    /// Hosts whose responses never taint (patterns like `*.example.com`). Replaces the default
    /// list when set.
    pub trusted_read_hosts: Vec<String>,
    /// Extra reads that taint even on pinned hosts (GitHub issues/PRs/comments/gists and
    /// `raw.githubusercontent.com` are built in).
    pub untrusted_reads: Vec<TaintRule>,
    /// Methods that count as mutations of a pinned host once tainted.
    pub risky_methods: Vec<String>,
    /// Extra risky calls (any host). Deletes, merges and payments are built in.
    pub risky: Vec<TaintRule>,
    /// Calls to these hosts are never escalated (the agent's own model API: every model call
    /// carries the conversation, untrusted content included, by design).
    pub exempt_hosts: Vec<String>,
    /// How long one Touch ID approval of a tainted scope lasts.
    pub approval_ttl_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaintRule {
    #[serde(default = "any_host")]
    pub host: String,
    #[serde(default)]
    pub methods: Vec<String>,
    #[serde(default)]
    pub path_regex: Option<String>,
}

fn any_host() -> String {
    "*".into()
}

impl TaintRule {
    pub fn matches(&self, method: &str, host: &str, path: &str) -> bool {
        if !host_matches_pattern(host, &self.host) {
            return false;
        }
        if !self.methods.is_empty() && !self.methods.iter().any(|m| m.eq_ignore_ascii_case(method))
        {
            return false;
        }
        match &self.path_regex {
            Some(re) => Regex::new(re).map(|r| r.is_match(path)).unwrap_or(false),
            None => true,
        }
    }
}

impl Default for TaintPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            trusted_read_hosts: DEFAULT_TRUSTED_READ_HOSTS.iter().map(|s| s.to_string()).collect(),
            untrusted_reads: Vec::new(),
            risky_methods: vec!["POST".into(), "PUT".into(), "PATCH".into(), "DELETE".into()],
            risky: Vec::new(),
            exempt_hosts: DEFAULT_TAINT_EXEMPT_HOSTS.iter().map(|s| s.to_string()).collect(),
            approval_ttl_secs: 600,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RemotePolicy {
    /// `ip:port` for the authenticated remote listener (e.g. `172.17.0.1:47111`).
    pub listen: Option<String>,
}

impl RemotePolicy {
    pub fn is_unset(&self) -> bool {
        self.listen.is_none()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressMode {
    /// Requests without phantom keys pass through unless in `blocked_hosts` (default)
    Open,
    /// Unknown hosts trigger a 60s TouchID capability lease ("Little Snitch" mode)
    TouchidUnknown,
    /// Unknown hosts are denied outright (stops source-code / file exfiltration over HTTP/HTTPS)
    Allowlist,
}

impl Default for EgressMode {
    fn default() -> Self {
        Self::Open
    }
}

impl EgressMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            EgressMode::Open => "open",
            EgressMode::TouchidUnknown => "touchid_unknown",
            EgressMode::Allowlist => "allowlist",
        }
    }
}

pub const DEFAULT_DEV_EGRESS_HOSTS: &[&str] = &[
    "api.anthropic.com",
    "api.openai.com",
    "generativelanguage.googleapis.com",
    "github.com",
    "api.github.com",
    "*.githubusercontent.com",
    "crates.io",
    "*.crates.io",
    "registry.npmjs.org",
    "pypi.org",
    "files.pythonhosted.org",
    "proxy.golang.org",
    "sum.golang.org",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct EgressPolicy {
    pub mode: EgressMode,
    pub include_default_dev_hosts: bool,
    pub allowed_hosts: Vec<String>,
    pub blocked_hosts: Vec<String>,
    /// How long approving a new host with Touch ID lets the agent keep connecting to it (default 8 hours).
    /// Risky actions (refunds, deletes) keep the short `lease_ttl_secs`.
    pub approval_ttl_secs: u64,
}

impl Default for EgressPolicy {
    fn default() -> Self {
        Self {
            mode: EgressMode::Open,
            include_default_dev_hosts: true,
            allowed_hosts: Vec::new(),
            blocked_hosts: Vec::new(),
            approval_ttl_secs: 8 * 3600,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SupabasePolicy {
    /// Require TouchID when DELETE or PATCH on `/rest/v1/<table>` has no row filter (prevents full-table wipe)
    pub touchid_on_unbounded_write: bool,
}

impl Default for SupabasePolicy {
    fn default() -> Self {
        Self {
            touchid_on_unbounded_write: true,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ResendPolicy {
    /// If non-empty, `POST /emails` may only send to recipient addresses in these domains
    pub allowed_to_domains: Vec<String>,
}

/// Controls where the proxy swaps a phantom for its real value. By default only well-known
/// credential headers (`Authorization`, `X-Api-Key`, …) qualify; query strings and bodies
/// need an explicit per-secret opt-in, e.g. for APIs that take `?key=`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct InjectionPolicy {
    /// Additional header names (case-insensitive) that may carry a real credential
    pub extra_headers: Vec<String>,
    /// Secret names whose phantom may be swapped inside the URL query string
    pub allow_query: Vec<String>,
    /// Secret names whose phantom may be swapped inside the request body
    pub allow_body: Vec<String>,
}

impl InjectionPolicy {
    pub fn allows_header(&self, name: &str) -> bool {
        crate::signer::DEFAULT_INJECTION_HEADERS
            .iter()
            .any(|h| h.eq_ignore_ascii_case(name))
            || self.extra_headers.iter().any(|h| h.eq_ignore_ascii_case(name))
    }
    pub fn allows_query(&self, secret_name: &str) -> bool {
        self.allow_query.iter().any(|n| n == secret_name)
    }
    pub fn allows_body(&self, secret_name: &str) -> bool {
        self.allow_body.iter().any(|n| n == secret_name)
    }
}

impl Default for ParolePolicyConfig {
    fn default() -> Self {
        Self {
            lease_ttl_secs: 60,
            default_touchid_on_delete: true,
            max_mutations_per_minute: 120,
            egress: EgressPolicy::default(),
            github: GithubPolicy::default(),
            stripe: StripePolicy::default(),
            aws: AwsPolicy::default(),
            slack: SlackPolicy::default(),
            supabase: SupabasePolicy::default(),
            resend: ResendPolicy::default(),
            host_overrides: BTreeMap::new(),
            custom_rules: Vec::new(),
            injection: InjectionPolicy::default(),
            remote: RemotePolicy::default(),
            tls: TlsPolicy::default(),
            sandbox: SandboxPolicy::default(),
            alerts: AlertPolicy::default(),
            responses: ResponsePolicy::default(),
            taint: TaintPolicy::default(),
        }
    }
}

impl ParolePolicyConfig {
    /// Loads the policy. `~/.parole/parole.toml` (which the sandbox cannot write) is the base.
    /// A project `parole.toml` replaces it only if its exact contents were trusted with
    /// `parole init` / `parole trust`: otherwise a cloned repo, or the agent itself, could ship
    /// a file that widens the allowed orgs or turns off the gist block.
    pub fn load_merged(parole_home: &Path, project_config: Option<&Path>) -> Self {
        let mut global_cfg = Self::default();
        let global_path = parole_home.join("parole.toml");
        if global_path.exists() {
            if let Ok(raw) = fs::read_to_string(&global_path) {
                if let Ok(parsed) = toml::from_str::<ParolePolicyConfig>(&raw) {
                    global_cfg = parsed;
                }
            }
        }

        if let Some(p) = project_config {
            if let Ok(raw) = fs::read_to_string(p) {
                if is_trusted_policy(parole_home, raw.as_bytes()) {
                    if let Ok(mut proj_cfg) = toml::from_str::<ParolePolicyConfig>(&raw) {
                        // Network exposure is a global, user-only decision.
                        proj_cfg.remote = global_cfg.remote.clone();
                        // A project may ask for the CNSA-first order but never turn off a
                        // global `prefer_cnsa`.
                        proj_cfg.tls.prefer_cnsa |= global_cfg.tls.prefer_cnsa;
                        // So are alerts, minted-secret vaulting and taint tracking.
                        proj_cfg.alerts = global_cfg.alerts.clone();
                        proj_cfg.responses = global_cfg.responses.clone();
                        proj_cfg.taint = global_cfg.taint.clone();
                        // Protected paths: a project may add, never remove.
                        let mut protect = global_cfg.sandbox.protect_paths.clone();
                        for p in &proj_cfg.sandbox.protect_paths {
                            if !protect.contains(p) {
                                protect.push(p.clone());
                            }
                        }
                        proj_cfg.sandbox = SandboxPolicy {
                            protect_paths: protect,
                            allow_paths: global_cfg.sandbox.allow_paths.clone(),
                            allow_keychain: global_cfg.sandbox.allow_keychain,
                        };
                        // Never allow a project policy to weaken a stricter global egress mode
                        // (e.g. set via `parole egress mode allowlist` or `Parole.app`) or unblock
                        // globally blocked hosts.
                        if egress_rank(global_cfg.egress.mode) > egress_rank(proj_cfg.egress.mode) {
                            proj_cfg.egress.mode = global_cfg.egress.mode;
                        }
                        for bh in &global_cfg.egress.blocked_hosts {
                            if !proj_cfg
                                .egress
                                .blocked_hosts
                                .iter()
                                .any(|x| x.eq_ignore_ascii_case(bh))
                            {
                                proj_cfg.egress.blocked_hosts.push(bh.clone());
                            }
                        }
                        for ah in &global_cfg.egress.allowed_hosts {
                            if !proj_cfg
                                .egress
                                .allowed_hosts
                                .iter()
                                .any(|x| x.eq_ignore_ascii_case(ah))
                            {
                                proj_cfg.egress.allowed_hosts.push(ah.clone());
                            }
                        }
                        return proj_cfg;
                    }
                } else {
                    tracing::warn!(
                        "ignoring untrusted project policy {} (run `parole trust` to accept it)",
                        p.display()
                    );
                }
            }
        }
        global_cfg
    }
}

/// Strictness order of egress modes: `open` < `touchid_unknown` < `allowlist`.
pub fn egress_rank(m: EgressMode) -> u8 {
    match m {
        EgressMode::Open => 0,
        EgressMode::TouchidUnknown => 1,
        EgressMode::Allowlist => 2,
    }
}

/// Hashes of project policy files the user has accepted. Lives in `vault/`, out of the
/// sandbox's reach.
pub fn trusted_policies_path(parole_home: &Path) -> std::path::PathBuf {
    parole_home.join("vault").join("trusted_policies")
}

pub fn is_trusted_policy(parole_home: &Path, contents: &[u8]) -> bool {
    let h = crate::pqc::sha384_hex(contents);
    fs::read_to_string(trusted_policies_path(parole_home))
        .map(|list| list.lines().any(|l| l.trim() == h))
        .unwrap_or(false)
}

/// Records the current contents of `policy_file` as trusted. Returns the hash.
pub fn trust_policy_file(parole_home: &Path, policy_file: &Path) -> anyhow::Result<String> {
    let contents = fs::read(policy_file)?;
    toml::from_str::<ParolePolicyConfig>(std::str::from_utf8(&contents)?)
        .map_err(|e| anyhow::anyhow!("{} is not a valid policy: {}", policy_file.display(), e))?;
    let h = crate::pqc::sha384_hex(&contents);
    if !is_trusted_policy(parole_home, &contents) {
        let path = trusted_policies_path(parole_home);
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let mut f = fs::OpenOptions::new().create(true).append(true).open(&path)?;
        use std::io::Write;
        writeln!(f, "{}", h)?;
    }
    Ok(h)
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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SlackPolicy {
    pub allowed_channels: Vec<String>,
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
    let raw_path = path_and_query.split('?').next().unwrap_or(path_and_query);
    let norm_path = normalize_http_path(raw_path);
    let path = norm_path.as_str();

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
                if !re.is_match(path) && !re.is_match(raw_path) {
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
        let path_low = path.to_ascii_lowercase();
        if cfg.github.block_gists
            && (path_low == "/gists" || path_low.starts_with("/gists/"))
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
            if method_up == "PUT" && path_low.contains("/pulls/") && path_low.ends_with("/merge") {
                return PolicyVerdict::RequireTouchId {
                    scope_key: format!("github:merge:{}", path),
                    human_prompt: format!("Merge GitHub Pull Request ({})", path),
                    reason: "Merging pull requests requires TouchID approval".into(),
                };
            }
            if method_up != "GET"
                && (path_low == "/user/keys"
                    || path_low.starts_with("/user/keys/")
                    || path_low.contains("/actions/secrets")
                    || path_low.contains("/hooks"))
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
                || path.starts_with("/v1/transfers/")
                || path == "/v1/payouts"
                || path.starts_with("/v1/payouts/"))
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

    // 6. Supabase / PostgREST Unbounded Table Wipe Guard (`DELETE` or `PATCH` `/rest/v1/<table>` with no filter)
    if (providers.contains(&ProviderKind::Supabase) || clean_host.ends_with(".supabase.co"))
        && cfg.supabase.touchid_on_unbounded_write
        && path.starts_with("/rest/v1/")
        && path != "/rest/v1"
        && !path.starts_with("/rest/v1/rpc/")
        && path != "/rest/v1/rpc"
        && matches!(method_up.as_str(), "DELETE" | "PATCH")
    {
        let query = path_and_query.split_once('?').map(|(_, q)| q).unwrap_or("");
        let has_row_filter = has_valid_postgrest_row_filter(query);
        if !has_row_filter {
            return PolicyVerdict::RequireTouchId {
                scope_key: format!("supabase:unbounded:{}:{}", method_up, path),
                human_prompt: format!("Unfiltered {} on Supabase table {}", method_up, path),
                reason: format!(
                    "Unbounded {} without row filter on {} would affect all rows",
                    method_up, path
                ),
            };
        }
    }

    // 7. Resend Email Exfiltration Guard (`POST api.resend.com/emails` to external domains)
    if (providers.contains(&ProviderKind::Resend) || clean_host == "api.resend.com")
        && method_up == "POST"
        && (path == "/emails" || path == "/emails/batch")
        && !cfg.resend.allowed_to_domains.is_empty()
    {
        let recipients = extract_email_recipients(body);
        if recipients.is_empty() {
            return PolicyVerdict::Deny {
                reason: "Email exfiltration guard: missing or unparseable recipient list".into(),
            };
        }
        for rcpt in recipients {
            let domain = rcpt.rsplit('@').next().unwrap_or("").trim();
            let ok = cfg
                .resend
                .allowed_to_domains
                .iter()
                .any(|d| d.eq_ignore_ascii_case(domain));
            if !ok {
                return PolicyVerdict::Deny {
                    reason: format!(
                        "Email exfiltration guard: recipient '{}' outside allowed domains {:?}",
                        rcpt, cfg.resend.allowed_to_domains
                    ),
                };
            }
        }
    }

    // 8. Global safety net for credentialed DELETE calls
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

/// Evaluates host-level outbound egress policy (protects source code & non-phantom data exfiltration
/// when `egress.mode` is `allowlist` or `touchid_unknown`, and enforces `egress.blocked_hosts` always).
pub fn evaluate_egress_policy(
    cfg: &ParolePolicyConfig,
    host: &str,
    pinned_secret_hosts: &[String],
) -> PolicyVerdict {
    let clean_host = host.split(':').next().unwrap_or(host).to_ascii_lowercase();

    // Explicit blocklist always wins
    if cfg
        .egress
        .blocked_hosts
        .iter()
        .any(|pat| host_matches_pattern(&clean_host, pat))
    {
        return PolicyVerdict::Deny {
            reason: format!("Host '{}' is in egress.blocked_hosts", clean_host),
        };
    }

    if cfg.egress.mode == EgressMode::Open {
        return PolicyVerdict::Allow {
            reason: "Egress open".into(),
        };
    }

    // Check explicit allowed_hosts, pinned secret hosts, host_overrides, and optional default dev hosts
    let explicitly_allowed = cfg
        .egress
        .allowed_hosts
        .iter()
        .any(|pat| host_matches_pattern(&clean_host, pat))
        || pinned_secret_hosts
            .iter()
            .any(|pat| host_matches_pattern(&clean_host, pat))
        || cfg
            .host_overrides
            .values()
            .flatten()
            .any(|pat| host_matches_pattern(&clean_host, pat))
        || (cfg.egress.include_default_dev_hosts
            && DEFAULT_DEV_EGRESS_HOSTS
                .iter()
                .any(|pat| host_matches_pattern(&clean_host, pat)));

    if explicitly_allowed {
        return PolicyVerdict::Allow {
            reason: format!("Host '{}' is in egress allowlist", clean_host),
        };
    }

    match cfg.egress.mode {
        EgressMode::Allowlist => PolicyVerdict::Deny {
            reason: format!(
                "Egress allowlist guard: outbound connection to unknown host '{}' blocked",
                clean_host
            ),
        },
        EgressMode::TouchidUnknown => PolicyVerdict::RequireTouchId {
            scope_key: format!("egress:host:{}", clean_host),
            human_prompt: format!("your agent connecting to a new host, {}", clean_host),
            reason: format!(
                "Outbound connection to new host '{}' requires TouchID",
                clean_host
            ),
        },
        EgressMode::Open => unreachable!(),
    }
}

fn extract_email_recipients(body: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(json) = serde_json::from_slice::<serde_json::Value>(body) {
        let mut collect_obj = |obj: &serde_json::Value| {
            for field in ["to", "cc", "bcc"] {
                match obj.get(field) {
                    Some(serde_json::Value::String(s)) => out.push(parse_angle_email(s)),
                    Some(serde_json::Value::Array(arr)) => {
                        for item in arr {
                            if let Some(s) = item.as_str() {
                                out.push(parse_angle_email(s));
                            }
                        }
                    }
                    _ => {}
                }
            }
        };
        if let Some(arr) = json.as_array() {
            for item in arr {
                collect_obj(item);
            }
        } else {
            collect_obj(&json);
        }
    }
    out
}

fn parse_angle_email(raw: &str) -> String {
    if let Some((_, rest)) = raw.split_once('<') {
        if let Some((addr, _)) = rest.split_once('>') {
            return addr.trim().to_string();
        }
    }
    raw.trim().to_string()
}

/// Sliding 60-second window circuit breaker for credentialed mutating calls so a runaway agent loop
/// cannot fire hundreds of paid/destructive API writes per minute without human confirmation.
#[derive(Default)]
pub struct MutationRateTracker {
    timestamps: RwLock<std::collections::VecDeque<DateTime<Utc>>>,
}

impl MutationRateTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a mutation and returns `false` if `limit_per_min > 0` and the rate was exceeded.
    pub fn check_and_record(&self, limit_per_min: u32) -> bool {
        if limit_per_min == 0 {
            return true;
        }
        let now = Utc::now();
        let cutoff = now - Duration::seconds(60);
        let mut q = self.timestamps.write();
        while q.front().map(|t| *t < cutoff).unwrap_or(false) {
            q.pop_front();
        }
        if q.len() >= limit_per_min as usize {
            return false;
        }
        q.push_back(now);
        true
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

/// Canonicalizes an HTTP request path before L7 policy evaluation so double slashes (`//gists`),
/// dot-segment traversal (`/repos/my-org/../evil/drop`), backslashes, trailing slashes, and
/// percent-encoded characters (`/%67ists`) cannot bypass semantic rules.
pub fn normalize_http_path(raw_path: &str) -> String {
    let mut decoded = raw_path.to_string();
    for _ in 0..2 {
        if let Ok(d) = urlencoding::decode(&decoded) {
            if d == decoded {
                break;
            }
            decoded = d.into_owned();
        } else {
            break;
        }
    }

    let mut stack: Vec<&str> = Vec::new();
    for seg in decoded.split(['/', '\\']) {
        match seg {
            "" | "." => continue,
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }

    if stack.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", stack.join("/"))
    }
}

fn has_valid_postgrest_row_filter(query: &str) -> bool {
    const OPERATORS: &[&str] = &[
        "eq.", "neq.", "gt.", "gte.", "lt.", "lte.", "like.", "ilike.", "match.", "imatch.",
        "is.", "isdistinct.", "in.", "cs.", "cd.", "ov.", "sl.", "sr.", "nxr.", "nxl.", "adj.",
        "fts.", "plfts.", "phfts.", "wfts.", "not.",
    ];
    query.split('&').filter(|kv| !kv.is_empty()).any(|kv| {
        let Some((raw_k, raw_v)) = kv.split_once('=') else {
            return false;
        };
        let k = urlencoding::decode(raw_k)
            .map(|s| s.into_owned())
            .unwrap_or_else(|_| raw_k.to_string())
            .trim()
            .to_ascii_lowercase();
        let v = urlencoding::decode(raw_v)
            .map(|s| s.into_owned())
            .unwrap_or_else(|_| raw_v.to_string())
            .trim()
            .to_ascii_lowercase();
        if k.is_empty()
            || v.is_empty()
            || matches!(
                k.as_str(),
                "select" | "columns" | "order" | "limit" | "offset" | "on_conflict" | "apikey"
            )
        {
            return false;
        }
        if matches!(k.as_str(), "and" | "or" | "not.and" | "not.or") {
            return v.starts_with('(') && v.ends_with(')') && v.len() > 2;
        }
        OPERATORS.iter().any(|op| v.starts_with(op) && v.len() > op.len())
    })
}

fn extract_amount_cents(body: &[u8]) -> Option<u64> {
    if let Ok(json) = serde_json::from_slice::<serde_json::Value>(body) {
        if let Some(val) = json.get("amount") {
            if let Some(n) = val.as_u64() {
                return Some(n);
            }
            if let Some(s) = val.as_str() {
                return s.trim().parse::<u64>().ok();
            }
            // Present but negative, float, null, or malformed -> fail closed (`None` triggers TouchID)
            return None;
        }
    }
    if let Ok(s) = std::str::from_utf8(body) {
        let mut max_amount: Option<u64> = None;
        for pair in s.split('&') {
            if let Some((raw_k, raw_v)) = pair.split_once('=') {
                let k = urlencoding::decode(raw_k)
                    .map(|c| c.into_owned())
                    .unwrap_or_else(|_| raw_k.to_string());
                if k.trim().eq_ignore_ascii_case("amount") {
                    let v = urlencoding::decode(raw_v)
                        .map(|c| c.into_owned())
                        .unwrap_or_else(|_| raw_v.to_string());
                    match v.trim().parse::<u64>() {
                        Ok(n) => {
                            max_amount = Some(max_amount.map_or(n, |cur| cur.max(n)));
                        }
                        Err(_) => {
                            // Unparseable or negative `amount` parameter -> fail closed
                            return None;
                        }
                    }
                }
            }
        }
        if max_amount.is_some() {
            return max_amount;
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
