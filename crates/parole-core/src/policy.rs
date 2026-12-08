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
    /// Discord webhooks (`[discord] allowed_webhooks`).
    pub discord: DiscordPolicy,
    /// Package publishes (npm, PyPI, crates.io, RubyGems, NuGet, container registries).
    pub publish: PublishPolicy,
    /// Real-looking secrets Parole does not manage, in messages sent to chat, email and
    /// GitHub issue/PR/comment APIs.
    pub outbound: OutboundPolicy,
    /// Real-looking secrets Parole does not manage, in requests to AI model APIs (the agent's
    /// own conversation). Global only.
    pub model: ModelPolicy,
    /// Rate limits and spending caps (`[[limits]]`). A project may add limits, never remove
    /// global ones.
    pub limits: Vec<LimitRule>,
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
    /// What an approval needs at each severity (`[approval]`): Touch ID/password, a security
    /// key, an authenticator code, or several. A project policy may only add requirements.
    #[serde(default, skip_serializing_if = "crate::approval::ApprovalPolicy::is_default")]
    pub approval: crate::approval::ApprovalPolicy,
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
    /// macOS: let the agent read and write the clipboard (`pbpaste`, pasting images into an
    /// agent). Denied by default: whatever you copied last (a password, a key) is otherwise
    /// readable. Only honoured in the global policy.
    pub allow_clipboard: bool,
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

/// Model APIs, agent telemetry and package registries: reading from them does not taint a
/// session.
pub const DEFAULT_TRUSTED_READ_HOSTS: &[&str] = &[
    "api.anthropic.com",
    "statsig.anthropic.com",
    // Claude Code's log upload; the response is an acknowledgement.
    "http-intake.logs.us5.datadoghq.com",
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
            discord: DiscordPolicy::default(),
            publish: PublishPolicy::default(),
            outbound: OutboundPolicy::default(),
            model: ModelPolicy::default(),
            limits: Vec::new(),
            host_overrides: BTreeMap::new(),
            custom_rules: Vec::new(),
            injection: InjectionPolicy::default(),
            remote: RemotePolicy::default(),
            tls: TlsPolicy::default(),
            sandbox: SandboxPolicy::default(),
            alerts: AlertPolicy::default(),
            responses: ResponsePolicy::default(),
            taint: TaintPolicy::default(),
            approval: crate::approval::ApprovalPolicy::default(),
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
                        proj_cfg.model = global_cfg.model.clone();
                        // Limits: a project may add its own, never drop or replace a global one.
                        let mut limits = global_cfg.limits.clone();
                        for l in &proj_cfg.limits {
                            if !limits.iter().any(|g| g.name == l.name) {
                                limits.push(l.clone());
                            }
                        }
                        proj_cfg.limits = limits;
                        // Approval requirements: a project may add factors or raise a scope's
                        // severity, never remove or lower.
                        proj_cfg.approval = global_cfg.approval.merged_with_project(&proj_cfg.approval);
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
                            allow_clipboard: global_cfg.sandbox.allow_clipboard,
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
    /// Orgs/users the agent may write to (API writes and `git push` to github.com). Empty means
    /// any org for API writes; pushes then follow `push_requires_known_org`.
    pub allowed_orgs: Vec<String>,
    pub block_gists: bool,
    /// Merges, SSH/deploy keys, webhooks, Actions secrets/variables, collaborators, branch
    /// protection, visibility and transfers need Touch ID.
    pub touchid_on_merge_and_admin: bool,
    /// `git push` over HTTPS to a github.com org not in `allowed_orgs` needs Touch ID (one
    /// approval per org for `push_approval_ttl_secs`). Only matters while `allowed_orgs` is
    /// empty: a non-empty list denies pushes to other orgs outright.
    pub push_requires_known_org: bool,
    /// How long one approved push to an unlisted org lasts.
    pub push_approval_ttl_secs: u64,
    /// Writes to `.github/workflows/` (contents API, git trees API, GraphQL
    /// `createCommitOnBranch`) need Touch ID: a workflow runs with the repository's CI secrets.
    pub touchid_on_workflow_changes: bool,
}

impl Default for GithubPolicy {
    fn default() -> Self {
        Self {
            allowed_orgs: Vec::new(),
            block_gists: true,
            touchid_on_merge_and_admin: true,
            push_requires_known_org: true,
            push_approval_ttl_secs: 3600,
            touchid_on_workflow_changes: true,
        }
    }
}

/// `[discord]` in `parole.toml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DiscordPolicy {
    /// Webhook URLs (or URL prefixes ending in `*`) the agent may post to without Touch ID.
    /// Any other `discord.com/api/webhooks/...` call needs Touch ID, or is denied in
    /// `egress.mode = "allowlist"`. `["*"]` allows every webhook.
    pub allowed_webhooks: Vec<String>,
}

/// `[publish]` in `parole.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PublishPolicy {
    /// Publishing, unpublishing, yanking or retagging a package (npm, PyPI, crates.io,
    /// RubyGems, NuGet) or pushing a container image (Docker Hub, GHCR) needs Touch ID; the
    /// prompt names the package. One approval per package for `lease_ttl_secs`.
    pub touchid: bool,
}

impl Default for PublishPolicy {
    fn default() -> Self {
        Self { touchid: true }
    }
}

/// What to do when a message carries a real-looking secret Parole does not manage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboundSecretMode {
    /// Ask with Touch ID before sending (default).
    Touchid,
    /// Refuse the request.
    Block,
    /// Send it and record a masked fingerprint in the audit log.
    Log,
    /// No check.
    Off,
}

/// What to do when a request to an AI model API carries a real-looking secret Parole does
/// not manage (a token the agent read from a file and put in its conversation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelSecretMode {
    /// Replace the value with a masked marker before it reaches the model (default).
    Redact,
    /// Refuse the request.
    Block,
    /// Send it unchanged and record a masked fingerprint.
    Log,
    /// No check.
    Off,
}

/// `[model]` in the global `parole.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ModelPolicy {
    /// `"redact"` (default), `"block"`, `"log"` or `"off"`.
    pub secrets: ModelSecretMode,
    /// More model endpoints, on top of the built-in Anthropic, OpenAI, ChatGPT/Codex, Gemini,
    /// Vertex, OpenRouter, Mistral, Groq, xAI, DeepSeek, Together and Fireworks ones.
    pub extra_endpoints: Vec<TaintRule>,
}

impl Default for ModelPolicy {
    fn default() -> Self {
        Self {
            secrets: ModelSecretMode::Redact,
            extra_endpoints: Vec::new(),
        }
    }
}

/// What happens when a limit would be exceeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LimitAction {
    /// Ask (Touch ID, or your phone): approve to go over (default).
    #[default]
    Touchid,
    /// Refuse until the window frees up.
    Block,
}

/// One `[[limits]]` entry: at most `max_requests` matching requests and/or at most
/// `max_amount` (sum of the body's `amount`, smallest currency unit) per `window_secs`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LimitRule {
    pub name: String,
    #[serde(default = "any_host")]
    pub host: String,
    #[serde(default)]
    pub methods: Vec<String>,
    #[serde(default)]
    pub path_regex: Option<String>,
    #[serde(default)]
    pub max_requests: Option<u64>,
    /// Spending cap. A matching request whose amount can't be read counts as over the cap.
    #[serde(default)]
    pub max_amount: Option<u64>,
    #[serde(default = "default_limit_window")]
    pub window_secs: u64,
    #[serde(default)]
    pub action: LimitAction,
}

fn default_limit_window() -> u64 {
    3600
}

impl LimitRule {
    pub fn matches(&self, method: &str, host: &str, path: &str) -> bool {
        if !host_matches_pattern(host, &self.host) {
            return false;
        }
        if !self.methods.is_empty() && !self.methods.iter().any(|m| m.eq_ignore_ascii_case(method))
        {
            return false;
        }
        match &self.path_regex {
            // A broken pattern must not silently switch the limit off: treat it as matching.
            Some(re) => Regex::new(re).map(|r| r.is_match(path)).unwrap_or(true),
            None => true,
        }
    }
}

/// `[outbound]` in `parole.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct OutboundPolicy {
    /// `"touchid"` (default), `"block"`, `"log"` or `"off"`.
    pub secrets: OutboundSecretMode,
    /// More message endpoints to check, on top of the built-in Slack, Discord, Teams,
    /// Telegram, SendGrid, Mailgun, Postmark, Resend, Gmail, Twilio and GitHub
    /// issue/PR/comment/gist/release endpoints.
    pub extra_endpoints: Vec<TaintRule>,
}

impl Default for OutboundPolicy {
    fn default() -> Self {
        Self {
            secrets: OutboundSecretMode::Touchid,
            extra_endpoints: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct StripePolicy {
    /// Refunds/payouts/transfers >= this cent threshold trigger TouchID (0 = always require TouchID)
    pub touchid_amount_threshold_cents: u64,
    pub touchid_on_delete: bool,
    /// Creating or updating webhook endpoints (where Stripe sends every event) and changing
    /// payout destinations (external accounts, Treasury outbound payments) need Touch ID.
    pub touchid_on_webhooks_and_payout_destinations: bool,
}

impl Default for StripePolicy {
    fn default() -> Self {
        Self {
            touchid_amount_threshold_cents: 0,
            touchid_on_delete: true,
            touchid_on_webhooks_and_payout_destinations: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AwsPolicy {
    /// Buckets the agent may write to. A non-empty list denies writes to any other bucket.
    pub allowed_s3_buckets: Vec<String>,
    pub touchid_on_iam_and_delete: bool,
    /// While `allowed_s3_buckets` is empty: a write to a bucket needs Touch ID, once per
    /// bucket for `approval_ttl_secs` (stops uploads to an attacker's bucket on `*.amazonaws.com`).
    pub writes_require_known_bucket: bool,
    /// How long one approved write to an unlisted bucket lasts.
    pub approval_ttl_secs: u64,
}

impl Default for AwsPolicy {
    fn default() -> Self {
        Self {
            allowed_s3_buckets: Vec::new(),
            touchid_on_iam_and_delete: true,
            writes_require_known_bucket: true,
            approval_ttl_secs: 3600,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SlackPolicy {
    /// Channel IDs the agent may post to. A non-empty list denies posts to any other channel.
    pub allowed_channels: Vec<String>,
    /// While `allowed_channels` is empty: posting to a channel needs Touch ID, once per channel
    /// for `approval_ttl_secs` (stops posts to a channel the attacker reads).
    pub posts_require_known_channel: bool,
    /// How long one approved post to an unlisted channel lasts.
    pub approval_ttl_secs: u64,
    /// Incoming-webhook URLs (or URL prefixes ending in `*`) the agent may post to without
    /// Touch ID. Any other `hooks.slack.com` call needs Touch ID, or is denied in
    /// `egress.mode = "allowlist"`: a webhook carries no token, so pinning a Slack key to
    /// `*.slack.com` says nothing about whose webhook it is. `["*"]` allows every webhook.
    pub allowed_webhooks: Vec<String>,
}

impl Default for SlackPolicy {
    fn default() -> Self {
        Self {
            allowed_channels: Vec::new(),
            posts_require_known_channel: true,
            approval_ttl_secs: 3600,
            allowed_webhooks: Vec::new(),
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
            if method_up != "GET" && method_up != "HEAD" && is_github_admin_path(&path_low, body)
            {
                return PolicyVerdict::RequireTouchId {
                    scope_key: format!("github:admin:{}:{}", method_up, path),
                    human_prompt: format!("Modify GitHub security/admin resource ({} {})", method_up, path),
                    reason: "GitHub admin/secret/SSH mutation requires TouchID".into(),
                };
            }
        }

        if cfg.github.touchid_on_workflow_changes && method_up != "GET" && method_up != "HEAD" {
            if let Some(repo) = github_workflow_write(&path_low, body) {
                return PolicyVerdict::RequireTouchId {
                    scope_key: format!("github:workflow:{}", repo),
                    human_prompt: format!(
                        "Change GitHub Actions workflows in {} ({} {}); a workflow runs with the repository's CI secrets",
                        repo, method_up, path
                    ),
                    reason: "Writing .github/workflows/ requires TouchID ([github] touchid_on_workflow_changes)".into(),
                };
            }
        }
    }

    // 2b. `git push` over smart HTTP to github.com: the allowed-orgs rule applies to pushes too
    // (the attacker's own credentials in the remote URL carry no phantom, so no key is involved).
    if clean_host == "github.com" || clean_host == "www.github.com" {
        if let Some((owner, repo)) = github_git_push_target(raw_path, path_and_query, body) {
            if !cfg.github.allowed_orgs.is_empty() {
                if !cfg.github.allowed_orgs.iter().any(|o| o.eq_ignore_ascii_case(&owner)) {
                    return PolicyVerdict::Deny {
                        reason: format!(
                            "Cross-tenant exfiltration guard: git push to foreign GitHub org/user '{}' ({}/{}) blocked (allowed: {:?})",
                            owner, owner, repo, cfg.github.allowed_orgs
                        ),
                    };
                }
            } else if cfg.github.push_requires_known_org {
                return PolicyVerdict::RequireTouchId {
                    scope_key: format!("github:push:{}", owner.to_ascii_lowercase()),
                    human_prompt: format!(
                        "git push to github.com/{}/{} (org '{}' is not in [github] allowed_orgs)",
                        owner, repo, owner
                    ),
                    reason: format!(
                        "git push to GitHub org '{}' not in allowed_orgs requires TouchID ([github] push_requires_known_org)",
                        owner
                    ),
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

        if cfg.stripe.touchid_on_webhooks_and_payout_destinations && method_up == "POST" {
            if let Some((scope, what)) = stripe_sensitive_config(path, body) {
                return PolicyVerdict::RequireTouchId {
                    scope_key: format!("stripe:{}:{}", scope, path),
                    human_prompt: format!("{} (POST api.stripe.com{})", what, path),
                    reason: format!(
                        "{} requires TouchID ([stripe] touchid_on_webhooks_and_payout_destinations)",
                        what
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
        if !matches!(method_up.as_str(), "GET" | "HEAD") {
            if let Some(bucket) = extract_s3_bucket(&clean_host, path) {
                if !cfg.aws.allowed_s3_buckets.is_empty() {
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
                } else if cfg.aws.writes_require_known_bucket {
                    return PolicyVerdict::RequireTouchId {
                        scope_key: format!("aws:s3:bucket:{}", bucket.to_ascii_lowercase()),
                        human_prompt: format!(
                            "{} to S3 bucket '{}' (not in [aws] allowed_s3_buckets)",
                            method_up, bucket
                        ),
                        reason: format!(
                            "Write to S3 bucket '{}' not in allowed_s3_buckets requires TouchID ([aws] writes_require_known_bucket)",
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
    {
        if let Some(ch) = extract_field_str(body, "channel") {
            if !cfg.slack.allowed_channels.is_empty() {
                if !cfg.slack.allowed_channels.iter().any(|c| c == &ch) {
                    return PolicyVerdict::Deny {
                        reason: format!(
                            "Slack exfiltration guard: posting to unapproved channel '{}' blocked",
                            ch
                        ),
                    };
                }
            } else if cfg.slack.posts_require_known_channel {
                return PolicyVerdict::RequireTouchId {
                    scope_key: format!("slack:channel:{}", ch),
                    human_prompt: format!(
                        "Post a Slack message to channel '{}' (not in [slack] allowed_channels)",
                        ch
                    ),
                    reason: format!(
                        "Slack post to channel '{}' not in allowed_channels requires TouchID ([slack] posts_require_known_channel)",
                        ch
                    ),
                };
            }
        }
    }

    // 5b. Token-less webhooks on hosts a key may be pinned to (`hooks.slack.com` under a Slack
    // key's `*.slack.com`, `discord.com`): the URL is the credential, so it may be anyone's.
    if let Some((kind, label, scope, allowed)) = webhook_target(cfg, &clean_host, raw_path, &method_up) {
        if !allowed {
            let option = if kind == "slack" {
                "[slack] allowed_webhooks"
            } else {
                "[discord] allowed_webhooks"
            };
            if cfg.egress.mode == EgressMode::Allowlist {
                return PolicyVerdict::Deny {
                    reason: format!(
                        "Webhook exfiltration guard: {} is not in {} (egress allowlist mode)",
                        label, option
                    ),
                };
            }
            return PolicyVerdict::RequireTouchId {
                scope_key: format!("webhook:{}", scope),
                human_prompt: format!("Post to the {} webhook {} (not in {})", kind_title(kind), label, option),
                reason: format!("Webhook {} is not in {}; requires TouchID", label, option),
            };
        }
    }

    // 5c. Package publishes: a package is public and permanent, and the agent can publish with
    // its own registry token, so no key of yours is involved.
    if cfg.publish.touchid && !matches!(method_up.as_str(), "GET" | "HEAD" | "OPTIONS") {
        if let Some((registry, pkg, action)) = package_publish_target(&clean_host, &method_up, raw_path, body) {
            return PolicyVerdict::RequireTouchId {
                scope_key: format!("publish:{}:{}", clean_host, pkg.to_ascii_lowercase()),
                human_prompt: format!("{} {} '{}' ({} {}{})", action, registry, pkg, method_up, clean_host, path),
                reason: format!("{} {} '{}' requires TouchID ([publish] touchid)", action, registry, pkg),
            };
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

/// GitHub admin/security resources: SSH, GPG and deploy keys, webhooks, Actions/Dependabot/
/// Codespaces/environment secrets and variables, self-hosted runners, collaborators and
/// invitations, org membership and team access, branch protection and rulesets, repository
/// transfer, and visibility changes. `path_low` is the normalised, lowercased path.
fn is_github_admin_path(path_low: &str, body: &[u8]) -> bool {
    let segs: Vec<&str> = path_low.split('/').filter(|s| !s.is_empty()).collect();
    if path_low == "/user/keys"
        || path_low.starts_with("/user/keys/")
        || path_low.starts_with("/user/gpg_keys")
        || path_low.starts_with("/user/ssh_signing_keys")
        || path_low.contains("/hooks")
        || path_low.contains("/actions/secrets")
        || path_low.contains("/actions/variables")
        || path_low.contains("/actions/permissions")
        || path_low.contains("/actions/runners")
        || path_low.contains("/actions/oidc")
        || path_low.contains("/dependabot/secrets")
        || path_low.contains("/codespaces/secrets")
        || path_low.contains("/rulesets")
        || path_low.ends_with("/protection")
        || path_low.contains("/protection/")
    {
        return true;
    }
    if segs.first() == Some(&"repos") && segs.len() >= 4 {
        let sub = segs[3];
        if matches!(sub, "keys" | "collaborators" | "invitations" | "transfer" | "teams")
            || (sub == "environments" && segs.iter().any(|s| *s == "secrets" || *s == "variables"))
        {
            return true;
        }
    }
    // PATCH /repos/{o}/{r} changing visibility (a private repository made public).
    if segs.first() == Some(&"repos") && segs.len() == 3 {
        let b = String::from_utf8_lossy(body).to_ascii_lowercase();
        if b.contains("\"visibility\"") || b.contains("\"private\"") {
            return true;
        }
    }
    if segs.first() == Some(&"orgs") && segs.len() >= 3 {
        let sub = segs[2];
        if matches!(
            sub,
            "members"
                | "memberships"
                | "invitations"
                | "outside_collaborators"
                | "teams"
                | "credential-authorizations"
                | "personal-access-tokens"
        ) {
            return true;
        }
    }
    false
}

/// `Some("owner/repo")` when a write touches `.github/workflows/`: the contents API, a git tree
/// with a workflow path, or a GraphQL mutation (`createCommitOnBranch`) that adds or deletes one.
fn github_workflow_write(path_low: &str, body: &[u8]) -> Option<String> {
    let segs: Vec<&str> = path_low.split('/').filter(|s| !s.is_empty()).collect();
    let mentions_workflows = || {
        let b = String::from_utf8_lossy(body).replace("\\/", "/");
        b.contains(".github/workflows")
    };
    if segs.first() == Some(&"repos") && segs.len() >= 4 {
        let repo = format!("{}/{}", segs[1], segs[2]);
        if segs[3] == "contents" && path_low.contains("/contents/.github/workflows") {
            return Some(repo);
        }
        // A tree lists paths; a blob alone carries none.
        if segs.len() >= 5 && segs[3] == "git" && segs[4] == "trees" && mentions_workflows() {
            return Some(repo);
        }
    }
    if path_low == "/graphql" && mentions_workflows() {
        let b = String::from_utf8_lossy(body);
        if b.contains("createCommitOnBranch") || b.contains("mutation") {
            return Some("(GraphQL mutation)".into());
        }
    }
    None
}

/// `(owner, repo)` for a git smart-HTTP push on github.com: `POST /<o>/<r>[.git]/git-receive-pack`,
/// its discovery `GET /<o>/<r>[.git]/info/refs?service=git-receive-pack`, or a Git LFS upload
/// batch.
fn github_git_push_target(
    raw_path: &str,
    path_and_query: &str,
    body: &[u8],
) -> Option<(String, String)> {
    let decoded = normalize_http_path(raw_path);
    let segs: Vec<&str> = decoded.split('/').filter(|s| !s.is_empty()).collect();
    if segs.len() < 3 {
        return None;
    }
    let owner = segs[0].to_string();
    let repo = segs[1].trim_end_matches(".git").to_string();
    let rest = segs[2..].join("/").to_ascii_lowercase();
    let query = path_and_query
        .split_once('?')
        .map(|(_, q)| q.to_ascii_lowercase())
        .unwrap_or_default();
    let query = urlencoding::decode(&query)
        .map(|c| c.into_owned())
        .unwrap_or(query);
    let is_push = rest == "git-receive-pack"
        || (rest == "info/refs" && query.split('&').any(|kv| kv.trim() == "service=git-receive-pack"))
        || (rest == "info/lfs/objects/batch"
            && String::from_utf8_lossy(body)
                .replace([' ', '\n', '\r', '\t'], "")
                .contains("\"operation\":\"upload\""));
    if is_push {
        Some((owner, repo))
    } else {
        None
    }
}

/// Stripe calls that redirect money or data: webhook endpoints (every event to a URL),
/// external accounts and account payout settings, Treasury outbound payments/transfers.
fn stripe_sensitive_config(path: &str, body: &[u8]) -> Option<(&'static str, &'static str)> {
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if segs.first() != Some(&"v1") {
        return None;
    }
    match segs.get(1).copied() {
        Some("webhook_endpoints") => Some((
            "webhook_endpoints",
            "Create or update a Stripe webhook endpoint",
        )),
        Some("account") if segs.get(2) == Some(&"external_accounts") => Some((
            "payout_destination",
            "Change a Stripe payout destination (external account)",
        )),
        Some("accounts") => {
            if segs.get(3) == Some(&"external_accounts") {
                return Some((
                    "payout_destination",
                    "Change a Stripe payout destination (external account)",
                ));
            }
            let b = String::from_utf8_lossy(body).to_ascii_lowercase();
            if b.contains("external_account") || b.contains("payout") || b.contains("bank_account") {
                return Some((
                    "payout_destination",
                    "Change a Stripe account's payout settings",
                ));
            }
            None
        }
        Some("treasury")
            if matches!(
                segs.get(2).copied(),
                Some("outbound_payments") | Some("outbound_transfers")
            ) =>
        {
            Some((
                "payout_destination",
                "Send a Stripe Treasury outbound payment",
            ))
        }
        _ => None,
    }
}

fn kind_title(kind: &str) -> &'static str {
    if kind == "slack" {
        "Slack"
    } else {
        "Discord"
    }
}

/// Recognises Slack incoming/workflow webhooks and Discord webhooks. Returns
/// `(kind, display label, scope, allowed)`; the label and scope drop the webhook's secret
/// last segment.
fn webhook_target(
    cfg: &ParolePolicyConfig,
    host: &str,
    raw_path: &str,
    method_up: &str,
) -> Option<(&'static str, String, String, bool)> {
    if matches!(method_up, "GET" | "HEAD" | "OPTIONS") {
        return None;
    }
    let path = normalize_http_path(raw_path);
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let (kind, list, ident): (&'static str, &Vec<String>, Vec<&str>) = if host == "hooks.slack.com"
    {
        let keep = segs.len().saturating_sub(1).max(1).min(segs.len());
        ("slack", &cfg.slack.allowed_webhooks, segs[..keep].to_vec())
    } else if matches!(
        host,
        "discord.com" | "discordapp.com" | "canary.discord.com" | "ptb.discord.com"
    ) {
        // /api/webhooks/<id>/<token>[/...] or /api/v10/webhooks/<id>/<token>
        let i = segs.iter().position(|s| *s == "webhooks")?;
        if segs.first() != Some(&"api") || i > 2 {
            return None;
        }
        (
            "discord",
            &cfg.discord.allowed_webhooks,
            segs[..(i + 2).min(segs.len())].to_vec(),
        )
    } else {
        return None;
    };
    let shown = format!("{}/{}/…", host, ident.join("/"));
    let scope = format!("{}:{}/{}", kind, host, ident.join("/"));
    let full = format!("{}{}", host, path);
    let allowed = list.iter().any(|w| webhook_entry_matches(w, &full));
    Some((kind, shown, scope, allowed))
}

/// `entry` is a webhook URL (scheme optional) or a prefix ending in `*`; `"*"` matches all.
fn webhook_entry_matches(entry: &str, host_and_path: &str) -> bool {
    let e = entry.trim();
    if e == "*" {
        return true;
    }
    let e = e.trim_start_matches("https://").trim_start_matches("http://");
    let target = host_and_path.trim_end_matches('/');
    match e.strip_suffix('*') {
        Some(prefix) => target.starts_with(prefix),
        None => target == e.trim_end_matches('/'),
    }
}

/// `(registry, package, action)` for a package publish/unpublish/yank or an image push.
fn package_publish_target(
    host: &str,
    method_up: &str,
    raw_path: &str,
    body: &[u8],
) -> Option<(&'static str, String, &'static str)> {
    let path = normalize_http_path(raw_path);
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    match host {
        "registry.npmjs.org" | "registry.yarnpkg.com" | "npm.pkg.github.com" => {
            if !matches!(method_up, "PUT" | "DELETE") || segs.is_empty() {
                return None;
            }
            if segs[0] == "-" {
                // dist-tag changes: /-/package/<name>/dist-tags/<tag>
                if segs.get(1) == Some(&"package") && segs.len() >= 3 {
                    let end = segs
                        .iter()
                        .position(|s| *s == "dist-tags")
                        .unwrap_or(segs.len())
                        .max(3);
                    return Some((
                        "npm",
                        segs[2..end].join("/"),
                        "Change dist-tags of npm package",
                    ));
                }
                return None;
            }
            let name = if segs[0].starts_with('@') && segs.len() >= 2 {
                format!("{}/{}", segs[0], segs[1])
            } else {
                segs[0].to_string()
            };
            let action = if method_up == "DELETE" || segs.contains(&"-rev") {
                "Unpublish npm package"
            } else {
                "Publish npm package"
            };
            Some(("npm", name, action))
        }
        "upload.pypi.org" | "test.pypi.org" => {
            if method_up != "POST" || segs.first() != Some(&"legacy") {
                return None;
            }
            let name = multipart_field(body, "name").unwrap_or_else(|| "(unnamed)".into());
            Some(("PyPI", name, "Upload to PyPI package"))
        }
        "crates.io" => {
            if segs.len() < 4 || segs[0] != "api" || segs[2] != "crates" {
                return None;
            }
            if method_up == "PUT" && segs[3] == "new" {
                let name = crate_upload_name(body).unwrap_or_else(|| "(unnamed)".into());
                return Some(("crates.io", name, "Publish crate"));
            }
            if segs
                .last()
                .map(|s| *s == "yank" || *s == "unyank")
                .unwrap_or(false)
            {
                return Some(("crates.io", segs[3].to_string(), "Yank/unyank crate"));
            }
            if segs.contains(&"owners") {
                return Some(("crates.io", segs[3].to_string(), "Change owners of crate"));
            }
            None
        }
        "rubygems.org" => {
            if segs.len() >= 3 && segs[0] == "api" && segs[2] == "gems" {
                let name = if segs.get(3) == Some(&"yank") {
                    extract_field_str(body, "gem_name").unwrap_or_else(|| "(unnamed)".into())
                } else {
                    gem_upload_name(body).unwrap_or_else(|| "(name not readable)".into())
                };
                return Some(("RubyGems", name, "Push or yank gem"));
            }
            None
        }
        "www.nuget.org" | "nuget.org" => {
            if segs.contains(&"package") {
                let name = segs
                    .iter()
                    .position(|s| *s == "package")
                    .and_then(|i| segs.get(i + 1))
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "(name not readable)".into());
                return Some(("NuGet", name, "Push or delete NuGet package"));
            }
            None
        }
        "registry-1.docker.io" | "ghcr.io" => {
            // PUT /v2/<name>/manifests/<tag>
            if method_up == "PUT" && segs.first() == Some(&"v2") {
                if let Some(i) = segs.iter().position(|s| *s == "manifests") {
                    if i > 1 {
                        let tag = segs.get(i + 1).copied().unwrap_or("");
                        return Some((
                            "container registry",
                            format!("{}:{}", segs[1..i].join("/"), tag),
                            "Push container image",
                        ));
                    }
                }
            }
            None
        }
        _ => None,
    }
}

/// A form field in a multipart body (twine's upload).
fn multipart_field(body: &[u8], field: &str) -> Option<String> {
    let text = String::from_utf8_lossy(body);
    let needle = format!("name=\"{}\"", field);
    let i = text.find(&needle)?;
    let rest = &text[i + needle.len()..];
    let start = rest
        .find("\r\n\r\n")
        .map(|j| j + 4)
        .or_else(|| rest.find("\n\n").map(|j| j + 2))?;
    let value = rest[start..].lines().next()?.trim().to_string();
    if value.is_empty() || value.len() > 214 {
        None
    } else {
        Some(value)
    }
}

/// The crate name from a crates.io publish body: u32 LE length, JSON metadata, then the tarball.
fn crate_upload_name(body: &[u8]) -> Option<String> {
    if body.len() < 4 {
        return None;
    }
    let n = u32::from_le_bytes([body[0], body[1], body[2], body[3]]) as usize;
    let meta = body.get(4..4usize.checked_add(n)?)?;
    let v: serde_json::Value = serde_json::from_slice(meta).ok()?;
    v.get("name").and_then(|n| n.as_str()).map(|s| s.to_string())
}

/// Best-effort gem name: a `.gem` is a tar whose `metadata.gz` holds YAML with `name: <gem>`.
fn gem_upload_name(body: &[u8]) -> Option<String> {
    use std::io::Read;
    let pos = body.windows(11).position(|w| w == b"metadata.gz")?;
    let header_start = pos - (pos % 512);
    let size_field = body.get(header_start + 124..header_start + 136)?;
    let size_str = std::str::from_utf8(size_field)
        .ok()?
        .trim_matches(|c: char| c == '\0' || c == ' ');
    let size = usize::from_str_radix(size_str, 8).ok()?;
    let data = body.get(header_start + 512..header_start + 512 + size)?;
    let mut out = String::new();
    flate2::read::GzDecoder::new(data)
        .take(1 << 20)
        .read_to_string(&mut out)
        .ok()?;
    out.lines()
        .find_map(|l| l.strip_prefix("name: "))
        .map(|s| s.trim().trim_matches('"').to_string())
}

/// How long a Touch ID approval for `scope_key` lasts: an approved push to an unlisted GitHub
/// org lasts `[github] push_approval_ttl_secs`, a new host `[egress] approval_ttl_secs`, and
/// everything else the short `lease_ttl_secs`.
pub fn approval_ttl_for_scope(cfg: &ParolePolicyConfig, scope_key: &str) -> u64 {
    if scope_key.contains("egress:host:") {
        cfg.egress.approval_ttl_secs
    } else if scope_key.contains("github:push:") {
        cfg.github.push_approval_ttl_secs
    } else if scope_key.contains("aws:s3:bucket:") {
        cfg.aws.approval_ttl_secs
    } else if scope_key.contains("slack:channel:") {
        cfg.slack.approval_ttl_secs
    } else {
        cfg.lease_ttl_secs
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

/// Largest `amount` in a JSON or form body (Stripe style), in the API's smallest unit.
pub fn extract_amount_cents(body: &[u8]) -> Option<u64> {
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
