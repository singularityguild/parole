use std::path::{Path, PathBuf};

/// Environment variables removed from every sandboxed child: Parole's own key and Touch ID
/// overrides must never be inherited by the agent.
pub const STRIPPED_CHILD_ENV: &[&str] = &[
    "PAROLE_MASTER_KEY",
    "PAROLE_VENDOR_PRIVATE_KEY",
    "PAROLE_TOUCHID_MODE",
];

/// Credential stores outside Parole that an agent could otherwise read and use directly
/// (relative to the user's home directory). Parole can only protect keys it holds, so the
/// sandbox hides the common ones. Only files or directories that hold credentials are listed,
/// never a tool's whole configuration (`~/.cargo/credentials.toml`, not `~/.cargo`), so builds
/// keep working. `[sandbox] allow_paths` in the global policy un-hides an entry (same spelling
/// with `~/`, e.g. `"~/.npmrc"`). The full list is documented in THREAT_MODEL.md.
pub const HIDDEN_CREDENTIAL_PATHS: &[&str] = &[
    // SSH and GPG
    ".ssh",
    ".gnupg",
    // Cloud providers
    ".aws",
    ".azure",
    ".config/gcloud",
    ".oci",
    ".config/doctl",
    ".config/hcloud",
    ".config/linode-cli",
    ".s3cfg",
    ".boto",
    ".databrickscfg",
    // Git hosting and package registries
    ".config/gh",
    ".config/hub",
    ".config/glab-cli",
    ".git-credentials",
    ".config/git/credentials",
    ".npmrc",
    ".pypirc",
    ".cargo/credentials",
    ".cargo/credentials.toml",
    ".gem/credentials",
    ".config/composer/auth.json",
    ".composer/auth.json",
    ".m2/settings-security.xml",
    ".docker/config.json",
    ".config/containers/auth.json",
    ".netrc",
    // Deploy platforms
    ".config/stripe",
    ".config/supabase",
    ".supabase/access-token",
    ".config/vercel",
    ".vercel",
    "Library/Application Support/com.vercel.cli",
    ".fly",
    ".railway",
    ".config/netlify",
    ".netlify",
    "Library/Preferences/netlify",
    ".wrangler",
    ".config/.wrangler",
    "Library/Preferences/.wrangler",
    ".config/heroku",
    ".config/configstore/firebase-tools.json",
    ".cloudflared",
    ".config/ngrok",
    "Library/Application Support/ngrok",
    ".sentryclirc",
    // Infrastructure as code and clusters
    ".terraformrc",
    ".terraform.d",
    ".kube",
    ".pulumi/credentials.json",
    ".vault-token",
    // Databases
    ".pgpass",
    ".my.cnf",
    ".mylogin.cnf",
    // Password managers and keyrings
    ".config/op",
    ".op",
    ".password-store",
    ".config/Bitwarden CLI",
    "Library/Application Support/Bitwarden CLI",
    ".local/share/keyrings",
];

/// Desktop apps and browsers that keep a logged-in session in plain files: a Slack `xoxc` token
/// and its cookie, Discord tokens, Firefox's unencrypted cookie database, Copilot and Cursor
/// sign-in tokens, MCP keys in Claude Desktop's config. With one of these the agent can act as
/// you on that service through the proxy. Same rules as [`HIDDEN_CREDENTIAL_PATHS`] (`allow_paths`
/// un-hides an entry). Chromium-family cookie and password databases are hidden by
/// [`HIDDEN_APP_SESSION_PATTERNS`].
pub const HIDDEN_APP_SESSION_PATHS: &[&str] = &[
    "Library/Application Support/Slack",
    "Library/Containers/com.tinyspeck.slackmacgap",
    ".config/Slack",
    "Library/Application Support/discord",
    "Library/Application Support/discordcanary",
    "Library/Application Support/discordptb",
    ".config/discord",
    "Library/Application Support/Firefox/Profiles",
    ".mozilla/firefox",
    "Library/Application Support/zen/Profiles",
    "Library/Cookies",
    ".config/github-copilot",
    "Library/Application Support/Claude/claude_desktop_config.json",
    "Library/Application Support/Telegram Desktop",
    ".local/share/TelegramDesktop",
];

/// Files under these app folders (relative to home) whose name matches the pattern are hidden.
/// macOS Seatbelt only (regular expressions); on Linux the whole entries above are hidden but
/// these are not. `(folder, regex for the rest of the path)`; `allow_paths` naming the folder
/// (`"~/Library/Application Support/Google/Chrome"`) un-hides it.
pub const HIDDEN_APP_SESSION_PATTERNS: &[(&str, &str)] = &[
    // Chromium family: cookies, saved passwords and autofill, in every profile.
    ("Library/Application Support/Google/Chrome", r"/[^/]+/(Network/)?(Cookies|Login Data|Web Data)"),
    ("Library/Application Support/Google/Chrome Beta", r"/[^/]+/(Network/)?(Cookies|Login Data|Web Data)"),
    ("Library/Application Support/Google/Chrome Canary", r"/[^/]+/(Network/)?(Cookies|Login Data|Web Data)"),
    ("Library/Application Support/Chromium", r"/[^/]+/(Network/)?(Cookies|Login Data|Web Data)"),
    ("Library/Application Support/BraveSoftware/Brave-Browser", r"/[^/]+/(Network/)?(Cookies|Login Data|Web Data)"),
    ("Library/Application Support/Microsoft Edge", r"/[^/]+/(Network/)?(Cookies|Login Data|Web Data)"),
    ("Library/Application Support/Arc/User Data", r"/[^/]+/(Network/)?(Cookies|Login Data|Web Data)"),
    ("Library/Application Support/Vivaldi", r"/[^/]+/(Network/)?(Cookies|Login Data|Web Data)"),
    // VS Code family: sign-in tokens live in the global state database (Cursor keeps its access
    // token there in plain text).
    ("Library/Application Support/Code/User/globalStorage", r"/state\.vscdb"),
    ("Library/Application Support/Code - Insiders/User/globalStorage", r"/state\.vscdb"),
    ("Library/Application Support/Cursor/User/globalStorage", r"/state\.vscdb"),
    ("Library/Application Support/Windsurf/User/globalStorage", r"/state\.vscdb"),
    ("Library/Application Support/VSCodium/User/globalStorage", r"/state\.vscdb"),
];

/// Shell and REPL history files, hidden because they keep every `export KEY=…` the user ever
/// typed. `$HISTFILE` at launch is hidden too (see [`SandboxExtras::from_environment`]).
pub const HIDDEN_HISTORY_PATHS: &[&str] = &[
    ".zsh_history",
    ".zsh_sessions",
    ".bash_history",
    ".bash_sessions",
    ".local/share/fish/fish_history",
    ".config/fish/fish_history",
    ".python_history",
    ".node_repl_history",
    ".psql_history",
    ".mysql_history",
    ".sqlite_history",
    ".rediscli_history",
    ".irb_history",
    ".pry_history",
];

/// Programs the macOS sandbox may not execute: they schedule commands that run later, outside
/// the sandbox (`crontab` writes `/var/at/tabs/<user>` through a setuid helper; `at`/`batch`).
pub const MACOS_DENIED_EXEC: &[&str] = &["/usr/bin/crontab", "/usr/bin/at", "/usr/bin/batch"];

/// System scheduler spools the macOS sandbox may not write (belt and braces for
/// [`MACOS_DENIED_EXEC`]).
pub const MACOS_DENIED_WRITE: &[&str] = &["/private/var/at", "/usr/lib/cron"];

/// Unix sockets that would let the agent act outside the sandbox: container engines (start a
/// container that mounts the vault or has open network) and SSH agents (sign with your keys).
/// Paths are relative to the user's home directory unless absolute.
pub const BLOCKED_SOCKET_PATHS: &[&str] = &[
    "/var/run/docker.sock",
    "/private/var/run/docker.sock",
    ".docker/run",
    ".colima",
    ".orbstack/run",
    ".rd/docker.sock",
    ".local/share/containers",
    "Library/Containers/com.docker.docker/Data",
    "Library/Group Containers/2BUA8C4S2C.com.1password/t",
];

/// Extra Linux paths hidden from the sandbox (in addition to [`BLOCKED_SOCKET_PATHS`]): system
/// container engines and the system D-Bus. The per-user runtime directory (`$XDG_RUNTIME_DIR`,
/// holding the session bus, `systemd --user`, rootless Docker/Podman, gpg-agent and keyring
/// sockets) is hidden as a whole; see [`SandboxExtras::runtime_dir`].
pub const LINUX_BLOCKED_PATHS: &[&str] = &[
    "/run/docker.sock",
    "/run/podman",
    "/run/containerd",
    "/run/dbus/system_bus_socket",
];

/// Everything outside `parole_home` that the profile needs to know about.
#[derive(Debug, Clone, Default)]
pub struct SandboxExtras {
    /// The user's home directory (for credential files and per-user sockets).
    pub user_home: Option<PathBuf>,
    /// Files the agent may read but must not write (e.g. the project's `parole.toml`).
    pub read_only_files: Vec<PathBuf>,
    /// Additional sockets to block (e.g. the live `SSH_AUTH_SOCK`).
    pub blocked_sockets: Vec<PathBuf>,
    /// Linux only: the per-user runtime directory (`$XDG_RUNTIME_DIR`, usually `/run/user/<uid>`),
    /// replaced by an empty directory in the sandbox. `systemd-run --user` over the session bus
    /// would otherwise start any command outside the sandbox.
    pub runtime_dir: Option<PathBuf>,
    /// Files and directories the agent may not write below, existing or not (see
    /// [`crate::guard`]): git hooks/config, editor tasks, agent hooks, shell rc files.
    pub protected_paths: Vec<PathBuf>,
    /// Directories whose own entry may not be renamed, deleted or created, so a protected path
    /// cannot be swapped by moving a parent directory.
    pub protected_anchors: Vec<PathBuf>,
    /// Leave the keychains readable (`[sandbox] allow_keychain`, `parole run --allow-keychain`).
    /// By default the sandbox denies keychain files and the data-protection keychain service;
    /// see [`keychain_rules`].
    pub allow_keychain: bool,
    /// Hidden paths to leave visible, spelled as in the global `[sandbox] allow_paths`
    /// (`"~/.npmrc"`, `".npmrc"` or an absolute path).
    pub allow_paths: Vec<String>,
    /// More paths to hide (e.g. a custom `$HISTFILE`).
    pub extra_hidden: Vec<PathBuf>,
    /// Parole's own executables and app ([`parole_install_paths`]): never writable, even with
    /// `--allow-config-writes`.
    pub parole_install: Vec<PathBuf>,
    /// macOS: leave the clipboard reachable (`[sandbox] allow_clipboard`,
    /// `parole run --allow-clipboard`). Denied by default.
    pub allow_clipboard: bool,
}

impl SandboxExtras {
    /// Adds a [`crate::guard::ProtectedSet`] (skip this for `--allow-config-writes`).
    pub fn with_protected(mut self, set: &crate::guard::ProtectedSet) -> Self {
        self.protected_paths = set.paths.clone();
        self.protected_anchors = set.anchors.clone();
        self
    }

    /// Applies the user's `[sandbox]` policy: `allow_keychain`, and `allow_paths` (which, besides
    /// leaving protected files writable, un-hides hidden credential and history paths).
    pub fn with_policy(mut self, policy: &crate::policy::SandboxPolicy) -> Self {
        self.allow_keychain |= policy.allow_keychain;
        self.allow_clipboard |= policy.allow_clipboard;
        for a in &policy.allow_paths {
            if !self.allow_paths.contains(a) {
                self.allow_paths.push(a.clone());
            }
        }
        self
    }

    fn resolve_rel(&self, rel: &str) -> Option<PathBuf> {
        if rel.starts_with('/') {
            Some(PathBuf::from(rel))
        } else {
            self.user_home.as_ref().map(|h| h.join(rel))
        }
    }

    fn is_unhidden(&self, rel: &str, resolved: &Path) -> bool {
        self.allow_paths.iter().any(|a| {
            let a = a.trim().trim_end_matches('/');
            let spelled = a.strip_prefix("~/").unwrap_or(a).trim_start_matches("./");
            spelled == rel || Path::new(a) == resolved
        })
    }

    /// Every path the sandbox hides (no reads, no writes): [`HIDDEN_CREDENTIAL_PATHS`],
    /// [`HIDDEN_HISTORY_PATHS`] and `extra_hidden`, minus `allow_paths`.
    pub fn hidden_paths(&self) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for rel in HIDDEN_CREDENTIAL_PATHS
            .iter()
            .chain(HIDDEN_HISTORY_PATHS.iter())
            .chain(HIDDEN_APP_SESSION_PATHS.iter())
        {
            if let Some(p) = self.resolve_rel(rel) {
                if !self.is_unhidden(rel, &p) && !out.contains(&p) {
                    out.push(p);
                }
            }
        }
        for p in &self.extra_hidden {
            if !out.contains(p) && !self.allow_paths.iter().any(|a| Path::new(a.trim()) == p) {
                out.push(p.clone());
            }
        }
        out
    }

    /// Seatbelt regular expressions for [`HIDDEN_APP_SESSION_PATTERNS`], minus `allow_paths`.
    pub fn hidden_patterns(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (rel, rest) in HIDDEN_APP_SESSION_PATTERNS {
            let Some(base) = self.resolve_rel(rel) else { continue };
            if self.is_unhidden(rel, &base) {
                continue;
            }
            for v in path_variants(&base) {
                let re = format!("^{}{}", regex_escape(&v), rest);
                if !out.contains(&re) {
                    out.push(re);
                }
            }
        }
        out
    }
}

/// Escapes a literal path for a Seatbelt (POSIX extended) regular expression.
fn regex_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        if "\\.^$|?*+()[]{}".contains(c) {
            o.push('\\');
        }
        o.push(c);
    }
    o
}

/// Where Parole itself is installed: the running `parole`, `paroled` next to it, the same names
/// in every `$PATH` directory (existing or not, so a planted copy earlier in `$PATH` is refused
/// too), Homebrew's keg and the Mac app. The agent may not write any of them: a replaced
/// `parole` would run with full vault access the next time you use it outside the sandbox.
pub fn parole_install_paths() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut push = |p: PathBuf| {
        if !out.contains(&p) {
            out.push(p);
        }
    };
    // A cargo build directory is left writable (it is only protected if it is on `$PATH`), so
    // an agent working on Parole's own source can still rebuild it.
    let is_build_dir = |d: &Path| {
        let s = d.to_string_lossy();
        s.contains("/target/release") || s.contains("/target/debug")
    };
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent().filter(|d| !is_build_dir(d)) {
            push(dir.join("parole"));
            push(dir.join("paroled"));
        }
        if let Ok(real) = std::fs::canonicalize(&exe) {
            if let Some(dir) = real.parent().filter(|d| !is_build_dir(d)) {
                push(dir.join("parole"));
                push(dir.join("paroled"));
            }
            // An app bundle or Homebrew keg: protect the whole thing.
            for anc in real.ancestors() {
                let name = anc.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if name.ends_with(".app") {
                    push(anc.to_path_buf());
                    break;
                }
                if anc.parent().and_then(|p| p.file_name()).and_then(|n| n.to_str()) == Some("Cellar") {
                    push(anc.to_path_buf());
                    break;
                }
            }
        }
    }
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            if dir.is_absolute() {
                push(dir.join("parole"));
                push(dir.join("paroled"));
            }
        }
    }
    for app in ["/Applications/Parole.app"] {
        push(PathBuf::from(app));
    }
    if let Some(h) = dirs::home_dir() {
        push(h.join("Applications/Parole.app"));
        push(h.join(".cargo/bin/parole"));
        push(h.join(".cargo/bin/paroled"));
    }
    out
}

/// Seatbelt rules that keep the agent out of the user's keychains while TLS and code signing
/// keep working:
///
/// - `file-read*`/`file-write*` on `~/Library/Keychains` and on any `*.keychain` /
///   `*.keychain-db` file outside the system keychain folders. The file-based keychain, which
///   holds the login keychain's generic and internet passwords, is read by the Security
///   framework *inside the calling process*, so `security find-generic-password` and
///   `SecItemCopyMatching` then fail with "item could not be found".
/// - `mach-lookup` of `com.apple.securityd.xpc`, the data-protection keychain service (iCloud
///   Keychain and items stored with `kSecUseDataProtectionKeychain`).
///
/// Left alone on purpose: `com.apple.SecurityServer` (denying it breaks SecureTransport TLS, e.g.
/// `CURL_SSL_BACKEND=secure-transport curl`), `com.apple.trustd` (certificate trust), and the
/// system keychains under `/Library/Keychains` and `/System/Library/Keychains` (root
/// certificates). What breaks: any tool that keeps its login in the keychain loses it inside
/// the sandbox (Claude Code's `/login`, `gh` with keychain storage, git's osxkeychain credential
/// helper, Docker's `osxkeychain` helper). Vault those credentials in Parole instead (for
/// Claude Code: `claude setup-token`, then
/// `parole set CLAUDE_CODE_OAUTH_TOKEN --host api.anthropic.com`).
pub fn keychain_rules(user_home: Option<&Path>) -> String {
    let mut f = String::from(
        "    (require-all\n      (regex #\"\\.keychain(-db)?$\")\n      \
         (require-not (subpath \"/Library/Keychains\"))\n      \
         (require-not (subpath \"/System/Library/Keychains\")))",
    );
    if let Some(h) = user_home {
        f.push('\n');
        f.push_str(&sbpl_filters("subpath", &[h.join("Library/Keychains")]));
    }
    format!(
        ";; Keychains (generic and internet passwords): keychain files and the data-protection\n\
         ;; keychain service. System keychains (root certificates) stay readable.\n\
         (deny file-read* file-write*\n{f})\n\
         (deny mach-lookup (global-name \"com.apple.securityd.xpc\"))\n"
    )
}

impl SandboxExtras {
    /// Derives extras from the current process: `$HOME`, `./parole.toml` and `$SSH_AUTH_SOCK`.
    pub fn from_environment() -> Self {
        let mut extras = SandboxExtras {
            user_home: dirs::home_dir(),
            parole_install: parole_install_paths(),
            ..Default::default()
        };
        if let Ok(cwd) = std::env::current_dir() {
            extras.read_only_files.push(cwd.join("parole.toml"));
        }
        if let Some(sock) = std::env::var_os("SSH_AUTH_SOCK") {
            if !sock.is_empty() {
                extras.blocked_sockets.push(PathBuf::from(sock));
            }
        }
        if let Some(hf) = std::env::var_os("HISTFILE") {
            let hf = PathBuf::from(hf);
            if hf.is_absolute() {
                extras.extra_hidden.push(hf);
            }
        }
        if let Some(rt) = std::env::var_os("XDG_RUNTIME_DIR") {
            if !rt.is_empty() {
                extras.runtime_dir = Some(PathBuf::from(rt));
            }
        }
        #[cfg(target_os = "linux")]
        if extras.runtime_dir.is_none() {
            let rt = PathBuf::from(format!("/run/user/{}", unsafe { libc::getuid() }));
            if rt.is_dir() {
                extras.runtime_dir = Some(rt);
            }
        }
        extras
    }
}

/// Builds a macOS XNU Seatbelt (`sandbox-exec`) profile using the current environment
/// (see [`SandboxExtras::from_environment`]).
pub fn generate_macos_seatbelt_profile(
    parole_home: &Path,
    proxy_port: u16,
    allow_localhost: bool,
) -> String {
    generate_macos_seatbelt_profile_with(
        parole_home,
        proxy_port,
        allow_localhost,
        &SandboxExtras::from_environment(),
    )
}

/// Both the path as given and its canonical form (`/var` -> `/private/var`, `/tmp` ->
/// `/private/tmp`), because Seatbelt matches on resolved paths.
fn path_variants(p: &Path) -> Vec<String> {
    let mut out = vec![p.to_string_lossy().to_string()];
    if let Ok(c) = p.canonicalize() {
        let c = c.to_string_lossy().to_string();
        if !out.contains(&c) {
            out.push(c);
        }
    } else {
        // The path may not exist yet: canonicalise its deepest existing ancestor and append
        // the rest.
        let mut rest: Vec<std::ffi::OsString> = Vec::new();
        let mut cur = p;
        while let (Some(parent), Some(name)) = (cur.parent(), cur.file_name()) {
            rest.push(name.to_os_string());
            if let Ok(cp) = parent.canonicalize() {
                let mut full = cp;
                for r in rest.iter().rev() {
                    full.push(r);
                }
                let c = full.to_string_lossy().to_string();
                if !out.contains(&c) {
                    out.push(c);
                }
                break;
            }
            cur = parent;
        }
    }
    out
}

fn sbpl_filters(kind: &str, paths: &[PathBuf]) -> String {
    let mut seen = Vec::new();
    for p in paths {
        for v in path_variants(p) {
            let f = format!("    ({} \"{}\")", kind, escape_sbpl(&v));
            if !seen.contains(&f) {
                seen.push(f);
            }
        }
    }
    seen.join("\n")
}

/// Builds a macOS XNU Seatbelt (`sandbox-exec`) profile. Guarantees, for a process that cannot
/// escape the sandbox:
/// 1. No reads or writes of `<parole_home>/vault` or `<parole_home>/run` (vault, master key, CA
///    key, control socket), and no writes anywhere in `<parole_home>` (policy, audit log, CA).
/// 2. No writes to the project's `parole.toml`, nor to `extras.protected_paths` (git hooks and
///    config, editor tasks, agent hooks, shell rc files) or the entries of
///    `extras.protected_anchors` (so a parent cannot be renamed and rebuilt).
/// 3. No reads of common credential stores outside Parole (`~/.aws`, `~/.config/gh`, `~/.ssh`, …),
///    of shell history, or (unless `extras.allow_keychain`) of the user's keychains; no `crontab`
///    or `at`.
/// 4. No connections to container-engine or SSH-agent sockets.
/// 5. No direct outbound IP connections except to `paroled`'s proxy port (plus any localhost
///    port when `allow_localhost` is set).
pub fn generate_macos_seatbelt_profile_with(
    parole_home: &Path,
    proxy_port: u16,
    allow_localhost: bool,
    extras: &SandboxExtras,
) -> String {
    let secret_dirs = vec![parole_home.join("vault"), parole_home.join("run")];
    let deny_secret = sbpl_filters("subpath", &secret_dirs);
    let deny_home_write = sbpl_filters("subpath", &[parole_home.to_path_buf()]);

    let read_only = if extras.read_only_files.is_empty() {
        String::new()
    } else {
        format!(
            ";; Policy files the agent must not rewrite\n(deny file-write*\n{})\n",
            sbpl_filters("literal", &extras.read_only_files)
        )
    };

    let resolve = |rel: &str| -> Option<PathBuf> {
        if rel.starts_with('/') {
            Some(PathBuf::from(rel))
        } else {
            extras.user_home.as_ref().map(|h| h.join(rel))
        }
    };

    let cred_paths = extras.hidden_paths();
    let creds = if cred_paths.is_empty() {
        String::new()
    } else {
        format!(
            ";; Credential stores outside Parole, and shell/REPL history\n(deny file-read* file-write*\n{})\n",
            sbpl_filters("subpath", &cred_paths)
        )
    };
    let patterns = extras.hidden_patterns();
    let creds = if patterns.is_empty() {
        creds
    } else {
        let f = patterns
            .iter()
            .map(|r| format!("    (regex #\"{}\")", r.replace('"', "\\\"")))
            .collect::<Vec<_>>()
            .join("\n");
        format!(
            "{creds};; Logged-in sessions of desktop apps and browsers (cookies, saved passwords, sign-in tokens)\n(deny file-read* file-write*\n{f})\n"
        )
    };
    let install = if extras.parole_install.is_empty() {
        String::new()
    } else {
        format!(
            ";; Parole's own programs and app: a replaced `parole` would run with vault access outside the sandbox\n(deny file-write*\n{})\n",
            sbpl_filters("subpath", &extras.parole_install)
        )
    };
    let clipboard = if extras.allow_clipboard {
        String::new()
    } else {
        ";; The clipboard (pbpaste, NSPasteboard): whatever you copied last, a password or a key\n(deny mach-lookup (global-name \"com.apple.pasteboard.1\"))\n".to_string()
    };
    let keychain = if extras.allow_keychain {
        String::new()
    } else {
        keychain_rules(extras.user_home.as_deref())
    };
    let to_paths = |v: &[&str]| v.iter().map(PathBuf::from).collect::<Vec<_>>();
    let schedulers = format!(
        ";; Schedulers that run commands later, outside the sandbox (cron, at)\n\
         (deny process-exec\n{})\n(deny file-write*\n{})\n",
        sbpl_filters("literal", &to_paths(MACOS_DENIED_EXEC)),
        sbpl_filters("subpath", &to_paths(MACOS_DENIED_WRITE))
    );

    let mut sock_paths: Vec<PathBuf> = BLOCKED_SOCKET_PATHS
        .iter()
        .filter_map(|r| resolve(r))
        .collect();
    sock_paths.extend(extras.blocked_sockets.iter().cloned());
    let socks = if sock_paths.is_empty() {
        String::new()
    } else {
        let f = sbpl_filters("subpath", &sock_paths);
        format!(
            ";; Container engines and SSH agents (would run code or sign outside the sandbox)\n\
             (deny network-outbound\n{f})\n(deny file-read* file-write*\n{f})\n"
        )
    };

    let protected = if extras.protected_paths.is_empty() && extras.protected_anchors.is_empty() {
        String::new()
    } else {
        let mut f = sbpl_filters("subpath", &extras.protected_paths);
        let anchors = sbpl_filters("literal", &extras.protected_anchors);
        if !anchors.is_empty() {
            if !f.is_empty() {
                f.push('\n');
            }
            f.push_str(&anchors);
        }
        format!(
            ";; Files tools outside the sandbox execute (git hooks/config, editor tasks, agent hooks,\n\
             ;; shell rc files), and the directory entries above them (no rename-and-replace)\n\
             (deny file-write*\n{f})\n"
        )
    };

    let localhost_rule = if allow_localhost {
        "(allow network-outbound (remote ip \"localhost:*\"))".to_string()
    } else {
        format!(
            "(allow network-outbound (remote ip \"localhost:{}\"))",
            proxy_port
        )
    };

    format!(
        r#"(version 1)
(allow default)

;; 1. Lock the agent out of the vault, master key, CA key and control socket. Connecting to
;;    a Unix socket is a network operation, not a file read, so `run/` needs both rules.
(deny file-read* file-write*
{deny_secret})
(deny network-outbound
{deny_secret})

;; 2. Parole's state (policy, audit log, CA certificate) is read-only to the agent
(deny file-write*
{deny_home_write})

{read_only}{creds}{keychain}{schedulers}{socks}{protected}{install}{clipboard}
;; 3. Block AppleEvents / osascript automation escape (e.g. telling Terminal.app to run outside sandbox)
(deny appleevent-send)
(deny mach-lookup (global-name "com.apple.coreservices.appleevents"))

;; 4. No raw USB HID: the agent cannot talk to a security key (or read keyboards) directly.
;;    Approval keys are driven by paroled only.
(deny iokit-open (iokit-user-client-class "IOHIDLibUserClient"))

;; 5. No direct outbound IP sockets: only paroled's proxy
(deny network-outbound (remote ip "*:*"))
{localhost_rule}
"#
    )
}

fn escape_sbpl(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// What the Linux sandbox needs besides the policy paths: the helper that runs inside it and the
/// Unix socket that carries proxy traffic out of it (see [`crate::sandbox_linux`]).
#[derive(Debug, Clone)]
pub struct LinuxSandboxSpec {
    /// The `parole` binary, run inside the sandbox as `parole __sandbox-init`.
    pub helper_exe: PathBuf,
    /// Host-side bridge socket; connections to it reach `paroled`'s proxy and nothing else.
    pub bridge_socket: PathBuf,
    /// Port the proxy listens on outside, and the helper listens on inside the sandbox.
    pub proxy_port: u16,
    /// Pass `--unshare-user --disable-userns` (bubblewrap 0.8+): the agent cannot create nested
    /// user namespaces. Without it the masking mounts are still locked (they belong to a more
    /// privileged namespace), but the agent keeps more kernel attack surface.
    pub disable_nested_userns: bool,
}

/// Canonical form of an existing path (symlinks resolved, so `/var/run/x` mounts over the real
/// `/run/x`), or `None` if it does not exist.
fn existing_canonical(p: &Path) -> Option<PathBuf> {
    std::fs::symlink_metadata(p).ok()?;
    p.canonicalize().ok()
}

/// Builds Bubblewrap (`bwrap`) arguments for the Linux sandbox. Guarantees, for a process that
/// cannot escape bubblewrap:
/// 1. `<parole_home>/vault` and `<parole_home>/run` are empty `tmpfs` mounts (vault, master key,
///    CA key and control socket are not there); the rest of `<parole_home>` is read-only.
/// 2. The project's `parole.toml` (and other `read_only_files`) are read-only.
/// 3. Credential stores outside Parole are replaced by empty directories or `/dev/null`.
/// 4. Container-engine, SSH-agent and D-Bus sockets and the per-user runtime directory are
///    replaced the same way, so connecting to them fails.
/// 5. The agent gets its own network, PID, IPC, UTS (and cgroup) namespaces: no interface but
///    loopback, so no TCP/UDP/ICMP to anywhere, no abstract Unix sockets of the host, and no view
///    of host processes (no `ptrace`, `/proc/<pid>/mem` or `/proc/<pid>/environ` of `paroled`).
///    The only way out is the proxy, forwarded by the helper over `spec.bridge_socket`.
///
/// Paths that do not exist at launch are not masked: a credential file created outside the
/// sandbox while the agent runs is visible to it. (Seatbelt denies by path and has no such gap.)
pub fn generate_linux_bwrap_args(
    parole_home: &Path,
    extras: &SandboxExtras,
    spec: &LinuxSandboxSpec,
    argv: &[String],
) -> Vec<String> {
    let s = |p: &Path| p.to_string_lossy().to_string();
    let mut args: Vec<String> = vec!["--unshare-all".into()];
    if spec.disable_nested_userns {
        args.extend(["--unshare-user".into(), "--disable-userns".into()]);
    }
    args.extend([
        "--die-with-parent".into(),
        "--bind".into(),
        "/".into(),
        "/".into(),
        "--dev".into(),
        "/dev".into(),
        "--proc".into(),
        "/proc".into(),
    ]);

    // Pin the project root and the directories above protected paths as mount points first
    // (renaming a mount point fails with EBUSY), so `mv .git .git2` cannot swap out a protected
    // file. Everything else is mounted on top.
    let mut anchors: Vec<PathBuf> = extras
        .protected_anchors
        .iter()
        .filter_map(|p| existing_canonical(p))
        .filter(|p| p.is_dir())
        .collect();
    anchors.sort_by_key(|p| p.components().count());
    anchors.dedup();
    for a in &anchors {
        args.extend(["--bind".into(), s(a), s(a)]);
    }

    // Parole's own state: read-only, with the secret directories replaced by empty ones.
    let home = parole_home
        .canonicalize()
        .unwrap_or_else(|_| parole_home.to_path_buf());
    args.extend(["--ro-bind".into(), s(&home), s(&home)]);
    let mut masked_dirs: Vec<PathBuf> = Vec::new();
    for sub in ["vault", "run"] {
        let d = home.join(sub);
        if d.is_dir() {
            args.extend(["--tmpfs".into(), s(&d)]);
            masked_dirs.push(d);
        }
    }

    for f in &extras.read_only_files {
        if let Some(c) = existing_canonical(f) {
            if c.is_file() {
                args.extend(["--ro-bind".into(), s(&c), s(&c)]);
            }
        }
    }

    // Sandbox-escape files (git hooks/config, editor tasks, agent hooks, shell rc files):
    // read-only. Like the credential masks, only paths that exist at launch can be mounted.
    let mut protected: Vec<PathBuf> = extras
        .protected_paths
        .iter()
        .filter_map(|p| existing_canonical(p))
        .collect();
    protected.extend(extras.parole_install.iter().filter_map(|p| existing_canonical(p)));
    protected.sort_by_key(|p| p.components().count());
    protected.dedup();
    for p in &protected {
        if p.is_dir() || p.is_file() {
            args.extend(["--ro-bind".into(), s(p), s(p)]);
        }
    }

    let resolve = |rel: &str| -> Option<PathBuf> {
        if rel.starts_with('/') {
            Some(PathBuf::from(rel))
        } else {
            extras.user_home.as_ref().map(|h| h.join(rel))
        }
    };
    let mut hide: Vec<PathBuf> = Vec::new();
    hide.extend(extras.runtime_dir.iter().cloned());
    hide.extend(extras.hidden_paths());
    hide.extend(BLOCKED_SOCKET_PATHS.iter().filter_map(|r| resolve(r)));
    hide.extend(LINUX_BLOCKED_PATHS.iter().map(PathBuf::from));
    hide.extend(extras.blocked_sockets.iter().cloned());

    // Never hide the helper or the bridge socket: the sandbox could not start.
    let keep = [spec.helper_exe.clone(), spec.bridge_socket.clone()];
    let mut hidden: Vec<PathBuf> = Vec::new();
    for p in hide {
        let Some(c) = existing_canonical(&p) else {
            continue;
        };
        if hidden.contains(&c)
            || masked_dirs.iter().any(|d| c.starts_with(d))
            || keep.iter().any(|k| k.starts_with(&c))
        {
            continue;
        }
        if c.is_dir() {
            args.extend(["--tmpfs".into(), s(&c)]);
            masked_dirs.push(c.clone());
        } else {
            // A file or a socket: /dev/null over it (connect() then fails with ECONNREFUSED).
            args.extend(["--ro-bind".into(), "/dev/null".into(), s(&c)]);
        }
        hidden.push(c);
    }

    args.extend([
        "--".into(),
        s(&spec.helper_exe),
        "__sandbox-init".into(),
        "--bridge".into(),
        s(&spec.bridge_socket),
        "--port".into(),
        spec.proxy_port.to_string(),
        "--".into(),
    ]);
    args.extend_from_slice(argv);
    args
}

/// Generates a production `launchd` plist for running `paroled` as a separate dedicated
/// `_paroled` system user on macOS (`/Library/LaunchDaemons/sh.parole.paroled.plist`),
/// providing hardware/UID privilege separation in addition to Seatbelt MAC.
pub fn generate_launchd_plist(paroled_bin: &Path, parole_home: &Path, proxy_port: u16) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>sh.parole.paroled</string>
    <key>UserName</key>
    <string>_paroled</string>
    <key>GroupName</key>
    <string>_paroled</string>
    <key>ProgramArguments</key>
    <array>
        <string>{bin}</string>
        <string>--home</string>
        <string>{home}</string>
        <string>--port</string>
        <string>{port}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>/var/log/paroled.log</string>
    <key>StandardErrorPath</key>
    <string>/var/log/paroled.err.log</string>
</dict>
</plist>
"#,
        bin = paroled_bin.display(),
        home = parole_home.display(),
        port = proxy_port
    )
}

/// Environment variables injected into sandboxed child processes so Node, Python, Rust,
/// Go, Ruby, Deno, AWS CLI, Git, and curl seamlessly route through `paroled` and trust the CA.
pub fn child_proxy_env(
    proxy_port: u16,
    ca_cert_path: &Path,
    ca_bundle_path: &Path,
) -> Vec<(String, String)> {
    let proxy_url = format!("http://127.0.0.1:{}", proxy_port);
    let cert = ca_cert_path.to_string_lossy().to_string();
    let bundle = ca_bundle_path.to_string_lossy().to_string();

    vec![
        ("HTTP_PROXY".into(), proxy_url.clone()),
        ("HTTPS_PROXY".into(), proxy_url.clone()),
        ("ALL_PROXY".into(), proxy_url.clone()),
        ("http_proxy".into(), proxy_url.clone()),
        ("https_proxy".into(), proxy_url.clone()),
        ("all_proxy".into(), proxy_url),
        ("NO_PROXY".into(), "".into()),
        ("no_proxy".into(), "".into()),
        ("NODE_EXTRA_CA_CERTS".into(), cert.clone()),
        ("DENO_CERT".into(), cert),
        ("SSL_CERT_FILE".into(), bundle.clone()),
        ("CURL_CA_BUNDLE".into(), bundle.clone()),
        ("REQUESTS_CA_BUNDLE".into(), bundle.clone()),
        ("AWS_CA_BUNDLE".into(), bundle.clone()),
        ("GIT_SSL_CAINFO".into(), bundle.clone()),
        ("CARGO_HTTP_CAINFO".into(), bundle),
        // Node's built-in fetch ignores HTTPS_PROXY unless this is set (Node 22.21+/24+);
        // without it, fetch tries a direct socket and the sandbox refuses it.
        ("NODE_USE_ENV_PROXY".into(), "1".into()),
        ("PAROLE_ACTIVE".into(), "1".into()),
    ]
}
