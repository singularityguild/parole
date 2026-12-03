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
/// sandbox hides the common ones.
pub const HIDDEN_CREDENTIAL_PATHS: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".aws",
    ".azure",
    ".config/gcloud",
    ".config/gh",
    ".config/stripe",
    ".config/supabase",
    ".config/vercel",
    ".fly",
    ".railway",
    ".terraform.d",
    ".kube",
    ".docker/config.json",
    ".netrc",
    ".git-credentials",
    ".npmrc",
    ".pypirc",
    ".cargo/credentials",
    ".cargo/credentials.toml",
];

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

/// Everything outside `parole_home` that the profile needs to know about.
#[derive(Debug, Clone, Default)]
pub struct SandboxExtras {
    /// The user's home directory (for credential files and per-user sockets).
    pub user_home: Option<PathBuf>,
    /// Files the agent may read but must not write (e.g. the project's `parole.toml`).
    pub read_only_files: Vec<PathBuf>,
    /// Additional sockets to block (e.g. the live `SSH_AUTH_SOCK`).
    pub blocked_sockets: Vec<PathBuf>,
}

impl SandboxExtras {
    /// Derives extras from the current process: `$HOME`, `./parole.toml` and `$SSH_AUTH_SOCK`.
    pub fn from_environment() -> Self {
        let mut extras = SandboxExtras {
            user_home: dirs::home_dir(),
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
    } else if let (Some(parent), Some(name)) = (p.parent(), p.file_name()) {
        // File may not exist yet: canonicalise the parent instead.
        if let Ok(cp) = parent.canonicalize() {
            let c = cp.join(name).to_string_lossy().to_string();
            if !out.contains(&c) {
                out.push(c);
            }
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
/// 2. No writes to the project's `parole.toml`.
/// 3. No reads of common credential stores outside Parole (`~/.aws`, `~/.config/gh`, `~/.ssh`, …).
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

    let cred_paths: Vec<PathBuf> = HIDDEN_CREDENTIAL_PATHS
        .iter()
        .filter_map(|r| resolve(r))
        .collect();
    let creds = if cred_paths.is_empty() {
        String::new()
    } else {
        format!(
            ";; Credential stores outside Parole\n(deny file-read* file-write*\n{})\n",
            sbpl_filters("subpath", &cred_paths)
        )
    };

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

{read_only}{creds}{socks}
;; 3. Block AppleEvents / osascript automation escape (e.g. telling Terminal.app to run outside sandbox)
(deny appleevent-send)
(deny mach-lookup (global-name "com.apple.coreservices.appleevents"))

;; 4. No direct outbound IP sockets: only paroled's proxy
(deny network-outbound (remote ip "*:*"))
{localhost_rule}
"#
    )
}

fn escape_sbpl(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Builds Bubblewrap (`bwrap`) CLI arguments on Linux to mask `<parole_home>/vault` and
/// `<parole_home>/run` with empty `tmpfs` mounts inside a private mount namespace.
pub fn generate_linux_bwrap_args(parole_home: &Path, argv: &[String]) -> Vec<String> {
    let vault_dir = parole_home.join("vault").to_string_lossy().to_string();
    let run_dir = parole_home.join("run").to_string_lossy().to_string();
    let mut args = vec![
        "--bind".into(),
        "/".into(),
        "/".into(),
        "--dev".into(),
        "/dev".into(),
        "--proc".into(),
        "/proc".into(),
        "--tmpfs".into(),
        vault_dir,
        "--tmpfs".into(),
        run_dir,
        "--die-with-parent".into(),
        "--".into(),
    ];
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
