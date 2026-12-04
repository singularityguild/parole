//! Builds the sandboxed child process for `parole run` and `parole mcp`, so both get the same
//! sandbox and the same environment handling on every OS.

use anyhow::{bail, Result};
use parole_core::sandbox::child_proxy_env;
use parole_core::vault::SecretRecord;
use std::path::Path;
use std::process::Command;

pub struct PreparedChild {
    pub cmd: Command,
    /// Linux: the host side of the proxy bridge. Must outlive the child.
    #[cfg(unix)]
    pub bridge: Option<parole_core::sandbox_linux::ProxyBridge>,
}

#[allow(clippy::too_many_arguments)]
pub fn prepare_child(
    home: &Path,
    proxy_port: u16,
    ca_cert_path: &Path,
    ca_bundle_path: &Path,
    secrets: &[SecretRecord],
    no_sandbox: bool,
    allow_localhost: bool,
    protected: Option<&parole_core::guard::ProtectedSet>,
    sandbox_policy: &parole_core::policy::SandboxPolicy,
    argv: &[String],
) -> Result<PreparedChild> {
    if argv.is_empty() {
        bail!("missing command to run");
    }
    #[cfg(unix)]
    #[allow(unused_mut)]
    let mut bridge = None;

    let mut cmd = if no_sandbox {
        eprintln!(
            "\x1b[1;33mparole: --no-sandbox: running '{}' WITHOUT a sandbox.\x1b[0m It sees only \
             phantom tokens in its environment, but it can read the vault, your credential files \
             and the network directly.",
            argv[0]
        );
        plain(argv)
    } else if cfg!(target_os = "macos") {
        let mut extras =
            parole_core::sandbox::SandboxExtras::from_environment().with_policy(sandbox_policy);
        if let Some(p) = protected {
            extras = extras.with_protected(p);
        }
        let profile = parole_core::sandbox::generate_macos_seatbelt_profile_with(
            home,
            proxy_port,
            allow_localhost,
            &extras,
        );
        let mut c = Command::new("/usr/bin/sandbox-exec");
        c.arg("-p").arg(profile).args(argv);
        c
    } else {
        #[cfg(target_os = "linux")]
        {
            let _ = allow_localhost; // see linux::bwrap_command
            let (c, b) = linux::bwrap_command(home, proxy_port, protected, sandbox_policy, argv)?;
            bridge = Some(b);
            c
        }
        #[cfg(not(target_os = "linux"))]
        bail!(
            "parole has no sandbox for this operating system (macOS and Linux only). \
             Re-run with --no-sandbox to run without one."
        )
    };

    for (k, v) in child_proxy_env(proxy_port, ca_cert_path, ca_bundle_path) {
        cmd.env(k, v);
    }
    // Never let real values reach the agent through the parent environment: a vaulted name is
    // always overwritten with its phantom (even if the user's shell already exports the real
    // key), and Parole's own key overrides are stripped.
    for k in parole_core::sandbox::STRIPPED_CHILD_ENV {
        cmd.env_remove(k);
    }
    for sec in secrets {
        cmd.env(&sec.name, &sec.phantom_token);
    }

    Ok(PreparedChild {
        cmd,
        #[cfg(unix)]
        bridge,
    })
}

fn plain(argv: &[String]) -> Command {
    let mut c = Command::new(&argv[0]);
    c.args(&argv[1..]);
    c
}

#[cfg(target_os = "linux")]
mod linux {
    use anyhow::{anyhow, bail, Context, Result};
    use parole_core::sandbox::{generate_linux_bwrap_args, LinuxSandboxSpec, SandboxExtras};
    use parole_core::sandbox_linux::ProxyBridge;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    fn find_bwrap() -> Option<PathBuf> {
        let fixed = PathBuf::from("/usr/bin/bwrap");
        if fixed.is_file() {
            return Some(fixed);
        }
        std::env::var_os("PATH").and_then(|paths| {
            std::env::split_paths(&paths)
                .map(|d| d.join("bwrap"))
                .find(|p| p.is_file())
        })
    }

    /// Runs `bwrap <flags> -- parole --version` to check that this kernel and bubblewrap can
    /// build the sandbox. Returns bwrap's stderr on failure.
    fn probe(bwrap: &Path, helper: &Path, nested_userns_off: bool) -> Result<(), String> {
        let mut c = Command::new(bwrap);
        c.arg("--unshare-all");
        if nested_userns_off {
            c.args(["--unshare-user", "--disable-userns"]);
        }
        c.args([
            "--die-with-parent",
            "--bind",
            "/",
            "/",
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--",
        ])
        .arg(helper)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
        match c.output() {
            Ok(o) if o.status.success() => Ok(()),
            Ok(o) => Err(String::from_utf8_lossy(&o.stderr).trim().to_string()),
            Err(e) => Err(e.to_string()),
        }
    }

    /// The agent's command wrapped in bubblewrap, plus the proxy bridge it needs. Refuses (never
    /// falls back to running unsandboxed) when bubblewrap is missing or cannot create namespaces.
    ///
    /// `--allow-localhost` has no effect here: the agent's loopback is its own, so it reaches
    /// servers it starts inside the sandbox, never servers on the host (other than the proxy).
    pub fn bwrap_command(
        home: &Path,
        proxy_port: u16,
        protected: Option<&parole_core::guard::ProtectedSet>,
        sandbox_policy: &parole_core::policy::SandboxPolicy,
        argv: &[String],
    ) -> Result<(Command, ProxyBridge)> {
        const HELP: &str =
            "Use `parole run --no-sandbox` to run without a sandbox (not recommended).";
        let bwrap = find_bwrap().ok_or_else(|| {
            anyhow!(
                "parole needs bubblewrap (`bwrap`) to sandbox the agent on Linux. Install it \
                 (apt install bubblewrap / dnf install bubblewrap / pacman -S bubblewrap). {HELP}"
            )
        })?;
        let helper = std::env::current_exe()
            .and_then(|p| p.canonicalize())
            .context("cannot locate the parole binary for the sandbox helper")?;

        let nested_off = match probe(&bwrap, &helper, true) {
            Ok(()) => true,
            Err(first) => match probe(&bwrap, &helper, false) {
                Ok(()) => {
                    eprintln!(
                        "\x1b[33mparole: this bubblewrap cannot disable nested user namespaces \
                         (needs bubblewrap 0.8+); sandboxing without that hardening.\x1b[0m"
                    );
                    false
                }
                Err(second) => bail!(
                    "parole cannot start its Linux sandbox: bubblewrap could not set up its \
                     namespaces.\n  bwrap: {}\nUnprivileged user namespaces may be disabled \
                     (sysctls kernel.unprivileged_userns_clone, user.max_user_namespaces, or \
                     Ubuntu's kernel.apparmor_restrict_unprivileged_userns). Inside Docker, the \
                     container needs `--security-opt seccomp=unconfined --security-opt \
                     systempaths=unconfined` (plus `apparmor=unconfined` where AppArmor is on), \
                     or --privileged. {HELP}",
                    if second.is_empty() { first } else { second }
                ),
            },
        };

        let bridge = ProxyBridge::start(proxy_port).context("cannot create the proxy bridge")?;
        let spec = LinuxSandboxSpec {
            helper_exe: helper,
            bridge_socket: bridge.socket_path().to_path_buf(),
            proxy_port,
            disable_nested_userns: nested_off,
        };
        let mut extras = SandboxExtras::from_environment().with_policy(sandbox_policy);
        if let Some(p) = protected {
            extras = extras.with_protected(p);
        }
        let args = generate_linux_bwrap_args(home, &extras, &spec, argv);
        let mut c = Command::new(bwrap);
        c.args(args);
        Ok((c, bridge))
    }
}
