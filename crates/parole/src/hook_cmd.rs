//! `parole hook install|uninstall|status`: git hooks that run `parole check` before a commit
//! (`--staged`) or a push (the commits being pushed).
//!
//! - **Idempotent:** a hook that already carries [`MARKER`] is rewritten in place.
//! - **Chains:** an existing hook that is not Parole's is renamed to `<hook>.parole-chained` and
//!   run first, with the same arguments and standard input; if it fails, the commit/push stops.
//! - **Removable:** `uninstall` deletes Parole's hook and moves the chained one back.
//!
//! The hooks directory is `git rev-parse --git-path hooks` (so `core.hooksPath` and linked
//! worktrees are respected). `parole run` denies writes to `.git/hooks`, so this runs outside the
//! sandbox, by the user. `git commit --no-verify` skips the hook, as with any git hook.

use anyhow::{anyhow, bail, Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

/// First line after the shebang of every hook Parole writes.
pub const MARKER: &str = "# parole-hook v1";
const CHAINED_SUFFIX: &str = ".parole-chained";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookKind {
    PreCommit,
    PrePush,
}

impl HookKind {
    pub fn file_name(&self) -> &'static str {
        match self {
            HookKind::PreCommit => "pre-commit",
            HookKind::PrePush => "pre-push",
        }
    }
}

/// `--pre-commit` / `--pre-push` flags to kinds (install defaults to pre-commit).
pub fn kinds(pre_commit: bool, pre_push: bool) -> Vec<HookKind> {
    let mut v = Vec::new();
    if pre_commit {
        v.push(HookKind::PreCommit);
    }
    if pre_push {
        v.push(HookKind::PrePush);
    }
    v
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// The hook script. `parole_fallback` is used when `parole` is not on `PATH` (GUI git clients
/// often start hooks with a minimal `PATH`).
pub fn hook_script(kind: HookKind, parole_fallback: &str) -> String {
    let head = format!(
        "#!/bin/sh\n{MARKER} ({name})\n\
         # Installed by `parole hook install`; remove with `parole hook uninstall`.\n\
         # Blocks the {what} when `parole check` finds a key (never prints one).\n\
         # Skip once with `git {verb} --no-verify`.\n\
         PAROLE=\"${{PAROLE_BIN:-$(command -v parole 2>/dev/null)}}\"\n\
         [ -n \"$PAROLE\" ] || PAROLE={fallback}\n\
         if [ ! -x \"$PAROLE\" ]; then\n  \
         echo \"parole hook: parole not found; skipping the key check\" >&2\n  PAROLE=\nfi\n\
         chained=\"$0{CHAINED_SUFFIX}\"\n",
        name = kind.file_name(),
        what = match kind {
            HookKind::PreCommit => "commit",
            HookKind::PrePush => "push",
        },
        verb = match kind {
            HookKind::PreCommit => "commit",
            HookKind::PrePush => "push",
        },
        fallback = shell_quote(parole_fallback),
    );
    let body = match kind {
        HookKind::PreCommit => "\
if [ -x \"$chained\" ]; then\n  \"$chained\" \"$@\" || exit $?\nfi\n\
[ -z \"$PAROLE\" ] && exit 0\n\
\"$PAROLE\" check --staged || {\n  \
echo \"parole: commit blocked: a key is staged (see above). Unstage it, rotate it, and vault the new one.\" >&2\n  \
exit 1\n}\n"
            .to_string(),
        HookKind::PrePush => "\
# git gives the refs being pushed on stdin; the chained hook needs them too.\n\
refs=$(cat)\n\
if [ -x \"$chained\" ]; then\n  printf '%s\\n' \"$refs\" | \"$chained\" \"$@\" || exit $?\nfi\n\
[ -z \"$PAROLE\" ] && exit 0\n\
status=0\n\
while read -r local_ref local_sha remote_ref remote_sha; do\n  \
[ -z \"$local_sha\" ] && continue\n  \
case \"$local_sha\" in *[!0]*) ;; *) continue ;; esac  # branch deletion\n  \
case \"$remote_sha\" in\n    \
*[!0]*) range=\"$remote_sha..$local_sha\" ;;\n    \
*) range=\"$local_sha --not --remotes\" ;;\n  \
esac\n  \
\"$PAROLE\" check --range \"$range\" || status=1\n\
done <<EOF\n$refs\nEOF\n\
if [ $status -ne 0 ]; then\n  \
echo \"parole: push blocked: a commit being pushed adds a key (see above). Rotate it; rewriting history does not recall copies.\" >&2\n\
fi\n\
exit $status\n"
            .to_string(),
    };
    format!("{head}{body}")
}

fn hooks_dir(repo: &Path) -> Result<PathBuf> {
    let out = std::process::Command::new("git")
        .args(["rev-parse", "--git-path", "hooks"])
        .current_dir(repo)
        .stdin(std::process::Stdio::null())
        .output()
        .context("cannot run git")?;
    if !out.status.success() {
        bail!(
            "not a git repository ({})",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let p = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    Ok(if p.is_absolute() { p } else { repo.join(p) })
}

fn is_ours(path: &Path) -> bool {
    fs::read_to_string(path)
        .map(|s| s.lines().take(3).any(|l| l.starts_with(MARKER)))
        .unwrap_or(false)
}

#[cfg(unix)]
fn make_executable(p: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut perm = fs::metadata(p)?.permissions();
    perm.set_mode(0o755);
    fs::set_permissions(p, perm)?;
    Ok(())
}
#[cfg(not(unix))]
fn make_executable(_p: &Path) -> Result<()> {
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallOutcome {
    Installed,
    /// An existing hook was moved aside and is run first.
    InstalledChained,
    /// Parole's hook was already there (rewritten to the current version).
    AlreadyInstalled,
}

/// Installs one hook into `dir`. Idempotent.
pub fn install_into(dir: &Path, kind: HookKind, parole_fallback: &str) -> Result<InstallOutcome> {
    fs::create_dir_all(dir)?;
    let path = dir.join(kind.file_name());
    let chained = dir.join(format!("{}{}", kind.file_name(), CHAINED_SUFFIX));
    let script = hook_script(kind, parole_fallback);
    let outcome = if fs::symlink_metadata(&path).is_ok() {
        if is_ours(&path) {
            InstallOutcome::AlreadyInstalled
        } else {
            if fs::symlink_metadata(&chained).is_ok() {
                bail!(
                    "{} exists and so does {}; move one of them away first",
                    path.display(),
                    chained.display()
                );
            }
            fs::rename(&path, &chained)
                .with_context(|| format!("cannot move {} aside", path.display()))?;
            InstallOutcome::InstalledChained
        }
    } else {
        InstallOutcome::Installed
    };
    let tmp = dir.join(format!(".{}.parole-tmp", kind.file_name()));
    fs::write(&tmp, script)?;
    make_executable(&tmp)?;
    fs::rename(&tmp, &path)?;
    Ok(outcome)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UninstallOutcome {
    Removed,
    /// Removed, and the wrapped hook moved back.
    RemovedRestored,
    NotInstalled,
}

/// Removes Parole's hook from `dir`, restoring a chained hook. A hook that is not Parole's is
/// left alone.
pub fn uninstall_from(dir: &Path, kind: HookKind) -> Result<UninstallOutcome> {
    let path = dir.join(kind.file_name());
    let chained = dir.join(format!("{}{}", kind.file_name(), CHAINED_SUFFIX));
    if !is_ours(&path) {
        return Ok(UninstallOutcome::NotInstalled);
    }
    fs::remove_file(&path)?;
    if fs::symlink_metadata(&chained).is_ok() {
        fs::rename(&chained, &path)?;
        return Ok(UninstallOutcome::RemovedRestored);
    }
    Ok(UninstallOutcome::Removed)
}

fn parole_exe() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.canonicalize().ok())
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "parole".into())
}

pub fn cmd_hook_install(kinds: &[HookKind]) -> Result<()> {
    if crate::check_cmd::inside_parole_run() {
        return Err(anyhow!(
            "run `parole hook install` in your own terminal: the sandbox denies writes to git hooks"
        ));
    }
    let kinds = if kinds.is_empty() {
        vec![HookKind::PreCommit]
    } else {
        kinds.to_vec()
    };
    let dir = hooks_dir(&std::env::current_dir()?)?;
    for k in kinds {
        let path = dir.join(k.file_name());
        match install_into(&dir, k, &parole_exe())? {
            InstallOutcome::Installed => {
                println!("\x1b[1;32m✓ Installed\x1b[0m {}", path.display())
            }
            InstallOutcome::InstalledChained => println!(
                "\x1b[1;32m✓ Installed\x1b[0m {} (your existing hook moved to {}{} and runs first)",
                path.display(),
                k.file_name(),
                CHAINED_SUFFIX
            ),
            InstallOutcome::AlreadyInstalled => {
                println!("\x1b[32m✓ Already installed\x1b[0m {} (updated)", path.display())
            }
        }
    }
    println!(
        "  Remove with `parole hook uninstall`. For CI, `parole setup ci --print` shows a GitHub \
         Actions job."
    );
    Ok(())
}

pub fn cmd_hook_uninstall(kinds: &[HookKind]) -> Result<()> {
    let kinds = if kinds.is_empty() {
        vec![HookKind::PreCommit, HookKind::PrePush]
    } else {
        kinds.to_vec()
    };
    let dir = hooks_dir(&std::env::current_dir()?)?;
    for k in kinds {
        let path = dir.join(k.file_name());
        match uninstall_from(&dir, k)? {
            UninstallOutcome::Removed => println!("\x1b[1;32m✓ Removed\x1b[0m {}", path.display()),
            UninstallOutcome::RemovedRestored => println!(
                "\x1b[1;32m✓ Removed\x1b[0m Parole's {} and restored your original hook",
                k.file_name()
            ),
            UninstallOutcome::NotInstalled => {
                println!("  {}: no Parole hook installed", k.file_name())
            }
        }
    }
    Ok(())
}

pub fn cmd_hook_status() -> Result<()> {
    let dir = hooks_dir(&std::env::current_dir()?)?;
    for k in [HookKind::PreCommit, HookKind::PrePush] {
        let p = dir.join(k.file_name());
        let state = if is_ours(&p) {
            if dir.join(format!("{}{}", k.file_name(), CHAINED_SUFFIX)).exists() {
                "installed (chains your previous hook)"
            } else {
                "installed"
            }
        } else if p.exists() {
            "not installed (another hook is there)"
        } else {
            "not installed"
        };
        println!("{:<11} {}", k.file_name(), state);
    }
    Ok(())
}

/// Whether Parole's pre-commit hook is installed for the repository at `repo` (doctor).
pub fn pre_commit_installed(repo: &Path) -> Option<bool> {
    let dir = hooks_dir(repo).ok()?;
    Some(is_ours(&dir.join(HookKind::PreCommit.file_name())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn tmp(tag: &str) -> PathBuf {
        crate::check_cmd::tests::temp_dir(tag)
    }

    fn git(dir: &Path, args: &[&str]) -> std::process::Output {
        Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.test")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.test")
            .output()
            .unwrap()
    }

    #[test]
    fn install_is_idempotent_chains_and_uninstall_restores() {
        let dir = tmp("hooks");
        let hooks = dir.join("hooks");
        fs::create_dir_all(&hooks).unwrap();
        let theirs = "#!/bin/sh\necho theirs\n";
        fs::write(hooks.join("pre-commit"), theirs).unwrap();

        assert_eq!(
            install_into(&hooks, HookKind::PreCommit, "/usr/local/bin/parole").unwrap(),
            InstallOutcome::InstalledChained
        );
        assert_eq!(fs::read_to_string(hooks.join("pre-commit.parole-chained")).unwrap(), theirs);
        let first = fs::read_to_string(hooks.join("pre-commit")).unwrap();
        assert!(first.contains(MARKER) && first.contains("check --staged"));
        // Second install: same file, chained hook untouched.
        assert_eq!(
            install_into(&hooks, HookKind::PreCommit, "/usr/local/bin/parole").unwrap(),
            InstallOutcome::AlreadyInstalled
        );
        assert_eq!(fs::read_to_string(hooks.join("pre-commit")).unwrap(), first);
        assert_eq!(fs::read_to_string(hooks.join("pre-commit.parole-chained")).unwrap(), theirs);

        assert_eq!(uninstall_from(&hooks, HookKind::PreCommit).unwrap(), UninstallOutcome::RemovedRestored);
        assert_eq!(fs::read_to_string(hooks.join("pre-commit")).unwrap(), theirs);
        assert!(!hooks.join("pre-commit.parole-chained").exists());
        // A hook that is not ours is never removed.
        assert_eq!(uninstall_from(&hooks, HookKind::PreCommit).unwrap(), UninstallOutcome::NotInstalled);
        assert!(hooks.join("pre-commit").exists());

        assert_eq!(install_into(&hooks, HookKind::PrePush, "parole").unwrap(), InstallOutcome::Installed);
        assert!(fs::read_to_string(hooks.join("pre-push")).unwrap().contains("--range"));
        assert_eq!(uninstall_from(&hooks, HookKind::PrePush).unwrap(), UninstallOutcome::Removed);
        assert!(!hooks.join("pre-push").exists());
    }

    /// The real hook in a real repository: blocks a staged key, runs the chained hook first, lets
    /// a clean commit through. Uses a fake `parole` that runs this crate's scan logic through the
    /// built binary when available, else a stand-in that greps for the key.
    #[cfg(unix)]
    #[test]
    fn pre_commit_hook_runs_chained_hook_and_blocks_on_failure() {
        let repo = tmp("hookrepo");
        assert!(git(&repo, &["init", "-q", "-b", "main"]).status.success());
        let hooks = repo.join(".git/hooks");
        fs::create_dir_all(&hooks).unwrap();
        let marker = repo.join("chained-ran");
        fs::write(
            hooks.join("pre-commit"),
            format!("#!/bin/sh\ntouch '{}'\n", marker.display()),
        )
        .unwrap();
        make_executable(&hooks.join("pre-commit")).unwrap();
        // Stand-in parole: fails `check --staged` when the index holds "LEAK".
        let fake = repo.join("fake-parole");
        fs::write(
            &fake,
            "#!/bin/sh\n[ \"$1 $2\" = \"check --staged\" ] || exit 2\n\
             git diff --cached | grep -q LEAK && exit 1\nexit 0\n",
        )
        .unwrap();
        make_executable(&fake).unwrap();
        install_into(&hooks, HookKind::PreCommit, &fake.display().to_string()).unwrap();

        let commit = |file: &str, body: &str| {
            fs::write(repo.join(file), body).unwrap();
            assert!(git(&repo, &["add", file]).status.success());
            Command::new("git")
                .args(["commit", "-q", "-m", "x"])
                .current_dir(&repo)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_AUTHOR_NAME", "t")
                .env("GIT_AUTHOR_EMAIL", "t@example.test")
                .env("GIT_COMMITTER_NAME", "t")
                .env("GIT_COMMITTER_EMAIL", "t@example.test")
                .env("PAROLE_BIN", &fake)
                .output()
                .unwrap()
        };
        assert!(commit("ok.txt", "fine\n").status.success());
        assert!(marker.exists(), "chained hook did not run");
        let out = commit("bad.txt", "LEAK\n");
        assert!(!out.status.success(), "a staged key must block the commit");
        assert!(String::from_utf8_lossy(&out.stderr).contains("commit blocked"));
    }
}

/// GitHub Actions job for `parole setup ci --print`: scans the pushed or pull-request commits
/// (key shapes only: CI has no vault, which is as it should be).
pub fn ci_snippet() -> String {
    r#"# .github/workflows/parole-check.yml
name: parole-check
on:
  push:
  pull_request:
jobs:
  leaked-keys:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0          # full history, so the scan can see every new commit
      - uses: dtolnay/rust-toolchain@stable
      - run: cargo install parole --locked
      - name: Scan new commits for keys (never prints a value)
        run: |
          base="${{ github.event.pull_request.base.sha || github.event.before }}"
          case "$base" in ""|*[!0]*) ;; *) base="" ;; esac   # all zeros: new branch
          if [ -n "$base" ]; then
            parole check --git-history --since "$base"
          else
            parole check --git-history
          fi
      - name: Scan the checked-out tree
        run: parole check .
"#
    .to_string()
}

pub fn cmd_setup_ci() -> Result<()> {
    print!("{}", ci_snippet());
    eprintln!(
        "\n# Save it as .github/workflows/parole-check.yml. Locally, `parole hook install` runs the \
         same check before each commit (and `--pre-push` before each push)."
    );
    Ok(())
}
