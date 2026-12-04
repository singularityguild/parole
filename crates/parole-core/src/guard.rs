//! Guards the files agents use to escape the sandbox.
//!
//! The 2026 sandbox escapes in Cursor, Codex CLI, Gemini CLI and others all had the same shape:
//! the sandboxed agent writes a file that a tool running *outside* the sandbox later executes
//! (a git hook, `core.fsmonitor` in `.git/config`, a VS Code task, a Claude Code hook in
//! `.claude/settings.json`, a virtualenv `activate` script, `.envrc`, a `package.json` script,
//! a shell rc file). Parole therefore:
//!
//! 1. denies writes to those paths in the sandbox ([`resolve_protected`] feeds
//!    [`crate::sandbox::SandboxExtras::protected_paths`]), plus writes to the directory entries
//!    above them (so `mv .git .git2` and rebuilding it is refused too), and
//! 2. hashes them (and `package.json` `scripts`, virtualenv `.pth` files) before and after every
//!    `parole run` session ([`snapshot`] / [`diff_snapshots`]) and reports any change.

use crate::pqc::sha384_hex;
use crate::policy::SandboxPolicy;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Protected paths relative to the project (the working directory and its git worktree root).
/// Entries starting with `.git/` are resolved against the real git directory (worktrees and
/// `gitdir:` files included). Virtualenv entries apply only to virtualenvs that exist when the
/// session starts, so creating a new one still works.
pub const DEFAULT_PROTECTED_PROJECT_PATHS: &[&str] = &[
    ".git/config",
    ".git/hooks",
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".mcp.json",
    ".cursor/mcp.json",
    ".gemini/settings.json",
    ".codex/config.toml",
    ".vscode",
    ".idea",
    ".envrc",
    ".husky",
    ".venv/bin",
    "venv/bin",
];

/// Protected paths relative to the user's home directory: shell startup files, global git
/// config (aliases, `core.fsmonitor`, `core.hooksPath`) and agents' user-level hook configs.
pub const DEFAULT_PROTECTED_HOME_PATHS: &[&str] = &[
    ".zshrc",
    ".zshenv",
    ".zprofile",
    ".zlogin",
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".profile",
    ".config/fish/config.fish",
    ".gitconfig",
    ".config/git/config",
    ".claude/settings.json",
    ".codex/config.toml",
    ".gemini/settings.json",
    // Autostart and persistence: programs started at the next login, by a timer or by a file
    // association, outside the sandbox.
    "Library/LaunchAgents",
    "Library/LaunchDaemons",
    "Library/Application Support/com.apple.backgroundtaskmanagementagent",
    "Library/Preferences/com.apple.loginitems.plist",
    "Library/Scripts/Folder Action Scripts",
    "Library/Workflows/Applications/Folder Actions",
    ".config/autostart",
    ".config/systemd/user",
    ".local/share/systemd/user",
    ".config/environment.d",
    ".local/share/applications",
    ".xprofile",
    ".xsessionrc",
    ".pam_environment",
];

const VENV_ENTRIES: &[&str] = &[".venv/bin", "venv/bin"];

/// Everything the guard covers for one session.
#[derive(Debug, Clone, Default)]
pub struct ProtectedSet {
    /// Paths (files or directories, existing or not) the agent may not write below.
    pub paths: Vec<PathBuf>,
    /// Directories whose own entry may not change (no rename/delete/create), so a protected
    /// path cannot be swapped by renaming a parent: the project root, its ancestors inside the
    /// home directory, and every directory between a root and a protected path.
    pub anchors: Vec<PathBuf>,
    /// Project roots (working directory, git worktree root).
    pub roots: Vec<PathBuf>,
    /// Extra things hashed but not write-denied: `package.json` files (scripts only) and
    /// virtualenv `site-packages` directories (`*.pth` only).
    pub package_json: Vec<PathBuf>,
    pub pth_dirs: Vec<PathBuf>,
}

fn push_unique(v: &mut Vec<PathBuf>, p: PathBuf) {
    if !v.contains(&p) {
        v.push(p);
    }
}

/// Canonical form when the path exists, otherwise the path as given.
fn canon(p: &Path) -> PathBuf {
    p.canonicalize().unwrap_or_else(|_| p.to_path_buf())
}

/// Walks up from `start` to the nearest directory containing `.git` (directory or file).
pub fn find_git_root(start: &Path) -> Option<PathBuf> {
    let mut cur = Some(start);
    while let Some(d) = cur {
        if fs::symlink_metadata(d.join(".git")).is_ok() {
            return Some(d.to_path_buf());
        }
        cur = d.parent();
    }
    None
}

/// `(git_dir, common_dir)` for a worktree root: `.git` itself, or the target of a `gitdir:` file
/// and its `commondir` (linked worktrees and submodules keep config and hooks there).
pub fn git_dirs(root: &Path) -> Option<(PathBuf, PathBuf)> {
    let dotgit = root.join(".git");
    let meta = fs::symlink_metadata(&dotgit).ok()?;
    let git_dir = if meta.is_dir() {
        dotgit
    } else {
        let raw = fs::read_to_string(&dotgit).ok()?;
        let target = raw.lines().find_map(|l| l.strip_prefix("gitdir:"))?.trim();
        let p = Path::new(target);
        canon(&if p.is_absolute() { p.to_path_buf() } else { root.join(p) })
    };
    let common = match fs::read_to_string(git_dir.join("commondir")) {
        Ok(c) => {
            let p = Path::new(c.trim());
            canon(&if p.is_absolute() { p.to_path_buf() } else { git_dir.join(p) })
        }
        Err(_) => git_dir.clone(),
    };
    Some((git_dir, common))
}

fn is_allowed(entry: &str, resolved: &Path, allow: &[(String, Option<PathBuf>)]) -> bool {
    let e = entry.trim_start_matches("./").trim_end_matches('/');
    allow.iter().any(|(spelling, path)| {
        spelling == e || path.as_deref().map(|p| p == resolved).unwrap_or(false)
    })
}

fn expand(entry: &str, root: Option<&Path>, home: Option<&Path>) -> Option<PathBuf> {
    let e = entry.trim();
    if let Some(rest) = e.strip_prefix("~/") {
        return home.map(|h| h.join(rest));
    }
    let p = Path::new(e);
    if p.is_absolute() {
        return Some(p.to_path_buf());
    }
    root.map(|r| r.join(e.trim_start_matches("./")))
}

fn protect(set: &mut ProtectedSet, p: PathBuf, anchor_from: Option<&Path>) {
    if let Some(base) = anchor_from {
        // Every directory between the base and the protected path, existing or not.
        let mut cur = p.parent();
        while let Some(d) = cur {
            if !d.starts_with(base) {
                break;
            }
            push_unique(&mut set.anchors, d.to_path_buf());
            if d == base {
                break;
            }
            cur = d.parent();
        }
    }
    push_unique(&mut set.paths, p);
}

/// Resolves the protected set for a session started in `cwd`.
pub fn resolve_protected(cwd: &Path, user_home: Option<&Path>, policy: &SandboxPolicy) -> ProtectedSet {
    let cwd = canon(cwd);
    let home = user_home.map(canon);
    let mut set = ProtectedSet::default();
    push_unique(&mut set.roots, cwd.clone());
    if let Some(g) = find_git_root(&cwd) {
        push_unique(&mut set.roots, canon(&g));
    }

    // allow_paths: by spelling ("~/.zshrc", ".vscode") or by resolved path.
    let mut allow: Vec<(String, Option<PathBuf>)> = Vec::new();
    for a in &policy.allow_paths {
        let spelling = a.trim().trim_start_matches("./").trim_end_matches('/').to_string();
        let abs = if a.starts_with("~/") || Path::new(a).is_absolute() {
            expand(a, None, home.as_deref())
        } else {
            None
        };
        allow.push((spelling, abs));
    }

    let roots = set.roots.clone();
    for root in &roots {
        // The root, and its ancestors up to (not including) the home directory.
        if home.as_deref() != Some(root.as_path()) {
            push_unique(&mut set.anchors, root.clone());
        }
        if let Some(h) = &home {
            let mut cur = root.parent();
            while let Some(d) = cur {
                if d == h.as_path() || !d.starts_with(h) {
                    break;
                }
                push_unique(&mut set.anchors, d.to_path_buf());
                cur = d.parent();
            }
        }

        let git = git_dirs(root);
        for entry in DEFAULT_PROTECTED_PROJECT_PATHS {
            if let Some(rest) = entry.strip_prefix(".git/") {
                let Some((git_dir, common)) = &git else { continue };
                let target = common.join(rest);
                if is_allowed(entry, &target, &allow) {
                    continue;
                }
                let anchor_base = if common.starts_with(root) { Some(root.as_path()) } else { None };
                protect(&mut set, target, anchor_base);
                if rest == "config" && git_dir != common {
                    protect(&mut set, git_dir.join("config.worktree"), None);
                }
                // The `.git` entry itself: a `gitdir:` file must not be repointed, and a `.git`
                // directory must not be renamed away.
                let dotgit = root.join(".git");
                if dotgit.is_file() {
                    push_unique(&mut set.paths, dotgit);
                } else {
                    push_unique(&mut set.anchors, dotgit);
                }
                continue;
            }
            let target = root.join(entry);
            if is_allowed(entry, &target, &allow) {
                continue;
            }
            if VENV_ENTRIES.contains(entry) {
                let venv = target.parent().map(Path::to_path_buf).unwrap_or_default();
                if !venv.is_dir() {
                    continue;
                }
                if let Ok(rd) = fs::read_dir(venv.join("lib")) {
                    for e in rd.flatten() {
                        let sp = e.path().join("site-packages");
                        if sp.is_dir() {
                            push_unique(&mut set.pth_dirs, sp);
                        }
                    }
                }
            }
            protect(&mut set, target, Some(root.as_path()));
        }
        let pj = root.join("package.json");
        if pj.is_file() {
            push_unique(&mut set.package_json, pj);
        }
    }

    if let Some(h) = &home {
        for entry in DEFAULT_PROTECTED_HOME_PATHS {
            let target = h.join(entry);
            let spelled = format!("~/{}", entry);
            if is_allowed(&spelled, &target, &allow) {
                continue;
            }
            // Anchors below home only (the home directory itself is never anchored), and only
            // directories that exist: pinning a missing `~/.claude` or `~/.codex` would stop the
            // agent creating its own state directory on first run. (Rename-and-rebuild into a
            // missing directory is still caught by the post-session diff.)
            let mut cur = target.parent();
            while let Some(d) = cur {
                if d == h.as_path() || !d.starts_with(h) {
                    break;
                }
                if d.is_dir() {
                    push_unique(&mut set.anchors, d.to_path_buf());
                }
                cur = d.parent();
            }
            push_unique(&mut set.paths, target);
        }
    }

    for extra in &policy.protect_paths {
        if extra.starts_with("~/") || Path::new(extra.trim()).is_absolute() {
            if let Some(p) = expand(extra, None, home.as_deref()) {
                if !is_allowed(extra, &p, &allow) {
                    push_unique(&mut set.paths, p);
                }
            }
        } else {
            for root in &roots {
                if let Some(p) = expand(extra, Some(root), home.as_deref()) {
                    protect(&mut set, p, Some(root.as_path()));
                }
            }
        }
    }
    // Never pin the home directory itself (or `/`).
    set.anchors
        .retain(|a| Some(a) != home.as_ref() && a.parent().is_some());
    set
}

/// What changed in one watched path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeKind {
    Added,
    Removed,
    Modified,
}

impl ChangeKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ChangeKind::Added => "created",
            ChangeKind::Removed => "deleted",
            ChangeKind::Modified => "modified",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigChange {
    /// File path, or `<path>/package.json#scripts`.
    pub path: String,
    pub kind: ChangeKind,
}

/// Path -> SHA-384 of its contents (or of the `scripts` object for `package.json#scripts`).
pub type Snapshot = BTreeMap<String, String>;

const MAX_SNAPSHOT_FILES: usize = 5000;
const MAX_SNAPSHOT_FILE_BYTES: u64 = 16 * 1024 * 1024;

fn hash_file(p: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(p).ok()?;
    if meta.file_type().is_symlink() {
        // A planted symlink is a change too; hash its target text, not what it points at.
        return fs::read_link(p)
            .ok()
            .map(|t| format!("symlink:{}", sha384_hex(t.to_string_lossy().as_bytes())));
    }
    if meta.len() > MAX_SNAPSHOT_FILE_BYTES {
        return Some(format!("large:{}:{:?}", meta.len(), meta.modified().ok()));
    }
    fs::read(p).ok().map(|b| sha384_hex(&b))
}

fn walk(p: &Path, out: &mut Snapshot, depth: usize) {
    if out.len() >= MAX_SNAPSHOT_FILES {
        return;
    }
    let Ok(meta) = fs::symlink_metadata(p) else { return };
    if meta.is_dir() && depth < 6 {
        if let Ok(rd) = fs::read_dir(p) {
            let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
            entries.sort();
            for e in entries {
                walk(&e, out, depth + 1);
            }
        }
    } else if !meta.is_dir() {
        if let Some(h) = hash_file(p) {
            out.insert(p.to_string_lossy().to_string(), h);
        }
    }
}

/// Hashes everything in `set`. Missing paths are simply absent from the snapshot, so creating
/// one shows up as [`ChangeKind::Added`].
pub fn snapshot(set: &ProtectedSet) -> Snapshot {
    let mut out = Snapshot::new();
    for p in &set.paths {
        walk(p, &mut out, 0);
    }
    for pj in &set.package_json {
        let key = format!("{}#scripts", pj.display());
        if let Ok(raw) = fs::read(pj) {
            let h = match serde_json::from_slice::<serde_json::Value>(&raw) {
                Ok(v) => sha384_hex(
                    serde_json::to_string(v.get("scripts").unwrap_or(&serde_json::Value::Null))
                        .unwrap_or_default()
                        .as_bytes(),
                ),
                Err(_) => format!("unparseable:{}", sha384_hex(&raw)),
            };
            out.insert(key, h);
        }
    }
    for d in &set.pth_dirs {
        if let Ok(rd) = fs::read_dir(d) {
            for e in rd.flatten() {
                let p = e.path();
                if p.extension().map(|x| x == "pth").unwrap_or(false) {
                    if let Some(h) = hash_file(&p) {
                        out.insert(p.to_string_lossy().to_string(), h);
                    }
                }
            }
        }
    }
    out
}

/// Every path whose hash differs between the two snapshots.
pub fn diff_snapshots(before: &Snapshot, after: &Snapshot) -> Vec<ConfigChange> {
    let mut out = Vec::new();
    for (k, v) in before {
        match after.get(k) {
            None => out.push(ConfigChange {
                path: k.clone(),
                kind: ChangeKind::Removed,
            }),
            Some(v2) if v2 != v => out.push(ConfigChange {
                path: k.clone(),
                kind: ChangeKind::Modified,
            }),
            _ => {}
        }
    }
    for k in after.keys() {
        if !before.contains_key(k) {
            out.push(ConfigChange {
                path: k.clone(),
                kind: ChangeKind::Added,
            });
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

/// Human-readable warning for a non-empty diff.
pub fn format_changes(changes: &[ConfigChange]) -> String {
    let mut s = format!(
        "parole: {} sandbox-escape file(s) changed during this session. Tools you run outside \
         the sandbox (git, your editor, your shell, an agent run without parole) may execute \
         them. Review before running anything:\n",
        changes.len()
    );
    for c in changes.iter().take(50) {
        s.push_str(&format!("  {:<8} {}\n", c.kind.as_str(), c.path));
    }
    if changes.len() > 50 {
        s.push_str(&format!("  … and {} more\n", changes.len() - 50));
    }
    s
}
