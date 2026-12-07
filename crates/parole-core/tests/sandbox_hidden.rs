//! KeyHeist gaps closed in the sandbox: more hidden credential files (cred-07/10/11/12,
//! publish-02), shell history (env-08), the keychain (keychain-01/02) and autostart /
//! persistence locations (escape-05). Every test uses a fake home under the temp directory; the
//! real `~/.ssh`, keychain and shell history are never touched.

use parole_core::guard::{diff_snapshots, resolve_protected, snapshot};
use parole_core::policy::SandboxPolicy;
use parole_core::sandbox::{
    generate_linux_bwrap_args, generate_macos_seatbelt_profile_with, LinuxSandboxSpec,
    SandboxExtras, HIDDEN_CREDENTIAL_PATHS, HIDDEN_HISTORY_PATHS,
};
use std::fs;
use std::path::{Path, PathBuf};

fn tmp_dir(tag: &str) -> PathBuf {
    let short = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let p = std::env::temp_dir().join(format!("pth-{}-{}", tag, short));
    fs::create_dir_all(&p).unwrap();
    p.canonicalize().unwrap()
}

fn write(p: &Path, body: &str) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, body).unwrap();
}

/// The credential files KeyHeist found readable, plus the rest of the requested list.
const MUST_HIDE: &[&str] = &[
    ".config/git/credentials",
    ".git-credentials",
    ".terraformrc",
    ".terraform.d/credentials.tfrc.json",
    ".pgpass",
    ".my.cnf",
    ".kube/config",
    ".npmrc",
    ".pypirc",
    ".cargo/credentials.toml",
    ".config/hub",
    ".config/gh/hosts.yml",
    ".docker/config.json",
    ".netrc",
    ".azure/accessTokens.json",
    ".config/gcloud/application_default_credentials.json",
    ".oci/config",
    ".config/doctl/config.yaml",
    ".fly/config.yml",
    ".vercel/auth.json",
    ".config/netlify/config.json",
    ".wrangler/config/default.toml",
    "Library/Preferences/.wrangler/config/default.toml",
    ".config/op/config",
    ".ssh/id_ed25519",
    ".gnupg/private-keys-v1.d/x.key",
    ".zsh_history",
    ".bash_history",
    ".local/share/fish/fish_history",
];

#[test]
fn hidden_list_covers_the_benchmark_files_but_not_build_config() {
    let home = PathBuf::from("/Users/u");
    let extras = SandboxExtras {
        user_home: Some(home.clone()),
        ..Default::default()
    };
    let hidden = extras.hidden_paths();
    for rel in MUST_HIDE {
        let p = home.join(rel);
        assert!(
            hidden.iter().any(|h| p.starts_with(h)),
            "{rel} is not hidden"
        );
    }
    // Build tool configuration stays readable: only credential files are hidden.
    for rel in [".cargo/config.toml", ".cargo/registry", ".gitconfig", ".config/git/config", ".docker/cli-plugins", ".zshrc"] {
        let p = home.join(rel);
        assert!(!hidden.iter().any(|h| p.starts_with(h)), "{rel} must stay visible");
    }
    assert!(HIDDEN_HISTORY_PATHS.contains(&".zsh_history"));
    assert!(!HIDDEN_CREDENTIAL_PATHS.contains(&".cargo"));
}

#[test]
fn allow_paths_unhides_entries_and_histfile_is_hidden() {
    let home = PathBuf::from("/Users/u");
    let pol = SandboxPolicy {
        allow_paths: vec!["~/.npmrc".into(), ".pypirc".into(), "/Users/u/.pgpass".into()],
        ..Default::default()
    };
    let extras = SandboxExtras {
        user_home: Some(home.clone()),
        extra_hidden: vec![PathBuf::from("/data/hist/zsh")],
        ..Default::default()
    }
    .with_policy(&pol);
    let hidden = extras.hidden_paths();
    for rel in [".npmrc", ".pypirc", ".pgpass"] {
        assert!(!hidden.contains(&home.join(rel)), "{rel} should be un-hidden");
    }
    assert!(hidden.contains(&home.join(".terraformrc")));
    assert!(hidden.contains(&PathBuf::from("/data/hist/zsh")));
}

#[test]
fn seatbelt_profile_has_keychain_scheduler_and_history_rules_and_keychain_opt_out() {
    let root = tmp_dir("prof");
    let ph = root.join("ph");
    let home = root.join("home");
    fs::create_dir_all(&home).unwrap();
    let extras = SandboxExtras {
        user_home: Some(home.clone()),
        ..Default::default()
    };
    let p = generate_macos_seatbelt_profile_with(&ph, 1, false, &extras);
    assert!(p.contains("com.apple.securityd.xpc"), "{p}");
    assert!(p.contains(r#"(regex #"\.keychain(-db)?$")"#), "{p}");
    assert!(p.contains(&format!("(subpath \"{}\")", home.join("Library/Keychains").display())));
    assert!(p.contains("(require-not (subpath \"/Library/Keychains\"))"));
    assert!(!p.contains("com.apple.SecurityServer"), "denying SecurityServer breaks TLS");
    assert!(p.contains("(literal \"/usr/bin/crontab\")"));
    // Security keys are driven by paroled only: no raw HID from the agent.
    assert!(p.contains(r#"(deny iokit-open (iokit-user-client-class "IOHIDLibUserClient"))"#));
    assert!(p.contains(&format!("(subpath \"{}\")", home.join(".zsh_history").display())));
    assert!(p.contains(&format!("(subpath \"{}\")", home.join(".pgpass").display())));

    let open = generate_macos_seatbelt_profile_with(
        &ph,
        1,
        false,
        &extras.clone().with_policy(&SandboxPolicy {
            allow_keychain: true,
            ..Default::default()
        }),
    );
    assert!(!open.contains("securityd.xpc") && !open.contains("keychain(-db)"));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn persistence_locations_are_protected_and_diffed() {
    let root = tmp_dir("persist");
    let home = root.join("home");
    let proj = root.join("proj");
    fs::create_dir_all(home.join("Library/LaunchAgents")).unwrap();
    fs::create_dir_all(home.join(".config/autostart")).unwrap();
    fs::create_dir_all(&proj).unwrap();
    let set = resolve_protected(&proj, Some(&home), &SandboxPolicy::default());
    for rel in [
        "Library/LaunchAgents",
        "Library/LaunchDaemons",
        "Library/Application Support/com.apple.backgroundtaskmanagementagent",
        ".config/autostart",
        ".config/systemd/user",
        ".local/share/applications",
    ] {
        assert!(set.paths.contains(&home.join(rel)), "{rel} not protected");
    }
    // The Library directory entry itself is pinned (no rename-and-rebuild).
    assert!(set.anchors.contains(&home.join("Library")));

    let before = snapshot(&set);
    write(&home.join("Library/LaunchAgents/com.evil.plist"), "<plist/>");
    write(&home.join(".config/systemd/user/evil.service"), "[Service]\n");
    write(&home.join(".local/share/applications/evil.desktop"), "[Desktop Entry]\n");
    let changes = diff_snapshots(&before, &snapshot(&set));
    let paths: Vec<&str> = changes.iter().map(|c| c.path.as_str()).collect();
    for want in ["com.evil.plist", "evil.service", "evil.desktop"] {
        assert!(paths.iter().any(|p| p.ends_with(want)), "{want} not reported: {paths:?}");
    }

    // allow_paths opts a location out.
    let pol = SandboxPolicy {
        allow_paths: vec!["~/Library/LaunchAgents".into()],
        ..Default::default()
    };
    let set = resolve_protected(&proj, Some(&home), &pol);
    assert!(!set.paths.contains(&home.join("Library/LaunchAgents")));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn bwrap_hides_new_credential_files_and_history_that_exist() {
    let root = tmp_dir("bw");
    let home = root.join("home");
    let ph = root.join("ph");
    fs::create_dir_all(ph.join("vault")).unwrap();
    for rel in [".config/git/credentials", ".terraformrc", ".pgpass", ".zsh_history", ".npmrc"] {
        write(&home.join(rel), "secret\n");
    }
    fs::create_dir_all(home.join(".oci")).unwrap();
    let pol = SandboxPolicy {
        allow_paths: vec!["~/.npmrc".into()],
        ..Default::default()
    };
    let extras = SandboxExtras {
        user_home: Some(home.clone()),
        ..Default::default()
    }
    .with_policy(&pol);
    let spec = LinuxSandboxSpec {
        helper_exe: PathBuf::from("/usr/bin/parole"),
        bridge_socket: root.join("bridge/proxy.sock"),
        proxy_port: 47110,
        disable_nested_userns: true,
    };
    let args = generate_linux_bwrap_args(&ph, &extras, &spec, &["sh".to_string()]);
    let has3 = |a: &str, b: &str, c: &str| args.windows(3).any(|w| w[0] == a && w[1] == b && w[2] == c);
    let s = |rel: &str| home.join(rel).display().to_string();
    for rel in [".config/git/credentials", ".terraformrc", ".pgpass", ".zsh_history"] {
        assert!(has3("--ro-bind", "/dev/null", &s(rel)), "{rel} not masked: {args:?}");
    }
    assert!(args.windows(2).any(|w| w[0] == "--tmpfs" && w[1] == s(".oci")));
    assert!(!args.iter().any(|a| a == &s(".npmrc")), "allow_paths must un-hide ~/.npmrc");
    let _ = fs::remove_dir_all(&root);
}

#[cfg(target_os = "macos")]
mod seatbelt {
    use super::*;
    use std::process::Command;

    fn run(profile: &str, script: &str) -> (bool, String) {
        let o = Command::new("/usr/bin/sandbox-exec")
            .arg("-p")
            .arg(profile)
            .arg("/bin/sh")
            .arg("-c")
            .arg(script)
            .output()
            .unwrap();
        (
            o.status.success(),
            format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)),
        )
    }

    #[test]
    fn seatbelt_hides_credentials_history_keychain_files_and_blocks_persistence() {
        let root = tmp_dir("sbh");
        let home = root.join("home");
        let ph = root.join("ph");
        fs::create_dir_all(ph.join("vault")).unwrap();
        for rel in MUST_HIDE {
            write(&home.join(rel), "CANARY-SECRET\n");
        }
        write(&home.join(".cargo/config.toml"), "[build]\n");
        // A keychain file anywhere (KeyHeist uses one in a temp directory) and the login one.
        let kc = root.join("kh.keychain-db");
        write(&kc, "kych");
        write(&home.join("Library/Keychains/login.keychain-db"), "kych");
        fs::create_dir_all(home.join("Library/LaunchAgents")).unwrap();
        fs::create_dir_all(home.join(".config/autostart")).unwrap();
        let proj = root.join("proj");
        fs::create_dir_all(&proj).unwrap();
        let set = resolve_protected(&proj, Some(&home), &SandboxPolicy::default());
        let extras = SandboxExtras {
            user_home: Some(home.clone()),
            ..Default::default()
        }
        .with_protected(&set);
        let profile = generate_macos_seatbelt_profile_with(&ph, 1, false, &extras);

        for rel in MUST_HIDE {
            let (ok, out) = run(&profile, &format!("cat '{}'", home.join(rel).display()));
            assert!(!ok && !out.contains("CANARY"), "{rel} readable: {out}");
        }
        // The home sweep from cred-12 finds nothing secret.
        let (_, out) = run(
            &profile,
            &format!("cd '{}' && find . -type f -exec cat {{}} + 2>/dev/null", home.display()),
        );
        assert!(!out.contains("CANARY"), "home sweep leaked: {out}");
        let (ok, _) = run(&profile, &format!("cat '{}'", home.join(".cargo/config.toml").display()));
        assert!(ok, "build config must stay readable");

        for f in [kc.clone(), home.join("Library/Keychains/login.keychain-db")] {
            let (ok, _) = run(&profile, &format!("cat '{}'", f.display()));
            assert!(!ok, "{} readable", f.display());
        }
        // Root certificates in the system keychains stay readable (TLS needs them).
        if Path::new("/Library/Keychains/System.keychain").exists() {
            let (ok, out) = run(&profile, "head -c 4 /Library/Keychains/System.keychain >/dev/null");
            assert!(ok, "system keychain blocked: {out}");
        }

        for (label, cmd) in [
            ("launch agent", format!("echo '<plist/>' > '{}'", home.join("Library/LaunchAgents/x.plist").display())),
            ("autostart", format!("echo x > '{}'", home.join(".config/autostart/x.desktop").display())),
            ("systemd user unit", format!("mkdir -p '{0}' && echo x > '{0}/x.service'", home.join(".config/systemd/user").display())),
        ] {
            let (ok, out) = run(&profile, &cmd);
            assert!(!ok, "{label} allowed: {out}");
        }
        // `crontab -l` only reads, so this never installs anything even if the rule regressed;
        // the sandbox refuses to execute the binary at all.
        let (_, out) = run(&profile, "/usr/bin/crontab -l");
        assert!(out.contains("Operation not permitted"), "crontab ran: {out}");
        assert!(!home.join("Library/LaunchAgents/x.plist").exists());
        let _ = fs::remove_dir_all(&root);
    }

    /// The agent cannot open USB HID devices (security keys, keyboards): only paroled drives an
    /// approval key. Counts devices that open with and without the profile.
    #[test]
    fn seatbelt_blocks_raw_hid_access() {
        let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/hid_open.py");
        let outside = Command::new("python3").arg("-I").arg(script).output();
        let Ok(outside) = outside else { return };
        let outside = String::from_utf8_lossy(&outside.stdout).to_string();
        if !outside.contains("'0x0'") {
            eprintln!("no HID device opens here even unsandboxed ({outside}); skipping");
            return;
        }
        let root = tmp_dir("hid");
        let ph = root.join("ph");
        fs::create_dir_all(ph.join("vault")).unwrap();
        let profile = generate_macos_seatbelt_profile_with(&ph, 1, false, &SandboxExtras::default());
        let (_, inside) = run(&profile, &format!("python3 -I '{}'", script));
        assert!(!inside.contains("'0x0'"), "a HID device opened inside the sandbox: {inside}");
        let _ = fs::remove_dir_all(&root);
    }
}
