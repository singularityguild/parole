//! `parole setup claude --native-mask`: turn on Claude Code's own credential masking
//! (`sandbox.credentials`, mode `mask`) for Parole's phantom variables, and report its state in
//! `parole doctor`.
//!
//! Schema: https://code.claude.com/docs/en/sandboxing ("Mask credentials"). Facts this relies on:
//! * mask entries, `network.tlsTerminate` and friends are honoured ONLY from user settings,
//!   managed settings and `--settings`; Claude Code ignores them in a repository's
//!   `.claude/settings.json` / `.claude/settings.local.json`. So we write `~/.claude/settings.json`.
//! * masking needs `sandbox.network.tlsTerminate` (experimental), and every `injectHosts` host
//!   must also be in `sandbox.network.allowedDomains`.
//! * without `injectHosts` the proxy would substitute on EVERY allowed domain, so we never
//!   write a mask entry without it.
//!
//! How the two layers stack (see docs/vs-claude-code.md): run Claude Code under `parole run`.
//! Its environment then holds phantoms, never real keys. Claude's mask mode hides the phantom
//! from sandboxed shell commands behind a per-session sentinel and swaps the phantom back in
//! only toward the secret's pinned hosts; Parole's proxy, upstream, swaps phantom -> real only
//! for those same hosts. A real key is never in Claude Code's process, so MCP servers, hooks
//! and WebFetch (outside Claude's sandbox) see phantoms too.

use crate::setup_cmd::{read_json_object, write_with_backup, Change};
use anyhow::{bail, Result};
use parole_core::vault::{ProviderKind, SecretRecord};
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};

pub const DOCS_URL: &str = "https://code.claude.com/docs/en/sandboxing";

/// What Parole needs to know about a vaulted secret to mask it: never its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaskSecret {
    pub name: String,
    pub hosts: Vec<String>,
    /// AWS keys: Parole already re-signs SigV4 itself, so they are not masked by Claude.
    pub aws: bool,
}

impl MaskSecret {
    pub fn from_record(r: &SecretRecord) -> Self {
        Self {
            name: r.name.clone(),
            hosts: r.allowed_hosts.clone(),
            aws: matches!(r.provider, ProviderKind::AwsAccessKey | ProviderKind::AwsSecretKey)
                || r.paired_key.is_some(),
        }
    }
}

/// The envVars entries Parole will write, plus what it skipped and why.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MaskPlan {
    pub entries: Vec<Value>,
    pub inject_hosts: Vec<String>,
    pub skipped: Vec<(String, String)>,
}

fn valid_env_name(n: &str) -> bool {
    !n.is_empty()
        && !n.starts_with(|c: char| c.is_ascii_digit())
        && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

pub fn plan(secrets: &[MaskSecret]) -> MaskPlan {
    let mut p = MaskPlan::default();
    for s in secrets {
        if !valid_env_name(&s.name) {
            p.skipped.push((s.name.clone(), "not an environment variable name".into()));
            continue;
        }
        if s.aws {
            p.skipped.push((
                s.name.clone(),
                "AWS key: Parole re-signs SigV4 itself; Claude's re-signing would sign with the phantom first".into(),
            ));
            continue;
        }
        let mut hosts: Vec<String> = Vec::new();
        let mut wild = Vec::new();
        for h in &s.hosts {
            let h = h.trim().to_ascii_lowercase();
            if h.is_empty() {
                continue;
            }
            if h.contains('*') {
                wild.push(h);
            } else if !hosts.contains(&h) {
                hosts.push(h);
            }
        }
        if hosts.is_empty() {
            p.skipped.push((
                s.name.clone(),
                if wild.is_empty() {
                    "no pinned hosts".into()
                } else {
                    format!("only wildcard hosts ({}); injectHosts needs exact names", wild.join(", "))
                },
            ));
            continue;
        }
        for h in &hosts {
            if !p.inject_hosts.contains(h) {
                p.inject_hosts.push(h.clone());
            }
        }
        p.entries.push(json!({ "name": s.name, "mode": "mask", "injectHosts": hosts }));
    }
    p
}

/// The settings fragment for `plan`, exactly as merged (useful for `--print`).
pub fn fragment(p: &MaskPlan) -> Value {
    json!({
        "sandbox": {
            "enabled": true,
            "network": {
                "tlsTerminate": {},
                "allowedDomains": p.inject_hosts,
            },
            "credentials": { "envVars": p.entries }
        }
    })
}

fn obj<'a>(parent: &'a mut Map<String, Value>, key: &str, path: &Path) -> Result<&'a mut Map<String, Value>> {
    let v = parent.entry(key.to_string()).or_insert_with(|| json!({}));
    match v.as_object_mut() {
        Some(m) => Ok(m),
        None => bail!("{}: `{}` is not an object; not touching it", path.display(), key),
    }
}

fn arr<'a>(parent: &'a mut Map<String, Value>, key: &str, path: &Path) -> Result<&'a mut Vec<Value>> {
    let v = parent.entry(key.to_string()).or_insert_with(|| json!([]));
    match v.as_array_mut() {
        Some(a) => Ok(a),
        None => bail!("{}: `{}` is not an array; not touching it", path.display(), key),
    }
}

/// Notes for the user about what the merge did beyond adding entries.
#[derive(Debug, Default)]
pub struct MergeNotes {
    pub enabled_sandbox: bool,
    pub kept_deny: Vec<String>,
}

/// Merges the mask settings into `path` (Claude Code user settings): keeps every other key,
/// backs the file up to `<file>.parole-bak` before writing, and writes nothing when the result
/// would be identical (idempotent). Never replaces a `deny` entry the user wrote for the same
/// variable (deny wins in Claude Code anyway).
pub fn merge(path: &Path, p: &MaskPlan) -> Result<(Change, MergeNotes)> {
    let mut root = read_json_object(path)?;
    let before = root.clone();
    let mut notes = MergeNotes::default();
    {
        let top = root.as_object_mut().unwrap();
        let sandbox = obj(top, "sandbox", path)?;
        if sandbox.get("enabled") != Some(&Value::Bool(true)) {
            notes.enabled_sandbox = true;
            sandbox.insert("enabled".into(), Value::Bool(true));
        }
        let network = obj(sandbox, "network", path)?;
        if !network.get("tlsTerminate").map(Value::is_object).unwrap_or(false) {
            network.insert("tlsTerminate".into(), json!({}));
        }
        let domains = arr(network, "allowedDomains", path)?;
        for h in &p.inject_hosts {
            let present = domains
                .iter()
                .any(|d| d.as_str().map(|s| s.eq_ignore_ascii_case(h)).unwrap_or(false));
            if !present {
                domains.push(Value::String(h.clone()));
            }
        }
        let creds = obj(sandbox, "credentials", path)?;
        let env_vars = arr(creds, "envVars", path)?;
        for entry in &p.entries {
            let name = entry["name"].as_str().unwrap_or_default();
            match env_vars.iter().position(|e| e.get("name").and_then(Value::as_str) == Some(name)) {
                Some(i) if env_vars[i].get("mode").and_then(Value::as_str) == Some("deny") => {
                    notes.kept_deny.push(name.to_string());
                }
                Some(i) => env_vars[i] = entry.clone(),
                None => env_vars.push(entry.clone()),
            }
        }
    }
    if root == before {
        return Ok((Change::Unchanged, notes));
    }
    write_with_backup(path, &(serde_json::to_string_pretty(&root)? + "\n"))?;
    Ok((Change::Written, notes))
}

/// Removes the mask entries for Parole's secrets. Leaves `sandbox.enabled`, `tlsTerminate` and
/// `allowedDomains` alone: other settings may rely on them.
pub fn remove(path: &Path, secrets: &[MaskSecret]) -> Result<Change> {
    if !path.exists() {
        return Ok(Change::Unchanged);
    }
    let mut root = read_json_object(path)?;
    let names: Vec<&str> = secrets.iter().map(|s| s.name.as_str()).collect();
    let mut removed = false;
    if let Some(env_vars) = root
        .pointer_mut("/sandbox/credentials/envVars")
        .and_then(Value::as_array_mut)
    {
        let n = env_vars.len();
        env_vars.retain(|e| {
            !(e.get("mode").and_then(Value::as_str) == Some("mask")
                && e.get("name").and_then(Value::as_str).map(|x| names.contains(&x)).unwrap_or(false))
        });
        removed = env_vars.len() != n;
    }
    if !removed {
        return Ok(Change::Unchanged);
    }
    write_with_backup(path, &(serde_json::to_string_pretty(&root)? + "\n"))?;
    Ok(Change::Written)
}

pub fn user_settings_path(user_home: &Path) -> PathBuf {
    user_home.join(".claude").join("settings.json")
}

/// Loads names, hosts and providers of vaulted secrets (values are dropped and zeroized).
pub fn load_mask_secrets(home: &Path) -> Result<Vec<MaskSecret>> {
    if !home.join("vault").join("vault.enc").exists() {
        bail!("no Parole vault at {} yet: run `parole init` first", home.display());
    }
    let vault = parole_core::vault::VaultStore::open(home)?;
    let secrets = vault.list_secrets()?;
    Ok(secrets.iter().map(MaskSecret::from_record).collect())
}

pub fn run_native_mask(
    user_home: &Path,
    cwd: &Path,
    secrets: &[MaskSecret],
    print: bool,
    remove_it: bool,
) -> Result<()> {
    let path = user_settings_path(user_home);
    let p = plan(secrets);
    if print {
        println!("# {} (user settings: Claude Code ignores mask entries in a project's .claude/settings.json)", path.display());
        println!("{}", serde_json::to_string_pretty(&fragment(&p))?);
        print_skipped(&p);
        return Ok(());
    }
    if remove_it {
        let ch = remove(&path, secrets)?;
        crate::setup_cmd::report(ch, "removed Parole's mask entries from", &path);
        return Ok(());
    }
    if p.entries.is_empty() {
        print_skipped(&p);
        bail!("no vaulted secret can be masked (see above); nothing written");
    }
    eprintln!(
        "\x1b[1;33mWarning:\x1b[0m under `parole run`, Claude Code's mask mode sends masked requests \
         straight to the API instead of through Parole (its TLS-terminating proxy ignores the \
         upstream proxy; tested with Claude Code 2.1.337), so those requests fail. Use this only \
         for Claude Code sessions started outside `parole run`. Undo: parole setup claude --native-mask --remove"
    );
    let (ch, notes) = merge(&path, &p)?;
    crate::setup_cmd::report(ch, "enabled Claude Code mask mode in", &path);
    let names: Vec<&str> = p.entries.iter().filter_map(|e| e["name"].as_str()).collect();
    println!("  masked: {}", names.join(", "));
    println!("  injectHosts / allowedDomains: {}", p.inject_hosts.join(", "));
    if notes.enabled_sandbox {
        println!("  sandbox.enabled set to true (mask mode needs Claude Code's sandbox)");
    }
    for n in &notes.kept_deny {
        println!("  kept your `deny` entry for {} (deny wins over mask)", n);
    }
    print_skipped(&p);
    for f in project_settings_with_mask(cwd) {
        println!(
            "\x1b[33m!\x1b[0m {} has mask entries; Claude Code ignores those in project settings",
            f.display()
        );
    }
    println!(
        "\nStart Claude Code under Parole so its environment holds phantoms, not real keys:\n  \
         parole run -- claude\n\
         Check Claude Code accepted it: `claude doctor` must not print `TLS termination is unavailable`.\n\
         Docs: {}",
        DOCS_URL
    );
    Ok(())
}

fn print_skipped(p: &MaskPlan) {
    for (n, why) in &p.skipped {
        println!("  not masked: {} ({}); sandboxed commands still see only its phantom", n, why);
    }
}

// ── doctor ─────────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct MaskStatus {
    pub settings_path: PathBuf,
    pub sandbox_enabled: bool,
    pub tls_terminate: bool,
    /// Variable names (and file paths) with `mode: "mask"` in user settings
    pub masked: Vec<String>,
    /// Project settings files that contain mask entries (ignored by Claude Code)
    pub ignored_project_files: Vec<PathBuf>,
}

impl MaskStatus {
    /// Mask mode works only with the sandbox on, TLS termination set and at least one entry.
    pub fn is_on(&self) -> bool {
        self.sandbox_enabled && self.tls_terminate && !self.masked.is_empty()
    }
}

fn mask_names(settings: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for (key, field) in [("envVars", "name"), ("files", "path")] {
        if let Some(a) = settings
            .pointer(&format!("/sandbox/credentials/{}", key))
            .and_then(Value::as_array)
        {
            for e in a {
                if e.get("mode").and_then(Value::as_str) == Some("mask") {
                    if let Some(n) = e.get(field).and_then(Value::as_str) {
                        out.push(n.to_string());
                    }
                }
            }
        }
    }
    out
}

fn project_settings_with_mask(cwd: &Path) -> Vec<PathBuf> {
    ["settings.json", "settings.local.json"]
        .iter()
        .map(|f| cwd.join(".claude").join(f))
        .filter(|p| {
            read_json_object(p)
                .map(|v| !mask_names(&v).is_empty())
                .unwrap_or(false)
        })
        .collect()
}

pub fn mask_status(user_home: &Path, cwd: &Path) -> MaskStatus {
    let path = user_settings_path(user_home);
    let v = read_json_object(&path).unwrap_or_else(|_| json!({}));
    MaskStatus {
        sandbox_enabled: v.pointer("/sandbox/enabled") == Some(&Value::Bool(true)),
        tls_terminate: v
            .pointer("/sandbox/network/tlsTerminate")
            .map(Value::is_object)
            .unwrap_or(false),
        masked: mask_names(&v),
        ignored_project_files: project_settings_with_mask(cwd),
        settings_path: path,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check_cmd::tests::temp_dir;
    use crate::setup_cmd::backup_path;
    use std::fs;

    fn secrets() -> Vec<MaskSecret> {
        vec![
            MaskSecret { name: "OPENAI_API_KEY".into(), hosts: vec!["api.openai.com".into()], aws: false },
            MaskSecret {
                name: "GITHUB_TOKEN".into(),
                hosts: vec!["api.github.com".into(), "*.githubusercontent.com".into(), "API.GITHUB.COM".into()],
                aws: false,
            },
            MaskSecret { name: "AWS_SECRET_ACCESS_KEY".into(), hosts: vec!["sts.amazonaws.com".into()], aws: true },
            MaskSecret { name: "WILD".into(), hosts: vec!["*.example.com".into()], aws: false },
        ]
    }

    #[test]
    fn plan_uses_exact_pinned_hosts_and_skips_aws_and_wildcard_only() {
        let p = plan(&secrets());
        assert_eq!(
            fragment(&p),
            json!({
                "sandbox": {
                    "enabled": true,
                    "network": {
                        "tlsTerminate": {},
                        "allowedDomains": ["api.openai.com", "api.github.com"]
                    },
                    "credentials": { "envVars": [
                        { "name": "OPENAI_API_KEY", "mode": "mask", "injectHosts": ["api.openai.com"] },
                        { "name": "GITHUB_TOKEN", "mode": "mask", "injectHosts": ["api.github.com"] }
                    ]}
                }
            })
        );
        let skipped: Vec<&str> = p.skipped.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(skipped, ["AWS_SECRET_ACCESS_KEY", "WILD"]);
        // Every mask entry carries injectHosts (never "inject on every allowed domain").
        assert!(p.entries.iter().all(|e| e["injectHosts"].as_array().map(|a| !a.is_empty()).unwrap()));
    }

    #[test]
    fn merge_keeps_user_settings_backs_up_is_idempotent_and_respects_deny() {
        let home = temp_dir("mask");
        let path = user_settings_path(&home);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let original = json!({
            "model": "opus",
            "permissions": { "allow": ["Bash(ls:*)"] },
            "sandbox": {
                "enabled": false,
                "network": { "allowedDomains": ["registry.npmjs.org", "API.OPENAI.COM"] },
                "credentials": { "envVars": [
                    { "name": "GITHUB_TOKEN", "mode": "deny" },
                    { "name": "NPM_TOKEN", "mode": "mask" }
                ]}
            }
        });
        fs::write(&path, serde_json::to_string_pretty(&original).unwrap()).unwrap();

        let p = plan(&secrets());
        let (ch, notes) = merge(&path, &p).unwrap();
        assert_eq!(ch, Change::Written);
        assert!(notes.enabled_sandbox);
        assert_eq!(notes.kept_deny, ["GITHUB_TOKEN"]);
        assert_eq!(
            fs::read_to_string(backup_path(&path)).unwrap(),
            serde_json::to_string_pretty(&original).unwrap()
        );
        let v: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(v["model"], "opus");
        assert_eq!(v["permissions"]["allow"][0], "Bash(ls:*)");
        assert_eq!(v["sandbox"]["enabled"], true);
        assert_eq!(v["sandbox"]["network"]["tlsTerminate"], json!({}));
        assert_eq!(
            v["sandbox"]["network"]["allowedDomains"],
            json!(["registry.npmjs.org", "API.OPENAI.COM", "api.github.com"])
        );
        assert_eq!(
            v["sandbox"]["credentials"]["envVars"],
            json!([
                { "name": "GITHUB_TOKEN", "mode": "deny" },
                { "name": "NPM_TOKEN", "mode": "mask" },
                { "name": "OPENAI_API_KEY", "mode": "mask", "injectHosts": ["api.openai.com"] }
            ])
        );

        // Second run: nothing changes, nothing is rewritten.
        let written = fs::read_to_string(&path).unwrap();
        let (ch, _) = merge(&path, &p).unwrap();
        assert_eq!(ch, Change::Unchanged);
        assert_eq!(fs::read_to_string(&path).unwrap(), written);

        let st = mask_status(&home, &home);
        assert!(st.is_on());
        assert_eq!(st.masked, ["NPM_TOKEN", "OPENAI_API_KEY"]);

        // Remove drops only Parole's mask entries.
        assert_eq!(remove(&path, &secrets()).unwrap(), Change::Written);
        let v: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            v["sandbox"]["credentials"]["envVars"],
            json!([{ "name": "GITHUB_TOKEN", "mode": "deny" }, { "name": "NPM_TOKEN", "mode": "mask" }])
        );
        assert_eq!(remove(&path, &secrets()).unwrap(), Change::Unchanged);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn invalid_settings_are_never_clobbered() {
        let home = temp_dir("maskbad");
        let path = user_settings_path(&home);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, "{ // comment\n}").unwrap();
        assert!(merge(&path, &plan(&secrets())).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "{ // comment\n}");
        fs::write(&path, r#"{"sandbox": {"credentials": {"envVars": {}}}}"#).unwrap();
        assert!(merge(&path, &plan(&secrets())).is_err());
        assert!(!backup_path(&path).exists());
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn status_off_partial_and_project_entries_ignored() {
        let home = temp_dir("maskst");
        let cwd = temp_dir("maskcwd");
        let st = mask_status(&home, &cwd);
        assert!(!st.is_on() && st.masked.is_empty());

        // Mask entries without tlsTerminate: not on.
        let path = user_settings_path(&home);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, r#"{"sandbox":{"enabled":true,"credentials":{"envVars":[{"name":"X","mode":"mask","injectHosts":["a.b"]}]}}}"#).unwrap();
        let st = mask_status(&home, &cwd);
        assert!(!st.tls_terminate && !st.is_on());
        assert_eq!(st.masked, ["X"]);

        fs::create_dir_all(cwd.join(".claude")).unwrap();
        fs::write(
            cwd.join(".claude/settings.json"),
            r#"{"sandbox":{"credentials":{"files":[{"path":"~/.config/gh/hosts.yml","mode":"mask"}]}}}"#,
        )
        .unwrap();
        let st = mask_status(&home, &cwd);
        assert_eq!(st.ignored_project_files, [cwd.join(".claude/settings.json")]);
        let _ = fs::remove_dir_all(&home);
        let _ = fs::remove_dir_all(&cwd);
    }
}
