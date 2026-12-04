//! External secret sources: read a real value from 1Password, Infisical, Doppler, Bitwarden
//! Secrets Manager, HashiCorp Vault, the environment or a shell command, so the source of truth
//! can stay there while the agent still only ever sees a phantom.
//!
//! Rules for every source:
//! - the tool runs with an argv (no shell) except `cmd:`, which is `/bin/sh -c` by definition;
//! - only stdout is used; one trailing newline is trimmed;
//! - the read is capped ([`MAX_VALUE_BYTES`] for one value, [`MAX_IMPORT_BYTES`] for a bulk
//!   export) and times out ([`DEFAULT_TIMEOUT`], `PAROLE_SOURCE_TIMEOUT_SECS` to change);
//! - values are held in [`Zeroizing`] buffers and never printed or put in an error message;
//!   a tool's stderr is shown on failure with any stdout line it repeats redacted.
//!
//! Tools are found through `PATH`, and every lookup goes through a [`CommandRunner`], so tests
//! can put fake `op` / `infisical` / … scripts first on `PATH` or swap the runner entirely.

use anyhow::{anyhow, bail, Context, Result};
use parole_core::vault::{is_likely_secret_var, parse_dotenv_assignment};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub const MAX_VALUE_BYTES: usize = 64 * 1024;
pub const MAX_IMPORT_BYTES: usize = 1024 * 1024;
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_STDERR_SHOWN: usize = 2000;

/// One external command to run.
pub struct CommandSpec {
    pub program: String,
    pub args: Vec<String>,
    pub max_bytes: usize,
}

/// Runs external tools. [`SystemRunner`] is the real one.
pub trait CommandRunner {
    /// Returns the command's stdout, or an error that never contains stdout.
    fn run(&self, spec: &CommandSpec) -> Result<Zeroizing<Vec<u8>>>;
}

pub struct SystemRunner {
    pub timeout: Duration,
}

impl SystemRunner {
    /// Timeout from `PAROLE_SOURCE_TIMEOUT_SECS` (1–300), else 10 s.
    pub fn from_env() -> Self {
        let timeout = std::env::var("PAROLE_SOURCE_TIMEOUT_SECS")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .map(|s| Duration::from_secs(s.clamp(1, 300)))
            .unwrap_or(DEFAULT_TIMEOUT);
        Self { timeout }
    }
}

fn install_hint(program: &str) -> &'static str {
    match program {
        "op" => "install the 1Password CLI: `brew install 1password-cli` (https://developer.1password.com/docs/cli/get-started)",
        "infisical" => "install the Infisical CLI: `brew install infisical/get-cli/infisical` (https://infisical.com/docs/cli/overview)",
        "doppler" => "install the Doppler CLI: `brew install dopplerhq/cli/doppler` (https://docs.doppler.com/docs/install-cli)",
        "bws" => "install the Bitwarden Secrets Manager CLI: `cargo install bws` or a release from https://github.com/bitwarden/sdk-sm/releases",
        "vault" => "install the HashiCorp Vault CLI: `brew tap hashicorp/tap && brew install hashicorp/tap/vault`",
        _ => "check that it is installed and on PATH",
    }
}

/// Kills the child's whole process group (the child is in its own group and not yet reaped, so
/// the group id is still its pid), so a `cmd:` source's subprocesses die with it.
fn kill_tree(child: &mut std::process::Child) {
    #[cfg(unix)]
    unsafe {
        libc::kill(-(child.id() as i32), libc::SIGKILL);
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Reads at most `cap + 1` bytes; the extra byte tells the caller the cap was exceeded.
fn read_capped(mut r: impl Read, cap: usize) -> Zeroizing<Vec<u8>> {
    let mut buf = Zeroizing::new(Vec::new());
    let mut chunk = Zeroizing::new([0u8; 8192]);
    loop {
        match r.read(&mut chunk[..]) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let room = cap + 1 - buf.len();
                buf.extend_from_slice(&chunk[..n.min(room)]);
                if buf.len() > cap {
                    break;
                }
            }
        }
    }
    buf
}

/// Removes from `stderr` any line of `stdout` that it repeats (a tool echoing the value in an
/// error message), and caps its length.
fn sanitize_stderr(stderr: &[u8], stdout: &[u8]) -> String {
    let mut text = String::from_utf8_lossy(stderr).into_owned();
    let out = String::from_utf8_lossy(stdout);
    for line in out.lines() {
        let line = line.trim();
        if line.len() >= 4 {
            text = text.replace(line, "[REDACTED]");
        }
    }
    let text = text.trim();
    if text.chars().count() > MAX_STDERR_SHOWN {
        let cut: String = text.chars().take(MAX_STDERR_SHOWN).collect();
        format!("{}…", cut)
    } else {
        text.to_string()
    }
}

impl CommandRunner for SystemRunner {
    fn run(&self, spec: &CommandSpec) -> Result<Zeroizing<Vec<u8>>> {
        let mut cmd = Command::new(&spec.program);
        cmd.args(&spec.args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => bail!(
                "`{}` not found on PATH: {}",
                spec.program,
                install_hint(&spec.program)
            ),
            Err(e) => return Err(e).with_context(|| format!("failed to start `{}`", spec.program)),
        };

        let cap = spec.max_bytes;
        let stdout = child.stdout.take().expect("piped stdout");
        let stderr = child.stderr.take().expect("piped stderr");
        let (out_tx, out_rx) = mpsc::channel();
        let (err_tx, err_rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = out_tx.send(read_capped(stdout, cap));
        });
        std::thread::spawn(move || {
            let _ = err_tx.send(read_capped(stderr, 16 * 1024));
        });

        let deadline = Instant::now() + self.timeout;
        let timed_out = |program: &str| {
            anyhow!(
                "`{}` did not finish within {}s (set PAROLE_SOURCE_TIMEOUT_SECS to allow longer; is it waiting for a sign-in?)",
                program,
                self.timeout.as_secs()
            )
        };

        // stdout first: it ends when the tool closes it (normally on exit) or hits the cap.
        let out = match out_rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(buf) => buf,
            Err(_) => {
                kill_tree(&mut child);
                return Err(timed_out(&spec.program));
            }
        };
        if out.len() > cap {
            kill_tree(&mut child);
            bail!(
                "`{}` printed more than {} KB; refusing it as a secret value",
                spec.program,
                cap / 1024
            );
        }

        let status = loop {
            match child.try_wait()? {
                Some(st) => break st,
                None if Instant::now() >= deadline => {
                    kill_tree(&mut child);
                    return Err(timed_out(&spec.program));
                }
                None => std::thread::sleep(Duration::from_millis(10)),
            }
        };
        // A background process left by a `cmd:` source may hold stderr open; don't wait on it.
        let err = err_rx
            .recv_timeout(Duration::from_millis(500))
            .unwrap_or_default();

        if !status.success() {
            let msg = sanitize_stderr(&err, &out);
            let code = status
                .code()
                .map(|c| format!("status {}", c))
                .unwrap_or_else(|| "a signal".into());
            if msg.is_empty() {
                bail!("`{}` exited with {}", spec.program, code);
            }
            bail!("`{}` exited with {}: {}", spec.program, code, msg);
        }
        Ok(out)
    }
}

/// Where a secret's real value lives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceRef {
    /// `op://vault/item/field` (1Password; `op read`)
    OnePassword(String),
    /// `infisical:NAME[@env][/path]`
    Infisical {
        name: String,
        env: Option<String>,
        path: Option<String>,
    },
    /// `doppler:NAME[@config]` or `doppler:NAME@project/config`
    Doppler {
        name: String,
        project: Option<String>,
        config: Option<String>,
    },
    /// `bws:<secret-id>` (Bitwarden Secrets Manager)
    Bws(String),
    /// `vault:<path>#<field>` (HashiCorp Vault KV)
    HashiVault { path: String, field: String },
    /// `env:VAR`
    Env(String),
    /// `cmd:<shell command>`
    Cmd(String),
}

fn nonempty(s: &str, what: &str, full: &str) -> Result<String> {
    let s = s.trim();
    if s.is_empty() {
        bail!("missing {} in source '{}'", what, full);
    }
    Ok(s.to_string())
}

/// Rejects values that would be read as a flag by the tool (`--…`), since they go in an argv.
fn not_flag(s: String, full: &str) -> Result<String> {
    if s.starts_with('-') {
        bail!("invalid source '{}': a name may not start with '-'", full);
    }
    Ok(s)
}

impl SourceRef {
    pub fn parse(s: &str) -> Result<Self> {
        let s = s.trim();
        if s.starts_with("op://") {
            let rest = &s["op://".len()..];
            if rest.split('/').filter(|p| !p.is_empty()).count() < 3 {
                bail!("1Password reference must look like op://vault/item/field (got '{}')", s);
            }
            return Ok(SourceRef::OnePassword(s.to_string()));
        }
        let (scheme, rest) = s.split_once(':').ok_or_else(|| {
            anyhow!(
                "unknown source '{}': use op://vault/item/field, infisical:NAME[@env][/path], doppler:NAME, bws:<id>, vault:<path>#<field>, env:VAR or cmd:<command>",
                s
            )
        })?;
        match scheme {
            "infisical" => {
                let (head, path) = match rest.find('/') {
                    Some(i) => (&rest[..i], Some(rest[i..].to_string())),
                    None => (rest, None),
                };
                let (name, env) = match head.split_once('@') {
                    Some((n, e)) => (n, Some(not_flag(nonempty(e, "environment", s)?, s)?)),
                    None => (head, None),
                };
                Ok(SourceRef::Infisical {
                    name: not_flag(nonempty(name, "secret name", s)?, s)?,
                    env,
                    path,
                })
            }
            "doppler" => {
                let (name, project, config) = match rest.split_once('@') {
                    Some((n, pc)) => match pc.split_once('/') {
                        Some((p, c)) => (
                            n,
                            Some(not_flag(nonempty(p, "project", s)?, s)?),
                            Some(not_flag(nonempty(c, "config", s)?, s)?),
                        ),
                        None => (n, None, Some(not_flag(nonempty(pc, "config", s)?, s)?)),
                    },
                    None => (rest, None, None),
                };
                Ok(SourceRef::Doppler {
                    name: not_flag(nonempty(name, "secret name", s)?, s)?,
                    project,
                    config,
                })
            }
            "bws" => Ok(SourceRef::Bws(not_flag(nonempty(rest, "secret id", s)?, s)?)),
            "vault" => {
                let (path, field) = rest
                    .rsplit_once('#')
                    .ok_or_else(|| anyhow!("HashiCorp Vault source must look like vault:<path>#<field> (got '{}')", s))?;
                Ok(SourceRef::HashiVault {
                    path: not_flag(nonempty(path, "path", s)?, s)?,
                    field: nonempty(field, "field", s)?,
                })
            }
            "env" => Ok(SourceRef::Env(nonempty(rest, "variable name", s)?)),
            "cmd" => Ok(SourceRef::Cmd(nonempty(rest, "command", s)?)),
            other => bail!(
                "unknown source type '{}:' (supported: op://, infisical:, doppler:, bws:, vault:, env:, cmd:)",
                other
            ),
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            SourceRef::OnePassword(_) => "1password",
            SourceRef::Infisical { .. } => "infisical",
            SourceRef::Doppler { .. } => "doppler",
            SourceRef::Bws(_) => "bws",
            SourceRef::HashiVault { .. } => "vault",
            SourceRef::Env(_) => "env",
            SourceRef::Cmd(_) => "cmd",
        }
    }

    /// Canonical text form, stored in the vault record.
    pub fn to_ref_string(&self) -> String {
        match self {
            SourceRef::OnePassword(r) => r.clone(),
            SourceRef::Infisical { name, env, path } => format!(
                "infisical:{}{}{}",
                name,
                env.as_ref().map(|e| format!("@{}", e)).unwrap_or_default(),
                path.clone().unwrap_or_default()
            ),
            SourceRef::Doppler {
                name,
                project,
                config,
            } => match (project, config) {
                (Some(p), Some(c)) => format!("doppler:{}@{}/{}", name, p, c),
                (None, Some(c)) => format!("doppler:{}@{}", name, c),
                _ => format!("doppler:{}", name),
            },
            SourceRef::Bws(id) => format!("bws:{}", id),
            SourceRef::HashiVault { path, field } => format!("vault:{}#{}", path, field),
            SourceRef::Env(v) => format!("env:{}", v),
            SourceRef::Cmd(c) => format!("cmd:{}", c),
        }
    }

    fn command(&self) -> Option<CommandSpec> {
        let spec = |program: &str, args: Vec<String>| CommandSpec {
            program: program.to_string(),
            args,
            max_bytes: MAX_VALUE_BYTES,
        };
        Some(match self {
            SourceRef::OnePassword(r) => spec("op", vec!["read".into(), "--no-newline".into(), r.clone()]),
            SourceRef::Infisical { name, env, path } => {
                let mut a = vec!["secrets".into(), "get".into(), name.clone(), "--plain".into()];
                if let Some(e) = env {
                    a.push(format!("--env={}", e));
                }
                if let Some(p) = path {
                    a.push(format!("--path={}", p));
                }
                spec("infisical", a)
            }
            SourceRef::Doppler {
                name,
                project,
                config,
            } => {
                let mut a = vec!["secrets".into(), "get".into(), name.clone(), "--plain".into()];
                if let Some(p) = project {
                    a.push(format!("--project={}", p));
                }
                if let Some(c) = config {
                    a.push(format!("--config={}", c));
                }
                spec("doppler", a)
            }
            SourceRef::Bws(id) => spec(
                "bws",
                vec!["secret".into(), "get".into(), id.clone(), "--output".into(), "json".into()],
            ),
            SourceRef::HashiVault { path, field } => spec(
                "vault",
                vec!["kv".into(), "get".into(), format!("-field={}", field), path.clone()],
            ),
            SourceRef::Cmd(c) => spec("/bin/sh", vec!["-c".into(), c.clone()]),
            SourceRef::Env(_) => return None,
        })
    }

    /// Reads the current real value. Never includes the value in an error.
    pub fn resolve(&self, runner: &dyn CommandRunner) -> Result<Zeroizing<String>> {
        let value = match self {
            SourceRef::Env(var) => {
                let v = std::env::var(var).map_err(|_| {
                    anyhow!("environment variable {} is not set (or not valid UTF-8)", var)
                })?;
                Zeroizing::new(v)
            }
            other => {
                let spec = other.command().expect("non-env source has a command");
                let out = runner.run(&spec)?;
                let text = bytes_to_value(out, &spec.program)?;
                if let SourceRef::Bws(_) = other {
                    let parsed: serde_json::Value = serde_json::from_str(&text)
                        .map_err(|_| anyhow!("`bws secret get` did not print JSON"))?;
                    let v = parsed
                        .get("value")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| anyhow!("`bws secret get` output has no string `value`"))?;
                    Zeroizing::new(v.to_string())
                } else {
                    text
                }
            }
        };
        if value.is_empty() {
            bail!("{} source returned an empty value", self.kind());
        }
        if value.len() > MAX_VALUE_BYTES {
            bail!("{} source returned more than {} KB", self.kind(), MAX_VALUE_BYTES / 1024);
        }
        Ok(value)
    }
}

/// Tool stdout -> UTF-8 value with exactly one trailing newline (`\n` or `\r\n`) removed.
fn bytes_to_value(mut out: Zeroizing<Vec<u8>>, program: &str) -> Result<Zeroizing<String>> {
    if out.ends_with(b"\r\n") {
        let n = out.len() - 2;
        out.truncate(n);
    } else if out.ends_with(b"\n") {
        let n = out.len() - 1;
        out.truncate(n);
    }
    let v = std::str::from_utf8(&out)
        .map_err(|_| anyhow!("`{}` printed bytes that are not valid UTF-8", program))?;
    Ok(Zeroizing::new(v.to_string()))
}

// ---------------------------------------------------------------------------------------------
// Bulk import
// ---------------------------------------------------------------------------------------------

pub struct ImportItem {
    pub name: String,
    pub value: Zeroizing<String>,
    pub source: Option<String>,
}

pub struct ImportOptions {
    pub env: Option<String>,
    pub project: Option<String>,
    pub path: Option<String>,
    pub item: Option<String>,
}

pub struct ImportResult {
    pub items: Vec<ImportItem>,
    /// Names skipped because the value already looks like a Parole phantom.
    pub skipped_phantoms: Vec<String>,
}

/// `Some Label` -> `SOME_LABEL`.
pub fn env_name(label: &str) -> String {
    let mut out = String::new();
    for c in label.trim().chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_uppercase());
        } else if !out.ends_with('_') {
            out.push('_');
        }
    }
    let out = out.trim_matches('_').to_string();
    if out.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        format!("_{}", out)
    } else {
        out
    }
}

fn run_json(runner: &dyn CommandRunner, program: &str, args: Vec<String>) -> Result<serde_json::Value> {
    let spec = CommandSpec {
        program: program.to_string(),
        args,
        max_bytes: MAX_IMPORT_BYTES,
    };
    let out = runner.run(&spec)?;
    // serde_json errors give a line/column, never the input text.
    serde_json::from_slice(&out).map_err(|e| anyhow!("`{}` did not print the expected JSON ({})", program, e))
}

/// Splits `op://vault/item` into (vault, item).
fn parse_op_item(item: &str) -> Result<(String, String)> {
    let rest = item
        .strip_prefix("op://")
        .ok_or_else(|| anyhow!("--item must look like op://vault/item (got '{}')", item))?;
    let parts: Vec<&str> = rest.split('/').filter(|p| !p.is_empty()).collect();
    if parts.len() != 2 {
        bail!("--item must look like op://vault/item (got '{}')", item);
    }
    for p in &parts {
        if p.starts_with('-') {
            bail!("invalid --item '{}'", item);
        }
    }
    Ok((parts[0].to_string(), parts[1].to_string()))
}

/// Fetches every secret from `tool` (names, values and source references).
pub fn fetch_import(tool: &str, opts: &ImportOptions, runner: &dyn CommandRunner) -> Result<Vec<ImportItem>> {
    let mut items = Vec::new();
    let flag = |name: &str, v: &Option<String>| -> Result<Option<String>> {
        match v {
            Some(v) if v.starts_with('-') => bail!("invalid --{} '{}'", name, v),
            Some(v) => Ok(Some(v.clone())),
            None => Ok(None),
        }
    };
    let env = flag("env", &opts.env)?;
    let project = flag("project", &opts.project)?;
    let path = flag("path", &opts.path)?;

    if let Some(dotenv) = tool.strip_prefix("dotenv:") {
        let content = Zeroizing::new(
            std::fs::read_to_string(Path::new(dotenv))
                .with_context(|| format!("failed to read {}", dotenv))?,
        );
        for line in content.lines() {
            if let Some((k, v)) = parse_dotenv_assignment(line) {
                let v = Zeroizing::new(v);
                if is_likely_secret_var(&k, &v) || looks_like_phantom(&v) {
                    items.push(ImportItem {
                        name: k,
                        value: v,
                        source: None,
                    });
                }
            }
        }
        return Ok(items);
    }

    match tool {
        "op" | "1password" => {
            let item = opts.item.as_deref().ok_or_else(|| {
                anyhow!("`parole import --from op` needs --item op://vault/item (every concealed or secret-like field is imported)")
            })?;
            let (vault, item_name) = parse_op_item(item)?;
            let json = run_json(
                runner,
                "op",
                vec![
                    "item".into(),
                    "get".into(),
                    item_name.clone(),
                    format!("--vault={}", vault),
                    "--format=json".into(),
                ],
            )?;
            let fields = json
                .get("fields")
                .and_then(|f| f.as_array())
                .ok_or_else(|| anyhow!("`op item get` output has no `fields` array"))?;
            for f in fields {
                let label = f.get("label").and_then(|v| v.as_str()).unwrap_or_default();
                let Some(value) = f.get("value").and_then(|v| v.as_str()) else {
                    continue;
                };
                let name = env_name(label);
                if name.is_empty() || value.is_empty() {
                    continue;
                }
                let concealed = f.get("type").and_then(|v| v.as_str()) == Some("CONCEALED");
                if !(concealed || is_likely_secret_var(&name, value) || looks_like_phantom(value)) {
                    continue;
                }
                let source = f
                    .get("reference")
                    .and_then(|v| v.as_str())
                    .filter(|r| r.starts_with("op://"))
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("op://{}/{}/{}", vault, item_name, label));
                items.push(ImportItem {
                    name,
                    value: Zeroizing::new(value.to_string()),
                    source: Some(source),
                });
            }
        }
        "infisical" => {
            let mut args = vec!["export".into(), "--format=json".into()];
            if let Some(e) = &env {
                args.push(format!("--env={}", e));
            }
            if let Some(p) = &path {
                args.push(format!("--path={}", p));
            }
            if let Some(p) = &project {
                args.push(format!("--projectId={}", p));
            }
            let json = run_json(runner, "infisical", args)?;
            let arr = json
                .as_array()
                .ok_or_else(|| anyhow!("`infisical export --format=json` did not print a JSON array"))?;
            for s in arr {
                let (Some(key), Some(value)) = (
                    s.get("key").and_then(|v| v.as_str()),
                    s.get("value").and_then(|v| v.as_str()),
                ) else {
                    continue;
                };
                let source = SourceRef::Infisical {
                    name: key.to_string(),
                    env: env.clone(),
                    path: path.clone(),
                };
                items.push(ImportItem {
                    name: key.to_string(),
                    value: Zeroizing::new(value.to_string()),
                    source: Some(source.to_ref_string()),
                });
            }
        }
        "doppler" => {
            let mut args = vec![
                "secrets".into(),
                "download".into(),
                "--no-file".into(),
                "--format=json".into(),
            ];
            if let Some(p) = &project {
                args.push(format!("--project={}", p));
            }
            if let Some(c) = &env {
                args.push(format!("--config={}", c));
            }
            let json = run_json(runner, "doppler", args)?;
            let obj = json
                .as_object()
                .ok_or_else(|| anyhow!("`doppler secrets download` did not print a JSON object"))?;
            for (key, value) in obj {
                // Doppler adds these metadata keys to every download.
                if matches!(key.as_str(), "DOPPLER_PROJECT" | "DOPPLER_CONFIG" | "DOPPLER_ENVIRONMENT") {
                    continue;
                }
                let Some(value) = value.as_str() else { continue };
                let source = SourceRef::Doppler {
                    name: key.clone(),
                    project: if env.is_some() { project.clone() } else { None },
                    config: env.clone(),
                };
                items.push(ImportItem {
                    name: key.clone(),
                    value: Zeroizing::new(value.to_string()),
                    source: Some(source.to_ref_string()),
                });
            }
        }
        "bws" | "bitwarden" => {
            let mut args = vec!["secret".into(), "list".into()];
            if let Some(p) = &project {
                args.push(p.clone());
            }
            args.push("--output".into());
            args.push("json".into());
            let json = run_json(runner, "bws", args)?;
            let arr = json
                .as_array()
                .ok_or_else(|| anyhow!("`bws secret list` did not print a JSON array"))?;
            for s in arr {
                let (Some(key), Some(value), Some(id)) = (
                    s.get("key").and_then(|v| v.as_str()),
                    s.get("value").and_then(|v| v.as_str()),
                    s.get("id").and_then(|v| v.as_str()),
                ) else {
                    continue;
                };
                items.push(ImportItem {
                    name: key.to_string(),
                    value: Zeroizing::new(value.to_string()),
                    source: Some(format!("bws:{}", id)),
                });
            }
        }
        other => bail!(
            "unknown import source '{}' (supported: op, infisical, doppler, bws, dotenv:<path>)",
            other
        ),
    }
    Ok(items)
}

pub fn looks_like_phantom(value: &str) -> bool {
    value.to_ascii_lowercase().contains("parole")
}

/// Applies the prefix, drops empty values and phantoms, and checks names.
pub fn finish_import(items: Vec<ImportItem>, prefix: Option<&str>) -> Result<ImportResult> {
    let mut out = ImportResult {
        items: Vec::new(),
        skipped_phantoms: Vec::new(),
    };
    let mut seen = std::collections::BTreeSet::new();
    for mut it in items {
        if let Some(p) = prefix {
            it.name = format!("{}{}", p, it.name);
        }
        if it.name.is_empty() || !it.name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            bail!("'{}' is not a valid variable name (use --prefix or rename it at the source)", it.name);
        }
        if it.value.is_empty() {
            continue;
        }
        if looks_like_phantom(&it.value) {
            out.skipped_phantoms.push(it.name);
            continue;
        }
        if !seen.insert(it.name.clone()) {
            bail!("two secrets map to the name {}; use --prefix or import them separately", it.name);
        }
        out.items.push(it);
    }
    Ok(out)
}

/// `NAME=host,NAME=host2,OTHER=*.example.com` (repeatable) -> NAME -> [hosts].
pub fn parse_host_map(entries: &[String]) -> Result<BTreeMap<String, Vec<String>>> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for entry in entries {
        for pair in entry.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let (name, host) = pair
                .split_once('=')
                .ok_or_else(|| anyhow!("--host-map entries must be NAME=host (got '{}')", pair))?;
            let (name, host) = (name.trim(), host.trim());
            if name.is_empty() || host.is_empty() {
                bail!("--host-map entries must be NAME=host (got '{}')", pair);
            }
            map.entry(name.to_string()).or_default().push(host.to_string());
        }
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct FakeRunner {
        out: &'static str,
        calls: RefCell<Vec<(String, Vec<String>)>>,
    }
    impl CommandRunner for FakeRunner {
        fn run(&self, spec: &CommandSpec) -> Result<Zeroizing<Vec<u8>>> {
            self.calls
                .borrow_mut()
                .push((spec.program.clone(), spec.args.clone()));
            Ok(Zeroizing::new(self.out.as_bytes().to_vec()))
        }
    }
    fn fake(out: &'static str) -> FakeRunner {
        FakeRunner {
            out,
            calls: RefCell::new(Vec::new()),
        }
    }

    #[test]
    fn parses_and_round_trips_every_source() {
        for s in [
            "op://Private/OpenAI/credential",
            "infisical:STRIPE_KEY",
            "infisical:STRIPE_KEY@prod",
            "infisical:STRIPE_KEY@prod/backend/api",
            "infisical:STRIPE_KEY/backend",
            "doppler:API_KEY",
            "doppler:API_KEY@prd",
            "doppler:API_KEY@web/prd",
            "bws:be8e0ad8-d545-4017-a55a-b02f014d4158",
            "vault:secret/myapp#api_key",
            "env:MY_TOKEN",
            "cmd:security find-generic-password -s x -w",
        ] {
            let r = SourceRef::parse(s).unwrap();
            assert_eq!(r.to_ref_string(), s, "{}", s);
        }
        assert_eq!(
            SourceRef::parse("infisical:K@prod/a/b").unwrap(),
            SourceRef::Infisical {
                name: "K".into(),
                env: Some("prod".into()),
                path: Some("/a/b".into())
            }
        );
        for bad in ["op://onlyvault", "nope", "foo:bar", "vault:no-field", "infisical:--help", "bws:", "env:"] {
            assert!(SourceRef::parse(bad).is_err(), "{}", bad);
        }
    }

    #[test]
    fn builds_argv_without_a_shell() {
        let r = fake("v\n");
        let v = SourceRef::parse("infisical:K@prod/a").unwrap().resolve(&r).unwrap();
        assert_eq!(&*v, "v");
        assert_eq!(
            r.calls.borrow()[0],
            (
                "infisical".to_string(),
                vec!["secrets", "get", "K", "--plain", "--env=prod", "--path=/a"]
                    .into_iter()
                    .map(String::from)
                    .collect()
            )
        );
        let r = fake("x");
        SourceRef::parse("op://V/I/F").unwrap().resolve(&r).unwrap();
        assert_eq!(r.calls.borrow()[0].1, vec!["read", "--no-newline", "op://V/I/F"]);
    }

    #[test]
    fn trims_exactly_one_newline_and_parses_bws_json() {
        let r = fake("value\n\n");
        let v = SourceRef::parse("doppler:K").unwrap().resolve(&r).unwrap();
        assert_eq!(&*v, "value\n");
        let r = fake("{\"id\":\"1\",\"key\":\"K\",\"value\":\"bws-secret\"}\n");
        let v = SourceRef::parse("bws:1").unwrap().resolve(&r).unwrap();
        assert_eq!(&*v, "bws-secret");
        let r = fake("\n");
        assert!(SourceRef::parse("doppler:K").unwrap().resolve(&r).is_err());
    }

    #[test]
    fn import_parsers_and_phantom_skip() {
        let r = fake(r#"{"DOPPLER_PROJECT":"web","STRIPE_KEY":"sk_live_x","OLD":"sk_live_parole_abc"}"#);
        let items = fetch_import(
            "doppler",
            &ImportOptions { env: Some("prd".into()), project: Some("web".into()), path: None, item: None },
            &r,
        )
        .unwrap();
        let res = finish_import(items, Some("APP_")).unwrap();
        assert_eq!(res.items.len(), 1);
        assert_eq!(res.items[0].name, "APP_STRIPE_KEY");
        assert_eq!(res.items[0].source.as_deref(), Some("doppler:STRIPE_KEY@web/prd"));
        assert_eq!(res.skipped_phantoms, vec!["APP_OLD".to_string()]);

        let r = fake(
            r#"{"fields":[{"label":"username","type":"STRING","value":"me"},
                {"label":"api key","type":"CONCEALED","value":"abc","reference":"op://V/I/api key"},
                {"label":"notesPlain","type":"STRING","value":""}]}"#,
        );
        let items = fetch_import(
            "op",
            &ImportOptions { env: None, project: None, path: None, item: Some("op://V/I".into()) },
            &r,
        )
        .unwrap();
        let res = finish_import(items, None).unwrap();
        assert_eq!(res.items.len(), 1);
        assert_eq!(res.items[0].name, "API_KEY");
        assert_eq!(res.items[0].source.as_deref(), Some("op://V/I/api key"));
    }

    #[test]
    fn host_map_and_env_names() {
        let m = parse_host_map(&["A=x.com,B=y.com".into(), "A=z.com".into()]).unwrap();
        assert_eq!(m["A"], vec!["x.com", "z.com"]);
        assert!(parse_host_map(&["nohost".into()]).is_err());
        assert_eq!(env_name("API Key (prod)"), "API_KEY_PROD");
        assert_eq!(env_name("2fa"), "_2FA");
    }

    #[test]
    fn stderr_echo_of_value_is_redacted() {
        let s = sanitize_stderr(b"error: bad token supersecretvalue", b"supersecretvalue\n");
        assert!(!s.contains("supersecretvalue"));
    }
}
