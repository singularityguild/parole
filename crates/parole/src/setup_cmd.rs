//! `parole setup <client>`: wire an AI client to Parole.
//!
//! * default: print what to do (nothing is written);
//! * `--mcp`: register `parole mcp-serve` in the client's MCP config (merge, never clobber,
//!   `<file>.parole-bak` backup first, idempotent);
//! * `--shell`: add a marked block to ~/.zshrc / ~/.bashrc so typing the client's name starts it
//!   under `parole run`;
//! * `--remove`: undo `--shell` and/or `--mcp`;
//! * `--print`: show the exact snippets without writing anything.
//!
//! Every path is injectable through [`SetupEnv`] so tests never touch real configs.

use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Client {
    Claude,
    Codex,
    Gemini,
    Opencode,
    Cursor,
    Windsurf,
}

impl Client {
    pub fn parse(s: &str) -> Result<Self> {
        Ok(match s.to_ascii_lowercase().as_str() {
            "claude" | "claude-code" => Client::Claude,
            "codex" => Client::Codex,
            "gemini" | "gemini-cli" => Client::Gemini,
            "opencode" => Client::Opencode,
            "cursor" => Client::Cursor,
            "windsurf" => Client::Windsurf,
            other => bail!(
                "unknown client '{}' (supported: claude, codex, gemini, opencode, cursor, windsurf)",
                other
            ),
        })
    }
    pub fn name(&self) -> &'static str {
        match self {
            Client::Claude => "claude",
            Client::Codex => "codex",
            Client::Gemini => "gemini",
            Client::Opencode => "opencode",
            Client::Cursor => "cursor",
            Client::Windsurf => "windsurf",
        }
    }
    pub fn is_gui_ide(&self) -> bool {
        matches!(self, Client::Cursor | Client::Windsurf)
    }
}

/// Everything setup reads from the environment, so tests can point it at temp dirs.
#[derive(Debug, Clone)]
pub struct SetupEnv {
    pub user_home: PathBuf,
    pub cwd: PathBuf,
    pub parole_exe: PathBuf,
    /// `$SHELL`
    pub shell: Option<String>,
    /// Path to the `claude` CLI if it should be used for `claude mcp add` (None = write .mcp.json).
    pub claude_cli: Option<PathBuf>,
}

impl SetupEnv {
    pub fn detect() -> Result<Self> {
        let exe = std::env::current_exe().context("cannot locate the parole binary")?;
        let exe = exe.canonicalize().unwrap_or(exe);
        Ok(Self {
            user_home: dirs::home_dir().ok_or_else(|| anyhow!("cannot resolve home directory"))?,
            cwd: std::env::current_dir()?,
            parole_exe: exe,
            shell: std::env::var("SHELL").ok(),
            claude_cli: which("claude"),
        })
    }

    pub fn rc_file(&self) -> Option<PathBuf> {
        let sh = self.shell.as_deref().unwrap_or("");
        let base = Path::new(sh).file_name()?.to_str()?;
        match base {
            "zsh" => Some(self.user_home.join(".zshrc")),
            "bash" => Some(self.user_home.join(".bashrc")),
            _ => None,
        }
    }
}

fn which(bin: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|d| d.join(bin))
        .find(|p| p.is_file())
}

/// Where a client's MCP servers are configured.
#[derive(Debug, Clone, PartialEq)]
pub enum McpTarget {
    Json {
        path: PathBuf,
        /// Object key holding servers (`mcpServers`, or `mcp` for opencode).
        key: &'static str,
        entry: Value,
    },
    CodexToml {
        path: PathBuf,
    },
}

pub fn mcp_target(client: Client, env: &SetupEnv) -> McpTarget {
    let exe = env.parole_exe.to_string_lossy().to_string();
    let std_entry = json!({ "command": exe, "args": ["mcp-serve"] });
    match client {
        Client::Claude => McpTarget::Json {
            path: env.cwd.join(".mcp.json"),
            key: "mcpServers",
            entry: json!({ "type": "stdio", "command": exe, "args": ["mcp-serve"] }),
        },
        Client::Cursor => McpTarget::Json {
            path: env.user_home.join(".cursor").join("mcp.json"),
            key: "mcpServers",
            entry: std_entry,
        },
        Client::Windsurf => McpTarget::Json {
            path: env
                .user_home
                .join(".codeium")
                .join("windsurf")
                .join("mcp_config.json"),
            key: "mcpServers",
            entry: std_entry,
        },
        Client::Gemini => McpTarget::Json {
            path: env.user_home.join(".gemini").join("settings.json"),
            key: "mcpServers",
            entry: std_entry,
        },
        Client::Opencode => McpTarget::Json {
            path: env
                .user_home
                .join(".config")
                .join("opencode")
                .join("opencode.json"),
            key: "mcp",
            entry: json!({ "type": "local", "command": [exe, "mcp-serve"], "enabled": true }),
        },
        Client::Codex => McpTarget::CodexToml {
            path: env.user_home.join(".codex").join("config.toml"),
        },
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Unchanged,
    Written,
}

pub fn backup_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".parole-bak");
    PathBuf::from(s)
}

/// Writes `contents` to `path`, first copying any existing file to `<path>.parole-bak`.
pub(crate) fn write_with_backup(path: &Path, contents: &str) -> Result<()> {
    if path.exists() {
        fs::copy(path, backup_path(path))
            .with_context(|| format!("failed to back up {}", path.display()))?;
    } else if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = {
        let mut s = path.as_os_str().to_owned();
        s.push(".parole-tmp");
        PathBuf::from(s)
    };
    fs::write(&tmp, contents)?;
    // Keep the original file's permissions (configs can hold other tools' tokens).
    if let Ok(meta) = fs::metadata(path) {
        let _ = fs::set_permissions(&tmp, meta.permissions());
    }
    fs::rename(&tmp, path).with_context(|| format!("failed to write {}", path.display()))?;
    Ok(())
}

pub(crate) fn read_json_object(path: &Path) -> Result<Value> {
    if !path.exists() {
        return Ok(json!({}));
    }
    let raw = fs::read_to_string(path)?;
    if raw.trim().is_empty() {
        return Ok(json!({}));
    }
    let v: Value = serde_json::from_str(&raw).with_context(|| {
        format!(
            "{} is not valid JSON (comments?); not touching it. Add the entry by hand (`--print` shows it)",
            path.display()
        )
    })?;
    if !v.is_object() {
        bail!("{} is not a JSON object; not touching it", path.display());
    }
    Ok(v)
}

/// Adds (or updates) `<key>.parole = entry`, keeping every other entry.
pub fn merge_json_server(path: &Path, key: &str, entry: &Value) -> Result<Change> {
    let mut root = read_json_object(path)?;
    let obj = root.as_object_mut().unwrap();
    let servers = obj.entry(key.to_string()).or_insert_with(|| json!({}));
    let Some(servers) = servers.as_object_mut() else {
        bail!("{}: `{}` is not an object; not touching it", path.display(), key);
    };
    if servers.get("parole") == Some(entry) {
        return Ok(Change::Unchanged);
    }
    servers.insert("parole".into(), entry.clone());
    write_with_backup(path, &(serde_json::to_string_pretty(&root)? + "\n"))?;
    Ok(Change::Written)
}

pub fn remove_json_server(path: &Path, key: &str) -> Result<Change> {
    if !path.exists() {
        return Ok(Change::Unchanged);
    }
    let mut root = read_json_object(path)?;
    let removed = root
        .get_mut(key)
        .and_then(Value::as_object_mut)
        .and_then(|m| m.remove("parole"))
        .is_some();
    if !removed {
        return Ok(Change::Unchanged);
    }
    write_with_backup(path, &(serde_json::to_string_pretty(&root)? + "\n"))?;
    Ok(Change::Written)
}

/// Adds `[mcp_servers.parole]` to Codex's config.toml, preserving comments and other tables.
pub fn merge_codex_toml(path: &Path, exe: &Path) -> Result<Change> {
    let raw = if path.exists() {
        fs::read_to_string(path)?
    } else {
        String::new()
    };
    let mut doc: toml_edit::DocumentMut = raw
        .parse()
        .with_context(|| format!("{} is not valid TOML; not touching it", path.display()))?;
    let exe_s = exe.to_string_lossy().to_string();
    let servers = doc
        .entry("mcp_servers")
        .or_insert_with(|| {
            let mut t = toml_edit::Table::new();
            t.set_implicit(true);
            toml_edit::Item::Table(t)
        })
        .as_table_mut()
        .ok_or_else(|| anyhow!("{}: mcp_servers is not a table", path.display()))?;
    if let Some(existing) = servers.get("parole").and_then(|i| i.as_table()) {
        let same_cmd = existing.get("command").and_then(|v| v.as_str()) == Some(exe_s.as_str());
        let same_args = existing
            .get("args")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().map(|x| x.as_str()).collect::<Vec<_>>() == vec![Some("mcp-serve")])
            .unwrap_or(false);
        if same_cmd && same_args {
            return Ok(Change::Unchanged);
        }
    }
    let mut t = toml_edit::Table::new();
    t["command"] = toml_edit::value(exe_s);
    let mut args = toml_edit::Array::new();
    args.push("mcp-serve");
    t["args"] = toml_edit::value(args);
    servers.insert("parole", toml_edit::Item::Table(t));
    write_with_backup(path, &doc.to_string())?;
    Ok(Change::Written)
}

pub fn remove_codex_toml(path: &Path) -> Result<Change> {
    if !path.exists() {
        return Ok(Change::Unchanged);
    }
    let mut doc: toml_edit::DocumentMut = fs::read_to_string(path)?
        .parse()
        .with_context(|| format!("{} is not valid TOML; not touching it", path.display()))?;
    let removed = doc
        .get_mut("mcp_servers")
        .and_then(|i| i.as_table_mut())
        .and_then(|t| t.remove("parole"))
        .is_some();
    if !removed {
        return Ok(Change::Unchanged);
    }
    write_with_backup(path, &doc.to_string())?;
    Ok(Change::Written)
}

fn marker_begin(c: Client) -> String {
    format!("# >>> parole setup {} >>>", c.name())
}
fn marker_end(c: Client) -> String {
    format!("# <<< parole setup {} <<<", c.name())
}

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// The marked shell block. Inside `parole run` (PAROLE_ACTIVE=1) it calls the real binary, so a
/// nested shell never tries to start a second sandbox it cannot open the vault from.
pub fn shell_block(c: Client, exe: &Path) -> String {
    let n = c.name();
    format!(
        "{begin}\n\
         # Added by `parole setup {n} --shell`; remove with `parole setup {n} --remove`.\n\
         {n}() {{\n  \
           if [ \"${{PAROLE_ACTIVE:-}}\" = \"1\" ]; then command {n} \"$@\"; \
           else {exe} run -- {n} \"$@\"; fi\n\
         }}\n\
         {end}\n",
        begin = marker_begin(c),
        end = marker_end(c),
        n = n,
        exe = sh_quote(&exe.to_string_lossy()),
    )
}

fn strip_block(content: &str, c: Client) -> Option<String> {
    let begin = marker_begin(c);
    let end = marker_end(c);
    let start = content.find(&begin)?;
    let stop = content[start..].find(&end)? + start + end.len();
    let mut out = String::with_capacity(content.len());
    out.push_str(&content[..start]);
    let rest = &content[stop..];
    out.push_str(rest.strip_prefix('\n').unwrap_or(rest));
    Some(out)
}

pub fn install_shell_block(rc: &Path, c: Client, exe: &Path) -> Result<Change> {
    let existing = if rc.exists() {
        fs::read_to_string(rc)?
    } else {
        String::new()
    };
    let block = shell_block(c, exe);
    if existing.contains(&block) {
        return Ok(Change::Unchanged);
    }
    // Replace an older version of our block in place, or append.
    let base = strip_block(&existing, c).unwrap_or(existing);
    let mut out = base.clone();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    if !out.is_empty() {
        out.push('\n');
    }
    out.push_str(&block);
    write_with_backup(rc, &out)?;
    Ok(Change::Written)
}

pub fn remove_shell_block(rc: &Path, c: Client) -> Result<Change> {
    if !rc.exists() {
        return Ok(Change::Unchanged);
    }
    let existing = fs::read_to_string(rc)?;
    match strip_block(&existing, c) {
        Some(mut out) => {
            // Drop the blank separator line we added.
            if out.ends_with("\n\n") {
                out.pop();
            }
            write_with_backup(rc, &out)?;
            Ok(Change::Written)
        }
        None => Ok(Change::Unchanged),
    }
}

fn gui_app_binary(c: Client) -> String {
    let (mac, linux) = match c {
        Client::Cursor => ("/Applications/Cursor.app/Contents/MacOS/Cursor", "cursor"),
        Client::Windsurf => ("/Applications/Windsurf.app/Contents/MacOS/Windsurf", "windsurf"),
        _ => return c.name().to_string(),
    };
    if cfg!(target_os = "macos") {
        mac.to_string()
    } else {
        which(linux)
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| linux.to_string())
    }
}

fn mcp_snippet(target: &McpTarget, env: &SetupEnv) -> String {
    match target {
        McpTarget::Json { path, key, entry } => format!(
            "{}:\n{}",
            path.display(),
            serde_json::to_string_pretty(&json!({ *key: { "parole": entry } })).unwrap()
        ),
        McpTarget::CodexToml { path } => format!(
            "{}:\n[mcp_servers.parole]\ncommand = {:?}\nargs = [\"mcp-serve\"]\n",
            path.display(),
            env.parole_exe.to_string_lossy()
        ),
    }
}

fn print_guide(c: Client, env: &SetupEnv) {
    let exe = env.parole_exe.display();
    println!("\x1b[1mParole setup for {}\x1b[0m\n", c.name());
    if c.is_gui_ide() {
        println!("Launch the IDE through Parole:\n  \x1b[1;97mparole run --no-sandbox -- {}\x1b[0m\n", gui_app_binary(c));
        println!(
            "Honest scope: a GUI IDE cannot run inside Parole's sandbox, so with --no-sandbox it is \
             protected by the proxy and the fake keys (its terminals and agents see only phantom \
             tokens, and real keys are injected only for pinned hosts), but NOT by the sandbox: \
             the IDE process could still read ~/.parole/vault and your credential files directly. \
             Quit the IDE first; if it is already running, the new launch just focuses the old \
             window and the Parole environment is lost.\n"
        );
    } else {
        println!(
            "Run it under Parole:\n  \x1b[1;97mparole run -- {n}\x1b[0m   (or \x1b[1;97mparole {n}\x1b[0m)\n\n\
             Make plain `{n}` always start under Parole:\n  \x1b[1;97mparole setup {n} --shell\x1b[0m\n",
            n = c.name()
        );
    }
    println!(
        "Let the agent ask Parole about itself (value-free MCP tools: status, secrets list, doctor, check, explain):\n  \
         \x1b[1;97mparole setup {} --mcp\x1b[0m   (preview with --print)",
        c.name()
    );
    if c == Client::Claude {
        println!(
            "\nClaude Code plugin (commands + MCP in one step): inside Claude Code run\n  \
             \x1b[1;97m/plugin marketplace add singularityguild/parole-plugin\x1b[0m"
        );
        println!(
            "\nKeep Claude from reporting \"done\" while an approval waits for you (add to \
             .claude/settings.json):\n  \x1b[1;97m{{\"hooks\": {{\"Stop\": [{{\"hooks\": [{{\"type\": \"command\", \
             \"command\": \"parole approval agent-check --hook stop\"}}]}}]}}}}\x1b[0m\n  \
             Unanswered approvals return HTTP 423 after [approval] wait_secs; Claude carries on and \
             retries, and the hook tells it when you've approved."
        );
        println!(
            "\nClaude Code's own sandbox (sandbox.enabled) works under Parole: its proxy forwards \
             to Parole. Leave its credential mask mode (`sandbox.credentials`, `tlsTerminate`) off: \
             masked requests skip Parole and fail (tested with Claude Code 2.1.337)."
        );
    }
    println!("\nUndo: parole setup {} --remove   (parole binary: {})", c.name(), exe);
}

pub struct SetupArgs {
    pub client: Client,
    pub shell: bool,
    pub mcp: bool,
    pub print: bool,
    pub remove: bool,
    /// Claude Code only: enable its native credential mask mode for Parole's phantoms
    pub native_mask: bool,
}

pub(crate) fn report(change: Change, what: &str, path: &Path) {
    match change {
        Change::Written => println!(
            "\x1b[1;32m✓\x1b[0m {} {} (backup: {})",
            what,
            path.display(),
            backup_path(path).display()
        ),
        Change::Unchanged => println!("\x1b[90m= {} already up to date\x1b[0m", path.display()),
    }
}

fn claude_cli_has_parole(cli: &Path) -> bool {
    std::process::Command::new(cli)
        .args(["mcp", "get", "parole"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub fn run_setup(args: &SetupArgs, env: &SetupEnv) -> Result<()> {
    let c = args.client;
    let (do_shell, do_mcp) = if args.remove && !args.shell && !args.mcp {
        (true, true)
    } else {
        (args.shell, args.mcp)
    };

    if !do_shell && !do_mcp && !args.print {
        print_guide(c, env);
        return Ok(());
    }

    if args.print {
        if do_shell || !do_mcp {
            if c.is_gui_ide() {
                println!("# GUI IDE: no shell function; launch with:\nparole run --no-sandbox -- {}\n", gui_app_binary(c));
            } else {
                println!(
                    "# {}\n{}",
                    env.rc_file()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "your shell rc file".into()),
                    shell_block(c, &env.parole_exe)
                );
            }
        }
        if do_mcp || !do_shell {
            if c == Client::Claude {
                println!(
                    "# with the claude CLI:\nclaude mcp add parole -- {} mcp-serve\n# or project file:",
                    sh_quote(&env.parole_exe.to_string_lossy())
                );
            }
            println!("{}", mcp_snippet(&mcp_target(c, env), env));
        }
        return Ok(());
    }

    if do_shell {
        if c.is_gui_ide() {
            if !args.remove {
                println!(
                    "{} is a GUI app: no shell function is installed. Launch it with:\n  parole run --no-sandbox -- {}",
                    c.name(),
                    gui_app_binary(c)
                );
            }
        } else {
            let rc = env.rc_file().ok_or_else(|| {
                anyhow!(
                    "unsupported shell {:?} (zsh and bash are supported). Add this yourself:\n{}",
                    env.shell,
                    shell_block(c, &env.parole_exe)
                )
            })?;
            if args.remove {
                let ch = remove_shell_block(&rc, c)?;
                report(ch, "removed shell function from", &rc);
            } else {
                let ch = install_shell_block(&rc, c, &env.parole_exe)?;
                report(ch, "added shell function to", &rc);
                if ch == Change::Written {
                    println!("  Open a new terminal (or `source {}`), then `{}` runs under Parole.", rc.display(), c.name());
                }
            }
        }
    }

    if do_mcp {
        if c == Client::Claude {
            if let Some(cli) = &env.claude_cli {
                if args.remove {
                    let st = std::process::Command::new(cli)
                        .args(["mcp", "remove", "parole"])
                        .status()?;
                    if st.success() {
                        println!("\x1b[1;32m✓\x1b[0m removed parole from Claude Code MCP servers");
                    }
                } else if claude_cli_has_parole(cli) {
                    println!("\x1b[90m= Claude Code already has an MCP server named parole (`claude mcp get parole`)\x1b[0m");
                } else {
                    let st = std::process::Command::new(cli)
                        .arg("mcp")
                        .arg("add")
                        .arg("parole")
                        .arg("--")
                        .arg(&env.parole_exe)
                        .arg("mcp-serve")
                        .status()?;
                    if !st.success() {
                        bail!("`claude mcp add` failed; try `parole setup claude --mcp --print`");
                    }
                    println!("\x1b[1;32m✓\x1b[0m registered parole with `claude mcp add`");
                }
                return Ok(());
            }
        }
        match mcp_target(c, env) {
            McpTarget::Json { path, key, entry } => {
                let ch = if args.remove {
                    remove_json_server(&path, key)?
                } else {
                    merge_json_server(&path, key, &entry)?
                };
                report(ch, if args.remove { "removed parole MCP server from" } else { "registered parole MCP server in" }, &path);
            }
            McpTarget::CodexToml { path } => {
                let ch = if args.remove {
                    remove_codex_toml(&path)?
                } else {
                    merge_codex_toml(&path, &env.parole_exe)?
                };
                report(ch, if args.remove { "removed parole MCP server from" } else { "registered parole MCP server in" }, &path);
            }
        }
    }
    Ok(())
}

pub fn cmd_setup(home: &Path, args: SetupArgs) -> Result<()> {
    let env = SetupEnv::detect()?;
    if args.native_mask {
        if args.client != Client::Claude {
            bail!("--native-mask is a Claude Code feature; use `parole setup claude --native-mask`");
        }
        let secrets = crate::claude_mask::load_mask_secrets(home)?;
        crate::claude_mask::run_native_mask(
            &env.user_home,
            &env.cwd,
            &secrets,
            args.print,
            args.remove,
        )?;
        if !args.shell && !args.mcp {
            return Ok(());
        }
    }
    run_setup(&args, &env)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check_cmd::tests::temp_dir;

    fn env(tag: &str) -> SetupEnv {
        let root = temp_dir(tag);
        let home = root.join("home");
        let cwd = root.join("proj");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&cwd).unwrap();
        SetupEnv {
            user_home: home,
            cwd,
            parole_exe: PathBuf::from("/opt/parole/bin/parole"),
            shell: Some("/bin/zsh".into()),
            claude_cli: None,
        }
    }

    fn args(c: Client, shell: bool, mcp: bool, remove: bool) -> SetupArgs {
        SetupArgs {
            client: c,
            shell,
            mcp,
            print: false,
            remove,
            native_mask: false,
        }
    }

    #[test]
    fn json_merge_preserves_entries_backs_up_and_is_idempotent() {
        let e = env("json");
        let p = e.user_home.join(".cursor").join("mcp.json");
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        let original = r#"{"theme":"dark","mcpServers":{"github":{"command":"npx","args":["-y","gh"]}}}"#;
        fs::write(&p, original).unwrap();

        run_setup(&args(Client::Cursor, false, true, false), &e).unwrap();
        let v: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
        assert_eq!(v["theme"], "dark");
        assert_eq!(v["mcpServers"]["github"]["command"], "npx");
        assert_eq!(v["mcpServers"]["parole"]["command"], "/opt/parole/bin/parole");
        assert_eq!(v["mcpServers"]["parole"]["args"][0], "mcp-serve");
        assert_eq!(fs::read_to_string(backup_path(&p)).unwrap(), original);

        let after_first = fs::read_to_string(&p).unwrap();
        fs::remove_file(backup_path(&p)).unwrap();
        assert_eq!(merge_json_server(&p, "mcpServers", &v["mcpServers"]["parole"]).unwrap(), Change::Unchanged);
        run_setup(&args(Client::Cursor, false, true, false), &e).unwrap();
        assert_eq!(fs::read_to_string(&p).unwrap(), after_first);
        assert!(!backup_path(&p).exists(), "an unchanged file is not rewritten or backed up");

        run_setup(&args(Client::Cursor, false, true, true), &e).unwrap();
        let v: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
        assert!(v["mcpServers"].get("parole").is_none());
        assert_eq!(v["mcpServers"]["github"]["command"], "npx");
    }

    #[test]
    fn invalid_json_is_never_clobbered() {
        let e = env("badjson");
        let p = e.user_home.join(".gemini").join("settings.json");
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, "{ // comment\n \"a\": 1 }").unwrap();
        assert!(run_setup(&args(Client::Gemini, false, true, false), &e).is_err());
        assert_eq!(fs::read_to_string(&p).unwrap(), "{ // comment\n \"a\": 1 }");
    }

    #[test]
    fn every_client_target_merges_into_temp_paths() {
        for c in [Client::Claude, Client::Cursor, Client::Windsurf, Client::Gemini, Client::Opencode, Client::Codex] {
            let e = env(c.name());
            run_setup(&args(c, false, true, false), &e).unwrap();
            run_setup(&args(c, false, true, false), &e).unwrap();
            match mcp_target(c, &e) {
                McpTarget::Json { path, key, .. } => {
                    assert!(path.starts_with(&e.user_home) || path.starts_with(&e.cwd));
                    let v: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
                    assert!(v[key]["parole"].is_object(), "{:?}", c);
                }
                McpTarget::CodexToml { path } => {
                    assert!(path.starts_with(&e.user_home));
                    let s = fs::read_to_string(&path).unwrap();
                    assert_eq!(s.matches("[mcp_servers.parole]").count(), 1, "{}", s);
                }
            }
        }
        let e = env("opencode2");
        if let McpTarget::Json { entry, .. } = mcp_target(Client::Opencode, &e) {
            assert_eq!(entry["type"], "local");
            assert_eq!(entry["command"][1], "mcp-serve");
        }
    }

    #[test]
    fn codex_toml_merge_keeps_comments_and_tables() {
        let e = env("codex");
        let p = e.user_home.join(".codex").join("config.toml");
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        let original = "# my settings\nmodel = \"o3\"\n\n[mcp_servers.github]\ncommand = \"npx\"\nargs = [\"-y\", \"gh\"]\n";
        fs::write(&p, original).unwrap();
        assert_eq!(merge_codex_toml(&p, &e.parole_exe).unwrap(), Change::Written);
        let s = fs::read_to_string(&p).unwrap();
        assert!(s.contains("# my settings"));
        assert!(s.contains("model = \"o3\""));
        assert!(s.contains("[mcp_servers.github]"));
        assert!(s.contains("[mcp_servers.parole]"));
        assert!(s.contains("\"/opt/parole/bin/parole\""));
        assert_eq!(fs::read_to_string(backup_path(&p)).unwrap(), original);
        assert_eq!(merge_codex_toml(&p, &e.parole_exe).unwrap(), Change::Unchanged);
        assert_eq!(remove_codex_toml(&p).unwrap(), Change::Written);
        let s = fs::read_to_string(&p).unwrap();
        assert!(!s.contains("parole") && s.contains("[mcp_servers.github]"));
    }

    #[test]
    fn shell_block_is_idempotent_and_removable() {
        let e = env("shell");
        let rc = e.user_home.join(".zshrc");
        let original = "export PATH=$HOME/bin:$PATH\nalias ll='ls -l'\n";
        fs::write(&rc, original).unwrap();
        run_setup(&args(Client::Claude, true, false, false), &e).unwrap();
        let once = fs::read_to_string(&rc).unwrap();
        assert!(once.starts_with(original));
        assert!(once.contains("# >>> parole setup claude >>>"));
        assert!(once.contains("'/opt/parole/bin/parole' run -- claude \"$@\""));
        assert!(once.contains("PAROLE_ACTIVE"));
        run_setup(&args(Client::Claude, true, false, false), &e).unwrap();
        assert_eq!(fs::read_to_string(&rc).unwrap(), once);
        // A second client gets its own block.
        run_setup(&args(Client::Codex, true, false, false), &e).unwrap();
        let two = fs::read_to_string(&rc).unwrap();
        assert!(two.contains("# >>> parole setup codex >>>") && two.contains("# >>> parole setup claude >>>"));
        run_setup(&args(Client::Codex, true, false, true), &e).unwrap();
        assert_eq!(fs::read_to_string(&rc).unwrap(), once);
        run_setup(&args(Client::Claude, true, false, true), &e).unwrap();
        assert_eq!(fs::read_to_string(&rc).unwrap(), original);
    }

    #[test]
    fn shell_block_is_valid_sh() {
        let e = env("shsyntax");
        let block = shell_block(Client::Gemini, &e.parole_exe);
        let st = std::process::Command::new("/bin/sh")
            .arg("-n")
            .arg("-c")
            .arg(&block)
            .status()
            .unwrap();
        assert!(st.success(), "{}", block);
    }
}
