//! `parole check`: find leaked secrets in files and AI agent transcripts without ever printing
//! them.
//!
//! Two detectors run over every line:
//! 1. Vaulted values: when the vault can be opened (outside `parole run`), every real value is
//!    searched for in each encoding the proxy's exfiltration detector knows
//!    (`generate_evasion_signatures`: raw, hex, percent-encoded, base64/base64url at all three
//!    alignments). A hit names the secret, never the value.
//! 2. Key shapes: provider key formats (Anthropic, OpenAI, GitHub, AWS, Stripe, Slack, Google,
//!    PEM private keys) and high-entropy `*_KEY` / `*_TOKEN` / `*_SECRET` assignments. Anything
//!    containing "parole" is a phantom and is ignored.
//!
//! Output is value-free: file, line, secret name or key shape, encoding, and a preview made of a
//! public provider prefix (at most 6 characters, e.g. `sk-ant`) plus the length.

use anyhow::Result;
use parole_core::signer::generate_evasion_signatures;
use parole_core::vault::{SecretRecord, VaultStore};
use regex::Regex;
use serde::Serialize;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Files larger than this are skipped (and counted) rather than read.
pub const MAX_FILE_BYTES: u64 = 50 * 1024 * 1024;
/// Directories never descended into during a recursive scan.
const SKIP_DIRS: &[&str] = &[".git", "target", "node_modules"];
/// Vaulted values shorter than this are not searched for: they would match ordinary text.
const MIN_VAULT_VALUE_LEN: usize = 8;
/// Public key prefixes that may be shown in a preview (truncated to 6 characters).
const PUBLIC_PREFIXES: &[&str] = &[
    "sk-ant-", "sk-proj-", "sk-svcacct-", "sk-admin-", "github_pat_", "sk_live_", "rk_live_",
    "sk_test_", "rk_test_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "AKIA", "ASIA", "xoxb-",
    "xoxp-", "xoxa-", "xoxr-", "AIza", "lin_api_", "-----BEGIN", "sk-",
];
const PREVIEW_PREFIX_MAX: usize = 6;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    /// A value that is stored in the Parole vault (the real key) appeared in the file.
    VaultedSecret,
    /// Something shaped like a provider key appeared in the file.
    KeyShape,
    /// Tripwire: the phantom of a vaulted secret appeared outside a `.env` file (explicit path
    /// scans only, never agent transcripts). Phantoms are worthless, but one turning up in a
    /// commit, a paste or a download means the file that held it leaked.
    Phantom,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub file: String,
    pub line: usize,
    pub kind: FindingKind,
    /// Vault secret name (vaulted hits) or the variable name (generic assignments).
    pub name: Option<String>,
    /// Provider / credential shape, e.g. `anthropic_api_key`.
    pub shape: String,
    /// How the value was written: `raw`, `hex_lower`, `base64_aligned`, ...
    pub encoding: String,
    /// Value-free preview: public prefix (max 6 chars) and length, e.g. `sk-ant…(108 chars)`.
    pub preview: String,
}

#[derive(Debug, Default, Serialize)]
pub struct ScanReport {
    pub files_scanned: usize,
    pub files_skipped_too_large: usize,
    pub roots: Vec<String>,
    pub missing_roots: Vec<String>,
    /// Whether vaulted values were searched for (false inside the sandbox or with no vault).
    pub vault_values_checked: bool,
    pub vault_note: String,
    pub findings: Vec<Finding>,
    pub read_errors: usize,
}

impl ScanReport {
    pub fn vaulted_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.kind == FindingKind::VaultedSecret)
            .count()
    }
    pub fn shape_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.kind == FindingKind::KeyShape)
            .count()
    }
    pub fn phantom_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.kind == FindingKind::Phantom)
            .count()
    }
    pub fn files_with_findings(&self) -> usize {
        let mut files: Vec<&str> = self.findings.iter().map(|f| f.file.as_str()).collect();
        files.sort_unstable();
        files.dedup();
        files.len()
    }
}

/// State of the vault as seen by a value-free tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultAccess {
    /// No `vault/vault.enc` under the Parole home: `parole init` has not stored anything.
    NotInitialised,
    /// The vault exists but cannot be read (inside `parole run` the sandbox hides it).
    Hidden(String),
    /// Opened; number of secrets.
    Loaded(usize),
}

pub fn inside_parole_run() -> bool {
    std::env::var("PAROLE_ACTIVE").map(|v| v == "1").unwrap_or(false)
}

/// Opens the vault only if it already exists (never creates one as a side effect).
pub fn try_load_vault(home: &Path) -> (VaultAccess, Vec<SecretRecord>) {
    let enc = home.join("vault").join("vault.enc");
    if !enc.exists() {
        if inside_parole_run() {
            return (
                VaultAccess::Hidden("inside parole run: the sandbox hides the vault".into()),
                Vec::new(),
            );
        }
        return (VaultAccess::NotInitialised, Vec::new());
    }
    match VaultStore::open(home).and_then(|v| v.list_secrets()) {
        Ok(secrets) => (VaultAccess::Loaded(secrets.len()), secrets),
        Err(e) => (VaultAccess::Hidden(format!("vault unreadable: {}", e)), Vec::new()),
    }
}

struct VaultNeedle {
    name: String,
    shape: &'static str,
    encoding: &'static str,
    len: usize,
    prefix: String,
    needle: Zeroizing<String>,
}

struct Shape {
    shape: &'static str,
    re: Regex,
}

/// Holds compiled detectors. Real values live only in `needles` (zeroized on drop) and inside
/// the compiled vault regex.
pub struct Scanner {
    needles: Vec<VaultNeedle>,
    /// (secret name, encoding, phantom signature): tripwire detection.
    phantoms: Vec<(String, &'static str, String)>,
    vault_re: Option<Regex>,
    shapes: Vec<Shape>,
    akia_re: Regex,
    aws_bare_secret_re: Regex,
    generic_re: Regex,
}

// Left boundary: start of line, a non-word character, or a JSON/escaped `\n` `\r` `\t` (agent
// transcripts are JSONL, so a key at the start of a line in a tool result follows a literal `\n`).
const LB: &str = r#"(?:^|[^A-Za-z0-9_]|\\[nrt])"#;

impl Scanner {
    pub fn new(secrets: &[SecretRecord]) -> Self {
        let mut needles = Vec::new();
        for s in secrets {
            if s.real_value.len() < MIN_VAULT_VALUE_LEN {
                continue;
            }
            for (enc, sig) in generate_evasion_signatures(&s.real_value) {
                needles.push(VaultNeedle {
                    name: s.name.clone(),
                    shape: s.provider.as_str(),
                    encoding: enc,
                    len: s.real_value.chars().count(),
                    prefix: public_prefix(&s.real_value),
                    needle: Zeroizing::new(sig),
                });
            }
        }
        // Longest first so leftmost-first alternation prefers the most specific needle.
        needles.sort_by(|a, b| b.needle.len().cmp(&a.needle.len()));
        let vault_re = if needles.is_empty() {
            None
        } else {
            let pat: Zeroizing<String> = Zeroizing::new(
                needles
                    .iter()
                    .map(|n| regex::escape(&n.needle))
                    .collect::<Vec<_>>()
                    .join("|"),
            );
            regex::RegexBuilder::new(&pat)
                .size_limit(256 * 1024 * 1024)
                .build()
                .ok()
        };

        let shape = |shape: &'static str, body: &str| Shape {
            shape,
            re: Regex::new(&format!("{}({})", LB, body)).expect("valid shape regex"),
        };
        let shapes = vec![
            Shape {
                shape: "private_key_pem",
                re: Regex::new(r"(-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----)").unwrap(),
            },
            shape("anthropic_api_key", r"sk-ant-[A-Za-z0-9_\-]{20,}"),
            shape("openai_api_key", r"sk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{20,}"),
            shape("openai_api_key", r"sk-[A-Za-z0-9]{32,}"),
            shape("github_token", r"gh[pousr]_[A-Za-z0-9]{36,}"),
            shape("github_token", r"github_pat_[A-Za-z0-9_]{50,}"),
            shape("aws_access_key_id", r"(?:AKIA|ASIA)[A-Z0-9]{16}(?:[^A-Za-z0-9]|$)"),
            shape("stripe_live_key", r"(?:sk|rk)_live_[A-Za-z0-9]{20,}"),
            shape("slack_token", r"xox[bpar]-[A-Za-z0-9\-]{10,}"),
            shape("google_api_key", r"AIza[0-9A-Za-z_\-]{35}"),
            Shape {
                shape: "aws_secret_access_key",
                re: Regex::new(
                    r#"(?i)aws_?secret_?(?:access_?)?key[\s"'\\]*[:=][\s"'\\]*([A-Za-z0-9/+]{40})(?:[^A-Za-z0-9/+=]|$)"#,
                )
                .unwrap(),
            },
        ];
        Scanner {
            needles,
            phantoms: Vec::new(),
            vault_re,
            shapes,
            akia_re: Regex::new(r"(?:AKIA|ASIA)[A-Z0-9]{16}").unwrap(),
            aws_bare_secret_re: Regex::new(r"(?:^|[^A-Za-z0-9/+])([A-Za-z0-9/+]{40})(?:[^A-Za-z0-9/+=]|$)")
                .unwrap(),
            generic_re: Regex::new(
                r#"([A-Z][A-Z0-9_]*(?:_KEY|_TOKEN|_SECRET|APIKEY|_PASSWORD)|[a-z][a-z0-9_]*(?:_key|_token|_secret|apikey|_password))[\s"'\\]*[:=][\s"'\\]*([A-Za-z0-9_\-+/=.]{20,})"#,
            )
            .unwrap(),
        }
    }

    /// Also report phantoms of `secrets` (in every encoding) as tripwires, except in `.env*`
    /// files, where phantoms belong.
    pub fn with_phantoms(mut self, secrets: &[SecretRecord]) -> Self {
        for s in secrets {
            if s.phantom_token.len() < MIN_VAULT_VALUE_LEN {
                continue;
            }
            for (enc, sig) in generate_evasion_signatures(&s.phantom_token) {
                self.phantoms.push((s.name.clone(), enc, sig));
            }
        }
        self.phantoms.sort_by(|a, b| b.2.len().cmp(&a.2.len()));
        self
    }

    pub fn checks_vault_values(&self) -> bool {
        self.vault_re.is_some()
    }

    /// Scans text; `file` is only used to label findings.
    pub fn scan_text(&self, file: &str, text: &str) -> Vec<Finding> {
        let lines: Vec<&str> = text.split('\n').collect();
        // Lines holding a real-looking AWS access key id: a bare 40-char secret within 3 lines
        // of one is reported too.
        let akia_lines: Vec<usize> = lines
            .iter()
            .enumerate()
            .filter(|(_, l)| {
                self.akia_re
                    .find_iter(l)
                    .any(|m| !is_phantom_or_placeholder(m.as_str()))
            })
            .map(|(i, _)| i)
            .collect();

        let base = Path::new(file)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let phantom_check = !self.phantoms.is_empty() && !base.starts_with(".env");

        let mut out = Vec::new();
        for (idx, line) in lines.iter().enumerate() {
            let mut taken: Vec<(usize, usize)> = Vec::new();
            let lineno = idx + 1;

            if phantom_check {
                let mut seen: Vec<&str> = Vec::new();
                for (name, enc, sig) in &self.phantoms {
                    if seen.contains(&name.as_str()) || !line.contains(sig.as_str()) {
                        continue;
                    }
                    seen.push(name);
                    out.push(Finding {
                        file: file.to_string(),
                        line: lineno,
                        kind: FindingKind::Phantom,
                        name: Some(name.clone()),
                        shape: "phantom_tripwire".into(),
                        encoding: enc.to_string(),
                        preview: format!("phantom…({} chars, {})", sig.len(), enc),
                    });
                }
            }

            if let Some(re) = &self.vault_re {
                for m in re.find_iter(line) {
                    if let Some(n) = self.needles.iter().find(|n| n.needle.as_str() == m.as_str())
                    {
                        taken.push((m.start(), m.end()));
                        out.push(Finding {
                            file: file.to_string(),
                            line: lineno,
                            kind: FindingKind::VaultedSecret,
                            name: Some(n.name.clone()),
                            shape: n.shape.to_string(),
                            encoding: n.encoding.to_string(),
                            preview: if n.encoding == "raw" {
                                format!("{}…({} chars)", n.prefix, n.len)
                            } else {
                                format!("…({} chars, {})", m.as_str().len(), n.encoding)
                            },
                        });
                    }
                }
            }

            for s in &self.shapes {
                for caps in s.re.captures_iter(line) {
                    let Some(m) = caps.get(1) else { continue };
                    let tok = m.as_str().trim_end_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-');
                    let span = (m.start(), m.start() + tok.len());
                    if overlaps(&taken, span) || is_phantom_or_placeholder(tok) {
                        continue;
                    }
                    if s.shape == "private_key_pem" && line.contains("PUBLIC KEY") {
                        continue;
                    }
                    taken.push(span);
                    out.push(shape_finding(file, lineno, s.shape, None, tok));
                }
            }

            let near_akia = akia_lines
                .iter()
                .any(|&a| a.abs_diff(idx) <= 3);
            if near_akia {
                for caps in self.aws_bare_secret_re.captures_iter(line) {
                    let Some(m) = caps.get(1) else { continue };
                    let tok = m.as_str();
                    let span = (m.start(), m.end());
                    if overlaps(&taken, span)
                        || is_phantom_or_placeholder(tok)
                        || !mixed_alnum(tok)
                    {
                        continue;
                    }
                    taken.push(span);
                    out.push(shape_finding(file, lineno, "aws_secret_access_key", None, tok));
                }
            }

            for caps in self.generic_re.captures_iter(line) {
                let (Some(var), Some(val)) = (caps.get(1), caps.get(2)) else {
                    continue;
                };
                let span = (val.start(), val.end());
                let v = val.as_str();
                if overlaps(&taken, span)
                    || is_phantom_or_placeholder(v)
                    || is_phantom_or_placeholder(var.as_str())
                    || shannon_entropy(v) < 3.5
                    || !v.chars().any(|c| c.is_ascii_digit())
                    || !v.chars().any(|c| c.is_ascii_alphabetic())
                {
                    continue;
                }
                taken.push(span);
                out.push(shape_finding(
                    file,
                    lineno,
                    "generic_secret_assignment",
                    Some(var.as_str().to_string()),
                    v,
                ));
            }
        }
        out
    }
}

fn shape_finding(file: &str, line: usize, shape: &str, name: Option<String>, tok: &str) -> Finding {
    Finding {
        file: file.to_string(),
        line,
        kind: FindingKind::KeyShape,
        name,
        shape: shape.to_string(),
        encoding: "raw".to_string(),
        preview: redacted_preview(tok),
    }
}

/// Value-free preview: a known public prefix (at most 6 chars) plus the length.
pub fn redacted_preview(value: &str) -> String {
    format!("{}…({} chars)", public_prefix(value), value.chars().count())
}

fn public_prefix(value: &str) -> String {
    PUBLIC_PREFIXES
        .iter()
        .find(|p| value.starts_with(*p))
        .map(|p| p.chars().take(PREVIEW_PREFIX_MAX).collect())
        .unwrap_or_default()
}

fn overlaps(taken: &[(usize, usize)], (s, e): (usize, usize)) -> bool {
    taken.iter().any(|&(ts, te)| s < te && ts < e)
}

fn mixed_alnum(s: &str) -> bool {
    s.chars().any(|c| c.is_ascii_uppercase())
        && s.chars().any(|c| c.is_ascii_lowercase())
        && s.chars().any(|c| c.is_ascii_digit())
}

/// Phantoms always contain "parole"; documentation placeholders are not leaks either.
pub fn is_phantom_or_placeholder(tok: &str) -> bool {
    let l = tok.to_ascii_lowercase();
    l.contains("parole")
        || l.contains("example")
        || l.contains("xxxxxxxx")
        || l.contains("placeholder")
        || l.contains("redacted")
        || l.contains("your_")
        || l.contains("your-")
        || l.contains("changeme")
}

fn shannon_entropy(s: &str) -> f64 {
    let mut counts = std::collections::HashMap::new();
    let mut n = 0usize;
    for c in s.chars() {
        *counts.entry(c).or_insert(0usize) += 1;
        n += 1;
    }
    if n == 0 {
        return 0.0;
    }
    counts
        .values()
        .map(|&k| {
            let p = k as f64 / n as f64;
            -p * p.log2()
        })
        .sum()
}

#[derive(Debug, Clone, Default)]
pub struct ScanOptions {
    /// Only files with one of these extensions are scanned during recursion (None = all).
    pub extensions: Option<Vec<String>>,
    /// Extra directory names to skip during recursion.
    pub extra_skip_dirs: Vec<String>,
}

fn is_binary_without_text_value(path: &Path, head: &[u8]) -> bool {
    // SQLite stores (Cursor's state.vscdb, ...) hold chat text among binary pages: scan them.
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if matches!(ext.as_str(), "db" | "sqlite" | "sqlite3" | "vscdb") {
        return false;
    }
    head.contains(&0u8)
}

/// Scans `root` (a file, or a directory recursively), appending to `report`.
pub fn scan_path(scanner: &Scanner, root: &Path, opts: &ScanOptions, report: &mut ScanReport) {
    let meta = match fs::symlink_metadata(root) {
        Ok(m) => m,
        Err(_) => {
            report.missing_roots.push(root.display().to_string());
            return;
        }
    };
    report.roots.push(root.display().to_string());
    if meta.is_dir() {
        walk_dir(scanner, root, opts, report);
    } else {
        // An explicitly named file (or symlink to one) is always scanned.
        scan_file(scanner, root, report);
    }
}

fn walk_dir(scanner: &Scanner, dir: &Path, opts: &ScanOptions, report: &mut ScanReport) {
    let Ok(entries) = fs::read_dir(dir) else {
        report.read_errors += 1;
        return;
    };
    let mut entries: Vec<_> = entries.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        // Never follow symlinks during recursion (no loops, no escaping the root).
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if ft.is_dir() {
            if SKIP_DIRS.contains(&name.as_str()) || opts.extra_skip_dirs.iter().any(|d| d == &name)
            {
                continue;
            }
            walk_dir(scanner, &path, opts, report);
        } else if ft.is_file() {
            if let Some(exts) = &opts.extensions {
                let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
                if !exts.iter().any(|x| x.eq_ignore_ascii_case(ext)) {
                    continue;
                }
            }
            scan_file(scanner, &path, report);
        }
    }
}

fn scan_file(scanner: &Scanner, path: &Path, report: &mut ScanReport) {
    let size = match fs::metadata(path) {
        Ok(m) if m.is_file() => m.len(),
        Ok(_) => return,
        Err(_) => {
            report.read_errors += 1;
            return;
        }
    };
    if size > MAX_FILE_BYTES {
        report.files_skipped_too_large += 1;
        return;
    }
    let mut buf = Vec::with_capacity(size as usize);
    match fs::File::open(path).and_then(|mut f| f.read_to_end(&mut buf)) {
        Ok(_) => {}
        Err(_) => {
            report.read_errors += 1;
            return;
        }
    }
    let buf = Zeroizing::new(buf);
    let head = &buf[..buf.len().min(8192)];
    if is_binary_without_text_value(path, head) {
        return;
    }
    report.files_scanned += 1;
    let text = Zeroizing::new(String::from_utf8_lossy(&buf).into_owned());
    report
        .findings
        .extend(scanner.scan_text(&path.display().to_string(), &text));
}

/// Where coding agents keep transcripts and logs, relative to the user's home directory.
pub fn agent_locations(user_home: &Path) -> Vec<(PathBuf, ScanOptions)> {
    let jsonl_only = ScanOptions {
        extensions: Some(vec!["jsonl".into()]),
        ..Default::default()
    };
    let all = ScanOptions::default();
    let mut v = vec![
        (user_home.join(".claude").join("projects"), jsonl_only),
        (user_home.join(".codex").join("sessions"), all.clone()),
        (user_home.join(".codex").join("history.jsonl"), all.clone()),
        (user_home.join(".gemini"), all.clone()),
        (
            user_home.join(".cursor"),
            ScanOptions {
                extra_skip_dirs: vec!["extensions".into()],
                ..Default::default()
            },
        ),
        (user_home.join(".local").join("share").join("opencode"), all.clone()),
    ];
    #[cfg(target_os = "macos")]
    v.push((
        user_home
            .join("Library")
            .join("Application Support")
            .join("Cursor")
            .join("User")
            .join("workspaceStorage"),
        ScanOptions {
            extensions: Some(vec!["vscdb".into()]),
            ..Default::default()
        },
    ));
    v
}

/// Runs a scan. `user_home` is injectable for tests (agent locations are resolved under it).
pub fn run_scan(
    parole_home: &Path,
    paths: &[PathBuf],
    agents: bool,
    user_home: Option<&Path>,
) -> ScanReport {
    let (access, secrets) = try_load_vault(parole_home);
    let mut scanner = Scanner::new(&secrets);
    // Phantoms in agent transcripts are expected (agents see them); elsewhere they are tripwires.
    if !agents {
        scanner = scanner.with_phantoms(&secrets);
    }
    drop(secrets);
    let mut report = ScanReport {
        vault_values_checked: scanner.checks_vault_values(),
        vault_note: match &access {
            VaultAccess::Loaded(0) => "vault is empty; only key shapes were checked".into(),
            VaultAccess::Loaded(n) => format!("checked every encoding of {} vaulted value(s)", n),
            VaultAccess::NotInitialised => {
                "no vault yet (`parole init`); only key shapes were checked".into()
            }
            VaultAccess::Hidden(why) => format!("{}; only key shapes were checked", why),
        },
        ..Default::default()
    };

    let mut roots: Vec<(PathBuf, ScanOptions)> = paths
        .iter()
        .map(|p| (p.clone(), ScanOptions::default()))
        .collect();
    if agents {
        let home = user_home
            .map(Path::to_path_buf)
            .or_else(dirs::home_dir)
            .unwrap_or_else(|| PathBuf::from("/nonexistent"));
        let locs = agent_locations(&home);
        for (p, o) in locs {
            if p.exists() {
                roots.push((p, o));
            }
        }
    } else if roots.is_empty() {
        roots.push((PathBuf::from("."), ScanOptions::default()));
    }

    for (root, opts) in &roots {
        scan_path(&scanner, root, opts, &mut report);
    }
    report
}

pub fn print_report(report: &ScanReport) {
    for f in &report.findings {
        let what = match (&f.kind, &f.name) {
            (FindingKind::VaultedSecret, Some(n)) => {
                format!("\x1b[1;31mVAULTED KEY {}\x1b[0m ({})", n, f.shape)
            }
            (FindingKind::Phantom, Some(n)) => {
                format!("\x1b[1;41;97m TRIPWIRE \x1b[0m phantom of {}", n)
            }
            (_, Some(n)) => format!("\x1b[33m{}\x1b[0m ({})", f.shape, n),
            (_, None) => format!("\x1b[33m{}\x1b[0m", f.shape),
        };
        println!(
            "{}:{}  {}  encoding={}  {}",
            f.file, f.line, what, f.encoding, f.preview
        );
    }
    for m in &report.missing_roots {
        eprintln!("\x1b[90mparole check: {} does not exist, skipped\x1b[0m", m);
    }
    let mut tail = format!(
        "scanned {} file(s); {}",
        report.files_scanned, report.vault_note
    );
    if report.files_skipped_too_large > 0 {
        tail.push_str(&format!(
            "; skipped {} file(s) over 50 MB",
            report.files_skipped_too_large
        ));
    }
    if report.read_errors > 0 {
        tail.push_str(&format!("; {} unreadable path(s)", report.read_errors));
    }
    if report.phantom_count() > 0 {
        println!(
            "\n\x1b[1;41;97m TRIPWIRE \x1b[0m {} phantom(s) found outside a .env file. A phantom is \
             worthless on its own, but this means the file that held it was copied somewhere it \
             should not be (a commit, a paste, a download). Rotate the real key(s) named above and \
             check what else that file contained.",
            report.phantom_count()
        );
    }
    if report.findings.is_empty() {
        println!("\x1b[1;32m✓ No leaked keys found\x1b[0m ({})", tail);
    } else if report.findings.len() == report.phantom_count() {
        println!("\n({})", tail);
    } else {
        println!(
            "\n\x1b[1;31m✗ {} finding(s) in {} file(s)\x1b[0m: {} vaulted key(s), {} key-shaped string(s) ({})",
            report.findings.len(),
            report.files_with_findings(),
            report.vaulted_count(),
            report.shape_count(),
            tail
        );
        println!(
            "  A key that reached a file or transcript must be treated as exposed:\n  \
             1. Rotate it at the provider (deleting the file does not recall copies already synced or sent).\n  \
             2. Store the new key with `parole set <NAME>` (or `parole init` for a .env).\n  \
             3. Run agents as `parole run -- <agent>` so they only ever see phantom tokens."
        );
    }
}

/// CLI entry. Returns the process exit code (1 if anything was found).
pub fn cmd_check(home: &Path, paths: &[PathBuf], agents: bool, json: bool) -> Result<i32> {
    let report = run_scan(home, paths, agents, None);
    record_phantom_tripwires(home, &report);
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print_report(&report);
    }
    Ok(if report.findings.is_empty() { 0 } else { 1 })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};

    pub(crate) fn temp_dir(tag: &str) -> PathBuf {
        let short = &uuid::Uuid::new_v4().simple().to_string()[..10];
        let p = std::env::temp_dir().join(format!("pc-{}-{}", tag, short));
        fs::create_dir_all(&p).unwrap();
        p.canonicalize().unwrap()
    }

    pub(crate) const REAL: &str =
        "sk-ant-api03-Zq7RkT2mWx9LpB4nVc8YhJ3sDf6GaE1uKo5iNtQrUv0wXyPzMbHl";

    pub(crate) fn home_with_secret() -> PathBuf {
        let home = temp_dir("home");
        let v = VaultStore::open(&home).unwrap();
        v.upsert_secret("ANTHROPIC_API_KEY", REAL, None, None).unwrap();
        home
    }

    fn assert_no_value(s: &str) {
        for (_, sig) in generate_evasion_signatures(REAL) {
            assert!(!s.contains(&sig), "output leaked a vaulted value encoding");
        }
        // Nothing beyond the 6-char public prefix of the key either.
        assert!(!s.contains(&REAL[..10]));
    }

    #[test]
    fn finds_vaulted_value_raw_base64_hex_and_never_prints_it() {
        let home = home_with_secret();
        let dir = temp_dir("scan");
        let b64 = B64.encode(format!("KEY={}\n", REAL));
        let hex = hex::encode(REAL);
        fs::write(
            dir.join("transcript.jsonl"),
            format!(
                "{{\"text\":\"here is the key {} ok\"}}\nnothing\n{{\"b\":\"{}\"}}\n{}\n",
                REAL, b64, hex
            ),
        )
        .unwrap();
        let report = run_scan(&home, &[dir.clone()], false, None);
        assert!(report.vault_values_checked);
        let encs: Vec<(usize, &str)> = report
            .findings
            .iter()
            .filter(|f| f.kind == FindingKind::VaultedSecret)
            .map(|f| (f.line, f.encoding.as_str()))
            .collect();
        assert!(encs.contains(&(1, "raw")), "{:?}", encs);
        assert!(encs.iter().any(|(l, e)| *l == 3 && e.starts_with("base64")), "{:?}", encs);
        assert!(encs.contains(&(4, "hex_lower")), "{:?}", encs);
        assert!(report
            .findings
            .iter()
            .filter(|f| f.kind == FindingKind::VaultedSecret)
            .all(|f| f.name.as_deref() == Some("ANTHROPIC_API_KEY")));
        // The raw hit is reported as a vaulted key, not additionally as a key shape.
        assert_eq!(report.findings.iter().filter(|f| f.line == 1).count(), 1);
        let json = serde_json::to_string(&report).unwrap();
        assert_no_value(&json);
        let raw = report.findings.iter().find(|f| f.encoding == "raw").unwrap();
        assert_eq!(raw.preview, format!("sk-ant…({} chars)", REAL.len()));
    }

    #[test]
    fn phantoms_and_placeholders_are_ignored() {
        let s = Scanner::new(&[]);
        let text = "ANTHROPIC_API_KEY=sk-ant-parole-Ab3dEfGh1jKlMn0pQrStUvWxYz123456\n\
                    GITHUB_TOKEN=ghp_parole_aB3dEfGh1jKlMn0pQrStUvWxYz123\n\
                    AWS_ACCESS_KEY_ID=AKIAPAROLEABCDEFGH23\n\
                    AWS_SECRET_ACCESS_KEY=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\n\
                    MY_TOKEN=parole_phantom_my_token_Ab3dEfGh1jKlMn0pQrSt\n\
                    AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n";
        assert!(s.scan_text("x", text).is_empty(), "{:?}", s.scan_text("x", text));
    }

    #[test]
    fn key_shapes_are_found_without_values() {
        let s = Scanner::new(&[]);
        let gh = format!("ghp_{}", "aB3dEfGh1jKlMn0pQrStUvWxYz1234567890");
        let stripe = format!("sk_live_{}", "51HxYzAbCdEfGh1jKlMn0pQr");
        let akia = "AKIAZ7Q3LMNOPQRST4UV";
        let aws_secret = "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";
        let gen = "Q9fT2kLm8ZpX4wRv7bN3cY6hJ1sD5gE0";
        let text = format!(
            "{{\"content\":\"export GITHUB_TOKEN={gh}\\nSTRIPE={stripe}\"}}\n\
             xoxb-1234567890-abcdefghij\n\
             key: AIzaSyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q\n\
             -----BEGIN RSA PRIVATE KEY-----\n\
             id={akia}\n\
             secret={aws_secret}\n\
             MY_SERVICE_TOKEN=\"{gen}\"\n\
             sk-ant-api03-Zq7RkT2mWx9LpB4nVc8YhJ3sDf6GaE1u\n\
             sk-proj-AbCdEf1234567890GhIjKl_mnop\n\
             commit 3f786850e387550fdab836ed7e6dc881de23001b\n\
             NOT_A_SECRET_KEY=hello\n"
        );
        let f = s.scan_text("t.jsonl", &text);
        let shapes: Vec<(&str, usize)> = f.iter().map(|x| (x.shape.as_str(), x.line)).collect();
        for want in [
            ("github_token", 1),
            ("stripe_live_key", 1),
            ("slack_token", 2),
            ("google_api_key", 3),
            ("private_key_pem", 4),
            ("aws_access_key_id", 5),
            ("aws_secret_access_key", 6),
            ("generic_secret_assignment", 7),
            ("anthropic_api_key", 8),
            ("openai_api_key", 9),
        ] {
            assert!(shapes.contains(&want), "missing {:?} in {:?}", want, shapes);
        }
        assert!(!f.iter().any(|x| x.line == 10 || x.line == 11), "{:?}", shapes);
        let out = serde_json::to_string(&f).unwrap();
        for v in [gh.as_str(), stripe.as_str(), akia, aws_secret, gen] {
            assert!(!out.contains(v));
            assert!(!out.contains(&v[..8]));
        }
        let ghf = f.iter().find(|x| x.shape == "github_token").unwrap();
        assert_eq!(ghf.preview, format!("ghp_…({} chars)", gh.len()));
    }

    #[test]
    fn skips_vcs_and_dependency_dirs_and_big_files() {
        let dir = temp_dir("skip");
        let tok = format!("ghp_{}", "aB3dEfGh1jKlMn0pQrStUvWxYz1234567890");
        for sub in [".git", "target", "node_modules"] {
            fs::create_dir_all(dir.join(sub)).unwrap();
            fs::write(dir.join(sub).join("f.txt"), &tok).unwrap();
        }
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(dir.join("src").join("leak.txt"), &tok).unwrap();
        let home = temp_dir("emptyhome");
        let r = run_scan(&home, &[dir.clone()], false, None);
        assert_eq!(r.findings.len(), 1);
        assert!(r.findings[0].file.ends_with("leak.txt"));
        // No vault was created as a side effect of scanning.
        assert!(!home.join("vault").exists());
    }

    #[test]
    fn agents_mode_scans_transcripts_under_injected_home() {
        let user = temp_dir("user");
        let proj = user.join(".claude").join("projects").join("-x");
        fs::create_dir_all(&proj).unwrap();
        let tok = format!("ghp_{}", "aB3dEfGh1jKlMn0pQrStUvWxYz1234567890");
        fs::write(proj.join("s.jsonl"), format!("{{\"t\":\"{}\"}}\n", tok)).unwrap();
        fs::write(proj.join("ignored.txt"), &tok).unwrap();
        let home = temp_dir("ah");
        let r = run_scan(&home, &[], true, Some(&user));
        assert_eq!(r.findings.len(), 1, "{:?}", r.findings);
        assert!(r.findings[0].file.ends_with("s.jsonl"));
    }

    #[test]
    fn phantoms_outside_dotenv_files_are_tripwires() {
        let home = home_with_secret();
        let phantom = VaultStore::open(&home).unwrap().list_secrets().unwrap()[0]
            .phantom_token
            .clone();
        let dir = temp_dir("trip");
        // Where a phantom belongs: never reported.
        fs::write(dir.join(".env"), format!("ANTHROPIC_API_KEY={}\n", phantom)).unwrap();
        fs::write(dir.join(".env.local"), format!("ANTHROPIC_API_KEY={}\n", phantom)).unwrap();
        // A committed copy, a paste, a base64 dump: tripwires.
        fs::write(dir.join("notes.md"), format!("debug: key={}\n", phantom)).unwrap();
        fs::write(dir.join("dump.txt"), B64.encode(format!("ANTHROPIC_API_KEY={}\n", phantom))).unwrap();

        let r = run_scan(&home, &[dir.clone()], false, None);
        let trips: Vec<&Finding> = r.findings.iter().filter(|f| f.kind == FindingKind::Phantom).collect();
        assert_eq!(trips.len(), 2, "{:?}", r.findings);
        assert!(trips.iter().all(|f| f.name.as_deref() == Some("ANTHROPIC_API_KEY")));
        assert!(trips.iter().any(|f| f.file.ends_with("notes.md") && f.encoding == "raw"));
        assert!(trips.iter().any(|f| f.file.ends_with("dump.txt") && f.encoding.starts_with("base64")));
        assert_eq!(r.phantom_count(), 2);
        let json = serde_json::to_string(&r).unwrap();
        assert!(!json.contains(&phantom), "report must not repeat the phantom");

        // Agent transcripts legitimately contain phantoms: --agents never reports them.
        let user = temp_dir("tuser");
        let proj = user.join(".claude").join("projects").join("-x");
        fs::create_dir_all(&proj).unwrap();
        fs::write(proj.join("s.jsonl"), format!("{{\"t\":\"{}\"}}\n", phantom)).unwrap();
        let r = run_scan(&home, &[], true, Some(&user));
        assert_eq!(r.phantom_count(), 0, "{:?}", r.findings);
    }
}

/// Sends a TRIPWIRE event per phantom finding to `paroled` (audit log, notification, webhook),
/// if it is running. Never starts it.
fn record_phantom_tripwires(home: &Path, report: &ScanReport) {
    use parole_core::events::{ControlRequest, EventVerdict, WiretapEvent};
    let hits: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| f.kind == FindingKind::Phantom)
        .take(20)
        .collect();
    if hits.is_empty() || inside_parole_run() {
        return;
    }
    let Ok(rt) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let home = home.to_path_buf();
    let events: Vec<WiretapEvent> = hits
        .iter()
        .map(|f| WiretapEvent {
            timestamp: chrono::Utc::now(),
            verdict: EventVerdict::Tripwire,
            method: "CHECK".into(),
            host: "localhost".into(),
            path: format!("{}:{}", f.file, f.line),
            status_code: 0,
            latency_ms: 0,
            secrets_used: f.name.iter().cloned().collect(),
            sigv4_signed: false,
            response_scrubbed: false,
            reason: format!(
                "Tripwire: `parole check` found the phantom of '{}' ({}) outside a .env file; the file that held it has leaked",
                f.name.as_deref().unwrap_or("?"),
                f.encoding
            ),
            lease_id: None,
            upstream_kx: None,
            agent: None,
        })
        .collect();
    let _ = tokio::task::block_in_place(|| {
        rt.block_on(async move {
            for ev in events {
                if crate::daemon_server::send_control_request(
                    &home,
                    &ControlRequest::RecordExternalEvent { event: ev },
                )
                .await
                .is_err()
                {
                    break;
                }
            }
        })
    });
}
