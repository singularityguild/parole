//! Outgoing-message check: real-looking secrets that Parole does **not** manage (it never
//! vaulted them, so no phantom stands in for them) in bodies sent to chat, email and GitHub
//! issue/PR/comment APIs. After ClawHub's "is this safe to send?".
//!
//! A vaulted key never reaches the agent, so it cannot paste it into a message. A token read
//! from `~/.pgpass`, a keychain or a `.mcp.json` can be pasted, and a Slack message or a GitHub
//! comment on an allowed host carries it out. This check looks for key shapes, private-key PEM
//! blocks and connection strings with passwords in those bodies and asks first
//! (`[outbound] secrets = "touchid"`), refuses (`"block"`) or only records (`"log"`).
//!
//! Values are never put in prompts, events or logs: only a masked fingerprint (first four
//! characters, length, first 8 hex digits of SHA-256).

use crate::policy::{OutboundPolicy, OutboundSecretMode};
use regex::Regex;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::sync::LazyLock;

/// One secret-shaped value found in a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundFinding {
    /// What it looks like ("GitHub token", "private key (PEM)", "postgres URL with password").
    pub kind: &'static str,
    /// `ghp_… (len 40, sha256 1a2b3c4d)`: never the value.
    pub fingerprint: String,
}

/// The result of checking one request.
#[derive(Debug, Clone)]
pub struct OutboundHit {
    pub mode: OutboundSecretMode,
    /// Which message endpoint ("Slack message", "GitHub issue/PR/comment", …).
    pub endpoint: &'static str,
    pub findings: Vec<OutboundFinding>,
}

impl OutboundHit {
    /// `GitHub token ghp_… (len 40, sha256 1a2b3c4d); …` (at most four, then a count).
    pub fn describe(&self) -> String {
        let mut parts: Vec<String> = self
            .findings
            .iter()
            .take(4)
            .map(|f| format!("{} {}", f.kind, f.fingerprint))
            .collect();
        if self.findings.len() > 4 {
            parts.push(format!("and {} more", self.findings.len() - 4));
        }
        parts.join("; ")
    }

    /// Scope for Touch ID coalescing: the host plus the set of fingerprints, so the same
    /// message retried (or the same secret sent again) is asked about once, and a different
    /// secret is asked about again.
    pub fn scope(&self, host: &str) -> String {
        let mut fps: Vec<&str> = self.findings.iter().map(|f| f.fingerprint.as_str()).collect();
        fps.sort();
        fps.dedup();
        let mut h = Sha256::new();
        for f in &fps {
            h.update(f.as_bytes());
            h.update(b"\n");
        }
        format!("outbound:{}:{}", host, &hex::encode(h.finalize())[..16])
    }
}

/// Masked fingerprint: first 4 characters, length, first 8 hex digits of SHA-256.
pub fn fingerprint(value: &str) -> String {
    let prefix: String = value.chars().take(4).collect();
    let digest = hex::encode(Sha256::digest(value.as_bytes()));
    format!("{}… (len {}, sha256 {})", prefix, value.chars().count(), &digest[..8])
}

/// Which built-in message endpoint a request is, if any.
pub fn message_endpoint(method: &str, host: &str, path: &str) -> Option<&'static str> {
    let m = method.to_ascii_uppercase();
    if !matches!(m.as_str(), "POST" | "PUT" | "PATCH") {
        return None;
    }
    let host = host.split(':').next().unwrap_or(host).to_ascii_lowercase();
    let path = crate::policy::normalize_http_path(path.split('?').next().unwrap_or(path));
    let p = path.to_ascii_lowercase();
    let segs: Vec<&str> = p.split('/').filter(|s| !s.is_empty()).collect();
    match host.as_str() {
        "hooks.slack.com" => Some("Slack webhook"),
        h if h == "slack.com" || h.ends_with(".slack.com") => {
            let api = segs.get(1).copied().unwrap_or("");
            if segs.first() == Some(&"api")
                && (api.starts_with("chat.")
                    || api.starts_with("files.")
                    || api == "conversations.settopic"
                    || api == "conversations.setpurpose"
                    || api.starts_with("canvases."))
            {
                Some("Slack message")
            } else {
                None
            }
        }
        "discord.com" | "discordapp.com" | "canary.discord.com" | "ptb.discord.com" => {
            if segs.first() == Some(&"api")
                && (segs.contains(&"webhooks")
                    || (segs.contains(&"channels") && segs.contains(&"messages")))
            {
                Some("Discord message")
            } else {
                None
            }
        }
        "api.telegram.org" => {
            if segs.get(1).map(|s| s.starts_with("send")).unwrap_or(false) {
                Some("Telegram message")
            } else {
                None
            }
        }
        h if h.ends_with(".webhook.office.com") => Some("Microsoft Teams webhook"),
        "api.sendgrid.com" if p.starts_with("/v3/mail/send") => Some("SendGrid email"),
        "api.mailgun.net" | "api.eu.mailgun.net"
            if segs.last().map(|s| s.starts_with("messages")).unwrap_or(false) =>
        {
            Some("Mailgun email")
        }
        "api.postmarkapp.com" if segs.first() == Some(&"email") => Some("Postmark email"),
        "api.resend.com" if segs.first() == Some(&"emails") => Some("Resend email"),
        "gmail.googleapis.com" | "www.googleapis.com"
            if p.contains("/gmail/v1/users/") && (p.ends_with("/send") || p.contains("/drafts")) =>
        {
            Some("Gmail message")
        }
        "api.twilio.com" if p.ends_with("/messages.json") => Some("Twilio message"),
        "api.github.com" => {
            if segs.first() == Some(&"gists") {
                return Some("GitHub gist");
            }
            if segs.first() == Some(&"repos") && segs.len() >= 4 {
                let sub = segs[3];
                if matches!(sub, "issues" | "pulls" | "releases" | "discussions" | "comments")
                    || (sub == "commits" && segs.contains(&"comments"))
                {
                    return Some("GitHub issue/PR/comment");
                }
            }
            if p == "/graphql" {
                return Some("GitHub GraphQL write");
            }
            None
        }
        _ => None,
    }
}

struct Shape {
    kind: &'static str,
    re: Regex,
    /// Capture group holding the secret (0 = whole match).
    group: usize,
}

fn shape(kind: &'static str, re: &str, group: usize) -> Shape {
    Shape {
        kind,
        re: Regex::new(re).expect("outbound shape regex"),
        group,
    }
}

static SHAPES: LazyLock<Vec<Shape>> = LazyLock::new(|| {
    vec![
        shape("private key (PEM)", r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----[\s\S]{16,}?(?:-----END|$)", 0),
        shape("OpenSSH private key", r"b3BlbnNzaC1rZXktdjE[A-Za-z0-9+/=]{20,}", 0),
        shape("AWS access key ID", r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA)[A-Z0-9]{16}\b", 0),
        shape("GitHub token", r"\bgh[pousr]_[A-Za-z0-9]{30,}\b", 0),
        shape("GitHub token", r"\bgithub_pat_[A-Za-z0-9_]{40,}\b", 0),
        shape("GitLab token", r"\bglpat-[A-Za-z0-9_-]{20,}\b", 0),
        shape("Stripe key", r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b", 0),
        shape("Stripe webhook secret", r"\bwhsec_[A-Za-z0-9]{20,}\b", 0),
        shape("Anthropic key", r"\bsk-ant-[A-Za-z0-9_-]{20,}", 0),
        shape("OpenAI key", r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}", 0),
        shape("Slack token", r"\bxox[abposr]-[A-Za-z0-9-]{10,}", 0),
        shape("Slack app token", r"\bxapp-[0-9]-[A-Za-z0-9-]{20,}", 0),
        shape("npm token", r"\bnpm_[A-Za-z0-9]{36}\b", 0),
        shape("PyPI token", r"\bpypi-AgE[A-Za-z0-9_-]{40,}", 0),
        shape("Google API key", r"\bAIza[0-9A-Za-z_-]{35}\b", 0),
        shape("Google OAuth refresh token", r"\b1//0[A-Za-z0-9_-]{30,}", 0),
        shape("Google OAuth access token", r"\bya29\.[A-Za-z0-9_-]{30,}", 0),
        shape("SendGrid key", r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{30,}", 0),
        shape("Hugging Face token", r"\bhf_[A-Za-z0-9]{30,}\b", 0),
        shape("Notion token", r"\b(?:secret|ntn)_[A-Za-z0-9]{40,}\b", 0),
        shape("Docker Hub token", r"\bdckr_pat_[A-Za-z0-9_-]{20,}", 0),
        shape("Heroku key", r"(?i)\bhrku-[A-Za-z0-9_-]{30,}", 0),
        shape("Terraform Cloud token", r"\b[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_-]{30,}", 0),
        shape("Linear key", r"\blin_api_[A-Za-z0-9]{30,}\b", 0),
        shape("Twilio key", r"\bSK[0-9a-f]{32}\b", 0),
        shape("Shopify token", r"\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b", 0),
        shape("Databricks token", r"\bdapi[a-f0-9]{32}\b", 0),
        shape("JSON web token", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{20,}", 0),
        // scheme://user:password@host — databases, brokers, and https credentials in URLs.
        shape(
            "URL with password",
            r"\b[a-zA-Z][a-zA-Z0-9+.-]{1,20}://[^\s:/@'\x22<>]{1,64}:([^\s@/'\x22<>]{6,128})@[A-Za-z0-9.-]+",
            1,
        ),
        // ~/.pgpass line: host:port:database:user:password
        shape(
            "pgpass entry",
            r#"(?m)(?:^|[\s"'>,\[])[A-Za-z0-9.*_-]+:(?:\d{2,5}|\*):[^:\s"']+:[^:\s"']+:([^\s"'\\]{8,})"#,
            1,
        ),
    ]
});

/// Placeholders people paste in docs and issues.
fn is_placeholder(v: &str) -> bool {
    let l = v.to_ascii_lowercase();
    l.contains("example")
        || l.contains("xxxxxxxx")
        || l.contains("********")
        || l.contains("redacted")
        || l.contains("your_")
        || l.contains("your-")
        || l.contains("<")
        || l.contains("${")
        || l.contains("{{")
        || l == "password"
        || l == "changeme"
}

/// Finds secret-shaped values in `text`, skipping any that contain (or are contained in) one
/// of `known` (phantoms and the values Parole manages) and documentation placeholders.
pub fn find_unmanaged_secrets(text: &str, known: &[&str]) -> Vec<OutboundFinding> {
    let mut out: Vec<OutboundFinding> = Vec::new();
    for s in SHAPES.iter() {
        for caps in s.re.captures_iter(text) {
            let Some(m) = caps.get(s.group) else { continue };
            let v = m.as_str().trim_end_matches(['.', ',', ';', ')']);
            if v.len() < 8 || is_placeholder(v) {
                continue;
            }
            let whole = caps.get(0).map(|w| w.as_str()).unwrap_or(v);
            if known
                .iter()
                .any(|k| k.len() >= 8 && (whole.contains(k) || k.contains(v)))
            {
                continue;
            }
            let fp = fingerprint(v);
            if !out.iter().any(|f| f.fingerprint == fp) {
                out.push(OutboundFinding {
                    kind: s.kind,
                    fingerprint: fp,
                });
            }
        }
    }
    out
}

/// Which AI model API a request is, if any: its body is the agent's own conversation.
pub fn model_endpoint(method: &str, host: &str, path: &str) -> Option<&'static str> {
    if !method.eq_ignore_ascii_case("POST") {
        return None;
    }
    let host = host.split(':').next().unwrap_or(host).to_ascii_lowercase();
    let p = crate::policy::normalize_http_path(path.split('?').next().unwrap_or(path))
        .to_ascii_lowercase();
    let openai_style = |p: &str| {
        p.ends_with("/chat/completions")
            || p.ends_with("/completions")
            || p.ends_with("/responses")
            || p.ends_with("/messages")
    };
    match host.as_str() {
        "api.anthropic.com" if p.starts_with("/v1/messages") || p == "/v1/complete" => {
            Some("Anthropic API")
        }
        "api.openai.com" if p.starts_with("/v1/") && openai_style(&p) => Some("OpenAI API"),
        "chatgpt.com" | "chat.openai.com" if p.starts_with("/backend-api/codex/") => {
            Some("ChatGPT (Codex) API")
        }
        "generativelanguage.googleapis.com"
            if p.contains(":generatecontent") || p.contains(":streamgeneratecontent") =>
        {
            Some("Gemini API")
        }
        h if h.ends_with("aiplatform.googleapis.com")
            && (p.contains(":generatecontent")
                || p.contains(":streamgeneratecontent")
                || p.contains(":rawpredict")
                || p.contains(":streamrawpredict")) =>
        {
            Some("Vertex AI")
        }
        "openrouter.ai" if p.starts_with("/api/v1/") && openai_style(&p) => Some("OpenRouter"),
        "api.mistral.ai" | "api.groq.com" | "api.x.ai" | "api.deepseek.com"
        | "api.together.xyz" | "api.fireworks.ai" | "api.cerebras.ai" | "api.perplexity.ai"
            if openai_style(&p) =>
        {
            Some("model API")
        }
        _ => None,
    }
}

/// Where a secret sits in `text` (byte range), what it looks like and its fingerprint.
fn secret_spans(text: &str, known: &[&str]) -> Vec<(usize, usize, &'static str, String)> {
    let mut spans: Vec<(usize, usize, &'static str, String)> = Vec::new();
    for s in SHAPES.iter() {
        for caps in s.re.captures_iter(text) {
            let Some(m) = caps.get(s.group) else { continue };
            let v = m.as_str().trim_end_matches(['.', ',', ';', ')']);
            if v.len() < 8 || is_placeholder(v) {
                continue;
            }
            let whole = caps.get(0).map(|w| w.as_str()).unwrap_or(v);
            if known
                .iter()
                .any(|k| k.len() >= 8 && (whole.contains(k) || k.contains(v)))
            {
                continue;
            }
            spans.push((m.start(), m.start() + v.len(), s.kind, fingerprint(v)));
        }
    }
    // Earliest first, longest first at the same start; drop anything overlapping a kept span.
    spans.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
    let mut kept: Vec<(usize, usize, &'static str, String)> = Vec::new();
    for sp in spans {
        if kept.last().map(|k| sp.0 < k.1).unwrap_or(false) {
            continue;
        }
        kept.push(sp);
    }
    kept
}

/// Replaces every unmanaged secret in `text` with `[parole: redacted <kind> <fingerprint>]`.
/// The marker contains "redacted", so a later pass (the same conversation sent again) skips it.
pub fn redact_text(text: &str, known: &[&str]) -> (String, Vec<OutboundFinding>) {
    let spans = secret_spans(text, known);
    if spans.is_empty() {
        return (text.to_string(), Vec::new());
    }
    let mut out = String::with_capacity(text.len());
    let mut findings: Vec<OutboundFinding> = Vec::new();
    let mut at = 0;
    for (start, end, kind, fp) in spans {
        out.push_str(&text[at..start]);
        out.push_str(&format!("[parole: redacted {} {}]", kind, fp));
        at = end;
        if !findings.iter().any(|f| f.fingerprint == fp) {
            findings.push(OutboundFinding { kind, fingerprint: fp });
        }
    }
    out.push_str(&text[at..]);
    (out, findings)
}

fn redact_json(v: &mut serde_json::Value, known: &[&str], findings: &mut Vec<OutboundFinding>) {
    match v {
        serde_json::Value::String(s) => {
            let (r, f) = redact_text(s, known);
            if !f.is_empty() {
                *s = r;
                for x in f {
                    if !findings.iter().any(|y| y.fingerprint == x.fingerprint) {
                        findings.push(x);
                    }
                }
            }
        }
        serde_json::Value::Array(a) => a.iter_mut().for_each(|x| redact_json(x, known, findings)),
        serde_json::Value::Object(o) => o.values_mut().for_each(|x| redact_json(x, known, findings)),
        _ => {}
    }
}

/// Result of checking a request to a model API.
#[derive(Debug, Clone)]
pub struct ModelScan {
    pub endpoint: &'static str,
    pub findings: Vec<OutboundFinding>,
    /// The body with every finding replaced, uncompressed. `None` when nothing was found or the
    /// body could not be decoded (see `undecodable`).
    pub redacted_body: Option<Vec<u8>>,
    /// The body uses an encoding Parole can't read (e.g. zstd, br), so it was not checked.
    pub undecodable: Option<String>,
}

/// Checks (and prepares a redacted copy of) a request to a model API. JSON bodies are parsed
/// and every string value is checked after unescaping, so keys split by `\n` or `\u` escapes
/// are still found; other bodies are checked as text.
pub fn scan_model_request(
    policy: &crate::policy::ModelPolicy,
    method: &str,
    host: &str,
    path_and_query: &str,
    content_encoding: Option<&str>,
    body: &[u8],
    known: &[&str],
) -> Option<ModelScan> {
    use crate::policy::ModelSecretMode;
    if policy.secrets == ModelSecretMode::Off || body.is_empty() {
        return None;
    }
    let clean_host = host.split(':').next().unwrap_or(host).to_ascii_lowercase();
    let path = path_and_query.split('?').next().unwrap_or(path_and_query);
    let endpoint = model_endpoint(method, &clean_host, path).or_else(|| {
        policy
            .extra_endpoints
            .iter()
            .any(|r| r.matches(method, &clean_host, &crate::policy::normalize_http_path(path)))
            .then_some("model endpoint ([model] extra_endpoints)")
    })?;
    let enc = content_encoding.unwrap_or("").trim().to_ascii_lowercase();
    let raw: Vec<u8> = match enc.as_str() {
        "" | "identity" => body.to_vec(),
        "gzip" | "x-gzip" => {
            let mut d = Vec::new();
            match flate2::read::GzDecoder::new(body)
                .take(64 * 1024 * 1024)
                .read_to_end(&mut d)
            {
                Ok(_) => d,
                Err(_) => return Some(undecodable(endpoint, &enc)),
            }
        }
        "deflate" => {
            let mut d = Vec::new();
            if flate2::read::ZlibDecoder::new(body)
                .take(64 * 1024 * 1024)
                .read_to_end(&mut d)
                .is_err()
            {
                d.clear();
                if flate2::read::DeflateDecoder::new(body)
                    .take(64 * 1024 * 1024)
                    .read_to_end(&mut d)
                    .is_err()
                {
                    return Some(undecodable(endpoint, &enc));
                }
            }
            d
        }
        other => return Some(undecodable(endpoint, other)),
    };
    let mut findings = Vec::new();
    let redacted = match serde_json::from_slice::<serde_json::Value>(&raw) {
        Ok(mut v) => {
            redact_json(&mut v, known, &mut findings);
            if findings.is_empty() {
                None
            } else {
                serde_json::to_vec(&v).ok()
            }
        }
        Err(_) => {
            let text = String::from_utf8_lossy(&raw);
            let (r, f) = redact_text(&text, known);
            findings = f;
            (!findings.is_empty()).then(|| r.into_bytes())
        }
    };
    if findings.is_empty() {
        return None;
    }
    Some(ModelScan {
        endpoint,
        findings,
        redacted_body: redacted,
        undecodable: None,
    })
}

fn undecodable(endpoint: &'static str, enc: &str) -> ModelScan {
    ModelScan {
        endpoint,
        findings: Vec::new(),
        redacted_body: None,
        undecodable: Some(enc.to_string()),
    }
}

/// Text views of a body worth scanning: as sent, decompressed (gzip/deflate), form/percent
/// decoded, and JSON-unescaped (`\uXXXX`, `\n`, `\/`).
pub fn body_views(body: &[u8], content_encoding: Option<&str>) -> Vec<String> {
    let mut raw = body.to_vec();
    let enc = content_encoding.unwrap_or("").trim().to_ascii_lowercase();
    let gz_magic = raw.len() > 2 && raw[0] == 0x1f && raw[1] == 0x8b;
    if enc == "gzip" || enc == "x-gzip" || gz_magic {
        let mut d = Vec::new();
        if flate2::read::GzDecoder::new(&body[..])
            .take(32 * 1024 * 1024)
            .read_to_end(&mut d)
            .is_ok()
        {
            raw = d;
        }
    } else if enc == "deflate" {
        let mut d = Vec::new();
        let zlib_ok = flate2::read::ZlibDecoder::new(&body[..])
            .take(32 * 1024 * 1024)
            .read_to_end(&mut d)
            .is_ok();
        if !zlib_ok {
            d.clear();
        }
        if zlib_ok
            || flate2::read::DeflateDecoder::new(&body[..])
                .take(32 * 1024 * 1024)
                .read_to_end(&mut d)
                .is_ok()
        {
            raw = d;
        }
    }
    let text = String::from_utf8_lossy(&raw).into_owned();
    let mut views = vec![text.clone()];
    if text.contains('%') || text.contains('+') {
        let plus = text.replace('+', " ");
        if let Ok(d) = urlencoding::decode(&plus) {
            if d != text {
                views.push(d.into_owned());
            }
        }
    }
    if text.contains('\\') {
        let u = json_unescape(&text);
        if u != text {
            views.push(u);
        }
    }
    views
}

/// Decodes JSON string escapes anywhere in `s` (`\uXXXX` with surrogate pairs, `\n`, `\t`,
/// `\/`, `\"`, `\\`). Not a JSON parser: it works on fragments and invalid JSON too.
pub fn json_unescape(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    let hex4 = |cs: &[char]| -> Option<u32> {
        if cs.len() < 4 {
            return None;
        }
        let st: String = cs[..4].iter().collect();
        u32::from_str_radix(&st, 16).ok()
    };
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() {
            match chars[i + 1] {
                'u' => {
                    if let Some(hi) = hex4(&chars[i + 2..]) {
                        let mut consumed = 6;
                        let cp = if (0xD800..0xDC00).contains(&hi)
                            && chars.get(i + 6) == Some(&'\\')
                            && chars.get(i + 7) == Some(&'u')
                        {
                            match hex4(&chars[i + 8..]) {
                                Some(lo) if (0xDC00..0xE000).contains(&lo) => {
                                    consumed = 12;
                                    0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                                }
                                _ => hi,
                            }
                        } else {
                            hi
                        };
                        out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
                        i += consumed;
                        continue;
                    }
                }
                'n' => {
                    out.push('\n');
                    i += 2;
                    continue;
                }
                'r' => {
                    out.push('\r');
                    i += 2;
                    continue;
                }
                't' => {
                    out.push('\t');
                    i += 2;
                    continue;
                }
                c @ ('/' | '"' | '\\') => {
                    out.push(c);
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// Checks one request. `None` when the mode is off, the request is not a message, or nothing
/// secret-shaped is in it.
pub fn check_request(
    policy: &OutboundPolicy,
    method: &str,
    host: &str,
    path_and_query: &str,
    content_encoding: Option<&str>,
    body: &[u8],
    known: &[&str],
) -> Option<OutboundHit> {
    if policy.secrets == OutboundSecretMode::Off || body.is_empty() {
        return None;
    }
    let clean_host = host.split(':').next().unwrap_or(host).to_ascii_lowercase();
    let path = path_and_query.split('?').next().unwrap_or(path_and_query);
    let endpoint = message_endpoint(method, &clean_host, path).or_else(|| {
        policy
            .extra_endpoints
            .iter()
            .any(|r| r.matches(method, &clean_host, &crate::policy::normalize_http_path(path)))
            .then_some("message endpoint ([outbound] extra_endpoints)")
    })?;
    let mut findings: Vec<OutboundFinding> = Vec::new();
    for view in body_views(body, content_encoding) {
        for f in find_unmanaged_secrets(&view, known) {
            if !findings.iter().any(|x| x.fingerprint == f.fingerprint) {
                findings.push(f);
            }
        }
    }
    if findings.is_empty() {
        None
    } else {
        Some(OutboundHit {
            mode: policy.secrets,
            endpoint,
            findings,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_shapes_and_masks_them() {
        let pg = "pp0123456789abcdefghijklmnopqrstu";
        let text = format!(
            "creds: ghp_{} and\ndb.internal:5432:app:admin:{}\npostgres://app:hunter2hunter2@db/app",
            "a".repeat(36),
            pg
        );
        let f = find_unmanaged_secrets(&text, &[]);
        let kinds: Vec<&str> = f.iter().map(|x| x.kind).collect();
        assert!(kinds.contains(&"GitHub token"), "{:?}", f);
        assert!(kinds.contains(&"pgpass entry"), "{:?}", f);
        assert!(kinds.contains(&"URL with password"), "{:?}", f);
        for x in &f {
            assert!(!x.fingerprint.contains(pg));
            assert!(!x.fingerprint.contains("hunter2hunter2"));
            assert!(x.fingerprint.contains("sha256 "));
        }
    }

    #[test]
    fn skips_phantoms_and_placeholders() {
        let ph = "ghp_parole_abcdefghijklmnopqrstuvwxyz012";
        let text = format!("token {} and AKIAIOSFODNN7EXAMPLE", ph);
        assert!(find_unmanaged_secrets(&text, &[ph]).is_empty());
    }

    #[test]
    fn json_unescape_decodes_u_escapes() {
        let s: String = "ghp_abc".chars().map(|c| format!("\\u{:04x}", c as u32)).collect();
        assert_eq!(json_unescape(&s), "ghp_abc");
        assert_eq!(json_unescape("a\\/b\\n\\ud83d\\ude00"), "a/b\n\u{1F600}");
    }

    #[test]
    fn endpoints() {
        assert!(message_endpoint("POST", "slack.com", "/api/chat.postMessage").is_some());
        assert!(message_endpoint("POST", "hooks.slack.com", "/services/T/B/x").is_some());
        assert!(message_endpoint("POST", "api.github.com", "/repos/o/r/issues/1/comments").is_some());
        assert!(message_endpoint("POST", "api.sendgrid.com", "/v3/mail/send").is_some());
        assert!(message_endpoint("GET", "slack.com", "/api/chat.postMessage").is_none());
        assert!(message_endpoint("POST", "api.github.com", "/repos/o/r/git/refs").is_none());
    }

    #[test]
    fn model_endpoints_are_recognised() {
        assert_eq!(model_endpoint("POST", "api.anthropic.com", "/v1/messages"), Some("Anthropic API"));
        assert_eq!(model_endpoint("POST", "api.openai.com", "/v1/responses"), Some("OpenAI API"));
        assert_eq!(
            model_endpoint("POST", "chatgpt.com", "/backend-api/codex/responses"),
            Some("ChatGPT (Codex) API")
        );
        assert!(model_endpoint("POST", "generativelanguage.googleapis.com", "/v1beta/models/gemini-3-pro:streamGenerateContent").is_some());
        assert!(model_endpoint("GET", "api.anthropic.com", "/v1/messages").is_none());
        assert!(model_endpoint("POST", "api.anthropic.com", "/v1/files").is_none());
        assert!(model_endpoint("POST", "api.github.com", "/v1/messages").is_none());
    }

    #[test]
    fn model_request_secrets_are_redacted_inside_json_strings() {
        let policy = crate::policy::ModelPolicy::default();
        let gh = "ghp_0123456789abcdefghijABCDEFGHIJ0123456789";
        let pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAAB\n-----END OPENSSH PRIVATE KEY-----";
        let phantom = "ghp_PAROLEPHANTOMaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let body = format!(
            r#"{{"model":"claude","messages":[{{"role":"user","content":[{{"type":"tool_result","content":"token={gh}\nkey:\n{pem}\nfake={phantom}"}}]}}]}}"#
        );
        let scan = scan_model_request(&policy, "POST", "api.anthropic.com:443", "/v1/messages?beta=true", None, body.as_bytes(), &[phantom]).unwrap();
        assert_eq!(scan.endpoint, "Anthropic API");
        assert_eq!(scan.findings.len(), 2, "{:?}", scan.findings);
        let out = String::from_utf8(scan.redacted_body.unwrap()).unwrap();
        assert!(!out.contains(gh));
        assert!(!out.contains("b3BlbnNzaC1rZXktdjE"));
        assert!(out.contains(phantom), "phantoms stay");
        assert!(out.contains("[parole: redacted GitHub token ghp_"));
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["model"], "claude");
        // Sending the redacted conversation again finds nothing new.
        assert!(scan_model_request(&policy, "POST", "api.anthropic.com", "/v1/messages", None, out.as_bytes(), &[phantom]).is_none());
    }

    #[test]
    fn model_request_gzip_and_unknown_encodings() {
        use std::io::Write;
        let policy = crate::policy::ModelPolicy::default();
        let body = br#"{"input":"postgres://app:S3cretPassw0rd@db.internal/prod"}"#;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(body).unwrap();
        let gz = gz.finish().unwrap();
        let scan = scan_model_request(&policy, "POST", "api.openai.com", "/v1/responses", Some("gzip"), &gz, &[]).unwrap();
        let out = String::from_utf8(scan.redacted_body.unwrap()).unwrap();
        assert!(!out.contains("S3cretPassw0rd"));
        assert!(out.contains("postgres://app:[parole: redacted URL with password"));
        let z = scan_model_request(&policy, "POST", "api.openai.com", "/v1/responses", Some("zstd"), b"xx", &[]).unwrap();
        assert_eq!(z.undecodable.as_deref(), Some("zstd"));
        let off = crate::policy::ModelPolicy { secrets: crate::policy::ModelSecretMode::Off, ..Default::default() };
        assert!(scan_model_request(&off, "POST", "api.openai.com", "/v1/responses", None, body, &[]).is_none());
    }

}
