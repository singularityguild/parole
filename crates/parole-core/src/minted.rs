//! Finds credentials that an upstream API mints in a response (GitHub installation tokens,
//! Stripe restricted keys and webhook secrets, AWS STS session credentials, OAuth tokens…), so
//! the proxy can vault the real value and hand the agent a fresh phantom instead. Debug output
//! flowing back into the model is how most agent credential leaks happen; a key the agent never
//! saw cannot be leaked by it.
//!
//! Detection is deliberately conservative to avoid vaulting pagination cursors and ids:
//! - provider key shapes anywhere in the text (`ghs_…`, `github_pat_…`, `rk_live_…`,
//!   `whsec_…`, `sk-ant-…`, `xoxb-…`, `glpat-…`, `npm_…`, `lin_api_…`),
//! - JSON fields, form fields and XML elements whose *exact* name (case, `_` and `-` ignored)
//!   is a credential name (`token`, `access_token`, `secret`, `api_key`, `access_key`,
//!   `SecretAccessKey`, `SessionToken`, `password`, …) with a high-entropy value, and
//! - `AccessKeyId` fields holding an `AKIA…`/`ASIA…` id (paired with its secret key).

use regex::Regex;
use std::sync::OnceLock;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AwsRole {
    AccessKeyId,
    SecretAccessKey,
    SessionToken,
}

#[derive(Debug, Clone)]
pub struct MintedCandidate {
    pub value: String,
    /// Base for the vault name, e.g. `GITHUB_TOKEN` (stored as `GITHUB_TOKEN_MINTED_<id>`).
    pub base_name: String,
    /// What matched, for the audit entry: `github_token`, `json field 'token'`, …
    pub matched: String,
    pub aws: Option<AwsRole>,
}

struct KnownShape {
    re: Regex,
    base: &'static str,
    shape: &'static str,
}

fn known_shapes() -> &'static [KnownShape] {
    static S: OnceLock<Vec<KnownShape>> = OnceLock::new();
    S.get_or_init(|| {
        let k = |re: &str, base: &'static str, shape: &'static str| KnownShape {
            re: Regex::new(&format!(r"(?:^|[^A-Za-z0-9_])({})(?:[^A-Za-z0-9_]|$)", re)).unwrap(),
            base,
            shape,
        };
        vec![
            k(r"gh[pousr]_[A-Za-z0-9]{36,255}", "GITHUB_TOKEN", "github_token"),
            k(r"github_pat_[A-Za-z0-9_]{50,255}", "GITHUB_TOKEN", "github_token"),
            k(r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,255}", "STRIPE_KEY", "stripe_key"),
            k(r"whsec_[A-Za-z0-9]{20,255}", "STRIPE_WEBHOOK_SECRET", "stripe_webhook_secret"),
            k(r"sk-ant-[A-Za-z0-9\-]{20,255}", "ANTHROPIC_API_KEY", "anthropic_api_key"),
            k(r"sk-(?:proj|svcacct|admin)-[A-Za-z0-9\-]{20,255}", "OPENAI_API_KEY", "openai_api_key"),
            k(r"xox[bpar]-[A-Za-z0-9\-]{10,255}", "SLACK_TOKEN", "slack_token"),
            k(r"glpat-[A-Za-z0-9\-]{20,255}", "GITLAB_TOKEN", "gitlab_token"),
            k(r"npm_[A-Za-z0-9]{36}", "NPM_TOKEN", "npm_token"),
            k(r"lin_api_[A-Za-z0-9]{20,255}", "LINEAR_API_KEY", "linear_api_key"),
        ]
    })
}

fn akid_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"^(?:AKIA|ASIA)[A-Z0-9]{16}$").unwrap())
}

fn xml_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"<([A-Za-z_]+)>([^<\s]{8,4096})</([A-Za-z_]+)>").unwrap())
}

/// Normalised field names (lowercase, no `_`/`-`) that hold credentials.
const CREDENTIAL_FIELDS: &[&str] = &[
    "token",
    "accesstoken",
    "refreshtoken",
    "apitoken",
    "authtoken",
    "secret",
    "apikey",
    "accesskey",
    "secretkey",
    "secretaccesskey",
    "sessiontoken",
    "password",
    "privatekey",
    "accesskeyid",
];

fn norm_field(name: &str) -> String {
    name.chars()
        .filter(|c| *c != '_' && *c != '-')
        .flat_map(|c| c.to_lowercase())
        .collect()
}

fn shannon_entropy(s: &str) -> f64 {
    let mut counts = std::collections::HashMap::new();
    for c in s.chars() {
        *counts.entry(c).or_insert(0usize) += 1;
    }
    let n = s.chars().count() as f64;
    counts
        .values()
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

fn is_phantom_or_redacted(v: &str) -> bool {
    let l = v.to_ascii_lowercase();
    l.contains("parole") || l.contains("redacted")
}

fn known_shape_of(v: &str) -> Option<&'static KnownShape> {
    known_shapes().iter().find(|k| {
        k.re
            .captures(v)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str() == v)
            .unwrap_or(false)
    })
}

/// Does a value in a credential-named field look like a credential?
fn field_value_qualifies(norm: &str, v: &str) -> bool {
    if is_phantom_or_redacted(v) || v.contains("://") || v.chars().any(|c| c.is_whitespace()) {
        return false;
    }
    if !v.chars().all(|c| c.is_ascii_graphic()) {
        return false;
    }
    if norm == "accesskeyid" {
        return akid_re().is_match(v);
    }
    if known_shape_of(v).is_some() {
        return true;
    }
    let min_len = if norm == "password" { 12 } else { 16 };
    if v.len() < min_len || v.len() > 8192 {
        return false;
    }
    let has_alpha = v.chars().any(|c| c.is_ascii_alphabetic());
    let has_digit = v.chars().any(|c| c.is_ascii_digit());
    has_alpha && has_digit && shannon_entropy(v) >= 3.0
}

fn field_base(norm: &str, field: &str, host: &str) -> (String, Option<AwsRole>) {
    match norm {
        "accesskeyid" => ("AWS_ACCESS_KEY_ID".into(), Some(AwsRole::AccessKeyId)),
        "secretaccesskey" => ("AWS_SECRET_ACCESS_KEY".into(), Some(AwsRole::SecretAccessKey)),
        "sessiontoken" => ("AWS_SESSION_TOKEN".into(), Some(AwsRole::SessionToken)),
        _ => {
            let f: String = field
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' })
                .collect();
            (format!("{}_{}", host_slug(host), f), None)
        }
    }
}

/// `api.github.com` -> `GITHUB`, `api.example.test` -> `EXAMPLE`.
pub fn host_slug(host: &str) -> String {
    let h = host.split(':').next().unwrap_or(host).to_ascii_lowercase();
    let labels: Vec<&str> = h.split('.').collect();
    let pick = labels
        .iter()
        .take(labels.len().saturating_sub(1).max(1))
        .rev()
        .find(|l| !matches!(**l, "api" | "www" | "com" | "co" | "io"))
        .copied()
        .unwrap_or("UPSTREAM");
    pick.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' })
        .collect()
}

fn push(out: &mut Vec<MintedCandidate>, c: MintedCandidate) {
    if !out.iter().any(|o| o.value == c.value) {
        out.push(c);
    }
}

fn walk_json(v: &serde_json::Value, host: &str, out: &mut Vec<MintedCandidate>) {
    match v {
        serde_json::Value::Object(map) => {
            for (k, val) in map {
                if let serde_json::Value::String(s) = val {
                    let norm = norm_field(k);
                    if CREDENTIAL_FIELDS.contains(&norm.as_str()) && field_value_qualifies(&norm, s)
                    {
                        let (base, aws) = match known_shape_of(s) {
                            Some(k) => (k.base.to_string(), None),
                            None => field_base(&norm, k, host),
                        };
                        push(
                            out,
                            MintedCandidate {
                                value: s.clone(),
                                base_name: base,
                                matched: format!("json field '{}'", k),
                                aws,
                            },
                        );
                    }
                } else {
                    walk_json(val, host, out);
                }
            }
        }
        serde_json::Value::Array(a) => {
            for x in a {
                walk_json(x, host, out);
            }
        }
        _ => {}
    }
}

/// Finds minted credentials in a response body (already decompressed, UTF-8).
pub fn find_minted(text: &str, content_type: &str, host: &str) -> Vec<MintedCandidate> {
    let mut out = Vec::new();
    let ct = content_type.to_ascii_lowercase();
    let trimmed = text.trim_start();

    // 1. JSON
    if trimmed.starts_with('{') || trimmed.starts_with('[') || ct.contains("json") {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(text) {
            walk_json(&v, host, &mut out);
        }
    }

    // 2. Form-encoded (`access_token=…&scope=…`, GitHub's OAuth default)
    let looks_form = ct.contains("x-www-form-urlencoded")
        || (!text.is_empty()
            && text.len() < 64 * 1024
            && !text.trim().contains(char::is_whitespace)
            && text.contains('=')
            && !trimmed.starts_with('{')
            && !trimmed.starts_with('<'));
    if looks_form {
        for pair in text.trim().split('&') {
            let Some((k, v)) = pair.split_once('=') else { continue };
            let k = urlencoding::decode(k).map(|c| c.into_owned()).unwrap_or_default();
            let v = urlencoding::decode(&v.replace('+', " "))
                .map(|c| c.into_owned())
                .unwrap_or_default();
            let norm = norm_field(&k);
            if CREDENTIAL_FIELDS.contains(&norm.as_str()) && field_value_qualifies(&norm, &v) {
                let (base, aws) = match known_shape_of(&v) {
                    Some(ks) => (ks.base.to_string(), None),
                    None => field_base(&norm, &k, host),
                };
                push(
                    &mut out,
                    MintedCandidate {
                        value: v,
                        base_name: base,
                        matched: format!("form field '{}'", k),
                        aws,
                    },
                );
            }
        }
    }

    // 3. XML elements (AWS STS answers XML by default)
    if text.contains("</") {
        for c in xml_re().captures_iter(text) {
            let (open, val, close) = (&c[1], &c[2], &c[3]);
            if open != close {
                continue;
            }
            let norm = norm_field(open);
            if CREDENTIAL_FIELDS.contains(&norm.as_str()) && field_value_qualifies(&norm, val) {
                let (base, aws) = match known_shape_of(val) {
                    Some(ks) => (ks.base.to_string(), None),
                    None => field_base(&norm, open, host),
                };
                push(
                    &mut out,
                    MintedCandidate {
                        value: val.to_string(),
                        base_name: base,
                        matched: format!("xml element <{}>", open),
                        aws,
                    },
                );
            }
        }
    }

    // 4. Unambiguous provider key shapes anywhere (plain text, logs, any format)
    for ks in known_shapes() {
        for c in ks.re.captures_iter(text) {
            let v = &c[1];
            if is_phantom_or_redacted(v) {
                continue;
            }
            push(
                &mut out,
                MintedCandidate {
                    value: v.to_string(),
                    base_name: ks.base.to_string(),
                    matched: ks.shape.to_string(),
                    aws: None,
                },
            );
        }
    }
    out
}

/// Replaces every written form of `value` (raw, JSON-escaped, percent-encoded) in `text`.
pub fn replace_value(text: &str, value: &str, replacement: &str) -> String {
    let mut out = text.replace(value, replacement);
    if let Ok(js) = serde_json::to_string(value) {
        let inner = &js[1..js.len() - 1];
        if inner != value {
            out = out.replace(inner, replacement);
        }
    }
    let pct = urlencoding::encode(value);
    if pct != value {
        out = out.replace(pct.as_ref(), replacement);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_github_installation_token_in_json() {
        let body = r#"{"token":"ghs_16C7e42F292c6912E7710c838347Ae178B4a","expires_at":"2026-12-04T12:00:00Z","next_page_token":"CiAKGjBpNDd2Nmp2Zml2cXRjeTBkOTN4YTlqNjNz"}"#;
        let c = find_minted(body, "application/json", "api.github.com");
        assert_eq!(c.len(), 1, "{:?}", c);
        assert_eq!(c[0].base_name, "GITHUB_TOKEN");
    }

    #[test]
    fn ignores_ids_cursors_and_phantoms() {
        let body = r#"{"id":"ch_3NkP2LkdIwHu7ix20aBcDeFg","cursor":"eyJpZCI6MTIzNDU2Nzg5MH0abc123","token":"ghp_parole_aB3dEfGh1jKlMn0pQrStUvWxYz123","token_type":"bearer","password":"short1"}"#;
        assert!(find_minted(body, "application/json", "api.example.com").is_empty());
    }

    #[test]
    fn finds_aws_sts_xml_triplet() {
        let body = "<AssumeRoleResponse><Credentials><AccessKeyId>ASIAZ2X3Y4W5V6U7T8S9</AccessKeyId><SecretAccessKey>wJalrXUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKEY</SecretAccessKey><SessionToken>FwoGZXIvYXdzEJr1K2Ab3Cd4Ef5Gh6Ij7Kl8Mn9Op0Qr1St2Uv3Wx4Yz5</SessionToken><Expiration>2026-12-04T12:00:00Z</Expiration></Credentials></AssumeRoleResponse>";
        let c = find_minted(body, "text/xml", "sts.amazonaws.com");
        let roles: Vec<_> = c.iter().filter_map(|x| x.aws.clone()).collect();
        assert_eq!(roles.len(), 3, "{:?}", c);
    }

    #[test]
    fn finds_form_encoded_oauth_token() {
        let body = "access_token=gho_16C7e42F292c6912E7710c838347Ae178B4a&scope=repo&token_type=bearer";
        let c = find_minted(body, "application/x-www-form-urlencoded", "github.com");
        assert_eq!(c.len(), 1);
        assert!(c[0].value.starts_with("gho_"));
    }

    #[test]
    fn host_slugs() {
        assert_eq!(host_slug("api.github.com"), "GITHUB");
        assert_eq!(host_slug("api.example.test:443"), "EXAMPLE");
        assert_eq!(host_slug("localhost"), "LOCALHOST");
    }
}
