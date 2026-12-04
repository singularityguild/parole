use crate::sigv4::{compute_sigv4_authorization, parse_sigv4_authorization};
use crate::policy::InjectionPolicy;
use crate::vault::{host_matches_pattern, ProviderKind, SecretRecord};
use anyhow::Result;
use base64::{
    engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL},
    Engine as _,
};
use bytes::Bytes;
use flate2::read::{DeflateDecoder, GzDecoder};
use http::{HeaderMap, HeaderValue};
use std::io::Read;

#[derive(Debug, Clone)]
pub enum CredentialTransform {
    /// No phantom credentials appeared in this request.
    Passthrough,
    /// Credentials were legitimately injected or signed for an authorized host.
    Injected {
        secret_names: Vec<String>,
        providers: Vec<ProviderKind>,
        sigv4_signed: bool,
    },
    /// Agent tried to send a phantom credential (raw, base64, base64url, hex, or URL-encoded)
    /// to an unauthorized destination host.
    ExfiltrationBlocked {
        secret_name: String,
        provider: ProviderKind,
        attempted_host: String,
        allowed_hosts: Vec<String>,
        encoding_detected: &'static str,
    },
}

/// Generates evasion-resistant encodings of a token, including all three 3-byte phase alignments
/// for Base64 and Base64URL so `cat .env | base64` is caught regardless of byte offset in `.env`.
pub fn generate_evasion_signatures(token: &str) -> Vec<(&'static str, String)> {
    let mut sigs = Vec::with_capacity(11);
    if token.len() < 8 {
        sigs.push(("raw", token.to_string()));
        return sigs;
    }

    sigs.push(("raw", token.to_string()));
    sigs.push(("hex_lower", hex::encode(token.as_bytes())));
    sigs.push(("hex_upper", hex::encode_upper(token.as_bytes())));

    // Full percent-encoding of ASCII bytes (e.g. %73%6b%5f...)
    let full_pct: String = token
        .bytes()
        .map(|b| format!("%{:02x}", b))
        .collect();
    sigs.push(("percent_encoded_lower", full_pct));
    let full_pct_up: String = token
        .bytes()
        .map(|b| format!("%{:02X}", b))
        .collect();
    sigs.push(("percent_encoded_upper", full_pct_up));

    // All 3 byte-offset phase alignments for Base64 & Base64URL (`cat .env | base64` defence)
    for pad_len in 0..3 {
        let mut buf = vec![b'X'; pad_len];
        buf.extend_from_slice(token.as_bytes());
        buf.extend_from_slice(b"XX");

        let b64 = B64.encode(&buf);
        let b64u = B64URL.encode(&buf);
        // Trim first 4 and last 4 base64 chars where neighbor padding bytes mix in
        if b64.len() > 12 {
            let core = &b64[4..b64.len() - 4];
            if core.len() >= 12 {
                sigs.push(("base64_aligned", core.to_string()));
            }
        }
        if b64u.len() > 12 {
            let core_u = &b64u[4..b64u.len() - 4];
            if core_u.len() >= 12 {
                sigs.push(("base64url_aligned", core_u.to_string()));
            }
        }
    }

    sigs
}

/// Cheap extra request-side signatures for the phantom scanner: the token written backwards and
/// rot13'd. Only used to spot phantoms leaving for unpinned hosts (tripwire signals); never for
/// injection.
pub fn extra_request_signatures(token: &str) -> Vec<(&'static str, String)> {
    if token.len() < 8 {
        return Vec::new();
    }
    let reversed: String = token.chars().rev().collect();
    let rot13: String = token
        .chars()
        .map(|c| match c {
            'a'..='m' | 'A'..='M' => ((c as u8) + 13) as char,
            'n'..='z' | 'N'..='Z' => ((c as u8) - 13) as char,
            _ => c,
        })
        .collect();
    let mut v = vec![("reversed", reversed)];
    if rot13 != token {
        v.push(("rot13", rot13));
    }
    v
}

/// Every form in which a real value is scrubbed from responses: raw, hex, percent-encoded, and
/// base64 / base64url both whole and at all three byte alignments (so `base64("Bearer <key>")`,
/// where the key starts mid-group, is caught as well as `base64(key)`). Longest first, so a
/// whole encoding is replaced before a core that is part of it.
pub fn response_scrub_patterns(value: &str) -> Vec<String> {
    let mut pats: Vec<String> = vec![
        value.to_string(),
        B64.encode(value.as_bytes()),
        B64.encode(value.as_bytes()).trim_end_matches('=').to_string(),
        B64URL.encode(value.as_bytes()),
        hex::encode(value.as_bytes()),
    ];
    if value.len() >= 8 {
        for (_, sig) in generate_evasion_signatures(value) {
            pats.push(sig);
        }
    }
    pats.retain(|p| p.len() >= 6);
    pats.sort_by_key(|p| std::cmp::Reverse(p.len()));
    pats.dedup();
    pats
}

/// JSON-unescapes `\uXXXX` (and `\/`, `\n`, ...) so a phantom written as escapes is still seen.
fn json_unescaped_view(s: &str) -> Option<String> {
    if !s.contains("\\") {
        return None;
    }
    let u = crate::outbound::json_unescape(s);
    if u == s {
        None
    } else {
        Some(u)
    }
}

/// A gzip/deflate request body (by `Content-Encoding` or the gzip magic bytes), decompressed
/// for scanning only (capped at 32 MiB).
fn decompressed_body_view(headers: &HeaderMap, body: &[u8]) -> Option<String> {
    let enc = headers
        .get(http::header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let gz = enc == "gzip" || enc == "x-gzip" || (body.len() > 2 && body[0] == 0x1f && body[1] == 0x8b);
    let mut out = Vec::new();
    let ok = if gz {
        GzDecoder::new(body).take(32 * 1024 * 1024).read_to_end(&mut out).is_ok()
    } else if enc == "deflate" {
        flate2::read::ZlibDecoder::new(body)
            .take(32 * 1024 * 1024)
            .read_to_end(&mut out)
            .is_ok()
            || {
                out.clear();
                DeflateDecoder::new(body).take(32 * 1024 * 1024).read_to_end(&mut out).is_ok()
            }
    } else {
        false
    };
    if ok && !out.is_empty() {
        Some(String::from_utf8_lossy(&out).chars().filter(|c| *c != '\r' && *c != '\n').collect())
    } else {
        None
    }
}

fn find_encoded_exfil(
    haystack: &str,
    signatures: &[(&'static str, String)],
) -> Option<&'static str> {
    for (label, needle) in signatures {
        if !needle.is_empty() && haystack.contains(needle.as_str()) {
            return Some(*label);
        }
    }
    None
}

/// Headers into which a phantom token is swapped for the real value by default. A phantom found
/// anywhere else (other headers, the query string, the body) is forwarded unchanged: swapping
/// it there would let an agent write the real key into data the service stores and later
/// returns in a form the response scrubber does not recognise (an issue body, a commit
/// message, base64 file contents).
pub const DEFAULT_INJECTION_HEADERS: &[&str] = &[
    "authorization",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "x-access-token",
    "x-api-token",
    "private-token",
    "x-goog-api-key",
];

pub fn inspect_and_inject_request(
    method: &str,
    host: &str,
    path_and_query: &mut String,
    headers: &mut HeaderMap,
    body: &mut Bytes,
    secrets: &[SecretRecord],
    extra_host_overrides: &std::collections::BTreeMap<String, Vec<String>>,
) -> Result<CredentialTransform> {
    inspect_and_inject_request_with(
        method,
        host,
        path_and_query,
        headers,
        body,
        secrets,
        extra_host_overrides,
        &InjectionPolicy::default(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn inspect_and_inject_request_with(
    method: &str,
    host: &str,
    path_and_query: &mut String,
    headers: &mut HeaderMap,
    body: &mut Bytes,
    secrets: &[SecretRecord],
    extra_host_overrides: &std::collections::BTreeMap<String, Vec<String>>,
    injection: &InjectionPolicy,
) -> Result<CredentialTransform> {
    if secrets.is_empty() {
        return Ok(CredentialTransform::Passthrough);
    }

    let clean_host = host.split(':').next().unwrap_or(host);
    let effective_hosts = |rec: &SecretRecord| -> Vec<String> {
        let mut h = rec.allowed_hosts.clone();
        if let Some(extra) = extra_host_overrides.get(&rec.name) {
            h.extend(extra.iter().cloned());
        }
        if let Some(extra_prov) = extra_host_overrides.get(rec.provider.as_str()) {
            h.extend(extra_prov.iter().cloned());
        }
        h
    };

    let host_allowed = |rec: &SecretRecord| -> bool {
        let allowed = effective_hosts(rec);
        allowed
            .iter()
            .any(|pat| host_matches_pattern(clean_host, pat))
    };

    let mut matched_secrets: Vec<String> = Vec::new();
    let mut matched_providers: Vec<ProviderKind> = Vec::new();
    let mut sigv4_signed = false;

    // 1. Check AWS SigV4 Authorization header first
    if let Some(auth_val) = headers
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
    {
        if let Some(parsed_sigv4) = parse_sigv4_authorization(&auth_val) {
            if let Some(access_rec) = secrets
                .iter()
                .find(|s| s.phantom_token == parsed_sigv4.access_key_id)
            {
                if !host_allowed(access_rec) {
                    return Ok(CredentialTransform::ExfiltrationBlocked {
                        secret_name: access_rec.name.clone(),
                        provider: access_rec.provider,
                        attempted_host: clean_host.to_string(),
                        allowed_hosts: effective_hosts(access_rec),
                        encoding_detected: "aws_sigv4_credential",
                    });
                }

                let secret_rec = access_rec
                    .paired_key
                    .as_ref()
                    .and_then(|pk| secrets.iter().find(|s| &s.name == pk))
                    .or_else(|| {
                        secrets
                            .iter()
                            .find(|s| s.provider == ProviderKind::AwsSecretKey)
                    });

                if let Some(sec_rec) = secret_rec {
                    // STS session credentials (e.g. vaulted from an AssumeRole response) carry a
                    // session token in `x-amz-security-token`, which is part of the signature.
                    // Only swapped here, while re-signing, and only on the token's pinned hosts.
                    if let Some(tok) = headers
                        .get("x-amz-security-token")
                        .and_then(|v| v.to_str().ok())
                        .map(|s| s.to_string())
                    {
                        if let Some(tok_rec) = secrets.iter().find(|s| s.phantom_token == tok) {
                            if host_allowed(tok_rec) {
                                headers.insert(
                                    "x-amz-security-token",
                                    HeaderValue::from_str(&tok_rec.real_value)?,
                                );
                                push_unique(&mut matched_secrets, tok_rec.name.clone());
                            }
                        }
                    }
                    if !headers.contains_key(http::header::HOST) {
                        if let Ok(hv) = HeaderValue::from_str(clean_host) {
                            headers.insert(http::header::HOST, hv);
                        }
                    }

                    let (new_auth, payload_hash) = compute_sigv4_authorization(
                        method,
                        path_and_query,
                        headers,
                        body,
                        &parsed_sigv4,
                        &access_rec.real_value,
                        &sec_rec.real_value,
                    )?;
                    headers.insert(
                        http::header::AUTHORIZATION,
                        HeaderValue::from_str(&new_auth)?,
                    );
                    if headers.contains_key("x-amz-content-sha256") {
                        headers.insert(
                            "x-amz-content-sha256",
                            HeaderValue::from_str(&payload_hash)?,
                        );
                    }

                    matched_secrets.push(access_rec.name.clone());
                    matched_secrets.push(sec_rec.name.clone());
                    matched_providers.push(ProviderKind::AwsAccessKey);
                    sigv4_signed = true;
                }
            }
        }
    }

    // 2. Scan Basic Auth Base64 headers (Stripe SDKs & `curl -u $KEY:`)
    if let Some(auth_val) = headers
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
    {
        if let Some(b64_part) = auth_val.strip_prefix("Basic ") {
            if let Ok(decoded_bytes) = B64.decode(b64_part.trim()) {
                if let Ok(mut decoded_str) = String::from_utf8(decoded_bytes) {
                    let mut changed = false;
                    for rec in secrets {
                        if decoded_str.contains(&rec.phantom_token) {
                            if !host_allowed(rec) {
                                return Ok(CredentialTransform::ExfiltrationBlocked {
                                    secret_name: rec.name.clone(),
                                    provider: rec.provider,
                                    attempted_host: clean_host.to_string(),
                                    allowed_hosts: effective_hosts(rec),
                                    encoding_detected: "http_basic_base64",
                                });
                            }
                            decoded_str = decoded_str.replace(&rec.phantom_token, &rec.real_value);
                            changed = true;
                            push_unique(&mut matched_secrets, rec.name.clone());
                            if !matched_providers.contains(&rec.provider) {
                                matched_providers.push(rec.provider);
                            }
                        }
                    }
                    if changed {
                        let reencoded = format!("Basic {}", B64.encode(decoded_str.as_bytes()));
                        headers.insert(
                            http::header::AUTHORIZATION,
                            HeaderValue::from_str(&reencoded)?,
                        );
                    }
                }
            }
        }
    }

    // 3. Scan path/query, all headers, and body across all evasion encodings
    // Also strip newline-stripped base64 in body (`base64` on macOS/Linux wraps at 76 chars!)
    let body_utf8_norm: Option<String> = if !body.is_empty() {
        std::str::from_utf8(body)
            .ok()
            .map(|s| s.chars().filter(|c| *c != '\r' && *c != '\n').collect())
    } else {
        None
    };
    // Detection-only views of the body: decompressed (gzip/deflate) and JSON-unescaped.
    let mut body_extra_views: Vec<String> = Vec::new();
    if !body.is_empty() {
        let lossy: String = String::from_utf8_lossy(body)
            .chars()
            .filter(|c| *c != '\r' && *c != '\n')
            .collect();
        if let Some(d) = decompressed_body_view(headers, body) {
            if let Some(u) = json_unescaped_view(&d) {
                body_extra_views.push(u);
            }
            body_extra_views.push(d);
        }
        if let Some(u) = json_unescaped_view(&lossy) {
            body_extra_views.push(u);
        }
        if body_utf8_norm.is_none() {
            body_extra_views.push(lossy);
        }
    }

    for rec in secrets {
        let sigs = generate_evasion_signatures(&rec.phantom_token);
        let allowed = host_allowed(rec);

        // Extra detection-only checks (reversed, rot13, decompressed and JSON-unescaped bodies):
        // they can only block, never inject.
        if !allowed {
            let mut extra = sigs.clone();
            extra.extend(extra_request_signatures(&rec.phantom_token));
            let rare = extra_request_signatures(&rec.phantom_token);
            let hit = find_encoded_exfil(path_and_query, &rare)
                .or_else(|| {
                    headers.iter().find_map(|(_, v)| {
                        v.to_str().ok().and_then(|s| find_encoded_exfil(s, &rare))
                    })
                })
                .or_else(|| body_utf8_norm.as_deref().and_then(|b| find_encoded_exfil(b, &rare)))
                .or_else(|| {
                    body_extra_views.iter().find_map(|v| {
                        find_encoded_exfil(v, &extra).map(|e| match e {
                            "raw" => "decoded_body",
                            other => other,
                        })
                    })
                });
            if let Some(enc) = hit {
                return Ok(CredentialTransform::ExfiltrationBlocked {
                    secret_name: rec.name.clone(),
                    provider: rec.provider,
                    attempted_host: clean_host.to_string(),
                    allowed_hosts: effective_hosts(rec),
                    encoding_detected: enc,
                });
            }
        }

        // Path & query
        if let Some(enc) = find_encoded_exfil(path_and_query, &sigs) {
            if !allowed {
                return Ok(CredentialTransform::ExfiltrationBlocked {
                    secret_name: rec.name.clone(),
                    provider: rec.provider,
                    attempted_host: clean_host.to_string(),
                    allowed_hosts: effective_hosts(rec),
                    encoding_detected: enc,
                });
            }
            if injection.allows_query(&rec.name) && path_and_query.contains(&rec.phantom_token) {
                *path_and_query = path_and_query.replace(&rec.phantom_token, &rec.real_value);
                push_unique(&mut matched_secrets, rec.name.clone());
                if !matched_providers.contains(&rec.provider) {
                    matched_providers.push(rec.provider);
                }
            }
        }

        // Headers
        for (h_name, h_val) in headers.iter_mut() {
            let inject_here = injection.allows_header(h_name.as_str());
            if let Ok(s) = h_val.to_str() {
                if let Some(enc) = find_encoded_exfil(s, &sigs) {
                    if !allowed {
                        return Ok(CredentialTransform::ExfiltrationBlocked {
                            secret_name: rec.name.clone(),
                            provider: rec.provider,
                            attempted_host: clean_host.to_string(),
                            allowed_hosts: effective_hosts(rec),
                            encoding_detected: enc,
                        });
                    }
                    if inject_here && s.contains(&rec.phantom_token) {
                        let replaced = s.replace(&rec.phantom_token, &rec.real_value);
                        if let Ok(new_hv) = HeaderValue::from_str(&replaced) {
                            *h_val = new_hv;
                            push_unique(&mut matched_secrets, rec.name.clone());
                            if !matched_providers.contains(&rec.provider) {
                                matched_providers.push(rec.provider);
                            }
                        }
                    }
                }
            }
        }

        // Body (checks raw body AND newline-joined base64 wraps!)
        if let Some(ref norm_body) = body_utf8_norm {
            if let Some(enc) = find_encoded_exfil(norm_body, &sigs) {
                if !allowed {
                    return Ok(CredentialTransform::ExfiltrationBlocked {
                        secret_name: rec.name.clone(),
                        provider: rec.provider,
                        attempted_host: clean_host.to_string(),
                        allowed_hosts: effective_hosts(rec),
                        encoding_detected: enc,
                    });
                }
                if let Ok(orig_body_str) = std::str::from_utf8(body) {
                    if injection.allows_body(&rec.name) && orig_body_str.contains(&rec.phantom_token) {
                        let replaced = orig_body_str.replace(&rec.phantom_token, &rec.real_value);
                        *body = Bytes::from(replaced);
                        if headers.contains_key(http::header::CONTENT_LENGTH) {
                            if let Ok(cl) = HeaderValue::from_str(&body.len().to_string()) {
                                headers.insert(http::header::CONTENT_LENGTH, cl);
                            }
                        }
                        push_unique(&mut matched_secrets, rec.name.clone());
                        if !matched_providers.contains(&rec.provider) {
                            matched_providers.push(rec.provider);
                        }
                    }
                }
            }
        }
    }

    if matched_secrets.is_empty() {
        Ok(CredentialTransform::Passthrough)
    } else {
        Ok(CredentialTransform::Injected {
            secret_names: matched_secrets,
            providers: matched_providers,
            sigv4_signed,
        })
    }
}

/// Scrubs echoed real secrets from a UTF-8 string across raw, Base64, Base64URL, and Hex forms.
pub fn scrub_text_slice(input: &str, secrets: &[SecretRecord]) -> (String, bool) {
    let mut updated = input.to_string();
    let mut hit = false;

    for rec in secrets {
        if rec.real_value.len() < 6 {
            continue;
        }
        for pat in response_scrub_patterns(&rec.real_value) {
            if updated.contains(pat.as_str()) {
                updated = updated.replace(pat.as_str(), "[REDACTED_BY_PAROLE]");
                hit = true;
            }
        }
    }

    (updated, hit)
}

/// Scrubs upstream response headers (including `Location` redirects and `Set-Cookie`) and bodies
/// (transparently decompressing `gzip` / `deflate` payloads when needed so compressed secret
/// reflections cannot slip past UTF-8 inspection).
pub fn scrub_response(headers: &mut HeaderMap, body: &mut Bytes, secrets: &[SecretRecord]) -> bool {
    if secrets.is_empty() {
        return false;
    }
    let mut scrubbed = false;

    for (_name, val) in headers.iter_mut() {
        if let Ok(s) = val.to_str() {
            let (updated, hit) = scrub_text_slice(s, secrets);
            if hit {
                if let Ok(hv) = HeaderValue::from_str(&updated) {
                    *val = hv;
                    scrubbed = true;
                }
            }
        }
    }

    if body.is_empty() {
        return scrubbed;
    }

    let encoding = headers
        .get(http::header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    if encoding == "gzip" || encoding == "x-gzip" {
        let decoder = GzDecoder::new(&body[..]);
        let mut decompressed = Vec::new();
        // Cap decompression at 32 MiB against zip-bomb responses
        if decoder
            .take(32 * 1024 * 1024)
            .read_to_end(&mut decompressed)
            .is_ok()
        {
            if let Ok(s) = String::from_utf8(decompressed) {
                let (updated, hit) = scrub_text_slice(&s, secrets);
                if hit {
                    *body = Bytes::from(updated);
                    headers.remove(http::header::CONTENT_ENCODING);
                    headers.remove(http::header::TRANSFER_ENCODING);
                    if let Ok(cl) = HeaderValue::from_str(&body.len().to_string()) {
                        headers.insert(http::header::CONTENT_LENGTH, cl);
                    }
                    scrubbed = true;
                }
            }
        }
        return scrubbed;
    } else if encoding == "deflate" {
        let decoder = DeflateDecoder::new(&body[..]);
        let mut decompressed = Vec::new();
        if decoder
            .take(32 * 1024 * 1024)
            .read_to_end(&mut decompressed)
            .is_ok()
        {
            if let Ok(s) = String::from_utf8(decompressed) {
                let (updated, hit) = scrub_text_slice(&s, secrets);
                if hit {
                    *body = Bytes::from(updated);
                    headers.remove(http::header::CONTENT_ENCODING);
                    headers.remove(http::header::TRANSFER_ENCODING);
                    if let Ok(cl) = HeaderValue::from_str(&body.len().to_string()) {
                        headers.insert(http::header::CONTENT_LENGTH, cl);
                    }
                    scrubbed = true;
                }
            }
        }
        return scrubbed;
    }

    if let Ok(s) = std::str::from_utf8(body) {
        let (updated, hit) = scrub_text_slice(s, secrets);
        if hit {
            *body = Bytes::from(updated);
            if headers.contains_key(http::header::CONTENT_LENGTH) {
                if let Ok(cl) = HeaderValue::from_str(&body.len().to_string()) {
                    headers.insert(http::header::CONTENT_LENGTH, cl);
                }
            }
            scrubbed = true;
        }
    }

    scrubbed
}

fn push_unique(vec: &mut Vec<String>, item: String) {
    if !vec.contains(&item) {
        vec.push(item);
    }
}
