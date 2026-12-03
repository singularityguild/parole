use anyhow::{anyhow, Result};
use hmac::{Hmac, Mac};
use http::HeaderMap;
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone)]
pub struct ParsedSigV4Auth {
    pub access_key_id: String,
    pub date_stamp: String,
    pub region: String,
    pub service: String,
    pub signed_headers: Vec<String>,
    pub signature: String,
}

pub fn parse_sigv4_authorization(header_val: &str) -> Option<ParsedSigV4Auth> {
    let rest = header_val.trim().strip_prefix("AWS4-HMAC-SHA256")?;
    let mut credential = None;
    let mut signed_headers = None;
    let mut signature = None;

    for part in rest.split(',') {
        let part = part.trim();
        if let Some(v) = part.strip_prefix("Credential=") {
            credential = Some(v.trim());
        } else if let Some(v) = part.strip_prefix("SignedHeaders=") {
            signed_headers = Some(v.trim());
        } else if let Some(v) = part.strip_prefix("Signature=") {
            signature = Some(v.trim());
        }
    }

    let cred_parts: Vec<&str> = credential?.split('/').collect();
    if cred_parts.len() != 5 || cred_parts[4] != "aws4_request" {
        return None;
    }

    let sh: Vec<String> = signed_headers?
        .split(';')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    Some(ParsedSigV4Auth {
        access_key_id: cred_parts[0].to_string(),
        date_stamp: cred_parts[1].to_string(),
        region: cred_parts[2].to_string(),
        service: cred_parts[3].to_string(),
        signed_headers: sh,
        signature: signature?.to_string(),
    })
}

pub fn compute_sigv4_authorization(
    method: &str,
    path_and_query: &str,
    headers: &HeaderMap,
    body: &[u8],
    parsed: &ParsedSigV4Auth,
    real_access_key: &str,
    real_secret_key: &str,
) -> Result<(String, String)> {
    let amz_date = headers
        .get("x-amz-date")
        .and_then(|v| v.to_str().ok())
        .or_else(|| headers.get("date").and_then(|v| v.to_str().ok()))
        .ok_or_else(|| anyhow!("SigV4 request missing x-amz-date or date header"))?;

    let existing_payload_hdr = headers
        .get("x-amz-content-sha256")
        .and_then(|v| v.to_str().ok());

    let payload_hash = match existing_payload_hdr {
        Some("UNSIGNED-PAYLOAD") => "UNSIGNED-PAYLOAD".to_string(),
        _ => sha256_hex(body),
    };

    let (raw_path, raw_query) = match path_and_query.split_once('?') {
        Some((p, q)) => (p, q),
        None => (path_and_query, ""),
    };

    let canonical_uri = canonicalize_uri_path(raw_path);
    let canonical_query = canonicalize_query_string(raw_query);

    let mut signed_headers = parsed.signed_headers.clone();
    signed_headers.sort();
    signed_headers.dedup();

    let mut canonical_headers = String::new();
    for h_name in &signed_headers {
        let val = if h_name == "x-amz-content-sha256" {
            payload_hash.clone()
        } else {
            let vals: Vec<String> = headers
                .get_all(h_name.as_str())
                .iter()
                .filter_map(|v| v.to_str().ok())
                .map(collapse_whitespace)
                .collect();
            vals.join(",")
        };
        canonical_headers.push_str(h_name);
        canonical_headers.push(':');
        canonical_headers.push_str(&val);
        canonical_headers.push('\n');
    }

    let signed_headers_str = signed_headers.join(";");
    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        canonical_uri,
        canonical_query,
        canonical_headers,
        signed_headers_str,
        payload_hash
    );

    let scope = format!(
        "{}/{}/{}/aws4_request",
        parsed.date_stamp, parsed.region, parsed.service
    );
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{}",
        amz_date,
        scope,
        sha256_hex(canonical_request.as_bytes())
    );

    let signing_key = derive_signing_key(
        real_secret_key,
        &parsed.date_stamp,
        &parsed.region,
        &parsed.service,
    )?;
    let signature = hex::encode(hmac_sha256(&signing_key, string_to_sign.as_bytes())?);

    let auth_header = format!(
        "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
        real_access_key, scope, signed_headers_str, signature
    );

    Ok((auth_header, payload_hash))
}

fn derive_signing_key(
    secret: &str,
    date_stamp: &str,
    region: &str,
    service: &str,
) -> Result<Vec<u8>> {
    let k_secret = format!("AWS4{}", secret);
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes())?;
    let k_region = hmac_sha256(&k_date, region.as_bytes())?;
    let k_service = hmac_sha256(&k_region, service.as_bytes())?;
    hmac_sha256(&k_service, b"aws4_request")
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let mut mac =
        HmacSha256::new_from_slice(key).map_err(|_| anyhow!("invalid HMAC key length"))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

fn collapse_whitespace(s: &str) -> String {
    s.trim().split_whitespace().collect::<Vec<_>>().join(" ")
}

fn canonicalize_uri_path(path: &str) -> String {
    if path.is_empty() {
        return "/".to_string();
    }
    path.split('/')
        .map(|seg| aws_uri_encode(seg, true))
        .collect::<Vec<_>>()
        .join("/")
}

fn canonicalize_query_string(query: &str) -> String {
    if query.is_empty() {
        return String::new();
    }
    let mut pairs: Vec<(String, String)> = query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|part| match part.split_once('=') {
            Some((k, v)) => {
                let dk = urlencoding::decode(k).unwrap_or_else(|_| k.into());
                let dv = urlencoding::decode(v).unwrap_or_else(|_| v.into());
                (aws_uri_encode(&dk, true), aws_uri_encode(&dv, true))
            }
            None => {
                let dk = urlencoding::decode(part).unwrap_or_else(|_| part.into());
                (aws_uri_encode(&dk, true), String::new())
            }
        })
        .collect();
    pairs.sort();
    pairs
        .into_iter()
        .map(|(k, v)| format!("{}={}", k, v))
        .collect::<Vec<_>>()
        .join("&")
}

fn aws_uri_encode(input: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if unreserved || (!encode_slash && b == b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}
