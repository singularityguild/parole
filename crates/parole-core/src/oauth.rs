//! OAuth broker for remote MCP servers and other OAuth-protected APIs (`parole oauth`).
//!
//! The agent never holds an OAuth refresh or access token. `parole oauth login` runs the
//! authorization code flow with PKCE in the user's browser (outside any sandbox), stores the
//! tokens in the encrypted vault as an OAuth secret, and the agent gets a phantom access token.
//! The proxy swaps the phantom for the real access token only on requests to the resource's
//! origin (scheme, host and port), refreshes it before expiry (once, under a per-secret lock),
//! and, when a maximum scope is set and the authorization server supports RFC 8693 token
//! exchange, injects a narrower token instead.
//!
//! Standards followed (MCP authorization 2025-11-25 and 2026-07-28 revisions):
//! - RFC 9728 protected resource metadata (`WWW-Authenticate: Bearer resource_metadata=…`, then
//!   the path-inserted and root well-known URIs), with the `resource` value checked.
//! - RFC 8414 / OpenID Connect discovery in the MCP order, `issuer` compared exactly.
//! - PKCE S256 only (RFC 7636); an AS that does not list `S256` is refused.
//! - RFC 8707 `resource` on authorization, token, refresh and exchange requests.
//! - RFC 9207 `iss` validated before the code is sent anywhere.
//! - Client ID Metadata Documents (CIMD) or a pre-registered client id bound to its issuer;
//!   Dynamic Client Registration (deprecated in MCP) is not implemented.
//! - Scopes preserved on step-up (a new login requests the union with the earlier scopes);
//!   refreshes never send `scope`, so the grant is not narrowed or widened by accident.
//! - RFC 8693 token exchange for narrowing, RFC 7009 revocation.

use crate::events::{EventVerdict, WiretapEvent};
use crate::pqc::parole_pq_tls_provider;
use crate::proxy::BrokerState;
use crate::vault::{SecretRecord, VaultStore};
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine as _};
use bytes::Bytes;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::client::legacy::{connect::HttpConnector, Client};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rand::RngCore;
use rustls::RootCertStore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tracing::warn;
use url::Url;
use zeroize::{Zeroize, Zeroizing};

/// Where Parole's Client ID Metadata Document is hosted by default (`--client-metadata-url`,
/// `$PAROLE_OAUTH_CLIENT_METADATA_URL` or `[oauth] client_metadata_url` override it).
pub const DEFAULT_CLIENT_METADATA_URL: &str = "https://parole.sh/oauth/client.json";
pub const TOKEN_EXCHANGE_GRANT: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
pub const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";
/// Refresh this long before the access token expires.
pub const REFRESH_MARGIN_SECS: i64 = 60;
/// Largest metadata or token response read from an authorization server.
const MAX_OAUTH_BODY: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientKind {
    /// `client_id` is the URL of a Client ID Metadata Document
    Cimd,
    /// `client_id` (and optional secret) registered with this issuer beforehand
    PreRegistered,
}

impl ClientKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ClientKind::Cimd => "cimd",
            ClientKind::PreRegistered => "pre_registered",
        }
    }
}

/// Everything Parole keeps about an OAuth grant besides the access token (which is the
/// secret's `real_value`). Lives inside the encrypted vault payload.
#[derive(Clone, Serialize, Deserialize, Zeroize)]
pub struct OAuthMeta {
    /// Canonical resource URI (RFC 8707 / RFC 9728 `resource`)
    #[zeroize(skip)]
    pub resource: String,
    /// Issuer the grant (and the client id) is bound to
    #[zeroize(skip)]
    pub issuer: String,
    #[zeroize(skip)]
    pub client_id: String,
    #[zeroize(skip)]
    pub client_kind: ClientKind,
    /// Secret of a confidential pre-registered client
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    /// Send the client secret in the form body instead of HTTP Basic
    #[zeroize(skip)]
    #[serde(default)]
    pub client_secret_post: bool,
    #[zeroize(skip)]
    pub token_endpoint: String,
    #[zeroize(skip)]
    #[serde(default)]
    pub revocation_endpoint: Option<String>,
    /// The AS lists the RFC 8693 token-exchange grant
    #[zeroize(skip)]
    #[serde(default)]
    pub token_exchange_supported: bool,
    /// Scopes the AS granted (or, when it did not say, the scopes requested)
    #[zeroize(skip)]
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Scopes requested at the last login (kept for step-up)
    #[zeroize(skip)]
    #[serde(default)]
    pub requested_scopes: Vec<String>,
    /// `parole oauth policy --max-scope`: what the agent's requests may carry
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_scope: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[zeroize(skip)]
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    #[zeroize(skip)]
    pub issued_at: DateTime<Utc>,
}

impl std::fmt::Debug for OAuthMeta {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthMeta")
            .field("resource", &self.resource)
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("client_kind", &self.client_kind)
            .field("client_secret", &self.client_secret.as_ref().map(|_| "[REDACTED]"))
            .field("token_endpoint", &self.token_endpoint)
            .field("scopes", &self.scopes)
            .field("max_scope", &self.max_scope)
            .field("refresh_token", &self.refresh_token.as_ref().map(|_| "[REDACTED]"))
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl OAuthMeta {
    /// True when the access token expires within [`REFRESH_MARGIN_SECS`] and can be refreshed.
    pub fn needs_refresh(&self, now: DateTime<Utc>) -> bool {
        self.refresh_token.is_some()
            && self
                .expires_at
                .map(|e| e - now <= ChronoDuration::seconds(REFRESH_MARGIN_SECS))
                .unwrap_or(false)
    }
}

// ---------------------------------------------------------------------------------------------
// URLs and origins
// ---------------------------------------------------------------------------------------------

/// Scheme, host and port of a URL; the unit the proxy pins an OAuth token to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    pub scheme: String,
    pub host: String,
    pub port: u16,
}

impl Origin {
    pub fn of(url: &str) -> Result<Origin> {
        let u = Url::parse(url).with_context(|| format!("invalid URL '{}'", url))?;
        let host = u
            .host_str()
            .ok_or_else(|| anyhow!("URL '{}' has no host", url))?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        let port = u
            .port_or_known_default()
            .ok_or_else(|| anyhow!("URL '{}' has no port", url))?;
        Ok(Origin {
            scheme: u.scheme().to_ascii_lowercase(),
            host,
            port,
        })
    }

    /// Does a proxied request (`scheme` plus `host[:port]` authority) go to this origin?
    pub fn matches_request(&self, scheme: &str, authority: &str) -> bool {
        let scheme = scheme.to_ascii_lowercase();
        if scheme != self.scheme {
            return false;
        }
        let a = authority.trim().to_ascii_lowercase();
        let (host, port) = if let Some(rest) = a.strip_prefix('[') {
            let (h, tail) = rest.split_once(']').unwrap_or((rest, ""));
            (h.to_string(), tail.strip_prefix(':').and_then(|p| p.parse::<u16>().ok()))
        } else {
            match a.rsplit_once(':') {
                Some((h, p)) if !h.contains(':') => (h.to_string(), p.parse::<u16>().ok()),
                _ => (a.clone(), None),
            }
        };
        let default_port = if scheme == "https" { 443 } else { 80 };
        host == self.host && port.unwrap_or(default_port) == self.port
    }
}

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    h.eq_ignore_ascii_case("localhost")
        || h.parse::<std::net::IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
}

/// Authorization servers and resources must use HTTPS; plain HTTP only to loopback (tests,
/// local development servers).
pub fn require_secure_url(url: &str) -> Result<Url> {
    let u = Url::parse(url).with_context(|| format!("invalid URL '{}'", url))?;
    match u.scheme() {
        "https" => Ok(u),
        "http" if u.host_str().map(is_loopback_host).unwrap_or(false) => Ok(u),
        _ => bail!("refusing non-HTTPS OAuth URL '{}' (plain HTTP is allowed only to loopback)", url),
    }
}

/// Canonical resource URI (MCP spec): absolute, no fragment, lowercase scheme and host, and
/// no trailing slash on a bare origin.
pub fn canonical_resource(url: &str) -> Result<String> {
    let mut u = require_secure_url(url)?;
    if u.fragment().is_some() {
        bail!("a resource URI must not contain a fragment: '{}'", url);
    }
    u.set_fragment(None);
    let mut s = u.to_string();
    if u.path() == "/" && u.query().is_none() {
        s.pop();
    }
    Ok(s)
}

/// `true` when `resource` (from protected resource metadata) covers `requested`: same origin,
/// and its path is `requested`'s path or a parent of it on a segment boundary.
fn resource_covers(resource: &str, requested: &str) -> bool {
    let (Ok(a), Ok(b)) = (Url::parse(resource), Url::parse(requested)) else {
        return false;
    };
    if Origin::of(resource).ok() != Origin::of(requested).ok() {
        return false;
    }
    let rp = a.path().trim_end_matches('/');
    let qp = b.path().trim_end_matches('/');
    rp.is_empty() || qp == rp || qp.starts_with(&format!("{}/", rp))
}

// ---------------------------------------------------------------------------------------------
// HTTP client
// ---------------------------------------------------------------------------------------------

pub struct HttpResp {
    pub status: StatusCode,
    pub headers: http::HeaderMap,
    pub body: Bytes,
}

type OAuthClient = Client<hyper_rustls::HttpsConnector<HttpConnector>, Full<Bytes>>;

/// Small HTTP client for metadata, token, exchange and revocation requests. It never goes
/// through a proxy, never follows redirects, and only talks HTTPS (or HTTP to loopback).
#[derive(Clone)]
pub struct OAuthHttp {
    client: OAuthClient,
    timeout: Duration,
}

impl OAuthHttp {
    pub fn new() -> Result<Self> {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls = rustls::ClientConfig::builder_with_provider(parole_pq_tls_provider())
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let https = HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_or_http()
            .enable_http1()
            .build();
        Ok(Self {
            client: Client::builder(TokioExecutor::new()).build(https),
            timeout: Duration::from_secs(20),
        })
    }

    async fn send(&self, req: Request<Full<Bytes>>) -> Result<HttpResp> {
        let uri = req.uri().to_string();
        let resp = tokio::time::timeout(self.timeout, self.client.request(req))
            .await
            .map_err(|_| anyhow!("timed out contacting {}", uri))?
            .map_err(|e| anyhow!("request to {} failed: {}", uri, e))?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = tokio::time::timeout(
            self.timeout,
            Limited::new(resp.into_body(), MAX_OAUTH_BODY).collect(),
        )
        .await
        .map_err(|_| anyhow!("timed out reading {}", uri))?
        .map_err(|e| anyhow!("reading {} failed: {}", uri, e))?
        .to_bytes();
        Ok(HttpResp { status, headers, body })
    }

    pub async fn get(&self, url: &str) -> Result<HttpResp> {
        require_secure_url(url)?;
        let req = Request::get(url)
            .header(http::header::ACCEPT, "application/json")
            .header(http::header::USER_AGENT, "parole-oauth")
            .body(Full::new(Bytes::new()))?;
        self.send(req).await
    }

    pub async fn post_form(
        &self,
        url: &str,
        params: &[(&str, &str)],
        basic: Option<(&str, &str)>,
    ) -> Result<HttpResp> {
        require_secure_url(url)?;
        let body = Zeroizing::new({
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            for (k, v) in params {
                ser.append_pair(k, v);
            }
            ser.finish()
        });
        let mut b = Request::post(url)
            .header(http::header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(http::header::ACCEPT, "application/json")
            .header(http::header::USER_AGENT, "parole-oauth");
        if let Some((id, secret)) = basic {
            // RFC 6749 §2.3.1: both parts are form-urlencoded before Basic encoding
            let enc = |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
            let cred = Zeroizing::new(format!("{}:{}", enc(id), enc(secret)));
            b = b.header(
                http::header::AUTHORIZATION,
                format!("Basic {}", B64.encode(cred.as_bytes())),
            );
        }
        let req = b.body(Full::new(Bytes::from(body.as_bytes().to_vec())))?;
        self.send(req).await
    }
}

// ---------------------------------------------------------------------------------------------
// Discovery
// ---------------------------------------------------------------------------------------------

/// Parameters of a `WWW-Authenticate: Bearer …` challenge.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BearerChallenge {
    pub resource_metadata: Option<String>,
    pub scope: Option<String>,
    pub error: Option<String>,
}

/// Parses the Bearer challenge in a `WWW-Authenticate` value (RFC 6750 §3, RFC 9728 §5.1).
pub fn parse_bearer_challenge(value: &str) -> Option<BearerChallenge> {
    let lower = value.to_ascii_lowercase();
    let start = lower.find("bearer")?;
    let mut rest = &value[start + "bearer".len()..];
    let mut out = BearerChallenge::default();
    loop {
        rest = rest.trim_start_matches(|c: char| c == ',' || c.is_whitespace());
        if rest.is_empty() {
            break;
        }
        let Some(eq) = rest.find('=') else { break };
        let key = rest[..eq].trim().to_ascii_lowercase();
        if key.contains(' ') {
            // Next challenge scheme (e.g. `Basic realm=…`): stop.
            break;
        }
        rest = &rest[eq + 1..];
        let val;
        if let Some(q) = rest.strip_prefix('"') {
            let mut s = String::new();
            let mut chars = q.char_indices();
            let mut end = q.len();
            while let Some((i, c)) = chars.next() {
                match c {
                    '\\' => {
                        if let Some((_, n)) = chars.next() {
                            s.push(n);
                        }
                    }
                    '"' => {
                        end = i + 1;
                        break;
                    }
                    _ => s.push(c),
                }
            }
            val = s;
            rest = &q[end.min(q.len())..];
        } else {
            let end = rest.find(',').unwrap_or(rest.len());
            val = rest[..end].trim().to_string();
            rest = &rest[end..];
        }
        match key.as_str() {
            "resource_metadata" => out.resource_metadata = Some(val),
            "scope" => out.scope = Some(val),
            "error" => out.error = Some(val),
            _ => {}
        }
    }
    Some(out)
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProtectedResourceMetadata {
    pub resource: String,
    #[serde(default)]
    pub authorization_servers: Vec<String>,
    #[serde(default)]
    pub scopes_supported: Option<Vec<String>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AuthServerMetadata {
    pub issuer: String,
    pub authorization_endpoint: Option<String>,
    pub token_endpoint: Option<String>,
    #[serde(default)]
    pub revocation_endpoint: Option<String>,
    #[serde(default)]
    pub code_challenge_methods_supported: Option<Vec<String>>,
    #[serde(default)]
    pub grant_types_supported: Option<Vec<String>>,
    #[serde(default)]
    pub response_types_supported: Option<Vec<String>>,
    #[serde(default)]
    pub scopes_supported: Option<Vec<String>>,
    #[serde(default)]
    pub authorization_response_iss_parameter_supported: Option<bool>,
    #[serde(default)]
    pub client_id_metadata_document_supported: Option<bool>,
    #[serde(default)]
    pub token_endpoint_auth_methods_supported: Option<Vec<String>>,
}

impl AuthServerMetadata {
    pub fn supports_token_exchange(&self) -> bool {
        self.grant_types_supported
            .as_ref()
            .map(|g| g.iter().any(|x| x == TOKEN_EXCHANGE_GRANT))
            .unwrap_or(false)
    }
}

#[derive(Debug, Clone)]
pub struct Discovery {
    /// Resource identifier used in `resource` parameters and for origin pinning
    pub resource: String,
    pub protected_resource: Option<ProtectedResourceMetadata>,
    pub auth_server: AuthServerMetadata,
    /// Scopes from the resource's 401 challenge (authoritative for the first request)
    pub challenged_scopes: Vec<String>,
}

fn split_scopes(s: &str) -> Vec<String> {
    s.split_whitespace().map(|x| x.to_string()).collect()
}

fn union_scopes(sets: &[&[String]]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for set in sets {
        for s in set.iter() {
            if !out.contains(s) {
                out.push(s.clone());
            }
        }
    }
    out
}

fn well_known_with_path(url: &Url, suffix: &str) -> String {
    let path = url.path().trim_end_matches('/');
    let origin = url.origin().ascii_serialization();
    if path.is_empty() {
        format!("{}/.well-known/{}", origin, suffix)
    } else {
        format!("{}/.well-known/{}{}", origin, suffix, path)
    }
}

async fn get_json<T: serde::de::DeserializeOwned>(http: &OAuthHttp, url: &str) -> Result<Option<T>> {
    let resp = http.get(url).await?;
    if !resp.status.is_success() {
        return Ok(None);
    }
    let v = serde_json::from_slice::<T>(&resp.body)
        .with_context(|| format!("{} did not return valid metadata JSON", url))?;
    Ok(Some(v))
}

/// Authorization server metadata for `issuer`, tried in the MCP order (RFC 8414 path
/// insertion, OIDC path insertion, OIDC path appending), rejecting any document whose
/// `issuer` is not identical to the one used to build the URL.
pub async fn discover_auth_server(http: &OAuthHttp, issuer: &str) -> Result<AuthServerMetadata> {
    let u = require_secure_url(issuer)?;
    let has_path = !u.path().trim_end_matches('/').is_empty();
    let mut candidates = vec![well_known_with_path(&u, "oauth-authorization-server")];
    candidates.push(well_known_with_path(&u, "openid-configuration"));
    if has_path {
        candidates.push(format!(
            "{}/.well-known/openid-configuration",
            issuer.trim_end_matches('/')
        ));
    }
    let mut last_err = None;
    for c in candidates {
        match get_json::<AuthServerMetadata>(http, &c).await {
            Ok(Some(meta)) => {
                if meta.issuer != issuer {
                    bail!(
                        "authorization server metadata at {} names issuer '{}', not '{}'; refusing it (RFC 8414 §3.3)",
                        c, meta.issuer, issuer
                    );
                }
                return Ok(meta);
            }
            Ok(None) => {}
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        anyhow!("no authorization server metadata found for issuer '{}'", issuer)
    }))
}

/// Discovers the resource's authorization server. `issuer_override` picks one of several
/// listed servers, or names the AS of an API that publishes no protected resource metadata.
pub async fn discover(
    http: &OAuthHttp,
    resource_url: &str,
    issuer_override: Option<&str>,
) -> Result<Discovery> {
    let requested = canonical_resource(resource_url)?;
    let req_url = Url::parse(&requested)?;

    // 1. Unauthenticated request: a 401 may carry `resource_metadata` and `scope`.
    let mut challenge = BearerChallenge::default();
    if let Ok(resp) = http.get(&requested).await {
        if resp.status == StatusCode::UNAUTHORIZED {
            for v in resp.headers.get_all(http::header::WWW_AUTHENTICATE) {
                if let Some(c) = v.to_str().ok().and_then(parse_bearer_challenge) {
                    challenge = c;
                    break;
                }
            }
        }
    }

    // 2. Protected resource metadata: header URL, else path-inserted, else root well-known.
    let mut candidates = Vec::new();
    if let Some(rm) = &challenge.resource_metadata {
        candidates.push(rm.clone());
    } else {
        let p = well_known_with_path(&req_url, "oauth-protected-resource");
        let root = format!("{}/.well-known/oauth-protected-resource", req_url.origin().ascii_serialization());
        candidates.push(p.clone());
        if p != root {
            candidates.push(root);
        }
    }
    let mut prm: Option<ProtectedResourceMetadata> = None;
    for c in &candidates {
        if let Ok(Some(m)) = get_json::<ProtectedResourceMetadata>(http, c).await {
            prm = Some(m);
            break;
        }
    }
    if let Some(m) = &prm {
        if !resource_covers(&m.resource, &requested) {
            bail!(
                "protected resource metadata names resource '{}', which does not cover '{}'; refusing it (RFC 9728 §3.3)",
                m.resource, requested
            );
        }
    }

    let issuer = match (issuer_override, &prm) {
        (Some(i), Some(m)) => {
            if !m.authorization_servers.iter().any(|a| a == i) {
                bail!(
                    "--issuer '{}' is not one of the resource's authorization servers {:?}",
                    i, m.authorization_servers
                );
            }
            i.to_string()
        }
        (Some(i), None) => i.to_string(),
        (None, Some(m)) => m
            .authorization_servers
            .first()
            .cloned()
            .ok_or_else(|| anyhow!("protected resource metadata lists no authorization_servers"))?,
        (None, None) => bail!(
            "{} publishes no OAuth protected resource metadata (RFC 9728); pass --issuer <authorization server URL>",
            requested
        ),
    };

    let as_meta = discover_auth_server(http, &issuer).await?;
    if as_meta.authorization_endpoint.is_none() || as_meta.token_endpoint.is_none() {
        bail!("authorization server '{}' metadata lacks authorization_endpoint or token_endpoint", issuer);
    }
    let s256 = as_meta
        .code_challenge_methods_supported
        .as_ref()
        .map(|m| m.iter().any(|x| x == "S256"))
        .unwrap_or(false);
    if !s256 {
        bail!(
            "authorization server '{}' does not advertise PKCE S256 (code_challenge_methods_supported); Parole refuses to log in without it",
            issuer
        );
    }
    if let Some(rt) = &as_meta.response_types_supported {
        if !rt.iter().any(|r| r == "code") {
            bail!("authorization server '{}' does not support response_type=code", issuer);
        }
    }

    let resource = match &prm {
        Some(m) => canonical_resource(&m.resource).unwrap_or_else(|_| m.resource.clone()),
        None => requested,
    };
    Ok(Discovery {
        resource,
        protected_resource: prm,
        auth_server: as_meta,
        challenged_scopes: challenge.scope.as_deref().map(split_scopes).unwrap_or_default(),
    })
}

// ---------------------------------------------------------------------------------------------
// Login (authorization code + PKCE, loopback redirect)
// ---------------------------------------------------------------------------------------------

/// Opens the authorization URL. Injectable so tests drive the flow headlessly.
pub trait Browser: Send + Sync {
    fn open(&self, url: &str) -> Result<()>;
}

/// `$PAROLE_OAUTH_BROWSER` (an executable given the URL as its only argument), else `open`
/// (macOS) / `xdg-open`. The URL is always printed so it can be opened by hand.
pub struct SystemBrowser;

impl Browser for SystemBrowser {
    fn open(&self, url: &str) -> Result<()> {
        eprintln!("Opening your browser to authorize Parole. If it does not open, visit:\n  {}", url);
        let program = std::env::var("PAROLE_OAUTH_BROWSER")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                if cfg!(target_os = "macos") {
                    "open".into()
                } else {
                    "xdg-open".into()
                }
            });
        std::process::Command::new(program)
            .arg(url)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .spawn()
            .context("could not launch a browser")?;
        Ok(())
    }
}

pub struct LoginRequest {
    pub resource: String,
    pub issuer: Option<String>,
    /// Extra scopes asked for on the command line
    pub scopes: Vec<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<Zeroizing<String>>,
    pub client_metadata_url: String,
    /// 0 for a random loopback port
    pub redirect_port: u16,
    pub timeout: Duration,
    /// The grant being replaced (step-up / re-login), if any
    pub previous: Option<OAuthMeta>,
}

pub struct LoginOutcome {
    pub access_token: Zeroizing<String>,
    pub meta: OAuthMeta,
    pub host_pin: String,
    pub refresh_token_issued: bool,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    #[serde(default)]
    token_type: Option<String>,
    #[serde(default)]
    expires_in: Option<i64>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    scope: Option<String>,
}

impl Drop for TokenResponse {
    fn drop(&mut self) {
        self.access_token.zeroize();
        if let Some(r) = self.refresh_token.as_mut() {
            r.zeroize();
        }
    }
}

fn random_b64url(n: usize) -> String {
    let mut buf = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut buf);
    B64URL.encode(&buf)
}

pub fn pkce_challenge(verifier: &str) -> String {
    B64URL.encode(Sha256::digest(verifier.as_bytes()))
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    crate::agents::ct_eq(a.as_bytes(), b.as_bytes())
}

fn oauth_error_message(resp: &HttpResp) -> String {
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap_or_default();
    let err = v.get("error").and_then(|x| x.as_str()).unwrap_or("unknown_error");
    match v.get("error_description").and_then(|x| x.as_str()) {
        Some(d) => format!("HTTP {} {}: {}", resp.status.as_u16(), err, d),
        None => format!("HTTP {} {}", resp.status.as_u16(), err),
    }
}

fn parse_token_response(resp: &HttpResp, what: &str) -> Result<TokenResponse> {
    if !resp.status.is_success() {
        bail!("{} failed: {}", what, oauth_error_message(resp));
    }
    let t: TokenResponse = serde_json::from_slice(&resp.body)
        .map_err(|_| anyhow!("{} returned an invalid token response", what))?;
    if let Some(tt) = &t.token_type {
        if !tt.eq_ignore_ascii_case("bearer") && !tt.eq_ignore_ascii_case("n_a") {
            bail!("{} returned token_type '{}'; only Bearer tokens are supported", what, tt);
        }
    }
    if t.access_token.is_empty() {
        bail!("{} returned an empty access token", what);
    }
    Ok(t)
}

/// Client authentication for token, exchange and revocation requests.
fn client_auth<'a>(meta: &'a OAuthMeta, params: &mut Vec<(&'static str, String)>) -> Option<(&'a str, &'a str)> {
    match &meta.client_secret {
        Some(secret) if !meta.client_secret_post => Some((meta.client_id.as_str(), secret.as_str())),
        Some(secret) => {
            params.push(("client_id", meta.client_id.clone()));
            params.push(("client_secret", secret.clone()));
            None
        }
        None => {
            params.push(("client_id", meta.client_id.clone()));
            None
        }
    }
}

async fn post_token(
    http: &OAuthHttp,
    meta: &OAuthMeta,
    url: &str,
    mut params: Vec<(&'static str, String)>,
) -> Result<HttpResp> {
    let basic = client_auth(meta, &mut params);
    let refs: Vec<(&str, &str)> = params.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let r = http.post_form(url, &refs, basic).await;
    for (_, v) in params.iter_mut() {
        v.zeroize();
    }
    r
}

struct CallbackParams(HashMap<String, String>);

async fn wait_for_callback(
    listener: tokio::net::TcpListener,
    timeout: Duration,
) -> Result<CallbackParams> {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<HashMap<String, String>>(1);
    let server = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else { break };
            let tx = tx.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let tx = tx.clone();
                    async move {
                        if req.method() != http::Method::GET || req.uri().path() != "/callback" {
                            return Ok::<_, hyper::Error>(
                                Response::builder()
                                    .status(StatusCode::NOT_FOUND)
                                    .body(Full::new(Bytes::from_static(b"not found")))
                                    .unwrap(),
                            );
                        }
                        let q: HashMap<String, String> = url::form_urlencoded::parse(
                            req.uri().query().unwrap_or("").as_bytes(),
                        )
                        .into_owned()
                        .collect();
                        let _ = tx.try_send(q);
                        Ok(Response::builder()
                            .status(StatusCode::OK)
                            .header(http::header::CONTENT_TYPE, "text/html; charset=utf-8")
                            .body(Full::new(Bytes::from_static(
                                b"<!doctype html><title>Parole</title><p>Parole received the authorization response. You can close this tab and return to the terminal.</p>",
                            )))
                            .unwrap())
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    let got = tokio::time::timeout(timeout, rx.recv()).await;
    server.abort();
    match got {
        Ok(Some(q)) => Ok(CallbackParams(q)),
        _ => bail!("timed out after {}s waiting for the browser to return to Parole", timeout.as_secs()),
    }
}

/// RFC 9207 §2.4 as tabled in the MCP authorization spec: compare a present `iss` exactly;
/// reject a missing one only when the AS advertises `authorization_response_iss_parameter_supported`.
pub fn validate_iss(expected: &str, advertised: bool, iss: Option<&str>) -> Result<()> {
    match iss {
        Some(i) if i == expected => Ok(()),
        Some(i) => bail!(
            "authorization response came from issuer '{}', expected '{}' (RFC 9207 mix-up protection); discarding it",
            i, expected
        ),
        None if advertised => bail!(
            "authorization server advertises the iss parameter but the response had none (RFC 9207); discarding it"
        ),
        None => Ok(()),
    }
}

/// Runs discovery and the authorization code flow with PKCE. Returns the tokens without
/// storing them; nothing here prints a token.
pub async fn login(http: &OAuthHttp, req: LoginRequest, browser: &dyn Browser) -> Result<LoginOutcome> {
    let disc = discover(http, &req.resource, req.issuer.as_deref()).await?;
    let asm = &disc.auth_server;
    let issuer = asm.issuer.clone();

    // Client: explicit pre-registered id > earlier pre-registered id for the same issuer >
    // CIMD when the AS supports it. Pre-registered credentials stay bound to their issuer.
    let (client_id, client_secret, client_kind) = if let Some(id) = &req.client_id {
        (id.clone(), req.client_secret.as_ref().map(|s| s.to_string()), ClientKind::PreRegistered)
    } else if let Some(prev) = req.previous.as_ref().filter(|p| p.client_kind == ClientKind::PreRegistered) {
        if prev.issuer != issuer {
            bail!(
                "the stored client id was registered with '{}' but the resource now uses '{}'; pass --client-id for the new authorization server",
                prev.issuer, issuer
            );
        }
        (prev.client_id.clone(), prev.client_secret.clone(), ClientKind::PreRegistered)
    } else if asm.client_id_metadata_document_supported == Some(true) {
        let u = Url::parse(&req.client_metadata_url).context("invalid client metadata URL")?;
        if u.scheme() != "https" || u.path().trim_end_matches('/').is_empty() {
            bail!("the client metadata document URL must be https with a path: '{}'", req.client_metadata_url);
        }
        (req.client_metadata_url.clone(), None, ClientKind::Cimd)
    } else {
        bail!(
            "authorization server '{}' does not support Client ID Metadata Documents and Parole does not use Dynamic Client Registration; register a client with it and pass --client-id",
            issuer
        );
    };
    let client_secret_post = client_secret.is_some()
        && asm
            .token_endpoint_auth_methods_supported
            .as_ref()
            .map(|m| !m.iter().any(|x| x == "client_secret_basic") && m.iter().any(|x| x == "client_secret_post"))
            .unwrap_or(false);

    // Scopes: keep what was requested before (step-up), add the challenge and the CLI ones;
    // with nothing at all, ask for the resource's scopes_supported.
    let prev_scopes: Vec<String> = req
        .previous
        .as_ref()
        .filter(|p| p.issuer == issuer)
        .map(|p| union_scopes(&[&p.requested_scopes, &p.scopes]))
        .unwrap_or_default();
    let mut scopes = union_scopes(&[&prev_scopes, &disc.challenged_scopes, &req.scopes]);
    if scopes.is_empty() {
        if let Some(s) = disc.protected_resource.as_ref().and_then(|p| p.scopes_supported.clone()) {
            scopes = s;
        }
    }
    let offline = "offline_access".to_string();
    if asm
        .scopes_supported
        .as_ref()
        .map(|s| s.contains(&offline))
        .unwrap_or(false)
        && !scopes.contains(&offline)
    {
        scopes.push(offline);
    }

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", req.redirect_port))
        .await
        .context("could not open the loopback redirect listener")?;
    let port = listener.local_addr()?.port();
    let redirect_uri = format!("http://127.0.0.1:{}/callback", port);
    let verifier = Zeroizing::new(random_b64url(32));
    let state = random_b64url(32);
    let expected_issuer = issuer.clone();

    let mut auth_url = require_secure_url(asm.authorization_endpoint.as_deref().unwrap_or_default())?;
    {
        let mut q = auth_url.query_pairs_mut();
        q.append_pair("response_type", "code");
        q.append_pair("client_id", &client_id);
        q.append_pair("redirect_uri", &redirect_uri);
        if !scopes.is_empty() {
            q.append_pair("scope", &scopes.join(" "));
        }
        q.append_pair("state", &state);
        q.append_pair("code_challenge", &pkce_challenge(&verifier));
        q.append_pair("code_challenge_method", "S256");
        q.append_pair("resource", &disc.resource);
    }

    let wait = tokio::spawn(wait_for_callback(listener, req.timeout));
    browser.open(auth_url.as_str())?;
    let cb = wait.await.map_err(|e| anyhow!("callback listener failed: {}", e))??;
    let params = cb.0;

    validate_iss(
        &expected_issuer,
        asm.authorization_response_iss_parameter_supported == Some(true),
        params.get("iss").map(|s| s.as_str()),
    )?;
    match params.get("state") {
        Some(s) if constant_time_eq(s, &state) => {}
        _ => bail!("authorization response state did not match; discarding it"),
    }
    if let Some(err) = params.get("error") {
        bail!(
            "authorization was not granted: {}{}",
            err,
            params
                .get("error_description")
                .map(|d| format!(" ({})", d))
                .unwrap_or_default()
        );
    }
    let code = Zeroizing::new(
        params
            .get("code")
            .cloned()
            .ok_or_else(|| anyhow!("authorization response carried no code"))?,
    );

    let token_endpoint = asm.token_endpoint.clone().unwrap_or_default();
    let mut meta = OAuthMeta {
        resource: disc.resource.clone(),
        issuer: issuer.clone(),
        client_id,
        client_kind,
        client_secret,
        client_secret_post,
        token_endpoint: token_endpoint.clone(),
        revocation_endpoint: asm.revocation_endpoint.clone(),
        token_exchange_supported: asm.supports_token_exchange(),
        scopes: Vec::new(),
        requested_scopes: scopes.clone(),
        max_scope: req.previous.as_ref().and_then(|p| p.max_scope.clone()),
        refresh_token: None,
        expires_at: None,
        issued_at: Utc::now(),
    };
    let resp = post_token(
        http,
        &meta,
        &token_endpoint,
        vec![
            ("grant_type", "authorization_code".into()),
            ("code", code.to_string()),
            ("redirect_uri", redirect_uri),
            ("code_verifier", verifier.to_string()),
            ("resource", disc.resource.clone()),
        ],
    )
    .await?;
    let tok = parse_token_response(&resp, "token request")?;
    meta.scopes = tok.scope.as_deref().map(split_scopes).unwrap_or_else(|| scopes.clone());
    meta.expires_at = tok.expires_in.map(|s| Utc::now() + ChronoDuration::seconds(s.max(0)));
    meta.refresh_token = tok.refresh_token.clone();
    let origin = Origin::of(&meta.resource)?;
    Ok(LoginOutcome {
        access_token: Zeroizing::new(tok.access_token.clone()),
        refresh_token_issued: meta.refresh_token.is_some(),
        meta,
        host_pin: origin.host,
    })
}

/// Refreshes an access token. `scope` is never sent, so the grant keeps its scopes; a
/// rotated refresh token replaces the old one.
pub async fn refresh_tokens(http: &OAuthHttp, meta: &OAuthMeta) -> Result<(Zeroizing<String>, OAuthMeta)> {
    let rt = meta
        .refresh_token
        .clone()
        .map(Zeroizing::new)
        .ok_or_else(|| anyhow!("no refresh token stored; run `parole oauth login` again"))?;
    let resp = post_token(
        http,
        meta,
        &meta.token_endpoint,
        vec![
            ("grant_type", "refresh_token".into()),
            ("refresh_token", rt.to_string()),
            ("resource", meta.resource.clone()),
        ],
    )
    .await?;
    let tok = parse_token_response(&resp, "refresh")?;
    let mut new_meta = meta.clone();
    if let Some(r) = &tok.refresh_token {
        new_meta.refresh_token = Some(r.clone());
    }
    if let Some(s) = &tok.scope {
        new_meta.scopes = split_scopes(s);
    }
    new_meta.expires_at = tok.expires_in.map(|s| Utc::now() + ChronoDuration::seconds(s.max(0)));
    new_meta.issued_at = Utc::now();
    Ok((Zeroizing::new(tok.access_token.clone()), new_meta))
}

/// RFC 8693: exchanges `subject` for an access token limited to `scopes` at the same resource.
pub async fn exchange_token(
    http: &OAuthHttp,
    meta: &OAuthMeta,
    subject: &str,
    scopes: &[String],
) -> Result<(Zeroizing<String>, Option<DateTime<Utc>>, Vec<String>)> {
    let resp = post_token(
        http,
        meta,
        &meta.token_endpoint,
        vec![
            ("grant_type", TOKEN_EXCHANGE_GRANT.into()),
            ("subject_token", subject.to_string()),
            ("subject_token_type", ACCESS_TOKEN_TYPE.into()),
            ("requested_token_type", ACCESS_TOKEN_TYPE.into()),
            ("scope", scopes.join(" ")),
            ("resource", meta.resource.clone()),
        ],
    )
    .await?;
    let tok = parse_token_response(&resp, "token exchange")?;
    let granted = tok.scope.as_deref().map(split_scopes).unwrap_or_else(|| scopes.to_vec());
    if let Some(extra) = granted.iter().find(|s| !scopes.contains(s)) {
        bail!("token exchange returned scope '{}' beyond the requested maximum", extra);
    }
    let exp = tok.expires_in.map(|s| Utc::now() + ChronoDuration::seconds(s.max(0)));
    Ok((Zeroizing::new(tok.access_token.clone()), exp, granted))
}

/// RFC 7009 revocation of one token. `Ok(false)` when the AS has no revocation endpoint.
pub async fn revoke_token(http: &OAuthHttp, meta: &OAuthMeta, token: &str, hint: &str) -> Result<bool> {
    let Some(endpoint) = meta.revocation_endpoint.clone() else {
        return Ok(false);
    };
    let resp = post_token(
        http,
        meta,
        &endpoint,
        vec![("token", token.to_string()), ("token_type_hint", hint.into())],
    )
    .await?;
    if !resp.status.is_success() {
        bail!("revocation failed: {}", oauth_error_message(&resp));
    }
    Ok(true)
}

// ---------------------------------------------------------------------------------------------
// Proxy-side broker
// ---------------------------------------------------------------------------------------------

struct NarrowedToken {
    scope_key: String,
    subject_fp: Vec<u8>,
    token: Zeroizing<String>,
    expires_at: Option<DateTime<Utc>>,
}

/// Refresh locks and the cache of narrowed (token-exchanged) tokens, held by `paroled`.
pub struct OAuthBroker {
    pub http: OAuthHttp,
    locks: parking_lot::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    narrowed: parking_lot::Mutex<HashMap<String, NarrowedToken>>,
}

impl OAuthBroker {
    pub fn new() -> Result<Self> {
        Ok(Self {
            http: OAuthHttp::new()?,
            locks: parking_lot::Mutex::new(HashMap::new()),
            narrowed: parking_lot::Mutex::new(HashMap::new()),
        })
    }

    fn lock_for(&self, name: &str) -> Arc<tokio::sync::Mutex<()>> {
        self.locks
            .lock()
            .entry(name.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    fn clear_narrowed(&self, name: &str) {
        self.narrowed.lock().remove(name);
    }

    /// Every narrowed token currently cached (for response scrubbing).
    pub fn narrowed_values(&self) -> Vec<(String, String)> {
        self.narrowed
            .lock()
            .iter()
            .map(|(k, v)| (k.clone(), v.token.to_string()))
            .collect()
    }
}

pub fn oauth_event(verdict: EventVerdict, name: &str, url: &str, reason: String, agent: Option<String>) -> WiretapEvent {
    let (host, path) = Url::parse(url)
        .map(|u| (u.host_str().unwrap_or("").to_string(), u.path().to_string()))
        .unwrap_or_default();
    WiretapEvent {
        timestamp: Utc::now(),
        verdict,
        method: "OAUTH".into(),
        host,
        path,
        status_code: 0,
        latency_ms: 0,
        secrets_used: vec![name.to_string()],
        sigv4_signed: false,
        response_scrubbed: false,
        reason,
        lease_id: None,
        upstream_kx: None,
        agent,
    }
}

/// Refreshes the OAuth secret `name` if it is about to expire (or always, with `force`).
/// Concurrent callers wait on one per-secret lock and then see the refreshed token, so a burst
/// of requests causes a single refresh. Returns whether this call refreshed.
pub async fn ensure_fresh(state: &Arc<BrokerState>, name: &str, force: bool) -> Result<bool> {
    let lock = state.oauth.lock_for(name);
    let _guard = lock.lock().await;
    let rec = state
        .secrets
        .read()
        .iter()
        .find(|s| s.name == name)
        .cloned()
        .ok_or_else(|| anyhow!("OAuth secret '{}' not found", name))?;
    let meta = rec
        .oauth
        .clone()
        .ok_or_else(|| anyhow!("'{}' is not an OAuth secret", name))?;
    if !force && !meta.needs_refresh(Utc::now()) {
        return Ok(false);
    }
    let (access, new_meta) = match refresh_tokens(&state.oauth.http, &meta).await {
        Ok(v) => v,
        Err(e) => {
            let reason = format!(
                "Refreshing OAuth token '{}' failed: {}. Run `parole oauth login {} --resource {}`",
                name, e, name, meta.resource
            );
            warn!("{}", reason);
            state.emit(oauth_event(EventVerdict::OauthError, name, &meta.token_endpoint, reason, None));
            return Err(e);
        }
    };

    // Persist first (a rotated refresh token must survive a daemon restart), then publish.
    let home = state.parole_home.clone();
    let (n, a, m) = (name.to_string(), access.to_string(), new_meta.clone());
    let persisted = tokio::task::spawn_blocking(move || {
        let r = VaultStore::open(&home).and_then(|v| v.update_oauth_secret(&n, &a, m));
        drop(Zeroizing::new(a));
        r
    })
    .await;
    if !matches!(persisted, Ok(Ok(_))) {
        warn!("refreshed OAuth token '{}' could not be written to the vault; it is held in memory only", name);
    }
    for s in state.secrets.write().iter_mut() {
        if s.name == name {
            s.real_value.zeroize();
            s.real_value = access.to_string();
            s.oauth = Some(new_meta.clone());
        }
    }
    state.oauth.clear_narrowed(name);
    let exp = new_meta
        .expires_at
        .map(|e| format!("expires {}", e.to_rfc3339()))
        .unwrap_or_else(|| "no expiry given".into());
    state.emit(oauth_event(
        EventVerdict::OauthRefreshed,
        name,
        &meta.token_endpoint,
        format!(
            "Refreshed OAuth access token for {} ({}; refresh token {})",
            meta.resource,
            exp,
            if new_meta.refresh_token != meta.refresh_token { "rotated" } else { "kept" }
        ),
        None,
    ));
    Ok(true)
}

/// Marks an OAuth secret's access token as expired after the resource rejected it, so the
/// next request refreshes it.
pub fn mark_stale(state: &BrokerState, name: &str) {
    for s in state.secrets.write().iter_mut() {
        if s.name == name {
            if let Some(m) = s.oauth.as_mut() {
                if m.refresh_token.is_some() {
                    m.expires_at = Some(Utc::now() - ChronoDuration::seconds(1));
                }
            }
        }
    }
    state.oauth.clear_narrowed(name);
}

pub enum Narrowing {
    /// No `--max-scope` policy
    NotRequested,
    /// Injected token comes from RFC 8693 exchange
    Narrowed { token: Zeroizing<String>, scopes: Vec<String> },
    /// Policy set but the AS has no token exchange: stored token passed through
    NotPossible,
}

/// The token to inject for `rec` under its `--max-scope` policy. An exchange error is returned
/// (the proxy fails closed rather than sending the broader token the policy excludes).
pub async fn narrowed_token(state: &Arc<BrokerState>, rec: &SecretRecord) -> Result<Narrowing> {
    let Some(meta) = rec.oauth.as_ref() else {
        return Ok(Narrowing::NotRequested);
    };
    let Some(max) = meta.max_scope.as_ref() else {
        return Ok(Narrowing::NotRequested);
    };
    if !meta.token_exchange_supported {
        return Ok(Narrowing::NotPossible);
    }
    let scope_key = max.join(" ");
    let fp = Sha256::digest(rec.real_value.as_bytes()).to_vec();
    let now = Utc::now();
    if let Some(c) = state.oauth.narrowed.lock().get(&rec.name) {
        let fresh = c
            .expires_at
            .map(|e| e - now > ChronoDuration::seconds(REFRESH_MARGIN_SECS))
            .unwrap_or(true);
        if c.scope_key == scope_key && c.subject_fp == fp && fresh {
            return Ok(Narrowing::Narrowed { token: c.token.clone(), scopes: max.clone() });
        }
    }
    let lock = state.oauth.lock_for(&format!("exchange:{}", rec.name));
    let _g = lock.lock().await;
    if let Some(c) = state.oauth.narrowed.lock().get(&rec.name) {
        if c.scope_key == scope_key && c.subject_fp == fp {
            return Ok(Narrowing::Narrowed { token: c.token.clone(), scopes: max.clone() });
        }
    }
    let (token, exp, granted) = exchange_token(&state.oauth.http, meta, &rec.real_value, max).await?;
    state.oauth.narrowed.lock().insert(
        rec.name.clone(),
        NarrowedToken { scope_key, subject_fp: fp, token: token.clone(), expires_at: exp },
    );
    Ok(Narrowing::Narrowed { token, scopes: granted })
}

/// JSON-RPC `tools/call` requests (single or batched) in an MCP Streamable HTTP POST body:
/// `(id, tool name, arguments)`.
pub fn mcp_tool_calls(body: &[u8]) -> Vec<(serde_json::Value, String, serde_json::Value)> {
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(body) else {
        return Vec::new();
    };
    let items: Vec<serde_json::Value> = match v {
        serde_json::Value::Array(a) => a,
        other => vec![other],
    };
    items
        .into_iter()
        .filter(|m| m.get("method").and_then(|x| x.as_str()) == Some("tools/call"))
        .filter_map(|m| {
            let params = m.get("params")?;
            let name = params.get("name")?.as_str()?.to_string();
            let args = params.get("arguments").cloned().unwrap_or(serde_json::json!({}));
            Some((m.get("id").cloned().unwrap_or(serde_json::Value::Null), name, args))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bearer_challenges() {
        let c = parse_bearer_challenge(
            r#"Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource", scope="files:read files:write", error="invalid_token""#,
        )
        .unwrap();
        assert_eq!(
            c.resource_metadata.as_deref(),
            Some("https://mcp.example.com/.well-known/oauth-protected-resource")
        );
        assert_eq!(c.scope.as_deref(), Some("files:read files:write"));
        assert_eq!(c.error.as_deref(), Some("invalid_token"));
        assert!(parse_bearer_challenge("Basic realm=\"x\"").is_none());
        let bare = parse_bearer_challenge("Bearer").unwrap();
        assert_eq!(bare, BearerChallenge::default());
    }

    #[test]
    fn origins_match_scheme_host_and_port() {
        let o = Origin::of("https://MCP.example.com/mcp").unwrap();
        assert!(o.matches_request("https", "mcp.example.com"));
        assert!(o.matches_request("https", "mcp.example.com:443"));
        assert!(!o.matches_request("http", "mcp.example.com"));
        assert!(!o.matches_request("https", "mcp.example.com:8443"));
        assert!(!o.matches_request("https", "evil.example.com"));
        let v6 = Origin::of("https://[::1]:8443/x").unwrap();
        assert!(v6.matches_request("https", "[::1]:8443"));
    }

    #[test]
    fn canonical_resource_rules() {
        assert_eq!(canonical_resource("https://MCP.example.com/").unwrap(), "https://mcp.example.com");
        assert_eq!(canonical_resource("https://mcp.example.com/mcp").unwrap(), "https://mcp.example.com/mcp");
        assert!(canonical_resource("https://mcp.example.com/mcp#frag").is_err());
        assert!(canonical_resource("http://mcp.example.com/mcp").is_err());
        assert!(canonical_resource("http://127.0.0.1:9/mcp").is_ok());
        assert!(resource_covers("https://a.example/api", "https://a.example/api/v1"));
        assert!(!resource_covers("https://a.example/api", "https://a.example/apix"));
        assert!(!resource_covers("https://b.example/api", "https://a.example/api"));
    }

    #[test]
    fn iss_validation_table() {
        let e = "https://as.example";
        assert!(validate_iss(e, true, Some(e)).is_ok());
        assert!(validate_iss(e, true, None).is_err());
        assert!(validate_iss(e, false, Some("https://evil.example")).is_err());
        assert!(validate_iss(e, false, Some("https://AS.example")).is_err(), "no case folding");
        assert!(validate_iss(e, false, None).is_ok());
    }

    #[test]
    fn pkce_s256_is_base64url_sha256_of_the_verifier() {
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mJ0kRmPDMDAd1MWpqv8UumF0g5fgvM"),
            "0pa0sd1UMwFQDXTDv7fFf5TWgTioKS2PiXZy8w3bF4E"
        );
    }

    #[test]
    fn finds_tools_call_in_single_and_batch_bodies() {
        let one = br#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"create_gist","arguments":{"a":1}}}"#;
        assert_eq!(mcp_tool_calls(one)[0].1, "create_gist");
        let batch = br#"[{"jsonrpc":"2.0","id":1,"method":"tools/list"},{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"x"}}]"#;
        assert_eq!(mcp_tool_calls(batch).len(), 1);
        assert!(mcp_tool_calls(b"not json").is_empty());
    }
}
