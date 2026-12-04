//! `parole oauth login|list|refresh|revoke|logout|policy`: OAuth grants brokered by Parole.
//! Tokens are only ever written to the encrypted vault; nothing here prints one.

use crate::daemon_server::send_control_request;
use anyhow::{anyhow, bail, Context, Result};
use chrono::Utc;
use clap::Subcommand;
use parole_core::audit::AuditLedger;
use parole_core::events::{ControlRequest, ControlResponse, EventVerdict, WiretapEvent};
use parole_core::oauth::{
    self, oauth_event, Browser, LoginRequest, OAuthHttp, SystemBrowser, DEFAULT_CLIENT_METADATA_URL,
};
use parole_core::vault::{SecretRecord, VaultStore};
use std::path::Path;
use std::time::Duration;
use zeroize::Zeroizing;

#[derive(Subcommand, Debug)]
pub enum OauthAction {
    /// Log in to an OAuth-protected MCP server or API in your browser; Parole keeps the tokens
    /// and the agent gets a phantom access token
    Login {
        /// Name for this grant (letters, digits, `_`, `-`, `.`)
        name: String,
        /// MCP server URL (`https://mcp.example.com/mcp`) or API base URL
        #[arg(long)]
        resource: String,
        /// Scopes to request (space-separated or repeated). Scopes of an earlier login of the
        /// same name are kept (step-up).
        #[arg(long = "scope")]
        scope: Vec<String>,
        /// Authorization server issuer: picks one of several, or names the AS of an API that
        /// publishes no protected resource metadata
        #[arg(long)]
        issuer: Option<String>,
        /// Pre-registered client id (default: Parole's Client ID Metadata Document)
        #[arg(long = "client-id")]
        client_id: Option<String>,
        /// Environment variable holding the pre-registered client's secret (never on argv)
        #[arg(long = "client-secret-env")]
        client_secret_env: Option<String>,
        /// URL of the Client ID Metadata Document to use as client_id (default:
        /// $PAROLE_OAUTH_CLIENT_METADATA_URL, `[oauth] client_metadata_url` in the global
        /// parole.toml, or https://parole.sh/oauth/client.json)
        #[arg(long = "client-metadata-url")]
        client_metadata_url: Option<String>,
        /// Fixed loopback port for the redirect (default: random)
        #[arg(long, default_value_t = 0)]
        port: u16,
        /// Seconds to wait for the browser to come back
        #[arg(long, default_value_t = 300)]
        timeout: u64,
    },
    /// List OAuth grants (never shows token values)
    List {
        #[arg(long)]
        json: bool,
    },
    /// Refresh an access token now (through paroled when it is running)
    Refresh { name: String },
    /// Revoke the tokens at the authorization server (RFC 7009) and remove them locally
    Revoke { name: String },
    /// Remove the tokens locally without contacting the authorization server
    Logout { name: String },
    /// Limit the scope of tokens sent to the resource (RFC 8693 token exchange when the
    /// authorization server supports it)
    Policy {
        name: String,
        /// Maximum scopes the agent's requests may carry (space-separated or repeated)
        #[arg(long = "max-scope")]
        max_scope: Vec<String>,
        /// Remove the limit
        #[arg(long)]
        clear: bool,
    },
}

pub async fn cmd_oauth(home: &Path, action: OauthAction) -> Result<()> {
    match action {
        OauthAction::Login {
            name,
            resource,
            scope,
            issuer,
            client_id,
            client_secret_env,
            client_metadata_url,
            port,
            timeout,
        } => {
            let browser = SystemBrowser;
            login(
                home,
                LoginArgs {
                    name,
                    resource,
                    scope,
                    issuer,
                    client_id,
                    client_secret_env,
                    client_metadata_url,
                    port,
                    timeout,
                },
                &browser,
            )
            .await
        }
        OauthAction::List { json } => list(home, json),
        OauthAction::Refresh { name } => refresh(home, &name).await,
        OauthAction::Revoke { name } => revoke(home, &name).await,
        OauthAction::Logout { name } => logout(home, &name).await,
        OauthAction::Policy {
            name,
            max_scope,
            clear,
        } => policy(home, &name, max_scope, clear).await,
    }
}

fn validate_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        bail!("OAuth grant names use letters, digits, '_', '-' and '.' (at most 64)");
    }
    Ok(())
}

fn split_all(v: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for s in v.iter().flat_map(|x| x.split_whitespace()) {
        if !out.iter().any(|o| o == s) {
            out.push(s.to_string());
        }
    }
    out
}

fn oauth_record(vault: &VaultStore, name: &str) -> Result<SecretRecord> {
    let rec = vault
        .get_by_name(name)?
        .ok_or_else(|| anyhow!("no OAuth grant named '{}' (see `parole oauth list`)", name))?;
    if rec.oauth.is_none() {
        bail!("'{}' is an ordinary secret, not an OAuth grant", name);
    }
    Ok(rec)
}

/// Records an OAuth event in the signed audit log: through paroled when it runs (one writer
/// keeps the hash chain linear), directly otherwise.
async fn record(home: &Path, ev: WiretapEvent) {
    if send_control_request(home, &ControlRequest::RecordExternalEvent { event: ev.clone() })
        .await
        .is_ok()
    {
        return;
    }
    if let Err(e) = AuditLedger::open(home).and_then(|l| l.append(&ev)) {
        eprintln!("warning: could not write the audit entry: {}", e);
    }
}

async fn reload(home: &Path) {
    let _ = send_control_request(home, &ControlRequest::ReloadVault).await;
}

fn resolve_client_metadata_url(home: &Path, flag: Option<String>) -> String {
    if let Some(f) = flag.filter(|s| !s.trim().is_empty()) {
        return f;
    }
    if let Ok(e) = std::env::var("PAROLE_OAUTH_CLIENT_METADATA_URL") {
        if !e.trim().is_empty() {
            return e;
        }
    }
    // Global policy only: a project parole.toml cannot pick the client identity.
    if let Ok(raw) = std::fs::read_to_string(home.join("parole.toml")) {
        if let Ok(v) = raw.parse::<toml::Value>() {
            if let Some(u) = v
                .get("oauth")
                .and_then(|o| o.get("client_metadata_url"))
                .and_then(|u| u.as_str())
            {
                return u.to_string();
            }
        }
    }
    DEFAULT_CLIENT_METADATA_URL.to_string()
}

pub struct LoginArgs {
    pub name: String,
    pub resource: String,
    pub scope: Vec<String>,
    pub issuer: Option<String>,
    pub client_id: Option<String>,
    pub client_secret_env: Option<String>,
    pub client_metadata_url: Option<String>,
    pub port: u16,
    pub timeout: u64,
}

pub async fn login(home: &Path, args: LoginArgs, browser: &dyn Browser) -> Result<()> {
    validate_name(&args.name)?;
    let vault = VaultStore::open(home)?;
    let previous = match vault.get_by_name(&args.name)? {
        Some(r) if r.oauth.is_none() => bail!(
            "'{}' already holds an ordinary secret; pick another name for the OAuth grant",
            args.name
        ),
        Some(r) => r.oauth.clone(),
        None => None,
    };
    let client_secret = match &args.client_secret_env {
        Some(var) => Some(Zeroizing::new(
            std::env::var(var).with_context(|| format!("${} is not set", var))?,
        )),
        None => None,
    };
    if client_secret.is_some() && args.client_id.is_none() {
        bail!("--client-secret-env needs --client-id");
    }
    let http = OAuthHttp::new()?;
    let out = oauth::login(
        &http,
        LoginRequest {
            resource: args.resource.clone(),
            issuer: args.issuer.clone(),
            scopes: split_all(&args.scope),
            client_id: args.client_id.clone(),
            client_secret,
            client_metadata_url: resolve_client_metadata_url(home, args.client_metadata_url.clone()),
            redirect_port: args.port,
            timeout: Duration::from_secs(args.timeout.clamp(10, 3600)),
            previous,
        },
        browser,
    )
    .await?;

    let meta = out.meta.clone();
    let rec = vault.upsert_oauth_secret(&args.name, &out.access_token, vec![out.host_pin.clone()], meta.clone())?;
    reload(home).await;
    let expiry = meta
        .expires_at
        .map(|e| e.to_rfc3339())
        .unwrap_or_else(|| "not given".into());
    record(
        home,
        oauth_event(
            EventVerdict::OauthIssued,
            &args.name,
            &meta.token_endpoint,
            format!(
                "OAuth grant for {} issued by {} (client {} {}, scopes [{}], access token expires {}, refresh token {})",
                meta.resource,
                meta.issuer,
                meta.client_kind.as_str(),
                meta.client_id,
                meta.scopes.join(" "),
                expiry,
                if out.refresh_token_issued { "issued" } else { "not issued" }
            ),
            None,
        ),
    )
    .await;

    println!("\x1b[1;32m✓ Stored OAuth grant {}\x1b[0m [oauth | {}]", rec.name, vault.crypto_suite());
    println!("  Resource:      {}", meta.resource);
    println!("  Issuer:        {}", meta.issuer);
    println!("  Client:        {} ({})", meta.client_id, meta.client_kind.as_str());
    println!("  Scopes:        {}", if meta.scopes.is_empty() { "(none given)".into() } else { meta.scopes.join(" ") });
    println!("  Expires:       {}", expiry);
    println!(
        "  Refresh token: {}",
        if out.refresh_token_issued {
            "held by Parole (refreshed automatically)"
        } else {
            "not issued; run `parole oauth login` again when the token expires"
        }
    );
    if !meta.token_exchange_supported {
        println!("  Token exchange (RFC 8693): not supported by this authorization server, so `parole oauth policy --max-scope` cannot narrow tokens");
    }
    println!("  Pinned origin: {}", meta.resource);
    println!("  Phantom token: \x1b[36m{}\x1b[0m", rec.phantom_token);
    println!();
    println!("  Agents send it as `Authorization: Bearer <phantom>` through Parole's proxy; `parole run` also exports {}=<phantom>.", rec.name);
    println!("  Remote MCP client config (e.g. .mcp.json):");
    println!(
        "    {{\"mcpServers\": {{\"{}\": {{\"type\": \"http\", \"url\": \"{}\", \"headers\": {{\"Authorization\": \"Bearer {}\"}}}}}}}}",
        rec.name, meta.resource, rec.phantom_token
    );
    Ok(())
}

fn list(home: &Path, json: bool) -> Result<()> {
    let vault = VaultStore::open(home)?;
    let grants: Vec<SecretRecord> = vault
        .list_secrets()?
        .into_iter()
        .filter(|s| s.oauth.is_some())
        .collect();
    let now = Utc::now();
    if json {
        let items: Vec<serde_json::Value> = grants
            .iter()
            .map(|s| {
                let m = s.oauth.as_ref().unwrap();
                serde_json::json!({
                    "name": s.name,
                    "resource": m.resource,
                    "issuer": m.issuer,
                    "client_id": m.client_id,
                    "client_kind": m.client_kind.as_str(),
                    "scopes": m.scopes,
                    "max_scope": m.max_scope,
                    "expires_at": m.expires_at,
                    "has_refresh_token": m.refresh_token.is_some(),
                    "token_exchange_supported": m.token_exchange_supported,
                    "revocation_supported": m.revocation_endpoint.is_some(),
                    "phantom_token": s.phantom_token,
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&items)?);
        return Ok(());
    }
    if grants.is_empty() {
        println!("No OAuth grants. Run `parole oauth login <name> --resource <url>`.");
        return Ok(());
    }
    for s in grants {
        let m = s.oauth.as_ref().unwrap();
        let exp = match m.expires_at {
            Some(e) if e > now => format!("in {}s", (e - now).num_seconds()),
            Some(_) => "expired".into(),
            None => "unknown".into(),
        };
        println!("\x1b[1m{}\x1b[0m  {}", s.name, m.resource);
        println!("  issuer {}  client {} ({})", m.issuer, m.client_id, m.client_kind.as_str());
        println!(
            "  scopes [{}]  max-scope {}  expires {}  refresh {}  exchange {}  revoke {}",
            m.scopes.join(" "),
            m.max_scope.as_ref().map(|v| format!("[{}]", v.join(" "))).unwrap_or_else(|| "-".into()),
            exp,
            if m.refresh_token.is_some() { "yes" } else { "no" },
            if m.token_exchange_supported { "yes" } else { "no" },
            if m.revocation_endpoint.is_some() { "yes" } else { "no" },
        );
        println!("  phantom \x1b[36m{}\x1b[0m", s.phantom_token);
    }
    Ok(())
}

async fn refresh(home: &Path, name: &str) -> Result<()> {
    let vault = VaultStore::open(home)?;
    let rec = oauth_record(&vault, name)?;
    match send_control_request(home, &ControlRequest::OauthRefresh { name: name.to_string() }).await {
        Ok(ControlResponse::Ok) => {
            println!("\x1b[1;32m✓ Refreshed {}\x1b[0m (by paroled)", name);
            return Ok(());
        }
        Ok(ControlResponse::Error { message }) => bail!("refresh failed: {}", message),
        Ok(_) | Err(_) => {}
    }
    // paroled is not running: refresh here.
    let meta = rec.oauth.clone().unwrap();
    let http = OAuthHttp::new()?;
    match oauth::refresh_tokens(&http, &meta).await {
        Ok((access, new_meta)) => {
            vault.update_oauth_secret(name, &access, new_meta.clone())?;
            record(
                home,
                oauth_event(
                    EventVerdict::OauthRefreshed,
                    name,
                    &meta.token_endpoint,
                    format!("Refreshed OAuth access token for {} (parole oauth refresh)", meta.resource),
                    None,
                ),
            )
            .await;
            println!("\x1b[1;32m✓ Refreshed {}\x1b[0m", name);
            Ok(())
        }
        Err(e) => {
            record(
                home,
                oauth_event(
                    EventVerdict::OauthError,
                    name,
                    &meta.token_endpoint,
                    format!("Refresh failed: {}", e),
                    None,
                ),
            )
            .await;
            Err(e.context(format!(
                "run `parole oauth login {} --resource {}` to log in again",
                name, meta.resource
            )))
        }
    }
}

async fn revoke(home: &Path, name: &str) -> Result<()> {
    let vault = VaultStore::open(home)?;
    let rec = oauth_record(&vault, name)?;
    let meta = rec.oauth.clone().unwrap();
    let http = OAuthHttp::new()?;
    let mut revoked = Vec::new();
    if meta.revocation_endpoint.is_some() {
        if let Some(rt) = &meta.refresh_token {
            oauth::revoke_token(&http, &meta, rt, "refresh_token")
                .await
                .context("revoking the refresh token failed; tokens kept (use `parole oauth logout` to drop them locally)")?;
            revoked.push("refresh token");
        }
        oauth::revoke_token(&http, &meta, &rec.real_value, "access_token")
            .await
            .context("revoking the access token failed; tokens kept (use `parole oauth logout` to drop them locally)")?;
        revoked.push("access token");
    }
    vault.remove_secret(name)?;
    reload(home).await;
    let reason = if revoked.is_empty() {
        format!(
            "Removed OAuth grant for {} locally; {} has no revocation endpoint, so the tokens stay valid there until they expire",
            meta.resource, meta.issuer
        )
    } else {
        format!(
            "Revoked {} at {} (RFC 7009) and removed the grant for {}",
            revoked.join(" and "),
            meta.issuer,
            meta.resource
        )
    };
    record(
        home,
        oauth_event(
            EventVerdict::OauthRevoked,
            name,
            meta.revocation_endpoint.as_deref().unwrap_or(&meta.token_endpoint),
            reason.clone(),
            None,
        ),
    )
    .await;
    if revoked.is_empty() {
        println!("\x1b[1;33m! {}\x1b[0m", reason);
    } else {
        println!("\x1b[1;32m✓ {}\x1b[0m", reason);
    }
    Ok(())
}

async fn logout(home: &Path, name: &str) -> Result<()> {
    let vault = VaultStore::open(home)?;
    let rec = oauth_record(&vault, name)?;
    let meta = rec.oauth.clone().unwrap();
    vault.remove_secret(name)?;
    reload(home).await;
    record(
        home,
        oauth_event(
            EventVerdict::OauthRevoked,
            name,
            &meta.token_endpoint,
            format!(
                "Removed OAuth grant for {} locally (not revoked at {})",
                meta.resource, meta.issuer
            ),
            None,
        ),
    )
    .await;
    println!(
        "\x1b[1;32m✓ Removed {}\x1b[0m locally. The tokens stay valid at {} until they expire; `parole oauth revoke` revokes them there.",
        name, meta.issuer
    );
    Ok(())
}

async fn policy(home: &Path, name: &str, max_scope: Vec<String>, clear: bool) -> Result<()> {
    let vault = VaultStore::open(home)?;
    let rec = oauth_record(&vault, name)?;
    let mut meta = rec.oauth.clone().unwrap();
    if clear {
        meta.max_scope = None;
    } else {
        let max = split_all(&max_scope);
        if max.is_empty() {
            bail!("give --max-scope <scopes> or --clear");
        }
        let extra: Vec<&String> = max.iter().filter(|s| !meta.scopes.contains(s)).collect();
        if !extra.is_empty() && !meta.scopes.is_empty() {
            eprintln!(
                "warning: {:?} are not among the granted scopes [{}]; the authorization server may refuse the exchange",
                extra,
                meta.scopes.join(" ")
            );
        }
        meta.max_scope = Some(max);
    }
    vault.update_oauth_secret(name, &rec.real_value, meta.clone())?;
    reload(home).await;
    match (&meta.max_scope, meta.token_exchange_supported) {
        (None, _) => println!("\x1b[1;32m✓ {}\x1b[0m: no scope limit; the stored token is sent as is", name),
        (Some(m), true) => println!(
            "\x1b[1;32m✓ {}\x1b[0m: requests get a token exchanged down to [{}] (RFC 8693)",
            name,
            m.join(" ")
        ),
        (Some(m), false) => println!(
            "\x1b[1;33m! {}\x1b[0m: limit [{}] recorded, but {} does not support token exchange, so the stored token is passed through and each request is logged as not narrowed",
            name,
            m.join(" "),
            meta.issuer
        ),
    }
    Ok(())
}
