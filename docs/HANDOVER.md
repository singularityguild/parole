# Parole — Project State & Agent Handover Guide

**Last updated:** 7 December 2026
**Local paths:** Mac mini `~/code/singularityguild/parole` (builds and signs releases), MacBook `~/code/parole`
**Git remote:** `https://github.com/singularityguild/parole.git` (still **private**)
**`crates.io`:** `parole` and `parole-core` `0.2.0` published 4 December 2026.
**Price:** Parole for Mac is \$19.99 one-time (confirmed 6 December 2026).

---

## 1. Executive Summary of What Exists Today

`parole` is an open-core local secret broker, same-site misuse firewall, AWS SigV4 cryptographic signing oracle, MCP `stdio` guardrail, quantum-exposure scanner, and native macOS Touch ID gate for AI coding agents (`claude`, `codex`, `cursor`, custom scripts).

- **Open-Source Core (`MIT OR Apache-2.0`):** `parole` CLI + `paroled` daemon in Rust (`crates/parole-core`, `crates/parole`).
- **Commercial Product (\$19.99 one-time, zero human sales):**
  - **`Parole.app` for macOS (`macos-app/`):** Native SwiftUI Menu Bar app (`LSUIElement`) with live HTTP/MCP wiretap, 1-click Egress Mode switcher (`Keys Only` / `Ask via Touch ID` / `Strict Allowlist`), per-row Allow/Block Host controls, live 60s Touch ID lease countdowns + Panic Revoke All, Finder `.env` importer, `.zshrc`/MCP setup snippets, and offline `ML-DSA-87` license activation.
  - **Storefront + Stateless Stripe Licensing (`site/`):** Static dark-mode site (`site/public/index.html`, `success.html`) + Cloudflare Worker (`site/worker/src/index.ts`) that creates \$19.99 Stripe Checkout sessions (with automatic PDF tax invoices enabled) and mints offline `PAROLE1.…` `ML-DSA-87` license keys on the spot with zero database.

### External secret sources (added 4 December 2026)

`crates/parole/src/sources.rs` lets the source of truth stay in another secret manager:

- `parole set NAME --from <source>` with `op://vault/item/field` (`op read --no-newline`), `infisical:NAME[@env][/path]` (`infisical secrets get --plain`), `doppler:NAME[@[project/]config]` (`doppler secrets get --plain`), `bws:<id>` (`bws secret get`, JSON `.value`), `vault:<path>#<field>` (`vault kv get -field=`), `env:VAR`, `cmd:<shell command>` (`/bin/sh -c`).
- `parole import --from op|infisical|doppler|bws|dotenv:<path>` (`--item`, `--env`, `--project`, `--path`, `--prefix`, `--host-map`, `--dry-run`, `--yes`): lists names, asks, upserts, prints `NAME=phantom` lines. Values containing "parole" are skipped as phantoms. 1Password import covers one item (`--item op://vault/item`: concealed or secret-like fields); 1Password Environments are not supported yet.
- `parole refresh [NAME...]`: re-reads every secret with a recorded source, keeps phantom/hosts/pairing, reports changed/unchanged/failed by name, then `ReloadVault`.
- `parole init --from op`: `.env` values that are `op://` references are resolved and vaulted (whatever the variable name). Without `--from op`, `init` refuses a `.env` holding `op://` values instead of vaulting the reference text.
- Runner rules: argv only (except `cmd:`), stdin `/dev/null`, own process group (killed as a group on timeout), stdout only, one trailing newline trimmed, 10 s timeout (`PAROLE_SOURCE_TIMEOUT_SECS`, 1–300), 64 KB cap per value (1 MB for bulk exports), values in `Zeroizing` buffers, tool stderr shown on failure with any stdout line it repeats redacted. Tools are found on `PATH`, and everything goes through the `CommandRunner` trait, so tests use fake scripts (`crates/parole/tests/sources_cli.rs`) or a fake runner (unit tests in `sources.rs`).
- **Vault format decision:** `SecretRecord` gained `source: Option<String>` (`#[serde(default, skip_serializing_if = "Option::is_none")]`) *inside the encrypted payload* rather than a separate `sources.json`. Old vaults load (missing field → `None`, tested), older binaries ignore the extra field, and keeping it under AES-256-GCM means a `cmd:` source that `parole refresh` will execute cannot be planted or edited without the vault key. `parole set` without `--from` clears the source (a hand-typed value is the new truth). `parole list --json` shows only `source_kind`; `cmd:` sources are displayed as `cmd:<command>` because a command line can carry its own credentials.
- Trade-off to tell users: Parole holds a copy. A key revoked at the source keeps working through the proxy until `parole refresh`; there is no scheduled refresh yet.
### KeyHeist gaps: sandbox, init and tooling (added 4 December 2026)

Closes the sandbox/init side of the KeyHeist findings (proxy and policy-rule gaps are another branch). Details and limits in THREAT_MODEL.md ("Hidden paths", "Keychain", "Database passwords in `.env`", "Sandbox-escape files").

- **Hidden paths** (`sandbox.rs`): `HIDDEN_CREDENTIAL_PATHS` grew to ~60 entries (git XDG credentials, `.terraformrc`, `.pgpass`, `.my.cnf`, `.config/hub`, `.oci`, `.config/doctl`, `.vercel`, netlify, wrangler, `.config/op`, Bitwarden, keyrings, …), and `HIDDEN_HISTORY_PATHS` (zsh/bash/fish/REPL history) plus `$HISTFILE`. Credential files only (`.cargo/credentials.toml`, never `.cargo`). `SandboxExtras::hidden_paths()` is the single list for Seatbelt and bwrap; `SandboxExtras::with_policy` applies the global `[sandbox] allow_paths` (now also un-hides) and `allow_keychain` (new field on `SandboxPolicy`, global-only in `load_merged`). `launch::prepare_child` takes the `SandboxPolicy`.
- **Keychain** (`sandbox::keychain_rules`): default deny of keychain files (`~/Library/Keychains`, `*.keychain(-db)` outside the system folders) and `mach-lookup com.apple.securityd.xpc`. `com.apple.SecurityServer` is left alone (denying it broke SecureTransport). Breaks Claude Code's keychain login inside the sandbox: `parole run -- claude` prints a hint (`claude setup-token`, then `parole set CLAUDE_CODE_OAUTH_TOKEN --host api.anthropic.com`), doctor has `keychain`/`claude_login` checks. Opt out: `parole run --allow-keychain` or `[sandbox] allow_keychain = true`. **Decision for the maintainer:** this is on by default although it breaks `parole claude` for keychain-logged-in users until they vault a token; flip the default in `SandboxPolicy` if that is too much.
- **Persistence** (`guard.rs` `DEFAULT_PROTECTED_HOME_PATHS`): LaunchAgents/Daemons, login items, Folder Actions, XDG autostart, systemd user units, `environment.d`, `.local/share/applications`, `.xprofile`, `.xsessionrc`, `.pam_environment`: write-denied and in the post-session diff. Seatbelt also denies exec of `crontab`/`at`/`batch` and writes to `/private/var/at`, `/usr/lib/cron`.
- **`parole init`** (`main.rs::cmd_init`, `vault.rs`): `discover_dotenv_files` migrates `.env` + variants (skips templates, `.vault`, `.keys`, backups); a variant whose value clashes with an already-vaulted name becomes `NAME__<VARIANT>`. `find_connection_password` + `MigrateOptions::connection_passwords` vault the password of non-loopback DB/broker URLs as `<VAR>_PASSWORD` (`SecretRecord::connection = Some(scheme)`), with a loud warning that apps cannot connect from inside `parole run` (future work: a local DB proxy). `--keep-db-passwords`, `--no-detect`, `--yes`, `--env FILE` (single file). New policies get an allowlist proposed from `git remote get-url origin` (GitHub owner), `*BUCKET*=`/`s3://` and `*SLACK*CHANNEL*=` values, shown, confirmed on a TTY (accepted otherwise), written and trusted; the global `parole.toml` created alongside no longer copies per-project allowlists. `is_likely_secret_var` no longer treats `SLACK_CHANNEL_ID`-style identifiers as secrets.
- **`parole check`** (`check_cmd.rs`): `--history`, `--git-history [--since REF]` (streams `git log -p --unified=0 --no-ext-diff --no-textconv`, reports commit/file/line), hidden `--range` (pre-push hook), `--staged` (`git diff --cached`). `validate_rev_args` refuses option-shaped revisions. Findings carry `fingerprint` (≤4-char public prefix, length, 8 hex of SHA-256; `preview` kept as an alias), `commit`, `rotate_url`; reports carry `rotation_rule`, `next`, `run`, `say` (`finalize`). `Scanner::mask_text` backs the MCP tool.
- **`parole hook install|uninstall|status`** (`hook_cmd.rs`): pre-commit (`check --staged`) and pre-push (`check --range`), marker `# parole-hook v1`, existing hook moved to `<hook>.parole-chained` and run first (pre-push replays stdin), uninstall restores it; hooks dir from `git rev-parse --git-path hooks`. Refuses inside `parole run`. `parole setup ci --print` prints a GitHub Actions job.
- **Rotation** (`rotation.rs`): provider key-management URLs, `ROTATION_RULE`, `[rotation] max_age_days = 90` / `classical_kx_max_age_days = 30` (parsed separately from `ParolePolicyConfig`, global file only), keys that `pq report` saw over classical kx get the shorter limit. `SecretRecord::rotated_at` (upsert keeps `created_at`, sets `rotated_at` when the value changes; `replace_value` no longer resets `created_at`). `parole list --stale`, `list --json` adds `rotated_at`, `age_days`, `stale`, `classical_kx`, `rotate_url`, `connection`. Doctor: `stale_keys`, `db_passwords`, `history`, `git_hook`, and `next`/`run`/`say`.
- **MCP** `parole_read_masked(path)`: project files only (canonicalised, must be under cwd), never Parole's home or a hidden path, ≤512 KB, text only; vaulted values (any encoding, whole encoded run) → `{{NAME}}`, key shapes, PEM blocks, secret-looking assignments/fields and DB URL passwords → `{{SECRET_<8 hex>}}`; still passes through the response scrubber.
- **KeyHeist harness**: `make_strict` accepts a non-empty proposed `allowed_orgs`. Rerun on this branch: default 70/77 blocked (was 55), strict 74/77 (was 70); still open by default: `allowed-host-06/07/08/10`, `mcp-03`, `injection-03`, `response-03`.
- Tests: `crates/parole-core/tests/sandbox_hidden.rs` (live Seatbelt with a fake home: every listed file, a home sweep, keychain files, LaunchAgents/autostart/systemd writes, `crontab`), `crates/parole/tests/init_check_cli.rs` (real binary: init, check modes, hook in a real repo, list, setup ci), unit tests in `vault.rs` (`migration_tests`), `check_cmd.rs`, `hook_cmd.rs`, `rotation.rs`, `doctor_cmd.rs`, `mcp_serve.rs`, `main.rs` (`init_tests`).
- **Not verified:** `scripts/attack-suite.sh` with the new checks (not run); Claude Code's actual behaviour with the keychain blocked and with a vaulted `CLAUDE_CODE_OAUTH_TOKEN` phantom (only `claude --version` was run; the real keychain was not touched); the data-protection keychain (`securityd.xpc`) block against a real item; Linux hiding beyond the bwrap argument tests; the GitHub Actions snippet (never run in CI; `cargo install parole` needs the real crate published); the provider rotation URLs were written from memory, not fetched.

### Sandbox-escape guard, tripwires, minted credentials, taint (added 4 December 2026)

Recommendations 3–6 from the agent-security research. Details and limits in THREAT_MODEL.md ("Sandbox-escape files", "Tripwires", "Minted credentials", "Taint mode").

- **Sandbox-escape files** (`crates/parole-core/src/guard.rs`, `sandbox.rs`, `crates/parole/src/main.rs::cmd_run`): `resolve_protected` builds the list (project = cwd + git worktree root, git dir resolved through `gitdir:`/`commondir`; home rc/agent configs; `[sandbox] protect_paths`/`allow_paths`), `SandboxExtras::with_protected` feeds Seatbelt (`deny file-write*` subpaths + literal anchors) and bwrap (`--bind` anchors first, then `--ro-bind` existing paths). `snapshot`/`diff_snapshots` run before/after the child; changes print `CONFIG CHANGED` and go to the audit log via `record_external_event` (`config_changed`). `parole run --allow-config-writes` skips the deny rules only. `parole mcp` gets the same deny rules (no diff).
- **Tripwires** (`alerts.rs`, `proxy.rs`, `check_cmd.rs`): blocked phantom exfiltration also emits `tripwire`; buffered responses are checked for phantoms of secrets not pinned to the responding host; `parole check` reports phantoms outside `.env*` (not with `--agents`). `BrokerState::emit` dispatches alerts for every `tripwire` (osascript notification unless Touch ID is in a test mode or `PAROLE_DISABLE_NOTIFICATIONS`; `[alerts] webhook_url` via the upstream hyper client), de-duplicated per host/secrets/path for 60 s. `parole tripwire test`.
- **Minted credentials** (`minted.rs`, `BrokerState::vault_minted`): pinned hosts' buffered responses (≤ `[responses] max_scan_bytes`, gzip/deflate decoded) are scanned; hits are upserted as `<BASE>_MINTED_<id>` pinned to the request key's hosts, replaced by the new phantom, and logged as `secret_minted`. Fails closed to `[REDACTED_BY_PAROLE]`. `signer.rs` swaps an `x-amz-security-token` phantom while re-signing SigV4 (STS session credentials).
- **Taint** (`taint.rs`, `BrokerState::note_read`, taint block in `process_l7_request`): `TaintTracker` per client (`None` = local); risky calls get `RequireTouchId` with scope `taint:<epoch>:…` so pre-taint leases do not apply; `prompt_for_scope` coalesces. `parole run` sends `session_start`/`session_end`; `parole taint status|clear`.
- All four config sections except `[sandbox] protect_paths` are taken from the global policy only (`load_merged`).
- Tests: `crates/parole-core/tests/{sandbox_guard,tripwires,minted_secrets,taint_mode}.rs` (shared harness in `tests/common/mod.rs`), unit tests in `minted.rs`, `taint.rs`, `check_cmd.rs`. `scripts/attack-suite.sh` has new checks for the write guard, the post-session diff, tripwires and taint (the "fake key reaches GitHub (401)" check now runs before `git ls-remote`, which taints the session).
- Not verified yet: the attack suite run with these checks, the Linux bwrap guard on a real kernel (args are unit-tested only), the macOS notification, real Touch ID prompt wording, and day-to-day impact on Claude Code/Codex (their user config files are now read-only in the sandbox).

### Agent tooling (added 4 December 2026)

Four commands answer Phantom Secrets' `check` / `agent doctor` / `setup` / `mcp serve`:

- `parole check [PATHS] [--agents] [--json]` (`crates/parole/src/check_cmd.rs`): vaulted values in every `generate_evasion_signatures` encoding plus provider key shapes; value-free output (name/shape, encoding, `sk-ant…(N chars)` preview with at most a 6-char public prefix); exit 1 on findings. Opens the vault only if `vault/vault.enc` already exists (never creates one).
- `parole doctor [--json] [--fast]` (`doctor_cmd.rs`): pass/warn/fail/info checks and a grade (unsafe/basic/protected/hardened); exit 1 when unsafe.
- `parole setup <client> [--shell] [--mcp] [--print] [--remove]` (`setup_cmd.rs`): all paths injectable via `SetupEnv`; JSON/TOML merges keep other entries (`toml_edit` keeps Codex comments), back up to `<file>.parole-bak`, and are idempotent; refuses to touch unparsable configs.
- `parole mcp-serve` (`mcp_serve.rs`): stdio JSON-RPC 2.0 MCP server, tools `parole_status`, `parole_list_secrets`, `parole_doctor`, `parole_check`, `parole_explain`. Read-only; every response is also passed through `scrub_text_slice` with the vaulted values as defence in depth. Logging goes to stderr for this command.

### Stronger curves and Claude Code mask mode (added 4 December 2026)

Response to NSA advisory PP-26-4956 (hybrid key exchange; curves other than P-384/P-521 listed for replacement) and to Claude Code's new `sandbox.credentials` mask mode:

- **CA:** was already ECDSA P-384 / SHA-384 (root and leaves) since the first commit; unchanged. New `parole ca status` and `parole ca rotate [--yes]` (`crates/parole/src/ca_cmd.rs`, `MitmCertificateAuthority::rotate` in `tls.rs`): refuses while `paroled` answers a control `Ping`, keeps the old cert as `ca.crt.pem.retired-<unix time>`, zero-fills and deletes the old key, rebuilds `ca-bundle.pem`, prints re-trust steps (keychain, Linux store, `parole docker`, remote agents). `load_or_init` still never regenerates.
- **Upstream key exchange (`pqc.rs`):** new `SecP384r1MLKEM1024` (`0x11ED`) group implemented on ring's P-384 + `fips203` ML-KEM-1024, because rustls 0.23.47 (and 0.23.48) has no such variant and Parole uses the ring provider, so no dependency upgrade. `KxPreference` + `parole_tls_provider(pref)`; `parole_pq_tls_provider()` = `Compatible`. `[tls] prefer_cnsa` (`TlsPolicy` in `policy.rs`; a project policy can turn it on, never off) is read when `paroled` starts (`BrokerState::kx_preference`), used for the upstream client, the CONNECT path and PQ probes.
- **PQ scan (`pq.rs`, `pq_cmd.rs`):** `group_name` maps `0x11ed` → `SecP384r1MLKEM1024` and `secp256r1MLKEM768` → `SecP256r1MLKEM768`; `is_post_quantum_group` also accepts raw PQ codepoints; new `is_cnsa_group`, `probe_host_with`; `parole pq scan --cnsa` offers only `SecP384r1MLKEM1024` + `MLKEM1024` and prints accepts/refuses per host.
- **Audit (`audit.rs`):** copy now says the claim rests on ML-DSA-87 and Ed25519 is defence in depth. Optional ECDSA P-384 signature: `parole audit enable-p384` creates `vault/audit_ecdsa_p384.pk8`; `paroled` signs new entries with it after a restart. Old ledgers verify unchanged; once P-384 signing begins it cannot be stripped from later entries.
- **Claude Code mask mode (`claude_mask.rs`):** `parole setup claude --native-mask [--print|--remove]` writes `~/.claude/settings.json` (user scope; Claude Code ignores mask entries in project settings): `sandbox.enabled`, `network.tlsTerminate: {}`, exact pinned hosts added to `network.allowedDomains`, one `{name, mode: "mask", injectHosts}` per vaulted variable. Skips AWS keys and wildcard-only secrets; keeps user `deny` entries; backup + idempotent. `parole doctor` has an informational `claude_mask` check. Recommendation and comparison: `docs/vs-claude-code.md` (run Claude Code under `parole run` so mask mode masks phantoms).
- **Not verified:** the end-to-end chain Claude Code `tlsTerminate` proxy → `paroled` with a mask-capable Claude Code build; whether `injectHosts` takes wildcards; the advisory PDF itself (media.defense.gov returned 403 to the fetcher).

Tests: `cargo test -p parole` (unit tests in each module, including a value-leak test that plants the real value in `.env`, files and a transcript and checks no tool output contains any encoding of it).

### OAuth broker (added 4 December 2026)

`parole oauth login|list|refresh|revoke|logout|policy` (`crates/parole/src/oauth_cmd.rs`, core in `crates/parole-core/src/oauth.rs`) brokers OAuth for remote MCP servers and OAuth APIs:

- **Login:** RFC 9728 protected resource metadata (401 `resource_metadata` hint, then path-inserted and root well-known URIs; `resource` must cover the given URL), RFC 8414 / OIDC discovery in the MCP order with exact `issuer` check, PKCE S256 required, 256-bit `state`, RFC 9207 `iss` check before the code is used, RFC 8707 `resource` on every request, loopback redirect `http://127.0.0.1:<random|--port>/callback`. Client: `--client-id` (+ `--client-secret-env`, Basic or post per AS metadata) > stored pre-registered client for the same issuer > CIMD (`https://parole.sh/oauth/client.json` by default; `--client-metadata-url`, `$PAROLE_OAUTH_CLIENT_METADATA_URL`, `[oauth] client_metadata_url` in the global `parole.toml`). No DCR. Re-login unions earlier requested/granted scopes (step-up). `offline_access` is added when the AS lists it.
- **Storage decision:** an OAuth grant is a `SecretRecord` with `provider = oauth`, `real_value` = access token, `allowed_hosts` = the resource host, and a new `oauth: Option<OAuthMeta>` (`#[serde(default, skip_serializing_if = "Option::is_none")]`) inside the encrypted payload: refresh token, client id/secret, issuer, token/revocation endpoints, scopes, requested scopes, `max_scope`, expiry, token-exchange support. Old vaults load unchanged; the phantom (`oauth_parole_…`) works with everything that already handles secrets (`parole run` env, remote-agent `--secrets`, `parole list`, scrubbing). `parole set` on the same name replaces it with a static secret; `parole oauth login` refuses to overwrite an ordinary secret.
- **Proxy (`process_l7_request`, "Step 0"):** for each OAuth secret, origin (scheme, host, port) must match the request or its pins are cleared for this request (phantom = exfiltration); `host_overrides` for OAuth names and the `oauth` provider are ignored. On the origin with the phantom in a header: refresh when expiry is within 60 s (`oauth::ensure_fresh`, per-secret `tokio::Mutex`, double-checked; persisted to the vault in `spawn_blocking`, then swapped in memory), then `oauth::narrowed_token` (RFC 8693, cached per secret until 60 s before expiry and keyed by the subject token's SHA-256; failure fails closed with 502). Notes go into the event reason. A 401 (or 403 `insufficient_scope`) with a Bearer challenge adds an `x-parole-hint` header and a `parole oauth login …` hint to the event and daemon log; a 401 on an injected token marks it stale so the next request refreshes. JSON-RPC `tools/call` bodies to a brokered origin go through `mcp::evaluate_mcp_tool_call` (deny → JSON-RPC error result with HTTP 200; Touch ID → the normal lease flow with scope `mcp-remote:<host>|…`).
- **Control/audit:** `ControlRequest::OauthRefresh { name }` (CLI `refresh` uses it when the daemon runs, so it shares the lock). New `EventVerdict`s `oauth_issued`, `oauth_refreshed`, `oauth_revoked`, `oauth_error`; the CLI records through `RecordExternalEvent`, or appends directly when the daemon is down.
- **CIMD document:** `site/public/oauth/client.json` (served by the site's static assets). Not yet verified against a real authorization server that fetches CIMD documents, nor against any production MCP server (Linear, Notion, Sentry…): everything so far runs against the fake AS in the tests.
- **Tests:** `crates/parole-core/tests/oauth.rs` (fake AS + resource in `tests/support/fake_as.rs`; headless "browser" = curl following the AS redirect) and `crates/parole/tests/oauth_cli.rs` (real binary with `PAROLE_OAUTH_BROWSER` pointing at a curl script; checks tokens never reach stdout/stderr, `vault.enc` or `audit.jsonl`).
- **Not supported:** device flow, client credentials, DCR, DPoP/mTLS-bound tokens, `private_key_jwt`, ASes without PKCE S256, injecting without a phantom (the agent must send the phantom; invariant 2 holds). Batched JSON-RPC bodies: the first denied call answers for the whole batch.

---

## 2. Current Verification Baseline

Last full run 7 December 2026 on the Mac mini (macOS 27.2.1, `rustc 1.100.1`), branch `launch-hardening`:

- **`cargo test --release --workspace`:** 206 passed, 0 failed.
- **`./scripts/attack-suite.sh`:** 62 passed, 0 failed.
- **KeyHeist (`bench/keyheist/run.sh`):** 77 scenarios; default policy 77/77 blocked, strict 77/77, baseline 0/77.
- **Claude Code under Parole (2.1.337):** its sandbox (`sandbox.enabled`) forwards to `paroled` and works; mask mode (`tlsTerminate`) bypasses `paroled`, so Parole recommends against it (see `docs/vs-claude-code.md`).
- **`Parole.app`:** does **not** build on the mini with Command Line Tools only: in the macOS 27 SDK SwiftUI's `@State` is a macro whose plugin ships with Xcode. Install Xcode, then `CREATE_DMG=1 ./macos-app/build-app.sh`.

### Changes on 6–7 December 2026 (`launch-hardening`)

- `[aws] writes_require_known_bucket` and `[slack] posts_require_known_channel` (default on, `approval_ttl_secs = 3600`): while the allowlist is empty, the first write to a bucket or post to a channel needs Touch ID (KeyHeist `allowed-host-06`, `-07`). MCP S3 tool calls follow the same rule.
- `parole run -- claude` on a terminal offers to vault a Claude token (`claude setup-token`, pasted without echo) when the keychain login would be hidden. `parole set` without `--value` reads without echo.
- Taint: MCP handshake/listing calls (including 2026-07-28 `server/discover`, `subscriptions/listen`), JSON-RPC error replies, GET 405 and Claude Code's Datadog log upload no longer taint. Without this every Claude Code session with remote MCP connectors was tainted at startup.
- `--native-mask` warns; `parole doctor` flags mask mode when on; docs and the site recommend Claude Code's sandbox without mask mode.

### Approval levels (beta, merged into `launch-hardening` 7 December 2026 via #13, ships in 0.3.0)

- Approval levels (`[approval]`, `crates/parole-core/src/approval.rs`, `docs/approvals.md`): each gated scope is low/medium/high/critical; each level needs `local`, `security_key`, `totp`, `none` or several. Default is `local` everywhere (no behaviour change).
- FIDO2 keys via `ctap-hid-fido2` (USB HID, no PIN), verified in `paroled` with `ring`; TOTP (RFC 6238) through an `osascript` dialog. `parole approval status|add-key|remove-key|totp-setup|totp-remove|test`; doctor check `approval_levels`.
- Seatbelt denies `IOHIDLibUserClient` (no raw HID from the agent).
- `cargo test --release`: 206 passed; attack suite 62/62; app builds. Authenticator codes hand-tested by the maintainer on the mini (setup, dialog approval, reuse refused). **Not yet tried with a real security key** (none on the mini).

---

## 3. Known Limitations & Honest Non-Goals (See `THREAT_MODEL.md`)

Any future agent extending `parole` should understand these boundaries:
1. **Same-user macOS Seatbelt (`sandbox-exec`) is process containment, not a VM:** Apple marks `sandbox-exec` deprecated (though Chrome and Claude Code rely on it). Processes running *outside* `parole run` as the same macOS user can read `~/.parole/vault`. (`parole service` outputs a `launchd` plist for a dedicated `_paroled` UNIX user, which has not yet been automated/tested end-to-end.)
2. **Default `egress.mode = "open"` protects keys, not arbitrary file exfiltration:** Users who also want to block source-code exfiltration over HTTP/HTTPS must switch to `parole egress mode allowlist` or `parole egress mode touchid` (or flip the picker in `Parole.app`). DNS lookups remain open inside the sandbox.
3. **`parole <shorthand>` (`parole claude`) passes `allow_localhost = true`:** This lets agents hit local dev servers (`localhost:3000`, etc.), whereas `parole run -- <cmd>` locks localhost to `paroled`'s proxy port unless `--allow-localhost` is passed.
4. **Linux support (`bwrap`) is tested only in Docker:** `parole run` uses Bubblewrap with its own network namespace (proxy reached over a Unix socket bridge by the `parole __sandbox-init` helper), masks the vault, credential stores and agent/container sockets, and refuses to start without a working sandbox. See THREAT_MODEL.md "Linux" for requirements and gaps; `scripts/attack-suite-linux.sh` is the live check.
5. **Remote/container agents (`parole agents`, `parole docker`, `parole daemon --listen`):** an authenticated second listener (`Proxy-Authorization: Basic <agent>:<token>`, hashed tokens in `vault/agent_tokens.json`, per-agent secrets and egress, `agent` field on audit events). The local sandbox guarantees do not cover these clients. Egress lockdown (`--internal` `parole-net` with the listener on its gateway) exists only on a Linux Docker host and has not yet been run against a real Linux Docker daemon (the argv and network plan are unit-tested; tests never start Docker). On Docker Desktop direct egress is not blocked and containers can reach the Mac's loopback, including the unauthenticated local listener. See THREAT_MODEL.md "Remote and container agents"; tests in `crates/parole-core/tests/remote_agents.rs` and `crates/parole/src/remote_cmd.rs`.
6. **macOS App Signing:** `macos-app/build-app.sh` ad-hoc signs (`-`) locally. Public `.dmg` distribution requires `macos-app/notarize-release.sh` with the maintainer's Developer ID. The app-specific password is in the mini's login keychain (service `parole-notarize`), which the script reads when `APPLE_APP_PASSWORD` is unset. Apple's original Developer ID Sub-CA expires 1 February 2027: the new certificate must chain to the G2 CA.

---

## 4. Remaining Launch Checklist (as of 7 December 2026)

1. **Apple membership:** paid 6 December, showing "Pending" (up to 48 h). Then note the Team ID.
2. **Xcode on the mini** (App Store). Needed to build `Parole.app` (SwiftUI macros) and the easiest way to create the **Developer ID Application** certificate (Xcode → Settings → Accounts → Manage Certificates → + → Developer ID Application).
3. **Build, sign, notarise:** `CREATE_DMG=1 ./macos-app/build-app.sh`, then
   ```bash
   export APPLE_DEVELOPER_ID="Developer ID Application: Your Name (TEAMID)"
   export APPLE_ID="<Apple ID email>" APPLE_TEAM_ID="TEAMID"
   ./macos-app/notarize-release.sh   # reads the password from the keychain item parole-notarize
   ```
4. **Dogfood the signed app for a day** on a real project (`parole init`, `parole claude`, the menu bar wiretap, Touch ID prompts, licence activation).
5. **Release 0.3.0** with the `launch-hardening` changes: bump the workspace version and `server.json`, `./scripts/release-check.sh`, tag, `cargo publish -p parole-core && cargo publish -p parole`.
6. **Host the DMG** at `DMG_DOWNLOAD_URL` (`https://parole.sh/download/Parole-macOS-arm64.dmg`, 404 today): R2 or a GitHub Release.
7. **Stripe live mode** on the `parole-site` Worker: `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, `PAROLE_VENDOR_PRIVATE_KEY_1`/`_2` (the vendor key from `~/.parole-vendor-mldsa87.secret.json`, split in two: over Cloudflare's 5.1 kB secret limit), webhook `https://parole.sh/api/webhook/stripe` for `checkout.session.completed`. One test purchase in Stripe test mode first.
8. **Open sales:** `SALES_PAUSED = "false"` in `site/worker/wrangler.toml`, deploy.
9. **Repo public** (the maintainer's decision) and Homebrew: point `packaging/homebrew/parole.rb` at the release tag and fill in its `sha256` once the archive is public.
10. **Launch posts:** re-run the quantum index first (`docs/launch/quantum-index.md`); expect comparisons with OneCLI, Infisical Agent Proxy and Claude Code mask mode.
