# Parole — Technical Architecture Reference

This document describes the internal architecture, file formats, IPC protocol, and cryptographic wire formats of `parole` and `paroled`.

---

## 1. Process & Privilege Topology

```
┌─────────────────────────────────────────────────────────────────────────┐
│ Sandboxed Child Process Tree (`parole run -- claude` / `parole claude`) │
│  • Wrapped in `/usr/bin/sandbox-exec -p <profile>` (macOS Seatbelt)     │
│  • Sees ONLY phantom tokens (`ghp_parole_…`, `sk_live_parole_…`)        │
│  • `HTTPS_PROXY=http://127.0.0.1:47110` + `ca-bundle.pem` + Node proxy  │
│  • Kernel-denied (`EPERM`):                                             │
│     - Reading/writing `~/.parole/vault` or `~/.parole/run`              │
│     - Writing `~/.parole/*` or `./parole.toml`                          │
│     - Reading `~/.aws`, `~/.ssh`, `~/.config/gh`, `~/.config/stripe`, … │
│     - Connecting to Docker/OrbStack/Colima or `$SSH_AUTH_SOCK` sockets  │
│     - Sending AppleEvents (`osascript`) via Mach lookup                 │
│     - Opening direct outbound TCP/UDP sockets bypassing `127.0.0.1:PORT`│
└───────────────────────────────────┬─────────────────────────────────────┘
                                    │ HTTP / HTTPS CONNECT (127.0.0.1:47110)
                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ `paroled` Capability Broker (runs outside Seatbelt sandbox)             │
│  1. Terminates inner TLS using dynamic ECDSA P-384 leaf cert            │
│  2. Scans path/headers/body for raw, Base64 (all 3 alignments),         │
│     Base64URL, Hex, and Percent-encoded phantoms -> blocks unpinned     │
│  3. Swaps real credentials into `DEFAULT_INJECTION_HEADERS` (or signs   │
│     `AWS4-HMAC-SHA256` SigV4 / decodes+re-encodes HTTP Basic Auth)      │
│  4. Evaluates Host Egress Policy (`open` / `touchid_unknown` /          │
│     `allowlist` / `blocked_hosts`) + Mutation Rate Circuit Breaker      │
│  5. Evaluates L7 AST Policy (GitHub orgs & Gists, Stripe $ threshold,   │
│     S3 buckets, Slack channels, Supabase filterless writes, Resend)     │
│  6. Asks for approval when gated: scope severity -> `[approval]` level  │
│     (macOS prompt / FIDO2 key / authenticator code, `approval.rs`)      │
│     -> mints revocable 60-second `CapabilityLease`                      │
│  7. Connects upstream over TLS 1.3 offering `X25519MLKEM768` (`0x11ec`) │
│     then `SecP384r1MLKEM1024` (`0x11ed`; first if `[tls] prefer_cnsa`), │
│     `MLKEM1024`, then classical X25519 / P-384 / P-256                  │
│  8. Scrubs echoed real secrets from responses (including `gzip`,        │
│     `deflate`, and 0ms line-buffered `text/event-stream` SSE streams)   │
│  9. Appends `SHA-384` + `ML-DSA-87` + `Ed25519` signed audit entry      │
└───────────────────────────────────┬─────────────────────────────────────┘
                                    │ Unix Domain Socket (`run/control.sock`)
                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ Operator Clients (`parole watch`, `parole egress`, `Parole.app` UI)     │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## 2. State Directory Layout (`~/.parole` or `$PAROLE_HOME`)

Note: macOS limits `AF_UNIX` `sun_path` to 104 bytes; keep custom `--home` paths concise.

```
~/.parole/
├── ca.crt.pem              # Public ECDSA P-384 Root CA (world-readable inside sandbox)
├── ca-bundle.pem           # System root bundle (/etc/ssl/cert.pem) + Parole Root CA
├── audit_mldsa87.pub       # Public ML-DSA-87 audit verification key (base64)
├── audit_ed25519.pub       # Public Ed25519 hybrid audit verification key (base64)
├── audit_ecdsa_p384.pub    # Optional (`parole audit enable-p384`): ECDSA P-384 public key (base64, SEC1 uncompressed)
├── ca.crt.pem.retired-*    # Old roots kept by `parole ca rotate` (their keys are deleted)
├── audit.jsonl             # Append-only signed audit log (read-only inside sandbox)
├── parole.toml             # Global L7 & egress policy (read-only inside sandbox)
├── pro_license.json        # Optional activated Parole.app lifetime license
├── vault/                  # 0700 — COMPLETELY HIDDEN FROM SANDBOX (file + socket deny)
│   ├── approval_factors.json  # 0600 enrolled security keys (public keys, counters) + TOTP secret
│   ├── master.key          # 0600 — 32-byte hex hardware/vault pepper
│   ├── cnsa2_kem.json      # 0600 — ML-KEM-1024 + X25519 static keypair
│   ├── vault.enc           # 0600 — Encrypted secrets envelope (v2)
│   ├── ca.key.pem          # 0600 — Private key for local MITM Root CA
│   ├── audit_mldsa87.sk    # 0600 — ML-DSA-87 audit signing key
│   ├── audit_ed25519.pk8   # 0600 — Ed25519 audit signing key (PKCS#8, base64)
│   ├── audit_ecdsa_p384.pk8# 0600 — optional ECDSA P-384 audit signing key (PKCS#8, base64)
│   ├── audit.tip           # 0600 — Latest (seq, sha384) anchor to detect tail truncation
│   ├── trusted_policies    # SHA-384 allowlist of user-approved project `parole.toml` files
│   ├── agent_tokens.json   # 0600 — remote agents: name, SHA-384 of token, allowed secrets, egress
│   └── agent_last_used.json# 0600 — written by paroled only (last successful auth per agent)
└── run/                    # 0700 — COMPLETELY HIDDEN FROM SANDBOX (file + net deny)
    ├── startup.lock        # Advisory `flock(LOCK_EX)` preventing daemon spawn races
    ├── daemon.json         # `{ pid, proxy_port, control_sock, remote_listeners? }`
    ├── docker-env-*        # 0600 — transient `parole docker` env file (deleted on exit)
    └── control.sock        # 0600 — Newline-delimited JSON control & live event bus
```

---

## 3. Control Socket RPC Protocol (`run/control.sock`)

Line-delimited UTF-8 JSON (`crates/parole-core/src/events.rs`), used by both the `parole` CLI and `Parole.app`:

### Requests (`ControlRequest`)
- `{"cmd":"ping"}` -> `{"type":"pong","pid":…,"proxy_addr":"127.0.0.1:47110","secrets_loaded":…,"active_leases":…,"crypto_suite":"…","egress_mode":"open"}`
- `{"cmd":"subscribe_events"}` -> keeps socket open and streams `{"type":"event","event":{…WiretapEvent…}}` lines in real time.
- `{"cmd":"list_leases"}` -> `{"type":"leases","leases":[…]}`
- `{"cmd":"revoke_lease","id":"a1b2c3d4"}` -> `{"type":"revoked","count":1}`
- `{"cmd":"revoke_all_leases"}` -> `{"type":"revoked","count":N}`
- `{"cmd":"reload_vault"}` -> reloads `vault.enc` and merged `parole.toml` from disk.
- `{"cmd":"set_egress_mode","mode":"open"|"touchid_unknown"|"allowlist"}` -> updates in-memory policy and writes `~/.parole/parole.toml`.
- `{"cmd":"allow_host","host":"example.com"}` / `{"cmd":"block_host","host":"evil.com"}` -> mutates `egress.allowed_hosts` / `egress.blocked_hosts` live and persists to `~/.parole/parole.toml`.
- `{"cmd":"record_external_event","event":{…}}` -> used by `parole mcp` to record MCP `stdio` verdicts into `audit.jsonl` and broadcast to `parole watch` / `Parole.app`.
- `{"cmd":"ensure_remote_listener","listen":"172.30.0.1:47111"}` -> binds (or reuses) an authenticated remote listener; `{"type":"remote_listener","addr":"…"}` or an error when no agent exists. `pong` then lists it in `remote_listeners`.
- `{"cmd":"oauth_refresh","name":"linear"}` -> refreshes that OAuth grant now under the same per-secret lock the proxy uses (`parole oauth refresh`); `{"type":"ok"}` or an error.
- `{"cmd":"tripwire_test"}` -> appends a test `tripwire` event and sends the alerts; `{"type":"tripwire_fired","webhook":…,"notified":…}`.
- `{"cmd":"session_start","pid":N}` / `{"cmd":"session_end","pid":N}` -> sent by `parole run` around the agent; local taint clears when no live session remains.
- `{"cmd":"taint_status"}` / `{"cmd":"taint_clear","agent":null|"name","all":false}` -> `{"type":"taint","entries":[{agent,source,since}]}`.
- `{"cmd":"shutdown"}` -> cleanly stops `paroled`.

New event verdicts (all audited): `tripwire` (phantom where it should not be; also fires alerts), `config_changed` (post-session diff, recorded by `parole run` through `record_external_event`), `secret_minted` (a credential in a pinned host's response was vaulted), `tainted` (a client read untrusted content).

Modules: `approval.rs` (severity per scope, `[approval]` levels, FIDO2 assertion and TOTP checks; `TouchIdGate` runs every factor a level needs, fail-closed; prompts run in the background, a request waits `[approval] wait_secs` and then gets HTTP 423 `parole_approval_pending`, and a late answer is held per scope for `retry_window_secs` so the agent's retry passes or is refused without a second prompt; the proxy answers `approvals.parole.invalid` with the calling agent's pending approvals, read-only), `guard.rs` (protected sandbox-escape paths, snapshot/diff), `alerts.rs` (notification + webhook, de-duplication), `minted.rs` (minted-credential detection), `taint.rs` (taint tracker and classification), `outbound.rs` (unmanaged-secret check on message bodies, masked fingerprints). The proxy calls them from `process_l7_request`: the outgoing-message check right after the L7 verdict (it can turn an Allow into a Touch ID prompt or a denial, or add a note to the audited reason); tripwire on blocked exfiltration; taint escalation after the L7 verdict; after a buffered response is scrubbed, minted-credential vaulting (pinned hosts), phantom tripwires (hosts a phantom is not pinned to) and taint marking.

Remote listeners (`--listen`, `[remote] listen` in the global `parole.toml` only, or `ensure_remote_listener`) run the same proxy code with a `ClientCtx` carrying the authenticated agent: `Proxy-Authorization` is checked on every outer request (CONNECT tunnels inherit it), secrets are partitioned into permitted/denied per agent, the agent's egress mode can only tighten the policy, Touch ID scopes and prompts are prefixed with the agent, loopback/link-local destinations are refused, and every `WiretapEvent` gets `"agent"` (omitted when `None`, so pre-existing audit entries hash identically).

---

## 4. Cryptographic Formats & Cross-Language Interop

### 4.1 Vault Envelope v2 (`vault.rs` & `pqc.rs`)
- **Key Establishment:** `ML-KEM-1024.Encaps(ek)` (`32B` PQ shared secret) + ephemeral `X25519` ECDH (`32B` classical shared secret) + `master.key` (`32B` pepper) -> `96B` IKM fed into `HKDF-SHA-384(salt=48B, info="parole.cnsa2.vault.aes256gcm.v2")` -> `32B` `AES-256-GCM` key.
- **Authenticated Encryption:** `AES-256-GCM` with `96-bit` random nonce and `AAD = suite_id || 0x00 || "parole.vault.secrets.v2"`, plus outer `ciphertext_sha384` integrity field.
- Decapsulation keys and `master.key` are pinned in RAM via `libc::mlock` and wiped on drop with `zeroize`.

### 4.2 Hybrid Tamper-Evident Audit Ledger (`audit.rs`)
- Canonical string per entry: `"{seq}|{prev_hash_sha384}|{event_json}"` -> `entry_hash_sha384 = hex(SHA384(canonical))`.
- Signed over `entry_hash_sha384.as_bytes()` with:
  1. **NIST FIPS 204 `ML-DSA-87`** (`context = b"parole.cnsa2.audit.mldsa87.v1"`): required on every entry; the security claim rests on it.
  2. **Ed25519** (`b"parole.audit.ed25519.v1|" || entry_hash_sha384`): defence in depth.
  3. Optional **ECDSA P-384 / SHA-384** (`b"parole.audit.ecdsa-p384.v1|" || entry_hash_sha384`, fixed 96-byte `r||s`, field `ecdsa_p384_sig_b64`, `signature_alg = "ML-DSA-87+Ed25519+ECDSA-P384/SHA-384"`) after `parole audit enable-p384`: defence in depth.
- `verify_audit_ledger` verifies every signature present on every row, requires Ed25519 (and P-384) on every entry after the first one that has it (so it cannot be stripped from the tail), verifies hash-chain continuity from genesis (`96` zeros), and checks `vault/audit.tip` so truncating the end of `audit.jsonl` or deleting `audit.jsonl` is caught immediately.

### 4.2b Local MITM CA (`tls.rs`) and upstream key exchange (`pqc.rs`)
- Root and per-host leaves: **ECDSA P-384 / SHA-384** (`rcgen::PKCS_ECDSA_P384_SHA384`); leaves are `DigitalSignature` + `serverAuth` with an Authority Key Identifier. `load_or_init` always reuses an existing `ca.crt.pem` + `vault/ca.key.pem`; `MitmCertificateAuthority::rotate` (`parole ca rotate`, refused while `paroled` answers a `Ping`) is the only path that replaces them.
- `SecP384r1MLKEM1024` (`0x11ED`, draft-ietf-tls-ecdhe-mlkem): client share = P-384 uncompressed point (97 B) || ML-KEM-1024 `ek` (1568 B); server share = P-384 point (97 B) || ML-KEM-1024 ciphertext (1568 B); shared secret = ECDH (48 B) || ML-KEM (32 B). The P-384 half is exposed through `hybrid_component()`, so rustls also offers plain `secp384r1` for free. Interop-tested with OpenSSL 3.5 (`tests/post_quantum.rs`, skipped when OpenSSL lacks the group).
- `KxPreference`: `Compatible` (default) `X25519MLKEM768, SecP384r1MLKEM1024, MLKEM1024, X25519, secp384r1, secp256r1`; `PreferCnsa` (`[tls] prefer_cnsa = true`) swaps the first two; `CnsaOnly` (`parole pq scan --cnsa` only) offers `SecP384r1MLKEM1024, MLKEM1024`.

### 4.3 Offline \$19.99 Pro License Format (`license.rs` & `site/worker/src/index.ts`)
- Token wire format:
  `PAROLE1.<base64url_nopad(claims_json)>.<base64url_nopad(mldsa87_sig)>`
- Signature algorithm: `ML-DSA-87` (`SK_LEN = 4896`, `PK_LEN = 2592`, `SIG_LEN = 4627`) with FIPS 204 domain context `"parole.pro.license.mldsa87.v1"`.
- Byte-for-byte interoperability is verified between:
  - **Rust (`parole-core`):** `fips204::ml_dsa_87`
  - **Cloudflare Worker (`site/worker`):** `@noble/post-quantum/ml-dsa.js` (`ml_dsa87.sign(claimsBytes, skBytes, { context })` — note `message` is arg 1 and `secretKey` is arg 2 in `@noble/post-quantum >= 0.5`).
