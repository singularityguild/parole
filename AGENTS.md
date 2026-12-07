# AGENTS.md — Instructions for Coding Agents Working on `parole`

`parole` is a security-critical Rust + macOS SwiftUI project (Mac mini: `~/code/singularityguild/parole`; MacBook: `~/code/parole`). Building `Parole.app` needs full Xcode, not just the Command Line Tools.
Read `docs/HANDOVER.md`, `docs/ARCHITECTURE.md`, and `THREAT_MODEL.md` before changing security boundaries, cryptography, sandboxing, or proxy behaviour.

---

## 1. Mandatory Verification Commands

Every change touching `crates/` or `macos-app/` **must** pass all three checks before committing:

```bash
# 1. All unit, hardening, post-quantum, Seatbelt, and SSE streaming tests
cargo test --release

# 2. Rebuild release binaries + native SwiftUI Parole.app + DMG
CREATE_DMG=1 ./macos-app/build-app.sh

# 3. Live 62-check sandbox attack suite (uses isolated /tmp vault, never touches ~/.parole)
export PATH="/opt/homebrew/bin:$PATH"
./scripts/attack-suite.sh
```

For full pre-release verification (including `crates.io` tarball checks and secret-file leak checks), run:

```bash
./scripts/release-check.sh
```

---

## 2. Hard Security Invariants (Do Not Regress)

1. **No Keychain Master Key Storage:** `vault/master.key` MUST live inside `<parole_home>/vault/` (`0600`), protected by Seatbelt file-read denial—**never** put the vault master key back into macOS Keychain under the user's UID, because any same-user process inside `sandbox-exec` can read Keychain items via `/usr/bin/security`.
2. **Credential-Header-Only Injection by Default:** `signer.rs` MUST only swap phantom tokens into `DEFAULT_INJECTION_HEADERS` (`Authorization`, `X-Api-Key`, etc.) unless the user explicitly opts in via `[injection]` in a trusted `parole.toml`. Never blindly swap phantoms inside request bodies or arbitrary headers by default (prevents "store-and-retrieve" oracle attacks on allowed hosts).
3. **Trusted Project Policies Only:** `ParolePolicyConfig::load_merged` MUST ignore `./parole.toml` unless its exact SHA-384 hash is recorded in `vault/trusted_policies` via `parole init` or `parole trust`. Furthermore, a project policy MUST NEVER weaken a stricter global `egress.mode` (`allowlist` > `touchid_unknown` > `open`) or remove hosts from global `egress.blocked_hosts`.
4. **Seatbelt Socket + File + IPC Rules:** On macOS (`sandbox.rs`), `run/` requires **both** `(deny file-read* file-write*)` AND `(deny network-outbound)` because `connect(AF_UNIX)` is a `network-outbound` operation in XNU Seatbelt. Keep Docker/OrbStack/Colima sockets, `$SSH_AUTH_SOCK`, and AppleEvents (`appleevent-send` + `com.apple.coreservices.appleevents`) blocked.
5. **Persistent CA Certificate (`ca.crt.pem`) & RFC 5480 Leaf Certs:** `MitmCertificateAuthority::load_or_init` (`tls.rs`) MUST reuse existing `ca.crt.pem` + `vault/ca.key.pem` without regenerating the root cert while `paroled` is running. ECDSA P-384 leaf certs MUST use `KeyUsagePurpose::DigitalSignature` only (never `KeyEncipherment`, which Python 3.13+ `VERIFY_X509_STRICT` rejects) and keep `use_authority_key_identifier_extension = true`.
6. **Audit Truncation Detection:** `audit.rs` anchors the latest sequence number and SHA-384 tip hash inside `vault/audit.tip` (inaccessible to the sandbox) and dual-signs every entry with `ML-DSA-87` + `Ed25519`. Never weaken `verify_audit_ledger` to ignore missing/truncated log files when `vault/audit.tip` exists.
7. **Positioning & Copy Discipline:** Lead documentation and UI copy with concrete attacks stopped (**same-site misuse**, **AWS SigV4 signing**, **Touch ID 60s leases**, **MCP `stdio` guard**, **egress allowlists**, and **quantum exposure visibility**). Do not claim FIPS validation or NSA CNSA 2.0 certification; keep vault/signature PQC claims factual and hybrid (`ML-KEM-1024` + `X25519`, `ML-DSA-87` + `Ed25519`).
8. **Never Commit Build Artifacts or Private Keys:** Keep `/target`, `/dist`, `node_modules/`, `.env`, and any `*.secret.json` / `*.sk` vendor keys out of git.

---

## 3. Repository Layout

- `crates/parole-core/` — Library crate: vault, hybrid PQC (`pqc.rs`), PQ TLS exposure scanner (`pq.rs`), X.509 MITM CA (`tls.rs`), credential injector & multi-encoding exfil detector (`signer.rs`), AWS SigV4 signing oracle (`sigv4.rs`), L7 AST + egress policy & leases (`policy.rs`), MCP JSON-RPC guard (`mcp.rs`), Seatbelt/Bubblewrap generator (`sandbox.rs`), macOS Touch ID Objective-C bridge (`macos_touchid.m`, `touchid.rs`), approval levels with FIDO2 security keys and authenticator codes (`approval.rs`), hybrid-signed audit ledger (`audit.rs`), and offline `ML-DSA-87` Pro license verifier (`license.rs`).
- `crates/parole/` — Binaries `parole` (`src/main.rs`) and `paroled` (`src/bin/paroled.rs`), Unix control socket server (`src/daemon_server.rs`), MCP `stdio` wrapper (`src/mcp_runner.rs`), PQ CLI (`src/pq_cmd.rs`), and 8-stage live showcase (`src/demo.rs`).
- `macos-app/` — Native SwiftUI macOS Menu Bar app (`Sources/ParoleMenuApp.swift`), `build-app.sh`, and Apple Developer ID notarization script (`notarize-release.sh`).
- `site/` — Static landing page (`public/index.html`, `public/success.html`) + stateless Cloudflare Worker (`worker/src/index.ts`) for \$19.99 Stripe Checkout & `@noble/post-quantum` `ML-DSA-87` license issuance.
- `scripts/` — `attack-suite.sh` (live sandbox integration suite) and `release-check.sh` (local zero-CI release preflight).
- `packaging/homebrew/` — Homebrew tap formula (`parole.rb`).
