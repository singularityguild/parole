# `parole`

> **Stop handing agents your `.env`. Put them on `parole`.**

`parole` is a CNSA 2.0 post-quantum capability broker, L7 semantic action firewall, AWS SigV4 cryptographic signing oracle, MCP `stdio` guardrail, and native macOS TouchID gate for AI coding agents (`claude`, `codex`, `cursor`, custom harnesses, and local containers).

---

## Why Naive `.env` Tools & Host-Pinned MITM Proxies Fail

1. **Runtime `.env` injectors (`dotenvx`, `varlock`, shell wrappers) have zero process isolation:** Once the child process starts, a prompt-injected agent with bash runs `python3 -c "import os; print(os.environ)"` and exfiltrates your raw keys.
2. **Host-pinned MITM proxies miss Same-Host Exfiltration & Confused Deputy attacks:** Pinning `GITHUB_TOKEN` to `api.github.com` does **not** stop a compromised agent from dumping your private codebase into an attacker's public Gist (`POST api.github.com/gists`), writing to an attacker's S3 bucket (`*.amazonaws.com`), or running `DELETE` / issuing \$50,000 Stripe refunds on the legitimate host.
3. **Dummy strings break cryptographic & streaming SDKs:** AWS SigV4 (`boto3`, `aws-sdk`) hashes secrets inside the client before packets hit the wire, and naive buffering proxies stall `text/event-stream` SSE responses from Anthropic/OpenAI.
4. **Same-user proxies get bypassed:** Without OS kernel sandboxing (`sandbox-exec` / `bwrap` / `_paroled` UID separation), an agent can `cat` the proxy vault or run `curl --noproxy '*'` over a raw TCP socket.

---

## Architecture & NSA CNSA 2.0 Post-Quantum Suite

- **Vault Envelope v2 (`NIST FIPS 203` + `FIPS 197` + `FIPS 180-4`):** Secrets are sealed at rest using hybrid **`ML-KEM-1024` + `X25519` -> `HKDF-SHA-384` -> `AES-256-GCM`** with macOS Keychain hardware pepper and `mlock(2)` RAM pinning (`ZeroizeOnDrop`). `.env` holds only format-preserving phantom tokens (`sk_live_parole_...`, `ghp_parole_...`, `AKIAPAROLE...`).
- **Post-Quantum Hybrid TLS 1.3 (`X25519MLKEM768` + `MLKEM1024`):** Pure-Rust `rustls` `CryptoProvider` negotiates IETF `X25519MLKEM768` (`0x11ec`) + `TLS13_AES_256_GCM_SHA384` upstream with zero `cmake` build dependencies.
- **Tamper-Evident Audit Ledger (`NIST FIPS 204 ML-DSA-87` + `SHA-384`):** Every HTTP and MCP verdict is appended to a `SHA-384` hash chain and signed with **`ML-DSA-87`**. Run `parole audit verify` to detect any tampering or deleted lines.
- **Multi-Encoding Exfiltration Scanner & Gzip/SSE Scrubber:** Catches raw, hex, percent-encoded, and all 3 byte-offset phase alignments of `base64` / `base64url` (`cat .env | base64`), decompresses `gzip`/`deflate` responses before scrubbing echoed secrets, and streams `text/event-stream` SSE line-by-line with 0ms buffering lag.
- **Kernel Mandatory Access Control:** macOS XNU Seatbelt (`sandbox-exec`) and Linux Bubblewrap (`bwrap`) block child agents from reading `~/.parole/vault` (`EPERM`) and block raw non-proxy sockets (`curl --noproxy '*'`).
- **Native macOS TouchID & Apple Watch Leases:** High-risk mutations (`POST /v1/refunds` with decoded dollar amounts, `DELETE *`, PR merges, SQL `DROP`, AWS IAM writes) pause for native `LocalAuthentication` approval to mint a revocable 60s lease.

---

## Quickstart

```bash
# Install CLI + daemon from crates.io or source
cargo install parole
# or from repo:
cargo install --path crates/parole

# 1. Vault a project's .env into CNSA 2.0 storage & pin tenant boundaries
parole init --github-org my-org --s3-bucket my-prod-bucket

# 2. Run Claude Code, Codex, or any command on parole
parole claude
parole run -- python3 agent.py

# 3. Wrap any MCP stdio server in Claude Desktop / Cursor / Claude Code
parole mcp -- npx -y @modelcontextprotocol/server-github

# 4. Live Little-Snitch-style wiretap & cryptographic audit verification
parole watch
parole audit verify
```

### Run the 8-Stage Live Attack & Post-Quantum Showcase

```bash
parole demo
# Non-interactive mode (auto-approves TouchID step):
parole demo --headless
```

### Build the Native macOS Menu Bar App (`Parole.app` + `.dmg`)

```bash
CREATE_DMG=1 ./macos-app/build-app.sh
open dist/Parole.app
```

## License

Core CLI & daemon (`crates/parole-core`, `crates/parole`): **MIT OR Apache-2.0**.
