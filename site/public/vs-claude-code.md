# Claude Code mask mode vs. Parole

Claude Code's sandbox can now **mask** credentials: sandboxed shell commands see a per-session placeholder (the "sentinel"), and Claude Code's sandbox proxy swaps the real value back in only on requests to the hosts you list in `injectHosts`. Parole does something similar with phantom tokens and its own proxy. This page compares the two and says how to use them together.

Source for every Claude Code claim below: the Claude Code sandboxing docs, <https://code.claude.com/docs/en/sandboxing> (read 4 December 2026). Claude Code features change quickly; check the page for your version.

## Short answer

- **Mask mode protects sandboxed shell commands, inside Claude Code only.** It is built in, free, and needs no extra daemon. Per the docs, `sandbox.credentials` "affects sandboxed Bash commands only": hooks, local MCP servers, plugin monitors, LSP servers, the status line, `apiKeyHelper` and mods "run with your full access", and WebFetch/WebSearch follow permission rules instead.
- **Parole keeps the real key out of the agent's process altogether**, for any agent (Claude Code, Codex, Antigravity, Grok Build, scripts, MCP servers, containers), and adds request-level policy, Touch ID approvals, AWS SigV4 signing and a signed audit log.
- **Recommended: use both, with Parole upstream.** Run `parole run -- claude` and then `parole setup claude --native-mask`. Claude Code's environment then holds Parole *phantoms*, and mask mode hides even the phantom from sandboxed commands. No real key is ever in Claude Code's process, so the parts mask mode does not cover (MCP servers, hooks, WebFetch) also see only phantoms.

## What each covers

| | Claude Code mask mode | Parole |
|---|---|---|
| Where the real key lives | In Claude Code's own environment (`envVars`) or a file you name (`files`); Claude Code reads it and keeps it out of sandboxed commands | Encrypted vault (`~/.parole/vault`, ML-KEM-1024 + X25519 envelope); never in the agent's environment or files |
| What the agent's shell commands see | A per-session sentinel | A phantom token (`sk-ant-parole-…`), worthless off the proxy |
| Hooks, local MCP servers, LSP, status line, `apiKeyHelper`, mods | **Not covered**: they run unsandboxed with full access (docs) | Covered when Claude Code runs under `parole run`: they inherit phantoms. `parole mcp` also wraps an MCP server in the sandbox |
| WebFetch / WebSearch | **Not covered** by the sandbox; `allowedDomains` does not limit WebFetch (docs) | Under `parole run`, Claude Code's process holds only phantoms, so WebFetch can at most send a phantom (and it goes through Parole's proxy where the client honours `HTTPS_PROXY`) |
| `!` shell-mode commands, `excludedCommands`, unsandboxed retries | Run outside the sandbox (docs) | Inherit phantoms and the proxy when Claude Code runs under `parole run` |
| Other agents (Codex, Antigravity, Grok Build, scripts, CI, Docker) | No | Yes (`parole run`, `parole mcp`, `parole docker`, remote agents with per-agent tokens) |
| Host pinning | `injectHosts` per entry; each host must also be in `network.allowedDomains`; without `injectHosts` it substitutes on **every** allowed domain | Every secret has pinned hosts; a phantom sent anywhere else is refused (raw, base64 in three alignments, hex, URL-encoded, Basic) |
| Where the swap happens in a request | Request contents (the docs say the proxy "substitutes the real value inside request contents"; exact scope not documented) | Credential headers only by default (`Authorization`, `X-Api-Key`, …); query/body only by explicit per-secret opt-in. Blocks the "store the key in an issue body, read it back" attack |
| Response scrubbing | Not documented | Real values are scrubbed from responses, including gzip and SSE streams |
| TLS interception | Experimental `network.tlsTerminate`; required for masking ("without it, masking fails without exposing anything") | Always on for pinned hosts; persistent local ECDSA P-384 / SHA-384 CA |
| Upstream key exchange | Not documented | Hybrid post-quantum: `X25519MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM1024`, then classical; `[tls] prefer_cnsa` puts `SecP384r1MLKEM1024` first. `parole pq scan` / `pq report` show which servers and keys are still classical |
| AWS SigV4 | Re-signs with the real values when `AWS_ACCESS_KEY_ID` + `AWS_SECRET_ACCESS_KEY` are masked together (v2.1.221+); streaming uploads, presigned URLs and SigV4A are failed | Re-signs SigV4 itself with the real secret; S3 bucket allowlist |
| Files | `files` entries with `extract`/`decode`. On macOS sandboxed commands "can't read the file at all" (same effect as deny); directories, globs, >8 MiB and non-UTF-8 files fall back to `deny`; with the default `onExtractNoMatch: warn` a file whose pattern does not match is readable **unmasked** | Hides common credential files (`~/.aws`, `~/.config/gh`, `~/.netrc`, …) from the agent; keys move into the vault |
| Request policy | Domain allowlist only | Per-provider rules (GitHub org allowlist, gist block, Stripe refund/delete, AWS IAM, SQL `DROP`, Supabase unfiltered writes), mutation rate limit, egress modes (`open` / `touchid` / `allowlist`) |
| Human approval | Claude Code's permission prompts | Touch ID on high-risk calls, minting a 60-second lease |
| Audit | Not documented | Hash-chained log, every entry signed with ML-DSA-87 (+ Ed25519, optional ECDSA P-384), tail-truncation anchor in the vault |
| Who may configure it | Mask entries, `tlsTerminate`, `allowPlaintextInject`, `awsPairs`, `sigv4` are honoured only from user, managed and `--settings` settings; ignored in a repository's `.claude/settings.json` | Global `~/.parole/parole.toml`; a project `parole.toml` applies only once its exact SHA-384 hash is trusted, and can never loosen global egress |
| Platforms | macOS, Linux, WSL2 (no sandbox on native Windows) | macOS (Seatbelt), Linux (bubblewrap); proxy-only elsewhere |
| Cost / install | Built in | Separate CLI + daemon (open source); macOS app is paid |

## What each misses

**Claude Code mask mode**

- Only sandboxed Bash commands are covered. Anything Claude Code runs outside the sandbox (hooks, MCP servers, WebFetch, `!` commands, excluded commands) sees the real value if it is in the environment or a readable file.
- The real value is in Claude Code's own process. A bug or a malicious plugin there reaches it.
- Masking needs the experimental `tlsTerminate`. A missing `injectHosts` means substitution on every allowed domain.
- File masking on macOS is effectively deny; a non-matching `extract` pattern leaves the file readable unless you set `onExtractNoMatch`.
- No per-request policy beyond domains, no response scrubbing documented, no approvals, no audit log.
- Only Claude Code.

**Parole**

- The phantom is in the agent's environment. It is useless off the proxy, but a compromised agent can still *use* it through the proxy on the pinned hosts, for any call the L7 policy does not gate (the same is true of mask mode).
- The macOS boundary is a same-user Seatbelt sandbox (`sandbox-exec`, deprecated by Apple); see `THREAT_MODEL.md` for the full list of gaps, including the open Keychain and, in `open` egress mode, non-key exfiltration.
- A separate daemon, a local CA to trust, and one more thing to install and update.
- Upstream post-quantum key exchange depends on the server; GitHub, Stripe, Slack, SendGrid and npm were classical when last tested.

## How they fit together

**Recommended: Parole upstream, mask mode inside.**

```text
sandboxed shell command ── sentinel ──▶ Claude Code sandbox proxy ── phantom ──▶ paroled ── real key ──▶ API
                                         (mask: sentinel→phantom        (phantom→real, pinned hosts,
                                          only for injectHosts)           policy, Touch ID, audit)
```

1. `parole run -- claude` (or `parole setup claude --shell` once). Claude Code starts with phantoms in its environment, `HTTPS_PROXY` pointing at `paroled` and Parole's CA in `NODE_EXTRA_CA_CERTS` / `SSL_CERT_FILE`.
2. `parole setup claude --native-mask` writes `~/.claude/settings.json` (user settings, because Claude Code ignores mask entries in project settings): `sandbox.enabled`, `network.tlsTerminate`, the pinned hosts in `network.allowedDomains`, and one `mask` entry per vaulted variable with `injectHosts` set to that secret's exact pinned hosts. The file is backed up to `settings.json.parole-bak` first and re-running it changes nothing. `--print` shows the JSON without writing; `--remove` takes Parole's entries out again.
3. `parole doctor` reports whether mask mode is on, and flags mask entries placed in a project `.claude/settings.json` (where Claude Code ignores them).

Example of what step 2 writes for an OpenAI and a GitHub key:

```json
{
  "sandbox": {
    "enabled": true,
    "network": {
      "tlsTerminate": {},
      "allowedDomains": ["api.openai.com", "api.github.com"]
    },
    "credentials": {
      "envVars": [
        { "name": "OPENAI_API_KEY", "mode": "mask", "injectHosts": ["api.openai.com"] },
        { "name": "GITHUB_TOKEN", "mode": "mask", "injectHosts": ["api.github.com"] }
      ]
    }
  }
}
```

What Parole leaves out on purpose:

- **AWS keys** are not masked: Parole already re-signs SigV4, and Claude Code's re-signing would first sign with the phantom.
- **Secrets pinned only to wildcard hosts** (`*.example.com`) are not masked: the docs show `injectHosts` with exact names only, and a mask entry without `injectHosts` would substitute on every allowed domain. Sandboxed commands still see only the phantom for these.
- A `deny` entry you already wrote for the same variable is kept (deny wins in Claude Code anyway).

Why this order and not the reverse: with mask mode alone, the real key sits in Claude Code's environment and every unsandboxed component can read it. Putting Parole underneath means the most a mask-mode gap can leak is a phantom.

**Alternative: mask mode alone for Claude Code, Parole for everything else.** Reasonable if you use Claude Code only for code that never needs your keys, and other agents for the rest. Keep real keys out of Claude Code's environment entirely in that case (start it from a shell without them), because mask mode does not cover hooks or MCP servers.

## Not verified

- The full chain (Claude Code's `tlsTerminate` proxy forwarding to `paroled` as its upstream `HTTPS_PROXY`, trusting Parole's CA through `NODE_EXTRA_CA_CERTS`) has not been run end to end with a Claude Code build that has mask mode. The docs say Claude Code "tunnels allowed connections through that upstream proxy" for a corporate `HTTPS_PROXY`; whether that also holds after TLS termination is not stated. If it does not, mask entries make requests fail (the sentinel reaches the server), they do not expose the key.
- Whether `injectHosts` accepts wildcards. Parole writes exact names only.
- The settings reference page (<https://code.claude.com/docs/en/settings-reference#sandbox-credentials>) was not read in full; field types come from the sandboxing page's examples.
