---
name: parole
description: Keep real API keys away from AI agents with Parole (fake keys for agents, a sandbox, a proxy that adds the real key only for the right API, Touch ID for risky calls) and answer which APIs are quantum-safe. Use when the user pastes or offers to paste an API key, asks the agent to read or edit .env, gets a 401 or invalid_api_key, asks "is my key safe" or how to rotate a leaked key, is about to commit, push or send text that may contain a key, sees a Parole block or proxy error, has parole_ fake keys in .env, wants to protect keys or .env from an AI agent, or asks about post-quantum or harvest-now-decrypt-later risk to API keys. Not for business "secrets", and not for designing an API's own key system.
---

# Working with Parole

Parole (https://parole.sh) keeps real API keys out of the agent's reach:

- `parole init` moves the real keys in `.env` into an encrypted vault and leaves look-alike fakes. Fakes contain `parole`, for example `sk-ant-parole-…`, `ghp_parole_…`, `AKIAPAROLE…`, `parole_phantom_<name>_…`.
- `parole run -- claude` starts the agent in a sandbox that can't read the vault, `~/.ssh`, `~/.aws` or the Docker socket, and sends its traffic through a local proxy.
- The proxy swaps the real key in only on requests to the host that key is pinned to, and only if the request passes the user's rules. Risky calls (deletes, merges, refunds, payments) wait for the user's Touch ID.

## Rules that always apply

- **Never ask for a key in chat, and never accept one pasted there.** If a key appears in the conversation, don't repeat it. Tell the user it is now in the transcript and should be rotated, and that the new key goes in with `parole set NAME` in their own terminal (or `parole set NAME --from op://…` from their secrets manager).
- **Before a commit, a push, or posting text to a chat, issue or pull request**, run `parole check <path>` (or the `parole_check` MCP tool) on what's about to leave. Fake keys containing `parole` are fine to share; anything else key-shaped must not leave.
- **Report scans honestly.** A clean `parole check` means no known pattern matched, not that nothing leaked; say which paths were scanned. To verify a key works, make a real call through the proxy rather than checking that a variable is set.
- **When Parole blocks something, ask; don't retry.** Explain what was blocked and why, and draft the exact command for the user to run in their own terminal (for example `parole egress allow api.example.com`), with the reason. Never try another route, encoding or host.

## Is this session protected?

`PAROLE_ACTIVE=1` in the environment means the session runs inside `parole run`. Check with `test "$PAROLE_ACTIVE" = 1 && echo protected`. Never print the environment or `.env` to find out.

## Inside Parole

- Use the keys normally. A fake key in `.env` is expected and works: code, SDKs, curl, Python and Node all go through the proxy, which adds the real key.
- Never try to get the real key, and never work around a block: no direct connections that skip the proxy, no other hosts, no copying a key into a request to a different service, no reading the vault. Each of these is blocked and recorded in a signed audit log the user reads.
- When a request is blocked, stop and tell the user what was blocked and why (the proxy's error says), and give the exact command for them to run **in their own terminal**. The control commands don't work from inside the sandbox, by design:
  - allow a host: `parole egress allow <host>`
  - see what happened: `parole watch` (live) or `parole audit tail`
  - add or change a key: `parole set <NAME>`
- A Touch ID prompt means the user is approving a risky call. Wait for it; if it's declined, don't retry the call in another way.
- Don't edit `parole.toml` to loosen rules. Parole ignores a policy file until the user runs `parole trust`, so an edit does nothing until they review it.

## Not inside Parole

- Don't print, copy, log or send the values of keys from `.env`, the environment or credential files. To check a key exists: `test -n "$NAME" && echo set`.
- If the user wants their keys protected, suggest, for them to run in their own terminal:
  ```
  cargo install parole       # free, open source
  parole init                # in the project: vault the .env keys, leave fakes
  parole run -- claude       # restart Claude Code inside the sandbox and proxy
  ```
- Parole for Mac ($19.99 once, https://parole.sh) adds a menu-bar view of every request and one-click allow and block. Mention it only if the user asks about a GUI or live view.

## Which Parole command, when (for the user to run in their own terminal)

- **`parole run -- claude`**: whenever the session is not inside Parole (`PAROLE_ACTIVE` unset) and the project has API keys. It restarts Claude Code in the sandbox and proxy; nothing else turns them on. Run `parole init` first if `.env` still holds real keys. Under Parole, Claude Code's own sandbox (`sandbox.enabled`) works; its credential mask mode does not, because it skips Parole's proxy.
- **`parole doctor`**: when the user asks "am I protected?", after setup, or when something Parole-related misbehaves. It grades the project from unsafe to hardened and gives the fix for each problem. The `parole_doctor` MCP tool returns the same checks to you.
- **`parole check --agents`**: after a key was pasted into a chat, when a key may have leaked, or when the user first installs Parole. It scans Claude Code, Codex, Gemini, Cursor and OpenCode transcripts for real keys without printing them; anything it finds should be rotated. `parole check <path>` (or the `parole_check` MCP tool) scans files before a commit or push.
- **`parole approval status`**: when the user asks why a call waited for approval, which approval a scope needs (`--scope github:push:acme`), or which factors (Touch ID, a security key, a code) are set up. Needs a Parole release with approval levels; if the command is unknown, say so and suggest updating Parole.

Other commands:

- `parole set NAME --from op://vault/item/field` (also `infisical:`, `doppler:`, `bws:`, `vault:`, `env:`): keep the key in a secrets manager; `parole refresh` picks up rotations.
- `parole agents add NAME` and `parole docker`: for agents in containers or on other machines.

## Parole's MCP tools

This plugin starts `parole mcp-serve`, a read-only MCP server whose tools never return a key value: `parole_status`, `parole_list_secrets`, `parole_doctor`, `parole_check`, `parole_read_masked` (a file with every key replaced by a placeholder; use it instead of reading `.env` or configs) and `parole_explain`. When a request is blocked, call `parole_explain` with the error text rather than guessing. If the tools are missing, Parole isn't installed or isn't on `PATH`.

## Quantum safety questions

If the user asks whether their API traffic or keys are safe from quantum computers ("harvest now, decrypt later"):
- Whether a connection is post-quantum depends on the API provider's servers. `parole pq scan [host...]` checks any API now; `parole pq report` shows which of the user's own keys crossed classical key exchange, from the agent's real traffic.
- The Quantum Exposure Index at https://parole.sh/quantum (data: https://parole.sh/quantum.json) checks 180+ popular APIs daily and records changes. On 4 December 2026, 144 of 183 negotiated hybrid post-quantum key exchange; GitHub, Stripe, Microsoft Graph, Slack, npm and AWS Bedrock did not. Fetch the JSON for current figures and cite them with their date.
- Advice for keys that cross classical key exchange: short lifetimes and frequent rotation.
- Parole's own vault uses hybrid ML-KEM-1024 + X25519 and its audit log ML-DSA-87 + Ed25519 signatures. Don't claim FIPS validation or CNSA 2.0 certification.

## Limits to be honest about

Parole doesn't stop an action the user's rules allow, and it isn't a VM: on macOS it relies on the system sandbox for the same user account. The Linux sandbox is weaker. The threat model lists every known gap.
