# Parole for Claude Code

[Parole](https://parole.sh) keeps real API keys away from AI coding agents: fake keys in `.env`, a sandbox, a local proxy that adds the real key only on requests to the right API, and an approval prompt (Touch ID, Apple Watch or password) before risky calls.

This plugin brings Parole into Claude Code:

- **Parole's MCP tools.** Starts `parole mcp-serve`, a read-only server whose tools never return a key value: `parole_status`, `parole_list_secrets`, `parole_doctor`, `parole_check`, `parole_read_masked` and `parole_explain`.
- **A check at the start of every session.** If the project's `.env` holds real keys, or the session wasn't started with `parole run -- claude`, it tells you, and tells Claude to keep key values out of its output. It never prints a value.
- **A guard on Bash and Read.** Blocks the obvious ways of printing secrets: `cat .env`, `printenv`, reading `~/.aws/credentials`, `~/.ssh/id_*` or Parole's vault. It's a seatbelt against accidents and casual prompt injection, not a security boundary. The boundary is `parole run -- claude`.
- **A skill** that teaches Claude to work inside Parole and when to suggest `parole run -- claude`, `parole doctor`, `parole check --agents` and `parole approval status`.
- **`/parole:check`** to see whether the current session is protected.

## Install

In Claude Code:

```
/plugin install parole --marketplace singularityguild/parole-plugin
```

## Requirements

The `parole` CLI on your `PATH` (macOS or Linux). Without it the plugin's MCP server doesn't start; the hooks and skill still work.

```
cargo install parole       # free, open source
parole init                # vault the keys in .env, leave fakes
parole run -- claude       # start Claude Code inside the sandbox and proxy
```

The CLI is free and open source. [Parole for Mac](https://parole.sh) ($19.99 once) adds a menu-bar view of every request.

## Privacy

The plugin sends nothing anywhere. Its hooks read only the current project's `.env` files, to count real-looking keys (names and values are never printed). The MCP server runs locally and talks only to the local Parole daemon.

## Licence

MIT-0. Questions: support@parole.sh
