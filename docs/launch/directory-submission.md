# Listing Parole in agent directories

Status on 7 December 2026: nothing is submitted. This page says what each directory needs, what waits on the repo going public or on the 0.3.0 release, and the exact commands to run. the maintainer submits; agents only prepare.

| Directory | What we list | Ready now? | Waits on |
|---|---|---|---|
| Claude plugin directory | The plugin in `integrations/claude-plugin/` | Yes, if submitted from `singularityguild/parole-plugin` (already public) | Nothing. From `singularityguild/parole` it waits on the repo going public |
| Official MCP Registry | `server.json` (stdio `parole mcp-serve`, from crates.io) | Technically yes for 0.2.0 | Repo public (the listing links to it); 0.3.0 for the new tools' behaviour |
| Codex plugin directory | Nothing for now | No | A remote MCP server; see below |

## 1. Claude plugin directory

Docs: <https://claude.com/docs/directory/publish>, <https://claude.com/docs/plugins/submit>, <https://claude.com/docs/plugins/pre-submission-checklist>.

### What the plugin is

`integrations/claude-plugin/` is the source of truth. It is the public `singularityguild/parole-plugin` plugin (0.3.0: session-start hook, Bash/Read guard, skill, `/parole:check`) plus:

- `mcpServers.parole`: starts `parole mcp-serve` from `PATH` (tools `parole_status`, `parole_list_secrets`, `parole_doctor`, `parole_check`, `parole_read_masked`, `parole_explain`; none returns a key value). If `parole` is not installed the server fails to start and the hooks and skill still work.
- The skill now says when to suggest `parole run -- claude`, `parole doctor`, `parole check --agents` and `parole approval status` (the last needs a release with approval levels, PR singularityguild/parole#13; the skill tells Claude to say so if the command is unknown).
- Listing fields in `plugin.json`: `icon`, `documentationUrl`, `supportUrl`, `repository`, `network.hosts: []` (the plugin reaches no network host itself).
- The session-start hook's "Parole isn't installed" context now gives Claude the setup commands and `parole check --agents`.
- Its own `README.md` (the directory blocks a plugin without a README of 40+ words) and `LICENSE` (MIT-0, as `parole-plugin`).
- `evals/`: three `claude plugin eval` cases (not under Parole, leaked key, approval level). On 7 December 2026 (`--runs 2`, Parole not on the eval's `PATH`, MCP server not started): with the plugin 1.00, 0.50 and 1.00; without it 0.00 on all three. The leaked-key misses are answers that say to rotate the key but skip `parole check --agents`.

Version 0.4.0.

### What the directory needs

- A Pro, Max, Ultra, Team or Enterprise account. Portal: <https://claude.ai/directory/manage> → Submit new → Plugin bundle.
- A GitHub repo with `.claude-plugin/plugin.json` in the plugin folder. The repo may be private while submitting (it then needs the Claude GitHub App and consent to upload the source) but **must be public before the listing goes live**. One submission per repo + folder.
- Automated checks that block: missing README (40+ words) or licence; reserved names (`claude`, `anthropic`, `mcp`, `plugin`, ...; `parole` is fine); symlinks, submodules, LFS pointers, `.DS_Store`; unpinned `npx`/`uvx` launchers; real credentials in files; invalid `hooks/hooks.json` or SKILL.md frontmatter.
- The form asks: source (repo, plugin path, tracked branch or tag), listing details (read from `plugin.json` and README), data handling (personal data, other services, retention, under-18 use), a contact email and four compliance acknowledgements.
- Every version gets automated validation and a security scan; a person reviews the first listing. `claude plugin eval` is recommended, not required.

Suggested data-handling answers: no personal data collected; no other services contacted by the plugin (the hooks read the project's `.env` locally to count keys; the MCP server talks only to the local `paroled`); nothing retained; not directed at under-18s. Contact: support@parole.sh.

Gap to decide: parole.sh has no privacy policy page (`/privacy` is 404; `terms.html` mentions privacy once). The plugin form does not require one, but the listing has a `privacyPolicyUrl` field and the Codex directory would require it. A short page saying the CLI and plugin send nothing would cover it.

### Which repo to submit from

Recommended: **`singularityguild/parole-plugin`**, plugin path `plugin`. It is public already, the main README's install line points at it (`/plugin marketplace add singularityguild/parole-plugin`), and the listing does not wait for the main repo. Sync the bundle there first:

```bash
cd ~/code/singularityguild/parole-plugin
git pull
rsync -a --delete --exclude evals/results ~/code/singularityguild/parole/integrations/claude-plugin/ plugin/
claude plugin validate --strict --profile directory plugin
claude plugin validate .            # the marketplace.json
git add -A && git commit -m "0.4.0: Parole MCP tools, when-to-run guidance, listing fields" && git push
```

(`plugin/LICENSE` and `plugin/README.md` are new there; the repo-root `README.md` and `LICENSE` stay.)

Alternative: submit `singularityguild/parole` with plugin path `integrations/claude-plugin` once that repo is public. Then retire `parole-plugin` or make it a marketplace that points at the main repo with a `git-subdir` source, so there is one copy.

### Commands

```bash
# 1. Check locally (both should end with "Validation passed")
claude plugin validate --strict --profile directory ~/code/singularityguild/parole/integrations/claude-plugin
claude plugin eval ~/code/singularityguild/parole/integrations/claude-plugin --runs 1 --no-publish

# 2. Try it as a user would
claude --plugin-dir ~/code/singularityguild/parole/integrations/claude-plugin
#    then /mcp should list plugin:parole:parole with six tools, and /parole:check should run

# 3. Sync to parole-plugin (above), then submit in the browser:
open https://claude.ai/directory/manage
#    Submit new → Plugin bundle → singularityguild/parole-plugin, plugin path "plugin", branch main
```

## 2. Official MCP Registry

Docs: <https://modelcontextprotocol.io/registry/quickstart>, schema <https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json> (the newest dated schema; the draft only changes remote URLs).

### What is listed

`server.json` at the repo root: name `sh.parole/parole`, one `cargo` package (`registryBaseUrl` `https://crates.io`, identifier `parole`), stdio transport, argument `mcp-serve`, plus `repository` (GitHub id `1482061040`) and two `icons` served from parole.sh. `mcp-publisher validate server.json` passes against the live registry (mcp-publisher 1.8.23).

### What the registry needs

- Namespace: `sh.parole/*` is proved by a DNS TXT record on parole.sh (`mcp-publisher login dns --domain parole.sh`; the Ed25519 key is in the release Mac's keychain).
- The package version must exist on crates.io (no ranges, no `latest`), and that version's README on crates.io must show the line `mcp-name: sh.parole/parole` **as visible text** (crates.io strips HTML comments). The repo README has it on line 5 and the published 0.2.0 README already shows it. Keep that line.
- The registry hosts metadata only; the install must be public (crates.io is). It does not require a public GitHub repo, but the listing's repository link 404s while the repo is private, so publish after the repo goes public.
- Each publish is a new version; `server.json`'s `version` and `packages[0].version` should both match the crate.

### Commands

At launch, after `cargo publish -p parole` for 0.3.0 (HANDOVER checklist step 5) and with the repo public:

```bash
cd ~/code/singularityguild/parole
brew install mcp-publisher
# set both "version" fields in server.json to 0.3.0
mcp-publisher validate server.json
mcp-publisher login dns --domain parole.sh   # key from MCP_PRIVATE_KEY
mcp-publisher publish server.json
curl -s "https://registry.modelcontextprotocol.io/v0.1/servers?search=sh.parole/parole"
```

To list 0.2.0 before launch instead, run the last four commands with `server.json` as it is now.

## 3. Codex plugins (OpenAI)

Docs: <https://developers.openai.com/plugins/build/plugins>, <https://developers.openai.com/plugins/deploy/submission>.

- Format: a root `plugin.json` (`$schema` `https://agent-plugins.org/schemas/1.0.0/plugin.schema.json`, OpenAI settings under `extensions["com.openai"]`), or the older `.codex-plugin/plugin.json`. Skills use the same `skills/<name>/SKILL.md`. Codex also reads a `.claude-plugin/marketplace.json`, so `codex plugin marketplace add singularityguild/parole-plugin` may already work for the skill; untested.
- Public directory: upload a ZIP at <https://platform.openai.com/plugins>; it checks an MCP connection and verifies a domain (`/.well-known/openai-apps-challenge`), wants 5 positive and 3 negative test cases, a demo video, a privacy policy URL and terms URL, and square logos. Plugins with lifecycle hooks or API-key auth are refused, and one MCP server per plugin.

Parole's plugin has hooks and a local stdio server, so it does not fit the public directory as is; a hooks-free, skill-only Codex plugin is possible but adds little over `parole setup codex --mcp` (which writes `~/.codex/config.toml`). Recommendation: skip the Codex directory at launch and point Codex users at `parole setup codex --mcp`. Revisit if OpenAI accepts local servers.

## What waits on what

| Step | Repo public | 0.3.0 released | Other |
|---|---|---|---|
| Submit plugin from `parole-plugin` | no | no (works with 0.2.0; `parole approval status` needs approval levels) | sync the bundle first |
| Submit plugin from `parole` | yes, before it goes live | no | |
| MCP Registry, 0.2.0 | recommended (repo link) | no | |
| MCP Registry, 0.3.0 | recommended | yes (`cargo publish`) | bump `server.json` |
| Homebrew install line in listings | yes | yes | no tap exists yet; `packaging/homebrew/parole.rb` still has a placeholder `sha256` |
| Codex directory | n/a | n/a | not planned (see above) |
