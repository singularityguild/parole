# Approval levels, security keys and authenticator codes (beta)

> **Beta.** Authenticator codes have been tested by hand. Security-key support has been tested with a software key only; it fails closed (a fault refuses the approval, never grants it). Please report problems with your key model.

Every action Parole pauses has a **severity**, and you choose what an approval needs at each one.
The default is unchanged from earlier releases: every level uses the macOS prompt (Touch ID, then
Apple Watch, then your login password).

## Severities

| Severity | Built-in examples (scope prefix) |
|---|---|
| critical | GitHub admin changes (`github:admin:`), AWS IAM writes (`aws:iam:`), package publishes (`publish:`), Stripe payout destinations and webhook endpoints |
| high | Stripe refunds, transfers and payouts over the threshold, deletes (`delete:`, `aws:delete:`, `stripe:delete:`), PR merges, workflow-file changes, destructive / SQL DDL / finance MCP tools, unbounded Supabase writes, unmanaged secrets in outgoing messages (`outbound:`) |
| medium | First push to a GitHub org, writes to an unlisted S3 bucket or Slack channel, unlisted webhooks, your own `touchid` rules, mutation bursts, anything not listed |
| low | A host the agent has not used before (`egress:host:`) |

A combined scope takes its highest part. Taint (`taint:…`) and remote-agent (`agent:…`) wrappers
do not change the severity. `parole approval status --scope github:push:acme` shows the level of
any scope.

## Factors

| Factor | Config name | What it takes |
|---|---|---|
| macOS prompt | `local` | Touch ID, Apple Watch or login password |
| Security key | `security_key` | A touch on an enrolled FIDO2 key (YubiKey, SoloKey, Google Titan…) |
| Authenticator code | `totp` | A 6-digit code from 1Password, Google Authenticator, Authy… typed into a dialog Parole shows |
| No prompt | `none` | Approved and logged (still leased and audited) |

A level can need several factors; all must pass.

```toml
# ~/.parole/parole.toml
[approval]
low      = "local"
medium   = "local"
high     = "security_key"
critical = ["security_key", "local"]

[approval.scopes]        # raise a scope's level (never lower it)
"github:push:" = "high"
```

Restart `paroled` (`parole stop`; the next command starts it) after editing.

## Enrolling

Run these in your own terminal, not inside `parole run`:

```bash
parole approval add-key --name yubikey-5c    # touch the key twice: register, then check
parole approval totp-setup                   # scan the QR code, type one code to confirm
parole approval status                       # levels, enrolled factors, anything missing
parole approval test --level critical        # run the prompts for a level
```

Removing a key or the authenticator (`remove-key`, `totp-remove`) needs the macOS prompt plus
every factor your critical level uses that is still enrolled. If you lose your only key, delete
`~/.parole/vault/approval_factors.json` from your own shell and enrol again.

`parole doctor` warns when a level needs a factor that is not enrolled: actions at that level are
refused until you add one.

## How it holds against the agent

- `paroled` checks every factor, outside the sandbox. The agent's request only names an action;
  it cannot answer the prompt.
- **Security key:** each approval signs a fresh random 32-byte challenge. Parole checks the
  relying party (`parole.sh`), the user-presence flag (a physical touch) and the signature against
  the public key stored at enrolment, and that the key's signature counter moved forward. The
  sandbox denies raw USB HID (`IOHIDLibUserClient`), so the agent cannot talk to the key directly.
- **Authenticator code:** the code goes into a system dialog `paroled` shows, never the agent's
  terminal. Each code is accepted once (codes from the current 30-second step or either neighbour,
  newer than the last one used). The shared secret is stored in `vault/`, which the sandbox
  cannot read.
- Enrolled factors live in `~/.parole/vault/approval_factors.json` (0600). The sandbox can neither
  read nor write it.
- A trusted project `parole.toml` can add factors or raise a scope's severity. It cannot remove
  factors, set a level to `none`, or lower a severity.

## Limits

- Security keys and code dialogs are macOS only today, like the macOS prompt. With no logged-in
  desktop (SSH), code dialogs cannot be shown and those approvals are refused.
- Keys are used without a PIN (user presence only). A key that insists on a PIN at registration
  asks for it once during `add-key`.
- With more than one FIDO key plugged in, Parole asks you to leave just one.
