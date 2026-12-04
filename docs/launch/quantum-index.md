# Launch drafts: Quantum Exposure Index (4 December 2026)

Data: https://parole.sh/quantum (JSON at /quantum.json). Scanned 4 Dec 2026 04:23 UTC from London, one vantage point.
UPDATE: the index now covers 183 APIs and refreshes daily (144 quantum-safe, 39 classical on 4 Dec, including Microsoft Graph, Azure, Entra ID, AWS Bedrock and Lambda, Docker Hub, GHCR, Plaid, Salesforce). Rewrite the numbers below from https://parole.sh/quantum.json on the day you post.

Original 48-API facts: 37 negotiate hybrid X25519MLKEM768; 11 are classical:
GitHub (web and API), Stripe, Slack (and webhooks), npm, SendGrid, Mailgun, Postmark, Airtable, Segment.
Every AI model API checked (Anthropic, OpenAI, Gemini, Mistral, Groq, xAI, DeepSeek...) plus AWS, Cloudflare, GitLab, PayPal and Shopify are quantum-safe.

Before posting: re-run the scan (`site/tools/build_quantum.py --hosts`, then rebuild) so the numbers are from the day you post, and check one or two results from a second network. Don't claim more than the data shows: one location, one point in time, CDN edges can differ.

---

## Hacker News (Show HN)

**Title:** Show HN: Which APIs are quantum-safe? GitHub, Stripe and npm aren't yet

**Text:**
I build Parole, a tool that keeps real API keys away from AI coding agents. Part of it records which key exchange each upstream API negotiates, so I pointed it at 48 APIs that agents call most.

37 negotiate hybrid post-quantum key exchange (X25519MLKEM768). 11 don't: GitHub (web and API), Stripe, Slack, npm, SendGrid, Mailgun, Postmark, Airtable and Segment. Every model API I tried does, and so do AWS, Cloudflare, GitLab, PayPal and Shopify.

Why it matters: traffic recorded today can be decrypted once quantum computers can break classical key exchange ("harvest now, decrypt later"). Every request carries its API key in a header, so a recording of the request is a recording of the key, and API keys often live for years.

Method: a TLS 1.3 ClientHello offering X25519MLKEM768 and X25519, recording the group the server picks. One vantage point (London), one moment; edges differ. The data is CC BY 4.0 as JSON, and `parole pq scan` lets you check any host yourself.

Index: https://parole.sh/quantum

Happy to add APIs people care about.

---

## X / Bluesky thread

1/ 11 of 48 popular APIs still aren't quantum-safe.

GitHub, Stripe, Slack and npm all negotiate classical key exchange today. Every AI model API I checked is post-quantum.

parole.sh/quantum

2/ Why care: "harvest now, decrypt later". Recorded TLS traffic can be decrypted once quantum computers break X25519. Your API key is in the request header, and keys often live for years.

3/ Quantum-safe today (X25519MLKEM768): Anthropic, OpenAI, Gemini, Mistral, Groq, xAI, DeepSeek, AWS, Cloudflare, Vercel, Supabase, GitLab, PayPal, Shopify, Twilio, PyPI, crates.io...

Still classical: GitHub, Stripe, Slack, npm, SendGrid, Mailgun, Postmark, Airtable, Segment.

4/ GitLab is quantum-safe; GitHub isn't. PyPI and crates.io are; npm isn't.

5/ Check your own: `cargo install parole && parole pq scan`. Or `parole pq report` to see which of YOUR keys crossed classical key exchange, from your coding agent's real traffic.

Data is open (CC BY 4.0): parole.sh/quantum.json

---

## LinkedIn

Harvest now, decrypt later isn't theoretical for API keys.

I checked 48 APIs that AI coding agents call every day. 37 already negotiate post-quantum key exchange. 11 don't, including GitHub, Stripe, Slack and npm.

A recording of a request over a classical connection is a recording of the API key inside it, and most API keys live for years. Until those providers switch on post-quantum TLS, the practical defence is short-lived keys and regular rotation.

The full index, method and open data: https://parole.sh/quantum

---

## Reddit (r/ClaudeAI, r/cursor, r/netsec: check each sub's self-promotion rules first)

**Title:** I checked which APIs your coding agent talks to are quantum-safe: GitHub, Stripe and npm aren't yet

Same body as HN, shorter, with the table link. In r/netsec lead with the method and caveats, not the product.

---

## Follow-ups that keep it going

- Re-run the scan weekly and post changes ("Stripe just turned on post-quantum TLS"). The generator makes this a two-command job; a scheduled job could open a PR with the diff.
- Accept requests: "add my API" by email; publish the list of additions.
- Reply to the providers' engineering accounts with their row, politely asking for a timeline.
- Offer the JSON to security newsletters (tl;dr sec, Risky Business, The Register) as a data point.
