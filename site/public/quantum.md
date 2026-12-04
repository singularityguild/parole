# Quantum Exposure Index: which APIs are quantum-safe? (4 December 2026)

Parole checked 48 APIs that AI coding agents commonly call. **37 negotiate post-quantum key exchange (X25519MLKEM768). 11 still use classical key exchange**: GitHub, Stripe, Slack, npm, SendGrid, Mailgun, Postmark, Airtable, Segment.

Traffic encrypted with classical key exchange can be recorded today and decrypted once quantum computers can break it (harvest now, decrypt later). An API key sent over such a connection is exposed for as long as the key stays valid.

Checked 2026-12-04T04:23:22.645125Z from London, UK, with a TLS 1.3 ClientHello offering X25519MLKEM768 and X25519; the group each server picked is recorded. Results vary by region and change over time. Run it yourself: `cargo install parole && parole pq scan`. Data: https://parole.sh/quantum.json (CC BY 4.0).

| API | Host | Category | Key exchange | TLS |
|---|---|---|---|---|
| GitHub | github.com | Code and packages | Classical (X25519) | TLS 1.3 |
| GitHub API | api.github.com | Code and packages | Classical (X25519) | TLS 1.3 |
| Stripe | api.stripe.com | Payments and commerce | Classical (X25519) | TLS 1.3 |
| Slack | slack.com | Messaging and email | Classical (X25519) | TLS 1.3 |
| Slack webhooks | hooks.slack.com | Messaging and email | Classical (X25519) | TLS 1.3 |
| npm | registry.npmjs.org | Code and packages | Classical (X25519) | TLS 1.2 |
| SendGrid | api.sendgrid.com | Messaging and email | Classical (X25519) | TLS 1.3 |
| Mailgun | api.mailgun.net | Messaging and email | Classical (X25519) | TLS 1.2 |
| Postmark | api.postmarkapp.com | Messaging and email | Classical (X25519) | TLS 1.3 |
| Airtable | api.airtable.com | Productivity and data | Classical (secp256r1) | TLS 1.2 |
| Segment | api.segment.io | Productivity and data | Classical (X25519) | TLS 1.3 |
| Anthropic | api.anthropic.com | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Cohere | api.cohere.com | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| DeepSeek | api.deepseek.com | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| ElevenLabs | api.elevenlabs.io | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Google Gemini | generativelanguage.googleapis.com | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Groq | api.groq.com | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Hugging Face | huggingface.co | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Mistral | api.mistral.ai | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| OpenAI | api.openai.com | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| OpenRouter | openrouter.ai | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Perplexity | api.perplexity.ai | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Pinecone | api.pinecone.io | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Replicate | api.replicate.com | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Together AI | api.together.xyz | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| xAI | api.x.ai | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| AWS S3 | s3.amazonaws.com | Cloud and hosting | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| AWS STS | sts.amazonaws.com | Cloud and hosting | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Cloudflare | api.cloudflare.com | Cloud and hosting | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| DigitalOcean | api.digitalocean.com | Cloud and hosting | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Heroku | api.heroku.com | Cloud and hosting | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Netlify | api.netlify.com | Cloud and hosting | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Supabase | api.supabase.com | Cloud and hosting | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Vercel | api.vercel.com | Cloud and hosting | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Bitbucket | api.bitbucket.org | Code and packages | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| crates.io | crates.io | Code and packages | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| GitLab | gitlab.com | Code and packages | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| PyPI | pypi.org | Code and packages | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Resend | api.resend.com | Messaging and email | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Twilio | api.twilio.com | Messaging and email | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| PayPal | api.paypal.com | Payments and commerce | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Shopify | api.shopify.com | Payments and commerce | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Atlassian | api.atlassian.com | Productivity and data | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Datadog | api.datadoghq.com | Productivity and data | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| HubSpot | api.hubapi.com | Productivity and data | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Linear | api.linear.app | Productivity and data | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Notion | api.notion.com | Productivity and data | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Sentry | sentry.io | Productivity and data | Quantum-safe (X25519MLKEM768) | TLS 1.3 |

What to do: give keys that cross classical key exchange short lifetimes and rotate them often. `parole pq report` shows which of your own keys are affected, from your agent's real traffic.
