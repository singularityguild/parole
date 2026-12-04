# Quantum Exposure Index: which APIs are quantum-safe? (4 December 2026)

Parole checked 183 APIs that AI coding agents commonly call. **144 negotiate post-quantum key exchange (X25519MLKEM768). 39 still use classical key exchange**: GitHub, Stripe, Microsoft Graph, Slack, npm, AWS Bedrock, Docker Hub, Azure Resource Manager, Salesforce, Plaid, SendGrid, Mailgun, Postmark, Airtable, Segment, Microsoft Entra ID, AWS Lambda, GitHub Container Registry, Alibaba DashScope, Anyscale, AssemblyAI, Backblaze B2, Fly.io, Vultr, Yarn registry, Amazon SES, Pusher, SparkPost, Vonage, Chargebee, Razorpay, Amplitude, Honeycomb, PagerDuty, Typeform, Bluesky, OpenWeather.

Traffic encrypted with classical key exchange can be recorded today and decrypted once quantum computers can break it (harvest now, decrypt later). An API key sent over such a connection is exposed for as long as the key stays valid.

Checked 2026-12-04T04:31:00.846950Z from London, UK, with a TLS 1.3 ClientHello offering X25519MLKEM768 and X25519; the group each server picked is recorded. Results vary by region and change over time. Run it yourself: `cargo install parole && parole pq scan`. Data: https://parole.sh/quantum.json (CC BY 4.0).

| API | Host | Category | Key exchange | TLS |
|---|---|---|---|---|
| GitHub | github.com | Code and packages | Classical (X25519) | TLS 1.3 |
| GitHub API | api.github.com | Code and packages | Classical (X25519) | TLS 1.3 |
| Stripe | api.stripe.com | Payments and commerce | Classical (X25519) | TLS 1.3 |
| Microsoft Graph | graph.microsoft.com | Productivity and data | Classical (secp384r1) | TLS 1.3 |
| Microsoft Entra ID | login.microsoftonline.com | Identity and secrets | Classical (secp384r1) | TLS 1.3 |
| Azure Resource Manager | management.azure.com | Cloud and hosting | Classical (secp384r1) | TLS 1.3 |
| Slack | slack.com | Messaging and email | Classical (X25519) | TLS 1.3 |
| Slack webhooks | hooks.slack.com | Messaging and email | Classical (X25519) | TLS 1.3 |
| npm | registry.npmjs.org | Code and packages | Classical (X25519) | TLS 1.2 |
| AWS Bedrock | bedrock-runtime.us-east-1.amazonaws.com | AI models | Classical (X25519) | TLS 1.3 |
| AWS Lambda | lambda.us-east-1.amazonaws.com | Cloud and hosting | Classical (X25519) | TLS 1.3 |
| Docker Hub | registry-1.docker.io | Code and packages | Classical (X25519) | TLS 1.3 |
| GitHub Container Registry | ghcr.io | Code and packages | Classical (X25519) | TLS 1.3 |
| Salesforce | login.salesforce.com | Productivity and data | Classical (X25519) | TLS 1.3 |
| Plaid | production.plaid.com | Payments and commerce | Classical (X25519) | TLS 1.2 |
| SendGrid | api.sendgrid.com | Messaging and email | Classical (X25519) | TLS 1.3 |
| Mailgun | api.mailgun.net | Messaging and email | Classical (X25519) | TLS 1.2 |
| Postmark | api.postmarkapp.com | Messaging and email | Classical (X25519) | TLS 1.3 |
| Airtable | api.airtable.com | Productivity and data | Classical (secp256r1) | TLS 1.2 |
| Segment | api.segment.io | Productivity and data | Classical (X25519) | TLS 1.3 |
| Alibaba DashScope | dashscope.aliyuncs.com | AI models | Classical (X25519) | TLS 1.3 |
| Anyscale | api.anyscale.com | AI models | Classical (X25519) | TLS 1.3 |
| AssemblyAI | api.assemblyai.com | AI models | Classical (X25519) | TLS 1.3 |
| Backblaze B2 | api.backblazeb2.com | Cloud and hosting | Classical (X25519) | TLS 1.3 |
| Fly.io | api.fly.io | Cloud and hosting | Classical (X25519) | TLS 1.3 |
| Vultr | api.vultr.com | Cloud and hosting | Classical (X25519) | TLS 1.3 |
| Yarn registry | registry.yarnpkg.com | Code and packages | Classical (X25519) | TLS 1.2 |
| Amazon SES | email.us-east-1.amazonaws.com | Messaging and email | Classical (X25519) | TLS 1.3 |
| Pusher | api.pusherapp.com | Messaging and email | Classical (secp256r1) | TLS 1.2 |
| SparkPost | api.sparkpost.com | Messaging and email | Classical (secp256r1) | TLS 1.2 |
| Vonage | api.nexmo.com | Messaging and email | Classical (X25519) | TLS 1.3 |
| Chargebee | api.chargebee.com | Payments and commerce | Classical (X25519) | TLS 1.3 |
| Razorpay | api.razorpay.com | Payments and commerce | Classical (X25519) | TLS 1.3 |
| Amplitude | api2.amplitude.com | Productivity and data | Classical (X25519) | TLS 1.3 |
| Honeycomb | api.honeycomb.io | Productivity and data | Classical (secp256r1) | TLS 1.2 |
| PagerDuty | api.pagerduty.com | Productivity and data | Classical (secp256r1) | TLS 1.3 |
| Typeform | api.typeform.com | Productivity and data | Classical (secp256r1) | TLS 1.2 |
| Bluesky | bsky.social | Social and media | Classical (X25519) | TLS 1.3 |
| OpenWeather | api.openweathermap.org | Social and media | Classical (X25519) | TLS 1.3 |
| AI21 | api.ai21.com | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Anthropic | api.anthropic.com | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Cerebras | api.cerebras.ai | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Cohere | api.cohere.com | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Cohere (legacy host) | api.cohere.ai | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Deepgram | api.deepgram.com | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| DeepSeek | api.deepseek.com | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| ElevenLabs | api.elevenlabs.io | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| fal | api.fal.ai | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Fireworks AI | api.fireworks.ai | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Google Gemini | generativelanguage.googleapis.com | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Google Vertex AI | aiplatform.googleapis.com | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Groq | api.groq.com | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Hugging Face | huggingface.co | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Jina AI | api.jina.ai | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| LangSmith | api.smith.langchain.com | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Mistral | api.mistral.ai | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Moonshot | api.moonshot.ai | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| OpenAI | api.openai.com | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| OpenRouter | openrouter.ai | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Perplexity | api.perplexity.ai | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Pinecone | api.pinecone.io | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Replicate | api.replicate.com | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Runway | api.runwayml.com | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Stability AI | api.stability.ai | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Together AI | api.together.xyz | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Voyage AI | api.voyageai.com | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Weights & Biases | api.wandb.ai | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| xAI | api.x.ai | AI models | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| AWS DynamoDB | dynamodb.us-east-1.amazonaws.com | Cloud and hosting | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| AWS S3 | s3.amazonaws.com | Cloud and hosting | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| AWS STS | sts.amazonaws.com | Cloud and hosting | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Cloudflare | api.cloudflare.com | Cloud and hosting | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Convex | api.convex.dev | Cloud and hosting | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| DigitalOcean | api.digitalocean.com | Cloud and hosting | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Fastly | api.fastly.com | Cloud and hosting | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Firestore | firestore.googleapis.com | Cloud and hosting | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Google Cloud Storage | storage.googleapis.com | Cloud and hosting | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Google OAuth | oauth2.googleapis.com | Cloud and hosting | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Heroku | api.heroku.com | Cloud and hosting | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Hetzner Cloud | api.hetzner.cloud | Cloud and hosting | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Linode | api.linode.com | Cloud and hosting | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| MongoDB Atlas | cloud.mongodb.com | Cloud and hosting | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Neon | console.neon.tech | Cloud and hosting | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Netlify | api.netlify.com | Cloud and hosting | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| ngrok | api.ngrok.com | Cloud and hosting | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| PlanetScale | api.planetscale.com | Cloud and hosting | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Railway | backboard.railway.app | Cloud and hosting | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Render | api.render.com | Cloud and hosting | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Supabase | api.supabase.com | Cloud and hosting | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Tailscale | api.tailscale.com | Cloud and hosting | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Turso | api.turso.tech | Cloud and hosting | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Upstash | api.upstash.com | Cloud and hosting | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Vercel | api.vercel.com | Cloud and hosting | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Bitbucket | api.bitbucket.org | Code and packages | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Buildkite | api.buildkite.com | Code and packages | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| CircleCI | circleci.com | Code and packages | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Codecov | codecov.io | Code and packages | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| crates.io | crates.io | Code and packages | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| GitLab | gitlab.com | Code and packages | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Go module proxy | proxy.golang.org | Code and packages | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| JSR | jsr.io | Code and packages | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Maven Central | repo1.maven.org | Code and packages | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| npms | api.npms.io | Code and packages | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| NuGet | api.nuget.org | Code and packages | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Packagist | packagist.org | Code and packages | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| PyPI | pypi.org | Code and packages | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| PyPI uploads | upload.pypi.org | Code and packages | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| RubyGems | rubygems.org | Code and packages | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Snyk | app.snyk.io | Code and packages | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| SonarCloud | sonarcloud.io | Code and packages | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| 1Password | my.1password.com | Identity and secrets | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Auth0 | auth0.com | Identity and secrets | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Bitwarden | api.bitwarden.com | Identity and secrets | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Clerk | api.clerk.com | Identity and secrets | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Doppler | api.doppler.com | Identity and secrets | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Google accounts | accounts.google.com | Identity and secrets | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Infisical | app.infisical.com | Identity and secrets | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Okta | developer.okta.com | Identity and secrets | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Stytch | api.stytch.com | Identity and secrets | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| WorkOS | api.workos.com | Identity and secrets | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Ably | rest.ably.io | Messaging and email | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Brevo | api.brevo.com | Messaging and email | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Customer.io | track.customer.io | Messaging and email | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Discord | discord.com | Messaging and email | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Intercom | api.intercom.io | Messaging and email | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Knock | api.knock.app | Messaging and email | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Mailchimp | api.mailchimp.com | Messaging and email | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Novu | api.novu.co | Messaging and email | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| OneSignal | onesignal.com | Messaging and email | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Resend | api.resend.com | Messaging and email | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Telegram | api.telegram.org | Messaging and email | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Twilio | api.twilio.com | Messaging and email | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Adyen | checkout-test.adyen.com | Payments and commerce | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Braintree | api.braintreegateway.com | Payments and commerce | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Checkout.com | api.checkout.com | Payments and commerce | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Coinbase | api.coinbase.com | Payments and commerce | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| GoCardless | api.gocardless.com | Payments and commerce | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Lemon Squeezy | api.lemonsqueezy.com | Payments and commerce | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Mollie | api.mollie.com | Payments and commerce | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Paddle | api.paddle.com | Payments and commerce | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| PayPal | api.paypal.com | Payments and commerce | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Recurly | api.recurly.com | Payments and commerce | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Shopify | api.shopify.com | Payments and commerce | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Square | connect.squareup.com | Payments and commerce | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Wise | api.wise.com | Payments and commerce | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Asana | app.asana.com | Productivity and data | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Atlassian | api.atlassian.com | Productivity and data | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Box | api.box.com | Productivity and data | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Calendly | api.calendly.com | Productivity and data | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| ClickUp | api.clickup.com | Productivity and data | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Contentful | api.contentful.com | Productivity and data | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Datadog | api.datadoghq.com | Productivity and data | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Dropbox | api.dropboxapi.com | Productivity and data | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Figma | api.figma.com | Productivity and data | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Google Docs | docs.googleapis.com | Productivity and data | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Google Maps | maps.googleapis.com | Productivity and data | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Google Sheets | sheets.googleapis.com | Productivity and data | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Grafana Cloud | grafana.com | Productivity and data | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| HubSpot | api.hubapi.com | Productivity and data | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| LaunchDarkly | app.launchdarkly.com | Productivity and data | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Linear | api.linear.app | Productivity and data | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Mapbox | api.mapbox.com | Productivity and data | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Miro | api.miro.com | Productivity and data | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Mixpanel | api.mixpanel.com | Productivity and data | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| monday.com | api.monday.com | Productivity and data | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| New Relic | api.newrelic.com | Productivity and data | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Notion | api.notion.com | Productivity and data | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| PostHog | us.i.posthog.com | Productivity and data | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Sanity | api.sanity.io | Productivity and data | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Sentry | sentry.io | Productivity and data | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Trello | api.trello.com | Productivity and data | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Webflow | api.webflow.com | Productivity and data | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| WordPress.com | public-api.wordpress.com | Productivity and data | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Zapier | hooks.zapier.com | Productivity and data | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Zoom | api.zoom.us | Productivity and data | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| LinkedIn | api.linkedin.com | Social and media | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Meta Graph | graph.facebook.com | Social and media | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Pinterest | api.pinterest.com | Social and media | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Reddit | oauth.reddit.com | Social and media | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Spotify | api.spotify.com | Social and media | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| Twitch | api.twitch.tv | Social and media | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| X | api.x.com | Social and media | Quantum-safe (X25519MLKEM768) | TLS 1.3 |
| YouTube Data | youtube.googleapis.com | Social and media | Quantum-safe (X25519MLKEM768) | TLS 1.3 |

Updated daily. History: https://parole.sh/quantum-history.json

What to do: give keys that cross classical key exchange short lifetimes and rotate them often. `parole pq report` shows which of your own keys are affected, from your agent's real traffic.
