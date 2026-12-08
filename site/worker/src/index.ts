import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { aiAgent, assetEvents, bump, isProbablyBot, markdownTwin, wantsMarkdown } from "./stats";
import { APPROVE_PAGE_HEADERS, ApproveEnv, cleanup as cleanupApprovals, handleApprove } from "./approve";

export interface Env extends ApproveEnv {
  ASSETS: Fetcher;
  STRIPE_SECRET_KEY: string;
  STRIPE_WEBHOOK_SECRET: string;
  PAROLE_VENDOR_PRIVATE_KEY: string;
  // The ML-DSA-87 key is 6.5 kB as text, over Cloudflare's 5.1 kB secret limit, so it can be stored in two halves.
  PAROLE_VENDOR_PRIVATE_KEY_1?: string;
  PAROLE_VENDOR_PRIVATE_KEY_2?: string;
  RESEND_API_KEY?: string;
  LICENSE_FROM_EMAIL?: string;
  EMAIL?: { send(message: Record<string, unknown>): Promise<{ messageId: string }> };
  PRICE_CENTS: string;
  PRODUCT_NAME: string;
  DMG_DOWNLOAD_URL: string;
  STRIPE_AUTOMATIC_TAX?: string;
  STRIPE_REQUIRE_TERMS?: string;
  STRIPE_MANAGED_PAYMENTS?: string;
  STRIPE_TAX_CODE?: string;
  SALES_PAUSED?: string;
  STATS?: D1Database;
}

const LICENSE_CTX = new TextEncoder().encode("parole.pro.license.mldsa87.v1");
const LICENSE_PREFIX = "PAROLE1.";

const SECURITY_HEADERS: Record<string, string> = {
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "strict-origin-when-cross-origin",
};

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    if (!env.PAROLE_VENDOR_PRIVATE_KEY && env.PAROLE_VENDOR_PRIVATE_KEY_1 && env.PAROLE_VENDOR_PRIVATE_KEY_2) {
      env = { ...env, PAROLE_VENDOR_PRIVATE_KEY: env.PAROLE_VENDOR_PRIVATE_KEY_1.trim() + env.PAROLE_VENDOR_PRIVATE_KEY_2.trim() };
    }
    const url = new URL(request.url);

    // Approve from your phone: an untrusted relay for sealed requests (src/approve.ts).
    if (url.pathname.startsWith("/api/approve/")) {
      return handleApprove(request, url, env, ctx);
    }
    // The phone page and its service worker: strict CSP, no referrer, not counted.
    if (url.pathname === "/approve" || url.pathname.startsWith("/approve/")) {
      const page = await env.ASSETS.fetch(request);
      const h = new Headers(page.headers);
      for (const [k, v] of Object.entries({ ...SECURITY_HEADERS, ...APPROVE_PAGE_HEADERS })) h.set(k, v);
      return new Response(page.body, { status: page.status, statusText: page.statusText, headers: h });
    }

    // Works at domain root (`https://parole.sh/api/checkout`) OR mounted under a subpath
    // (`https://example.com/parole/api/checkout` or `https://parole.example.org/api/checkout`).
    if (url.pathname.endsWith("/api/sales") && request.method === "GET") {
      return jsonResp({ open: env.SALES_PAUSED !== "true" });
    }

    if (url.pathname.endsWith("/api/checkout") && request.method === "POST" && env.SALES_PAUSED === "true") {
      return jsonResp({ error: "Parole for Mac goes on sale in a few days, once Apple has notarised it. The free CLI works today." }, 503);
    }

    if (url.pathname.endsWith("/api/checkout") && request.method === "POST") {
      const resp = await handleCreateCheckout(request, url, env);
      if (!isProbablyBot(request)) {
        ctx.waitUntil(bump(env.STATS, ...(resp.ok ? (["buy_click", "checkout_created"] as const) : (["buy_click"] as const))));
      }
      return resp;
    }

    if (url.pathname.endsWith("/api/license") && request.method === "GET") {
      return handleRetrieveLicense(url, env);
    }

    if (url.pathname.endsWith("/api/webhook/stripe") && request.method === "POST") {
      const { resp, sold } = await handleStripeWebhook(request, env);
      if (sold) ctx.waitUntil(bump(env.STATS, "sale"));
      return resp;
    }

    // Strip optional subpath prefix when serving static assets (`index.html`, `success.html`)
    let assetReq = request;
    if (url.pathname === "/parole" || url.pathname.startsWith("/parole/")) {
      const stripped = new URL(request.url);
      stripped.pathname = url.pathname.slice("/parole".length) || "/";
      assetReq = new Request(stripped.toString(), request);
    }

    ctx.waitUntil(bump(env.STATS, ...assetEvents(request, url)));

    // Pages with a Markdown twin: AI readers and Accept: text/markdown get the twin; browsers get
    // the HTML, which names its twin in a Link header.
    const twin = markdownTwin(new URL(assetReq.url).pathname);
    if (twin && request.method === "GET") {
      const twinUrl = new URL(assetReq.url);
      twinUrl.pathname = twin;
      if (wantsMarkdown(request, aiAgent(request))) {
        const md = await env.ASSETS.fetch(new Request(twinUrl.toString(), { headers: request.headers }));
        if (md.ok) {
          const h = new Headers(md.headers);
          h.set("Content-Type", "text/markdown; charset=utf-8");
          h.set("Vary", "Accept, User-Agent");
          return withSecurityHeaders(new Response(md.body, { status: 200, headers: h }));
        }
      }
      const page = await env.ASSETS.fetch(assetReq);
      const h = new Headers(page.headers);
      h.append("Link", `<${url.origin}${twin}>; rel="alternate"; type="text/markdown"`);
      h.set("Vary", "Accept, User-Agent");
      return withSecurityHeaders(new Response(page.body, { status: page.status, statusText: page.statusText, headers: h }));
    }

    const assetResp = await env.ASSETS.fetch(assetReq);
    if (/\.md$/.test(url.pathname) && assetResp.ok) {
      const h = new Headers(assetResp.headers);
      h.set("Content-Type", "text/markdown; charset=utf-8");
      return withSecurityHeaders(new Response(assetResp.body, { status: 200, headers: h }));
    }
    return withSecurityHeaders(assetResp);
  },

  // Hourly ([triggers] in wrangler.toml): delete expired phone-approval pairings and requests.
  async scheduled(_event: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    ctx.waitUntil(cleanupApprovals(env.STATS));
  },
};

function baseSiteUrl(url: URL, suffix: string): string {
  const basePath = url.pathname.slice(0, url.pathname.length - suffix.length).replace(/\/+$/, "");
  return `${url.origin}${basePath}`;
}

async function handleCreateCheckout(request: Request, url: URL, env: Env): Promise<Response> {
  if (!env.STRIPE_SECRET_KEY) {
    return jsonResp({ error: "Missing STRIPE_SECRET_KEY on Worker" }, 500);
  }
  if (!env.PAROLE_VENDOR_PRIVATE_KEY) {
    return jsonResp({ error: "Missing PAROLE_VENDOR_PRIVATE_KEY on Worker" }, 500);
  }

  const base = baseSiteUrl(url, "/api/checkout");
  const body = new URLSearchParams({
    mode: "payment",
    success_url: `${base}/success.html?session_id={CHECKOUT_SESSION_ID}`,
    cancel_url: `${base}/#buy`,
    "line_items[0][price_data][currency]": "usd",
    "line_items[0][price_data][unit_amount]": env.PRICE_CENTS || "1999",
    "line_items[0][price_data][product_data][name]":
      env.PRODUCT_NAME || "Parole.app for macOS — Lifetime License",
    "line_items[0][price_data][product_data][description]":
      "Lifetime licence for the Parole menu-bar app: see every request your agent makes, allow or block hosts in one click. Key shown right after payment.",
    // Downloadable Software - Personal Use. Required by Managed Payments; also what Stripe Tax uses.
    "line_items[0][price_data][product_data][tax_code]": env.STRIPE_TAX_CODE || "txcd_10202000",
    "line_items[0][quantity]": "1",
    allow_promotion_codes: "true",
  });
  // Managed Payments (Stripe as merchant of record: it collects and files VAT and sales tax, sends receipts and
  // invoices) is on by default for this account. It rejects custom_text, invoice_creation and automatic_tax.
  const managed = env.STRIPE_MANAGED_PAYMENTS !== "false";
  if (!managed) {
    body.set("managed_payments[enabled]", "false");
    body.set("invoice_creation[enabled]", "true");
  }
  // Stripe Tax needs a head-office address and registrations first; until then, Checkout fails if this is on.
  if (!managed && env.STRIPE_AUTOMATIC_TAX === "true") body.set("automatic_tax[enabled]", "true");
  // Required tick box accepting the terms (which include a 14-day refund).
  // Needs a Terms URL in Stripe's public details.
  if (env.STRIPE_REQUIRE_TERMS !== "false") {
    body.set("consent_collection[terms_of_service]", "required");
    if (!managed) body.set(
      "custom_text[terms_of_service_acceptance][message]",
      `I agree to the [Terms](${base}/terms). Not happy? Full refund within 14 days.`
    );
  }

  const stripeRes = await fetch("https://api.stripe.com/v1/checkout/sessions", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${env.STRIPE_SECRET_KEY}`,
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: body.toString(),
  });

  const session: any = await stripeRes.json();
  if (!stripeRes.ok) {
    return jsonResp({ error: session?.error?.message || "Stripe error" }, 502);
  }
  return jsonResp({ url: session.url });
}

function isSessionSettled(session: any): boolean {
  if (!session || session.mode !== "payment") return false;
  if (session.payment_status === "paid") return true;
  // Supports 100%-off Stripe promotion codes cleanly
  if (session.payment_status === "no_payment_required" && session.status === "complete") {
    return true;
  }
  return false;
}

async function handleRetrieveLicense(url: URL, env: Env): Promise<Response> {
  const sessionId = url.searchParams.get("session_id") || "";
  if (!sessionId.startsWith("cs_")) {
    return jsonResp({ error: "Invalid Stripe session_id" }, 400);
  }
  if (!env.STRIPE_SECRET_KEY || !env.PAROLE_VENDOR_PRIVATE_KEY) {
    return jsonResp({ error: "Worker secrets not configured" }, 500);
  }

  const stripeRes = await fetch(
    `https://api.stripe.com/v1/checkout/sessions/${encodeURIComponent(sessionId)}`,
    {
      headers: { Authorization: `Bearer ${env.STRIPE_SECRET_KEY}` },
    }
  );
  const session: any = await stripeRes.json();
  if (!stripeRes.ok || !isSessionSettled(session)) {
    return jsonResp({ error: "Checkout session is not paid yet." }, 402);
  }

  const email = (
    session.customer_details?.email ||
    session.customer_email ||
    "licensed-user@parole.sh"
  ).toLowerCase();

  const issuedAtUnix = typeof session.created === "number" ? session.created : Math.floor(Date.now() / 1000);
  const issued = await mintMlDsa87License(
    env.PAROLE_VENDOR_PRIVATE_KEY,
    email,
    session.id,
    issuedAtUnix
  );
  return jsonResp({
    token: issued.token,
    claims: issued.claims,
    download_url: env.DMG_DOWNLOAD_URL,
  });
}

async function handleStripeWebhook(request: Request, env: Env): Promise<{ resp: Response; sold: boolean }> {
  const sigHeader = request.headers.get("stripe-signature") || "";
  const rawBody = await request.text();

  const valid = await verifyStripeWebhookSignature(
    rawBody,
    sigHeader,
    env.STRIPE_WEBHOOK_SECRET
  );
  if (!valid) {
    return { resp: jsonResp({ error: "Invalid Stripe webhook signature" }, 400), sold: false };
  }

  const event: any = JSON.parse(rawBody);
  let sold = false;
  if (event.type === "checkout.session.completed") {
    const session = event.data.object;
    if (isSessionSettled(session)) {
      // Counted only when we answer 2xx, so a Stripe retry after a failed email isn't counted twice.
      sold = true;
      const email = (
        session.customer_details?.email ||
        session.customer_email ||
        ""
      ).toLowerCase();

      if (email && env.PAROLE_VENDOR_PRIVATE_KEY && (env.EMAIL || env.RESEND_API_KEY)) {
        const issuedAtUnix =
          typeof session.created === "number" ? session.created : Math.floor(Date.now() / 1000);
        const issued = await mintMlDsa87License(
          env.PAROLE_VENDOR_PRIVATE_KEY,
          email,
          session.id,
          issuedAtUnix
        );
        const from = env.LICENSE_FROM_EMAIL || "licences@parole.sh";
        const subject = "Your Parole licence key";
        const text = [
          "Thanks for buying Parole for Mac.",
          "",
          `Download: ${env.DMG_DOWNLOAD_URL}`,
          "",
          "Open Parole from the menu bar, go to the Pro tab, and paste this key:",
          "",
          issued.token,
          "",
          "Or run: parole license activate '<key>'",
          "",
          "Keep this email. Questions: support@parole.sh",
        ].join("\n");
        try {
          if (env.EMAIL) {
            await env.EMAIL.send({ from: { email: from, name: "Parole" }, to: email, replyTo: "support@parole.sh", subject, text });
          } else {
            const res = await fetch("https://api.resend.com/emails", {
              method: "POST",
              headers: { Authorization: `Bearer ${env.RESEND_API_KEY}`, "Content-Type": "application/json" },
              body: JSON.stringify({ from: `Parole <${from}>`, to: [email], reply_to: "support@parole.sh", subject, text }),
            });
            if (!res.ok) throw new Error(`Resend ${res.status}`);
          }
        } catch (err) {
          // The buyer still gets the key on the success page; Stripe retries on 5xx, so report it.
          console.error("licence email failed", session.id, String(err));
          return { resp: jsonResp({ error: "licence email failed" }, 500), sold: false };
        }
      }
    }
  }

  return { resp: jsonResp({ received: true }), sold };
}

/**
 * Mints a deterministic NIST FIPS 204 ML-DSA-87 post-quantum license token byte-for-byte compatible
 * with `parole_core::license::verify_license_token` in Rust.
 */
async function mintMlDsa87License(
  privateKeyB64Url: string,
  email: string,
  stripeSessionId: string,
  issuedAtUnixSec: number
) {
  const skBytes = base64UrlDecode(privateKeyB64Url.trim());
  // Deterministic license_id and timestamp per Stripe session so refreshing `success.html`
  // and the backup webhook email yield the exact same signed token.
  const sessionDigest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(stripeSessionId)
  );
  const shortHex = Array.from(new Uint8Array(sessionDigest).slice(0, 6))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");

  const claims = {
    license_id: `lic_${shortHex}`,
    email,
    tier: "pro_lifetime",
    issued_at: new Date(issuedAtUnixSec * 1000).toISOString(),
    stripe_session_id: stripeSessionId,
  };

  const claimsBytes = new TextEncoder().encode(JSON.stringify(claims));
  const signature = ml_dsa87.sign(claimsBytes, skBytes, { context: LICENSE_CTX });

  const token = `${LICENSE_PREFIX}${base64UrlEncode(claimsBytes)}.${base64UrlEncode(signature)}`;
  return { token, claims };
}

async function verifyStripeWebhookSignature(
  payload: string,
  sigHeader: string,
  secret: string
): Promise<boolean> {
  if (!sigHeader || !secret) return false;
  const parts = Object.fromEntries(
    sigHeader.split(",").map((kv) => {
      const idx = kv.indexOf("=");
      return idx > 0 ? [kv.slice(0, idx).trim(), kv.slice(idx + 1).trim()] : ["", ""];
    })
  );
  const timestamp = parts["t"];
  const v1 = parts["v1"];
  if (!timestamp || !v1) return false;

  // Reject replay attacks older than 5 minutes
  const ageSec = Math.abs(Math.floor(Date.now() / 1000) - Number(timestamp));
  if (!Number.isFinite(ageSec) || ageSec > 300) return false;

  const signedPayload = `${timestamp}.${payload}`;
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const mac = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(signedPayload));
  const expectedHex = Array.from(new Uint8Array(mac))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");

  return timingSafeEqualAscii(expectedHex, v1);
}

function timingSafeEqualAscii(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlDecode(str: string): Uint8Array {
  const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((str.length + 3) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function withSecurityHeaders(resp: Response): Response {
  const headers = new Headers(resp.headers);
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) {
    headers.set(k, v);
  }
  return new Response(resp.body, {
    status: resp.status,
    statusText: resp.statusText,
    headers,
  });
}

function jsonResp(obj: unknown, status = 200): Response {
  return new Response(JSON.stringify(obj), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      ...SECURITY_HEADERS,
    },
  });
}
