// Aggregate daily counters in D1. Nothing about the visitor is stored: no IP, cookie or user agent,
// only "how many" per day, plus the referring site's hostname for page views.

export type StatEvent = "view" | "view:quantum" | "buy_click" | "checkout_created" | "download" | "sale" | `ref:${string}` | `ai:${string}`;

const BOT_UA = /bot|crawl|spider|slurp|preview|fetch|curl|wget|python|httpx|go-http|headless|lighthouse|monitor/i;

export function isProbablyBot(request: Request): boolean {
  const ua = request.headers.get("user-agent") || "";
  return ua === "" || BOT_UA.test(ua);
}

export async function bump(db: D1Database | undefined, ...events: StatEvent[]): Promise<void> {
  if (!db || events.length === 0) return;
  const day = new Date().toISOString().slice(0, 10);
  const stmt = db.prepare(
    "INSERT INTO counts (day, event, n) VALUES (?1, ?2, 1) ON CONFLICT(day, event) DO UPDATE SET n = n + 1"
  );
  try {
    await db.batch(events.map((e) => stmt.bind(day, e)));
  } catch (err) {
    console.error("stats write failed", String(err));
  }
}

/** Events for a request the Worker is about to serve as a static asset. */
export function assetEvents(request: Request, url: URL): StatEvent[] {
  if (request.method !== "GET") return [];
  const path = url.pathname.replace(/^\/parole(?=\/|$)/, "") || "/";
  const agent = aiAgent(request);
  if (agent) return [`ai:${agent}`];
  if (isProbablyBot(request)) return [];
  if (path.startsWith("/download/")) {
    // Count a download once, not each resumed range request.
    const range = request.headers.get("range");
    return !range || /^bytes=0-/.test(range) ? ["download"] : [];
  }
  if (path === "/quantum" || path === "/quantum.html") return ["view:quantum", ...refEvents(request, url)];
  if (path === "/" || path === "/index.html") {
    const events: StatEvent[] = ["view"];
    const ref = refHost(request.headers.get("referer"), url.hostname);
    if (ref) events.push(`ref:${ref}`);
    return events;
  }
  return [];
}

function refEvents(request: Request, url: URL): StatEvent[] {
  const ref = refHost(request.headers.get("referer"), url.hostname);
  return ref ? [`ref:${ref}`] : [];
}

function refHost(referer: string | null, ownHost: string): string | null {
  if (!referer) return null;
  try {
    const host = new URL(referer).hostname.replace(/^www\./, "").toLowerCase();
    if (!host || host === ownHost.replace(/^www\./, "")) return null;
    return host.slice(0, 80);
  } catch {
    return null;
  }
}

// ---- AI readers -------------------------------------------------------------------------------
// The same pattern as qed.bot and logicpot: AI assistants and crawlers (by their published user
// agents) and anyone sending Accept: text/markdown get a page's Markdown twin, which says the same
// thing as the HTML. Search engines keep the HTML. Each read is counted per day as ai:<agent>.

const AI_AGENTS: { pattern: RegExp; agent: string }[] = [
  { pattern: /ChatGPT-User/i, agent: "ChatGPT-User" },
  { pattern: /OAI-SearchBot/i, agent: "OAI-SearchBot" },
  { pattern: /GPTBot/i, agent: "GPTBot" },
  { pattern: /Claude-User/i, agent: "Claude-User" },
  { pattern: /Claude-SearchBot/i, agent: "Claude-SearchBot" },
  { pattern: /ClaudeBot|anthropic-ai|Claude-Web/i, agent: "ClaudeBot" },
  { pattern: /Perplexity-User/i, agent: "Perplexity-User" },
  { pattern: /PerplexityBot/i, agent: "PerplexityBot" },
  { pattern: /Google-CloudVertexBot|Gemini-Deep-Research|GoogleAgent/i, agent: "Gemini" },
  { pattern: /MistralAI-User/i, agent: "MistralAI-User" },
  { pattern: /DuckAssistBot/i, agent: "DuckAssistBot" },
  { pattern: /Meta-ExternalFetcher/i, agent: "Meta-ExternalFetcher" },
  { pattern: /Meta-ExternalAgent/i, agent: "Meta-ExternalAgent" },
  { pattern: /Applebot/i, agent: "Applebot" },
  { pattern: /Amazonbot/i, agent: "Amazonbot" },
  { pattern: /Bytespider/i, agent: "Bytespider" },
  { pattern: /DeepSeek/i, agent: "DeepSeek" },
  { pattern: /cohere-ai|cohere-training-data-crawler/i, agent: "cohere-ai" },
  { pattern: /YouBot/i, agent: "YouBot" },
  { pattern: /CCBot/i, agent: "CCBot" },
  { pattern: /bingbot/i, agent: "bingbot" },
  { pattern: /Googlebot/i, agent: "Googlebot" },
];
const SEARCH_ONLY = new Set(["bingbot", "Googlebot"]);

export function aiAgent(request: Request): string | null {
  const ua = request.headers.get("user-agent") || "";
  if (!ua) return null;
  for (const a of AI_AGENTS) if (a.pattern.test(ua)) return a.agent;
  return null;
}

/** Pages with a Markdown twin, keyed by path without the optional /parole prefix. */
const TWINS: Record<string, string> = {
  "/": "/index.md",
  "/index.html": "/index.md",
  "/terms": "/terms.md",
  "/terms.html": "/terms.md",
  "/quantum": "/quantum.md",
  "/vs-claude-code": "/vs-claude-code.md",
  "/vs-claude-code.html": "/vs-claude-code.md",
  "/quantum.html": "/quantum.md",
};
export function markdownTwin(path: string): string | null {
  return TWINS[path] ?? null;
}

export function prefersMarkdown(accept: string | null): boolean {
  const ranked = String(accept || "").split(",").map((part) => {
    const [type, ...params] = part.trim().toLowerCase().split(";");
    const q = params.map((p) => p.trim()).find((p) => p.startsWith("q="));
    return { type: type.trim(), q: q ? Number(q.slice(2)) || 0 : 1 };
  });
  const quality = (t: string) => Math.max(0, ...ranked.filter((r) => r.type === t).map((r) => r.q));
  const md = Math.max(quality("text/markdown"), quality("text/x-markdown"));
  return md > 0 && md >= quality("text/html");
}

export function wantsMarkdown(request: Request, agent: string | null): boolean {
  return prefersMarkdown(request.headers.get("accept")) || (agent !== null && !SEARCH_ONLY.has(agent));
}
