// Renders the launch video frame by frame with headless Chromium, then encodes with ffmpeg.
//   node render.mjs stills 0.8 4 10.3 ...   -> PNG stills into $OUT/stills
//   node render.mjs                          -> all frames, then $OUT/parole-launch.mp4
// Needs Playwright (PLAYWRIGHT_DIR points at a folder with node_modules/playwright), ffmpeg,
// and music.wav from `python3 music.py`.
import { createRequire } from "node:module";
import { mkdirSync, writeFileSync, existsSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const pwDir = process.env.PLAYWRIGHT_DIR || join(process.env.HOME, "code/singularityguild/example.com/checks");
const { chromium } = createRequire(join(pwDir, "package.json"))("playwright");
const OUT = process.env.OUT || join(process.env.HOME, "data/parole/launch-video");
const FPS = 30, DUR = 60;

const [mode, ...rest] = process.argv.slice(2);
const browser = await chromium.launch({ args: ["--allow-file-access-from-files"] });
const page = await browser.newPage({ viewport: { width: 1920, height: 1080 } });
page.on("console", (m) => m.type() === "error" && console.error("page:", m.text()));
page.on("pageerror", (e) => { console.error("pageerror:", e.message); process.exitCode = 1; });
await page.goto(pathToFileURL(join(here, "index.html")).href + "?t=0");
await page.waitForFunction(() => window.ready === true);

async function grab(t) {
  const url = await page.evaluate((t) => { window.renderFrame(t); return document.getElementById("c").toDataURL("image/png"); }, t);
  return Buffer.from(url.split(",")[1], "base64");
}

if (mode === "stills") {
  mkdirSync(join(OUT, "stills"), { recursive: true });
  for (const s of rest) { const f = join(OUT, "stills", `t${s}.png`); writeFileSync(f, await grab(parseFloat(s))); console.log(f); }
} else {
  const frames = join(OUT, "frames"); mkdirSync(frames, { recursive: true });
  const n = FPS * DUR, t0 = Date.now();
  for (let i = 0; i < n; i++) {
    writeFileSync(join(frames, String(i).padStart(4, "0") + ".png"), await grab(i / FPS));
    if (i % 90 === 0) console.log(`frame ${i}/${n}  ${((Date.now() - t0) / 1000).toFixed(0)}s`);
  }
  const wav = join(here, "music.wav"), mp4 = join(OUT, "parole-launch.mp4");
  const args = ["-y", "-framerate", String(FPS), "-i", join(frames, "%04d.png")];
  if (existsSync(wav)) args.push("-i", wav, "-c:a", "aac", "-b:a", "192k");
  args.push("-c:v", "libx264", "-preset", "slow", "-pix_fmt", "yuv420p", "-crf", "16", "-movflags", "+faststart", "-t", String(DUR), mp4);
  execFileSync("ffmpeg", args, { stdio: "inherit" });
  console.log(mp4);
}
await browser.close();
