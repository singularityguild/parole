# Launch video

A 30-second launch video made entirely from code: the picture is a canvas animation (`video.js`), the soundtrack is synthesised in plain Python (`music.py`), and `render.mjs` steps through the animation frame by frame in headless Chromium and encodes the result with ffmpeg.

```bash
python3 music.py          # writes music.wav (about 10 s)
node render.mjs           # 1980 frames + parole-launch.mp4 in ~/data/parole/launch-video
node render.mjs stills 4.4 11.8 21.6   # single frames, for checking a scene
```

Open `index.html?play` in a browser to watch it live (silent), or `index.html?t=13.8` for one frame.

Needs Node with Playwright (`PLAYWRIGHT_DIR` points at a folder whose `node_modules` has it), ffmpeg, and the fonts in `site/public/fonts`. Set `OUT` to render somewhere else.

Times are story time; the film plays at half speed (66 s).

| Time | Scene |
| --- | --- |
| 0–5 s | An agent reads `.env` and posts the keys to an attacker |
| 5–6.6 s | The Parole mark: bars slam down |
| 6.6–9.7 s | `parole claude`: the agent holds a phantom; `paroled` swaps in the real key outside the sandbox |
| 9.7–14.1 s | Right host, wrong request: a hostname proxy forwards a public-Gist upload, Parole reads method, path, tenant and body and blocks it; then a foreign S3 bucket, a foreign GitHub org, an unfiltered Supabase delete, a $50,000 refund |
| 14.1–17.6 s | Taint mode: after reading an untrusted issue, a $4,200 refund waits for a FIDO2 touch; the severity ladder |
| 17.6–20.6 s | Not at your desk: the refund gets 423 pending, the agent keeps working, you approve later and its retry goes through |
| 20.6–25.6 s | Harvest now, decrypt later: `parole pq scan` shows which APIs are still classical; ML-KEM-1024 vault, ML-DSA-87 audit chain, SecP384r1MLKEM1024 TLS, P-384 CA |
| 25.6–29.5 s | Hostname proxies vs Parole; 77/77 attacks blocked, 62/62 sandbox checks |
| 29.5–33 s | "Trust your agent with the work. Not the keys." parole.sh |

The music runs at 120 BPM from 6.6 s; every hit in the picture lands on that grid. Change a time in one file and change it in the other.
