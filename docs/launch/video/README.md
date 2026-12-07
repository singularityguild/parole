# Launch video

A 30-second launch video made entirely from code: the picture is a canvas animation (`video.js`), the soundtrack is synthesised in plain Python (`music.py`), and `render.mjs` steps through the animation frame by frame in headless Chromium and encodes the result with ffmpeg.

```bash
python3 music.py          # writes music.wav (about 10 s)
node render.mjs           # 900 frames + parole-launch.mp4 in ~/data/parole/launch-video
node render.mjs stills 4.4 11.8 21.6   # single frames, for checking a scene
```

Open `index.html?play` in a browser to watch it live (silent), or `index.html?t=13.8` for one frame.

Needs Node with Playwright (`PLAYWRIGHT_DIR` points at a folder whose `node_modules` has it), ffmpeg, and the fonts in `site/public/fonts`. Set `OUT` to render somewhere else.

| Time | Scene |
| --- | --- |
| 0–5 s | An agent reads `.env` and posts the keys to an attacker |
| 5–6.6 s | The Parole mark: bars slam down |
| 6.6–12.5 s | `parole claude`: the agent sees a phantom; `paroled` swaps in the real key for api.github.com only |
| 12.5–17 s | The phantom sent elsewhere is blocked (403); a direct escape hits the sandbox wall |
| 17–23 s | A $4,200 refund waits for a security-key touch; the severity ladder |
| 23–26.5 s | 77/77 attacks blocked, 62/62 sandbox checks, ML-KEM-1024 vault |
| 26.5–30 s | "Trust your agent with the work. Not the keys." parole.sh |

The music runs at 120 BPM from 6.6 s; every hit in the picture lands on that grid. Change a time in one file and change it in the other.
