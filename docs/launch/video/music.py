"""Soundtrack for the Parole launch video, synthesised from scratch (stdlib only).

python3 music.py  ->  music.wav (60 s, 44.1 kHz stereo)
The score is written in video.js story time; SCALE = 2 maps it to real time, like SLOW there.
The groove is 120 BPM real time from 13.2 s (story 6.6), A minor, chords Am F C G, one bar = 2 s.
"""
import math
import random
import struct
import wave
from array import array

SR = 44100
SCALE = 2.0
DUR = 66.0
# The async-approval scene is spliced in at story 17.6 (see INS in video.js): score times written
# before it shift by INS when they fall after the splice, unless NEW[0] is set while writing.
INS_AT, INS = 17.6, 3.0
NEW = [False]
KICKS = []  # real start times, for the sidechain


def later(t):
    return t if NEW[0] or t < INS_AT else t + INS

N = int(SR * DUR)
TAU = 2 * math.pi
rnd = random.Random(7)

synth = [array("d", bytes(8 * N)) for _ in range(2)]   # ducked by the kick
drums = [array("d", bytes(8 * N)) for _ in range(2)]
send = array("d", bytes(8 * N))                         # reverb send (mono)


def hz(midi):
    return 440.0 * 2 ** ((midi - 69) / 12)


def put(bus, t, sig, gain=1.0, pan=0.0, rev=0.0):
    i0 = int(later(t) * SCALE * SR)
    gl, gr = gain * math.cos((pan + 1) * math.pi / 4) * 1.414, gain * math.sin((pan + 1) * math.pi / 4) * 1.414
    L, R = bus
    for k, v in enumerate(sig):
        i = i0 + k
        if i >= N:
            break
        if i < 0:
            continue
        L[i] += v * gl
        R[i] += v * gr
        if rev:
            send[i] += v * gain * rev


def env(n, a, d, sustain=0.0, release=None):
    """attack a s, then exponential decay with time-constant d s (or hold at sustain)."""
    out = []
    na = max(1, int(a * SR))
    for k in range(n):
        if k < na:
            out.append(k / na)
        else:
            x = (k - na) / SR
            out.append(sustain + (1 - sustain) * math.exp(-x / d))
    if release:
        nr = int(release * SR)
        for k in range(max(0, n - nr), n):
            out[k] *= (n - k) / nr
    return out


def lowpass(sig, cutoff):
    a = 1 - math.exp(-TAU * cutoff / SR)
    y, out = 0.0, []
    for v in sig:
        y += a * (v - y)
        out.append(y)
    return out


def saw(f, dur, harm=7, detune=0.0):
    n = int(dur * SR)
    out = []
    for k in range(n):
        t = k / SR
        s = 0.0
        for h in range(1, harm + 1):
            s += math.sin(TAU * f * h * t + h) / h
        if detune:
            for h in range(1, harm + 1):
                s += math.sin(TAU * f * (1 + detune) * h * t) / h
            s *= 0.5
        out.append(s * 0.6)
    return out


def sine(f, dur, phase=0.0):
    return [math.sin(TAU * f * k / SR + phase) for k in range(int(dur * SR))]


def noise(dur):
    return [rnd.uniform(-1, 1) for _ in range(int(dur * SR))]


def mul(a, b):
    return [x * y for x, y in zip(a, b)]


# ---------------- instruments ----------------
def kick(t, gain=1.0):
    KICKS.append(later(t) * SCALE)
    n = int(0.45 * SR)
    ph, out = 0.0, []
    for k in range(n):
        x = k / SR
        f = 45 + 120 * math.exp(-x / 0.04)
        ph += TAU * f / SR
        out.append(math.sin(ph) * math.exp(-x / 0.16) + (rnd.uniform(-1, 1) * math.exp(-x / 0.004) * 0.3))
    put(drums, t, out, 0.9 * gain)


def hat(t, gain=0.18, open_=False):
    n = noise(0.25 if open_ else 0.06)
    prev, hp = 0.0, []
    for v in n:
        hp.append(v - prev)
        prev = v
    put(drums, t, mul(hp, env(len(hp), 0.001, 0.07 if open_ else 0.015)), gain, pan=0.3 * rnd.uniform(-1, 1))


def clap(t, gain=0.35):
    n = noise(0.25)
    e = [0.0] * len(n)
    for off in (0, 0.011, 0.022):
        o = int(off * SR)
        for k in range(o, len(n)):
            e[k] += math.exp(-(k - o) / SR / (0.012 if off < 0.02 else 0.08))
    sig = lowpass([v - w for v, w in zip(n, [0.0] + n[:-1])], 3500)
    put(drums, t, mul(sig, e), gain, rev=0.25)


def bass(t, midi, dur, gain=0.32):
    f = hz(midi)
    s = saw(f, dur, harm=5)
    s = [a + 0.8 * b for a, b in zip(s, sine(f / 2, dur))]
    s = lowpass(s, 700)
    put(synth, t, mul(s, env(len(s), 0.004, 0.18, 0.35, 0.03)), gain)


def pluck(t, midi, gain=0.10, pan=0.0, d=0.12):
    s = saw(hz(midi), 0.32, harm=8, detune=0.004)
    s = lowpass(s, 4200)
    put(synth, t, mul(s, env(len(s), 0.002, d, 0, 0.05)), gain, pan, rev=0.5)


def pad(t, midis, dur, gain=0.07, cutoff=1400, a=0.8, rel=0.8):
    dur *= SCALE
    total = None
    for i, m in enumerate(midis):
        s = saw(hz(m), dur, harm=6, detune=0.006 + 0.002 * i)
        total = s if total is None else [x + y for x, y in zip(total, s)]
    total = lowpass(total, cutoff)
    n = len(total)
    na, nr = int(a * SR), int(rel * SR)
    e = [min(1.0, k / na, (n - k) / nr) for k in range(n)]
    put(synth, t, mul(total, e), gain, pan=-0.15, rev=0.6)
    put(synth, t + 0.013, mul(total, e), gain * 0.8, pan=0.6)


def bell(t, midi, gain=0.16, pan=0.0):
    f, n = hz(midi), int(2.2 * SR)
    out = []
    for k in range(n):
        x = k / SR
        out.append(math.sin(TAU * f * x) * math.exp(-x / 0.7) + 0.5 * math.sin(TAU * f * 2.76 * x) * math.exp(-x / 0.25)
                   + 0.25 * math.sin(TAU * f * 5.4 * x) * math.exp(-x / 0.1))
    put(synth, t, out, gain, pan, rev=0.7)


def riser(t0, t1, gain=0.25):
    n = int((t1 - t0) * SCALE * SR)
    out, y, ph = [], 0.0, 0.0
    for k in range(n):
        u = k / n
        a = 1 - math.exp(-TAU * (300 + 9000 * u * u) / SR)
        y += a * (rnd.uniform(-1, 1) - y)
        ph += TAU * (200 + 1400 * u * u) / SR
        out.append((y * 0.8 + 0.25 * math.sin(ph)) * u ** 2.2)
    put(synth, t0, out, gain, rev=0.6)


def boom(t, gain=1.0):
    n = int(2.4 * SR)
    out, ph = [], 0.0
    for k in range(n):
        x = k / SR
        ph += TAU * (32 + 90 * math.exp(-x / 0.12)) / SR
        out.append(math.sin(ph) * math.exp(-x / 0.7) + rnd.uniform(-1, 1) * math.exp(-x / 0.05) * 0.5)
    put(drums, t, lowpass(out, 2400), gain, rev=0.5)


def zap(t, f0, f1, dur, gain=0.12):
    n = int(dur * SR)
    out, ph = [], 0.0
    for k in range(n):
        u = k / n
        ph += TAU * (f0 * (f1 / f0) ** u) / SR
        out.append((1 if math.sin(ph) > 0 else -1) * (1 - u) ** 1.5)
    put(synth, t, lowpass(out, 5000), gain, rev=0.4)


def hit(t, gain=0.6):
    """block: a dull, crunchy thud"""
    n = int(0.6 * SR)
    out, ph = [], 0.0
    for k in range(n):
        x = k / SR
        ph += TAU * (60 + 200 * math.exp(-x / 0.03)) / SR
        v = math.sin(ph) * 2.5 + rnd.uniform(-1, 1) * math.exp(-x / 0.03)
        out.append(math.tanh(v) * math.exp(-x / 0.18))
    put(drums, t, out, gain, rev=0.35)


def tick(t, gain=0.12):
    put(drums, t, mul(sine(2400, 0.03), env(int(0.03 * SR), 0.0005, 0.006)), gain, pan=0.4)


# ---------------- score ----------------
CHORDS = [  # root midi, chord tones for arps / pads
    (45, [57, 60, 64, 69, 72]),  # Am
    (41, [57, 60, 65, 69, 72]),  # F
    (48, [60, 64, 67, 72, 76]),  # C
    (43, [59, 62, 67, 71, 74]),  # G
]
BPM_T0, BEAT, BEAT_R = 6.6, 0.25, 0.5   # story beat, real beat


def chord_at(t):
    return CHORDS[int((t - BPM_T0 + 1e-9) // 1) % 4] if t >= BPM_T0 else CHORDS[0]


# intro: dark pad, heartbeat, tension
pad(0.0, [45, 52, 57, 60], 5.6, gain=0.08, cutoff=700, a=1.5, rel=0.5)
for k, tb in enumerate([0.6, 1.6, 2.6, 3.6, 4.4]):
    kick(tb, 0.55)
    kick(tb + 0.11, 0.35)
pad(3.35, [58, 64], 2.2, gain=0.04, cutoff=1600, a=0.3, rel=0.4)   # Bb against A: wrong-feeling
riser(2.6, 5.05, 0.22)
for k in range(10):  # glitch stutter
    put(synth, 5.0 + k * 0.018, mul(noise(0.012), [1.0] * int(0.012 * SR)), 0.18 * (1 - k / 10))
zap(4.3, 900, 120, 0.6, 0.06)
# logo slam
boom(5.62, 1.0)
hit(5.62, 0.4)
bell(5.62, 81, 0.12)
bell(5.75, 76, 0.08, 0.4)
pad(5.62, [57, 64, 69, 72], 1.1, gain=0.06, cutoff=3000, a=0.02, rel=0.9)
riser(5.9, 6.6, 0.12)

# groove sections
def groove(t0, t1, drums_on=True):
    t = t0
    step = 0
    while t < t1 - 1e-6:
        root, tones = chord_at(t)
        beat_pos = step % 4
        if step % 4 == 0 and abs((t - BPM_T0) % 1) < 1e-6:
            pad(t, [tones[0], tones[1], tones[2]], 1.0, gain=0.05, cutoff=1800, a=0.15, rel=0.3)
        if drums_on:
            kick(t)
        if drums_on and beat_pos in (1, 3):
            clap(t)
        if drums_on:
            hat(t + BEAT / 2, 0.16, open_=(step % 8 == 6))
            hat(t + BEAT / 4, 0.07)
            hat(t + 3 * BEAT / 4, 0.07)
        # bass: eighths on the root, octave jump on the "and"
        bass(t, root - 12 + (12 if beat_pos == 3 else 0), BEAT_R / 2 * 0.9)
        bass(t + BEAT / 2, root - 12 + 12, BEAT_R / 2 * 0.8, 0.22)
        # arp: sixteenths through the chord, up then down
        seq = tones + tones[-2:0:-1]
        for s in range(4):
            idx = (step * 4 + s) % len(seq)
            pluck(t + s * BEAT / 4, seq[idx] + 12, 0.07, pan=0.5 * math.sin(step + s))
        t += BEAT
        step += 1  # counts beats; beat_pos = step % 4


groove(6.6, 14.1)
# approval: groove drops out, ticking while it waits for the key
pad(14.1, [45, 52, 57, 60, 64], 2.2, gain=0.07, cutoff=900, a=0.3, rel=0.3)
for k in range(8):
    tick(14.1 + k * 0.25, 0.10 if k % 2 else 0.16)
for k in range(4):
    bass(14.1 + k * 0.5, 33, 0.4, 0.2)
riser(15.3, 16.1, 0.12)
bell(16.1, 76, 0.18)
bell(16.1, 81, 0.12, -0.3)
bell(16.18, 88, 0.08, 0.4)
groove(16.1, 17.6)
# --- spliced scene, written in its own story time (17.6-20.6): agent keeps working, you approve later
NEW[0] = True
groove(17.6, 20.6)
for k, tt in enumerate([17.95, 18.35, 18.6, 18.85]):
    bell(tt, [76, 79, 81, 83][k], 0.06, 0.3 * (-1) ** k)  # each finished step
bell(19.35, 81, 0.16)
bell(19.35, 88, 0.10, 0.4)                      # approved
pad(19.85, [69, 73, 76], 0.5, gain=0.06, cutoff=5000, a=0.005, rel=0.4)  # retry: 200 OK
zap(19.85, 400, 2400, 0.25, 0.05)
NEW[0] = False
# harvest now, decrypt later: dark, wrong-sounding, then build
boom(17.6, 0.7)
zap(17.6, 1400, 50, 0.7, 0.07)
pad(17.6, [45, 46, 52, 57], 2.6, gain=0.08, cutoff=700, a=0.05, rel=0.6)
pad(17.6, [33], 2.6, gain=0.07, cutoff=300, a=0.05, rel=0.6)
for k in range(10):
    tick(18.2 + k * 0.22, 0.09)   # one per scanned host and then some
riser(19.1, 20.1, 0.2)
groove(20.1, 26.1)
# crypto chips, then the comparison rows
for tt, m in [(20.6, 0), (21.1, 3), (21.6, 5), (22.1, 7)]:
    zap(tt, 2400, 300, 0.18, 0.04)
    bell(tt, 81 + m, 0.08)
for tt, m in [(23.1, 0), (23.6, 2), (24.1, 4), (24.6, 5), (25.1, 7)]:
    pad(tt, [69 + m, 72 + m, 76 + m], 0.45, gain=0.06, cutoff=5000, a=0.005, rel=0.4)
riser(25.6, 26.6, 0.24)
# swap, chime, wrong-forward, blocks
zap(8.6, 300, 2400, 0.3, 0.07)
bell(9.1, 88, 0.14, 0.4)
bell(9.2, 93, 0.08, 0.5)
pad(10.6, [58, 64], 0.5, gain=0.05, cutoff=2000, a=0.01, rel=0.4)  # forwarded: sounds wrong
zap(11.1, 200, 3000, 0.5, 0.04)                                     # scan beam
hit(11.6, 0.7)
zap(11.6, 600, 60, 0.4, 0.08)
hit(12.1, 0.45)
hit(12.6, 0.45)
bell(13.1, 76, 0.08)
bell(13.6, 76, 0.08)
# finale
boom(26.6, 1.1)
kick(26.6, 1.0)
pad(26.6, [45, 57, 64, 69, 72, 76], 3.4, gain=0.07, cutoff=2600, a=0.01, rel=2.5)
pad(26.6, [33, 45], 3.4, gain=0.06, cutoff=400, a=0.01, rel=2.5)
bell(26.6, 81, 0.14)
bell(27.7, 84, 0.10, -0.4)
bell(28.3, 88, 0.08, 0.4)

# ---------------- mix ----------------
# kick sidechain on the synth bus
duck = array("d", [1.0]) * N
for tr in KICKS:
    if tr >= BPM_T0 * SCALE:
        i0 = int(tr * SR)
        for k in range(int(0.3 * SR)):
            if i0 + k < N:
                duck[i0 + k] = min(duck[i0 + k], 1 - 0.55 * math.exp(-k / SR / 0.09))


def comb(x, d, fb):
    buf = [0.0] * d
    out, j = array("d", bytes(8 * len(x))), 0
    for i, v in enumerate(x):
        y = buf[j]
        buf[j] = v + y * fb
        out[i] = y
        j = (j + 1) % d
    return out


def allpass(x, d, g=0.5):
    buf = [0.0] * d
    out, j = array("d", bytes(8 * len(x))), 0
    for i, v in enumerate(x):
        b = buf[j]
        y = -v + b
        buf[j] = v + b * g
        out[i] = y
        j = (j + 1) % d
    return out


def reverb(x, spread):
    acc = array("d", bytes(8 * len(x)))
    for d in (1557, 1617, 1491, 1422):
        c = comb(x, d + spread, 0.84)
        for i in range(len(x)):
            acc[i] += c[i]
    return allpass(allpass(acc, 225 + spread), 556 + spread)


revL, revR = reverb(send, 0), reverb(send, 23)
mix = []
peak = 1e-9
for i in range(N):
    t = i / SR
    fade = 1.0 if t < DUR - 1 else max(0.0, (DUR - t))
    l = (synth[0][i] * duck[i] + drums[0][i] + revL[i] * 0.09) * fade
    r = (synth[1][i] * duck[i] + drums[1][i] + revR[i] * 0.09) * fade
    l, r = math.tanh(l * 1.1), math.tanh(r * 1.1)
    peak = max(peak, abs(l), abs(r))
    mix.append((l, r))

g = 0.89 / peak
with wave.open("music.wav", "wb") as w:
    w.setnchannels(2)
    w.setsampwidth(2)
    w.setframerate(SR)
    w.writeframes(b"".join(struct.pack("<hh", int(l * g * 32767), int(r * g * 32767)) for l, r in mix))
print("music.wav", DUR, "s, peak", round(peak, 3))
