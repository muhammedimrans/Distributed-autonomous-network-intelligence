"""Looks for a trace too faint for one recording: averages the correlation of the observed line with the website's over
several recordings, at each delay, and compares it with the same recordings shifted against each other.
Usage: pool.py CLIENT.json:EXIT.json [CLIENT.json:EXIT.json ...]"""
import json, sys
import numpy as np

LAG, STEP = 30, 45  # delays up to 3 s are right; shifts beyond 4.5 s are wrong
load = lambda path, way: {int(t): v for t, v in json.load(open(path))[way].items()}
z = lambda x: (x - x.mean()) / (x.std() or 1)
rng = np.random.default_rng(1)
pairs = [p.split(":") for p in sys.argv[1:]]
for way in ("to line", "from line"):
    for seen, change in (("volume", lambda s: s), ("evenness", lambda s: np.abs(s - np.median(s)))):
        curves = []
        for client, exit_ in pairs:
            site = load(exit_, "from line")
            for t, v in load(exit_, "to line").items():
                site[t] = site.get(t, 0) + v
            line = load(client, way)
            span = range(max(min(line), min(site)) + 30, min(max(line), max(site)) - 30)
            r, s = (z(np.array(x)) for x in (np.log1p([float(site.get(t, 0)) for t in span]), change(np.array([float(line.get(t, 0)) for t in span]))))
            curves.append(np.fft.irfft(np.conj(np.fft.rfft(r)) * np.fft.rfft(s), len(r)) / len(r))
        best = lambda shifts: np.mean([np.roll(c, -k)[np.r_[-LAG : LAG + 1]] for c, k in zip(curves, shifts)], axis=0).max()
        now = best([0] * len(curves))
        wrong = np.array([best([rng.integers(STEP + LAG, len(c) - STEP - LAG) for c in curves]) for _ in range(4000)])
        print(f"{way[:4]:5}{seen:9} {now:+.3f} at the right time; wrong times {np.median(wrong):.3f} (95%: {np.quantile(wrong, .95):.3f}); as much or more in {100 * (wrong >= now).mean():.0f}% of them")
