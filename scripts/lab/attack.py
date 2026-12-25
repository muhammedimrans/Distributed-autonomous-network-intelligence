"""Plays an observer who sees the client's link and the website's link, and wants to know which recordings belong
together. Cuts one long recording into parts and matches every part at the website with all parts at the client, by the
best correlation over any delay up to 1.5 s. Usage: attack.py CLIENT.json EXIT.json GUARD_IP SITE_IP [SECONDS_PER_PART]"""
import json, sys
import numpy as np

client, exit_ = (json.load(open(p)) for p in sys.argv[1:3])
guard, site = sys.argv[3:5]
part = int(float(sys.argv[5]) * 10) if len(sys.argv) > 5 else 200
first = {k: {int(t): v for t, v in c.items()} for k, c in {**{"c " + k: v for k, v in client.items()}, **{"e " + k: v for k, v in exit_.items()}}.items()}
down, up = first[f"c from {guard}"], first[f"c to {guard}"]
real = first.get(f"e from {site}", {})
start, stop = max(min(down), min(up)) + 20, min(max(down), max(up)) - 20
series = lambda d: np.array([d.get(t, 0) for t in range(start, stop)], float)
D, U, R = series(down), series(up), series(real)
LAG, n = 15, (len(R) - 15) // part


def alike(r, d):
    """The best correlation of a part at the website with a (longer) one at the client."""
    best = 0.0
    for lag in range(LAG + 1):
        w = d[lag : lag + len(r)]
        if r.std() > 0 and w.std() > 0:
            best = max(best, float(np.corrcoef(r, w)[0, 1]))
    return best


score = np.array([[max(alike(R[i * part : (i + 1) * part], S[j * part : (j + 1) * part + LAG]) for S in (D, U)) for j in range(n)] for i in range(n)])
right = int(sum(score[i].argmax() == i for i in range(n)))
second = lambda x: x[: len(x) // 10 * 10].reshape(-1, 10).sum(1)
busy = second(R) > 20000
quiet = second(R) == 0
print(f"parts of {part / 10:.0f} s: {n}; matched correctly: {right} ({100 * right / n:.0f}%); by guessing: {100 / n:.0f}%")
print(f"correlation, right pairs: {np.diag(score).mean():.2f}; wrong pairs: {score[~np.eye(n, dtype=bool)].mean():.2f}")
for name, s in (("down", D), ("up", U)):
    s = second(s) / 1000
    print(f"client's link, {name}: {s.mean():.0f} KB/s; in busy seconds {s[busy].mean() if busy.any() else 0:.0f}, in quiet ones {s[quiet].mean() if quiet.any() else 0:.0f}; it varies by {100 * s.std() / s.mean():.1f}%")
# The whole recording at once: does the client's line at the right time resemble the website's more than at wrong times?
z = lambda x: (x - x.mean()) / (x.std() or 1)
for name, s in (("down", D), ("up", U)):
    turned = [float((z(R) * np.roll(z(s), -shift)).mean()) for shift in range(len(R))]
    now, others = max(turned[: LAG + 1]), np.array(turned[100:-100])
    tops = np.array([others[i : i + LAG + 1].max() for i in range(0, len(others) - LAG, LAG + 1)])
    print(f"whole recording, {name}: {now:.3f} at the right time; at {100 * (tops >= now).mean():.0f}% of {len(tops)} wrong times it is as much or more (0% = found, about 50% = nothing to see)")
