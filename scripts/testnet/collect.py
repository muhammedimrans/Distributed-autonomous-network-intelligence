"""Turns the ZPREC lines of saved serial consoles into the files that scripts/lab/attack.py reads.
Usage: collect.py FROM_EPOCH TO_EPOCH OUT_DIR CONSOLE...   Writes client.json, guard.json, exit.json; the peer is "line"."""
import base64, collections, json, re, struct, sys, zlib

start, stop, seen = float(sys.argv[1]) * 10, float(sys.argv[2]) * 10, collections.defaultdict(dict)
for path in sys.argv[4:]:
    text = open(path, errors="replace").read()
    for label, way, first, data in re.findall(r"ZPREC (\w+) (to|from) (\d+) ([\w+/=]+) END", text):
        for i, size in enumerate(struct.unpack("<600I", zlib.decompress(base64.b64decode(data)))):
            if size and start <= int(first) + i < stop:
                seen[label].setdefault(f"{way} line", {})[int(first) + i] = size
for label, ways in seen.items():
    json.dump(ways, open(f"{sys.argv[3]}/{label}.json", "w"))
    print(label, {way: f"{sum(c.values()) / 1e6:.1f} MB in {len(c)} tenths" for way, c in ways.items()})
