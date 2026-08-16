#!/usr/bin/env python3
"""
tools/gen-adiantum-vectors.py

Generate spec/vectors/adiantum_onion_fwd.json — Adiantum onion-forward
layer vectors per §9.2 (Zero Protocol v3).

No Python Adiantum implementation exists; vectors are produced by
examples/gen_adiantum_vectors.rs using the same Cargo.lock-pinned
vlad9486/adiantum 0.2.0 as onion_fwd.rs itself — no version drift possible.

See the _meta.WARNING field in the output for the precise evidentiary caveat.

Usage (from repository root):
    python3 tools/gen-adiantum-vectors.py
"""

import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
OUT_FILE  = REPO_ROOT / "spec" / "vectors" / "adiantum_onion_fwd.json"


def main() -> None:
    print("Running examples/gen_adiantum_vectors ...", file=sys.stderr)
    result = subprocess.run(
        ["cargo", "run", "--quiet", "--example", "gen_adiantum_vectors"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        print("FAIL: cargo run exited non-zero", file=sys.stderr)
        print(result.stderr, file=sys.stderr)
        sys.exit(1)

    data = json.loads(result.stdout)
    OUT_FILE.write_text(json.dumps(data, indent=2) + "\n")
    print(f"Written: {OUT_FILE}", file=sys.stderr)

    for v in data["vectors"]:
        print(f"  {v['description']}")
        print(f"    tweak:      {v['tweak_hex']}")
        print(f"    ciphertext: {v['ciphertext_hex'][:64]}...")


if __name__ == "__main__":
    main()
