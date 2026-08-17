#!/usr/bin/env bash
# SEC-DOWNGRADE-02 (privacy log leakage remediation) — CI regression gate.
#
# Fails when production Rust source under src/ contains a log-style field
# label for one of the identifiers CLAUDE.md forbids from logs/metrics/
# telemetry: peer/circuit/upstream/downstream identifiers and destination
# addresses. Matches the label followed by a Rust format placeholder open
# brace (`={`), so it catches every format-spec variant (`{}`, `{:x}`,
# `{:#010x}`, `{:?}`, …), not just the bare `{}` case.
#
# Scope: src/ only (production code). tests/, fuzz/, docs/, document/,
# version2/ and this script itself are excluded — this is a production
# logging gate, not a ban on the words themselves (test fixtures and this
# script's own comments legitimately mention them).
#
# A label appearing only inside a doc comment as prose (e.g. an example
# packet trace using a literal value, `dst=8.8.8.8`) does not match: this
# gate looks for the format placeholder syntax `={`, which prose examples
# with concrete values don't produce.

set -euo pipefail

# Optional first arg: directory to scan, relative to the repo root (default
# "src/"). This exists so the regression test suite can point the scan at an
# isolated fixture directory instead of the real source tree — CI itself
# always calls this with no arguments.
SCAN_DIR="${1:-src/}"

cd "$(git rev-parse --show-toplevel)"

# Word-boundary on the left so "cidx=" / "reply_dest=" / "srtt=" don't
# false-positive; the labels themselves are exact, not substrings.
PATTERN='\b(from|peer|dest|dst|cid|circuit_id|upstream|downstream)=\{'

MATCHES="$(grep -rnE "$PATTERN" "$SCAN_DIR" || true)"

if [ -n "$MATCHES" ]; then
    echo "::error::Production logging in $SCAN_DIR carries a forbidden identifier field." >&2
    echo "CLAUDE.md 'Forbidden in logs, metrics, and telemetry' bans peer/circuit/" >&2
    echo "destination identifiers in any form. Use src/obs.rs's argument-free" >&2
    echo "counter/event pattern instead of interpolating the identifier." >&2
    echo "" >&2
    echo "$MATCHES" >&2
    exit 1
fi

echo "OK: no forbidden identifier field found in $SCAN_DIR production logging."
