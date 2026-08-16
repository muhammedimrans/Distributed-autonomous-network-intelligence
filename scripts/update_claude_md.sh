#!/usr/bin/env bash
# Append a "Daily Progress" entry for the most recent commit to CLAUDE.md.
#
# Idempotent: if the most recent commit hash already appears in the file,
# the script exits without changes. Designed to be invoked from a post-commit
# hook, a CI workflow, or by hand.
#
# Usage:
#   scripts/update_claude_md.sh                       # latest commit
#   scripts/update_claude_md.sh --commit <sha>        # specific commit
#   scripts/update_claude_md.sh --since <ref>         # all commits since <ref>
#   scripts/update_claude_md.sh --dry-run             # print, do not write
#
# Conventions for the appended block (one per commit):
#
#     ### YYYY-MM-DD — <short-sha> — <one-line subject> (<author>)
#     - Files modified: …
#     - Security impact: …
#     - Architecture impact: …
#     - Docs updated: …
#     - Follow-up: …
#
# Best-effort heuristics fill the impact fields from file paths and the
# commit message. A human reviewer should still polish the wording for
# anything non-trivial.

set -euo pipefail

REPO_ROOT="$(git rev-parse --show-toplevel)"
CLAUDE_MD="$REPO_ROOT/CLAUDE.md"
MARKER="<!-- BEGIN_DAILY_PROGRESS -->"
END_MARKER="<!-- END_DAILY_PROGRESS -->"

DRY_RUN=0
TARGET="HEAD"
SINCE=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --commit) TARGET="$2"; shift 2 ;;
        --since)  SINCE="$2"; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help)
            sed -n '1,30p' "$0"
            exit 0
            ;;
        *) echo "unknown arg: $1" >&2; exit 2 ;;
    esac
done

if [[ ! -f "$CLAUDE_MD" ]]; then
    echo "CLAUDE.md not found at $CLAUDE_MD" >&2
    exit 1
fi

# Insert marker pair if missing.
if ! grep -q "$MARKER" "$CLAUDE_MD"; then
    # Add markers right under the "## Daily Progress" heading, before the
    # first existing entry. This lets the script find a stable insertion
    # anchor without disturbing prior content.
    awk -v m="$MARKER" -v e="$END_MARKER" '
        /^## Daily Progress/ && !inserted {
            print
            getline next_line
            print next_line
            print ""
            print m
            print e
            inserted = 1
            next
        }
        { print }
    ' "$CLAUDE_MD" > "$CLAUDE_MD.tmp" && mv "$CLAUDE_MD.tmp" "$CLAUDE_MD"
fi

# Resolve commit list.
if [[ -n "$SINCE" ]]; then
    mapfile -t COMMITS < <(git log --reverse --pretty=format:'%H' "$SINCE..HEAD")
else
    COMMITS=("$(git rev-parse "$TARGET")")
fi

emit_block() {
    local sha="$1"
    local short author date subject files msg
    short=$(git rev-parse --short=7 "$sha")
    author=$(git show -s --format='%an' "$sha")
    date=$(git show -s --format='%ad' --date=short "$sha")
    subject=$(git show -s --format='%s' "$sha")
    files=$(git show --pretty='' --name-only "$sha" | grep -v '^$' | head -8 | paste -sd ', ' -)
    msg=$(git show -s --format='%B' "$sha")

    # Heuristics — light-touch tags, polish manually.
    local sec="(review)"
    local arch="(review)"
    local docs="(review)"
    if grep -qiE '(security|sec-|vuln|cve|mac|replay|leak|cred|auth|token)' <<<"$msg$files"; then
        sec="**possible security-relevant** — verify against SECURITY_AUDIT.md"
    fi
    if grep -qiE '(refactor|module|split|extract|migrate|architect)' <<<"$msg$files"; then
        arch="possible architecture change — verify against ARCHITECTURE_REVIEW.md"
    fi
    if grep -qiE '(README|\.md|docs?:)' <<<"$msg$files"; then
        docs="docs touched"
    fi

    cat <<EOF

### $date — \`$short\` — $subject ($author)
- **Files modified:** $files
- **Security impact:** $sec
- **Architecture impact:** $arch
- **Docs updated:** $docs
- **Follow-up:** (review the commit body and update this line)
EOF
}

ADDED=""
for sha in "${COMMITS[@]}"; do
    short=$(git rev-parse --short=7 "$sha")
    if grep -q "\`$short\`" "$CLAUDE_MD"; then
        echo "skip $short (already present)"
        continue
    fi
    ADDED+="$(emit_block "$sha")"$'\n'
done

if [[ -z "${ADDED//[[:space:]]/}" ]]; then
    echo "no new commits to add"
    exit 0
fi

if [[ $DRY_RUN -eq 1 ]]; then
    echo "------ would prepend below the marker:"
    printf '%s\n' "$ADDED"
    exit 0
fi

# Insert ADDED right after the BEGIN marker so newest stays at the top.
awk -v m="$MARKER" -v block="$ADDED" '
    {
        print
        if (!done && index($0, m) > 0) {
            printf "%s", block
            done = 1
        }
    }
' "$CLAUDE_MD" > "$CLAUDE_MD.tmp" && mv "$CLAUDE_MD.tmp" "$CLAUDE_MD"

echo "✓ CLAUDE.md updated with $(grep -c '^### ' <<<"$ADDED") commit(s)."
