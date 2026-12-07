#!/usr/bin/env bash
# Scan a WordPress/Laravel project with the owasp-wp-laravel rules.
#
#   scan.sh <path> [--severity "ERROR WARNING"] [--baseline <git-ref>] [--out <file.json>]
#
# Prints one line per finding (severity, rule, file:line) and a count per rule, and writes the full
# opengrep JSON (messages, matched code) to --out (default: a temp file, path printed at the end).
set -euo pipefail

usage() { sed -n '2,7p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }

[ $# -ge 1 ] || usage
TARGET="$1"; shift
SEVERITY="ERROR WARNING INFO"
BASELINE=""
OUT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --severity) SEVERITY="$2"; shift 2 ;;
    --baseline) BASELINE="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    *) usage ;;
  esac
done

command -v opengrep >/dev/null || { echo "opengrep is not installed: https://github.com/opengrep/opengrep#installation" >&2; exit 2; }
[ -e "$TARGET" ] || { echo "No such path: $TARGET" >&2; exit 2; }

# Resolve symlinks so the rules are found when this skill is linked into ~/.claude/skills.
SELF="$(cd "$(dirname "$0")" && pwd -P)/$(basename "$0")"
while [ -L "$SELF" ]; do
  LINK="$(readlink "$SELF")"
  case "$LINK" in /*) SELF="$LINK" ;; *) SELF="$(dirname "$SELF")/$LINK" ;; esac
done
RULES="$(cd "$(dirname "$SELF")/../../../owasp-wp-laravel" && pwd -P)"

[ -n "$OUT" ] || OUT="$(mktemp -t owasp-scan).json"

# --dataflow-traces puts the source -> sink path (across functions for intra-file rules) in the JSON.
args=(--config "$RULES" --json-output="$OUT" --dataflow-traces --quiet)
for sev in $SEVERITY; do args+=(--severity "$sev"); done
for ex in vendor vendor-prefixed node_modules tests __tests__ Dependencies wp-content build dist \
          '*.min.js' '*.sarif'; do
  args+=(--exclude "$ex")
done
if [ -n "$BASELINE" ]; then
  # --baseline-commit needs the scan to run inside the git repository.
  cd "$TARGET"
  TARGET=.
  args+=(--baseline-commit "$BASELINE")
fi

opengrep scan "${args[@]}" "$TARGET" >/dev/null

python3 - "$OUT" <<'PY'
import collections, json, sys
data = json.load(open(sys.argv[1]))
order = {"ERROR": 0, "WARNING": 1, "INFO": 2}
results = sorted(data["results"], key=lambda r: (order.get(r["extra"]["severity"], 3), r["check_id"], r["path"], r["start"]["line"]))
for r in results:
    print(f'{r["extra"]["severity"]:7} {r["check_id"].split(".")[-1]:52} {r["path"]}:{r["start"]["line"]}')
print()
counts = collections.Counter((r["extra"]["severity"], r["check_id"].split(".")[-1]) for r in results)
for (sev, rule), n in sorted(counts.items(), key=lambda kv: (order.get(kv[0][0], 3), -kv[1])):
    print(f"{n:4}  {sev:7} {rule}")
print(f"\n{len(results)} finding(s), {len(data.get('errors', []))} scan error(s)")
PY
echo "Full JSON: $OUT"
