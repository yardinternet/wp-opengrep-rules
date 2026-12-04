#!/usr/bin/env bash
# Regenerate every rule, validate them and run every fixture.
#
#   check.sh            # whole rule set
#   check.sh rules_a03  # only that module (faster while iterating; run without argument before finishing)
set -euo pipefail
SELF="$(cd "$(dirname "$0")" && pwd -P)/$(basename "$0")"
while [ -L "$SELF" ]; do
  LINK="$(readlink "$SELF")"
  case "$LINK" in /*) SELF="$LINK" ;; *) SELF="$(dirname "$SELF")/$LINK" ;; esac
done
RS="$(cd "$(dirname "$SELF")/../../../owasp-wp-laravel" && pwd -P)"
cd "$RS"

if [ $# -gt 0 ] && [ ! -f "tools/$1.py" ]; then
  echo "No module tools/$1.py. Modules: $(cd tools && ls rules_*.py | sed 's/\.py$//' | tr '\n' ' ')" >&2
  exit 2
fi

python3 tools/build.py "$@"

if [ $# -gt 0 ]; then
  # Folders this module writes to, taken from its CAT = "..." lines.
  dirs=$(sed -n 's/^CAT = "\(.*\)"$/\1/p' "tools/$1.py")
else
  dirs=$(ls -d a[0-9][0-9]-* )
  opengrep validate $dirs | tail -1
fi

fail=0
for d in $dirs; do
  # opengrep test takes one folder per run.
  out=$(opengrep test "$d" 2>&1) || fail=1
  echo "$d: $(echo "$out" | grep -m1 -E '[0-9]+/[0-9]+:')"
  echo "$out" | grep -E '✖|missed|incorrect|failed' || true
done

# Fixture strings are Python strings: "\0" etc. become raw bytes.
python3 - $dirs <<'PY' || fail=1
import pathlib, re, sys
bad = [str(f) for d in sys.argv[1:] for f in pathlib.Path(d).iterdir()
       if f.suffix != ".yml" and re.search(rb"[\x00-\x08\x0e-\x1f]", f.read_bytes())]
if bad:
    print("Control bytes in", ", ".join(bad), "- escape backslashes in the fixture string in tools/rules_*.py")
    sys.exit(1)
PY
exit $fail
