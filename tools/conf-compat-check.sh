#!/bin/sh
# conf-compat-check.sh FILE IRCD [IRCD ...]
#
# Checks that every given ircd binary parses the shared config FILE (the
# one GitSync distributes to servers running different builds).  For each
# binary it writes a minimal wrapper config in a temporary directory,
# which holds a General block and an include of FILE, and runs
# "IRCD -k" on it.  Nothing is started and no service is contacted.
#
# What it checks: that each build parses the file (blocks and block items
# a build lacks are syntax errors).
# What it cannot check: features.  A build that lacks a feature only logs
# "Unknown feature" and "-k" keeps its logs quiet, so the check cannot
# tell.  When FILE sets features, a NOTE line says so; see rule 2 in
# doc/readme.confcompat.
#
# Output: one line per binary, "<ircd path>: OK" or "<ircd path>: FAIL: <why>".
# Exit status: 0 if every binary parses FILE, 1 if any fails, or on bad
# arguments or a missing binary.

usage() {
  echo "usage: conf-compat-check.sh FILE IRCD [IRCD ...]" >&2
  echo "  checks that every IRCD binary parses the shared config FILE;" >&2
  echo "  it cannot see features (rule 2 of doc/readme.confcompat)" >&2
  exit 1
}

[ $# -ge 2 ] || usage
file=$1
shift
[ -f "$file" ] || { echo "conf-compat-check.sh: no such file: $file" >&2; usage; }

# FILE by absolute path, since the include is read from the temp dir.
case $file in
  /*) ;;
  *) file=$(cd "$(dirname "$file")" && pwd)/$(basename "$file") ;;
esac

tmp=$(mktemp -d) || exit 1
trap 'rm -rf "$tmp"' EXIT INT TERM HUP

cat > "$tmp/check.conf" <<EOF
General {
  name = "confcheck.invalid";
  numeric = 4095;
  description = "conf-compat-check";
};
include "$file";
EOF

# A Features block among the non-comment lines (the brace may be on the
# next line, so join the lines first).
if grep -v '^[[:space:]]*#' "$file" | tr '\n' ' ' |
   grep -Eiq '(^|[;}[:space:]])features[[:space:]]*\{'; then
  echo "NOTE: $file sets features; this check cannot tell which builds lack one (doc/readme.confcompat, rule 2)."
fi

status=0
for ircd in "$@"; do
  if [ ! -x "$ircd" ]; then
    echo "$ircd: FAIL: not an executable file"
    status=1
    continue
  fi
  out=$("$ircd" -k -d "$tmp" -f "$tmp/check.conf" 2>&1)
  rc=$?
  # Anything a run wrote under the temp dir counts as output too.
  logs=$(find "$tmp" -type f ! -name check.conf -exec cat {} + 2>/dev/null)
  all="$out
$logs"
  if [ $rc -ne 0 ]; then
    why=$(printf '%s\n' "$all" | grep -Ei 'parse error|syntax error|Failed to read' | head -n 1)
    echo "$ircd: FAIL: exit $rc${why:+: $why}"
    status=1
  elif printf '%s\n' "$all" | grep -Eiq 'parse error|syntax error|Failed to read'; then
    why=$(printf '%s\n' "$all" | grep -Ei 'parse error|syntax error|Failed to read' | head -n 1)
    echo "$ircd: FAIL: $why"
    status=1
  elif ! printf '%s\n' "$all" | grep -q 'Configuration file .* checked okay'; then
    # Exit 0 alone proves nothing: a wrong binary or a shim that ignores
    # -k exits 0 without reading the file.  Both builds say this line.
    echo "$ircd: FAIL: no \"checked okay\" line"
    status=1
  else
    echo "$ircd: OK"
  fi
done
exit $status
