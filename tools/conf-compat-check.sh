#!/bin/sh
# conf-compat-check.sh [-p PRELUDE] FILE IRCD [IRCD ...]
#
# Checks that every given ircd binary parses the shared config FILE (the
# one GitSync distributes to servers running different builds).  For each
# binary it writes a minimal wrapper config in a fresh temporary directory
# and runs "IRCD -k" on it.  Nothing is started and no service is
# contacted.  The wrapper holds a General block, then an include of
# PRELUDE when -p is given, then an include of FILE.
#
# PRELUDE: what each server defines before the shared part, at least the
# Class blocks the shared file's Connect, Operator and Client blocks name.
# On a server the shared data sits after the server's own blocks
# (tools/linesync/gitsync.sh splices it in at the end of ircd.conf), and a
# build refuses a block naming a class it has not seen ("No such
# connection class"), so without the prelude such a file fails on every
# build.  With -p each binary first checks the prelude alone; if that
# fails the line reads "<ircd path>: FAIL: prelude: <why>" and FILE is not
# checked with that binary.
#
# FILE and PRELUDE are included by absolute path, so their paths may not
# hold a double quote or a newline (an include string cannot carry
# either); such a path is refused.  A relative include inside FILE or
# PRELUDE resolves against the temporary directory and fails: the shared
# file and the prelude must hold no relative include.
#
# What it checks: that each build parses the file (blocks and block items
# a build lacks are syntax errors).
# Features: a build that lacks a feature still loads the file, so that is
# no failure.  Newer builds name the ones they lack under "-k" and the check
# passes that on.  Older builds say nothing, so when FILE sets features a
# NOTE line says that silence proves nothing; see rule 2 in
# doc/readme.confcompat.
#
# Output: one line per binary, "<ircd path>: OK" or "<ircd path>: FAIL: <why>",
# with a line '<ircd path>: Unknown feature "<name>"' before an OK for each
# feature it says it lacks.
# Exit status: 0 if every binary parses FILE, 1 if any fails, or on bad
# arguments, a missing file or a missing binary.

usage() {
  echo "usage: conf-compat-check.sh [-p PRELUDE] FILE IRCD [IRCD ...]" >&2
  echo "  checks that every IRCD binary parses the shared config FILE;" >&2
  echo "  PRELUDE holds what each server defines before the shared part" >&2
  echo "  (at least the classes FILE names); an older IRCD does not say" >&2
  echo "  which features it lacks (rule 2 of doc/readme.confcompat)" >&2
  exit 1
}

nl='
'

# refuse_path WHAT PATH: an include string cannot carry " or a newline.
refuse_path() {
  case $2 in
    *\"*|*"$nl"*)
      echo "conf-compat-check.sh: the $1 path holds a double quote or a newline, which an include cannot carry: $2" >&2
      exit 1 ;;
  esac
}

# abspath PATH: PATH made absolute, since the include is read from the
# temporary directory.  CDPATH is emptied for the cd: with it set, cd may
# pick a directory of the same name elsewhere and print its path.
abspath() {
  case $1 in
    /*) printf '%s\n' "$1" ;;
    *) printf '%s/%s\n' "$(CDPATH= cd "$(dirname "$1")" && pwd)" "$(basename "$1")" ;;
  esac
}

prelude=
while getopts p: opt; do
  case $opt in
    p) prelude=$OPTARG ;;
    *) usage ;;
  esac
done
shift $((OPTIND - 1))

[ $# -ge 2 ] || usage
file=$1
shift

refuse_path FILE "$file"
[ -f "$file" ] || { echo "conf-compat-check.sh: no such file: $file" >&2; usage; }
file=$(abspath "$file")
refuse_path FILE "$file"
if [ -n "$prelude" ]; then
  refuse_path PRELUDE "$prelude"
  [ -f "$prelude" ] || { echo "conf-compat-check.sh: no such prelude file: $prelude" >&2; usage; }
  prelude=$(abspath "$prelude")
  refuse_path PRELUDE "$prelude"
fi

top=$(mktemp -d) || exit 1
trap 'rm -rf "$top"' EXIT
trap 'exit 130' INT TERM HUP

# A Features block among the non-comment lines (the brace may be on the
# next line, so join the lines first).
if grep -v '^[[:space:]]*#' "$file" | tr '\n' ' ' |
   grep -Eiq '(^|[;}[:space:]])features[[:space:]]*\{'; then
  echo "NOTE: $file sets features; an older build does not say which it lacks (doc/readme.confcompat, rule 2)."
fi

# wrapper DIR [INCLUDE ...]: a fresh DIR holding check.conf, a General
# block and an include of each INCLUDE in turn.
wrapper() {
  mkdir "$1" || exit 1
  w=$1/check.conf
  shift
  {
    echo 'General {'
    echo '  name = "confcheck.invalid";'
    echo '  numeric = 4095;'
    echo '  description = "conf-compat-check";'
    echo '};'
    for inc in "$@"; do
      printf 'include "%s";\n' "$inc"
    done
  } > "$w"
}

errpat='parse error|syntax error|Failed to read'

# parses IRCD DIR: runs "IRCD -k" on DIR/check.conf.  Returns 0 when it
# parsed; otherwise 1, with the reason in $why.
parses() {
  out=$("$1" -k -d "$2" -f "$2/check.conf" 2>&1)
  rc=$?
  # Anything the run wrote under its own directory counts as output too.
  logs=$(find "$2" -type f ! -name check.conf -exec cat {} + 2>/dev/null)
  all="$out
$logs"
  err=$(printf '%s\n' "$all" | grep -Ei "$errpat" | head -n 1)
  if [ $rc -ne 0 ]; then
    why="exit $rc${err:+: $err}"
    return 1
  elif [ -n "$err" ]; then
    why=$err
    return 1
  elif ! printf '%s\n' "$all" | grep -q 'Configuration file .* checked okay'; then
    # Exit 0 alone proves nothing: a wrong binary or a shim that ignores
    # -k exits 0 without reading the file.  Both builds say this line.
    why='no "checked okay" line'
    return 1
  fi
  return 0
}

status=0
n=0
for ircd in "$@"; do
  n=$((n + 1))
  if [ ! -x "$ircd" ]; then
    echo "$ircd: FAIL: not an executable file"
    status=1
    continue
  fi
  # Each binary, and each of its checks, gets a directory of its own, so
  # nothing one run leaves reaches another run's verdict.
  if [ -n "$prelude" ]; then
    wrapper "$top/$n.prelude" "$prelude"
    if ! parses "$ircd" "$top/$n.prelude"; then
      echo "$ircd: FAIL: prelude: $why"
      status=1
      continue
    fi
    wrapper "$top/$n.file" "$prelude" "$file"
  else
    wrapper "$top/$n.file" "$file"
  fi
  if parses "$ircd" "$top/$n.file"; then
    printf '%s\n' "$out" | grep '^Unknown feature "' | sort -u |
      while IFS= read -r line; do printf '%s: %s\n' "$ircd" "$line"; done
    echo "$ircd: OK"
  else
    echo "$ircd: FAIL: $why"
    status=1
  fi
done
exit $status
