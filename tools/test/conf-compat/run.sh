#!/bin/sh
# run.sh FORK_IRCD LEGACY_IRCD -- test conf-compat-check.sh against the fixtures.
#
# Each fixture is checked with one binary at a time; the exit status must
# match the table below.  A "-" in place of a binary skips that half (each
# bed image holds only its own build).  Prints one PASS or FAIL line per
# row and exits non-zero if any row mismatched.
#
# Finds the check script and the fixtures relative to its own location, so
# the tools/ tree can be mounted anywhere.

if [ $# -ne 2 ]; then
  echo "usage: run.sh FORK_IRCD|- LEGACY_IRCD|-" >&2
  exit 1
fi
fork=$1
legacy=$2

here=$(CDPATH= cd "$(dirname "$0")" && pwd)
check=$here/../../conf-compat-check.sh
rc=0

# row FIXTURE BUILD IRCD EXPECTED
row() {
  [ "$3" = "-" ] && return 0
  sh "$check" "$here/$1" "$3" >/dev/null 2>&1
  got=$?
  if [ "$got" -eq "$4" ]; then
    echo "PASS $1 $2: exit $got"
  else
    echo "FAIL $1 $2: exit $got, expected $4"
    rc=1
  fi
}

row empty.conf        fork   "$fork"   0
row empty.conf        legacy "$legacy" 0
row legacy-ok.conf    fork   "$fork"   0
row legacy-ok.conf    legacy "$legacy" 0
row fork-block.conf   fork   "$fork"   0
row fork-block.conf   legacy "$legacy" 1
# An unknown feature is no failure.
row fork-feature.conf fork   "$fork"   0
row fork-feature.conf legacy "$legacy" 0

# The NOTE about features appears for a file that sets them, and only then.
# note FIXTURE BUILD IRCD WANTED(1|0)
note() {
  [ "$3" = "-" ] && return 0
  if sh "$check" "$here/$1" "$3" 2>&1 | grep -q '^NOTE:'; then got=1; else got=0; fi
  if [ "$got" -eq "$4" ]; then
    echo "PASS $1 $2: NOTE $got"
  else
    echo "FAIL $1 $2: NOTE $got, expected $4"
    rc=1
  fi
}

note fork-feature.conf fork   "$fork"   1
note fork-feature.conf legacy "$legacy" 1
note legacy-ok.conf    fork   "$fork"   0
note legacy-ok.conf    legacy "$legacy" 0

# A build of the fork names a feature it lacks, and the check still passes.
row unknown-feature.conf fork   "$fork"   0
row unknown-feature.conf legacy "$legacy" 0
if [ "$fork" != "-" ]; then
  if sh "$check" "$here/unknown-feature.conf" "$fork" 2>&1 |
     grep -q ': Unknown feature "NO_SUCH_FEATURE"$'; then
    echo "PASS unknown-feature.conf fork: named"
  else
    echo "FAIL unknown-feature.conf fork: the unknown feature is not named"
    rc=1
  fi
fi

# A binary that exits 0 without parsing (it prints no "checked okay") is a FAIL.
# /bin/true runs in whichever image this is, so the row is not per build.
out=$(sh "$check" "$here/empty.conf" /bin/true 2>&1)
got=$?
case $out in
  "/bin/true: FAIL"*) if [ "$got" -eq 1 ]; then
      echo "PASS empty.conf /bin/true: exit 1, FAIL line"
    else
      echo "FAIL empty.conf /bin/true: exit $got, expected 1"; rc=1
    fi ;;
  *) echo "FAIL empty.conf /bin/true: no FAIL summary line: $out"; rc=1 ;;
esac

# A Connect block naming a class the shared file does not define fails
# alone and parses after a prelude that defines the class.
# prow FIXTURE PRELUDE BUILD IRCD EXPECTED
prow() {
  [ "$4" = "-" ] && return 0
  sh "$check" -p "$here/$2" "$here/$1" "$4" >/dev/null 2>&1
  got=$?
  if [ "$got" -eq "$5" ]; then
    echo "PASS $1 -p $2 $3: exit $got"
  else
    echo "FAIL $1 -p $2 $3: exit $got, expected $5"
    rc=1
  fi
}

row  connect-class.conf                    fork   "$fork"   1
row  connect-class.conf                    legacy "$legacy" 1
prow connect-class.conf prelude-class.conf fork   "$fork"   0
prow connect-class.conf prelude-class.conf legacy "$legacy" 0

# A prelude that does not parse is reported as the prelude's failure.
# bad_prelude BUILD IRCD
bad_prelude() {
  [ "$2" = "-" ] && return 0
  out=$(sh "$check" -p "$here/prelude-bad.conf" "$here/legacy-ok.conf" "$2" 2>&1)
  got=$?
  case $out in
    *"$2: FAIL: prelude:"*) line=1 ;;
    *) line=0 ;;
  esac
  if [ "$got" -eq 1 ] && [ $line -eq 1 ]; then
    echo "PASS legacy-ok.conf -p prelude-bad.conf $1: exit 1, FAIL: prelude: line"
  else
    echo "FAIL legacy-ok.conf -p prelude-bad.conf $1: exit $got (expected 1), prelude line $line (expected 1): $out"
    rc=1
  fi
}

bad_prelude fork   "$fork"
bad_prelude legacy "$legacy"

# The documented multi-binary call: the same binary twice gives two OK lines.
# twice BUILD IRCD
twice() {
  [ "$2" = "-" ] && return 0
  out=$(sh "$check" "$here/legacy-ok.conf" "$2" "$2" 2>&1)
  got=$?
  oks=$(printf '%s\n' "$out" | grep -c ": OK\$")
  if [ "$got" -eq 0 ] && [ "$oks" -eq 2 ]; then
    echo "PASS legacy-ok.conf $1 twice: exit 0, 2 OK lines"
  else
    echo "FAIL legacy-ok.conf $1 twice: exit $got (expected 0), $oks OK lines (expected 2): $out"
    rc=1
  fi
}

twice fork   "$fork"
twice legacy "$legacy"

# A FILE path the include string cannot carry is refused before any binary
# runs: exit 1 and no summary line for the binary.  The tools tree may be
# read-only, so the oddly named copy goes in a temp dir.
# badpath BUILD IRCD
badpath() {
  [ "$2" = "-" ] && return 0
  d=$(mktemp -d) || { echo "FAIL badpath $1: mktemp"; rc=1; return 0; }
  cp "$here/legacy-ok.conf" "$d/a\"b.conf"
  out=$(sh "$check" "$d/a\"b.conf" "$2" 2>&1)
  got=$?
  rm -rf "$d"
  case $out in
    *"$2: "*) line=1 ;;
    *) line=0 ;;
  esac
  if [ "$got" -eq 1 ] && [ $line -eq 0 ]; then
    echo "PASS a\"b.conf $1: exit 1, refused before running"
  else
    echo "FAIL a\"b.conf $1: exit $got (expected 1), binary line $line (expected 0): $out"
    rc=1
  fi
}

badpath fork   "$fork"
badpath legacy "$legacy"

# A relative FILE is found from the current directory, even when CDPATH
# names a directory that holds one of the same name.
# cdpath BUILD IRCD
cdpath() {
  [ "$2" = "-" ] && return 0
  d=$(mktemp -d) || { echo "FAIL relative FILE under CDPATH $1: mktemp"; rc=1; return 0; }
  name=$(basename "$here")
  mkdir "$d/$name"
  out=$(cd "$here/.." && CDPATH=$d sh "$check" "$name/legacy-ok.conf" "$2" 2>&1)
  got=$?
  rm -rf "$d"
  if [ "$got" -eq 0 ]; then
    echo "PASS $name/legacy-ok.conf under CDPATH $1: exit 0"
  else
    echo "FAIL $name/legacy-ok.conf under CDPATH $1: exit $got, expected 0: $out"
    rc=1
  fi
}

cdpath fork   "$fork"
cdpath legacy "$legacy"

exit $rc
