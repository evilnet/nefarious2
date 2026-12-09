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

here=$(cd "$(dirname "$0")" && pwd)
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
# Both rows are 0: -k cannot see unknown features (see fork-feature.conf).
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

exit $rc
