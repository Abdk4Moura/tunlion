#!/usr/bin/env bash
# Mutant check for pair-same-room.spec.cjs: with either fix reverted the gate
# must FAIL; with both fixes it must pass. Restores frontend/src and rebuilds
# dist at the end. Run from the repo root.
#   PSR_RUNS=5 bash frontend/tests/pair-same-room-mutants.sh
#
#   grace  the creator fails the ceremony on the claimer's peer-left at once
#   stale  a confirmation made for a link the rejoin replaced refuses the code
#          (checked on the fragment-slow path, which makes that race common)
set -u
GRACE_F=frontend/src/lib/useTunlion.js
GRACE='}, PEER_LEFT_GRACE_MS)'
STALE_F=frontend/src/net/app/pakePairing.js
STALE='} else if (this._madeForStaleLink(mac)) {'
grep -qF "$GRACE" "$GRACE_F" || { echo "mutant: grace timer not found"; exit 2; }
grep -qF "$STALE" "$STALE_F" || { echo "mutant: stale-link check not found"; exit 2; }

# replace FILE NEEDLE REPLACEMENT: the needle must occur exactly once.
replace() {
  python3 - "$@" <<'PY'
import sys
p, old, new = sys.argv[1:]
s = open(p).read()
assert s.count(old) == 1
open(p, 'w').write(s.replace(old, new))
PY
}
restore() { git checkout -q -- "$GRACE_F" "$STALE_F"; }
build() { (cd frontend && VITE_TUNLION_API= npm run build >/dev/null 2>&1); }
run() {
  PSR_ENGINES=${PSR_ENGINES:-chromium} TUNLION_TEST_VENV=${TUNLION_TEST_VENV:-python3} PSR_MODES=$2 \
    node frontend/tests/pair-same-room.spec.cjs >"/tmp/psr-$1.log" 2>&1
  echo $?
}

bad=0
for m in fixed grace stale; do
  restore
  modes=typed,fragment,fragment-slow
  case $m in
    grace) replace "$GRACE_F" "$GRACE" '}, 0)'; modes=typed,fragment ;;
    stale) replace "$STALE_F" "$STALE" '} else if (false) {'; modes=fragment-slow ;;
  esac
  build
  rc=$(run "$m" "$modes")
  ok=$(grep -c 'paired in' "/tmp/psr-$m.log")
  failed=$(grep -c 'RUN FAILED' "/tmp/psr-$m.log")
  echo "$m ($modes): exit $rc, paired $ok, failed $failed"
  grep -m3 'RUN FAILED' "/tmp/psr-$m.log" | cut -c1-200
  if [ "$m" = fixed ]; then
    [ "$rc" = 0 ] || { echo "the gate fails with the fixes"; bad=1; }
  else
    [ "$rc" != 0 ] || { echo "MUTANT SURVIVED ($m): the gate passes with that fix reverted"; bad=1; }
  fi
done
restore
build
exit $bad
