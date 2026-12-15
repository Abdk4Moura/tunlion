#!/usr/bin/env bash
# GATE 3 (wrong-password-burns / no-retry): a claimer with the WRONG words but
# the right nameplate FAILS key confirmation AND consumes the nameplate. A
# second claim of the same nameplate finds nothing (burned). No silent same-code
# retry is possible: a failed pairing forces a FRESH code.
#
# Both sides must END on a refusal that names the code: the side whose own
# confirmation check fails says so, and the other side ends on its report
# ("the other device could not confirm the code"). A disconnect or a timeout
# is not a refusal.
set -uo pipefail
# Configurable for any environment:
#   BIN     path to the tunlion binary
#   SERVER  signaling backend URL (a LOCAL fixture, never prod)
#   T       scratch directory
BIN=${BIN:-../../target/release/tunlion}
SERVER=${SERVER:-http://127.0.0.1:8093}
T=${T:-/tmp/l1a-gate3}
rm -rf "$T/g3"; mkdir -p "$T/g3"

for d in cfgA cfgB cfgC; do
  TUNLION_CONFIG_DIR="$T/g3/$d" "$BIN" setup --posture files --primary-device --name "g3-$d" --phrase-out "$T/g3/$d-rec.txt" --yes >/dev/null 2>&1 \
    || { echo "GATE3 FAIL: init $d failed"; exit 1; }
done

# The creator mints a code from fixed words (the claimer's words differ, and
# its nameplate is the creator's, so only the password is wrong).
TUNLION_CONFIG_DIR="$T/g3/cfgA" TUNLION_PAIR_GRACE_SECS=20 \
  timeout 120 "$BIN" --server "$SERVER" add --for person --name x --word violet-harbor-quantum \
  </dev/null >"$T/g3/creator.log" 2>&1 &
CRE=$!
CODE=""
for _ in $(seq 1 60); do
  CODE=$(grep -oE "using your words: [a-z0-9-]+" "$T/g3/creator.log" | head -1 | awk '{print $4}')
  [ -n "$CODE" ] && break; sleep 0.5
done
[ -z "$CODE" ] && { echo "GATE3 FAIL: no code minted"; tail -5 "$T/g3/creator.log"; kill $CRE 2>/dev/null; exit 1; }
NAMEPLATE="${CODE##*-}"
echo "minted: $CODE  (nameplate $NAMEPLATE)"

WRONG="tidy-walrus-ember-$NAMEPLATE"
TUNLION_CONFIG_DIR="$T/g3/cfgB" timeout 90 "$BIN" --server "$SERVER" join "$WRONG" --name y \
  </dev/null >"$T/g3/claimer.log" 2>&1
CLA_RC=$?

# The creator must END on its own: either its own confirmation check fails,
# or the claimer tells it the code did not match. A creator still waiting
# here is the old behaviour (a timeout instead of a refusal).
CRE_ENDED=0
for _ in $(seq 1 40); do kill -0 $CRE 2>/dev/null || { CRE_ENDED=1; break; }; sleep 0.5; done
kill $CRE 2>/dev/null; wait $CRE 2>/dev/null

clean() { sed 's/\x1b\[[0-9;]*[a-zA-Z]//g' "$1" | tr '\r' '\n' | grep -vE '^\s*$'; }
echo "--- creator log (tail) ---"; clean "$T/g3/creator.log" | tail -4
echo "--- claimer log (tail) ---"; clean "$T/g3/claimer.log" | tail -4

# 1) Neither side stored the other.
stored() { TUNLION_CONFIG_DIR="$1" "$BIN" devices --json 2>/dev/null | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["data"]["devices"]))' 2>/dev/null || echo "?"; }
STORED_A=$(stored "$T/g3/cfgA"); STORED_B=$(stored "$T/g3/cfgB")
# 2) BOTH sides end on a refusal that names the code.
SAYS='key confirmation failed|could not confirm the code'
REFUSED=$(clean "$T/g3/claimer.log" | grep -ciE "$SAYS")
REFUSED_CRE=$(clean "$T/g3/creator.log" | grep -ciE "$SAYS")

# 3) The nameplate is BURNED: the RIGHT code, claimed again, finds nothing.
TUNLION_CONFIG_DIR="$T/g3/cfgC" timeout 60 "$BIN" --server "$SERVER" join "$CODE" --name z \
  </dev/null >"$T/g3/reclaim.log" 2>&1
RECLAIM_RC=$?
BURNED=$(clean "$T/g3/reclaim.log" | grep -ciE 'codes burn after one use|rejected')
echo "--- reclaim log (tail) ---"; clean "$T/g3/reclaim.log" | tail -2

echo "stored (creator, claimer)   : $STORED_A, $STORED_B (want 0, 0)"
echo "claimer refused             : $REFUSED (want >=1), rc $CLA_RC (want non-zero)"
echo "creator refused             : $REFUSED_CRE (want >=1), ended on its own: $CRE_ENDED (want 1)"
echo "nameplate burned on reclaim : $BURNED (want >=1), rc $RECLAIM_RC (want non-zero)"

if [ "$STORED_A" = "0" ] && [ "$STORED_B" = "0" ] && [ "$REFUSED" -ge 1 ] && [ "$CLA_RC" != 0 ] \
   && [ "$REFUSED_CRE" -ge 1 ] && [ "$CRE_ENDED" = "1" ] && [ "$BURNED" -ge 1 ] && [ "$RECLAIM_RC" != 0 ]; then
  echo "GATE3 PASS: wrong code refused on both sides, nothing stored, nameplate burned (no silent retry)"
  exit 0
fi
echo "GATE3 FAIL"; exit 1
