#!/usr/bin/env bash
# Another owner's device in your mesh: a device that holds its own identity
# (it owns a fleet of its own) joins a second owner's mesh with a join key.
# The two owners' fleet hellos name different owners. On a link the access
# mesh vouches for (both ends current, uncut members), such a hello is kept
# for the mesh: never admitted as fleet, the link stays, a plain line says so.
# On a link the mesh does not vouch for, it is dropped, as before.
#
#   X1  Temporary: bravo (its own owner) joins alpha's mesh; it stays online
#       at alpha, alpha says in plain words why it kept the link, and a file
#       from alpha reaches it
#   X2  One of my devices: charlie (its own owner) joins choosing mine at a
#       terminal; its ask reaches alpha's `tunlion requests`
#   X3  alpha freezes bravo while its link is live: the link closes, and
#       bravo's next hello is dropped again (no longer vouched for)
#
# Standalone and hermetic, fixture port 8303.
#   TUNLION_BIN=... TUNLION_TEST_VENV=... bash cli/tests/cross-owner-mesh-gates.sh
set -uo pipefail
if [ -n "${TUNLION_REMOTE_SESSION:-}" ]; then exec env -u TUNLION_REMOTE_SESSION bash "$0" "$@"; fi
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
PORT="${TUNLION_XOWNER_PORT:-8303}"
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-xowner.XXXXXX")"
DA="$WORK/alpha"; DB="$WORK/bravo"; DC="$WORK/charlie"
export TUNLION_SHUTDOWN_GRACE_MS=1500

source "$HERE/lib/fixture.sh"
trap fixture_cleanup EXIT
[ -x "$BIN" ] || { echo "no tunlion binary at $BIN"; exit 2; }
export TUNLION_NONINTERACTIVE=1

at() { local d="$1"; shift; env TUNLION_CONFIG_DIR="$d" "$BIN" --server "$SERVER" "$@"; }
own_identity() { # $1 = dir, $2 = name: a device that is the owner of its own fleet
  mkdir -p "$1"
  at "$1" setup --posture files --primary-device --name "$2" --phrase-out "$1.rec.txt" --yes >/dev/null 2>&1 || fixture_die "setup: init $2"
}
make_key() { # $1 = output file
  local kj
  kj=$(timeout 45 env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" join-key create --group ci --phrase-file - --json \
    <"$WORK/phrase" 2>"$1.err")
  KEYJSON="$kj" "$PYV" -c 'import json,os,sys; open(sys.argv[1],"w").write(json.loads(os.environ["KEYJSON"])["token"])' "$1" \
    || fixture_die "setup: join-key create: $(tail -2 "$1.err" | tr '\n' ' ')"
}
row_of() { # $1 = devices --json, $2 = key: that device's row, or nothing
  DEVS="$1" PUB="$2" "$PYV" -c '
import json, os
rows = json.loads(os.environ["DEVS"])["data"]["devices"]
r = [x for x in rows if x.get("key") == os.environ["PUB"]]
print(json.dumps(r[0]) if r else "")' 2>/dev/null
}
member_pub() { # the one key member alpha lists that is not in $1 (space-separated keys)
  at "$DA" join-keys --json 2>/dev/null | "$PYV" -c '
import json, sys
known = set(sys.argv[1].split())
ks = json.load(sys.stdin)["keys"]
devs = [d for k in ks for d in k.get("devices", []) if d not in known]
print(devs[0] if devs else "")' "$1"
}

warm_entry() { # $1 = config dir, $2 = key: that link's list-warm entry (the daemon's own state)
  "$PYV" - "$1/control.sock" "$2" <<'PY' 2>/dev/null
import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(5); s.connect(sys.argv[1])
s.sendall(b'{"op":"list-warm"}\n'); buf = b""
while not buf.endswith(b"\n"):
    chunk = s.recv(65536)
    if not chunk: break
    buf += chunk
links = json.loads(buf).get("links", [])
hit = [l for l in links if l.get("key") == sys.argv[2]]
print(json.dumps(hit[0]) if hit else "")
PY
}

start_backend
own_identity "$DA" alpha
at "$DA" setup --posture files --phrase-out "$WORK/phrase" --yes --json >"$WORK/setup.log" 2>&1 \
  || fixture_die "setup: alpha setup: $(tail -3 "$WORK/setup.log" | tr '\n' ' ')"
env TUNLION_CONFIG_DIR="$DA" TUNLION_LOG=debug "$BIN" --server "$SERVER" up --dir "$WORK/Adrop" >"$WORK/alpha-up.log" 2>&1 &
FIX_PIDS+=($!)
sleep 2

# ---------------------------------------------------------------- X1 Temporary
say "X1 another owner's device joins as Temporary"
own_identity "$DB" bravo
make_key "$WORK/key1"
env TUNLION_CONFIG_DIR="$DB" TUNLION_LOG=debug "$BIN" --server "$SERVER" up --join-key-file "$WORK/key1" --dir "$WORK/Bdrop" \
  >"$WORK/bravo-up.log" 2>&1 &
BPID=$!; FIX_PIDS+=($BPID)
PUB_B=""
for _ in $(seq 1 60); do PUB_B=$(member_pub ""); [ -n "$PUB_B" ] && break; sleep 1; done
ROW=""; stable=0
for _ in $(seq 1 60); do
  ROW=$(row_of "$(at "$DA" devices --json 2>/dev/null)" "$PUB_B")
  if grep -q '"online": true' <<<"$ROW"; then stable=$((stable + 1)); else stable=0; fi
  [ "$stable" -ge 10 ] && break
  sleep 1
done
echo "## alpha's row for bravo: $ROW"
NAME_B=$("$PYV" -c 'import json,sys; print(json.loads(sys.argv[1])["name"])' "$ROW" 2>/dev/null)
printf 'from alpha to bravo\n' >"$WORK/x1.txt"
SEND=$(timeout 60 env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" send "$WORK/x1.txt" --to "$NAME_B" 2>&1); rcs=$?
got=""; for _ in $(seq 1 20); do got=$(find "$WORK/Bdrop" -name 'x1*.txt' 2>/dev/null | head -1); [ -n "$got" ] && break; sleep 1; done
echo "## send rc=$rcs: $(tail -2 <<<"$SEND" | tr '\n' ' ')"
if [ -n "$PUB_B" ] && [ "$stable" -ge 10 ] \
   && grep -q "a device of another owner .* stays connected as a member of the mesh, not as one of your devices" "$WORK/alpha-up.log" \
   && [ -n "$got" ] && cmp -s "$got" "$WORK/x1.txt"; then
  ok "X1: another owner's device joined as Temporary stays online, alpha says why in plain words, and a file reaches it"
else
  grep -E "fleet pid=|another owner" "$WORK/alpha-up.log" | tail -5
  bad "X1: another owner's Temporary device did not stay connected (stable=$stable, file=${got:-none})"
fi
# The daemon's own state, not its log: alpha's live link to bravo carries
# bravo's proved key and no fleet admission, and alpha never installed a fleet
# (overlay) name for it.
WARM_B=$(warm_entry "$DA" "$PUB_B")
echo "## alpha's link to bravo: $WARM_B"
if [ -n "$WARM_B" ] && grep -q '"fleet": false' <<<"$WARM_B" \
   && ! grep -q "fleet device '.*' joined the mesh" "$WORK/alpha-up.log" \
   && ! grep -qE "step=(verified|admitted)" "$WORK/alpha-up.log"; then
  ok "X1b: another owner's hello admitted nothing: alpha's live link to it holds no fleet admission"
else
  bad "X1b: another owner's device was admitted as one of alpha's fleet (or has no live link)"
fi

# --------------------------------------------------------- X2 One of my devices
say "X2 another owner's device joins choosing One of my devices"
own_identity "$DC" charlie
make_key "$WORK/key2"
cmd=$(printf '%q ' env -u TUNLION_NONINTERACTIVE TUNLION_CONFIG_DIR="$DC" NO_COLOR=1 "$BIN" --server "$SERVER" \
  up --join-key-file "$WORK/key2" --dir "$WORK/Cdrop")
{ sleep 6; printf 'k'; sleep 1; printf '\r'; sleep 150; } | timeout 150 script -qec "$cmd" /dev/null >"$WORK/charlie-up.log" 2>&1 &
FIX_PIDS+=($!)
REQS=""
for _ in $(seq 1 90); do
  REQS=$(at "$DA" requests 2>&1)
  grep -qE "Make .* one of your devices" <<<"$REQS" && break
  sleep 1
done
echo "## alpha's requests: $(head -3 <<<"$REQS" | tr '\n' '|')"
if grep -qE "Make .* one of your devices" <<<"$REQS" && grep -qE "joined with a join key .* It shows the key [0-9a-f]{8}\." <<<"$REQS"; then
  ok "X2: another owner's device choosing One of my devices: its ask reaches alpha"
else
  tr '\r' '\n' <"$WORK/charlie-up.log" | grep -vE '^\s*$|STALL' | tail -8
  bad "X2: the ask of another owner's device did not reach alpha"
fi

# ------------------------------------------------- X3 a member cut while its link is live
say "X3 bravo is frozen while its link is live: the link closes, and its hello is dropped again"
before=$(grep -c "step=dropped reason=verify-failed" "$WORK/alpha-up.log")
kept_before=$(grep -c "a device of another owner" "$WORK/alpha-up.log")
[ -n "$(warm_entry "$DA" "$PUB_B")" ] || echo "## (bravo's link was not live before the freeze)"
fcmd=$(printf '%q ' env -u TUNLION_NONINTERACTIVE TUNLION_CONFIG_DIR="$DA" NO_COLOR=1 "$BIN" --server "$SERVER" freeze "$NAME_B")
{ sleep 4; printf 'y\r'; sleep 4; printf '%s\r' "$(cat "$WORK/phrase")"; sleep 40; } \
  | timeout 40 script -qec "$fcmd; echo EXIT=\$?" /dev/null >"$WORK/freeze.out" 2>&1
grep -q "EXIT=0" "$WORK/freeze.out" || echo "## freeze: $(tr '\r' '\n' <"$WORK/freeze.out" | grep -v -F "$(head -c 12 "$WORK/phrase")" | grep -vE '^\s*$' | tail -3 | tr '\n' ' ')"
closed=0
for _ in $(seq 1 30); do [ -z "$(warm_entry "$DA" "$PUB_B")" ] && { closed=1; break; }; sleep 1; done
# Bravo keeps trying; every new link is no longer vouched for.
after=$before
for _ in $(seq 1 60); do
  after=$(grep -c "step=dropped reason=verify-failed" "$WORK/alpha-up.log")
  [ "$after" -gt "$before" ] && break
  sleep 1
done
kept_after=$(grep -c "a device of another owner" "$WORK/alpha-up.log")
ROW3=$(row_of "$(at "$DA" devices --json 2>/dev/null)" "$PUB_B")
echo "## after the freeze: link closed=$closed, drops $before -> $after, kept lines $kept_before -> $kept_after, row: ${ROW3:-none}"
if grep -q "EXIT=0" "$WORK/freeze.out" && [ "$closed" = 1 ] && ! grep -q '"online": true' <<<"$ROW3" \
   && [ "$after" -gt "$before" ] && [ "$kept_after" = "$kept_before" ]; then
  ok "X3: a member cut while its link is live loses the link, and its next hello is dropped, as before"
else
  bad "X3: a frozen device kept its link, or was kept for the mesh again"
fi

if [ "$FAIL" -ne 0 ]; then
  echo "FAILED:${FAILED}"
  exit 1
fi
exit 0
