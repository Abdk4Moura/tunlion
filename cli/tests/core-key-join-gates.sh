#!/usr/bin/env bash
# Real join-key join through the shared Core API.
#
# The owner is the normal CLI (`tunlion init`, `setup`, `join-key create` and
# `up`). The joiner is `Core::join_with_key` in the join-key helper binary,
# from a blank config directory. This proves the library join-key driver
# end to end, not only a token parse, and that the key never shows up in the
# joiner's output.
#
# Requires a built CLI and core helper in the same target directory:
#   cargo build --release -p tunlion --bin tunlion
#   cargo build --release -p tunlion-core --bin join-key
#
# Honors: TUNLION_BIN, TUNLION_CORE_KEY_BIN, TUNLION_TEST_VENV.
# Refuses (exit 2) when either binary or the backend is unavailable.

set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
CORE_BIN="${TUNLION_CORE_KEY_BIN:-$(dirname "$BIN")/join-key}"
PORT="${TUNLION_CORE_KEY_PORT:-8191}"
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/core-key-join.XXXXXX")"
DA="$WORK/owner"
DJ="$WORK/joiner"
DX="$WORK/again"
DM="$WORK/mine"
DN="$WORK/mine2"
DK="$WORK/mine3"
DL="$WORK/mine4"
export TUNLION_NONINTERACTIVE=1
export TUNLION_SHUTDOWN_GRACE_MS=1500

source "$HERE/lib/fixture.sh"
trap fixture_cleanup EXIT

[ -x "$BIN" ] || { echo "no tunlion binary at $BIN (build: cargo build --release -p tunlion)"; exit 2; }
[ -x "$CORE_BIN" ] || {
  echo "no Core key-join helper at $CORE_BIN"
  echo "  build: cargo build --release -p tunlion-core --bin join-key"
  exit 2
}

start_backend
init_owner "$DA"
env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" setup --posture files --phrase-out "$WORK/phrase" --yes --json \
  >"$WORK/setup.log" 2>&1 || { echo "owner setup failed"; cat "$WORK/setup.log"; exit 2; }
start_acceptor "$DA"

# The key, written to a file only; never echoed by this script.
KEYJSON=$(timeout 45 env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" \
  join-key create --group ci --phrase-file - --json 2>"$WORK/keycreate.err" <"$WORK/phrase")
if ! KEYJSON="$KEYJSON" "$PYV" -c 'import json,os,sys; t=json.loads(os.environ["KEYJSON"])["token"]; assert t.startswith("tlk_"); open(sys.argv[1],"w").write(t)' "$WORK/key"; then
  echo "## join-key create failed:"; cat "$WORK/keycreate.err"
  exit 2
fi
KEYTEXT=$(cat "$WORK/key")
echo "## made a join key (not printed)"

for d in "$DJ" "$DX" "$DM" "$DN" "$DK" "$DL"; do mkdir -p "$d"; printf 'server %s\n' "$SERVER" >"$d/config"; done

# ------------------------------------------------------------------ K0 refusals
printf 'not-a-key' >"$WORK/bad"
head -c 4096 /dev/zero | tr '\0' 'x' >"$WORK/huge"
OUT0=$( { timeout 20 "$CORE_BIN" --config-dir "$DX" --key-file "$WORK/bad" --timeout 5; \
          timeout 20 "$CORE_BIN" --config-dir "$DX" --key-file "$WORK/huge" --timeout 5; } 2>&1)
if [ "$(printf '%s\n' "$OUT0" | grep -c 'that is not a join key')" = 2 ] && [ ! -e "$DX/access" ]; then
  ok "K0: a malformed or oversized key is refused before anything is sent"
else
  echo "## $OUT0"
  bad "K0: a bad key was not refused cleanly"
fi

# ---------------------------------------------------------------------- K1 join
JOINED=$(timeout 90 "$CORE_BIN" --config-dir "$DJ" --key-file "$WORK/key" --name runner --timeout 60 2>"$WORK/join.err")
rcJ=$?
echo "## join rc=$rcJ $JOINED"
if [ "$rcJ" = 0 ] && JOINED="$JOINED" "$PYV" - <<'PY'
import json, os
doc = json.loads(os.environ["JOINED"])
assert doc["name"] == "runner", doc
assert doc["ceiling"] == ["ci"], doc
assert doc["owner_consent"] is None, doc
assert len(doc["device_pub"]) == 64, doc
PY
then
  ok "K1: Core joined with the key, into its group, with no owner question"
else
  cat "$WORK/join.err"
  bad "K1: Core key join did not complete"
fi

# ------------------------------------------------------- K2 the key never shows
# The key's own text (the control proves the search finds it) in the joiner's
# stdout and stderr, the K0 runs, and every file either joiner dir holds.
KEYBODY="${KEYTEXT#tlk_}"
if [ ${#KEYBODY} -ge 20 ] && grep -qF -- "$KEYBODY" "$WORK/key" \
   && ! grep -qF -- "$KEYBODY" <<<"$JOINED$OUT0" \
   && ! grep -qF -- "$KEYBODY" "$WORK/join.err" \
   && ! grep -rqF -- "$KEYBODY" "$DJ" "$DX"; then
  ok "K2: the key appears in none of the joiner's output, logs or files"
else
  grep -rlF -- "$KEYBODY" "$DJ" "$DX" 2>/dev/null
  bad "K2: the joiner printed or stored the key"
fi

# ------------------------------------------------- K5 the owner's record of it
# In the owner's own view: the joiner counts against the key (group ci) and is
# not one of the owner's own devices.
JOIN_PUB=$(JOINED="$JOINED" "$PYV" -c 'import json, os; print(json.loads(os.environ["JOINED"])["device_pub"])' 2>/dev/null)
KEYS=""; DEVS=""
for _ in $(seq 1 20); do
  KEYS=$(timeout 20 env TUNLION_CONFIG_DIR="$DA" "$BIN" join-keys --json 2>/dev/null)
  DEVS=$(timeout 20 env TUNLION_CONFIG_DIR="$DA" "$BIN" devices --json 2>/dev/null)
  grep -q '"used": *1' <<<"$KEYS" && break
  sleep 1
done
echo "## owner keys: $KEYS"
echo "## owner devices: $DEVS"
if KEYS="$KEYS" DEVS="$DEVS" JOIN_PUB="$JOIN_PUB" "$PYV" "$HERE/core-key-join-owner-check.py"; then
  ok "K5: the owner counts the joiner against the ci key, and not as one of its own devices"
else
  bad "K5: the owner's record of the joiner is wrong"
fi

# -------------------------------------------------------- K3 the joiner's state
if [ -d "$DJ/access" ] && [ ! -f "$DJ/access/owner-device.pkcs8" ]; then
  ok "K3: the joiner holds the key's mesh and minted no owner key"
else
  find "$DJ" -maxdepth 2 -printf '%P\n' | sort
  bad "K3: the joiner's state is wrong"
fi

# ---------------------------------------------- K4 a second join is refused here
OUT4=$(timeout 30 "$CORE_BIN" --config-dir "$DJ" --key-file "$WORK/key" --timeout 5 2>&1)
if printf '%s' "$OUT4" | grep -q 'already belongs to a mesh'; then
  ok "K4: a device that holds a mesh is refused before anything is sent"
else
  echo "## $OUT4"
  bad "K4: a second join was not refused"
fi

# ------------------------------------- K6 to K9 join key, "one of my devices"
# The joiner chooses mine: it joins as a temporary member and asks. The ask
# reaches the owner by gossip once the joiner serves; the owner sees exactly
# which device; nothing approves it without a person; a decline leaves it
# temporary and the joiner sees the decline.
# A second one-use key: the first is used up by K1.
KEYJSON2=$(timeout 45 env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" \
  join-key create --group ci --phrase-file - --json 2>"$WORK/keycreate2.err" <"$WORK/phrase")
KEYJSON="$KEYJSON2" "$PYV" -c 'import json,os,sys; open(sys.argv[1],"w").write(json.loads(os.environ["KEYJSON"])["token"])' "$WORK/key2" \
  || { cat "$WORK/keycreate2.err"; bad "K6: the second key was not made"; }
JOINEDM=$(timeout 90 "$CORE_BIN" --config-dir "$DM" --key-file "$WORK/key2" --name lab --timeout 60 --mine 2>"$WORK/joinm.err")
rcM=$?
echo "## mine join rc=$rcM $JOINEDM"
MINE_FACTS=$(JOINEDM="$JOINEDM" "$PYV" - <<'PY' 2>/dev/null
import json, os
doc = json.loads(os.environ["JOINEDM"])
a = doc["approval"]
assert a["state"] == "Waiting", a
assert 10 <= a["number"] <= 99 and len(a["ask_id"]) == 64, a
assert a["device_short"] == doc["device_pub"][:8], a
assert str(a["number"]) in a["line"] and a["device_short"] in a["line"], a
print(a["ask_id"][:12], a["number"], a["device_short"], doc["device_pub"])
PY
)
read -r ASK_ID ASK_NUM ASK_DEV MINE_PUB <<<"$MINE_FACTS"
if [ "$rcM" = 0 ] && [ -n "$ASK_ID" ]; then
  ok "K6: a key join choosing mine joins as a temporary member and waits for approval, number and key shown"
else
  cat "$WORK/joinm.err"
  bad "K6: the mine join did not report a waiting ask"
fi

env TUNLION_CONFIG_DIR="$DM" "$BIN" --server "$SERVER" up --dir "$WORK/Mdrop" >"$WORK/upm.log" 2>&1 &
FIX_PIDS+=($!)
REQS=""
for _ in $(seq 1 45); do
  REQS=$(timeout 20 env TUNLION_CONFIG_DIR="$DA" "$BIN" requests 2>&1)
  grep -qF -- "$ASK_ID" <<<"$REQS" && break
  sleep 1
done
echo "## owner requests: $REQS"
if grep -qF -- "$ASK_ID  Make " <<<"$REQS" \
   && grep -qF -- "joined with a join key for ci and is temporary now. It shows the key $ASK_DEV." <<<"$REQS" \
   && grep -qF -- "shows $ASK_DEV and the number $ASK_NUM" <<<"$REQS"; then
  ok "K7: the owner sees the ask: which device (its short key), its number, and what it becomes"
else
  tail -20 "$WORK/upm.log"
  bad "K7: the ask did not reach the owner, or did not name the device"
fi

OUT8=$(timeout 30 env TUNLION_CONFIG_DIR="$DA" "$BIN" requests approve "$ASK_ID" 2>&1)
rc8=$?
REQS8=$(timeout 20 env TUNLION_CONFIG_DIR="$DA" "$BIN" requests 2>&1)
echo "## approve without a terminal rc=$rc8: $OUT8"
if [ "$rc8" != 0 ] && grep -qF "needs a person" <<<"$OUT8" && grep -qF -- "$ASK_ID  Make " <<<"$REQS8"; then
  ok "K8: no approval without a person at a terminal; nothing signed, still temporary"
else
  bad "K8: an approval without a person was not refused"
fi

# K8b: the window's path, `--json` with no terminal. The ask is listed with
# no number; a served session is refused before anything is read; one line
# `<id> <number>` on stdin is the only way in; a right number with no proof
# available here (no phone, no Touch ID on this box) signs nothing and leaves
# the ask open.
JROW=$(timeout 20 env TUNLION_CONFIG_DIR="$DA" "$BIN" requests --json 2>/dev/null)
ROWOK=$(JROW="$JROW" ASK_ID="$ASK_ID" ASK_NUM="$ASK_NUM" ASK_DEV="$ASK_DEV" "$PYV" - <<'PY' 2>&1
import json, os
doc = json.loads(os.environ["JROW"])
rows = [r for r in doc.get("join_asks", []) if r["id"] == os.environ["ASK_ID"]]
assert len(rows) == 1, doc
r = rows[0]
assert r["key"] == os.environ["ASK_DEV"], r
assert "number" not in r, r
# The number is two digits and the ask's own id (64 hex characters) and key are
# hex, so a plain substring test failed whenever the number happened to occur
# inside one of them (about 1 run in 5). The number must not appear as a figure
# of its own in what a person reads; the hex identifiers are not text.
import re
shown = json.dumps([v for k, v in r.items() if k not in ("expires_at", "id", "key")])
assert not re.search(r"(?<![0-9A-Za-z])" + re.escape(os.environ["ASK_NUM"]) + r"(?![0-9A-Za-z])", shown), r
assert r["title"].startswith("Make ") and r["title"].endswith(" one of your devices") and not re.search("[0-9a-f]{4} [0-9a-f]{4}", r["title"]), r
print("ok")
PY
)
SERVED_OUT=$(printf '%s %s\n' "$ASK_ID" "$ASK_NUM" | timeout 30 env TUNLION_CONFIG_DIR="$DA" TUNLION_REMOTE_SESSION=1 "$BIN" requests approve "$ASK_ID" --json 2>&1)
rcS=$?
SERVED_DENY=$(timeout 30 env TUNLION_CONFIG_DIR="$DA" TUNLION_REMOTE_SESSION=1 "$BIN" requests deny "$ASK_ID" 2>&1)
rcSD=$?
SERVED_TTY=$(timeout 30 env TUNLION_CONFIG_DIR="$DA" TUNLION_REMOTE_SESSION=1 "$BIN" requests approve "$ASK_ID" 2>&1)
rcST=$?
FLAG_OUT=$(timeout 30 env TUNLION_CONFIG_DIR="$DA" "$BIN" requests approve "$ASK_ID" --for 2d 2>&1)
rcF=$?
BAD_OUT=$(printf '%s\n' "$ASK_ID" | timeout 30 env TUNLION_CONFIG_DIR="$DA" "$BIN" requests approve "$ASK_ID" --json 2>&1)
rcB=$?
NOPROOF_OUT=$(printf '%s %s\n' "$ASK_ID" "$ASK_NUM" | timeout 40 env TUNLION_CONFIG_DIR="$DA" "$BIN" requests approve "$ASK_ID" --json 2>&1)
rcN=$?
REQS8B=$(timeout 20 env TUNLION_CONFIG_DIR="$DA" "$BIN" requests 2>&1)
echo "## json approve: served rc=$rcS bad-line rc=$rcB no-proof rc=$rcN: $NOPROOF_OUT"
if [ "$ROWOK" = ok ] && [ "$rcS" != 0 ] && grep -qF "served one" <<<"$SERVED_OUT" \
   && [ "$rcSD" != 0 ] && grep -qF "served one" <<<"$SERVED_DENY" \
   && [ "$rcST" != 0 ] && grep -qF "served one" <<<"$SERVED_TTY" \
   && [ "$rcF" != 0 ] && grep -qF "do not apply" <<<"$FLAG_OUT" \
   && [ "$rcB" != 0 ] && grep -qF "<id> <number>" <<<"$BAD_OUT" \
   && [ "$rcN" != 0 ] && ! grep -qF "join-approve" <<<"$NOPROOF_OUT" && grep -qF -- "$ASK_ID  Make " <<<"$REQS8B"; then
  ok "K8b: --json lists the ask with no number; a served session (approve, decline, json), a flag that does not apply, a bad line and a missing proof each sign nothing and leave it open"
else
  echo "## rows: $ROWOK $JROW"
  bad "K8b: the --json approval path signed, or hid the ask, or showed the number"
fi

OUT9=$(timeout 30 env TUNLION_CONFIG_DIR="$DA" "$BIN" requests deny "$ASK_ID" 2>&1)
rc9=$?
echo "## deny rc=$rc9: $OUT9"
JREQ=""
for _ in $(seq 1 45); do
  JREQ=$(timeout 20 env TUNLION_CONFIG_DIR="$DM" "$BIN" requests 2>&1)
  grep -qF "The owner declined" <<<"$JREQ" && break
  sleep 1
done
echo "## joiner requests: $JREQ"
OUT9B=$(timeout 30 env TUNLION_CONFIG_DIR="$DA" "$BIN" requests approve "$ASK_ID" 2>&1)
rc9b=$?
if [ "$rc9" = 0 ] && grep -qF "stays temporary" <<<"$OUT9" && grep -qF "The owner declined. This device stays temporary" <<<"$JREQ" \
   && [ "$rc9b" != 0 ] && grep -qF "declined; nothing was signed" <<<"$OUT9B"; then
  ok "K9: a decline reaches the joiner, it stays temporary, and the declined ask cannot be approved"
else
  echo "## approve after decline rc=$rc9b: $OUT9B"
  bad "K9: the decline did not close the ask everywhere"
fi

# ------------------------------------------ K10 approval makes an own device
# A third device joins with a third key, choosing mine. The owner approves at
# a real terminal (a pty): types the number the device shows, then the
# recovery phrase. The owner's devices list it as one of the owner's devices,
# and the device lists the owner's devices as its own.
owner_at_tty() {  # $1 = seconds, $2 = first answer, $3 = second answer, rest = tunlion arguments
  local secs="$1" first="$2" second="$3"; shift 3
  local cmd; cmd=$(printf '%q ' env -u TUNLION_NONINTERACTIVE TUNLION_CONFIG_DIR="$DA" NO_COLOR=1 "$BIN" --server "$SERVER" "$@")
  # Each answer once its prompt is up, ended by Enter (a carriage return).
  { sleep 4; printf '%s\r' "$first"; sleep 4; printf '%s\r' "$second"; sleep "$secs"; } | timeout "$secs" script -qec "$cmd" /dev/null
}
KEYJSON3=$(timeout 45 env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" \
  join-key create --group ci --phrase-file - --json 2>"$WORK/keycreate3.err" <"$WORK/phrase")
KEYJSON="$KEYJSON3" "$PYV" -c 'import json,os,sys; open(sys.argv[1],"w").write(json.loads(os.environ["KEYJSON"])["token"])' "$WORK/key3" \
  || { cat "$WORK/keycreate3.err"; bad "K10: the third key was not made"; }
JOINEDN=$(timeout 90 "$CORE_BIN" --config-dir "$DN" --key-file "$WORK/key3" --name lab2 --timeout 60 --mine 2>"$WORK/joinn.err")
read -r ASK_N NUM_N PUB_N <<<"$(JOINEDN="$JOINEDN" "$PYV" -c '
import json, os
d = json.loads(os.environ["JOINEDN"]); a = d["approval"]
print(a["ask_id"][:12], a["number"], d["device_pub"])' 2>/dev/null)"
env TUNLION_CONFIG_DIR="$DN" "$BIN" --server "$SERVER" --name-as lab2 up --dir "$WORK/Ndrop" >"$WORK/upn.log" 2>&1 &
FIX_PIDS+=($!)
for _ in $(seq 1 45); do
  timeout 20 env TUNLION_CONFIG_DIR="$DA" "$BIN" requests 2>&1 | grep -qF -- "$ASK_N" && break
  sleep 1
done
OUT10=$(owner_at_tty 60 "$NUM_N" "$(cat "$WORK/phrase")" requests approve "$ASK_N" 2>&1)
echo "## approve at a terminal: $(printf '%s' "$OUT10" | grep -v -F "$(head -c 12 "$WORK/phrase")" | tr '\r' ' ' | tail -4)"
own_row() {  # $1 = devices --json, $2 = key: a FLEET row (one of your devices) with that key
  DEVS="$1" PUB="$2" "$PYV" -c '
import json, os, sys
rows = json.loads(os.environ["DEVS"])["data"]["devices"]
pub = os.environ["PUB"]
sys.exit(0 if any(r.get("tier") == "FLEET" and (not pub or r.get("key") == pub) for r in rows) else 1)'
}
named_row() {  # $1 = devices --json, $2 = key, $3 = name: its row shows that name, its key name in keyName
  DEVS="$1" PUB="$2" NAME="$3" "$PYV" -c '
import json, os, re, sys
rows = [r for r in json.loads(os.environ["DEVS"])["data"]["devices"] if r.get("key") == os.environ["PUB"]]
sys.exit(0 if len(rows) == 1 and rows[0].get("name") == os.environ["NAME"] and re.fullmatch("[0-9a-f]{20}", rows[0].get("keyName") or "") and os.environ["PUB"].startswith(rows[0]["keyName"]) else 1)'
}
no_key_rows() {  # $1 = devices (human): no row is named by a 20-hex run
  ! grep -qE '^ +[0-9a-f]{20}' <<<"$1"
}
DEVS10=""; JDEVS10=""; LIST10=""
for _ in $(seq 1 45); do
  DEVS10=$(timeout 20 env TUNLION_CONFIG_DIR="$DA" "$BIN" devices --json 2>/dev/null)
  JDEVS10=$(timeout 20 env TUNLION_CONFIG_DIR="$DN" "$BIN" devices --json 2>/dev/null)
  LIST10=$(timeout 20 env TUNLION_CONFIG_DIR="$DA" "$BIN" devices 2>/dev/null)
  own_row "$DEVS10" "$PUB_N" && own_row "$JDEVS10" "" && named_row "$DEVS10" "$PUB_N" lab2 && break
  sleep 1
done
JREQ10=$(timeout 20 env TUNLION_CONFIG_DIR="$DN" "$BIN" requests 2>&1)
if grep -qF "is one of your devices now" <<<"$OUT10" && own_row "$DEVS10" "$PUB_N" && own_row "$JDEVS10" "" \
   && grep -qF "This is one of your devices now." <<<"$JREQ10" \
   && named_row "$DEVS10" "$PUB_N" lab2 && grep -qE '^ +lab2 ' <<<"$LIST10" && no_key_rows "$LIST10"; then
  ok "K10: after approval the owner lists it as one of its devices, by its own name (lab2), and it lists the owner's as its own"
else
  echo "## owner devices: $DEVS10"; echo "## owner list: $LIST10"; echo "## joiner devices: $JDEVS10"; echo "## joiner requests: $JREQ10"
  bad "K10: an approved device is not listed as one of the owner's devices on both sides"
fi

# ------------------------------- K11 enrol of a key member lists it the same
OUT11=$(owner_at_tty 60 y "$(cat "$WORK/phrase")" enrol "$JOIN_PUB" 2>&1)
DEVS11=$(timeout 20 env TUNLION_CONFIG_DIR="$DA" "$BIN" devices --json 2>/dev/null)
LIST11=$(timeout 20 env TUNLION_CONFIG_DIR="$DA" "$BIN" devices 2>/dev/null)
# It never served, so no link names it: its short key, never its key name.
SHORT11="key ${JOIN_PUB:0:4} ${JOIN_PUB:4:4}"
if grep -qF "is enrolled" <<<"$OUT11" && own_row "$DEVS11" "$JOIN_PUB" \
   && named_row "$DEVS11" "$JOIN_PUB" "$SHORT11" && grep -qF "  $SHORT11 " <<<"$LIST11" && no_key_rows "$LIST11"; then
  ok "K11: a key member enrolled with tunlion enrol is listed as one of the owner's devices, by its short key"
else
  echo "## enrol: $(printf '%s' "$OUT11" | grep -v -F "$(head -c 12 "$WORK/phrase")" | tail -3)"; echo "## owner devices: $DEVS11"; echo "## owner list: $LIST11"
  bad "K11: an enrolled key member is not listed as one of the owner's devices"
fi

# ------------------------------- K13 a Core joiner's mine ask, served by Core
# The phone's path: the Core joins with a key choosing mine, then its own
# engine serves (Core::start, as the app's availability service does), not a
# CLI daemon. Its ask reaches the owner, and the owner holds a live link to it.
KEYJSON4=$(timeout 45 env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" \
  join-key create --group ci --phrase-file - --json 2>"$WORK/keycreate4.err" <"$WORK/phrase")
KEYJSON="$KEYJSON4" "$PYV" -c 'import json,os,sys; open(sys.argv[1],"w").write(json.loads(os.environ["KEYJSON"])["token"])' "$WORK/key4" \
  || { cat "$WORK/keycreate4.err"; bad "K13: the fourth key was not made"; }
timeout 200 "$CORE_BIN" --config-dir "$DK" --key-file "$WORK/key4" --name phone --timeout 60 --mine --serve 120 \
  >"$WORK/joink.out" 2>"$WORK/joink.err" &
FIX_PIDS+=($!)
for _ in $(seq 1 90); do grep -q '"serving"' "$WORK/joink.out" 2>/dev/null && break; sleep 1; done
read -r ASK_K PUB_K <<<"$(head -1 "$WORK/joink.out" | "$PYV" -c '
import json, sys
d = json.loads(sys.stdin.read()); print(d["approval"]["ask_id"][:12], d["device_pub"])' 2>/dev/null)"
REQS13=""; DEVS13=""
for _ in $(seq 1 60); do
  REQS13=$(timeout 20 env TUNLION_CONFIG_DIR="$DA" "$BIN" requests 2>&1)
  DEVS13=$(timeout 20 env TUNLION_CONFIG_DIR="$DA" "$BIN" devices --json 2>/dev/null)
  grep -qF -- "${ASK_K:-none}  Make " <<<"$REQS13" && DEVS="$DEVS13" PUB="${PUB_K:-}" "$PYV" -c '
import json, os, sys
rows = json.loads(os.environ["DEVS"])["data"]["devices"]
sys.exit(0 if any(r.get("key") == os.environ["PUB"] and r.get("online") is True for r in rows) else 1)' && break
  sleep 1
done
if [ -n "${ASK_K:-}" ] && grep -qF -- "$ASK_K  Make " <<<"$REQS13" && DEVS="$DEVS13" PUB="$PUB_K" "$PYV" -c '
import json, os, sys
rows = json.loads(os.environ["DEVS"])["data"]["devices"]
sys.exit(0 if any(r.get("key") == os.environ["PUB"] and r.get("online") is True for r in rows) else 1)'; then
  ok "K13: a Core joiner's mine ask, served by the Core engine, reaches the owner, and the owner sees it online"
else
  echo "## core joiner: $(head -c 400 "$WORK/joink.out") $(tail -3 "$WORK/joink.err" | tr '\n' ' ')"
  echo "## owner requests: $REQS13"; echo "## owner devices: $DEVS13"
  bad "K13: a Core joiner's mine ask did not reach the owner"
fi

# ------------------------ K14 the same, with the engine started only later
# The app's order: the Core joins choosing mine and the call ends; only later
# does the availability service start the engine. The ask still reaches the
# owner then.
KEYJSON5=$(timeout 45 env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" \
  join-key create --group ci --phrase-file - --json 2>"$WORK/keycreate5.err" <"$WORK/phrase")
KEYJSON="$KEYJSON5" "$PYV" -c 'import json,os,sys; open(sys.argv[1],"w").write(json.loads(os.environ["KEYJSON"])["token"])' "$WORK/key5" \
  || { cat "$WORK/keycreate5.err"; bad "K14: the fifth key was not made"; }
JOINEDL=$(timeout 90 "$CORE_BIN" --config-dir "$DL" --key-file "$WORK/key5" --name phone2 --timeout 60 --mine 2>"$WORK/joinl.err")
read -r ASK_L PUB_L <<<"$(JOINEDL="$JOINEDL" "$PYV" -c '
import json, os
d = json.loads(os.environ["JOINEDL"]); print(d["approval"]["ask_id"][:12], d["device_pub"])' 2>/dev/null)"
REQS14_EARLY=$(timeout 20 env TUNLION_CONFIG_DIR="$DA" "$BIN" requests 2>&1)
sleep 10
timeout 200 "$CORE_BIN" --config-dir "$DL" --serve 120 >"$WORK/serve-l.out" 2>"$WORK/serve-l.err" &
FIX_PIDS+=($!)
REQS14=""
for _ in $(seq 1 60); do
  REQS14=$(timeout 20 env TUNLION_CONFIG_DIR="$DA" "$BIN" requests 2>&1)
  grep -qF -- "${ASK_L:-none}  Make" <<<"$REQS14" && break
  sleep 1
done
if [ -n "${ASK_L:-}" ] && ! grep -qF -- "$ASK_L" <<<"$REQS14_EARLY" && grep -qF -- "$ASK_L  Make" <<<"$REQS14"; then
  ok "K14: a Core that joined choosing mine and starts its engine only later still gets its ask to the owner"
else
  echo "## core joiner: $JOINEDL $(tail -3 "$WORK/joinl.err" "$WORK/serve-l.err" | tr '\n' ' ')"
  echo "## owner requests: $REQS14"
  bad "K14: the ask of a Core whose engine started later did not reach the owner"
fi

# ------------------------- K15 the owner shows a key member by its own name
# A CLI joiner named runner (`tunlion --name-as runner up --join-key-file`): the
# owner's `devices` shows it as runner in the KEY-JOINED block, never its key
# name, and `devices --json` names it runner with its key name in `keyName`.
DR="$WORK/runner"; mkdir -p "$DR"; printf 'server %s\n' "$SERVER" >"$DR/config"
KEYJSON6=$(timeout 45 env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" \
  join-key create --group ci --phrase-file - --json 2>"$WORK/keycreate6.err" <"$WORK/phrase")
KEYJSON="$KEYJSON6" "$PYV" -c 'import json,os,sys; open(sys.argv[1],"w").write(json.loads(os.environ["KEYJSON"])["token"])' "$WORK/key6" \
  || { cat "$WORK/keycreate6.err"; bad "K15: the sixth key was not made"; }
env TUNLION_CONFIG_DIR="$DR" "$BIN" --server "$SERVER" --name-as runner up --join-key-file "$WORK/key6" --dir "$WORK/Rdrop" \
  >"$WORK/upr.log" 2>&1 &
FIX_PIDS+=($!)
LIST15=""; DEVS15=""
for _ in $(seq 1 60); do
  LIST15=$(timeout 20 env TUNLION_CONFIG_DIR="$DA" "$BIN" devices 2>&1)
  DEVS15=$(timeout 20 env TUNLION_CONFIG_DIR="$DA" "$BIN" devices --json 2>/dev/null)
  grep -qE '^ +runner +online' <<<"$LIST15" && break
  sleep 1
done
echo "## owner devices: $(sed -n '/KEY-JOINED/,$p' <<<"$LIST15")"
if grep -qE '^ +runner +online' <<<"$LIST15" && ! sed -n '/KEY-JOINED/,$p' <<<"$LIST15" | grep -qE '^ +[0-9a-f]{20}' && DEVS="$DEVS15" "$PYV" -c '
import json, os, re, sys
rows = [r for r in json.loads(os.environ["DEVS"])["data"]["devices"] if r.get("tier") == "KEY" and r.get("name") == "runner"]
sys.exit(0 if len(rows) == 1 and re.fullmatch("[0-9a-f]{20}", rows[0]["keyName"]) and rows[0]["key"].startswith(rows[0]["keyName"]) else 1)'; then
  ok "K15: the owner shows a key member by the name it chose (runner), its key name kept in keyName"
else
  tail -5 "$WORK/upr.log"; echo "## owner devices --json: $DEVS15"
  bad "K15: the owner does not show the key member by its own name"
fi

if [ "$FAIL" -ne 0 ]; then
  echo "FAILED:${FAILED}"
  exit 1
fi
exit 0
