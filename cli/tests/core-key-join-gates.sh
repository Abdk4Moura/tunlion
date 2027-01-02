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
cp "$DA.rec.txt" "$WORK/phrase"   # the phrase `init_owner`'s setup wrote outside the config dir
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

for d in "$DJ" "$DX"; do mkdir -p "$d"; printf 'server %s\n' "$SERVER" >"$d/config"; done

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
assert doc["joining_line"] is None, doc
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
if grep -q 'already belongs to a mesh' <<<"$OUT4"; then
  ok "K4: a device that holds a mesh is refused before anything is sent"
else
  echo "## $OUT4"
  bad "K4: a second join was not refused"
fi

# ------------------------------- helpers and K10 an owned key makes an own device
owner_at_tty() {  # $1 = seconds, $2 = first answer, $3 = second answer, rest = tunlion arguments
  local secs="$1" first="$2" second="$3"; shift 3
  local cmd; cmd=$(printf '%q ' env -u TUNLION_NONINTERACTIVE TUNLION_CONFIG_DIR="$DA" NO_COLOR=1 "$BIN" --server "$SERVER" "$@")
  # Each answer once its prompt is up, ended by Enter (a carriage return).
  { sleep 4; printf '%s\r' "$first"; sleep 4; printf '%s\r' "$second"; sleep "$secs"; } | timeout "$secs" script -qec "$cmd" /dev/null
}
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
# An owned key (`join-key create --own-devices --name owned1`) admits ONE device
# as one of the owner's devices under the signed name, with no owner prompt:
# no ask is filed, no number is typed.
DO="$WORK/owned"; mkdir -p "$DO"; printf 'server %s\n' "$SERVER" >"$DO/config"
KEYJSON10=$(timeout 45 env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" \
  join-key create --own-devices --name owned1 --phrase-file - --json 2>"$WORK/keycreate10.err" <"$WORK/phrase")
KEYJSON="$KEYJSON10" "$PYV" -c 'import json,os,sys; open(sys.argv[1],"w").write(json.loads(os.environ["KEYJSON"])["token"])' "$WORK/key10" \
  || { cat "$WORK/keycreate10.err"; bad "K10: the owned key was not made"; }
JOINEDO=$(timeout 90 "$CORE_BIN" --config-dir "$DO" --key-file "$WORK/key10" --name ignored --timeout 60 2>"$WORK/joino.err")
PUB_O=$(JOINEDO="$JOINEDO" "$PYV" -c 'import json,os; print(json.loads(os.environ["JOINEDO"])["device_pub"])' 2>/dev/null)
env TUNLION_CONFIG_DIR="$DO" "$BIN" --server "$SERVER" up --dir "$WORK/Odrop" >"$WORK/upo.log" 2>&1 &
FIX_PIDS+=($!)
# The link event: DA holds a direct link to the owned device, then reads once.
env TUNLION_CONFIG_DIR="$DA" "$BIN" reach "$(printf '%s' "$PUB_O" | cut -c1-20)" --until-direct --timeout 60 >/dev/null 2>&1
DEVS10=$(timeout 20 env TUNLION_CONFIG_DIR="$DA" "$BIN" devices --json 2>/dev/null)
LIST10=$(timeout 20 env TUNLION_CONFIG_DIR="$DA" "$BIN" devices 2>/dev/null)
REQ10=$(timeout 20 env TUNLION_CONFIG_DIR="$DA" "$BIN" requests 2>&1)
if [ -n "$PUB_O" ] && own_row "$DEVS10" "$PUB_O" && named_row "$DEVS10" "$PUB_O" owned1 \
   && grep -qE '^ +owned1 ' <<<"$LIST10" && no_key_rows "$LIST10" && ! grep -qiE 'wants to be one of|asking to be one of' <<<"$REQ10"; then
  ok "K10: an owned key makes one own device under its signed name (owned1), with no ask to answer"
else
  echo "## owner devices: $DEVS10"; echo "## owner list: $LIST10"; echo "## requests: $REQ10"; tail -3 "$WORK/upo.log"
  bad "K10: a device that joined with an owned key is not one of the owner's devices under its signed name"
fi

# ------------- K11 a key member becomes the owner's own device by the pair ceremony
# There is no verb that promotes a member in place and `add <name>` is no way to
# do it (K16): `add --for device` here, `join <code>` on the member. The
# member's own consent is part of it: it runs `join` and answers.
mkfifo "$WORK/k11in" "$WORK/k11jin"
exec 7<>"$WORK/k11in" 8<>"$WORK/k11jin"
OWN11=$(printf '%q ' env -u TUNLION_NONINTERACTIVE TUNLION_CONFIG_DIR="$DA" NO_COLOR=1 "$BIN" --server "$SERVER" add --for device --via code)
script -qec "$OWN11" /dev/null <&7 >"$WORK/k11owner.log" 2>&1 &
FIX_PIDS+=($!)
waitfor() {  # $1 = file, $2 = regex, $3 = seconds
  grep -qE "$2" < <(timeout "$3" tail -n +1 -F "$1" 2>/dev/null)
}
CODE11=""
if waitfor "$WORK/k11owner.log" "press Enter for a generated pair" 30; then
  printf '\r' >&7
  waitfor "$WORK/k11owner.log" "tunlion.net/j#[a-z0-9-]+" 30 \
    && CODE11=$(grep -oE "tunlion.net/j#[a-z0-9-]+" "$WORK/k11owner.log" | head -1 | sed 's/.*#//')
fi
if [ -n "$CODE11" ]; then
  JOIN11=$(printf '%q ' env -u TUNLION_NONINTERACTIVE TUNLION_CONFIG_DIR="$DJ" NO_COLOR=1 "$BIN" --server "$SERVER" join "$CODE11")
  script -qec "$JOIN11" /dev/null <&8 >"$WORK/k11join.log" 2>&1 &
  FIX_PIDS+=($!)
  waitfor "$WORK/k11owner.log" "Add it\\? \\[y/N\\]" 60 && printf 'y\r' >&7
  waitfor "$WORK/k11join.log" "reachable when this window is closed" 60 && printf 'n\r' >&8
  waitfor "$WORK/k11owner.log" "is one of your devices" 60
fi
exec 7>&- 8>&-
DEVS11=$(timeout 20 env TUNLION_CONFIG_DIR="$DA" "$BIN" devices --json 2>/dev/null)
LIST11=$(timeout 20 env TUNLION_CONFIG_DIR="$DA" "$BIN" devices 2>/dev/null)
if [ -n "$CODE11" ] && own_row "$DEVS11" "$JOIN_PUB" && no_key_rows "$LIST11"; then
  ok "K11: a key member becomes the owner's own device by the pair ceremony"
else
  echo "## owner: $(tail -5 "$WORK/k11owner.log")"; echo "## joiner: $(tail -5 "$WORK/k11join.log" 2>/dev/null)"
  echo "## owner devices: $DEVS11"; echo "## owner list: $LIST11"
  bad "K11: the key member did not become the owner's own device by the pair ceremony"
fi

# ------------------------- K15 the owner shows a key member by its own name
# A CLI joiner named runner (`tunlion --name-as runner up --join-key-file`): the
# owner's `devices` shows it as runner in the TEMPORARY MEMBERS block, never its key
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
echo "## owner devices: $(sed -n '/TEMPORARY MEMBERS/,$p' <<<"$LIST15")"
if grep -qE '^ +runner +online' <<<"$LIST15" && ! grep -qE '^ +[0-9a-f]{20}' <<<"$(sed -n '/TEMPORARY MEMBERS/,$p' <<<"$LIST15")" && DEVS="$DEVS15" "$PYV" -c '
import json, os, re, sys
rows = [r for r in json.loads(os.environ["DEVS"])["data"]["devices"] if r.get("tier") == "KEY" and r.get("name") == "runner"]
sys.exit(0 if len(rows) == 1 and re.fullmatch("[0-9a-f]{20}", rows[0]["keyName"]) and rows[0]["key"].startswith(rows[0]["keyName"]) else 1)'; then
  ok "K15: the owner shows a key member by the name it chose (runner), its key name kept in keyName"
else
  tail -5 "$WORK/upr.log"; echo "## owner devices --json: $DEVS15"
  bad "K15: the owner does not show the key member by its own name"
fi

# ---------------- K16 a name a member already goes by is not given to an invitation
# runner is in the mesh as a temporary member (K15). `add --for device --name
# runner` would make a second device of that name: refused, with the way to make
# the member the owner's own device.
REFUSE16=$(timeout 30 env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" add --for device --name runner 2>&1 </dev/null); rc16=$?
if [ "$rc16" = 2 ] && grep -qF "runner is already in your mesh as a temporary member" <<<"$REFUSE16" \
   && grep -qF "tunlion join <code>" <<<"$REFUSE16"; then
  ok "K16: a name a group-key member already goes by is refused for a new invitation, with the way forward"
else
  echo "## refusal rc=$rc16: $REFUSE16"
  bad "K16: a second device was invited under a member's name"
fi

if [ "$FAIL" -ne 0 ]; then
  echo "FAILED:${FAILED}"
  exit 1
fi
exit 0
