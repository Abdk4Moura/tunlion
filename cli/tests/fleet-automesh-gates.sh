#!/usr/bin/env bash
# Fleet auto-mesh, live: devices enrolled in ONE owner's mesh connect to each
# other with no pairing between them. Standalone, hermetic, fixture port 8125.
#
#   TUNLION_BIN=/path/to/tunlion ./fleet-automesh-gates.sh
#   CHARLIE_BIN=/path/to/previous/tunlion ...   mixed: charlie runs the previous build
#
# Topology, every node with its OWN HOME, config dir and receive dir (a shared
# inbox cannot say WHICH node accepted a file, and once produced a false
# authorization finding):
#
#   alpha    owner (`tunlion setup`)
#   bravo    alpha's device (`add --for device` / `join <code>`, lib/ceremony.sh)
#   charlie  alpha's device, the same ceremony
#   echo     alpha's device, the same ceremony, the sibling NOT frozen in V:
#            the positive control on a live sibling link
#   dave     not a member: paired with bravo by an ordinary code
#
# One mesh per owner: every device of alpha's is a member by the store's
# signed Enrol, holds the mesh's store, and has no store of its own to grant
# from. Every grant and the freeze are the owner's, signed at alpha with owner
# proof, and reach the siblings through the store. bravo and charlie never
# exchange a code, an invitation or a secret.
#
# The mesh's posture (setup's grant: files from everyone on all devices) is
# narrowed to files from everyone on charlie and on alpha, so a transfer to
# bravo needs a grant that names its sender: T asks who decides.
#
# Gates:
#   E   enrolment: the owner's store enrols bravo and charlie (lib/fixture.sh)
#   M   mesh: bravo and charlie meet on the fleet channel, admitted as the
#       owner's devices; neither holds a pair secret for the other
#   R   reach: `reach` works between the siblings, both directions
#   S   shell: refused without a grant on the target, works with one (the
#       owner's grant on the target, with owner proof)
#   T   transfer is the receiver's engine decision, to the named device only:
#       bravo->charlie lands by charlie's posture (files from every member)
#       with no grant naming bravo; charlie->bravo is refused while no grant
#       gives charlie files on bravo, though the two are siblings in one mesh,
#       and the live link stays a sibling link; a files grant on charlie lets
#       bravo send; a grant stays one-directional
#   V   the owner's freeze of charlie cuts charlie off at bravo (link closed,
#       exec refused, no file from charlie lands, even with a files grant at
#       bravo) while bravo<->alpha and the unfrozen sibling echo->bravo keep
#       working on live links. The freeze reaches bravo through the mesh store.
#   U   not a member: dave gets nothing new (no fleet secret, no siblings, the
#       siblings unknown to it), and a code pairing is not authority beyond
#       what the pairing grants
#
# Mixed mode (CHARLIE_BIN set): charlie runs the previous build, the one the
# fleet runs now (proofs/rulebook/PREVIOUS_BUILD, one source: the gate refuses
# a CHARLIE_BIN built from any other commit). Its OWN policy decisions are the
# previous build's, so R3 (charlie's own reach) is made only against the new
# binary; everything bravo decides is asserted in full, and charlie's daemon
# must still be alive and unconfused at the end.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
CBIN="${CHARLIE_BIN:-$BIN}"
MIXED=0; [ "$CBIN" != "$BIN" ] && MIXED=1
if [ "$MIXED" = 1 ]; then
  # The previous build is the one PREVIOUS_BUILD records, checked the way the
  # rule book checks --previous-tunlion (proofs/rulebook/previous.py).
  why=$(python3 -I -c '
import importlib.util, sys
spec = importlib.util.spec_from_file_location("previous", sys.argv[1])
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
print(m.check_binary(sys.argv[2]) or "")' "$(dirname "$CLI_DIR")/proofs/rulebook/previous.py" "$CBIN" 2>&1)
  if [ -n "$why" ]; then echo "REFUSED: CHARLIE_BIN is not the recorded previous build: $why"; exit 2; fi
fi
PORT=${PORT:-8125}
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-automesh.XXXXXX")"
DA="$WORK/alpha"

source "$HERE/lib/fixture.sh"
trap fixture_cleanup EXIT
KNOWN_RED_ALLOW=()

for n in alpha bravo charlie dave echo; do mkdir -p "$WORK/home-$n" "$WORK/$n-drop"; done
# The fixture's own calls (init/add/join for the owner side) run as alpha.
export HOME="$WORK/home-alpha"

as_node() { # as_node NAME -- run tunlion as that node, with its own HOME and config
  local n="$1"; shift
  local b="$BIN"; [ "$n" = charlie ] && b="$CBIN"
  env HOME="$WORK/home-$n" TUNLION_CONFIG_DIR="$WORK/$n" "$b" --server "$SERVER" "$@"
}
up_node() {
  local n="$1" b="$BIN"; [ "$n" = charlie ] && b="$CBIN"
  env HOME="$WORK/home-$n" TUNLION_CONFIG_DIR="$WORK/$n" TUNLION_L2=1 TUNLION_LOG=debug \
    "$b" --server "$SERVER" up --dir "$WORK/$n-drop" >"$WORK/up-$n.log" 2>&1 &
  FIX_PIDS+=($!)
  eval "PID_$n=$!"
}
wait_log() { # wait_log FILE REGEX SECS
  local i
  for i in $(seq 1 $(( $3 * 2 ))); do grep -qE "$2" "$1" 2>/dev/null && return 0; sleep 0.5; done
  return 1
}
landed() { [ -f "$WORK/$1-drop/$2" ]; }
nowhere() { # the file landed in no node's receive dir at all
  local n
  for n in alpha bravo charlie dave echo; do landed "$n" "$1" && return 1; done
  [ ! -f "$WORK/Adrop/$1" ]
}

echo "bin=$BIN ($(sha256sum "$BIN" | cut -c1-16)) charlie=$CBIN ($(sha256sum "$CBIN" | cut -c1-16)) mixed=$MIXED"
"$BIN" --version; "$CBIN" --version

start_backend
init_owner "$DA"
# The owner daemon serves alpha's own drop as $WORK/Adrop (fixture).
start_acceptor "$DA"
enroll_delegate bravo
# echo: a second sibling, never frozen. Setup only (no gate of its own, so the
# gate count is unchanged); it is V's positive control on a live sibling link.
enroll_delegate echo
# charlie joins with ITS binary (the previous build in mixed mode).
CEREMONY_JOIN_BIN="$CBIN" enroll_delegate charlie

say "E: enrolment"
assert_enrolled "$DA" "$WORK/bravo" bravo
assert_enrolled "$DA" "$WORK/charlie" charlie

# dave: an ordinary code pairing with bravo. No init, no certificate.
CODE_WORD=quiet-harbor
timeout 90 env HOME="$WORK/home-bravo" TUNLION_CONFIG_DIR="$WORK/bravo" "$BIN" --server "$SERVER" add --name dave --word "$CODE_WORD" </dev/null >"$WORK/dave-add.log" 2>&1 &
PADD=$!
code=""
for _ in $(seq 1 60); do code=$(grep -oiE "$CODE_WORD-[0-9]{3,5}" "$WORK/dave-add.log" | head -1); [ -n "$code" ] && break; sleep 0.3; done
[ -n "$code" ] || fixture_die "setup: no pairing code for dave: $(tail -3 "$WORK/dave-add.log")"
mkdir -p "$WORK/dave"
timeout 90 env HOME="$WORK/home-dave" TUNLION_CONFIG_DIR="$WORK/dave" "$BIN" --server "$SERVER" join "$code" --name bravo </dev/null >"$WORK/dave-join.log" 2>&1 || { cat "$WORK/dave-join.log" "$WORK/dave-add.log"; fixture_die "setup: dave join failed"; }
wait $PADD || fixture_die "setup: bravo add --name dave failed: $(tail -3 "$WORK/dave-add.log")"

# The mesh's posture, narrowed: files from everyone on charlie (T1) and on
# alpha (V5's owner control), and on no other device, so bravo admits a file
# only on a grant (T2, V3, V5) or its own code pairing (U5). The owner's
# objects reach every member over the links its daemon holds.
POSTURE=$(env TUNLION_CONFIG_DIR="$DA" "$BIN" grants --json 2>/dev/null | python3 -c "
import json,sys
g=[x['name'] for x in json.load(sys.stdin).get('grants',[]) if x.get('summary','').startswith('from everyone may send files on all devices')]
print(g[0] if len(g)==1 else '')")
[ -n "$POSTURE" ] || fixture_die "setup: no single mesh-wide files grant to narrow: $(env TUNLION_CONFIG_DIR="$DA" "$BIN" grants 2>&1 | head -5)"
{ access_owner_cmd env TUNLION_CONFIG_DIR="$DA" "$BIN" revoke "$POSTURE" --json \
    && access_owner_cmd env TUNLION_CONFIG_DIR="$DA" "$BIN" grant everyone files --on "$(access_key "$WORK/charlie")" --json \
    && access_owner_cmd env TUNLION_CONFIG_DIR="$DA" "$BIN" grant everyone files --on "$(access_key "$DA")" --json \
    && access_confirm "$DA"; } >"$WORK/posture.log" 2>&1 \
  || fixture_die "setup: narrowing the posture failed: $(tail -3 "$WORK/posture.log" | tr '\n' ' ')"
env TUNLION_CONFIG_DIR="$DA" "$BIN" grants 2>&1 | sed 's/^/  posture| /'
for n in bravo charlie dave echo; do up_node "$n"; done
# Every grant the owner holds, at each sibling, before anything asks for one.
for n in bravo charlie echo; do
  access_store_reached "$DA" "$WORK/$n" 60 "$WORK/up-$n.log" || fixture_die "setup: $ACCESS_REACHED_WHY"
done

say "M: siblings meet as the owner's devices, unpaired"
if wait_log "$WORK/up-bravo.log" "fleet device 'charlie' joined the mesh" 60; then
  ok "gateM1: bravo admitted charlie over the fleet channel"
else bad "gateM1: bravo never admitted charlie"; grep -iE "fleet|roster" "$WORK/up-bravo.log" | tail -20; fi
if wait_log "$WORK/up-charlie.log" "fleet device 'bravo' joined the mesh" 30; then
  ok "gateM2: charlie admitted bravo over the fleet channel"
else bad "gateM2: charlie never admitted bravo"; grep -iE "fleet|roster" "$WORK/up-charlie.log" | tail -20; fi
if python3 - "$WORK/bravo/devices.json" charlie "$WORK/charlie/devices.json" bravo <<'PY'
import json,sys,time
# The index write runs off the daemon loop (StoreLane, #796): the admission
# line can print before devices.json has the record. Wait for the record to
# appear, then check it as before.
for path, name in ((sys.argv[1], sys.argv[2]), (sys.argv[3], sys.argv[4])):
    deadline = time.time() + 15
    while True:
        recs = [d for d in json.load(open(path)) if d.get("label", d.get("name")) == name]
        if recs or time.time() >= deadline:
            break
        time.sleep(0.25)
    assert recs, f"{name} not indexed in {path}"
    assert all(not d.get("secret") for d in recs), f"{name} carries a pair secret in {path}"
PY
then ok "gateM3: each sibling is indexed with NO pair secret (never paired)"
else bad "gateM3: a sibling record is missing or carries a pair secret"; fi

# link_life NODE PEER: what NODE's daemon log says of its links to PEER (by
# name or key): every open, close, verdict, re-dial and drop, so a failed
# reach names which end dropped the link and by which rule.
link_life() {
  local key; key=$(access_key "$WORK/$2" 2>/dev/null | cut -c1-20)
  echo "-- $1's links to $2 (key $key) --"
  grep -aE "link (opened|closed)|link verdict|warm-hold|drop_link|retir|duplicate|superseded|DIRECT-ADOPT" "$WORK/up-$1.log" 2>/dev/null \
    | grep -aE "\"$2\"|$key" | tail -40 | sed "s/^/   $1| /"
}
say "R: reach between siblings"
fs_cli 45 as_node bravo reach charlie --json; rc=$(fs_rc)
if [ "$rc" = 0 ] && grep -qE '"ok": ?true' <<<"$(fs_out)"; then ok "gateR1: bravo reaches charlie (rc=0, ok:true)"
else bad "gateR1: bravo reach charlie rc=$rc: $(fs_out | tail -5)"; link_life bravo charlie; link_life charlie bravo; fi
fs_cli 45 as_node bravo reach charlie; rc=$(fs_rc)
if [ "$rc" = 0 ] && ! grep -q "not in this release" <<<"$(fs_out)"; then ok "gateR2: human reach works and no longer says 'not in this release'"
else bad "gateR2: bravo reach charlie (human) rc=$rc: $(fs_out | tail -4)"; fi
if [ "$MIXED" = 0 ]; then
  fs_cli 45 as_node charlie reach bravo --json; rc=$(fs_rc)
  if [ "$rc" = 0 ] && grep -qE '"ok": ?true' <<<"$(fs_out)"; then ok "gateR3: charlie reaches bravo (rc=0, ok:true)"
  else bad "gateR3: charlie reach bravo rc=$rc: $(fs_out | tail -5)"; link_life charlie bravo; link_life bravo charlie; fi
fi

say "T: transfer is the receiving engine's decision (checked BEFORE any grant names bravo)"
# Design section 17: transfer is a files grant the RECEIVER's engine reads
# from the mesh store. charlie's posture is files from every member; no grant
# gives charlie files on bravo.
echo "t1-$$" > "$WORK/t1.txt"
fs_cli 90 as_node bravo send "$WORK/t1.txt" --to charlie; rc=$(fs_rc)
sleep 2
if [ "$rc" = 0 ] && landed charlie t1.txt && ! landed alpha t1.txt && ! landed bravo t1.txt && ! landed dave t1.txt && [ ! -f "$WORK/Adrop/t1.txt" ]; then
  ok "gateT1: bravo->charlie, no grant naming bravo, landed at charlie ONLY (charlie's posture)"
else bad "gateT1: bravo->charlie rc=$rc, landed: $(ls "$WORK"/*-drop "$WORK/Adrop" | tr '\n' ' ')"; fi
LT2=$(( $(wc -l < "$WORK/up-bravo.log") + 1 ))
echo "t1r-$$" > "$WORK/t1r.txt"
fs_cli 90 as_node charlie send "$WORK/t1r.txt" --to bravo; rc=$(fs_rc)
sleep 2
# The receiver decides, so this holds whichever binary charlie runs.
if [ "$rc" != 0 ] && nowhere t1r.txt; then
  ok "gateT2: charlie->bravo refused (rc=$rc), landed nowhere: no grant gives charlie files on bravo"
else bad "gateT2: charlie->bravo rc=$rc, landed: $(ls "$WORK"/*-drop | tr '\n' ' ')"; fi
# The refusal names the principal the live link was admitted as (bravo's
# verdict line): a sibling link, refused by bravo's engine for the missing
# grant, and still a sibling link.
if grep -qE "transfer-gate: from=charlie allowed=false .*principal=FleetSibling sibling=true" <<<"$(tail -n +"$LT2" "$WORK/up-bravo.log")"; then
  ok "gateT2b: bravo's engine refused charlie's files, and the live link is still a sibling link"
else bad "gateT2b: no engine refusal of charlie's offer at bravo on a sibling link"
  tail -n +"$LT2" "$WORK/up-bravo.log" | grep -E "transfer-gate|charlie" | tail -4; fi
say "S: shell is the target's own grant decision"
fs_cli 60 as_node bravo exec charlie -- echo EXEC-MARK-PRE; rc=$(fs_rc)
# Refused: exit 4, the command never ran, the refusal names the command that
# asks, and nothing was asked on charlie's side (a refusal files no request).
S1_PENDING=$(python3 -c "
import json,sys
try: r=json.load(open(sys.argv[1]))
except Exception: r=[]
print(sum(1 for x in r if x.get('peer')=='bravo' and x.get('status')=='pending'))" "$WORK/charlie/requests.json")
if [ "$rc" = 4 ] && ! grep -q EXEC-MARK-PRE <<<"$(fs_out)" && grep -q -- "--request" <<<"$(fs_out)" && [ "$S1_PENDING" = 0 ]; then
  ok "gateS1: ungranted exec refused (rc=$rc), named --request, filed no request"
else bad "gateS1: ungranted exec was not refused cleanly (rc=$rc, pending=$S1_PENDING): $(fs_out | tail -3)"; fi
{ access_grant "$DA" "$WORK/bravo" "$WORK/charlie" shell files && access_store_reached "$DA" "$WORK/charlie" 60 "$WORK/up-charlie.log"; } >"$WORK/grant-S.log" 2>&1 \
  || bad "gateS-setup: the owner's grant of shell and files to bravo on charlie did not reach charlie: $(tail -3 "$WORK/grant-S.log" | tr '\n' ' ')"
fs_cli 60 as_node bravo exec charlie -- echo EXEC-MARK-OK; rc=$(fs_rc)
if [ "$rc" = 0 ] && grep -q EXEC-MARK-OK <<<"$(fs_out)"; then ok "gateS2: exec works once charlie granted shell"
else bad "gateS2: granted exec rc=$rc: $(fs_out | tail -3)"; fi
echo "t2-$$" > "$WORK/t2.txt"
LT3b=$(( $(wc -l < "$WORK/up-bravo.log") + 1 )); LT3c=$(( $(wc -l < "$WORK/up-charlie.log") + 1 ))
fs_cli 90 as_node bravo send "$WORK/t2.txt" --to charlie; rc=$(fs_rc)
sleep 2
if [ "$rc" = 0 ] && landed charlie t2.txt && ! landed alpha t2.txt && ! landed bravo t2.txt && ! landed dave t2.txt && ! landed echo t2.txt && [ ! -f "$WORK/Adrop/t2.txt" ] \
   && [ "$(cat "$WORK/charlie-drop/t2.txt")" = "t2-$$" ]; then
  ok "gateT3: granted bravo->charlie landed at charlie ONLY, content intact"
else bad "gateT3: granted send rc=$rc: $(fs_out | tail -3); drops: $(ls "$WORK"/*-drop "$WORK/Adrop" | tr '\n' ' ')"
  # Evidence only (the verdict above stands): what each daemon did for this
  # send, and the sender's own debug trail, which the one-line summary hides.
  echo "## evidence: daemons during the gateT3 send"
  tail -n +"$LT3b" "$WORK/up-bravo.log" | grep -E "rendezvous|signaling|refus|drop_link|died|closed|transfer-gate|charlie" | tail -12 | sed 's/^/  bravo: /'
  tail -n +"$LT3c" "$WORK/up-charlie.log" | grep -E "rendezvous|signaling|refus|drop_link|died|closed|transfer-gate|bravo" | tail -12 | sed 's/^/  charlie: /'
  echo "t2d-$$" > "$WORK/t2d.txt"
  env HOME="$WORK/home-bravo" TUNLION_CONFIG_DIR="$WORK/bravo" TUNLION_LOG=debug timeout 60 "$BIN" --server "$SERVER" send "$WORK/t2d.txt" --to charlie </dev/null 2>&1 | tail -15 | sed 's/^/  debug-send: /'
fi
# charlie's shell grant to bravo says nothing about bravo's shell.
fs_cli 60 as_node charlie exec bravo -- echo EXEC-MARK-REV; rc=$(fs_rc)
if [ "$rc" != 0 ] && ! grep -q EXEC-MARK-REV <<<"$(fs_out)"; then ok "gateT4: charlie->bravo exec still refused: a grant is one-directional"
else bad "gateT4: charlie->bravo exec rc=$rc after charlie granted bravo"; fi

say "U: a pairing that is not a member gets nothing new"
if [ ! -e "$WORK/dave/fleet.rv" ]; then ok "gateU1: dave holds no fleet rendezvous secret"
else bad "gateU1: dave holds a fleet secret"; fi
if ! grep -q "joined the mesh" "$WORK/up-dave.log"; then ok "gateU2: dave admitted no fleet device"
else bad "gateU2: dave admitted a fleet device: $(grep 'joined the mesh' "$WORK/up-dave.log")"; fi
fs_cli 30 as_node dave reach charlie; rc=$(fs_rc)
if [ "$rc" = 3 ]; then ok "gateU3: charlie is an unknown device to dave (exit 3)"
else bad "gateU3: dave reach charlie rc=$rc: $(fs_out | tail -3)"; fi
if ! grep -qE "fleet device 'dave'" "$WORK/up-bravo.log" "$WORK/up-charlie.log"; then ok "gateU4: no sibling admitted dave"
else bad "gateU4: dave was admitted as a fleet device"; fi
# A code pairing gives what the pairing grants (files, by default) and nothing
# more, and only until the pairing ends. It confers no fleet standing (U1-U4).
echo "u1-$$" > "$WORK/u1.txt"
fs_cli 90 as_node dave send "$WORK/u1.txt" --to bravo; rc=$(fs_rc)
sleep 2
if [ "$rc" = 0 ] && landed bravo u1.txt; then ok "gateU5: dave->bravo lands within its code pairing (files, the pairing's default)"
else bad "gateU5: dave->bravo rc=$rc, landed: $(ls "$WORK"/*-drop | tr '\n' ' ')"; fi
fs_cli 60 as_node dave exec bravo -- echo EXEC-MARK-DAVE; rc=$(fs_rc)
if [ "$rc" != 0 ] && ! grep -q EXEC-MARK-DAVE <<<"$(fs_out)"; then ok "gateU5b: dave->bravo exec refused: a code pairing gives files only"
else bad "gateU5b: dave->bravo exec rc=$rc"; fi
# Denied arm: a pairing that has ended gives nothing. erin pairs with bravo
# for 20 s; after that its file is refused and lands nowhere.
CODE_WORD=still-harbor
mkdir -p "$WORK/erin" "$WORK/home-erin" "$WORK/erin-drop"
timeout 90 env HOME="$WORK/home-bravo" TUNLION_CONFIG_DIR="$WORK/bravo" "$BIN" --server "$SERVER" add --name erin --word "$CODE_WORD" --expires 20s </dev/null >"$WORK/erin-add.log" 2>&1 &
PADD=$!; code=""
for _ in $(seq 1 60); do code=$(grep -oiE "$CODE_WORD-[0-9]{3,5}" "$WORK/erin-add.log" | head -1); [ -n "$code" ] && break; sleep 0.3; done
[ -n "$code" ] && timeout 90 env HOME="$WORK/home-erin" TUNLION_CONFIG_DIR="$WORK/erin" "$BIN" --server "$SERVER" join "$code" --name bravo </dev/null >"$WORK/erin-join.log" 2>&1
wait $PADD; paired=$?
sleep 25
echo "u5c-$$" > "$WORK/u5c.txt"
fs_cli 90 as_node erin send "$WORK/u5c.txt" --to bravo; rc=$(fs_rc)
sleep 2
if [ "$paired" = 0 ] && [ "$rc" != 0 ] && nowhere u5c.txt; then ok "gateU5c: after the pairing's end erin->bravo is refused (rc=$rc) and lands nowhere"
else bad "gateU5c: erin->bravo after the pairing's end rc=$rc (paired rc $paired), landed: $(ls "$WORK"/*-drop | tr '\n' ' ')"; fi
# An impostor on the fleet channel: mallory was a member and was removed. The
# members derive the fleet secret from their mesh's genesis, and while mallory
# was a member its daemon wrote that same secret to its fleet.rv; a removed
# device keeps its file (a non-member derives nothing and leaves it as it
# was). So mallory holds the exact channel the members meet on: knowing it
# admits nothing. When it comes back, every sibling that meets it there must
# evaluate its hello, refuse it as removed, and drop the link.
u6_siblings="alpha bravo charlie echo"
u6_log() { if [ "$1" = alpha ]; then echo "$WORK/up.log"; else echo "$WORK/up-$1.log"; fi; }
mkdir -p "$WORK/mallory" "$WORK/home-mallory" "$WORK/mallory-drop"
as_node mallory set name mallory >/dev/null 2>&1
access_make_device "$DA" "$WORK/mallory" >"$WORK/mallory-member.log" 2>&1 \
  || bad "gateU6-setup: mallory did not become the owner's device: $(tail -3 "$WORK/mallory-member.log" | tr '\n' ' ')"
mkey=$(access_key "$WORK/mallory" 2>/dev/null | head -c 16)
up_node mallory
wait_log "$WORK/up-bravo.log" "fleet device 'mallory' joined the mesh" 60 || echo "  (mallory never joined bravo's mesh as a member)"
u6_rv=$(cat "$WORK/bravo/fleet.rv" 2>/dev/null)
u6_member_rv=$(cat "$WORK/mallory/fleet.rv" 2>/dev/null)
# The owner removes mallory; each sibling applies it (and cuts the link it held).
access_owner_cmd env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" remove mallory --yes \
  && access_confirm "$DA" >>"$WORK/mallory-member.log" 2>&1 \
  || bad "gateU6-setup: the owner's removal of mallory failed"
for n in $u6_siblings; do
  wait_log "$(u6_log "$n")" "closed the link to 'mallory': frozen or removed in access store" 60 \
    || echo "  ($n never cut its link to mallory after the removal)"
done
kill "$PID_mallory" 2>/dev/null; wait "$PID_mallory" 2>/dev/null
declare -A u6_from
for n in $u6_siblings; do u6_from[$n]=$(( $(wc -l < "$(u6_log "$n")") + 1 )); done
mv "$WORK/up-mallory.log" "$WORK/up-mallory-member.log"
up_node mallory
# A sibling refuses mallory by the key it proves on the link: at its identity
# proof or at its fleet hello, whichever is evaluated first, as cut in the
# store (the one refusal step, reason device-revoked), and drops the link.
u6_refused="fleet pid=[^ ]+ .* step=refused reason=device-revoked .*dev=$mkey"
u6_missing=""; u6_bad=""
for n in $u6_siblings; do
  lg=$(u6_log "$n"); tl="$WORK/u6-$n.log"
  # Read from the restart on, until the refusal appears or 40 s pass.
  hit=""
  u6_end=$((SECONDS + 40))
  while [ "$SECONDS" -lt "$u6_end" ] && IFS= read -r -t $((u6_end - SECONDS)) line; do
    [[ "$line" =~ $u6_refused ]] && { hit=1; break; }
  done < <(timeout 40 tail -n +"${u6_from[$n]}" -F "$lg" 2>/dev/null)
  tail -n +"${u6_from[$n]}" "$lg" > "$tl"
  [ -n "$mkey" ] && [ -n "$hit" ] || { u6_missing="$u6_missing $n"; continue; }
  mpid=$(grep -oE "$u6_refused" "$tl" | head -1 | sed -E 's/^fleet pid=([^ ]+) .*/\1/')
  grep -qE "(link closed \(refused: the link was told it is revoked\): pid=$mpid |refused fleet-hello from $mpid: frozen or removed in access store)" "$tl" \
    && ! grep -qE "fleet pid=$mpid .* step=(verified|admitted)" "$tl" \
    && ! grep -q "fleet device 'mallory' joined" "$tl" \
    || u6_bad="$u6_bad $n"
done
u6_kept=$(cat "$WORK/mallory/fleet.rv" 2>/dev/null)
if [ -n "$u6_rv" ] && [ "$u6_member_rv" = "$u6_rv" ] && [ "$u6_kept" = "$u6_rv" ] && [ -z "$u6_missing" ] && [ -z "$u6_bad" ]; then
  ok "gateU6: a removed member holding the members' own fleet secret is refused as removed ($mkey) and dropped by every sibling ($u6_siblings)"
else
  bad "gateU6: removed member with the real fleet secret (member secret is the mesh's: $([ "$u6_member_rv" = "$u6_rv" ] && echo yes || echo no); kept after removal: $([ "$u6_kept" = "$u6_rv" ] && echo yes || echo no); no refusal from:${u6_missing:- none}; refused without the drop, or admitted, by:${u6_bad:- none}; mallory's key: '${mkey:-unread}')"
  tail -5 "$WORK/up-mallory.log"
fi
# Refusal is not silence: every refusal is said to the refused side. A
# daemon that refuses a fleet hello on a link has sent its own hello on that
# link (same pid, same generation) first, so the other side judges it too; a
# refusal of a cut device (at its identity proof, before any hello, or at its
# hello) tells the link it is revoked.
# Checked on every daemon that met the impostor.
refused_unsaid() { # LOG: the refusals that were not said
  awk '/fleet pid=.* step=sent-hello / && !/reason=send-failed/ {
         match($0, /pid=[^ ]+/); p=substr($0, RSTART+4, RLENGTH-4)
         match($0, /gen=[^ ]+/); g=substr($0, RSTART+4, RLENGTH-4); sent[p " " g]=1 }
       /link closed \(refused: the link was told it is revoked\): pid=/ {
         match($0, /pid=[^ ]+/); told[substr($0, RSTART+4, RLENGTH-4)]=1 }
       /fleet pid=.* step=(dropped|refused) / {
         match($0, /pid=[^ ]+/); p=substr($0, RSTART+4, RLENGTH-4)
         match($0, /gen=[^ ]+/); g=substr($0, RSTART+4, RLENGTH-4)
         n++; rp[n]=p; rg[n]=g; line[n]=$0 }
       END { for (i = 1; i <= n; i++) {
               if (rp[i] in told) continue
               if (rg[i] == "none" || !((rp[i] " " rg[i]) in sent)) print line[i] } }' "$1"
}
u6b_refusals=$(grep -hcE "fleet pid=.* step=(dropped|refused) " "$WORK/up-mallory.log" "$WORK/up.log" "$WORK/up-bravo.log" "$WORK/up-charlie.log" "$WORK/up-echo.log" | awk '{s+=$1} END{print s+0}')
u6b_bad=$(for n in mallory alpha bravo charlie echo; do refused_unsaid "$(u6_log "$n")" | sed "s/^/$n: /"; done)
if [ "$u6b_refusals" -gt 0 ] && [ -z "$u6b_bad" ]; then ok "gateU6b: every refusal was said to the refused side: after the refuser's own hello on that link, or by telling the link it is revoked ($u6b_refusals refusals)"
else bad "gateU6b: a refusal was not said to the refused side ($u6b_refusals refusals)"; printf '%s\n' "$u6b_bad" | head -5; fi
kill "$PID_mallory" 2>/dev/null

# A sibling link adopted onto direct starts its identity over and loses its
# fleet standing; a fresh hello on the direct transport earns it back, and the
# sibling stays usable. Evidence: in bravo's log, a sibling link whose direct
# adoption (DIRECT-CONNECT ok) is followed by a verified or admitted hello on
# that same link; then bravo's file still lands at its sibling charlie (the
# direction T1 grants).
re_hello=$(awk '
  /DIRECT-CONNECT ok/ { for (i = 1; i <= NF; i++) if ($i ~ /^peer=/) { p = substr($i, 6); adopted[p] = 1 } }
  /fleet pid=.* step=(verified|admitted)/ { for (i = 1; i <= NF; i++) if ($i ~ /^pid=/) { q = substr($i, 5); if (adopted[q]) { print q; exit } } }
' "$WORK/up-bravo.log")
echo "t5-$$" > "$WORK/t5.txt"
fs_cli 90 as_node bravo send "$WORK/t5.txt" --to charlie; rc=$(fs_rc)
sleep 2
if [ -n "$re_hello" ] && [ "$rc" = 0 ] && landed charlie t5.txt; then
  ok "gateT5: after its direct adoption a sibling earned its fleet standing again with a new hello ($re_hello), and stays usable"
else
  bad "gateT5: no re-earned fleet standing after a direct adoption (link '${re_hello:-none}', send rc=$rc)"
  grep -E "DIRECT-CONNECT ok|step=(verified|admitted)" "$WORK/up-bravo.log" | tail -8
fi

say "V: the owner's freeze of charlie cuts charlie off at bravo"
# echo's files on bravo: the positive control below is a granted sibling.
# charlie's shell on bravo: V2 shows the freeze wins over a held grant.
{ access_grant "$DA" "$WORK/echo" "$WORK/bravo" files \
    && access_grant "$DA" "$WORK/charlie" "$WORK/bravo" shell \
    && access_store_reached "$DA" "$WORK/bravo" 60 "$WORK/up-bravo.log"; } >"$WORK/grant-V.log" 2>&1 \
  || bad "gateV-setup: the owner's grants of files to echo and shell to charlie did not reach bravo: $(tail -3 "$WORK/grant-V.log" | tr '\n' ' ')"
# The positive control needs echo on a live sibling link BEFORE the revoke.
wait_log "$WORK/up-bravo.log" "fleet device 'echo' joined the mesh" 60 || echo "  (echo never joined bravo's mesh; gateV5 will say so)"
# Everything V asserts about bravo's log is read from here on: a line before the
# revoke proves nothing about it.
LV0=$(( $(wc -l < "$WORK/up-bravo.log") + 1 ))
since_revoke() { tail -n +"$LV0" "$WORK/up-bravo.log"; }
# grep WITHOUT -q reads all of its input: under pipefail an early -q exit can
# SIGPIPE the tail and turn a match into a miss, which a negated check would
# then report as a pass.
post_has() { since_revoke | grep -E "$1" >/dev/null; }
wait_since() { # wait_since REGEX SECS: like wait_log, on bravo's post-revoke lines only
  local i
  for i in $(seq 1 $(( $2 * 2 ))); do post_has "$1" && return 0; sleep 0.5; done
  return 1
}
access_freeze "$DA" "$WORK/charlie" >"$WORK/revoke.log" 2>&1 || bad "gateV-setup: the owner's freeze of charlie failed: $(tail -3 "$WORK/revoke.log" | tr '\n' ' ')"
T0=$(date +%s)
if wait_since "closed the link to 'charlie'" 30 && ! post_has "closed the link to 'echo'"; then
  ok "gateV1: bravo closed its link to charlie within $(( $(date +%s) - T0 ))s of the freeze, and kept echo's"
else bad "gateV1: bravo kept its link to charlie, or cut echo's too"; since_revoke | grep -iE "roster|charlie|echo" | tail -15; fi
sleep 3
fs_cli 60 as_node charlie exec bravo -- echo EXEC-MARK-REVOKED; rc=$(fs_rc)
if [ "$rc" != 0 ] && ! grep -q EXEC-MARK-REVOKED <<<"$(fs_out)"; then ok "gateV2: frozen charlie's exec on bravo refused despite its shell grant (rc=$rc)"
else bad "gateV2: frozen charlie's exec on bravo rc=$rc: $(fs_out | tail -3)"; fi
echo "t4-$$" > "$WORK/t4.txt"
access_grant "$DA" "$WORK/charlie" "$WORK/bravo" files >>"$WORK/grant-V.log" 2>&1   # even WITH a grant at bravo
fs_cli 90 as_node charlie send "$WORK/t4.txt" --to bravo; rc4=$(fs_rc)
sleep 2
# The denied arm is also read off bravo's own transfer gate, not only off the
# drop dirs: an admission of charlie after the freeze is the failure itself.
if nowhere t4.txt && ! post_has "transfer-gate: from=charlie allowed=true"; then ok "gateV3: no file from charlie lands at bravo after the freeze (rc=$rc4), even with a files grant at bravo"
else bad "gateV3: a file crossed after revoke: $(ls "$WORK"/*-drop | tr '\n' ' ')"; since_revoke | grep -E "transfer-gate: from=charlie" | tail -3; fi
sleep 15
if ! post_has "fleet device 'charlie' joined the mesh|transfer-gate: from=charlie allowed=true"; then
  ok "gateV4: charlie was not re-admitted at bravo after the freeze"
else bad "gateV4: charlie re-admitted after the freeze"; since_revoke | grep -E "charlie|transfer-gate" | tail -10; fi
echo "t5-$$" > "$WORK/t5.txt"
fs_cli 90 as_node bravo send "$WORK/t5.txt" --to alpha; rc=$(fs_rc)
sleep 2
# Positive control on a LIVE SIBLING link: echo, never frozen, still lands a
# file at bravo on its files grant, admitted by bravo's transfer gate.
echo "e1-$$" > "$WORK/e1.txt"
fs_cli 90 as_node echo send "$WORK/e1.txt" --to bravo; rce=$(fs_rc)
sleep 2
v5_why=""
if ! { [ "$rc" = 0 ] && [ -f "$WORK/Adrop/t5.txt" ]; }; then v5_why="the owner control bravo->alpha failed (rc=$rc)"; fi
if ! { [ "$rce" = 0 ] && landed bravo e1.txt && ! landed charlie e1.txt && ! landed echo e1.txt; }; then
  v5_why="${v5_why:+$v5_why; }the sibling control echo->bravo did not land at bravo only (rc=$rce)"
elif ! post_has "transfer-gate: from=echo allowed=true"; then
  v5_why="${v5_why:+$v5_why; }echo->bravo landed but bravo's transfer gate did not admit echo (no allowed=true)"
fi
if [ -z "$v5_why" ]; then
  ok "gateV5: CONTROL bravo->alpha and the unfrozen sibling echo->bravo still deliver after the freeze"
else bad "gateV5: $v5_why: $(fs_out | tail -3)"; since_revoke | grep -E "transfer-gate: from=echo|echo" | tail -5; fi

say "health"
for n in bravo charlie dave; do
  eval "p=\$PID_$n"
  if kill -0 "$p" 2>/dev/null; then ok "gateH-$n: $n daemon still running"; else bad "gateH-$n: $n daemon exited: $(tail -5 "$WORK/up-$n.log")"; fi
done
if ! grep -qiE "panicked|RUST_BACKTRACE" "$WORK"/up*.log; then ok "gateH-panic: no daemon panicked"
else bad "gateH-panic: $(grep -iE 'panicked' "$WORK"/up*.log | head -3)"; fi

echo
echo "fleet-automesh-gates: $PASS passed, $FAIL failed (mixed=$MIXED)"
# Failure-only, bounded evidence about the fixture backend. A gate that fails
# with "Can't reach the tunlion server" says nothing about the product unless
# we can show whether the BACKEND was alive: its process lifetime, whether it
# was still listening, and its own last log lines. The verdict above is not
# changed by any of this.
if [ "$FAIL" != 0 ]; then
  echo "## evidence: the fixture backend at the end of the run"
  if [ -n "${BACKEND_PID:-}" ] && kill -0 "$BACKEND_PID" 2>/dev/null; then
    echo "  backend: pid=$BACKEND_PID alive=yes started=$(cat "/proc/$BACKEND_PID/stat" 2>/dev/null | awk '{print $22}') lifetime=$(ps -o etime= -p "$BACKEND_PID" 2>/dev/null | tr -d ' ')"
  else
    echo "  backend: pid=${BACKEND_PID:-none} alive=no"
  fi
  if grep -q ":$PORT " <<<"$(ss -tln 2>/dev/null)"; then
    echo "  backend: listening=yes port=$PORT"
  else
    echo "  backend: listening=no port=$PORT"
  fi
  echo "  backend log (last 12 lines):"
  tail -12 "$WORK/backend.log" 2>/dev/null | sed 's/^/    /' || echo "    (no backend log)"
fi
declare_known_red_summary
[ "$FAIL" = 0 ]
