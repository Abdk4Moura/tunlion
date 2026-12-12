#!/usr/bin/env bash
# The macOS end of .github/workflows/macos-utun-helper.yml, on a disposable
# GitHub-hosted Mac (passwordless sudo). Proves the network helper end to end:
#
#   fallback    no helper: a user daemon runs userspace and says how to fix it
#   install     `up --install --yes` (non-interactive) states the plan and
#               installs: root-owned signed binary, plist, owner-only socket
#   handoff     a USER daemon gets a kernel utun: the helper (root) and the
#               daemon (user) each hold the utun's control socket, overlay
#               addresses and routes are on that utun
#   outbound    curl (an ordinary app) reaches the Linux peer's overlay address
#               through the utun, byte-exact
#   inbound     from the Linux peer: an exposed port answers; an unshared port
#               with a live listener is refused by the gate (drops counted);
#               the same listener answers with explicit-only off (control)
#   security    a non-owner uid and root are refused by the socket check; a
#               second session is refused while the daemon holds one; an idle
#               connection is closed; after `down` frees the session: public
#               prefixes, defaults, reserved ranges and overlap with an
#               existing route elsewhere are refused, that route cannot be
#               deleted; private and overlay routes are the control; the
#               default route is untouched
#   names       the owner-signed mesh name reaches the system resolver
#               through the helper (`dns set`): `scutil --dns` has a resolver
#               for it at the responder, and ping by bare name and by
#               <name>.<mesh> reaches this Mac and the Linux peer; the helper
#               refuses `dns` before `open`, a public domain, a special-use
#               name, a domain another resolver handles and one the host
#               searches; the mesh domain is the LAST search domain; the key
#               goes when the connection does
#   teardown    `down` removes the utun and its routes; `uninstall --yes`
#               removes the helper and its log; the next daemon falls back
#
#   $1 = tunlion binary   $2 = work dir   $3 = invite dir (from the Linux job)
set -uo pipefail
BIN="$1"; WORK="$2"; INV="$3"
EV="$WORK/evidence"; CFG="$WORK/config"; H="$WORK/home"
mkdir -p "$EV" "$CFG" "$H"
SOCK=/var/run/autumated.tunlion.utun-helper.sock
HBIN=/Library/PrivilegedHelperTools/autumated.tunlion.utun-helper
PLIST=/Library/LaunchDaemons/autumated.tunlion.utun-helper.plist
LABEL=autumated.tunlion.utun-helper
MAC_NAME="${MAC_NAME:-mac-utun}"
# The daemon and CLI run as THIS (non-root) user, with a private HOME and config.
T() { env HOME="$H" TUNLION_CONFIG_DIR="$CFG" TUNLION_COLOR=never TUNLION_NONINTERACTIVE=1 "$BIN" "$@" </dev/null; }
log() { echo "[$(date -u +%H:%M:%S)] $*" | tee -a "$EV/mac.log"; }
fails=0
rec() { # rec NAME PASS|FAIL detail
  echo "$1 $2 $3" | tee -a "$EV/results.txt"; [ "$2" = PASS ] || fails=$((fails+1)); }
check() { local name="$1" detail="$2"; shift 2; if "$@" >>"$EV/mac.log" 2>&1; then rec "$name" PASS "$detail"; else rec "$name" FAIL "$detail"; fi; }
json() { python3 -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1]))" "$1"; }

PEER_V4=$(cat "$INV/peer-v4.txt"); PEER_V6=$(cat "$INV/peer-v6.txt"); PEER_NAME=$(cat "$INV/peer-name.txt")
log "binary $("$BIN" --version) sha256 $(shasum -a 256 "$BIN" | cut -d' ' -f1); uid $(id -u); peer $PEER_NAME $PEER_V6 $PEER_V4"

wait_l3() { # wait_l3 MODE -> prints the addr json
  local j=""
  for _ in $(seq 1 60); do
    j=$(T addr --json 2>/dev/null) || true
    if printf '%s' "$j" | python3 -c 'import json,sys; l=json.load(sys.stdin).get("l3") or {}; sys.exit(0 if l.get("state")=="ready" and l.get("mode")==sys.argv[1] else 1)' "$1" 2>/dev/null; then
      printf '%s' "$j"; return 0
    fi
    sleep 2
  done
  printf '%s' "$j"; return 1
}
daemon_pid() { T status --json 2>/dev/null | json 'd.get("pid") or ""'; }
start() { T up --detach >>"$EV/mac.log" 2>&1; }
stop() { T down --yes >>"$EV/mac.log" 2>&1; sleep 2; }

# ---- join ------------------------------------------------------------------
chmod 600 "$INV/mac.key"   # an artifact download is world-readable; join refuses that
T join --invite-file "$INV/mac.key" --name "$MAC_NAME" >>"$EV/mac.log" 2>&1 || { rec join FAIL "join"; exit 1; }
T set explicit-only on >>"$EV/mac.log" 2>&1 || rec setup FAIL "set explicit-only on"
# The access store must exist before any expose below can publish a grant
# the gate honours; without it the share step is skipped and the peer is
# dropped at the gate however the binding reads locally.
T setup --phrase-out "$WORK/phrase.txt" --posture files --yes >>"$EV/mac.log" 2>&1 || rec setup FAIL "setup"
# The gate's LAN rule admits only devices this store enrols, and the join
# did not put the Linux owner in this store as an enrolment. Enrol it
# explicitly (queue, then confirm with the setup phrase; exit 17 from
# enrol is "queued", and a zero pending count needs no confirm).
T enrol "$PEER_NAME" --json >>"$EV/mac.log" 2>&1; echo "enrol peer rc=$?" >>"$EV/mac.log"
n=$(T pending --json 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin).get("count", 0))' 2>/dev/null)
if [ "${n:-0}" != "0" ]; then
  # Not via T(): T feeds the binary /dev/null, which would starve the
  # phrase on stdin (the names stage below calls the binary directly too).
  env HOME="$H" TUNLION_CONFIG_DIR="$CFG" TUNLION_COLOR=never "$BIN" pending confirm --phrase-file - --yes \
    <"$WORK/phrase.txt" >>"$EV/mac.log" 2>&1 || rec setup FAIL "enrol peer confirm"
fi

# ---- fallback: no helper ----------------------------------------------------
[ ! -e "$PLIST" ] && [ ! -e "$SOCK" ] || rec fallback FAIL "a helper is already installed"
start
j=$(wait_l3 userspace); ok=$?
T status > "$EV/status-fallback.txt" 2>&1
[ $ok = 0 ] && rec fallback-userspace PASS "no helper: L3 ready in userspace mode" || rec fallback-userspace FAIL "$j"
check fallback-status "status says userspace and how to add the helper" \
  grep -q "overlay: userspace" "$EV/status-fallback.txt"
check fallback-hint "status names tunlion up --install" grep -q "tunlion up --install" "$EV/status-fallback.txt"
stop

# ---- install (non-interactive, --yes) -----------------------------------------
T up --install --yes > "$EV/install.txt" 2>&1; rc=$?
cat "$EV/install.txt" >> "$EV/mac.log"
# The user LaunchAgent `up --install` also wrote runs with the real HOME; this
# test drives its own daemon, so unload it.
launchctl bootout "gui/$(id -u)/autumated.tunlion" >/dev/null 2>&1 || true
check install-plan "non-interactive run states every root step" bash -c \
  "grep -q 'codesign --sign -' '$EV/install.txt' && grep -q '$PLIST' '$EV/install.txt' && grep -q 'uid $(id -u) only' '$EV/install.txt' && grep -q 'network helper installed' '$EV/install.txt'"
[ $rc = 0 ] && rec install-exit PASS "up --install --yes exit 0" || rec install-exit FAIL "exit $rc"
{ ls -l "$HBIN" "$PLIST" "$SOCK"; codesign -dv "$HBIN" 2>&1; sudo launchctl print "system/$LABEL" | head -30; } > "$EV/install-files.txt" 2>&1
check install-binary "helper binary root:wheel 0755" test "$(stat -f '%Su:%Sg %Lp' "$HBIN")" = "root:wheel 755"
check install-plist "plist root:wheel 0644" test "$(stat -f '%Su:%Sg %Lp' "$PLIST")" = "root:wheel 644"
check install-sign "helper ad-hoc signed" grep -q "Signature=adhoc" "$EV/install-files.txt"
check install-socket "socket owned by uid $(id -u), mode 600" test "$(stat -f '%u %Lp' "$SOCK")" = "$(id -u) 600"
HPID=$(sudo launchctl print "system/$LABEL" 2>/dev/null | awk '/^\tpid = /{print $3}')
check install-root "helper process runs as root (pid $HPID)" test "$(ps -o user= -p "$HPID" | tr -d ' ')" = root

# ---- handoff: a user daemon gets the kernel utun --------------------------------
ifconfig -l > "$EV/ifaces-before.txt"
start
j=$(wait_l3 kernel); ok=$?
printf '%s\n' "$j" > "$EV/addr-kernel.json"
[ $ok = 0 ] && rec handoff-kernel PASS "user daemon: L3 ready in kernel mode" || rec handoff-kernel FAIL "$j"
MY_V6=$(printf '%s' "$j" | json 'd["overlayV6"]'); MY_V4=$(printf '%s' "$j" | json 'd["overlayV4"]')
DPID=$(daemon_pid)
check handoff-user "daemon (pid $DPID) runs as $(id -un), not root" test "$(ps -o user= -p "$DPID" | tr -d ' ')" = "$(id -un)"
UTUN=$(ifconfig | awk -v a="$MY_V6" '/^utun[0-9]+:/{i=$1; sub(":","",i)} $1=="inet6" && $2==a {print i}')
log "overlay v6=$MY_V6 v4=$MY_V4 on '$UTUN'"
{ ifconfig "$UTUN"; netstat -rn -f inet6 | grep -i "$UTUN"; netstat -rn -f inet | grep -i "$UTUN"; } > "$EV/utun.txt" 2>&1
check handoff-utun "overlay v6 is on $UTUN" test -n "$UTUN"
check handoff-v4 "overlay v4 $MY_V4 is on $UTUN" bash -c "ifconfig '$UTUN' | grep -q 'inet $MY_V4 '"
check handoff-route6 "fdf1:1af7:c30d::/48 routes to $UTUN" bash -c "netstat -rn -f inet6 | grep -E '^fdf1:1af7:c30d::/48 .*$UTUN'"
check handoff-route4 "198.18/15 routes to $UTUN" bash -c "netstat -rn -f inet | grep -E '^198\\.18(/15|\\.0/15|\\.0\\.0/15) .*$UTUN'"
UNIT=$(( ${UTUN#utun} + 1 ))
sudo lsof -nP -p "$DPID","$HPID" 2>/dev/null | grep -i "utun_control" > "$EV/lsof-utun.txt"
check handoff-fd-daemon "daemon holds the utun control socket (unit $UNIT)" bash -c "awk -v p=$DPID '\$2==p' '$EV/lsof-utun.txt' | grep -q 'unit $UNIT]'"
check handoff-fd-helper "helper holds the same utun (unit $UNIT)" bash -c "awk -v p=$HPID '\$2==p' '$EV/lsof-utun.txt' | grep -q 'unit $UNIT]'"
T status > "$EV/status-kernel.txt" 2>&1
check handoff-status "status says overlay: kernel" grep -q "overlay: kernel" "$EV/status-kernel.txt"

# Tell the peer the invitation is claimed, so it deletes the artifact.
# The peer confirms our enrolment when it sees the join land; until that
# lands the gate drops this fetch, so retry on the observable state
# (the fetch succeeding) for a bounded window instead of one attempt.
claim_ok=""
for _ in $(seq 1 30); do
  if curl -fsS --max-time 5 -g "http://[$PEER_V6]:8766/claimed" >/dev/null 2>&1; then claim_ok=1; break; fi
  sleep 2
done
[ -n "$claim_ok" ] || log "could not report the claim"

# ---- outbound: curl over the overlay to the Linux peer --------------------------
route -n get -inet6 "$PEER_V6" > "$EV/route-get-peer.txt" 2>&1
check outbound-path "the kernel routes $PEER_V6 via $UTUN" grep -q "interface: $UTUN" "$EV/route-get-peer.txt"
want=$(cat "$INV/token.sha256")
for a in "[$PEER_V6]" "$PEER_V4"; do
  got=$(env -u http_proxy -u https_proxy -u all_proxy curl -fsS --max-time 15 -g "http://$a:8766/token.txt" | shasum -a 256 | cut -d' ' -f1)
  [ "$got" = "$want" ] && rec "outbound-$a" PASS "curl http://$a:8766 byte-exact" || rec "outbound-$a" FAIL "sha $got != $want"
done

# ---- inbound: the gate on this Mac, probed from the Linux peer ------------------
probe() { curl -fsS --max-time 20 -g "http://[$PEER_V6]:8766/probe/$MY_V6/$1" | json 'd["rc"]'; }
python3 -m http.server 9081 --bind 127.0.0.1 >"$EV/srv-9081.log" 2>&1 & S1=$!
python3 -m http.server 8082 --bind :: >"$EV/srv-8082.log" 2>&1 & S2=$!
sleep 1
T expose 8081 --to 127.0.0.1:9081 --peer "$PEER_NAME" >>"$EV/mac.log" 2>&1
sleep 4
rc=$(probe 8081); [ "$rc" = 0 ] && rec inbound-allowed PASS "peer reaches exposed :8081 (curl rc 0)" || rec inbound-allowed FAIL "curl rc $rc"
# Diagnostic only: whether a local app reaches this Mac's own overlay address.
{ netstat -rn -f inet6 | grep -i "fdf1\|lo0" | head -20; curl -sS -v --max-time 5 -g "http://[$MY_V6]:8082/" ; } > "$EV/local-self.txt" 2>&1
log "local self-connect to [$MY_V6]:8082 rc=$?"
drops() { T status --json 2>/dev/null | python3 -c '
import json,sys
def walk(o):
    if isinstance(o, dict):
        for k, v in o.items():
            if k == "drops" and isinstance(v, dict):
                yield sum(int(x.get("port", 0)) for x in v.values() if isinstance(x, dict))
            else:
                yield from walk(v)
    elif isinstance(o, list):
        for v in o: yield from walk(v)
print(sum(walk(json.load(sys.stdin))))'; }
d0=$(drops)
rc=$(probe 8082); d1=$(drops)
[ "$rc" != 0 ] && [ -n "$rc" ] && rec inbound-denied PASS "peer refused at unshared :8082 (curl rc $rc)" || rec inbound-denied FAIL "curl rc '$rc'"
[ "${d1:-0}" -gt "${d0:-0}" ] && rec inbound-denied-gate PASS "gate port drops $d0 -> $d1" || rec inbound-denied-gate FAIL "gate port drops $d0 -> $d1"
T status --json > "$EV/status-after-denied.json" 2>&1
# Control: the SAME listener, with only the gate's decision changed. Off,
# the owner's fleet device may reach anything listening here.
T set explicit-only off >>"$EV/mac.log" 2>&1
# The toggle takes effect on the next `tunlion up` (the set says so), so
# restart the daemon and wait for kernel L3 before probing, not a sleep.
stop; start; wait_l3 kernel >/dev/null || true
# Evidence for the gate decision at this point: who this store enrols, and
# whether the probe's packets are dropped at the gate (drops delta) or
# delivered and lost downstream (no delta).
T owner list > "$EV/owner-list-gateoff.txt" 2>&1 || true
d0=$(drops)
rc=$(probe 8082); d1=$(drops)
log "gate-off probe rc=$rc port-drops $d0 -> $d1"
T status --json > "$EV/status-gateoff.json" 2>&1 || true
[ "$rc" = 0 ] && rec inbound-control-gate-off PASS "same :8082 listener answers once explicit-only is off (curl rc 0)" || rec inbound-control-gate-off FAIL "curl rc $rc"
T set explicit-only on >>"$EV/mac.log" 2>&1
stop; start; wait_l3 kernel >/dev/null || true
rc=$(probe 8082); [ "$rc" != 0 ] && rec inbound-denied-again PASS "refused again once explicit-only is back on (curl rc $rc)" || rec inbound-denied-again FAIL "curl rc $rc"
T status --json > "$EV/status-after-controls.json" 2>&1
# Reap S2 now: an unreaped kill makes bash print its Terminated notice at
# the next command, which the 2>&1 status capture below would swallow
# into the JSON file and break its parse.
kill $S2 2>/dev/null; wait $S2 2>/dev/null || true

# ---- names: the mesh label (from the root) and a local mesh name, by the helper -----
MESH="cimesh$(printf '%05d' $((RANDOM % 100000)))"
# (setup ran right after join, above, so expose could publish grants.)
T status --json > "$EV/status-names.json" 2>&1
# MLABEL, not LABEL: $LABEL is the helper's launchd label, still used by
# the uninstall checks below (clobbering it broke `launchctl print` there).
MLABEL=$(/usr/bin/python3 -c 'import json,sys; print((json.load(open(sys.argv[1])).get("names") or {}).get("label") or "")' "$EV/status-names.json")
[ ${#MLABEL} = 10 ] && rec names-label PASS "setup gave the mesh label $MLABEL, with nothing asked" || rec names-label FAIL "label '$MLABEL'"
# The label alone, before any local name: names work right after setup.
for _ in $(seq 1 45); do scutil --dns | grep -Eq "domain +: $MLABEL\$" && break; sleep 2; done
check names-label-registered "scutil --dns has a resolver for the label $MLABEL at the responder, with no local name set" \
  bash -c "scutil --dns | awk '/^resolver/{d=0;n=0} /domain +: $MLABEL\$/{d=1} /nameserver.*fdf1:1af7:c30d::53/{n=1} d&&n{f=1} END{exit !f}'"
T set mesh-name "$MESH" >>"$EV/mac.log" 2>&1 || rec names-set FAIL "set mesh-name $MESH"
env HOME="$H" TUNLION_CONFIG_DIR="$CFG" TUNLION_COLOR=never "$BIN" pending confirm --phrase-file - --yes \
  <"$WORK/phrase.txt" >>"$EV/mac.log" 2>&1 || rec names-sign FAIL "pending confirm"
rm -f "$WORK/phrase.txt"
for _ in $(seq 1 45); do scutil --dns | grep -Eq "domain +: $MESH\$" && break; sleep 2; done
scutil --dns > "$EV/scutil-dns.txt"
for d in "$MLABEL" "$MESH"; do
  check "names-registered-$d" "scutil --dns has a resolver for $d at the responder" \
    bash -c "awk '/^resolver/{d=0;n=0} /domain +: $d\$/{d=1} /nameserver.*fdf1:1af7:c30d::53/{n=1} d&&n{f=1} END{exit !f}' '$EV/scutil-dns.txt'"
done
check names-search "b.$MLABEL is a search domain (bare names); neither $MLABEL nor $MESH nor b.$MESH is" \
  bash -c "grep -Eq 'search domain.*: b\.$MLABEL\$' '$EV/scutil-dns.txt' && ! grep -Eq 'search domain.*: (b\.)?$MESH\$|search domain.*: $MLABEL\$' '$EV/scutil-dns.txt'"
# ...and the last one: the host's own search domains are tried first.
check names-search-last "b.$MLABEL comes after every other search domain" \
  bash -c "awk '/^resolver #1/{r=1;next} /^resolver/{r=0} r&&/search domain/{last=\$NF} END{exit !(last==\"b.$MLABEL\")}' '$EV/scutil-dns.txt'"
# This Mac's own names: resolved by the system to its own overlay address (a
# Mac does not answer a ping to its own utun address, so it is not pinged).
for n in "$MAC_NAME.$MLABEL" "$MAC_NAME.$MESH" "$MAC_NAME"; do
  check "names-self-$n" "the system resolves $n to this Mac's overlay address" \
    bash -c "dscacheutil -q host -a name '$n' | tee -a '$EV/names-self.txt' | grep -q 'ipv6_address: $MY_V6'"
done
# The Linux peer: resolved AND reached, by its bare and its full names.
for n in "$PEER_NAME.$MLABEL" "$PEER_NAME.$MESH" "$PEER_NAME"; do
  check "names-ping-$n" "ping6 $n resolves to the peer's overlay address and answers" \
    bash -c "ping6 -c1 -i1 '$n' 2>&1 | tee -a '$EV/names-ping.txt' | grep -q 'from $PEER_V6'"
done

# ---- security: the helper's socket check and request validation -----------------
cat > "$WORK/hclient.py" <<'PY'
# hclient.py LINE...: connect to the helper, send each line, print each reply.
import array, socket, subprocess, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    s.connect(sys.argv[1])
except OSError as e:
    print(f"connect-error {e.errno}"); sys.exit(0)
f = s.makefile("rb")
for line in sys.argv[2:]:
    if line == "@hold":
        # Keep the session (and what it set) open while the harness acts.
        import time; sys.stdout.flush(); time.sleep(30); continue
    if line.startswith("!dns "):
        # A local check, never sent: is this domain in the system resolver
        # configuration right now?
        out = subprocess.run(["/usr/sbin/scutil", "--dns"], capture_output=True, text=True).stdout
        dom = line.split()[1]
        # Either key counts: the mesh domain, or b.<mesh> as a match or
        # search domain (the one that reaches every user's search list).
        doms = {dom, "b." + dom}
        print("present" if any(l.split(":")[-1].strip() in doms for l in out.splitlines() if "domain" in l) else "absent")
        continue
    try:
        s.sendall(line.encode() + b"\n")
    except OSError:
        pass  # a refused peer may be closed already; its reply is still readable
    if line.startswith("open "):
        msg, anc, _, _ = s.recvmsg(256, socket.CMSG_SPACE(4))
        fds = [c for c in anc if c[0] == socket.SOL_SOCKET and c[1] == socket.SCM_RIGHTS]
        print(msg.decode().strip() + (" +fd" if fds else ""))
    else:
        r = f.readline().decode().strip()
        print(r if r else "eof")
PY
# The system python, readable by every uid (nobody included).
HPY=/usr/bin/python3
cp "$WORK/hclient.py" /tmp/tl-hclient.py && chmod 0644 /tmp/tl-hclient.py
TEST6="fdf1:1af7:c30d:ffff::$(printf '%x' $((RANDOM % 65000 + 1)))"
OPEN="open $TEST6/128 1280"
# An IPv4 route needs an IPv4 address on the utun, as in the daemon's order.
TEST4="198.18.250.$((RANDOM % 200 + 20))"
out=$(sudo -u nobody $HPY /tmp/tl-hclient.py "$SOCK" "$OPEN"); echo "nobody, 0600: $out" >> "$EV/security.txt"
[[ "$out" == connect-error* ]] && rec sec-nobody-file PASS "uid nobody cannot connect (socket mode 0600): $out" || rec sec-nobody-file FAIL "$out"
sudo chmod 0666 "$SOCK"
out=$(sudo -u nobody $HPY /tmp/tl-hclient.py "$SOCK" "$OPEN"); echo "nobody, 0666: $out" >> "$EV/security.txt"
[ "$out" = "err not permitted" ] && rec sec-nobody-peercred PASS "uid nobody refused by the peer-uid check with the socket opened to all" || rec sec-nobody-peercred FAIL "$out"
sudo chmod 0600 "$SOCK"
out=$(sudo $HPY /tmp/tl-hclient.py "$SOCK" "$OPEN"); echo "root: $out" >> "$EV/security.txt"
[ "$out" = "err not permitted" ] && rec sec-root PASS "root refused by the peer-uid check" || rec sec-root FAIL "$out"
# One session at a time: the daemon holds it, so the owner's second is refused.
out=$($HPY /tmp/tl-hclient.py "$SOCK" "$OPEN"); echo "second session: $out" >> "$EV/security.txt"
[[ "$out" == "err busy"* ]] && rec sec-second-session PASS "a second session is refused while the daemon holds one: $out" || rec sec-second-session FAIL "$out"

# The overlay is still up: tell the peer every arm that needs it is done.
curl -fsS --max-time 10 -g "http://[$PEER_V6]:8766/done" >/dev/null 2>&1 || log "could not reach /done"

# ---- teardown of the daemon ---------------------------------------------------------
kill $S1 2>/dev/null; wait $S1 2>/dev/null || true
stop
check teardown-utun "down removes $UTUN" bash -c "! ifconfig -l | tr ' ' '\\n' | grep -qx '$UTUN'"
check teardown-routes "down removes the overlay routes" bash -c "! netstat -rn | grep -q 'fdf1:1af7:c30d::/48'"
check teardown-dns "down removes $MLABEL, $MESH and b.$MLABEL from the resolver" bash -c "! scutil --dns | grep -Eq 'domain.*: (b\.)?($MESH|$MLABEL)\$'"

# ---- security: route policy, on the session the daemon gave back -------------------
# An idle connection that never opens is closed (10 s), and frees the slot.
# The helper client must exist by now: without it every arm below reads an
# empty reply (the cause of an earlier "FAIL after 0s").
: "${HPY:?the helper client (HPY, /tmp/tl-hclient.py) is set up in the socket-check section}"
[ -r /tmp/tl-hclient.py ] || { rec sec-client-present FAIL "/tmp/tl-hclient.py missing"; }
t0=$(date +%s)
out=$($HPY -c 'import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); print(repr(s.recv(64)))' "$SOCK" 2>&1)
el=$(( $(date +%s) - t0 ))
echo "idle: $out after ${el}s" >> "$EV/security.txt"
[ "$out" = "b''" ] && [ "$el" -ge 9 ] && [ "$el" -le 20 ] && rec sec-idle-timeout PASS "an idle connection is closed after ${el}s" || rec sec-idle-timeout FAIL "$out after ${el}s"
# Another VPN's route, as root (this harness), on lo0.
sudo route -n add -net 10.20.0.0/16 -interface lo0 >>"$EV/mac.log" 2>&1
netstat -rn > "$EV/routes-before-sec.txt"
DEF_BEFORE=$(netstat -rn | grep -E '^default' | sort)
LANIP=$(ipconfig getifaddr en0 2>/dev/null || true)
LAN24="${LANIP%.*}.0/24"
replies=()
while IFS= read -r l; do replies+=("$l"); done < <($HPY /tmp/tl-hclient.py "$SOCK" \
  "route add 10.99.0.0/24" "$OPEN" \
  "route add 0.0.0.0/0" "route add 0.0.0.0/1" "route add 128.0.0.0/1" "route add ::/0" "route add 8000::/1" \
  "route add 127.0.0.0/8" "route add 224.0.0.0/4" "route add fe80::/10" "route add $LAN24" \
  "route add 1.1.1.0/24" "route add 2001:4860::/32" \
  "route add 10.20.0.0/24" "route add 10.20.0.0/16" "route del 10.20.0.0/16" \
  "route add 10.99.0.1/24" "route add 10.99.0.0/24 -interface en0" "addr 10.0.0.1/32" \
  "route del 10.98.0.0/24" "$OPEN" "addr $TEST4/32" \
  "route add 10.99.0.0/24" "route add fdf1:1af7:c30d::/48" "route add 198.18.0.0/15")
printf '%s\n' "${replies[@]}" > "$EV/security-replies.txt"
names=(before-open open default-v4 half-v4-low half-v4-high default-v6 half-v6 loopback multicast linklocal lan public-v4 public-v6 existing-inside existing-equal existing-delete host-bits extra-token addr-not-overlay del-not-added second-open addr-own control-private control-overlay-v6 control-overlay-v4)
for i in "${!names[@]}"; do echo "${names[$i]}: ${replies[$i]:-<none>}" >> "$EV/security.txt"; done
[ "${replies[0]}" = "err open first" ] && rec sec-before-open PASS "route before open refused" || rec sec-before-open FAIL "${replies[0]}"
[[ "${replies[1]}" == "ok utun"*" +fd" ]] && rec sec-open PASS "owner gets a utun and its fd: ${replies[1]}" || rec sec-open FAIL "${replies[1]}"
bad=0
for i in $(seq 2 20); do [[ "${replies[$i]}" == err* ]] || { bad=1; log "NOT refused: ${names[$i]}: ${replies[$i]}"; }; done
[ -n "$LANIP" ] || { bad=1; log "no en0 address to test the LAN refusal"; }
[ $bad = 0 ] && rec sec-invalid PASS "19 invalid requests refused (defaults, halves, reserved, LAN $LAN24, public, another route's prefix, host bits, extra tokens, foreign addr, second open)" || rec sec-invalid FAIL "see security.txt"
[[ "${replies[11]}" == *"public address space"* && "${replies[12]}" == *"public address space"* ]] && rec sec-public PASS "public prefixes refused: ${replies[11]}" || rec sec-public FAIL "${replies[11]} / ${replies[12]}"
[[ "${replies[13]}" == *"existing route 10.20.0.0/16 via lo0"* && "${replies[14]}" == *"existing route"* ]] && rec sec-existing-route PASS "overlap with an existing route elsewhere refused: ${replies[13]}" || rec sec-existing-route FAIL "${replies[13]} / ${replies[14]}"
[[ "${replies[15]}" == err* ]] && netstat -rn -f inet | grep -q '^10\.20/16 .*lo0' && rec sec-existing-not-deleted PASS "the pre-existing route cannot be deleted and is still there: ${replies[15]}" || rec sec-existing-not-deleted FAIL "${replies[15]}"
[ "${replies[21]}" = ok ] && [ "${replies[22]}" = ok ] && [ "${replies[23]}" = ok ] && [ "${replies[24]}" = ok ] && rec sec-control-valid PASS "an overlay v4 address, a private route and both overlay routes are accepted on the same connection (control)" || rec sec-control-valid FAIL "${replies[21]} / ${replies[22]} / ${replies[23]} / ${replies[24]}"
[ "$(netstat -rn | grep -E '^default' | sort)" = "$DEF_BEFORE" ] && rec sec-default-intact PASS "default routes unchanged" || rec sec-default-intact FAIL "default routes changed"
sudo route -n delete -net 10.20.0.0/16 -interface lo0 >>"$EV/mac.log" 2>&1
# The test connection closed: its utun and route are gone with it.
sleep 1
check sec-session-cleanup "the test connection's utun and route went with it" bash -c "! netstat -rn -f inet | grep -q '^10\\.99'"

# ---- security: the dns request, on a session of its own --------------------------
# A domain another resolver (a VPN) already handles: set by this harness as root.
OTHER="corp$MESH"; FREE="ok$MESH"; OKEY=State:/Network/Service/tunlion-ci-other-vpn/DNS
printf 'd.init\nd.add ServerAddresses * 10.255.255.1\nd.add SupplementalMatchDomains * %s\nset %s\nquit\n' "$OTHER" "$OKEY" | sudo scutil
replies=()
while IFS= read -r l; do replies+=("$l"); done < <($HPY /tmp/tl-hclient.py "$SOCK" \
  "dns set $FREE" "$OPEN" "dns set dev" "dns set local" "dns set Upper" "dns set $OTHER" \
  "dns set $FREE" "!dns $FREE" "dns clear" "!dns $FREE" "dns set $FREE")
sleep 1
after=$(scutil --dns | grep -Ec "domain.*: (b\.)?$FREE\$")
printf 'remove %s\nquit\n' "$OKEY" | sudo scutil
# A search domain this host already uses (a LAN `lan`), added as root: taken.
SRCH="srch$MESH"; SKEY=State:/Network/Service/tunlion-ci-search/DNS
# A supplemental resolver's match domain is on the search list (as a LAN or
# VPN search domain is): the case `search domain[n]` parsing must catch.
printf 'd.init\nd.add ServerAddresses * 10.255.255.2\nd.add SupplementalMatchDomains * %s\nset %s\nquit\n' "$SRCH" "$SKEY" | sudo scutil
scutil --dns > "$EV/scutil-dns-search.txt"
sreply=$($HPY /tmp/tl-hclient.py "$SOCK" "$OPEN" "dns set $SRCH" | tail -1)
printf 'remove %s\nquit\n' "$SKEY" | sudo scutil
echo "dns host-search-domain: $sreply" >> "$EV/security.txt"
grep -Eq "search domain.*: $SRCH\$" "$EV/scutil-dns-search.txt" && [[ "$sreply" == *"already resolves $SRCH"* ]] \
  && rec sec-dns-host-search PASS "a domain the host searches is refused: $sreply" || rec sec-dns-host-search FAIL "$sreply (listed: $(grep -c "$SRCH" "$EV/scutil-dns-search.txt"))"
dnames=(before-open open public special-use not-canonical other-resolver set present clear absent set-again)
for i in "${!dnames[@]}"; do echo "dns ${dnames[$i]}: ${replies[$i]:-<none>}" >> "$EV/security.txt"; done
[ "${replies[0]}" = "err open first" ] && rec sec-dns-before-open PASS "dns before open refused" || rec sec-dns-before-open FAIL "${replies[0]}"
[[ "${replies[2]}" == *"public domain"* ]] && rec sec-dns-public PASS "a public domain refused: ${replies[2]}" || rec sec-dns-public FAIL "${replies[2]}"
[[ "${replies[3]}" == *"special-use"* ]] && rec sec-dns-special PASS "a special-use name refused: ${replies[3]}" || rec sec-dns-special FAIL "${replies[3]}"
[[ "${replies[4]}" == err* ]] && rec sec-dns-canonical PASS "a non-canonical label refused: ${replies[4]}" || rec sec-dns-canonical FAIL "${replies[4]}"
[[ "${replies[5]}" == *"already resolves $OTHER"* ]] && rec sec-dns-other-resolver PASS "a domain another resolver handles refused: ${replies[5]}" || rec sec-dns-other-resolver FAIL "${replies[5]}"
[ "${replies[6]}" = ok ] && [ "${replies[7]}" = present ] && rec sec-dns-control PASS "a fresh private label is accepted and appears in scutil --dns (control)" || rec sec-dns-control FAIL "${replies[6]} / ${replies[7]}"
[ "${replies[8]}" = ok ] && [ "${replies[9]}" = absent ] && rec sec-dns-clear PASS "dns clear removes it" || rec sec-dns-clear FAIL "${replies[8]} / ${replies[9]}"
[ "${replies[10]}" = ok ] && [ "$after" = 0 ] && rec sec-dns-session-cleanup PASS "the key went with the connection that set it" || rec sec-dns-session-cleanup FAIL "${replies[10]} / still listed: $after"

# Two domains (the mesh label and an alias) on one session: both appear, a bad
# second domain refuses the whole request, more than two is refused, and both
# go with the session. Control: the same session's single-domain set above.
ALIAS="al$MESH"
replies=()
while IFS= read -r l; do replies+=("$l"); done < <($HPY /tmp/tl-hclient.py "$SOCK" "$OPEN" \
  "dns set $FREE dev" "!dns $FREE" "dns set $FREE local" "!dns $FREE" "dns set $FREE $ALIAS x$MESH" "dns set $FREE $FREE" \
  "dns set $FREE $ALIAS" "!dns $FREE" "!dns $ALIAS" "dns set $(printf 'a%.0s' $(seq 200))" "!dns $FREE")
sleep 1
after2=$(scutil --dns | grep -Ec "domain.*: (b\.)?($FREE|$ALIAS)\$")
anames=(open second-public after-public second-special after-special three same both label-present alias-present too-long still-present)
for i in "${!anames[@]}"; do echo "dns2 ${anames[$i]}: ${replies[$i]:-<none>}" >> "$EV/security.txt"; done
[[ "${replies[1]}" == *"dev is a public domain"* ]] && [ "${replies[2]}" = absent ] && [[ "${replies[3]}" == *"special-use"* ]] && [ "${replies[4]}" = absent ] \
  && rec sec-dns2-second-checked PASS "a bad second domain refuses the request and registers nothing: ${replies[1]}" || rec sec-dns2-second-checked FAIL "${replies[1]} / ${replies[2]} / ${replies[3]} / ${replies[4]}"
[[ "${replies[5]}" == err* && "${replies[6]}" == err* ]] && rec sec-dns2-at-most-two PASS "three domains, or one twice, refused: ${replies[5]} / ${replies[6]}" || rec sec-dns2-at-most-two FAIL "${replies[5]} / ${replies[6]}"
[ "${replies[7]}" = ok ] && [ "${replies[8]}" = present ] && [ "${replies[9]}" = present ] && rec sec-dns2-both PASS "the label and the local mesh name both reach the responder" || rec sec-dns2-both FAIL "${replies[7]} / ${replies[8]} / ${replies[9]}"
[[ "${replies[10]}" == "err request longer than 160 bytes" ]] && [ "${replies[11]}" = present ] && rec sec-dns2-long-line PASS "an over-long line gets an error and the session lives on" || rec sec-dns2-long-line FAIL "${replies[10]} / ${replies[11]}"
[ "$after2" = 0 ] && rec sec-dns2-session-cleanup PASS "both domains went with the connection" || rec sec-dns2-session-cleanup FAIL "still listed: $after2"

# ---- uninstall ----------------------------------------------------------------------
sudo cp /var/log/$LABEL.log "$EV/helper.log" 2>/dev/null; sudo chmod a+r "$EV/helper.log" 2>/dev/null
# Uninstall while a session holds both keys: they must not outlive the helper.
# The keys persist after scutil exits (they are configd state): checked first.
$HPY /tmp/tl-hclient.py "$SOCK" "$OPEN" "dns set $FREE $ALIAS" "!dns $FREE" "!dns $ALIAS" "@hold" > "$EV/uninstall-hold.txt" 2>&1 &
HOLD=$!
for i in $(seq 20); do scutil --dns | grep -Eq "domain.*: $ALIAS\$" && break; sleep 0.5; done
keys_before=$(printf 'list State:/Network/Service/autumated.tunlion.utun-helper.*\nquit\n' | scutil | grep -c DNS)
T uninstall --yes > "$EV/uninstall.txt" 2>&1; rc=$?
sleep 1
keys_after=$(printf 'list State:/Network/Service/autumated.tunlion.utun-helper.*\nquit\n' | scutil | grep -c DNS)
kill $HOLD 2>/dev/null
echo "uninstall keys before=$keys_before after=$keys_after" >> "$EV/security.txt"
[ "$keys_before" = 2 ] && [ "$keys_after" = 0 ] && rec uninstall-dns-keys PASS "both DNS keys existed (they outlive scutil) and are gone after uninstall" || rec uninstall-dns-keys FAIL "before=$keys_before after=$keys_after"
cat "$EV/uninstall.txt" >> "$EV/mac.log"
[ $rc = 0 ] && rec uninstall-exit PASS "uninstall --yes exit 0" || rec uninstall-exit FAIL "exit $rc"
check uninstall-files "plist, binary, socket and log removed" bash -c "[ ! -e '$PLIST' ] && [ ! -e '$HBIN' ] && [ ! -e '$SOCK' ] && [ ! -e /var/log/$LABEL.log ]"
check uninstall-unloaded "launchd no longer has the helper" bash -c "! sudo launchctl print system/$LABEL >/dev/null 2>&1"
check uninstall-process "helper process gone" bash -c "! ps -p $HPID >/dev/null"
start
j=$(wait_l3 userspace); ok=$?
[ $ok = 0 ] && rec uninstall-fallback PASS "after uninstall the daemon falls back to userspace" || rec uninstall-fallback FAIL "$j"
stop

cp "$CFG"/daemon.log "$EV/" 2>/dev/null
log "results: $(grep -c ' PASS ' "$EV/results.txt") pass, $fails fail"
[ $fails = 0 ]
