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
#   inbound     from the owner's Linux device: an exposed port answers, and so
#               does an unexposed listener on the tunlion interface (the
#               owner's own devices need no `expose`, by design). From a
#               device that is NOT the owner's (a group-key member in a
#               namespace on the Linux runner): the same listener is
#               refused, the non-owner's daemon counts the packets as
#               unrouted (a group-key member has no overlay route) and this
#               Mac delivers nothing from it. Control: `set explicit-only on`
#               takes the owner's reach to the unexposed listener away (the
#               exposed port still answers), `auto` (this member's default,
#               off) gives it back; the non-owner is refused throughout
#   security    a non-owner uid and root are refused by the socket check; a
#               second session is refused while the daemon holds one; an idle
#               connection is closed; after `down` frees the session: public
#               prefixes, defaults, reserved ranges and overlap with an
#               existing route elsewhere are refused, that route cannot be
#               deleted; private and overlay routes are the control; the
#               default route is untouched
#   names       the owner-signed mesh label and local mesh name (set and
#               signed on the Linux owner; this Mac, a member, runs no
#               `setup`) reach the system resolver
#               through the helper (`dns set`): `scutil --dns` has a resolver
#               for it at the responder, and ping by bare name and by
#               <name>.<mesh> reaches this Mac and the Linux peer; the helper
#               refuses `dns` before `open`, a public domain, a special-use
#               name, a domain another resolver handles and one the host
#               searches; the mesh domain is the LAST search domain; the key
#               goes when the connection does
#   exit        the Linux owner is a real exit node: on and off three times,
#               the daemon and the helper SIGKILLed with it on; the routing
#               table, `status` and the public address agree after every
#               step (scripts/macos-utun-helper-exit.sh)
#   teardown    `down` removes the utun and its routes; `uninstall --yes`
#               removes the helper and its log; the next daemon falls back
#
#   $1 = tunlion binary   $2 = work dir   $3 = invite dir (from the Linux job)
set -uo pipefail
BIN="$1"; WORK="$2"; INV="$3"
# shellcheck source=cli/tests/lib/wait_log.sh
source "$(cd "$(dirname "$0")" && pwd)/../cli/tests/lib/wait_log.sh"
EV="$WORK/evidence"; CFG="$WORK/config"; H="$WORK/home"
trap 'cp "$CFG"/daemon.log "$EV/" 2>/dev/null' EXIT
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
# The owner's mesh label and the local mesh name the owner signed.
OWNER_LABEL=$(cat "$INV/mesh-label.txt"); MESH=$(cat "$INV/mesh-name.txt")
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
# The owner's owned join key: the daemon redeems it on `up` and this Mac is one
# of the owner's devices, under the name the key carries.
TUNLION_JOIN_KEY="$(cat "$INV/mac.key")" T up --detach >>"$EV/mac.log" 2>&1 || { rec join FAIL "up with the owned join key"; exit 1; }
stop
# No explicit-only setting: this Mac is one of the owner's devices and holds no
# owner key, so `auto` is off and the owner's devices reach what listens here.
# The inbound control below turns it on and back to auto.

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
curl -fsS --max-time 15 -g "http://[$PEER_V6]:8766/claimed" >/dev/null 2>&1 || log "could not report the claim"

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
# Bounded (macOS has no timeout(1)): a command that hangs fails its check and
# the run goes on, instead of sitting until the job's 90 minutes run out.
bounded() { local s=$1; shift; perl -e 'alarm shift; exec @ARGV' "$s" "$@"; }
bounded 120 env HOME="$H" TUNLION_CONFIG_DIR="$CFG" TUNLION_COLOR=never TUNLION_NONINTERACTIVE=1 "$BIN" expose 8081 --to 127.0.0.1:9081 --peer mine </dev/null >>"$EV/mac.log" 2>&1
erc=$?; [ "$erc" -ge 128 ] && rec expose-bounded FAIL "expose 8081 did not return in 120 s (rc $erc)"
sleep 4
rc=$(probe 8081); [ "$rc" = 0 ] && rec inbound-allowed PASS "peer reaches exposed :8081 (curl rc 0)" || rec inbound-allowed FAIL "curl rc $rc"
# Diagnostic only: whether a local app reaches this Mac's own overlay address.
{ netstat -rn -f inet6 | grep -i "fdf1\|lo0" | head -20; curl -sS -v --max-time 5 -g "http://[$MY_V6]:8082/" ; } > "$EV/local-self.txt" 2>&1
log "local self-connect to [$MY_V6]:8082 rc=$?"
# The same unexposed :8082 listener from both sides. The owner's own device
# reaches it with no `expose` (services on the tunlion interface are the
# owner's devices' to reach); a device that is not the owner's must not.
outsider() { curl -fsS --max-time 40 -g "http://[$PEER_V6]:8766/outsider/$MY_V6/$1" > "$EV/outsider-$2.json" 2>&1; json "d[\"rc\"]" < "$EV/outsider-$2.json"; }
# What this Mac delivered from devices that are not the owner's own. The
# counters are keyed by the sender's device key (a link not yet proven is
# `link:<pid>`, and counts as not the owner's); the owner's own devices are
# the rows `devices --json` lists as enrolled by the owner. Never by name: a
# link verified after its birth changes its name, never its key.
others_rx() { T devices --json > "$EV/devices-own.json" 2>/dev/null; T status --json 2>/dev/null | python3 -c '
import json,sys
rx = ((json.load(sys.stdin).get("l3") or {}).get("access") or {}).get("rx") or {}
d = json.load(open(sys.argv[1]))
rows = ((d.get("data") or {}).get("devices") or d.get("devices") or []) if isinstance(d, dict) else d
own = {r.get("key") for r in rows if isinstance(r, dict) and ((r.get("membership") or {}).get("by") == "owner")}
print(sum(int(v.get("delivered", 0)) for k, v in rx.items() if k not in own))' "$EV/devices-own.json"; }
rc=$(probe 8082); [ "$rc" = 0 ] && rec inbound-owner-unexposed PASS "the owner's device reaches the unexposed :8082 listener (curl rc 0)" || rec inbound-owner-unexposed FAIL "curl rc '$rc'"
o0=$(others_rx)
orc=$(outsider 8082 denied)
# Every refusal below counts only with the non-owner joined and its L3 up:
# a peer that is simply down is refused by anything.
OUT_OK=""
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if d.get("joined")=="ok" and d.get("state")=="ready" else 1)' "$EV/outsider-denied.json" 2>/dev/null && OUT_OK=1
[ -n "$OUT_OK" ] \
  && rec inbound-outsider-ready PASS "the non-owner joined the owner's mesh with a group key, its L3 ready ($(json 'd["mode"], d["role"]' < "$EV/outsider-denied.json"))" \
  || rec inbound-outsider-ready FAIL "$(head -c 600 "$EV/outsider-denied.json")"
[ -n "$OUT_OK" ] && [ -n "$orc" ] && [ "$orc" != 0 ] && rec inbound-denied PASS "the non-owner is refused at the same :8082 listener (curl rc $orc)" || rec inbound-denied FAIL "curl rc '$orc'"
o1=$(others_rx)
nr=$(json '"%s %s" % (d["no_route_before"], d["no_route_after"])' < "$EV/outsider-denied.json" 2>/dev/null)
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); b,a=d.get("no_route_before"),d.get("no_route_after"); sys.exit(0 if isinstance(b,int) and isinstance(a,int) and a>b else 1)' "$EV/outsider-denied.json" 2>/dev/null \
  && [ -n "$OUT_OK" ] && [ "${o1:-x}" = "${o0:-y}" ] \
  && rec inbound-denied-gate PASS "no overlay route between the non-owner and this Mac: its daemon counted the packets unrouted ($nr), this Mac delivered nothing from it ($o0 -> $o1)" \
  || rec inbound-denied-gate FAIL "non-owner unrouted $nr; this Mac delivered from others $o0 -> $o1"
T status --json > "$EV/status-after-denied.json" 2>&1
# Control: the same listeners with only this Mac's explicit-only setting
# changed. On, the owner's devices reach only what this Mac shares: the
# unexposed :8082 is refused while the exposed :8081 still answers (the
# refusal is the setting, not a dead listener or link). Back to auto (off on a
# member), :8082 answers again. The non-owner has no overlay route either way.
T set explicit-only on >>"$EV/mac.log" 2>&1 || rec setup FAIL "set explicit-only on"
sleep 6
rc=$(probe 8082); erc=$(probe 8081); orc=$(outsider 8082 explicit-on)
[ -n "$OUT_OK" ] && [ -n "$rc" ] && [ "$rc" != 0 ] && [ "$erc" = 0 ] && [ -n "$orc" ] && [ "$orc" != 0 ] && rec inbound-explicit-only-on PASS "explicit-only on: the owner's device is refused at the unexposed :8082 (rc $rc) and reaches the exposed :8081 (rc 0); the non-owner is refused (rc $orc)" || rec inbound-explicit-only-on FAIL "owner :8082 rc '$rc', owner :8081 rc '$erc', non-owner rc '$orc'"
T set explicit-only auto >>"$EV/mac.log" 2>&1 || rec setup FAIL "set explicit-only auto"
sleep 6
rc=$(probe 8082); orc=$(outsider 8082 again); o2=$(others_rx)
[ -n "$OUT_OK" ] && [ "$rc" = 0 ] && [ -n "$orc" ] && [ "$orc" != 0 ] && [ "${o2:-x}" = "${o0:-y}" ] && rec inbound-explicit-only-auto PASS "explicit-only back to auto: the owner's device reaches :8082 again (rc 0), the non-owner is still refused (rc $orc, delivered from others $o0 -> $o2)" || rec inbound-explicit-only-auto FAIL "owner rc '$rc', non-owner rc '$orc', delivered from others $o0 -> $o2"
T status --json > "$EV/status-after-controls.json" 2>&1
kill $S2 2>/dev/null; wait $S2 2>/dev/null  # no job notice in the next file

# ---- names: the owner's mesh label and local mesh name, as a member, by the helper ---
# No `setup` here: this Mac is one of the owner's devices and reads the
# owner-signed names it was given.
T status --json > "$EV/status-names.json" 2>&1
LABEL=$(/usr/bin/python3 -c 'import json,sys; print((json.load(open(sys.argv[1])).get("names") or {}).get("label") or "")' "$EV/status-names.json")
[ -n "$OWNER_LABEL" ] && [ "$LABEL" = "$OWNER_LABEL" ] && rec names-label PASS "as a member this Mac has the owner's mesh label $LABEL, with no setup" || rec names-label FAIL "label '$LABEL', the owner's '$OWNER_LABEL'"
LABEL="$OWNER_LABEL"
for _ in $(seq 1 45); do grep -Eq "domain +: $LABEL\$" <<<"$(scutil --dns)" && break; sleep 2; done
check names-label-registered "scutil --dns has a resolver for the label $LABEL at the responder" \
  bash -c "scutil --dns | awk '/^resolver/{d=0;n=0} /domain +: $LABEL\$/{d=1} /nameserver.*fdf1:1af7:c30d::53/{n=1} d&&n{f=1} END{exit !f}'"
for _ in $(seq 1 45); do grep -Eq "domain +: $MESH\$" <<<"$(scutil --dns)" && break; sleep 2; done
scutil --dns > "$EV/scutil-dns.txt"
for d in "$LABEL" "$MESH"; do
  check "names-registered-$d" "scutil --dns has a resolver for $d at the responder" \
    bash -c "awk '/^resolver/{d=0;n=0} /domain +: $d\$/{d=1} /nameserver.*fdf1:1af7:c30d::53/{n=1} d&&n{f=1} END{exit !f}' '$EV/scutil-dns.txt'"
done
T status --json > "$EV/status-names-local.json" 2>&1
check names-local-name "as a member this Mac has the owner-signed local mesh name $MESH" /usr/bin/python3 -c \
  'import json,sys; sys.exit(0 if (json.load(open(sys.argv[1])).get("names") or {}).get("local_name")==sys.argv[2] else 1)' "$EV/status-names-local.json" "$MESH"
check names-search "b.$LABEL is a search domain (bare names); neither $LABEL nor $MESH nor b.$MESH is" \
  bash -c "grep -Eq 'search domain.*: b\.$LABEL\$' '$EV/scutil-dns.txt' && ! grep -Eq 'search domain.*: (b\.)?$MESH\$|search domain.*: $LABEL\$' '$EV/scutil-dns.txt'"
# ...and the last one: the host's own search domains are tried first.
check names-search-last "b.$LABEL comes after every other search domain" \
  bash -c "awk '/^resolver #1/{r=1;next} /^resolver/{r=0} r&&/search domain/{last=\$NF} END{exit !(last==\"b.$LABEL\")}' '$EV/scutil-dns.txt'"
# This Mac's own names: resolved by the system to its own overlay address (a
# Mac does not answer a ping to its own utun address, so it is not pinged).
for n in "$MAC_NAME.$LABEL" "$MAC_NAME.$MESH" "$MAC_NAME"; do
  check "names-self-$n" "the system resolves $n to this Mac's overlay address" \
    bash -c "dscacheutil -q host -a name '$n' | tee -a '$EV/names-self.txt' | grep -q 'ipv6_address: $MY_V6'"
done
# The Linux peer: resolved AND reached, by its bare and its full names.
for n in "$PEER_NAME.$LABEL" "$PEER_NAME.$MESH" "$PEER_NAME"; do
  check "names-ping-$n" "ping6 $n resolves to the peer's overlay address and answers" \
    bash -c "ping6 -c1 -i1 '$n' 2>&1 | tee -a '$EV/names-ping.txt' | grep -q 'from $PEER_V6'"
done
# Named services: the peer shares its probe port as `probe`. The system
# resolves the service name (bare, and under its device) to the peer, and
# http://probe/ with no port reaches the shared port through the peer's
# front door, byte-exact.
for n in probe "probe.$PEER_NAME.$LABEL"; do
  check "names-service-$n" "the system resolves the service name $n to the peer's overlay address" \
    bash -c "for _ in \$(seq 1 30); do dscacheutil -q host -a name '$n' | tee -a '$EV/names-service.txt' | grep -q 'ipv6_address: $PEER_V6' && exit 0; sleep 2; done; exit 1"
done
check names-service-port-implied "http://probe/ reaches the peer's shared port with no port given" \
  bash -c "[ \"\$(env -u http_proxy -u https_proxy -u all_proxy curl -fsS --max-time 20 http://probe/token.txt | shasum -a 256 | cut -d' ' -f1)\" = \"\$(cat '$INV/token.sha256')\" ]"
check names-service-unknown "a name the peer does not share is answered in one sentence, never hung" \
  bash -c "env -u http_proxy -u https_proxy -u all_proxy curl -sS --max-time 20 -g 'http://[$PEER_V6]/' -H 'Host: nothing-here' | tee -a '$EV/names-service.txt' | grep -q 'is not a service this device shares with you'"

# ---- chaos: SIGKILL with a live remote exec child, and a second address owner --
# wait_log (cli/tests/lib/wait_log.sh) follows the daemon log over a private
# FIFO with read -t; no sleep, poll or process-substitution $!.
chaos_start() {
  CHAOS_FROM=$(( $(wc -l < "$CFG/daemon.log" 2>/dev/null || echo 0) + 1 ))
  env HOME="$H" TUNLION_CONFIG_DIR="$CFG" TUNLION_L2=1 TUNLION_LOG=debug TUNLION_COLOR=never TUNLION_NONINTERACTIVE=1 \
    "$BIN" up --dir "$WORK/drop" >>"$CFG/daemon.log" 2>&1 </dev/null &
  CHAOS_DPID=$!
}
# Names reach this host's lookups: tunlion's own verdict (`status --json`
# names.system_wide, the one decision doctor and the daemon also read), never
# the wording of a log line.
names_wide_within() { # secs
  local i
  for i in $(seq 1 $(( $1 * 2 ))); do
    [ "$(T status --json 2>/dev/null | json '(d.get("names") or {}).get("system_wide")' 2>/dev/null)" = True ] && return 0
    sleep 0.5
  done
  return 1
}
chaos_ready() { # from-line
  wait_log "$CFG/daemon.log" "$1" 'L3 overlay .* on tunlion0' 60 \
    && wait_log "$CFG/daemon.log" "$1" 'L3 route to' 60 \
    && names_wide_within 60 \
    && wait_log "$CFG/daemon.log" "$1" "names: '${PEER_NAME}' served on this host" 60
}
chaos_route_live() { # [max seconds]: one HTTP GET by overlay IP, same validated token
  local secs="${1:-20}" got
  got=$(env -u http_proxy -u https_proxy -u all_proxy curl -fsS --max-time "$secs" -g "http://[$PEER_V6]:8766/token.txt" | shasum -a 256 | cut -d' ' -f1)
  [ -n "$got" ] && [ "$got" = "$(cat "$INV/token.sha256")" ]
}
chaos_bound_left() { # T0 milliseconds: whole seconds left inside the 30s bound
  local start="$1"
  local left=$(( 30000 - ($(monotonic_ms) - start) ))
  [ "$left" -gt 1000 ] || return 1
  printf '%s\n' $(( (left + 999) / 1000 ))
}
chaos_ping() { # seconds
  local out rc
  out=$(bounded "$1" ping6 -c1 -i1 "$PEER_NAME" 2>&1); rc=$?
  printf '%s\n' "$out" > "$EV/chaos-ping.txt"
  [ "$rc" = 0 ] && grep -q "from $PEER_V6" <<<"$out"
}
chaos_cleanup() {
  [ -n "${CHILD_PID:-}" ] && kill -9 "$CHILD_PID" 2>/dev/null || true
  [ -n "${HOLDER_PID:-}" ] && kill -9 "$HOLDER_PID" 2>/dev/null || true
  if [ "${CHAOS_DIR_CREATED:-0}" = 1 ]; then rm -rf "$CHAOS_DIR"; fi
}
trap 'chaos_cleanup; cp "$CFG"/daemon.log "$EV/" 2>/dev/null' EXIT

# The one-run probe secret comes only from the private invitation artifact.
# Its hash selects a private temp directory on the Mac; the secret itself is
# never logged, placed in a URL, or accepted as a request parameter.
CHAOS_DIR_CREATED=0
CHAOS_SECRET=$(cat "$INV/chaos.secret" 2>/dev/null || true)
if [ -z "$CHAOS_SECRET" ]; then
  rec chaos-secret FAIL "private invitation artifact has no chaos secret"
  CHAOS_SECRET=unavailable
else
  rec chaos-secret PASS "one-run granular secret read from the private invitation artifact"
fi
CHAOS_HASH=$(printf '%s' "$CHAOS_SECRET" | shasum -a 256 | cut -c1-32)
CHAOS_DIR="/private/tmp/tl-chaos-$CHAOS_HASH"
if (umask 077; mkdir "$CHAOS_DIR" 2>/dev/null); then
  CHAOS_DIR_CREATED=1
else
  rec chaos-private-dir FAIL "could not create private chaos temp directory"
fi

T down --yes >>"$EV/mac.log" 2>&1 || true
chaos_start
if chaos_ready "$CHAOS_FROM" && chaos_route_live 20 && chaos_ping 20; then
  rec chaos-baseline-ping PASS "ping6 $PEER_NAME by system name answered from $PEER_V6 before SIGKILL"
else
  rec chaos-baseline-ping FAIL "before SIGKILL: $(tail -5 "$EV/chaos-ping.txt" 2>/dev/null)"
fi

CHILD_FIFO="$CHAOS_DIR/fifo"
mkfifo "$CHILD_FIFO" 2>/dev/null || true
MAC_KEY=$(python3 -c 'import sys; print(open(sys.argv[1],"rb").read()[-32:].hex())' "$CFG/overlay.ed25519")
gfrom=$(( $(wc -l < "$CFG/daemon.log") + 1 ))
grant=$(curl -fsS --max-time 15 -H "X-Chaos-Secret: $CHAOS_SECRET" -g "http://[$PEER_V6]:8766/chaos/grant/$MAC_KEY" 2>&1); grc=$?
if [ "$grc" = 0 ] && [ "$grant" = "ok" ] && wait_log "$CFG/daemon.log" "$gfrom" 'access store: [0-9]+ object\(s\) applied from' 60; then
  rec chaos-grant PASS "owner signed shell for itself on the Mac; Mac applied the grant"
else
  rec chaos-grant FAIL "grant rc=$grc reply='$grant'"
fi
exec_reply=$(curl -fsS --max-time 15 -X POST -H "X-Chaos-Secret: $CHAOS_SECRET" -g "http://[$PEER_V6]:8766/chaos/exec" 2>&1); erc=$?
if [ "$erc" = 0 ]; then
  CHILD_PID=$(bounded 60 /bin/cat "$CHILD_FIFO" 2>/dev/null | tr -d '\r\n')
else
  CHILD_PID=""
fi
case "$CHILD_PID" in
  ''|*[!0-9]*) rec chaos-remote-child FAIL "no remote exec child pid (exec reply '$exec_reply')"; CHILD_PID="";;
  *) if kill -0 "$CHILD_PID" 2>/dev/null; then
       lsof -nP -p "$CHILD_PID" > "$EV/chaos-child-fds.txt" 2>&1 || true
       rec chaos-remote-child PASS "remote exec child $CHILD_PID is alive on the Mac"
       if grep -qi 'utun_control' "$EV/chaos-child-fds.txt"; then
         rec chaos-child-no-inherited-fd FAIL "remote exec child $CHILD_PID inherited the utun fd"
       else
         rec chaos-child-no-inherited-fd PASS "remote exec child $CHILD_PID has no inherited utun fd"
       fi
     else
       rec chaos-remote-child FAIL "remote exec child $CHILD_PID gone before SIGKILL"
     fi;;
esac

if [ -n "$CHILD_PID" ]; then
  DPID=$(daemon_pid)
  T0=$(monotonic_ms)
  kill -9 "$DPID" 2>/dev/null
  wait "$CHAOS_DPID" 2>/dev/null
  kill -0 "$CHILD_PID" 2>/dev/null && rec chaos-child-survived-kill PASS "child $CHILD_PID outlived daemon $DPID SIGKILL" || rec chaos-child-survived-kill FAIL "child did not survive daemon SIGKILL"
  chaos_start
  if wait_log "$CFG/daemon.log" "$CHAOS_FROM" 'ended [0-9]+ remote command\(s\) a previous daemon left running' 60; then
    rec chaos-leftover-sweep PASS "the restarted daemon swept the recorded exec leader"
  else
    rec chaos-leftover-sweep FAIL "the restarted daemon never logged the leftover sweep: $(tail -10 "$CFG/daemon.log")"
  fi
  kill -0 "$CHILD_PID" 2>/dev/null && rec chaos-child-survived-sweep PASS "setsid child $CHILD_PID survived the restart sweep" || rec chaos-child-survived-sweep FAIL "the sweep killed the escaped child"
  if chaos_ready "$CHAOS_FROM" && left=$(chaos_bound_left "$T0") && chaos_route_live "$left" && chaos_ping 20; then
    T1=$(monotonic_ms); elapsed=$((T1 - T0))
    if [ "$elapsed" -le 30000 ]; then
      rec chaos-ping-by-name PASS "ping6 $PEER_NAME by system name answered from $PEER_V6 ${elapsed}ms after SIGKILL (bound 30000ms)"
    else
      rec chaos-ping-by-name FAIL "ping6 $PEER_NAME answered after ${elapsed}ms, past 30000ms"
    fi
  else
    rec chaos-ping-by-name FAIL "no kernel L3/name answer after restart: $(tail -8 "$EV/chaos-ping.txt" 2>/dev/null)"
  fi
  kill -9 "$CHILD_PID" 2>/dev/null || true
  CHILD_PID=""
fi

# A second interface holds our overlay address after its owner is gone: a
# holder takes the helper's utun fd, closes the connection, and keeps the fd.
# Protocol 3 (18926687b) requests: open <v6>/128 1280 -> ok utunN + fd, then
# addr <v4>/32 -> ok.  The old helper leaves our addresses on that utun, so the
# next daemon's open is refused ("already on another interface").  The helper
# that owns its utun destroys it when the connection ends (even while the
# holder's fd is open), so the restarted daemon gets the address.
T down --yes >>"$EV/mac.log" 2>&1 || true
wait "$CHAOS_DPID" 2>/dev/null || true
cat > "$WORK/chaos-holder.py" <<'PY'
import array, os, signal, socket, sys
sock, v6, v4, fifo = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sock)
def line():
    b = b""
    while not b.endswith(b"\n"):
        c = s.recv(1)
        if not c: break
        b += c
    return b.decode().strip()
s.sendall(("open %s/128 1280\n" % v6).encode())
msg, anc, _, _ = s.recvmsg(4096, socket.CMSG_SPACE(16))
fds = [c[2] for c in anc if c[0] == socket.SOL_SOCKET and c[1] == socket.SCM_RIGHTS]
fd = None
if fds:
    a = array.array("i")
    a.frombytes(fds[0][:len(fds[0]) - len(fds[0]) % a.itemsize])
    fd = a[0]
if not msg.startswith(b"ok utun") or fd is None:
    with open(fifo, "w") as f: f.write("open-failed %r\n" % msg)
    sys.exit(2)
s.sendall(("addr %s/32\n" % v4).encode())
reply = line()
if reply != "ok":
    with open(fifo, "w") as f: f.write("addr-failed %s\n" % reply)
    sys.exit(2)
s.shutdown(socket.SHUT_WR)
while s.recv(256):
    pass
s.close()
with open(fifo, "w") as f:
    f.write(str(os.getpid()) + "\n")
signal.pause()
PY
HOLDER_FIFO="$CHAOS_DIR/holder.fifo"
mkfifo "$HOLDER_FIFO" 2>/dev/null || true
python3 "$WORK/chaos-holder.py" "$SOCK" "$MY_V6" "$MY_V4" "$HOLDER_FIFO" >"$EV/holder.log" 2>&1 &
HOLDER_PID=$!
HOLD_LINE=$(bounded 30 /bin/cat "$HOLDER_FIFO" 2>/dev/null | tr -d '\r\n')
case "$HOLD_LINE" in
  ''|*[!0-9]*) rec chaos-second-owner-hold FAIL "holder did not own a utun: $HOLD_LINE"; HOLDER_PID="";;
  *) rec chaos-second-owner-hold PASS "holder pid $HOLD_LINE still owns $MY_V6 on a utun after the helper session ended";;
esac
if [ -n "${HOLDER_PID:-}" ]; then
  T0=$(monotonic_ms)
  chaos_start
  if chaos_ready "$CHAOS_FROM" && left=$(chaos_bound_left "$T0") && chaos_route_live "$left" && chaos_ping 20; then
    T1=$(monotonic_ms); elapsed=$((T1 - T0))
    if [ "$elapsed" -le 30000 ]; then
      rec chaos-second-owner PASS "ping6 $PEER_NAME by name answered ${elapsed}ms after the second owner existed (bound 30000ms)"
    else
      rec chaos-second-owner FAIL "answered after ${elapsed}ms, past 30000ms"
    fi
  else
    rec chaos-second-owner FAIL "daemon did not reclaim the address while the second owner's fd stayed open: $(tail -8 "$CFG/daemon.log")"
  fi
  kill -9 "$HOLDER_PID" 2>/dev/null || true
  wait "$HOLDER_PID" 2>/dev/null || true
  HOLDER_PID=""
fi

# ---- exit: this Mac uses the Linux owner as its exit node -------------------------
# shellcheck source=scripts/macos-utun-helper-exit.sh
source "$(cd "$(dirname "$0")" && pwd)/macos-utun-helper-exit.sh"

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
kill $S1 2>/dev/null
stop
check teardown-utun "down removes $UTUN" bash -c "! ifconfig -l | tr ' ' '\\n' | grep -qx '$UTUN'"
check teardown-routes "down removes the overlay routes" bash -c "! netstat -rn | grep -q 'fdf1:1af7:c30d::/48'"
check teardown-dns "down removes $LABEL, $MESH and b.$LABEL from the resolver" bash -c "! scutil --dns | grep -Eq 'domain.*: (b\.)?($MESH|$LABEL)\$'"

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
[[ "${replies[15]}" == err* ]] && grep -q '^10\.20/16 .*lo0' <<<"$(netstat -rn -f inet)" && rec sec-existing-not-deleted PASS "the pre-existing route cannot be deleted and is still there: ${replies[15]}" || rec sec-existing-not-deleted FAIL "${replies[15]}"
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
for i in $(seq 20); do grep -Eq "domain.*: $ALIAS\$" <<<"$(scutil --dns)" && break; sleep 0.5; done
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
