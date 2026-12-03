#!/usr/bin/env bash
# The L3 inbound filter on two real machines, both arms: a peer reaches a port
# this device shares, and does not reach one it does not.
#
#   scripts/demo/access-filter.sh HOST_A HOST_B BIN
#
# HOST_A and HOST_B are devices this machine can `tunlion exec` into (leased
# Linux runners with passwordless sudo and no kernel tunlion0 of their own).
# BIN is the tunlion binary under test, already at that path on both.
#
# Each side runs a throwaway daemon as root (the kernel TUN needs it) with its
# own config dir and HOME under $W, so nothing touches the host's own tunlion,
# its sshd or its home directory. A owns a fresh identity; B joins it.
#
# On A: an HTTP listener on every address, port 8766, NOT shared; and one on
# 127.0.0.1:8768 shared over the overlay as port 8767 (`tunlion expose`).
# A holds the owner key, so it is explicit-only by default.
#
#   1. B -> A:8767 (shared)      must answer over v6 (`expose` listens on
#      v6 only), and on v4 reach A's stack (refused at once, not dropped)
#   2. B -> A:8766 (not shared)  must not connect  (denied arm), v4 and v6
#   3. A's `status --json` counts the drops, per peer and reason
#   4. A sets explicit-only off; B -> A:8766 now answers: the denial was the
#      filter, not routing or a host firewall (control arm)
#
# Exit 0 only when every arm holds. Watchable in tmux: each step says what it
# does and what it saw.
set -uo pipefail
A=${1:?HOST_A}; B=${2:?HOST_B}; BIN=${3:?BIN}
W=/tmp/tl-access-demo
FAILS=0
bold() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
ok() { printf '  \033[32mPASS\033[0m %s\n' "$*"; }
bad() { printf '  \033[31mFAIL\033[0m %s\n' "$*"; FAILS=$((FAILS + 1)); }
on() { local h=$1; shift; tunlion exec "$h" -- bash -c "$*" 2>/dev/null | tr -d '\r'; }
# Root, with this demo's own config dir and HOME.
T() { echo "sudo env HOME=$W/home TUNLION_CONFIG_DIR=$W/cfg TUNLION_COLOR=never $BIN $*"; }

cleanup() {
  for h in "$A" "$B"; do
    # The bracket keeps pgrep from matching this very command line.
    on "$h" "for p in \$(pgrep -f '^$BIN up'); do sudo kill \$p; done; for p in \$(pgrep -f '[h]ttp.server 876'); do sudo kill \$p; done; sleep 1; sudo rm -rf $W; test ! -e $W && echo clean" >/dev/null
  done
}
trap cleanup EXIT

bold "0. fresh state on $A and $B ($BIN)"
cleanup
for h in "$A" "$B"; do
  on "$h" "mkdir -p $W/home $W/cfg && $BIN --version && sha256sum $BIN | cut -c1-16 && ! ip link show tunlion0 >/dev/null 2>&1 && echo 'tunlion0 free'"
done

bold "1. A: a new identity, kernel L3, two listeners (8766 private, 8767 shared)"
on "$A" "$(T init --yes --name demo-a --recovery-file $W/rec.txt) | tail -1; $(T set l3-mode kernel) | tail -1"
on "$A" "cd $W && (setsid nohup python3 -m http.server 8766 --bind :: >$W/private.log 2>&1 </dev/null &) ; mkdir -p $W/shared && cd $W/shared && echo shared-ok >index.html && (setsid nohup python3 -m http.server 8768 --bind 127.0.0.1 >$W/shared.log 2>&1 </dev/null &); echo listeners up"
on "$A" "$(T expose 8767 --to 127.0.0.1:8768) | tail -1"
on "$A" "setsid nohup $(T up --dir $W/drop) >$W/up.log 2>&1 </dev/null & echo daemon started"
for _ in $(seq 1 45); do
  st=$(on "$A" "$(T addr --json)" | python3 -c 'import json,sys
try:
    d=json.load(sys.stdin); l=d.get("l3") or {}
    print(l.get("state"), l.get("mode"), d.get("overlayV4"), d.get("overlayV6"))
except Exception: print("none")' 2>/dev/null)
  case "$st" in "ready kernel "*) break ;; esac
  sleep 2
done
read -r _ _ AV4 AV6 <<<"$st"
[ -n "${AV6:-}" ] && [ "$AV6" != None ] && ok "A ready, kernel L3, overlay $AV4 / $AV6" || { bad "A never became ready: $st"; exit 1; }

bold "2. B joins A's fleet and brings its own kernel L3 up"
on "$A" "$(T add --for device --name demo-b --expires 2h --out $W/inv.key --yes) | tail -1; sudo cat $W/inv.key" | tail -1 >/dev/null
INV=$(on "$A" "sudo base64 -w0 $W/inv.key")
on "$B" "echo $INV | base64 -d > $W/inv.key && chmod 600 $W/inv.key && sudo chown root $W/inv.key && $(T join --invite-file $W/inv.key --name demo-b --yes) 2>&1 | tail -2; $(T set l3-mode kernel) | tail -1"
on "$B" "setsid nohup $(T up --dir $W/drop) >$W/up.log 2>&1 </dev/null & echo daemon started"
for _ in $(seq 1 60); do
  on "$B" "ping -c1 -W1 $AV4 >/dev/null 2>&1 && echo up" | grep -q up && break
  sleep 2
done
on "$B" "ping -c1 -W2 $AV4 >/dev/null" && ok "B reaches A over the overlay (ping $AV4)" || { bad "no overlay path from B to A"; on "$B" "tail -20 $W/up.log"; exit 1; }

curl_from_b() { on "$B" "curl -sS -g --max-time ${3:-4} -o /dev/null -w '%{http_code}' http://$1:$2/ 2>&1 | tail -c 120; echo"; }

bold "3. allowed arm: B -> A:8767, a port A shares"
code=$(curl_from_b "[$AV6]" 8767)
[ "${code:0:3}" = 200 ] && ok "[$AV6]:8767 answered 200" || bad "[$AV6]:8767 got '$code'"
# `expose` listens on the v6 overlay address only, so on v4 the filter lets the
# SYN through and A's own stack refuses it at once; a dropped SYN times out.
code=$(curl_from_b "$AV4" 8767)
case "$code" in *"(7)"*) ok "$AV4:8767 passed the filter and was refused by A (expose listens on v6 only)" ;;
  *) bad "$AV4:8767 got '$code'" ;; esac

bold "4. denied arm: B -> A:8766, listening on every address but not shared"
on "$A" "curl -s -o /dev/null -w 'on A itself: %{http_code}\n' --max-time 3 http://127.0.0.1:8766/"
for addr in "$AV4" "[$AV6]"; do
  code=$(curl_from_b "$addr" 8766)
  case "$code" in 200*) bad "$addr:8766 answered: the filter let it through" ;; *) ok "$addr:8766 did not connect ($code)" ;; esac
done

bold "5. A counts the drops (status --json, l3.access)"
on "$A" "$(T status --json)" | python3 -c 'import json,sys
d=json.load(sys.stdin); a=(d.get("l3") or {}).get("access") or {}
print("  ", json.dumps(a)); sys.exit(0 if any((v or {}).get("port") for v in (a.get("drops") or {}).values()) else 1)' \
  && ok "port drops recorded for B" || bad "no port drops recorded"

bold "6. control arm: A turns explicit-only off; its fleet now reaches what listens"
on "$A" "$(T set explicit-only off) | tail -1"
sleep 5
code=$(curl_from_b "$AV4" 8766)
[ "${code:0:3}" = 200 ] && ok "$AV4:8766 answers once A opens it (the denial was the filter)" || bad "$AV4:8766 still '$code' with explicit-only off"

bold "result"
if [ "$FAILS" -eq 0 ]; then echo "  every arm held"; else echo "  $FAILS check(s) failed"; on "$A" "tail -30 $W/up.log"; fi
exit "$FAILS"
