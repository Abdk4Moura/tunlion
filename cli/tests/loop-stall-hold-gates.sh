#!/usr/bin/env bash
# Live publication race: hold an actual built WebRTC candidate, invalidate the
# peer while it is held, then release it, and the daemon must still answer.
#
#   ACTION=peerleft, shutdown  the peer's sid leaves signaling: the candidate
#       toward it is discarded at apply, never installed (Conn::on_known_peer_left
#       retires the build).
#   ACTION=forget, freeze      the owner removes or freezes the device (owner
#       proof, confirmed with the recovery phrase): its sid is still there and
#       which device it is stays unknown until it proves itself, so the held
#       candidate may finish its transport, but it is never admitted: its
#       fleet-hello is refused as revoked, the link closes, and no link to it
#       opens again.
#
#   TUNLION_BIN=target/measure/tunlion TUNLION_TEST_VENV=venv/bin/python \
#     bash cli/tests/loop-stall-hold-gates.sh
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
BIN="${TUNLION_BIN:-$CLI_DIR/target/measure/tunlion}"
PORT=${PORT:-8143}
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-hold.XXXXXX")"
DA="$WORK/alpha"
HOLD_MS=${HOLD_MS:-8000}
ACTION=${ACTION:-forget}

source "$HERE/lib/fixture.sh"
trap fixture_cleanup EXIT
KNOWN_RED_ALLOW=()
for n in alpha bravo; do mkdir -p "$WORK/home-$n" "$WORK/$n-drop"; done
export HOME="$WORK/home-alpha"

# The direct-QUIC race loses: rung 1 blocked and hole-punching off (on by
# default, it races beside rung 1 and would win where STUN sees this host).
up_with_hold() { # dir log extra env...
  local dir="$1" log="$2"; shift 2
  env HOME="$WORK/home-$(basename "$dir")" TUNLION_CONFIG_DIR="$dir" \
    TUNLION_L2=1 TUNLION_LOG=debug \
    TUNLION_DIRECT_TEST_BLOCK=1 \
    TUNLION_HOLEPUNCH=0 \
    TUNLION_TEST_BUILD_HOLD_MS="$HOLD_MS" \
    "$@" \
    "$BIN" --server "$SERVER" up --dir "$WORK/$(basename "$dir")-drop" >"$log" 2>&1 &
  FIX_PIDS+=($!)
}

start_backend
init_owner "$DA"
# Owner acceptor, also holding its candidate.
up_with_hold "$DA" "$WORK/up.log"
sleep 2
enroll_delegate bravo
up_with_hold "$WORK/bravo" "$WORK/up-bravo.log"

# Wait for a candidate to actually be built and held.
held=0
for _ in $(seq 1 80); do
  if grep -q "BUILD-HOLD" "$WORK/up.log" "$WORK/up-bravo.log" 2>/dev/null; then held=1; break; fi
  sleep 0.5
done
[ "$held" = 1 ] || fixture_die "no build reached the hold point"

held_pid=$(grep -m1 -oP 'BUILD-HOLD peer=\K[^ ]+' "$WORK/up.log" "$WORK/up-bravo.log" 2>/dev/null | head -1 | sed 's/^[^:]*://')
[ -n "$held_pid" ] || fixture_die "BUILD-HOLD had no peer id"
before_alpha=$(grep -c "tunlion: ESTABLISH peer=$held_pid" "$WORK/up.log" 2>/dev/null || true)
before_bravo=$(grep -c "tunlion: ESTABLISH peer=$held_pid" "$WORK/up-bravo.log" 2>/dev/null || true)
echo "held: pid=$held_pid alpha_establish_before=$before_alpha bravo_establish_before=$before_bravo"

# Invalidate the peer while its candidate is held.
case "$ACTION" in
  forget)
    # Forgetting a device of the mesh is an owner removal: it queues here and
    # the owner confirms it, as access_freeze does for freeze.
    HOME="$WORK/home-alpha" access_owner_cmd env TUNLION_CONFIG_DIR="$DA" "$BIN" devices forget bravo -y \
      && HOME="$WORK/home-alpha" access_confirm "$DA" >"$WORK/forget.log" 2>&1 \
      || echo "forget failed: $(tail -3 "$WORK/forget.log" 2>/dev/null)"
    ;;
  peerleft)
    pid=$(pgrep -f "$WORK/bravo-drop" | head -1)
    [ -n "$pid" ] && kill -TERM "$pid" || echo "no bravo pid for peer-left"
    ;;
  shutdown)
    fs_bounded 20 env HOME="$WORK/home-bravo" TUNLION_CONFIG_DIR="$WORK/bravo" "$BIN" down -y >/dev/null 2>&1 || true
    ;;
  freeze)
    HOME="$WORK/home-alpha" access_freeze "$DA" "$WORK/bravo" >"$WORK/freeze.log" 2>&1 \
      || echo "freeze failed: $(tail -3 "$WORK/freeze.log")"
    ;;
  *) echo "unknown ACTION=$ACTION"; exit 2 ;;
esac
sleep $(( HOLD_MS / 1000 + 6 ))

after_alpha=$(grep -c "tunlion: ESTABLISH peer=$held_pid" "$WORK/up.log" 2>/dev/null || true)
after_bravo=$(grep -c "tunlion: ESTABLISH peer=$held_pid" "$WORK/up-bravo.log" 2>/dev/null || true)
echo "released: alpha_establish_after=$after_alpha bravo_establish_after=$after_bravo"

# The owner must not publish a link to the invalidated peer, and it must still
# answer its control socket.
case "$ACTION" in
  peerleft|shutdown)
    [ "$after_alpha" -le "$before_alpha" ] && ok "$ACTION held: no candidate installed after the sid left" \
      || bad "a held candidate installed after $ACTION (alpha)"
    ;;
  forget|freeze)
    refused=$(grep -n "refused fleet-hello from $held_pid: frozen or removed" "$WORK/up.log" | head -1 | cut -d: -f1)
    if [ "$after_alpha" -le "$before_alpha" ]; then
      ok "$ACTION held: no candidate installed after invalidation"
    elif [ -n "$refused" ]; then
      ok "$ACTION held: the candidate's hello was refused as revoked"
      if grep -q "link opened.*pid=$held_pid" <<<"$(tail -n +"$refused" "$WORK/up.log")"; then
        bad "a link to $held_pid opened again after the refusal"
      else
        ok "$ACTION held: no link to it opened after the refusal"
      fi
    else
      bad "a held candidate installed after $ACTION and was not refused as revoked (alpha)"
    fi
    ;;
esac
timeout 3 env HOME="$WORK/home-alpha" TUNLION_CONFIG_DIR="$DA" "$BIN" status --json >/dev/null 2>&1 \
  && ok "owner still answers after the held-build forget" \
  || bad "owner stopped answering after the held-build forget"

declare_known_red_summary
[ "$FAIL" -eq 0 ]
