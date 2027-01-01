#!/usr/bin/env bash
# The owner rehearsal's root helper: the network for its exit node step.
#
# An exit router on Linux forwards only with the kernel TUN, which needs
# CAP_NET_ADMIN. The rehearsal runs unprivileged, so this helper (installed
# as root, reached over ssh by a key that can run nothing else) builds a
# private network for one run and runs commands in it as the rehearsal's
# user with CAP_NET_ADMIN and CAP_NET_RAW only:
#
#   host --veth orh<ID>h 10.231.N.1/30-- [netns orh-<ID>-r: the router] --veth-- [netns orh-<ID>-t: 198.51.100.99]
#
# The router's tunlion0 lives in its own namespace, so the host's tunlion
# service and its tunlion0 are never touched; the exit-only target is
# reachable only through the router. Everything is removed by `down`.
#
#   exit-router.sh up ID                       make the namespaces (ID: 4 hex)
#   exit-router.sh run ID router|target -- ARGV run ARGV in a namespace (as the run user)
#   exit-router.sh down ID                     kill what runs there, remove it all
#   exit-router.sh sweep                       remove every orh-* left behind
#   exit-router.sh install PUBKEY_FILE USER    (root, once) install this helper and
#                                              allow USER's key to run only it
set -euo pipefail

SELF_INSTALLED=/usr/local/sbin/owner-rehearsal-root
RUN_USER_FILE=/etc/owner-rehearsal-root.user

die() { echo "exit-router: $*" >&2; exit 2; }

# Reached through a forced ssh command: the words come from the client.
if [ -n "${SSH_ORIGINAL_COMMAND:-}" ]; then
  # shellcheck disable=SC2086
  set -- $SSH_ORIGINAL_COMMAND
fi
[ $# -ge 1 ] || die "usage: up|run|down|sweep|install"
cmd=$1; shift

valid_id() { [[ "${1:-}" =~ ^[0-9a-f]{4}$ ]] || die "bad run id '${1:-}'"; }
names() {
  ID=$1; N=$((16#${ID:0:2}))
  NS_R=orh-$ID-r; NS_T=orh-$ID-t
  V_H=orh${ID}h; V_R=orh${ID}r; V_X=orh${ID}x; V_T=orh${ID}t
  H_IP=10.231.$N.1; R_IP=10.231.$N.2
}

case "$cmd" in
  install)
    [ -z "${SSH_ORIGINAL_COMMAND:-}" ] || die "install is never run over ssh"
    [ "$(id -u)" = 0 ] || die "install runs as root"
    key=$(cat "${1:?public key file}"); user=${2:?user}
    [ "$(id -u "$user")" != 0 ] || die "the run user cannot be root"
    install -o root -g root -m 0755 "$0" "$SELF_INSTALLED"
    echo "$user" > "$RUN_USER_FILE"
    line="command=\"$SELF_INSTALLED\",from=\"127.0.0.1,::1\",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding $key"
    grep -qxF "$line" /root/.ssh/authorized_keys || echo "$line" >> /root/.ssh/authorized_keys
    echo "installed $SELF_INSTALLED for $user"
    ;;
  up)
    valid_id "${1:-}"; names "$1"
    ip netns add "$NS_R"; ip netns add "$NS_T"
    ip link add "$V_H" type veth peer name "$V_R"
    ip link set "$V_R" netns "$NS_R"
    ip addr add "$H_IP/30" dev "$V_H"; ip link set "$V_H" up
    ip -n "$NS_R" link set lo up
    ip -n "$NS_R" addr add "$R_IP/30" dev "$V_R"; ip -n "$NS_R" link set "$V_R" up
    ip -n "$NS_R" route add default via "$H_IP"
    ip link add "$V_X" netns "$NS_R" type veth peer name "$V_T" netns "$NS_T"
    ip -n "$NS_R" addr add 198.51.100.1/24 dev "$V_X"; ip -n "$NS_R" link set "$V_X" up
    ip -n "$NS_T" link set lo up
    ip -n "$NS_T" addr add 198.51.100.99/24 dev "$V_T"; ip -n "$NS_T" link set "$V_T" up
    ip -n "$NS_T" route add default via 198.51.100.1
    ip netns exec "$NS_R" sysctl -qw net.ipv4.ip_forward=1
    ip netns exec "$NS_R" sysctl -qw net.ipv6.conf.all.forwarding=1
    # The host's firewall drops new inbound flows: let the router reach the
    # local backend and the host's daemons over its own veth only.
    iptables -I INPUT 1 -i "$V_H" -j ACCEPT -m comment --comment "owner-rehearsal $ID"
    echo "router $NS_R $R_IP host $H_IP target 198.51.100.99"
    ;;
  run)
    valid_id "${1:-}"; names "$1"; role=${2:-}; shift 2
    [ "${1:-}" = "--" ] && shift
    case "$role" in router) ns=$NS_R;; target) ns=$NS_T;; *) die "role is router or target";; esac
    user=$(cat "$RUN_USER_FILE" 2>/dev/null) || die "not installed"
    [ "$(id -u "$user")" != 0 ] || die "the run user cannot be root"
    exec ip netns exec "$ns" setpriv --reuid="$user" --regid="$user" --init-groups \
      --inh-caps=+net_admin,+net_raw --ambient-caps=+net_admin,+net_raw -- "$@"
    ;;
  down)
    valid_id "${1:-}"; names "$1"
    for ns in "$NS_R" "$NS_T"; do
      for p in $(ip netns pids "$ns" 2>/dev/null); do kill "$p" 2>/dev/null || true; done
    done
    sleep 1
    for ns in "$NS_R" "$NS_T"; do
      for p in $(ip netns pids "$ns" 2>/dev/null); do kill -9 "$p" 2>/dev/null || true; done
      ip netns del "$ns" 2>/dev/null || true
    done
    ip link del "$V_H" 2>/dev/null || true
    while iptables -D INPUT -i "$V_H" -j ACCEPT -m comment --comment "owner-rehearsal $ID" 2>/dev/null; do :; done
    echo "down $ID"
    ;;
  sweep)
    for ns in $(ip netns list | awk '{print $1}' | grep -E '^orh-[0-9a-f]{4}-[rt]$' || true); do
      id=${ns:4:4}; "$0" down "$id" >/dev/null 2>&1 || true
    done
    echo "swept"
    ;;
  *) die "unknown command $cmd";;
esac
