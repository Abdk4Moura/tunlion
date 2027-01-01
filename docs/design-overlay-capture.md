# Overlay port capture: a port the daemon serves itself

Status: built (branch `feat/overlay-capture`). Users: the built-in ssh server
(`feat/ssh-server`, TCP 22) and the named services front door
(`feat/service-names`, TCP 80 and 443).

## Problem

Some ports on a device's overlay address belong to tunlion itself, not to the
host: the ssh server on 22, the named-services front door on 80/443. The host
often already listens on the same port on every address (`sshd` on
`0.0.0.0:22`, nginx on `0.0.0.0:80`). A kernel bind of `overlay:22` then fails
with EADDRINUSE, so `expose`'s socket bind (`L3::bind_on`) cannot serve these
ports. And the packet gate decides a port by the engine's port rule, which on
an owner device (explicit-only) drops everything not published and granted:
a client that is refused would see a silent timeout.

## Mechanism

One registry, in the packet path, for every mode (kernel TUN and userspace):

- `L3::capture_listen(port)` (and `MeshTunnel::capture_listen`) opens, once, a
  second userspace TCP stack (smoltcp) that holds only this device's overlay
  `/128` and `/32`, arms a listener on `port` on it, and registers the port with
  the gate (`Gate::capture`). One server per port: a second registration of the
  same port is refused. Any number of ports.
- Each peer link's inbound pump asks the gate (`Gate::inbound`) as before; a
  packet it passes that `Gate::served_packet` names (TCP, to one of our overlay
  addresses, on a captured port) is written to that stack instead of the host's
  TUN. The host never sees it, so its listener on the same port stays reachable
  on every other address and is never shadowed off the overlay.
- The stack's replies leave through `route_out`, the one outbound path every
  overlay packet takes (route lookup, conntrack record, too-big answer).
- The filter rule (`tunlion_access::filter::Own::daemon_served`): a peer's own
  packets (source checked against its overlay addresses, as for every packet)
  to a captured port pass without the engine's port decision. The server that
  accepts the connection asks the engine itself, per connection, and refuses in
  words. Lockdown does not drop these packets either (the server refuses a
  locked device itself), so a refusal always reaches the client.
- Under lockdown no segment carrying a SYN reaches a captured port, whatever
  extension headers it carries: a plain SYN is answered by the gate with a TCP
  reset on the link it came by (the client says "connection refused" at once),
  any other is dropped. Only a flow the peer opened before lockdown still
  reaches its server, which ends it in words.
- The daemon's stack budgets connections per peer device (both its addresses;
  the pump names the device with each packet): at most 32 per device, 8 of them
  half-open, and the last 64 sockets only for a device holding none. A SYN
  over budget is refused with a reset before the stack answers it. A fresh
  listening socket takes a backlog slot at once, and a handshake not completed
  within `HANDSHAKE_LIFE` (30 s) is reset. So a few peers flooding SYNs cannot
  take a port from another.
- `Gate::device_at(src)` names who a connection came from: the key (and this
  device's name for it) of the peer whose overlay address is `src`. Overlay
  addresses derive from device keys and the filter admits a peer's packets only
  from its own, so the source address is the proven key.

## Contract for a server on a captured port

- It must make the access decision for every connection (the filter no longer
  does), with the engine, for the key `device_at` names; an unknown source is
  refused.
- It must end a live connection when that decision turns (revocation,
  lockdown), as the ssh server does on the revocation ticker and at lockdown.
- It must bound what an undecided connection can cost (a deadline before it is
  decided, limits per peer key), because the filter lets every linked peer's
  own traffic reach it.

## Tests

- `tunlion-access` filter: `a_port_the_daemon_serves_on_the_overlay_reaches_its_server_without_the_port_decision`
  (overlay address only, TCP only, peer source only, nothing when not served).
- gate: `a_captured_port_is_reached_on_an_owner_device_and_its_server_decides`,
  `lockdown_leaves_a_captured_port_to_its_server`.
- L3 end to end (two userspace overlays over an in-process link):
  `a_captured_port_reaches_the_daemons_server_in_front_of_the_host` (the host's
  own listener on the same port never sees the connection; `device_at` names
  the peer).
