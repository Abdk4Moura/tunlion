// APPLICATION layer — the resilience-MANAGER's pure decisions (Phase 2).
//
// useTunlion owns the retry budgets, the relay-escalation counter, and the
// network-change recovery EFFECTS (rebuilding PeerLinks, reconnecting signaling).
// The timer-free POLICY of those — "escalate to relay? retry? give a second
// wind? rebuild this link?" — is split out here so it is node-testable, the same
// discipline the net/protocol and net/resilience layers follow. The hook keeps
// the side effects (makeLink, link.close, setTimeout, setState) and delegates the
// decisions.

// P1 (GAP-4): what to do when a link's in-flight stall ladder is exhausted
// (onStall, reason 'persistent'). Bounded: a peer is escalated to relay at most
// once; a relay link that itself stalls falls through to P0's terminal failure.
//   reason        the onStall reason ('persistent' is the only actionable one)
//   relayOnly     this link was ALREADY rebuilt relay-preferred
//   relayedCount  how many times this peer has been relay-escalated
// Returns { action }:
//   'ignore'        not a persistent stall — do nothing
//   'leave-to-p0'   already on relay and it stalled too — let P0 fail it clean
//   'already-spent' the at-most-once relay escalation is used up
//   'escalate-relay' rebuild the link relay-preferred (caller bumps relayedCount)
export function decideStallEscalation({ reason, relayOnly, relayedCount }) {
  if (reason !== 'persistent') return { action: 'ignore' }
  if (relayOnly) return { action: 'leave-to-p0' }
  if ((relayedCount || 0) >= 1) return { action: 'already-spent' }
  return { action: 'escalate-relay' }
}

// Watchdog (#8): a link never connected within its window (onStuck). Retry with a
// fresh link up to maxRetries; then fail honestly, granting ONE delayed "second
// wind" if we're VISIBLE and haven't spent it (the #13 both-tabs-finally-awake
// rendezvous). `attempts` is the ALREADY-INCREMENTED count for this peer.
// Returns { action }:
//   'retry'        tear down + rebuild now
//   'second-wind'  mark failed, then schedule ONE delayed fresh start
//   'fail'         mark failed, stop
//   'retry-relay'  tear down + rebuild now, relay-preferred (see below)
//
// The ladder for a link that never connects is the CLI's: direct for its bound
// (one watchdog), then the relay. A path that cannot connect (two browsers
// behind address-hiding host candidates, a peer on another network) would
// otherwise be rebuilt direct every time. `relayAvailable` is whether the ICE
// config holds a TURN server; `onRelay` whether the stuck link was already
// relay-preferred, which stays so on every later retry.
/// The browser's own STUN server. The signaling server hands out relays only
/// (each CLI device asks the STUN servers its owner listed), so the browser
/// adds the one it has always used when the config names none.
export const BROWSER_STUN = 'stun:stun.l.google.com:19302'
export function withBrowserStun(iceServers) {
  const list = iceServers || []
  const hasStun = list.some((s) => [].concat(s && s.urls ? s.urls : []).some((u) => /^stuns?:/i.test(String(u))))
  return hasStun ? list : [{ urls: BROWSER_STUN }, ...list]
}

/// Does this ICE config hold a TURN server (a relay the link can escalate to)?
export function hasRelayServer(iceServers) {
  return (iceServers || []).some((s) => [].concat(s && s.urls ? s.urls : []).some((u) => /^turns?:/i.test(String(u))))
}

export function decideStuckRecovery({ attempts, visible, secondWindUsed, maxRetries = 2, relayAvailable = false, onRelay = false }) {
  if (attempts <= maxRetries) {
    return { action: relayAvailable && !onRelay ? 'retry-relay' : 'retry' }
  }
  if (visible && !secondWindUsed) return { action: 'second-wind' }
  return { action: 'fail' }
}

// Which peer connection a remote description came from. Every description
// carries its sender's `pc` tag (the CLI's link generation, a PeerLink's random
// tag). An ANSWER from a different tag than the one this link negotiated with
// means the far end rebuilt its peer connection: its DTLS endpoint is new, so
// no renegotiation of this one can reach it. Rebuild a fresh link instead.
// Only an answer to an offer this link has outstanding counts: a stray answer
// on a stable link is not evidence of anything.
// An OFFER under a new tag (the peer rebuilt and is the offerer) is recorded
// and applied as usual: a new DTLS fingerprint in a renegotiation makes the
// browser set up a new DTLS transport on this connection, and if that fails
// the link fails into the ordinary stuck/rebuild path.
//   recorded        the tag this link last accepted (null before the first)
//   incoming        the description's tag (non-numbers are untagged peers)
//   type            'offer' | 'answer'
//   signalingState  this connection's RTCPeerConnection.signalingState
// Returns { action }: 'record' (accept, remember incoming), 'keep' (accept,
// nothing to remember), or 'rotated' (drop this link, build a fresh one).
export function decideRemotePc({ recorded, incoming, type, signalingState }) {
  if (typeof incoming !== 'number') return { action: 'keep' }
  if (type === 'answer' && signalingState === 'have-local-offer' && recorded !== null && incoming !== recorded) {
    return { action: 'rotated' }
  }
  return { action: 'record' }
}

// Rotation rebuilds are budgeted: a peer that keeps answering from a new
// connection (a bug on its side) must not drive an endless rebuild loop.
// More than `max` rotations inside `windowMs` FAILS the peer, terminally for
// this episode. (Not the stuck path: its retry count resets whenever a channel
// opens, and every rotation follows an open channel, so it never ends.) The
// count lives with the caller and survives the rebuilds it causes.
//   recent  timestamps (ms) of this peer's earlier rotations
// Returns { action: 'rebuild' | 'fail', recent } (recent pruned, now added).
export function decideRotation({ recent, now, windowMs = 60000, max = 2 }) {
  const kept = recent.filter((t) => now - t < windowMs).concat(now)
  return { action: kept.length > max ? 'fail' : 'rebuild', recent: kept }
}

// The effect of one rotation, given the caller's per-peer store and effects:
// rebuild the link, or fail the peer once the budget is spent.
export function applyRotation({ store, id, now, rebuild, fail }) {
  const d = decideRotation({ recent: store.get(id) || [], now })
  store.set(id, d.recent)
  if (d.action === 'fail') fail()
  else rebuild()
  return d.action
}

// M3/#13: on a "we may be on a new network now" recovery pass, which links to
// rebuild. A link whose RTCPeerConnection is failed/closed/disconnected has a
// dead ICE path (e.g. a wifi↔cellular handoff black-holed it); rebuild it.
export const REBUILD_STATES = ['failed', 'closed', 'disconnected']
export function shouldRebuildLink(connectionState) {
  return REBUILD_STATES.includes(connectionState)
}

// Is this PeerLink still a live data path? Signaling presence and the data
// channel are independent: a roster digest can briefly omit a peer (our own
// signaling reconnect, the peer re-subscribing on a fresh sid) while its
// WebRTC channel is still open and carrying a shell. This is the browser half
// of the server's #513 rule; it lets digest reconcile tell "absent from the
// roster" from "the link is gone". Same shape as WebTerminal's down check.
export function linkIsLive(link) {
  const ch = link && link.channel
  if (!ch || ch.readyState !== 'open') return false
  const pc = link && link.pc
  return !pc || pc.connectionState === 'connected'
}

// C30 phase 2 digest reconcile, as a pure decision.
//
// `peers` is the roster in the sync ack; `links` is [{id, live}] for every
// PeerLink we hold; `channelPids` are channel-introduced known-device links
// (room-independent by design). A room link absent from TWO consecutive
// digests is a missed peer-left and may be retired — but only when its own
// transport is not alive. An alive link is deferred indefinitely: presence
// gaps are not a data-plane failure (#513), and a peer that really went away
// closes its channel, which makes the next miss actionable.
//
// Returns { adopt, drops, misses }: new peers to link, link ids to retire, and
// the next consecutive-miss map (fresh for present/channel/live links, so a
// transient absence never leaves a half-armed drop).
export function reconcileDigest({ peers, present, links, channelPids, misses, threshold = 2 }) {
  const linked = new Set((links || []).map((l) => l && l.id).filter(Boolean))
  const adopt = (peers || []).filter((p) => p && p.id && !linked.has(p.id))
  const absent = misses instanceof Map ? misses : new Map()
  const next = new Map()
  const drops = []
  for (const l of links || []) {
    if (!l || !l.id) continue
    if (present.has(l.id) || channelPids.has(l.id) || l.live) continue
    const n = (absent.get(l.id) || 0) + 1
    if (n >= threshold) drops.push(l.id)
    else next.set(l.id, n)
  }
  return { adopt, drops, misses: next }
}

// Which links a room switch closes. A link to a REMEMBERED device (one the
// server introduced through its secret-derived channel) does not depend on the
// room, so it stays: closing it only made the next `known-peer` build a second
// link a few ms later, which the far end saw as a new peer connection replacing
// the one it was answering. Room peers (and the pairing partner) close.
//   linkIds   the ids of the live links
//   knownIds  the ids of the remembered devices currently introduced
// Returns { close: [ids], keep: [ids] }.
export function decideRoomSwitchLinks({ linkIds, knownIds }) {
  const known = new Set(knownIds)
  return { close: linkIds.filter((id) => !known.has(id)), keep: linkIds.filter((id) => known.has(id)) }
}

// The relay saying "this peer left" describes its signalling socket, not the
// data path. A link that is still a live data channel AND is carrying a
// transfer is kept: the link's own liveness ends it when the peer is really
// gone, and closing it on the signalling event cut a finished transfer off
// from its delivery-ack (C9: the CLI's signalling left while data flowed).
// Any other link closes at once: a killed page's channel can read open for a
// moment after its socket is gone, and its row must not outlive it (the
// polling-liveness gate's killed-reopen case). Returns 'keep' or 'close'.
export function decideOnPeerLeft(link) {
  if (!linkIsLive(link)) return 'close'
  const moving = link.transfers && [...link.transfers.values()].some((t) => t.status === 'transferring')
  return moving ? 'keep' : 'close'
}
