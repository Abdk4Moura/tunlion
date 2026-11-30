// APPLICATION layer: peer churn around a code ceremony.
//
// Pairing is additive: the claimer joins the creator's CURRENT room. On the
// same network both are already in that room, and the claimer still leaves
// and re-joins it (a CLI creator recognizes the claimer by that join). So the
// creator must not read a peer-left that is promptly followed by the same
// peer coming back (same sid, or same uid under a new sid) as "the other
// device ended the pairing": that is a rejoin, not a refusal.

/// How long a ceremony survives its partner's peer-left, waiting for the same
/// peer to rejoin. A CLI that refuses a bad confirmation leaves and stays
/// gone, so a real refusal still fails, just this much later.
export const PEER_LEFT_GRACE_MS = 4000

/// A peer that left mid-ceremony (`left`: {id, uid}) is back when the joining
/// peer has the same sid, or the same non-empty uid under a fresh sid.
export function isSamePeerBack(left, joined) {
  if (!left || !joined) return false
  if (left.id && joined.id === left.id) return true
  return !!(left.uid && joined.uid && joined.uid === left.uid)
}

/// How long, and how many, closed links' fingerprints are kept per peer: long
/// enough for a confirmation made on the old link to arrive after a rejoin.
export const CLOSED_LINK_KEEP_MS = 60000
export const CLOSED_LINK_KEEP_MAX = 4

/// Remember a closed link's DTLS fingerprints ({mine, theirs}) under each of
/// `keys` (the peer's sid, and its uid when known). A ceremony uses them to
/// tell a peer's confirmation made for that old link from a wrong code.
export function rememberClosedLink(store, keys, fps, now = Date.now()) {
  if (!fps?.mine || !fps?.theirs) return
  for (const key of keys) {
    if (!key) continue
    const kept = (store.get(key) || []).filter((e) => now - e.at < CLOSED_LINK_KEEP_MS
      && !(e.mine === fps.mine && e.theirs === fps.theirs))
    store.set(key, [{ mine: fps.mine, theirs: fps.theirs, at: now }, ...kept].slice(0, CLOSED_LINK_KEEP_MAX))
  }
}

/// The remembered closed links of a peer under any of `keys`, newest first.
export function closedLinks(store, keys, now = Date.now()) {
  const out = []
  for (const key of keys) {
    if (!key) continue
    for (const e of store.get(key) || []) {
      if (now - e.at >= CLOSED_LINK_KEEP_MS) continue
      if (!out.some((o) => o.mine === e.mine && o.theirs === e.theirs)) out.push(e)
    }
  }
  return out.sort((x, y) => y.at - x.at)
}
