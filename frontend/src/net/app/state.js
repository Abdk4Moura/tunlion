// APPLICATION layer — the state-REDUCER's pure list operations (Phase 2).
//
// useTunlion keeps the React state (setPeers/setTransfers) and the side effects
// (telemetry, logging, owner/status refs); the pure "merge a snapshot into the
// list" transforms live here so they are node-testable. Each returns a NEW list
// (or the same reference when nothing changed, so React can skip a render).

// Seed a forming peer row from durable identity seen earlier (a rename can
// land before the row exists). No identity: the peer is returned unchanged.
export function peerWithIdentity(peer, identity) {
  if (!identity) return peer
  return { ...peer, name: identity.name || peer.name, uid: identity.uid || peer.uid || null }
}

// Whether any live link for this uid already announced shell capability.
// A same-uid superseding link seeds its row from this instead of waiting
// for the new link's caps message.
export function shellFromSuperseded(links, uid) {
  if (!uid) return false
  for (const l of links.values()) if (l.peerUid === uid && l.peerShell) return true
  return false
}

// Add a peer iff its id is not already present (never duplicates a tile).
export function addPeerToList(list, peer) {
  return list.some((x) => x.id === peer.id) ? list : [...list, peer]
}

// Patch an EXISTING peer only — never re-adds (#3: a late callback from a closed
// PeerLink must not resurrect a removed tile). Unknown id → list unchanged.
export function patchPeerInList(list, id, patch) {
  const i = list.findIndex((x) => x.id === id)
  if (i === -1) return list
  const next = [...list]
  next[i] = { ...next[i], ...patch }
  return next
}

export function removePeerFromList(list, id) {
  return list.filter((p) => p.id !== id)
}

// Insert a new transfer at the FRONT (newest first), or merge a patch into the
// existing one by id.
export function upsertTransferInList(list, t) {
  const i = list.findIndex((x) => x.id === t.id)
  if (i === -1) return [t, ...list]
  const next = [...list]
  next[i] = { ...next[i], ...t }
  return next
}
