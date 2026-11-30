// node frontend/src/net/app/__tests__/pairRejoin.test.mjs
// Same-network pairing: the creator must read a prompt rejoin of the same
// peer as a rejoin, not as "the other device ended the pairing".
import { isSamePeerBack, PEER_LEFT_GRACE_MS, rememberClosedLink, closedLinks, CLOSED_LINK_KEEP_MS, CLOSED_LINK_KEEP_MAX } from '../pairRejoin.js'

let ok = true
const eq = (label, got, want) => {
  if (JSON.stringify(got) !== JSON.stringify(want)) {
    console.log(`  !! ${label}: got ${JSON.stringify(got)} want ${JSON.stringify(want)}`)
    ok = false
  } else console.log(`  ${label}: OK`)
}


eq('same sid is back', isSamePeerBack({ id: 's1', uid: 'u1' }, { id: 's1', uid: 'u1' }), true)
eq('same uid under a fresh sid is back', isSamePeerBack({ id: 's1', uid: 'u1' }, { id: 's2', uid: 'u1' }), true)
eq('a different peer is not', isSamePeerBack({ id: 's1', uid: 'u1' }, { id: 's2', uid: 'u2' }), false)
eq('no uid on either: only the sid counts', isSamePeerBack({ id: 's1', uid: null }, { id: 's2', uid: null }), false)
eq('nothing left: not back', isSamePeerBack(null, { id: 's1' }), false)
eq('grace is short but covers a rejoin', PEER_LEFT_GRACE_MS >= 1000 && PEER_LEFT_GRACE_MS <= 10000, true)

// Closed links' fingerprints, for telling an old link's confirmation from a
// wrong code.
{
  const store = new Map()
  rememberClosedLink(store, ['s1', 'u1'], { mine: 'm1', theirs: 't1' }, 1000)
  rememberClosedLink(store, ['s1', null], { mine: 'm2', theirs: 't2' }, 2000)
  rememberClosedLink(store, ['s1'], null, 2500) // a link that never had SDP
  rememberClosedLink(store, ['s1'], { mine: 'm3', theirs: null }, 2600)
  const fp = (l) => l.map((e) => e.mine)
  eq('by sid: newest first', fp(closedLinks(store, ['s1'], 3000)), ['m2', 'm1'])
  eq('by uid under a fresh sid', fp(closedLinks(store, ['s9', 'u1'], 3000)), ['m1'])
  eq('sid and uid together: no duplicates', fp(closedLinks(store, ['s1', 'u1'], 3000)), ['m2', 'm1'])
  eq('a stranger has none', closedLinks(store, ['s2', 'u2'], 3000), [])
  eq('expired links are gone', fp(closedLinks(store, ['s1'], 1000 + CLOSED_LINK_KEEP_MS)), ['m2'])
  for (let i = 0; i < 10; i++) rememberClosedLink(store, ['s3'], { mine: `x${i}`, theirs: 't' }, 4000 + i)
  eq('bounded per peer', closedLinks(store, ['s3'], 5000).length, CLOSED_LINK_KEEP_MAX)
}

if (!ok) { console.log('FAIL'); process.exit(1) }
console.log('pairRejoin.test: ok')
