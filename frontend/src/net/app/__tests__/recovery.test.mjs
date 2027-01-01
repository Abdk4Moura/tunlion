// Characterization tests for the resilience-manager's pure recovery decisions
// (Phase 2). Plain Node ESM:
// node frontend/src/net/app/__tests__/recovery.test.mjs
// Pins the onStall escalation, onStuck retry/second-wind, and link-rebuild
// predicate extracted 1:1 from useTunlion.js, so the rewire is behavior-faithful.
import { decideStallEscalation, decideStuckRecovery, hasRelayServer, withBrowserStun, decideRoomSwitchLinks, shouldRebuildLink, REBUILD_STATES, linkIsLive, reconcileDigest, decideRemotePc, decideRotation, applyRotation } from '../recovery.js'

let ok = true
const eq = (label, got, want) => {
  const g = JSON.stringify(got), w = JSON.stringify(want)
  if (g !== w) { console.log(`  !! ${label}: got ${g} want ${w}`); ok = false }
  else console.log(`  ${label}: OK`)
}

// --- decideRemotePc: an answer from a rebuilt remote connection rebuilds the link ---
const HLO = 'have-local-offer'
eq('first tagged answer → record', decideRemotePc({ recorded: null, incoming: 7, type: 'answer', signalingState: HLO }), { action: 'record' })
eq('same tag answer (ICE restart) → record', decideRemotePc({ recorded: 7, incoming: 7, type: 'answer', signalingState: HLO }), { action: 'record' })
eq('new tag answer to our offer → rotated', decideRemotePc({ recorded: 7, incoming: 8, type: 'answer', signalingState: HLO }), { action: 'rotated' })
eq('new tag answer on a stable link (stray) → not rotated', decideRemotePc({ recorded: 7, incoming: 8, type: 'answer', signalingState: 'stable' }), { action: 'record' })
eq('new tag offer → record (applied as a renegotiation)', decideRemotePc({ recorded: 7, incoming: 8, type: 'offer', signalingState: 'stable' }), { action: 'record' })
eq('untagged peer → keep', decideRemotePc({ recorded: 7, incoming: undefined, type: 'answer', signalingState: HLO }), { action: 'keep' })

// --- decideRotation: a budget on rotation rebuilds ---
eq('first rotation → rebuild', decideRotation({ recent: [], now: 1000 }), { action: 'rebuild', recent: [1000] })
eq('second inside the window → rebuild', decideRotation({ recent: [1000], now: 5000 }), { action: 'rebuild', recent: [1000, 5000] })
eq('third inside the window → fail', decideRotation({ recent: [1000, 5000], now: 9000 }).action, 'fail')
eq('old rotations age out → rebuild', decideRotation({ recent: [1000, 5000], now: 70000 }), { action: 'rebuild', recent: [70000] })
{
  // A rotating peer: each rotation rebuilds and the fresh channel opens (the
  // hook's channel-open resets only the stuck counter, never this store). The
  // loop must END: the third rotation inside the window fails the peer.
  const store = new Map(), log = []
  for (let i = 0; i < 6; i++) {
    applyRotation({ store, id: 'p', now: 1000 + i * 3000, rebuild: () => log.push('rebuild'), fail: () => log.push('fail') })
    if (log[log.length - 1] === 'fail') break
  }
  eq('rotation loop ends in a terminal failure', log, ['rebuild', 'rebuild', 'fail'])
}

// --- decideStallEscalation: bounded at-most-once relay escalation ---
eq('non-persistent → ignore',
  decideStallEscalation({ reason: 'transient', relayOnly: false, relayedCount: 0 }), { action: 'ignore' })
eq('persistent, fresh → escalate-relay',
  decideStallEscalation({ reason: 'persistent', relayOnly: false, relayedCount: 0 }), { action: 'escalate-relay' })
eq('persistent, already on relay → leave-to-p0',
  decideStallEscalation({ reason: 'persistent', relayOnly: true, relayedCount: 0 }), { action: 'leave-to-p0' })
eq('persistent, relay spent → already-spent',
  decideStallEscalation({ reason: 'persistent', relayOnly: false, relayedCount: 1 }), { action: 'already-spent' })
eq('relayOnly wins over count (leave-to-p0)',
  decideStallEscalation({ reason: 'persistent', relayOnly: true, relayedCount: 5 }), { action: 'leave-to-p0' })

// --- decideStuckRecovery: retry up to maxRetries, then fail (with one second wind) ---
eq('attempt 1 → retry', decideStuckRecovery({ attempts: 1, visible: false, secondWindUsed: false }), { action: 'retry' })
eq('attempt 2 → retry', decideStuckRecovery({ attempts: 2, visible: true, secondWindUsed: false }), { action: 'retry' })
eq('attempt 3 visible, unused → second-wind',
  decideStuckRecovery({ attempts: 3, visible: true, secondWindUsed: false }), { action: 'second-wind' })
eq('attempt 3 hidden → fail',
  decideStuckRecovery({ attempts: 3, visible: false, secondWindUsed: false }), { action: 'fail' })
eq('attempt 3 visible but second-wind spent → fail',
  decideStuckRecovery({ attempts: 3, visible: true, secondWindUsed: true }), { action: 'fail' })
eq('custom maxRetries respected',
  decideStuckRecovery({ attempts: 4, visible: true, secondWindUsed: false, maxRetries: 4 }), { action: 'retry' })

// --- the ladder for a link that never connects: direct for its bound (one
// watchdog), then the relay, decided here and nowhere else ---
eq('first stuck on a direct link, a relay exists → retry-relay',
  decideStuckRecovery({ attempts: 1, visible: true, secondWindUsed: false, relayAvailable: true, onRelay: false }), { action: 'retry-relay' })
eq('first stuck, no relay configured → retry direct',
  decideStuckRecovery({ attempts: 1, visible: true, secondWindUsed: false, relayAvailable: false, onRelay: false }), { action: 'retry' })
eq('stuck again on the relay → retry (stays on the relay)',
  decideStuckRecovery({ attempts: 2, visible: true, secondWindUsed: false, relayAvailable: true, onRelay: true }), { action: 'retry' })
eq('a relay that is exhausted fails like any other link',
  decideStuckRecovery({ attempts: 3, visible: false, secondWindUsed: false, relayAvailable: true, onRelay: true }), { action: 'fail' })
eq('no relay: a stun-only config', hasRelayServer([{ urls: 'stun:stun.example:3478' }]), false)
eq('a turn server', hasRelayServer([{ urls: 'stun:x' }, { urls: ['turn:t.example:3478'], username: 'u', credential: 'c' }]), true)
eq('a turns server', hasRelayServer([{ urls: 'turns:t.example:5349' }]), true)
eq('no servers', hasRelayServer(undefined), false)

// --- a room switch keeps the links to remembered devices ---
eq('a switch closes room peers, keeps the remembered device',
  decideRoomSwitchLinks({ linkIds: ['room-a', 'known-b', 'room-c'], knownIds: ['known-b'] }),
  { close: ['room-a', 'room-c'], keep: ['known-b'] })
eq('a switch with no remembered devices closes everything',
  decideRoomSwitchLinks({ linkIds: ['a', 'b'], knownIds: [] }), { close: ['a', 'b'], keep: [] })
eq('an introduced device with no link changes nothing',
  decideRoomSwitchLinks({ linkIds: ['a'], knownIds: ['zzz'] }), { close: ['a'], keep: [] })

// --- rejoin() closes links only through decideRoomSwitchLinks ---
{
  const { readFileSync } = await import('node:fs')
  const src = readFileSync(new URL('../../../lib/useTunlion.js', import.meta.url), 'utf8')
  const body = src.split('const rejoin = useCallback(')[1]?.split('\n  }, [])')[0] || ''
  eq('rejoin exists', body.length > 0, true)
  eq('rejoin asks decideRoomSwitchLinks', body.includes('decideRoomSwitchLinks('), true)
  eq('rejoin does not close every link itself', /linksRef\.current\.forEach\(\(l\) => l\.close\(\)\)/.test(body), false)
  eq('rejoin does not clear the link map', body.includes('linksRef.current.clear()'), false)
}

// --- shouldRebuildLink: dead ICE states ---
eq('rebuild states', REBUILD_STATES, ['failed', 'closed', 'disconnected'])
eq('failed → rebuild', shouldRebuildLink('failed'), true)
eq('closed → rebuild', shouldRebuildLink('closed'), true)
eq('disconnected → rebuild', shouldRebuildLink('disconnected'), true)
eq('connected → no rebuild', shouldRebuildLink('connected'), false)
eq('connecting → no rebuild', shouldRebuildLink('connecting'), false)
eq('undefined → no rebuild', shouldRebuildLink(undefined), false)

// --- linkIsLive: signaling presence != data path ---
const link = (readyState, connectionState) => ({ channel: { readyState }, pc: { connectionState } })
eq('open + connected → live', linkIsLive(link('open', 'connected')), true)
eq('closed channel → not live', linkIsLive(link('closed', 'connected')), false)
eq('disconnected pc → not live', linkIsLive(link('open', 'disconnected')), false)
eq('failed pc → not live', linkIsLive(link('open', 'failed')), false)
eq('missing link → not live', linkIsLive(null), false)

// --- reconcileDigest: a live link absent from the roster is NOT dropped ---
const digest = (opts) => reconcileDigest({
  present: new Set(), channelPids: new Set(), misses: new Map(), links: [], peers: [], ...opts,
})
// The #513 shape: the peer's sid is missing from the digest while its data
// channel still carries the shell. Two (ten) consecutive digests must keep it.
let misses = new Map()
let verdict = null
for (let i = 0; i < 10; i++) {
  verdict = digest({ links: [{ id: 'live', live: true }], misses })
  misses = verdict.misses
}
eq('live link absent ×10 → never dropped', verdict.drops, [])
eq('live link absent ×10 → no half-armed miss count', [...verdict.misses.entries()], [])

// A genuinely dead link is still reaped after two misses (missed peer-left).
verdict = digest({ links: [{ id: 'dead', live: false }] })
eq('dead link, first miss → keep', verdict.drops, [])
eq('dead link, first miss → counted', [...verdict.misses.entries()], [['dead', 1]])
eq('dead link, second miss → drop', digest({ links: [{ id: 'dead', live: false }], misses: verdict.misses }).drops, ['dead'])

// Presence clears a pending miss; a channel-introduced link is room-independent.
eq('present clears the count', [...digest({ present: new Set(['p']), links: [{ id: 'p', live: false }], misses: new Map([['p', 1]]) }).misses.entries()], [])
eq('channel link absent → exempt',
  digest({ channelPids: new Set(['known']), links: [{ id: 'known', live: false }], misses: new Map([['known', 1]]) }), { adopt: [], drops: [], misses: new Map() })

// A live link that then dies starts a fresh two-miss window.
let m = new Map([['p', 1]])
m = digest({ links: [{ id: 'p', live: true }], misses: m }).misses
eq('live absence clears prior history', [...m.entries()], [])
m = digest({ links: [{ id: 'p', live: false }], misses: m }).misses
eq('after death, first miss counts from zero', [...m.entries()], [['p', 1]])

// Roster adoption is unchanged: only peers we do not already link.
eq('adopts a new roster peer', digest({ peers: [{ id: 'new', name: 'n' }] }).adopt.map((p) => p.id), ['new'])
eq('does not adopt an existing link', digest({ peers: [{ id: 'old', name: 'n' }], links: [{ id: 'old', live: true }] }).adopt, [])
eq('a relay-only config gains the browser STUN', withBrowserStun([{ urls: ['turn:t:3478'], username: 'u', credential: 'c' }]).map((s) => s.urls), ['stun:stun.l.google.com:19302', ['turn:t:3478']])
eq('a config with STUN is kept as is', withBrowserStun([{ urls: 'stun:x:1' }]), [{ urls: 'stun:x:1' }])
eq('no config still gets STUN', withBrowserStun(undefined), [{ urls: 'stun:stun.l.google.com:19302' }])
console.log(ok ? 'RECOVERY TESTS PASS' : 'RECOVERY TESTS FAIL')
process.exit(ok ? 0 : 1)
