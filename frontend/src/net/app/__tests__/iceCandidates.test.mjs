// node frontend/src/net/app/__tests__/iceCandidates.test.mjs
// A candidate that arrives before the remote description is held, then
// flushed after the description is applied. If addIceCandidate rejects that
// first flush, the candidate must remain pending for the next flush instead
// of being dropped forever.
import assert from 'node:assert/strict'
import { PeerLink } from '../../../lib/webrtc.js'

const added = []
const flaky = { id: 'flaky', failOnce: true }
const later = { id: 'later' }
const link = Object.assign(Object.create(PeerLink.prototype), {
  id: 'peer-ice-000001',
  polite: true,
  _makingOffer: false,
  _ignoreOffer: false,
  _remotePc: null,
  _pendingCandidates: [],
  _diagMeta: () => ({}),
  sendSignal() {},
  pc: {
    remoteDescription: null,
    signalingState: 'stable',
    async setRemoteDescription(description) { this.remoteDescription = description },
    async addIceCandidate(candidate) {
      if (candidate.failOnce) {
        candidate.failOnce = false
        throw new Error('remote description not ready yet')
      }
      added.push(candidate)
    },
  },
})

await link._handleSignal({ type: 'candidate', candidate: flaky, pc: 7 })
assert.deepEqual(link._pendingCandidates, [flaky], 'candidate before description is held')

await link._handleSignal({ type: 'description', description: { type: 'answer', sdp: '' }, pc: 7 })
assert.deepEqual(added, [], 'a rejected first flush adds nothing yet')
assert.deepEqual(link._pendingCandidates, [flaky], 'a rejected flush keeps the candidate pending')

await link._handleSignal({ type: 'candidate', candidate: later, pc: 7 })
assert.deepEqual(added, [flaky, later], 'the next candidate flushes the held candidate first')
assert.deepEqual(link._pendingCandidates, [])

// Restart generation: a gen2 candidate arrives while the gen0 remote
// description is still applied (its add is rejected on the old ufrag).
// When the gen2 description lands, the held candidate must be applied.
{
  const applied = []
  const gen2 = { id: 'gen2-candidate', gen: 2 }
  const restarted = Object.assign(Object.create(PeerLink.prototype), {
    id: 'peer-ice-000002',
    polite: true,
    _makingOffer: false,
    _ignoreOffer: false,
    _remotePc: 9,
    _pendingCandidates: [],
    _diagMeta: () => ({}),
    sendSignal() {},
    pc: {
      remoteDescription: { type: 'answer', sdp: '', gen: 0 },
      signalingState: 'stable',
      async setRemoteDescription(description) { this.remoteDescription = description },
      async addIceCandidate(candidate) {
        if (candidate.gen !== this.remoteDescription?.gen) {
          throw new Error(`candidate generation ${candidate.gen} does not match remote generation ${this.remoteDescription?.gen}`)
        }
        applied.push(candidate)
      },
    },
  })
  await restarted._handleSignal({ type: 'candidate', candidate: gen2, pc: 9 })
  assert.deepEqual(applied, [], 'gen2 candidate is not applied against the gen0 description')
  assert.deepEqual(restarted._pendingCandidates, [gen2], 'gen2 candidate is held, not dropped')
  await restarted._handleSignal({ type: 'description', description: { type: 'answer', sdp: '', gen: 2 }, pc: 9 })
  assert.deepEqual(applied, [gen2], 'gen2 candidate is applied once its description lands')
  assert.deepEqual(restarted._pendingCandidates, [])
}
// Stale-generation orphan: a candidate rejected under gen0 must be pruned
// once the remote ufrag rotates, never retried forever at the queue front.
{
  const applied = []
  let attempts = 0
  const stale = { id: 'stale', usernameFragment: 'ufrag0', failOnce: true }
  const link = Object.assign(Object.create(PeerLink.prototype), {
    id: 'peer-ice-000003', polite: true, _makingOffer: false, _ignoreOffer: false,
    _remotePc: 9, _pendingCandidates: [], _diagMeta: () => ({}), sendSignal() {},
    pc: {
      remoteDescription: { type: 'answer', sdp: 'a=ice-ufrag:ufrag0\r\n' },
      signalingState: 'stable',
      async setRemoteDescription(d) { this.remoteDescription = d },
      async addIceCandidate(c) {
        attempts++
        const remoteUfrag = /a=ice-ufrag:(\S+)/.exec(this.remoteDescription?.sdp || '')?.[1]
        if (c.usernameFragment !== remoteUfrag) throw new Error('ufrag mismatch')
        if (c.failOnce) { c.failOnce = false; throw new Error('transient') }
        applied.push(c)
      },
    },
  })
  await link._handleSignal({ type: 'candidate', candidate: stale, pc: 9 })
  assert.deepEqual(link._pendingCandidates, [stale], 'transient gen0 failure is held')
  await link._handleSignal({ type: 'description', description: { type: 'answer', sdp: 'a=ice-ufrag:ufrag1\r\n' }, pc: 9 })
  assert.deepEqual(link._pendingCandidates, [], 'stale-gen orphan is pruned after rotation')
  assert.deepEqual(applied, [], 'stale candidate was never applied')
  assert.equal(attempts, 1, 'stale candidate is not retried after rotation')
}

// Concurrent arrival during a flush: adds stay in arrival order.
{
  const applied = []
  let releaseA
  const gate = new Promise((r) => { releaseA = r })
  const a = { id: 'a' }; const b = { id: 'b' }
  const link = Object.assign(Object.create(PeerLink.prototype), {
    id: 'peer-ice-000004', polite: true, _makingOffer: false, _ignoreOffer: false,
    _remotePc: null, _pendingCandidates: [], _diagMeta: () => ({}), sendSignal() {},
    pc: {
      remoteDescription: { type: 'answer', sdp: '' },
      signalingState: 'stable',
      async setRemoteDescription(d) { this.remoteDescription = d },
      async addIceCandidate(c) { if (c === a) await gate; applied.push(c) },
    },
  })
  const p1 = link._handleSignal({ type: 'candidate', candidate: a, pc: 7 })
  const p2 = link._handleSignal({ type: 'candidate', candidate: b, pc: 7 })
  releaseA()
  await Promise.all([p1, p2])
  assert.deepEqual(applied, [a, b], 'concurrent flushes do not reorder adds')
  assert.deepEqual(link._pendingCandidates, [])
}

// Duplicate delivery: same candidate object twice, attempted twice, queue ends empty.
{
  const applied = []
  const dup = { id: 'dup' }
  const link = Object.assign(Object.create(PeerLink.prototype), {
    id: 'peer-ice-000005', polite: true, _makingOffer: false, _ignoreOffer: false,
    _remotePc: null, _pendingCandidates: [], _diagMeta: () => ({}), sendSignal() {},
    pc: {
      remoteDescription: { type: 'answer', sdp: '' },
      signalingState: 'stable',
      async setRemoteDescription(d) { this.remoteDescription = d },
      async addIceCandidate(c) { applied.push(c) },
    },
  })
  await link._handleSignal({ type: 'candidate', candidate: dup, pc: 7 })
  await link._handleSignal({ type: 'candidate', candidate: dup, pc: 7 })
  assert.deepEqual(applied, [dup, dup])
  assert.deepEqual(link._pendingCandidates, [])
}

// Permanent failure bound: a matching-ufrag candidate that always rejects
// is dropped after a bounded number of attempts, not retried forever.
{
  let attempts = 0
  const bad = { id: 'bad', usernameFragment: 'ufrag0' }
  const ok = { id: 'ok', usernameFragment: 'ufrag0' }
  const link = Object.assign(Object.create(PeerLink.prototype), {
    id: 'peer-ice-000006', polite: true, _makingOffer: false, _ignoreOffer: false,
    _remotePc: 9, _pendingCandidates: [], _diagMeta: () => ({}), sendSignal() {},
    pc: {
      remoteDescription: { type: 'answer', sdp: 'a=ice-ufrag:ufrag0\r\n' },
      signalingState: 'stable',
      async setRemoteDescription(d) { this.remoteDescription = d },
      async addIceCandidate(c) { if (c === bad) { attempts++; throw new Error('malformed') } },
    },
  })
  await link._handleSignal({ type: 'candidate', candidate: bad, pc: 9 })
  await link._handleSignal({ type: 'candidate', candidate: ok, pc: 9 })
  await link._handleSignal({ type: 'candidate', candidate: ok, pc: 9 })
  await link._handleSignal({ type: 'candidate', candidate: ok, pc: 9 })
  assert.equal(attempts, 3, 'permanent failure is bounded')
  assert.deepEqual(link._pendingCandidates, [], 'bounded-out candidate leaves the queue')
}

// _ignoreOffer suppresses the requeue warn (and still holds the candidate).
{
  const warns = []
  const origWarn = console.warn
  console.warn = (...args) => { warns.push(args.join(' ')) }
  try {
    const bad = { id: 'bad', usernameFragment: 'ufrag0' }
    const link = Object.assign(Object.create(PeerLink.prototype), {
      id: 'peer-ice-000007', polite: true, _makingOffer: false, _ignoreOffer: true,
      _remotePc: 9, _pendingCandidates: [], _diagMeta: () => ({}), sendSignal() {},
      pc: {
        remoteDescription: { type: 'answer', sdp: 'a=ice-ufrag:ufrag0\r\n' },
        signalingState: 'stable',
        async setRemoteDescription(d) { this.remoteDescription = d },
        async addIceCandidate() { throw new Error('nope') },
      },
    })
    await link._handleSignal({ type: 'candidate', candidate: bad, pc: 9 })
    assert.deepEqual(link._pendingCandidates, [bad])
  } finally { console.warn = origWarn }
  assert.equal(warns.filter((w) => w.includes('queued candidate failed')).length, 0, 'no requeue warn under _ignoreOffer')
}
console.log('iceCandidates: all checks pass')
