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
console.log('iceCandidates: all checks pass')
