// node frontend/src/net/app/__tests__/pendingLinks.test.mjs
// Role election needs both uids and the local sid. A peer that arrives
// before that identity is complete is retained as a pending entry and
// released only when its uid and the local sid are both known.
import assert from 'node:assert/strict'
import * as webrtc from '../../../lib/webrtc.js'

assert.equal(webrtc.legacyPoliteRole, undefined, 'the guessed legacy role is removed')
assert.equal(typeof webrtc.PendingLinks, 'function', 'pending link entries are retained')
assert.throws(() => webrtc.politeRole({ myUid: 'a', peerUid: null, myId: 's1', peerId: 's2' }), /requires/)

const pending = new webrtc.PendingLinks()
pending.defer('peer-1', { name: 'Robin Laptop', uid: null, relayOnly: false })
assert.deepEqual(pending.ready(null), [], 'no local sid: nothing is ready')
assert.deepEqual(pending.ready('me-1'), [], 'no peer uid: nothing is ready')
assert.equal(pending.has('peer-1'), true, 'the entry is retained while incomplete')

pending.defer('peer-1', { name: 'Robin Laptop', uid: 'peer-uid', relayOnly: false })
assert.deepEqual(pending.ready(null), [], 'peer uid alone is not enough')
const ready = pending.ready('me-1')
assert.equal(ready.length, 1)
assert.equal(ready[0].id, 'peer-1')
assert.equal(ready[0].uid, 'peer-uid')
assert.equal(pending.has('peer-1'), false, 'a released entry is consumed once')

pending.defer('peer-2', { name: 'Gone', uid: 'gone-uid' })
pending.drop('peer-2')
assert.equal(pending.has('peer-2'), false)
pending.defer('peer-3', { name: 'Stale', uid: 'stale-uid' })
pending.clear()
assert.deepEqual(pending.ready('me-1'), [])
console.log('pendingLinks: all checks pass')
