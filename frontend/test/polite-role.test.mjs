import test from 'node:test'
import assert from 'node:assert/strict'
import { politeRole } from '../src/lib/webrtc.js'

const pair = (a, b) => {
  assert.notEqual(a, b, 'exactly one side must be polite')
}

test('politeRole is antisymmetric for complete identity tuples', () => {
  pair(
    politeRole({ myUid: 'uid-a', peerUid: 'uid-b', myId: 'sid-a', peerId: 'sid-b' }),
    politeRole({ myUid: 'uid-b', peerUid: 'uid-a', myId: 'sid-b', peerId: 'sid-a' }),
  )
  pair(
    politeRole({ myUid: 'uid-z', peerUid: 'uid-a', myId: 'sid-a', peerId: 'sid-b' }),
    politeRole({ myUid: 'uid-a', peerUid: 'uid-z', myId: 'sid-b', peerId: 'sid-a' }),
  )
})

test('politeRole breaks ties for devices sharing a user UID', () => {
  pair(
    politeRole({ myUid: 'same-user', peerUid: 'same-user', myId: 'sid-a', peerId: 'sid-b' }),
    politeRole({ myUid: 'same-user', peerUid: 'same-user', myId: 'sid-b', peerId: 'sid-a' }),
  )
})

test('the browser is impolite and the native CLI polite in either uid order', () => {
  const browser = 'f47ac10b-58cc-4372-a567-0e02b2c3d479'
  const low = '0a1b2c3d-0000-4000-8000-000000000000'
  assert.equal(politeRole({ myUid: browser, peerUid: 'cli-s-1', myId: 'sid-z', peerId: 'sid-a' }), false)
  assert.equal(politeRole({ myUid: 'cli-s-1', peerUid: browser, myId: 'sid-a', peerId: 'sid-z' }), true)
  assert.equal(politeRole({ myUid: low, peerUid: 'cli-s-1', myId: 'sid-a', peerId: 'sid-z' }), false)
  assert.equal(politeRole({ myUid: 'cli-s-1', peerUid: low, myId: 'sid-z', peerId: 'sid-a' }), true)
})

test('politeRole rejects an identical identity tuple', () => {
  assert.throws(() => politeRole({
    myUid: 'same-user', peerUid: 'same-user', myId: 'same-sid', peerId: 'same-sid',
  }), /identity tuple collision/)
})

test('politeRole rejects non-ASCII UIDs', () => {
  assert.throws(() => politeRole({
    myUid: 'uid-😀', peerUid: 'uid-a', myId: 'sid-a', peerId: 'sid-b',
  }), /ASCII UIDs/)
})

test('politeRole rejects a missing UID for reloadable UX', () => {
  assert.throws(() => politeRole({
    myUid: 'uid-z', peerUid: null, myId: 'sid-b', peerId: 'sid-a',
  }), /requires peer and local UIDs/)
})
