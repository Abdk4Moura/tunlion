// node frontend/src/net/app/__tests__/peerIdentity.test.mjs
// A peer-updated rename that lands before the peer row exists is durable
// identity state: a later addPeer seeds the newer name/uid instead of the
// stale roster values.
import assert from 'node:assert/strict'
import { peerWithIdentity } from '../state.js'

const seeded = peerWithIdentity(
  { id: 's1', name: 'Old Name', uid: null, status: 'connecting' },
  { name: 'New Name', uid: 'uid-1' },
)
assert.equal(seeded.name, 'New Name')
assert.equal(seeded.uid, 'uid-1')
assert.equal(seeded.status, 'connecting')

const plain = { id: 's2', name: 'Plain', uid: 'uid-2' }
assert.equal(peerWithIdentity(plain, undefined), plain, 'no identity: peer is unchanged')
assert.equal(peerWithIdentity(plain, null), plain)
console.log('peerIdentity: all checks pass')
