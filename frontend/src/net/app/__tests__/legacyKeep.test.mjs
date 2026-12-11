// node frontend/src/net/app/__tests__/legacyKeep.test.mjs
// A legacy pair-keep during a pending v2 ceremony names the ceremony only
// when it comes from the ceremony partner. A bystander's keep is refused
// silently and must not set the pairing box to an older-version failure.
import assert from 'node:assert/strict'
import { legacyKeepDisposition } from '../pakePartner.js'

assert.equal(
  legacyKeepDisposition({ peerId: 'partner', ceremonyPeer: 'partner', finishedPeer: null, pending: {} }),
  'refuse-partner',
)
assert.equal(
  legacyKeepDisposition({ peerId: 'bystander', ceremonyPeer: 'partner', finishedPeer: null, pending: {} }),
  'refuse-other',
)
assert.equal(
  legacyKeepDisposition({ peerId: 'done', ceremonyPeer: null, finishedPeer: 'done', pending: {} }),
  'refuse-partner',
)
assert.equal(
  legacyKeepDisposition({ peerId: 'anyone', ceremonyPeer: 'partner', finishedPeer: null, pending: null }),
  'queue',
)
console.log('legacyKeep: all checks pass')
