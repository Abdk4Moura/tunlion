// The signalling server saying a peer left is a fact about its signalling
// socket, not about the data path. A link that is still a live data channel
// (open channel, connected pc) must survive it: C9 had the CLI's signalling
// leave mid-transfer while its data kept flowing, and closing the link cut the
// receiver off from its delivery-ack. Run with: node test/peer-left.test.mjs
import assert from 'node:assert/strict'
import { decideOnPeerLeft } from '../src/net/app/recovery.js'

let passed = 0
const t = (name, fn) => { fn(); passed++; console.log('  ok -', name) }
const live = { channel: { readyState: 'open' }, pc: { connectionState: 'connected' }, transfers: new Map([['t', { status: 'transferring' }]]) }
const idle = { ...live, transfers: new Map([['t', { status: 'complete' }]]) }

t('a live data link carrying a transfer is kept when signalling says the peer left', () => {
  assert.equal(decideOnPeerLeft(live), 'keep')
})
t('a live but idle link closes at once: a killed page\'s channel reads open for a moment, and its row must go', () => {
  assert.equal(decideOnPeerLeft(idle), 'close')
  assert.equal(decideOnPeerLeft({ ...live, transfers: new Map() }), 'close')
  assert.equal(decideOnPeerLeft({ ...live, transfers: undefined }), 'close')
})
t('a link whose channel is not open is closed', () => {
  assert.equal(decideOnPeerLeft({ ...live, channel: { readyState: 'closed' } }), 'close')
  assert.equal(decideOnPeerLeft({ channel: null, pc: { connectionState: 'new' } }), 'close')
})
t('a link whose connection failed or disconnected is closed', () => {
  for (const s of ['failed', 'disconnected', 'closed']) {
    assert.equal(decideOnPeerLeft({ ...live, pc: { connectionState: s } }), 'close')
  }
})
t('no link at all is nothing to close', () => {
  assert.equal(decideOnPeerLeft(undefined), 'close')
})
console.log(`${passed} passed`)
