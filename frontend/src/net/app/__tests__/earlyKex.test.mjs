// node frontend/src/net/app/__tests__/earlyKex.test.mjs
// While the KEX wasm module loads, only the first inbound message can be
// the exchange. Extra early messages are dropped, not a refusal: the
// sender cannot be sealed yet, and an honest peer may race ahead of the
// local module load.
import assert from 'node:assert/strict'
import { PeerLink } from '../../../lib/webrtc.js'

let refused = null
const link = Object.assign(Object.create(PeerLink.prototype), {
  id: 'peer-early-kex',
  polite: true,
  chunkSize: 1024,
  _refuseLink(line) { refused = line },
  _startKex() {},
})
const channel = { label: 'tunlion', readyState: 'connecting', send() {}, close() {} }
link._setChannel(channel)

const first = new ArrayBuffer(8)
channel.onmessage({ data: first })
for (let i = 0; i < 6; i++) channel.onmessage({ data: new ArrayBuffer(8) })

assert.equal(refused, null, 'extra early messages do not refuse the link')
assert.equal(link._early.length, 1, 'only the first early message is retained')
assert.equal(link._early[0], first, 'the retained message is the first arrival')
console.log('earlyKex: all checks pass')
