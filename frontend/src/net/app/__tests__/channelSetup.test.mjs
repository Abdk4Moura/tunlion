import assert from 'node:assert/strict'
import { PeerLink } from '../../../lib/webrtc.js'

const local = { type: 'offer', sdp: 'a=fingerprint:sha-256 AA\r\n' }
const remote = { type: 'answer', sdp: 'a=fingerprint:sha-256 BB\r\n' }

function fixture() {
  const writes = [], refusals = [], bindings = []
  const link = Object.assign(Object.create(PeerLink.prototype), {
    id: 'peer-a', polite: false, _pendingCandidates: [], _remotePc: null,
    _diagMeta: () => ({}),
    onRefused: (...args) => refusals.push(args),
    close() { this._closed = true; clearTimeout(this._kexDeadline); this._kex?.cancel() },
    loadKex: async () => ({
      ChannelOfferer: class {
        offer() { return new Uint8Array([1]) }
        finish(_, mine, theirs) { bindings.push([mine, theirs]); return {} }
      },
    }),
  })
  const channel = { label: 'tunlion', readyState: 'connecting', send: (bytes) => writes.push(bytes) }
  link._setChannel(channel)
  const open = () => { channel.readyState = 'open'; channel.onopen() }
  return { link, channel, open, writes, refusals, bindings }
}

{
  const { link, channel, open, writes, refusals, bindings } = fixture()
  try {
    link.pc = {
      localDescription: local, remoteDescription: null, signalingState: 'have-local-offer',
      async setRemoteDescription(description) {
        open()
        await Promise.resolve()
        assert.deepEqual(writes, [], 'an open but unbound channel cannot write')
        this.remoteDescription = description
        this.signalingState = 'stable'
      },
    }
    link._onKeyed = () => {}
    await link._handleSignal({ type: 'description', description: remote, pc: 1 })
    assert.deepEqual(refusals, [], 'opening before SDP publication is not a refusal')
    assert.equal(writes.length, 1, 'applying the answer starts KEX exactly once')
    channel.onmessage({ data: new ArrayBuffer(1) })
    assert.deepEqual(bindings, [['SHA-256 AA', 'SHA-256 BB']])
  } finally { link.close() }
}

{
  const { link, open, writes, refusals } = fixture()
  link.pc = { localDescription: local, remoteDescription: null, signalingState: 'have-local-offer' }
  const original = globalThis.setTimeout
  let deadline
  try {
    globalThis.setTimeout = (fn) => { deadline = fn; return 1 }
    open()
  } finally { globalThis.setTimeout = original }
  await Promise.resolve()
  assert.deepEqual(refusals, [], 'missing SDP is pending until the setup deadline')
  deadline()
  assert.equal(refusals[0]?.[1], 'transport')
  assert.deepEqual(writes, [])
}
