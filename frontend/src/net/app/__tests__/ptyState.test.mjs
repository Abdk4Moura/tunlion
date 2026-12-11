// node frontend/src/net/app/__tests__/ptyState.test.mjs
// A PTY ack/close that lands before WebTerminal binds its callbacks must be
// durable link state, not a lost one-shot callback.
import assert from 'node:assert/strict'
import { PeerLink } from '../../../lib/webrtc.js'

function fakeLink() {
  return Object.assign(Object.create(PeerLink.prototype), {
    id: 'peer-pty-state',
    _ptySid: 42,
    _ptySession: 'session-1',
    _diagMeta: () => ({}),
    onPtyReady() { this.readyCalls = (this.readyCalls || 0) + 1 },
    onPtyClose(refusal) { this.closeCalls = (this.closeCalls || 0) + 1; this.lastRefusal = refusal },
  })
}

{
  const link = fakeLink()
  link._onControl({ type: 'pty-open-ack' })
  assert.equal(link.ptyReady, true, 'pty-open-ack records ready state')
  assert.equal(link.ptyClosed, false)
  assert.equal(link.readyCalls, 1)
}
{
  const link = fakeLink()
  link._onControl({ type: 'l2-close', sid: 42, err: 'denied here', code: 'not-granted', as: 'laptop' })
  assert.equal(link.ptyReady, false)
  assert.equal(link.ptyClosed, true)
  assert.deepEqual(link.ptyRefusal, { err: 'denied here', code: 'not-granted', as: 'laptop', request: null })
  assert.equal(link.closeCalls, 1)
}
{
  const link = fakeLink()
  link._control = () => {}
  link.openPty(80, 24, 'session-2')
  link._onControl({ type: 'pty-open-ack' })
  assert.equal(link.ptyReady, true)
  link._onControl({ type: 'l2-close', sid: link._ptySid, err: 'gone', code: 'ended' })
  assert.equal(link.ptyClosed, true)
  link.openPty(80, 24, 'session-3')
  assert.equal(link.ptyReady, false, 'a new open clears prior ready state')
  assert.equal(link.ptyClosed, false, 'a new open clears prior closed state')
  assert.equal(link.ptyRefusal, null)
}
console.log('ptyState: all checks pass')
