// The P5 prober's idle wait, driven through the real UpgradeProber with a fake
// PeerLink host. Plain Node ESM:
//   node frontend/src/net/resilience/__tests__/upgradeProber.test.mjs
// A due probe must never restartIce() while a transfer is offered or moving or
// a web shell is open (the remote webrtc-rs end tears its path down on a
// restart); it re-checks and fires once the link is idle.
import { UpgradeProber } from '../upgradeProber.js'

let ok = true
const check = (label, cond) => {
  if (!cond) { console.log(`  !! ${label}`); ok = false } else console.log(`  ${label}: OK`)
}

function host() {
  const h = {
    id: 'peer-abcdef',
    _closed: false,
    route: 'relayed',
    polite: false,
    restarts: 0,
    transfers: new Map(),
    _ptySid: null,
    _bytesMoved: 0,
    _stall: { episode: null },
    pc: { connectionState: 'connected', restartIce() { h.restarts++ } },
    _diagMeta: () => ({}),
    _measureRoute: async () => 'relayed',
    onRoute() {},
  }
  return h
}
const prober = (h) => new UpgradeProber(h, { firstMs: 1500, steadyMs: 25000, verifyMs: 2500 })
const stop = (p) => { p.h._closed = true; p.disarm() }

{
  const h = host()
  h.transfers.set('t1', { status: 'transferring', progress: 0.3 })
  const p = prober(h)
  await p._probe()
  check('transfer in flight: no restartIce', h.restarts === 0)
  check('transfer in flight: a re-check is scheduled', p.timer !== null)
  check('transfer in flight: backoff untouched', p.delay === 1500)
  stop(p)
}
{
  const h = host()
  h.transfers.set('t1', { status: 'offered', direction: 'send' })
  const p = prober(h)
  await p._probe()
  check('our offer awaiting the peer: no restartIce', h.restarts === 0)
  stop(p)
}
{
  // An incoming offer waits for this person's click, maybe forever: it does
  // not hold the link on the relay.
  const h = host()
  h.transfers.set('t1', { status: 'offered', direction: 'receive' })
  const p = prober(h)
  const probing = p._probe()
  check('incoming offer awaiting a click: restartIce fired', h.restarts === 1)
  stop(p)
  await probing
}
{
  const h = host()
  h._ptySid = 1 << 30
  const p = prober(h)
  await p._probe()
  check('shell open: no restartIce', h.restarts === 0)
  stop(p)
}
{
  // Bytes moved between two checks (a transfer finished in between): defer
  // once more, then probe when nothing moved.
  const h = host()
  const p = prober(h)
  p.bytesAt = 0
  h._bytesMoved = 4096
  await p._probe()
  check('bytes moved since the last check: no restartIce', h.restarts === 0)
  const probing = p._probe()
  check('idle on the next check: restartIce fired', h.restarts === 1)
  stop(p)
  await probing
}
{
  const h = host()
  h.transfers.set('t1', { status: 'complete', progress: 1 })
  const p = prober(h)
  const probing = p._probe()
  check('only finished transfers: restartIce fired', h.restarts === 1)
  stop(p)
  await probing
}

console.log(ok ? 'UPGRADE PROBER TESTS PASS' : 'UPGRADE PROBER TESTS FAIL')
process.exit(ok ? 0 : 1)
