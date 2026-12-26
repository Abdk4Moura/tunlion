// node frontend/test/link-heartbeat.test.mjs
//
// The browser's LinkHeartbeat wrapper judges liveness at the query time the
// page passes in (performance.now() based), the same pure decision as the
// native manager: a stored Up does not survive a freeze past the ACK windows.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import initPake, * as api from '../src/pake/filament_pake.js'

const here = (p) => fileURLToPath(new URL(p, import.meta.url))
await initPake({ module_or_path: readFileSync(here('../src/pake/filament_pake_bg.wasm')) })

const hb = new api.LinkHeartbeat(0n)
hb.heartbeatSupported()
assert.equal(hb.verdictAt(0n), 'proving')
assert.equal(hb.tryProbe(1n, 0n), true)
hb.acknowledge(1n, 80n, 80n)
hb.advance(true, 80n)
assert.equal(hb.verdictAt(80n), 'up')
assert.equal(hb.rttMs(80n), 80n)
assert.equal(hb.verdictAt(7000n), 'suspect')
assert.equal(hb.rttMs(7000n), undefined)
assert.equal(hb.verdictAt(10000n), 'down')
console.log('link heartbeat browser parity: OK')
