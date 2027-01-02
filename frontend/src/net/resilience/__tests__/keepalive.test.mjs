// node frontend/src/net/resilience/__tests__/keepalive.test.mjs
// A browser proves its session channel to the device the way a device does:
// by speaking on it every keepalive period. It sends no keepalive of its own
// (a hidden tab's timers are throttled to a minute), so it answers the
// device's keepalive as the message arrives, at most once per gap: two
// browsers answering each other's answers would otherwise never stop.
// Without it a browser link stayed Up on its heartbeat lane alone while the
// channel its sessions ride carried nothing (review 2027-01-01, bug 2).
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { KEEPALIVE, KEEPALIVE_ANSWER_GAP_MS, keepaliveAnswer } from '../keepalive.js'

let ok = true
const check = (label, cond) => { console.log(`  ${label}: ${cond ? 'OK' : '!! FAIL'}`); if (!cond) ok = false }

const ka = { type: 'ping', reason: 'keepalive' }
check('the frame is the device keepalive', KEEPALIVE.type === 'ping' && KEEPALIVE.reason === 'keepalive')
check('a keepalive is answered', JSON.stringify(keepaliveAnswer(ka, 10_000, null)) === JSON.stringify(KEEPALIVE))
check('not twice within the gap', keepaliveAnswer(ka, 10_000 + KEEPALIVE_ANSWER_GAP_MS - 1, 10_000) === null)
check('again after the gap', keepaliveAnswer(ka, 10_000 + KEEPALIVE_ANSWER_GAP_MS, 10_000) !== null)
check('the gap answers every device keepalive (5 s)', KEEPALIVE_ANSWER_GAP_MS < 5000)
check('a stall probe is not a keepalive', keepaliveAnswer({ type: 'ping', v: 1, reason: 'stall-probe' }, 10_000, null) === null)
check('nor is state', keepaliveAnswer({ type: 'state', v: 1 }, 10_000, null) === null)

// PeerLink answers it where every control arrives, before anything else.
const here = path.dirname(fileURLToPath(import.meta.url))
const src = fs.readFileSync(path.join(here, '../../../lib/webrtc.js'), 'utf8')
const onControl = src.slice(src.indexOf('  _onControl(msg) {'))
const head = onControl.slice(0, onControl.indexOf('switch (msg.type)'))
check('_onControl answers a keepalive first', head.includes('keepaliveAnswer(msg,'))

if (!ok) { console.log('FAIL'); process.exit(1) }
console.log('PASS')
