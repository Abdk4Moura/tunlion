// Characterization tests for the tunlion file-transfer protocol layer. Plain
// Node ESM (no deps): node frontend/src/net/protocol/__tests__/transfer.test.mjs
// These pin the control-message shapes (incl. key ORDER, which encodeControl/
// JSON.stringify emit verbatim — CONTRACT.md is byte-frozen) and the pure
// offer/verify/ack decisions extracted from webrtc.js, so the rewire is provably
// behavior-preserving.
import {
  offerMsg, acceptMsg, declineMsg, endMsg, deliveryAckMsg,
  decideOnOffer, decideAfterVerify, decideAckFallback, sendsToResume,
  placeChunk, decideOnEnd,
} from '../transfer.js'

let ok = true
const eq = (label, got, want) => {
  const g = JSON.stringify(got), w = JSON.stringify(want)
  if (g !== w) { console.log(`  !! ${label}: got ${g} want ${w}`); ok = false }
  else console.log(`  ${label}: OK`)
}
// Pin the exact serialized bytes (key order included).
const eqStr = (label, got, wantStr) => {
  const g = JSON.stringify(got)
  if (g !== wantStr) { console.log(`  !! ${label}: got ${g} want ${wantStr}`); ok = false }
  else console.log(`  ${label}: OK`)
}

// --- message builders: exact shape + key order (the wire is frozen) ---
eqStr('offerMsg fresh (no resume/head/full)',
  offerMsg({ id: 'x', sid: 1, name: 'n', size: 10, mime: 'm' }),
  '{"type":"file-offer","id":"x","sid":1,"name":"n","size":10,"mime":"m"}')
eqStr('offerMsg with head+full',
  offerMsg({ id: 'x', sid: 1, name: 'n', size: 10, mime: 'm', head: 'h', full: 'f' }),
  '{"type":"file-offer","id":"x","sid":1,"name":"n","size":10,"mime":"m","head":"h","full":"f"}')
eqStr('offerMsg resume (resume after mime, then head, full)',
  offerMsg({ id: 'x', sid: 1, name: 'n', size: 10, mime: 'm', resume: true, head: 'h', full: 'f' }),
  '{"type":"file-offer","id":"x","sid":1,"name":"n","size":10,"mime":"m","resume":true,"head":"h","full":"f"}')
eqStr('acceptMsg default offset 0', acceptMsg('x'), '{"type":"file-accept","id":"x","offset":0}')
eqStr('acceptMsg with offset', acceptMsg('x', 4096), '{"type":"file-accept","id":"x","offset":4096}')
eqStr('declineMsg', declineMsg('x'), '{"type":"file-decline","id":"x"}')
eqStr('endMsg', endMsg('x', 7), '{"type":"file-end","id":"x","sid":7}')
eqStr('deliveryAckMsg carries v:1', deliveryAckMsg('x', 7), '{"type":"delivery-ack","id":"x","sid":7,"v":1}')

// --- decideOnOffer: auto-accept only when resuming AND we hold a partial ---
eq('onOffer resume+partial → auto-accept', decideOnOffer({ resume: true, hasPartial: true }), { action: 'auto-accept' })
eq('onOffer resume+no-partial → surface', decideOnOffer({ resume: true, hasPartial: false }), { action: 'surface' })
eq('onOffer fresh → surface', decideOnOffer({ resume: false, hasPartial: false }), { action: 'surface' })
eq('onOffer fresh+stray-partial → surface', decideOnOffer({ resume: false, hasPartial: true }), { action: 'surface' })

// --- decideAfterVerify: the whole-file verify decision tree ---
const MAXF = 2
eq('verify match → finalize-ack',
  decideAfterVerify({ hashMatches: true, received: 10, size: 10, verifyFails: 0, maxFails: MAXF }),
  { action: 'finalize-ack' })
eq('verify mismatch truncated → rerequest from offset, no reset',
  decideAfterVerify({ hashMatches: false, received: 6, size: 10, verifyFails: 1, maxFails: MAXF }),
  { action: 'rerequest', offset: 6, reset: false })
eq('verify mismatch full-size (corrupt) → rerequest 0, reset',
  decideAfterVerify({ hashMatches: false, received: 10, size: 10, verifyFails: 1, maxFails: MAXF }),
  { action: 'rerequest', offset: 0, reset: true })
eq('verify mismatch over bound → fail',
  decideAfterVerify({ hashMatches: false, received: 10, size: 10, verifyFails: 3, maxFails: MAXF }),
  { action: 'fail' })
eq('verify match wins even over bound',
  decideAfterVerify({ hashMatches: true, received: 10, size: 10, verifyFails: 9, maxFails: MAXF }),
  { action: 'finalize-ack' })

// --- decideAckFallback: never returns complete; honest fail or one reprobe ---
eq('ack unhealthy → fail/resumable',
  decideAckFallback({ channelOpen: false, connected: true, peerHasAcked: true, offeredDigest: true, reprobed: false }),
  { action: 'fail', resumable: true })
eq('ack healthy not-yet-reprobed → reprobe',
  decideAckFallback({ channelOpen: true, connected: true, peerHasAcked: false, offeredDigest: false, reprobed: false }),
  { action: 'reprobe' })
eq('ack healthy already-reprobed → fail/resumable',
  decideAckFallback({ channelOpen: true, connected: true, peerHasAcked: false, offeredDigest: false, reprobed: true }),
  { action: 'fail', resumable: true })

// --- sendsToResume: complete sends the peer holds short ---
{
  const local = new Map([
    ['a', { direction: 'send', status: 'complete', size: 100 }],   // peer short → resume
    ['b', { direction: 'send', status: 'complete', size: 100 }],   // peer has all → skip
    ['c', { direction: 'send', status: 'transferring', size: 100 }], // not complete → skip
    ['d', { direction: 'receive', status: 'complete', size: 100 }], // not a send → skip
  ])
  const peer = { a: 40, b: 100, c: 10, d: 40, e: 5 /* unknown id → skip */ }
  eq('sendsToResume picks only short complete sends', sendsToResume(peer, local), ['a'])
  eq('sendsToResume empty peer digest → []', sendsToResume(undefined, local), [])
}

// --- placeChunk: a chunk lands at its offset, never blindly appended ---
eq('in order → append whole', placeChunk({ received: 100, offset: 100, length: 50 }), { action: 'append', skip: 0 })
eq('overlapping resume → append only the new tail', placeChunk({ received: 120, offset: 100, length: 50 }), { action: 'append', skip: 20 })
eq('duplicate frame → drop', placeChunk({ received: 150, offset: 100, length: 50 }), { action: 'drop' })
eq('duplicate ending exactly at received → drop', placeChunk({ received: 150, offset: 120, length: 30 }), { action: 'drop' })
eq('gap → refuse', placeChunk({ received: 100, offset: 160, length: 50 }), { action: 'gap' })
{
  // A same-link resume: old stream in flight up to 300, the new stream restarts
  // at 200 (where the receiver was when it answered). Every byte lands once.
  const file = Array.from({ length: 400 }, (_, i) => i % 251)
  const frames = []
  for (let o = 0; o < 300; o += 50) frames.push(o) // old stream (incl. in-flight 200..300)
  for (let o = 200; o < 400; o += 50) frames.push(o) // new stream from 200
  const held = []
  for (const o of frames) {
    const p = placeChunk({ received: held.length, offset: o, length: 50 })
    if (p.action === 'append') held.push(...file.slice(o + p.skip, o + 50))
  }
  eq('resume overlap reassembles the exact file', held.length === 400 && held.every((b, i) => b === file[i]), true)
}

// --- decideOnEnd: a stale or short file-end never burns a verify attempt ---
eq('file-end of the old stream after a re-request → ignore',
  decideOnEnd({ received: 0, size: 100, awaitingRestream: true, lastShortEnd: null }), { action: 'ignore' })
eq('short file-end with progress → re-request the rest, no verify',
  decideOnEnd({ received: 60, size: 100, awaitingRestream: false, lastShortEnd: null }), { action: 'rerequest', offset: 60 })
eq('short file-end with no progress since the last one → verify (counts)',
  decideOnEnd({ received: 60, size: 100, awaitingRestream: false, lastShortEnd: 60 }), { action: 'verify' })
eq('complete → verify', decideOnEnd({ received: 100, size: 100, awaitingRestream: false, lastShortEnd: null }), { action: 'verify' })

console.log(ok ? 'TRANSFER TESTS PASS' : 'TRANSFER TESTS FAIL')
process.exit(ok ? 0 : 1)
