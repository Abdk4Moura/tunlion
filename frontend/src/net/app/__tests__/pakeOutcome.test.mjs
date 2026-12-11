// node frontend/src/net/app/__tests__/pakeOutcome.test.mjs
// Every PAKE abort carries a typed outcome, so the UI words a MAC-verified
// mismatch, a peer refusal, an old peer, and a protocol abort differently
// instead of inferring the cause from the sentence.
import assert from 'node:assert/strict'
import { PakeCeremony } from '../pakePairing.js'
import { codeFeedback } from '../../../ui/codeFeedback.js'

const enc = (s) => new TextEncoder().encode(s)
const b64 = (bytes) => btoa(String.fromCharCode(...bytes))
function ceremony(over = {}) {
  const sent = []
  const session = {
    message: () => enc('el-a'),
    kemKey: () => enc('ek-a'),
    finish: over.finish || (() => 'ok'),
    ciphertext: () => undefined,
    absorbCiphertext: () => true,
    hasKey: () => true,
    ourConfirm: () => enc('our-mac'),
    verifyPeerConfirm: over.verify || (() => false),
    secret: () => 'secret',
  }
  const c = new PakeCeremony({
    nameplate: '314', caps: ['transfer'], capsCanon: 'transfer', session,
    getFingerprints: () => ({ mine: 'fp-a', theirs: 'fp-b' }),
    sendSignal: (p) => sent.push(p),
    now: () => 0,
  })
  return { c, sent }
}
const peerMsg = { type: 'pake-msg', v: 3, msg: b64(enc('el-b')), ek: b64(enc('ek-b')), np: '314' }

{
  const { c } = ceremony()
  c.onSignal(peerMsg)
  c.onSignal({ type: 'pake-confirm', v: 3, mac: b64(enc('bad')), msg: b64(enc('el-b')), np: '314' })
  assert.equal(c.abortKind, 'confirm-failed', 'a MAC mismatch is confirm-failed')
  const fb = codeFeedback({ kind: 'ceremony-refused', outcome: c.abortKind })
  assert.match(fb.text, /didn't match/i)
}
{
  const { c } = ceremony()
  c.onSignal(peerMsg)
  assert.equal(c.haveK, true)
  c.onSignal({ type: 'pake-refused', v: 3, np: '314' })
  assert.equal(c.abortKind, 'peer-refused', 'a peer refusal keeps its own outcome')
}
{
  const { c } = ceremony()
  c.onSignal({ ...peerMsg, v: 2 })
  assert.equal(c.abortKind, 'old-peer')
}
{
  const { c } = ceremony({ finish: () => 'malformed' })
  c.onSignal(peerMsg)
  assert.equal(c.abortKind, 'protocol')
  const fb = codeFeedback({ kind: 'ceremony-refused', outcome: c.abortKind })
  assert.doesNotMatch(fb.text, /mistyped|already used|expired|didn't match/i)
  assert.doesNotMatch(fb.text, /\[object Object\]/)
}
console.log('pakeOutcome: all checks pass')
