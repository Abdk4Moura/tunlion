// node frontend/src/net/app/__tests__/temporaryAccess.test.mjs
// The browser guest of temporary access reproduces every byte the CLI host
// checks (proofs/temporary_access_vectors.json, which the Rust tests replay
// too), and its session refuses what the host's would: another session's
// proof, an offer that does not match the code, an unsigned offer, an
// activation it did not accept. It stops at the time limit.
import { readFileSync } from 'node:fs'
import assert from 'node:assert/strict'
import {
  sha256, hex, unhex, bindingFrom, bindingJson, temporaryCaps, confirmCanon, sessionValue,
  possessionMessage, canonicalSnapshot, reviewBytes, acceptanceBytes, offerProblem, TemporaryGuest,
} from '../temporaryAccess.js'
import { PakeCeremony } from '../pakePairing.js'

const v = JSON.parse(readFileSync(new URL('../../../../../proofs/temporary_access_vectors.json', import.meta.url), 'utf8'))
let checks = 0
const eq = (a, b, label) => { assert.deepEqual(a, b, label); checks++ }

// SHA-256 against WebCrypto, across block boundaries.
for (const n of [0, 1, 55, 56, 63, 64, 65, 119, 120, 1000]) {
  const data = Uint8Array.from({ length: n }, (_, i) => (i * 7 + 3) & 255)
  eq(hex(sha256(data)), hex(new Uint8Array(await crypto.subtle.digest('SHA-256', data))), `sha256 ${n}`)
}

// The binding a host payload carries, rebuilt, and everything derived from it.
const hostMsg = { type: 'pake-msg', v: 2, purpose: 'temporary-access-v1', access_role: 'host', access_binding: v.binding }
const binding = bindingFrom(hostMsg)
eq(bindingJson(binding), v.binding_json, 'binding json')
eq(temporaryCaps(binding), v.caps, 'caps')
eq(confirmCanon(v.caps, v.host_fp, v.guest_fp), v.confirm_canon, 'confirm canon')
eq(hex(sessionValue(v.secret)), v.session_value, 'session value')
const host = unhex(v.host_pub)
const guest = unhex(v.guest_pub)
const session = sessionValue(v.secret)
eq(hex(possessionMessage(binding, session, 'recipient', guest, host)), v.guest_possession, 'guest possession')
eq(hex(possessionMessage(binding, session, 'host', host, guest)), v.host_possession, 'host possession')
const snapshot = canonicalSnapshot(v.snapshot)
eq(hex(reviewBytes(snapshot)), v.review, 'review bytes')
eq(hex(acceptanceBytes(snapshot)), v.acceptance, 'acceptance bytes')
eq(offerProblem(binding, snapshot, guest, v.now), null, 'offer matches')
eq(offerProblem(binding, snapshot, guest, v.now + 600), 'the offer has expired', 'offer after the time limit')
eq(offerProblem(binding, { ...snapshot, spec: { ...snapshot.spec, shell: false } }, guest, v.now), 'the offer does not match the code', 'scope changed')
eq(offerProblem(binding, snapshot, host, v.now), 'the offer does not match the code', 'offer for another guest')
eq(offerProblem(binding, { ...snapshot, spec: { ...snapshot.spec, device_network: true } }, guest, v.now), 'the offer includes device networking, which this page cannot show', 'a grant the card cannot show')

// Not temporary: no binding. A malformed or host-less marker: refused, never ordinary.
eq(bindingFrom({ type: 'pake-msg', msg: 'x' }), null, 'ordinary payload')
for (const bad of [
  { ...hostMsg, access_role: 'recipient' },
  { ...hostMsg, purpose: 'temporary-access-v2' },
  { ...hostMsg, access_binding: { ...v.binding, revision: 0 } },
  { ...hostMsg, access_binding: { ...v.binding, offer_id: 'zz' } },
  { ...hostMsg, access_binding: { ...v.binding, host_peer: [1, 2] } },
  { type: 'pake-msg', access_binding: v.binding },
]) { assert.throws(() => bindingFrom(bad)); checks++ }

// The session, signing with the vector keys (Ed25519 seeds as PKCS#8).
const pkcs8 = (seedHex) => unhex('302e020100300506032b657004220420' + seedHex)
const hostKey = await crypto.subtle.importKey('pkcs8', pkcs8(v.host_seed), { name: 'Ed25519' }, false, ['sign'])
const guestKey = await crypto.subtle.importKey('pkcs8', pkcs8(v.guest_seed), { name: 'Ed25519' }, false, ['sign'])
const sign = (key) => async (bytes) => new Uint8Array(await crypto.subtle.sign('Ed25519', key, bytes))
const verify = async (pub, msg, sig) => {
  const key = await crypto.subtle.importKey('raw', pub, { name: 'Ed25519' }, false, ['verify'])
  return crypto.subtle.verify('Ed25519', key, sig, msg)
}
eq(hex(await sign(guestKey)(unhex(v.guest_possession))), v.guest_possession_sig, 'guest possession signature')
eq(hex(await sign(guestKey)(unhex(v.acceptance))), v.acceptance_sig, 'acceptance signature')

function guestRig(now = v.now, secret = v.secret) {
  const sent = []
  const views = []
  let t = now
  const g = new TemporaryGuest({
    binding, secret, localPeer: guest, send: (m) => sent.push(m), sign: sign(guestKey), verify,
    now: () => t, onChange: (view) => views.push(view),
  })
  return { g, sent, views, at: (n) => { t = n } }
}
const hostProof = { type: 'access-possession', v: 1, peer: v.host_pub, signature: v.host_possession_sig }
const offer = { type: 'access-offer', v: 1, snapshot: v.snapshot, signature: v.review_sig }

{ // Allowed: prove, review, accept, active, open the shell, then the time limit ends it.
  const { g, sent, at } = guestRig()
  await g.start()
  eq(sent[0], { type: 'access-possession', v: 1, peer: v.guest_pub, signature: v.guest_possession_sig }, 'our proof')
  eq(g.ptyOpen(5, 80, 24), null, 'no shell before acceptance')
  await g.onControl(hostProof)
  await g.onControl(offer)
  eq(g.view().phase, 'review', 'review shown')
  eq(g.view().scope, ["Shell on that device, as its owner's account"], 'scope shown')
  await g.accept()
  eq(sent[1], { type: 'access-accept', v: 1, id: v.binding.offer_id, revision: 1, signature: v.acceptance_sig }, 'acceptance')
  await g.onControl({ type: 'access-active', v: 1, id: v.binding.offer_id, revision: 1 })
  eq(g.view().phase, 'active', 'active')
  eq(g.ptyOpen(5, 80, 24), { type: 'access-open', v: 1, id: v.binding.offer_id, revision: 1, sid: 5, kind: 'pty', cols: 80, rows: 24, term: 'xterm-256color' }, 'shell open frame')
  at(v.now + 599); g.tick(); eq(g.view().phase, 'active', 'still active before the limit')
  at(v.now + 600); g.tick(); eq(g.view().phase, 'ended', 'ended at the limit')
  eq(g.ptyOpen(6, 80, 24), null, 'no shell after the limit')
  // The host's End after that still gets its receipt.
  await g.onControl({ type: 'access-end', v: 1, id: v.binding.offer_id })
  eq(sent.at(-1), { type: 'access-ended', v: 1, id: v.binding.offer_id }, 'receipt after ending')
}

{ // Denied: a host proof made over another session's secret.
  const { g } = guestRig(v.now, v.other_secret)
  await g.onControl(hostProof)
  eq(g.view().phase, 'ended', 'other session refused')
  eq(g.view().reason, 'the other device could not prove it made the code', 'refused by the possession check')
  eq(g.hostProven, false, 'not proven')
}

{ // Denied: an offer before the host proved itself, and an offer with a bad signature.
  const a = guestRig()
  await a.g.onControl(offer)
  eq(a.g.view().phase, 'ended', 'offer before proof refused')
  const b = guestRig()
  await b.g.onControl(hostProof)
  await b.g.onControl({ ...offer, signature: v.acceptance_sig })
  eq(b.g.view().phase, 'ended', 'unsigned offer refused')
  const c = guestRig()
  await c.g.onControl(hostProof)
  await c.g.onControl({ ...offer, snapshot: { ...v.snapshot, name: 'guest2' } })
  eq(c.g.view().phase, 'ended', 'altered offer refused')
}

{ // Denied: activation without acceptance; declining sends the decline and ends.
  const a = guestRig()
  await a.g.onControl(hostProof)
  await a.g.onControl(offer)
  await a.g.onControl({ type: 'access-active', v: 1, id: v.binding.offer_id, revision: 1 })
  eq(a.g.view().phase, 'ended', 'unaccepted activation refused')
  const b = guestRig()
  await b.g.onControl(hostProof)
  await b.g.onControl(offer)
  b.g.decline()
  eq(b.sent.at(-1), { type: 'access-decline', v: 1, id: v.binding.offer_id, revision: 1 }, 'decline frame')
  eq(b.g.view().phase, 'ended', 'declined')
}

{ // At the limit the host's End can arrive before our own tick: the reason
  // is still the time limit. Well before it, it is the other device.
  const early = guestRig()
  await early.g.onControl(hostProof); await early.g.onControl(offer); await early.g.accept()
  await early.g.onControl({ type: 'access-active', v: 1, id: v.binding.offer_id, revision: 1 })
  early.at(v.now + 100)
  await early.g.onControl({ type: 'access-end', v: 1, id: v.binding.offer_id })
  eq(early.g.view().reason, 'the other device ended it', 'an End well before the limit')
  const atLimit = guestRig()
  await atLimit.g.onControl(hostProof); await atLimit.g.onControl(offer); await atLimit.g.accept()
  await atLimit.g.onControl({ type: 'access-active', v: 1, id: v.binding.offer_id, revision: 1 })
  atLimit.at(v.now + 599) // the host's clock (or tick) is a moment ahead of ours
  await atLimit.g.onControl({ type: 'access-end', v: 1, id: v.binding.offer_id })
  eq(atLimit.g.view().reason, 'the time limit was reached', 'the host ending at the limit first')
}

{ // Leaving: our End, the host's receipt, our confirmation.
  const { g, sent } = guestRig()
  await g.onControl(hostProof)
  await g.onControl(offer)
  await g.accept()
  await g.onControl({ type: 'access-active', v: 1, id: v.binding.offer_id, revision: 1 })
  g.leave()
  eq(sent.at(-1), { type: 'access-end', v: 1, id: v.binding.offer_id }, 'our end')
  await g.onControl({ type: 'access-ended', v: 1, id: v.binding.offer_id })
  eq(sent.at(-1), { type: 'access-end-confirmed', v: 1, id: v.binding.offer_id }, 'confirmation')
}

// The browser ceremony: a claimer follows the host's purpose, re-sends the
// SAME element with it, and binds the role-bearing canon. No way back.
function fakeSession() {
  const s = { canons: [] }
  s.message = () => new TextEncoder().encode('guest-element')
  s.finish = () => true
  s.ourConfirm = (_m, _t, canon) => { s.canons.push(canon); return new Uint8Array([1, 2, 3]) }
  s.verifyPeerConfirm = (_m, _t, canon) => { s.canons.push(canon); return true }
  s.secret = () => v.secret
  return s
}
function ceremony({ claimer = true } = {}) {
  const sent = []
  const session = fakeSession()
  const c = new PakeCeremony({
    nameplate: '8520', caps: ['transfer'], capsCanon: 'transfer', session, claimer,
    sendSignal: (p) => sent.push(p), getFingerprints: () => ({ mine: v.guest_fp, theirs: v.host_fp }),
  })
  return { c, sent, session }
}
const hostElement = { type: 'pake-msg', v: 2, msg: btoa('host-element'), np: '8520', purpose: 'temporary-access-v1', access_role: 'host', access_binding: v.binding }
const hostConfirm = { type: 'pake-confirm', v: 2, mac: btoa('mac'), msg: btoa('host-element'), np: '8520', purpose: 'temporary-access-v1', access_role: 'host', access_binding: v.binding }
{
  const { c, sent, session } = ceremony()
  c.sendOurMessage()
  eq(sent[0].purpose, undefined, 'a claimer opens with an ordinary element')
  c.onSignal(hostElement)
  eq(c.temporary?.binding && bindingJson(c.temporary.binding), v.binding_json, 'switched to temporary')
  eq(c.caps, [v.caps], 'temporary caps')
  eq(sent[1], { type: 'pake-msg', v: 2, msg: sent[0].msg, np: '8520', purpose: 'temporary-access-v1', access_binding: binding, access_role: 'recipient' }, 'same element re-sent with the purpose')
  const confirm = sent.find((p) => p.type === 'pake-confirm')
  eq(confirm.purpose === 'temporary-access-v1' && confirm.access_role === 'recipient' && confirm.caps[0] === v.caps, true, 'confirmation carries the purpose')
  c.onSignal(hostConfirm)
  eq(c.secret, v.secret, 'confirmed')
  eq(session.canons.every((canon) => canon === v.confirm_canon), true, 'every MAC binds the role-bearing canon')
}
{ // A host payload without the purpose after the switch, or with another binding: refused.
  const a = ceremony()
  a.c.onSignal(hostElement)
  a.c.onSignal({ ...hostConfirm, purpose: undefined, access_binding: undefined, access_role: undefined })
  eq(!!a.c.aborted && !a.c.secret, true, 'ordinary confirmation after the switch refused')
  const b = ceremony()
  b.c.onSignal(hostElement)
  b.c.onSignal({ ...hostConfirm, access_binding: { ...v.binding, revision: 2 } })
  eq(!!b.c.aborted && !b.c.secret, true, 'another binding refused')
  // A creator never becomes temporary; a malformed marker is refused.
  const d = ceremony({ claimer: false })
  d.c.onSignal(hostElement)
  eq(!!d.c.aborted && !d.c.temporary, true, 'a creator refuses a temporary element')
  const e = ceremony()
  e.c.onSignal({ ...hostElement, access_role: 'recipient' })
  eq(!!e.c.aborted && !e.c.temporary, true, 'a recipient-role element refused')
}

console.log(`temporaryAccess: ${checks} checks pass`)
