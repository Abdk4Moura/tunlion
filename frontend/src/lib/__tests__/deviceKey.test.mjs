// node frontend/src/lib/__tests__/deviceKey.test.mjs
// The browser device key's bytes match the reference vector the CLI's tests
// read too (proofs/browser_key_vectors.json): the self-certificate, the link
// binding over both DTLS fingerprints, the possession message and its
// signature. And a browser that cannot hold a key, or a link whose
// fingerprints are unknown, never sends a proof that is not bound to the link.
import { readFileSync } from 'node:fs'
import assert from 'node:assert/strict'

const { certCanonical, linkBinding, linkPossessionMessage, answerChallenge, respondToChallenge, hex, unhex } = await import('../deviceKey.js')
const v = JSON.parse(readFileSync(new URL('../../../../proofs/browser_key_vectors.json', import.meta.url), 'utf8'))

const pub = unhex(v.device_pub)
assert.equal(hex(certCanonical(pub, pub, v.cert.expires, v.cert.issued)), v.cert_canonical, 'certificate bytes')
const nonce = unhex(v.nonce)
const binding = await linkBinding(v.fp_browser.toLowerCase(), v.fp_daemon, nonce)
assert.equal(hex(binding), v.link_binding, 'link binding')
assert.equal(hex(await linkBinding(v.fp_daemon, v.fp_browser, nonce)), v.link_binding, 'either order')
const msg = await linkPossessionMessage(nonce, v.fp_browser, v.fp_daemon, v.cert, unhex(v.receiver_device_pub))
assert.equal(hex(msg), v.possession_message, 'possession message')

const key = await crypto.subtle.importKey('pkcs8', unhex(v.pkcs8), { name: 'Ed25519' }, false, ['sign'])
assert.equal(hex(new Uint8Array(await crypto.subtle.sign('Ed25519', key, msg))), v.possession_sig, 'signature')
const certSig = new Uint8Array(await crypto.subtle.sign('Ed25519', key, certCanonical(pub, pub, v.cert.expires, v.cert.issued)))
assert.equal(hex(certSig), v.cert.sig, 'self-certificate signature')

// Node has no IndexedDB: no key is held, so the answer says so.
const challenge = { type: 'identity-nonce-challenge', nonce: v.nonce, receiver_device_pub: v.receiver_device_pub, binding_type: 3 }
const fps = { mine: v.fp_browser, theirs: v.fp_daemon }
assert.deepEqual(await answerChallenge(challenge, fps), { type: 'identity-unavailable', nonce: v.nonce, reason: 'no-key' })
// No fingerprints, or a malformed challenge: never a proof.
assert.equal((await answerChallenge(challenge, null)).reason, 'link')
assert.equal((await answerChallenge({ ...challenge, nonce: 'zz' }, fps)).type, 'identity-unavailable')
// Another version's challenge (no link-bound type, or an unknown one) gets no
// frame at all: a version mismatch the caller stops on, never a weaker answer.
const older = { type: 'identity-nonce-challenge', nonce: v.nonce, receiver_device_pub: v.receiver_device_pub }
assert.deepEqual(await answerChallenge(older, fps), { type: 'version-mismatch', which: 'older' })
assert.deepEqual(await answerChallenge({ ...older, binding_type: 4 }, fps), { type: 'version-mismatch', which: 'newer' })
// A mismatch is never answered, not even when its handler throws: it must not
// fall through to identity-unavailable (an old device's anonymous path).
{
  const sent = []
  let told = null
  await respondToChallenge(older, fps, { send: (f) => sent.push(f), onVersion: (w) => { told = w; throw new Error('handler failed') } })
  assert.equal(told, 'older')
  assert.deepEqual(sent, [], 'nothing sent on a mismatch, even when the handler throws')
  const sentOk = []
  await respondToChallenge(challenge, fps, { send: (f) => sentOk.push(f), onVersion: () => { throw new Error('not a mismatch') } })
  assert.equal(sentOk.length, 1, 'a current challenge is answered once')
}
console.log('deviceKey: 13 checks pass')
