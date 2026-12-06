// This browser's device key: what makes a browser a device.
//
// A browser holds one Ed25519 device key, made with WebCrypto as
// NON-EXTRACTABLE (no script, this one included, can read the private half)
// and kept in IndexedDB, so it survives a reload and a returning visit but
// not "clear site data". It travels as a self-certificate (userPub ==
// devicePub): that names the key and grants nothing. What this browser may do
// on a device is that device's access engine's answer, from the `Pair` and the
// grants a pairing by code made for this key. A new key (site data cleared)
// is a new device and starts with nothing.
//
// It proves possession on every link, bound to the link: when a device sends
// `identity-nonce-challenge`, the answer is an `identity-expose` with
// `binding_type: 3`, a signature over `filament_id::possession_msg` whose
// binding value is
//
//   SHA-256("filament-identity-link-binding-v1\0"
//           || u32be len(lo) || lo || u32be len(hi) || hi || nonce)
//
// over both DTLS fingerprints of this link (uppercased, sorted) and the
// device's nonce. A proof made for one link verifies on no other. The bytes
// are pinned by proofs/browser_key_vectors.json, which the CLI's tests read
// too (cli `browser_key_tests`, peerloop `recv::identity` tests).
//
// Ed25519 only: every browser the web app targets has it in WebCrypto
// (Chrome and Edge 137+, Firefox 129+, Safari 17+). A browser without it
// holds no key, answers `identity-unavailable`, and is refused by every
// device: device keys are Ed25519 everywhere in tunlion, so a P-256 key
// would name nothing a device could grant.

const DB = 'tunlion'
const STORE = 'device'
const SLOT = 'key'
const enc = new TextEncoder()
const CERT_DOMAIN = enc.encode('filament/identity-device-cert/v1')
const POSSESSION_TAG = enc.encode('filament-identity-possession-v1')
const LINK_LABEL = enc.encode('filament-identity-link-binding-v1\0')
const SCOPE_USER = 0x00
// The certificate names the key; it is not a membership. Long-lived, so a
// returning visitor's key keeps the certificate a device recorded for it.
const CERT_LIFETIME = 10 * 365 * 86400

export const hex = (b) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('')
export const unhex = (s) => {
  if (typeof s !== 'string' || s.length % 2 || /[^0-9a-f]/i.test(s)) return null
  const out = new Uint8Array(s.length / 2)
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16)
  return out
}

const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let o = 0
  for (const p of parts) { out.set(p, o); o += p.length }
  return out
}
const u32le = (n) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n, true); return b }
const u32be = (n) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n, false); return b }
const u64le = (n) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(n), true); return b }
const lp = (b) => concat(u32le(b.length), b)
const sha256 = async (b) => new Uint8Array(await crypto.subtle.digest('SHA-256', b))

/// The bytes a device certificate signs (filament_id `canonical_for_signing`).
export function certCanonical(devicePub, userPub, expires, issued) {
  return concat(CERT_DOMAIN, devicePub, userPub, u64le(expires), u64le(issued))
}

/// filament_id::link_binding: both DTLS fingerprints of the link and the nonce.
export async function linkBinding(fpA, fpB, nonce) {
  const a = String(fpA).trim().toUpperCase()
  const b = String(fpB).trim().toUpperCase()
  const [lo, hi] = a <= b ? [a, b] : [b, a]
  const lob = enc.encode(lo)
  const hib = enc.encode(hi)
  return sha256(concat(LINK_LABEL, u32be(lob.length), lob, u32be(hib.length), hib, nonce))
}

/// filament_id::possession_msg for a `0x03` (link-bound) proof.
export async function linkPossessionMessage(nonce, fpA, fpB, cert, receiverPub) {
  const devicePub = unhex(cert.devicePub)
  const userPub = unhex(cert.userPub)
  const certHash = await sha256(certCanonical(devicePub, userPub, cert.expires, cert.issued))
  const caps = await sha256(enc.encode('transfer'))
  return concat(
    lp(POSSESSION_TAG), lp(Uint8Array.of(0x03)), lp(await linkBinding(fpA, fpB, nonce)),
    lp(Uint8Array.of(SCOPE_USER)), lp(caps), lp(certHash), lp(devicePub), lp(receiverPub),
  )
}

/// A self-certificate for `key` ({privateKey, publicKey}), issued at `now`.
export async function selfCert(key, now = Math.floor(Date.now() / 1000)) {
  const pub = new Uint8Array(await crypto.subtle.exportKey('raw', key.publicKey))
  const issued = now
  const expires = now + CERT_LIFETIME
  const sig = new Uint8Array(await crypto.subtle.sign('Ed25519', key.privateKey, certCanonical(pub, pub, expires, issued)))
  return { devicePub: hex(pub), userPub: hex(pub), expires, issued, sig: hex(sig) }
}

function openDb(idb) {
  return new Promise((resolve, reject) => {
    const req = idb.open(DB, 1)
    req.onupgradeneeded = () => req.result.createObjectStore(STORE)
    req.onsuccess = () => resolve(req.result)
    req.onerror = () => reject(req.error)
  })
}

function tx(db, mode, fn) {
  return new Promise((resolve, reject) => {
    const t = db.transaction(STORE, mode)
    const req = fn(t.objectStore(STORE))
    t.oncomplete = () => resolve(req?.result)
    t.onerror = () => reject(t.error)
    t.onabort = () => reject(t.error)
  })
}

async function loadOrCreate() {
  const idb = globalThis.indexedDB
  if (!idb) throw new Error('this browser has no IndexedDB, so it cannot keep a device key')
  const db = await openDb(idb)
  try {
    const held = await tx(db, 'readonly', (s) => s.get(SLOT))
    const now = Math.floor(Date.now() / 1000)
    if (held?.privateKey && held?.publicKey && held?.cert && held.cert.expires > now + 30 * 86400) return held
    // No key yet (or a certificate near its end): keep the key, never
    // replace it, and only re-sign the certificate.
    const key = held?.privateKey && held?.publicKey
      ? { privateKey: held.privateKey, publicKey: held.publicKey }
      : await crypto.subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify'])
    if (key.privateKey.extractable) throw new Error('refusing an extractable device key')
    const rec = { privateKey: key.privateKey, publicKey: key.publicKey, cert: await selfCert(key, now) }
    await tx(db, 'readwrite', (s) => s.put(rec, SLOT))
    return rec
  } finally {
    db.close()
  }
}

let held = null

/// This browser's device key and certificate, made on first use. Rejects when
/// the browser cannot hold one (no Ed25519 in WebCrypto, no IndexedDB).
export function deviceKey() {
  if (!held) held = loadOrCreate().catch((e) => { held = null; throw e })
  return held
}

/// This browser's device key, as a device names it (64 hex), or null.
export async function devicePubHex() {
  try {
    return (await deviceKey()).cert.devicePub
  } catch {
    return null
  }
}

/// Answer a challenge on a link: `send(frame)` gets the proof (or the
/// explicit identity-unavailable when making it failed), and a challenge of
/// another version goes to `onVersion(which)` with NOTHING sent, ever: an
/// error in that handler is swallowed here, so it can never fall through to
/// the identity-unavailable answer (which an old device would take as an
/// anonymous browser). Resolves when done.
export function respondToChallenge(challenge, fps, { send, onVersion }) {
  return answerChallenge(challenge, fps).then(
    (reply) => {
      if (reply.type === 'version-mismatch') {
        try { onVersion(reply.which) } catch { /* nothing is sent either way */ }
        return
      }
      send(reply)
    },
    () => send({ type: 'identity-unavailable', nonce: challenge?.nonce }),
  )
}

/// The answer to an `identity-nonce-challenge` on a link with fingerprints
/// `fps` ({mine, theirs}): a link-bound `identity-expose`, or
/// `identity-unavailable` when this browser holds no key or the link's
/// fingerprints are not known (never a proof that is not bound to the link).
export async function answerChallenge(challenge, fps) {
  // `reason` says why, for the device to word its refusal: this browser
  // holds no key, or this link names no single certificate to bind to.
  const unavailable = (reason) => ({ type: 'identity-unavailable', nonce: challenge?.nonce, reason })
  // A challenge that does not ask for a link-bound (0x03) proof comes from
  // another tunlion version: none (older) or another type (newer). Nothing is
  // sent back, no weaker answer and no proof it cannot verify: the caller
  // stops this link and says which side to update (fail closed, so a
  // challenge altered on the way can only stop a transfer, never downgrade
  // the proof a current device gets).
  if (challenge?.binding_type === undefined) return { type: 'version-mismatch', which: 'older' }
  if (challenge.binding_type !== 3) return { type: 'version-mismatch', which: 'newer' }
  const nonce = unhex(challenge?.nonce)
  const receiver = unhex(challenge?.receiver_device_pub)
  if (!nonce || nonce.length !== 32 || !receiver || receiver.length !== 32) return unavailable('malformed')
  if (!fps?.mine || !fps?.theirs) return unavailable('link')
  let rec
  try {
    rec = await deviceKey()
  } catch {
    return unavailable('no-key')
  }
  if (hex(receiver) === rec.cert.devicePub) return unavailable('reflected') // our own key
  const msg = await linkPossessionMessage(nonce, fps.mine, fps.theirs, rec.cert, receiver)
  const sig = new Uint8Array(await crypto.subtle.sign('Ed25519', rec.privateKey, msg))
  return {
    type: 'identity-expose',
    v: 2,
    binding_type: 3,
    nonce: challenge.nonce,
    cert: rec.cert,
    possession_sig: hex(sig),
  }
}
