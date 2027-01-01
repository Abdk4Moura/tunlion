// PROTOCOL: the guest half of temporary access redeemed by code (the CLI's
// send::ceremony temporary purpose and cli temporary_session; keep them in
// step). A host runs `tunlion add --allow shell --expires 10m`; a browser that
// enters the code is the guest ("recipient").
//
// Every byte here is pinned by proofs/temporary_access_vectors.json, which the
// Rust tests replay too. All encodings are serde_json's compact form: the
// objects below are built field by field in the Rust declaration order, never
// re-serialized from what the peer sent.
//
// The order of a session:
//   1. The host's first pake-msg names purpose "temporary-access-v1" and its
//      binding. The guest checks the binding's shape, then runs the SAME PAKE
//      with caps ["temporary-access-v1:" + SHA-256(binding)] and a confirm
//      canon that also binds which fingerprint is the host's. Every guest
//      PAKE payload echoes purpose, binding and role "recipient". There is no
//      fallback to an ordinary pairing.
//   2. After mutual confirmation each side proves its device key over the
//      session value SHA-256("tunlion/temporary-session/v1\0" || secret).
//   3. The host sends a signed offer; the guest checks it against the binding
//      (the digest covers the scope and its time limit) and shows it. Only an
//      explicit Accept signs the acceptance bytes.
//   4. On access-active the shell may be opened with access-open{kind:"pty"}.
//      The host's engine ends it at the time limit; the guest also stops at
//      that time and on access-end.
//
// Pure: signing, verification, the clock and sending are injected.

const enc = new TextEncoder()
export const PURPOSE = 'temporary-access-v1'
/// Clock difference allowed between host and guest when naming why access
/// ended at its limit (wording only: the host enforces the limit).
export const LIMIT_SKEW_SECS = 5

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

// ---- SHA-256 (synchronous: the PAKE ceremony's inbound step is synchronous)
const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
])
export function sha256(data) {
  const len = data.length
  const padded = new Uint8Array(((len + 9 + 63) >> 6) << 6)
  padded.set(data)
  padded[len] = 0x80
  const view = new DataView(padded.buffer)
  view.setUint32(padded.length - 8, Math.floor(len / 0x20000000), false)
  view.setUint32(padded.length - 4, (len << 3) >>> 0, false)
  const h = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19])
  const w = new Uint32Array(64)
  const rotr = (x, n) => (x >>> n) | (x << (32 - n))
  for (let off = 0; off < padded.length; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(off + 4 * i, false)
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3)
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10)
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0
    }
    let [a, b, c, d, e, f, g, hh] = h
    for (let i = 0; i < 64; i++) {
      const t1 = (hh + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i]) >>> 0
      const t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) >>> 0
      hh = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh
  }
  const out = new Uint8Array(32)
  const ov = new DataView(out.buffer)
  for (let i = 0; i < 8; i++) ov.setUint32(4 * i, h[i], false)
  return out
}

// ---- canonical values (serde_json order and shape) -------------------------

const isU64 = (n) => Number.isSafeInteger(n) && n >= 0
const isBytes32 = (a) => Array.isArray(a) && a.length === 32 && a.every((x) => Number.isInteger(x) && x >= 0 && x <= 255)
const isHex64 = (s) => typeof s === 'string' && /^[0-9a-fA-F]{64}$/.test(s)
const json = (v) => enc.encode(JSON.stringify(v))

/// The binding from a host payload, rebuilt in declaration order, or null when
/// the payload carries none. Throws on a temporary marker that is malformed or
/// not the host's (inspect_temporary_binding: fail closed, never ordinary).
export function bindingFrom(data) {
  if (data?.purpose === undefined && data?.access_binding === undefined) return null
  const b = data.access_binding
  if (data.purpose !== PURPOSE || data.access_role !== 'host' || !b || typeof b !== 'object'
    || !isHex64(b.offer_id) || !isU64(b.revision) || b.revision === 0
    || !isBytes32(b.offer_digest) || !isBytes32(b.host_peer)) {
    throw new Error('this code is for a kind of access this page does not support')
  }
  return { offer_id: b.offer_id, revision: b.revision, offer_digest: [...b.offer_digest], host_peer: [...b.host_peer] }
}

export const bindingJson = (binding) => JSON.stringify(binding)
export const sameBinding = (a, b) => !!a && !!b && bindingJson(a) === bindingJson(b)

/// The PAKE caps a temporary ceremony agrees on.
export const temporaryCaps = (binding) => `${PURPOSE}:${hex(sha256(json(binding)))}`

/// The confirmation canon: caps plus which fingerprint is the host's.
export const confirmCanon = (capsCanon, hostFp, guestFp) => `${capsCanon}|roles:${JSON.stringify([hostFp, guestFp])}`

/// SHA-256("tunlion/temporary-session/v1\0" || pinned secret).
export function sessionValue(secretHex) {
  const secret = unhex(secretHex)
  if (!secret || secret.length !== 32) throw new Error('no confirmed session')
  return sha256(concat(enc.encode('tunlion/temporary-session/v1\0'), secret))
}

/// The possession message `sender` signs for `receiver` in `role`.
export function possessionMessage(binding, session, role, sender, receiver) {
  return json(['tunlion/temporary-possession/v1', binding, [...session], role, [...sender], [...receiver]])
}

function canonicalSpec(s) {
  if (!s || typeof s !== 'object' || !Array.isArray(s.folders) || !Array.isArray(s.services)
    || typeof s.shell !== 'boolean' || typeof s.device_network !== 'boolean' || typeof s.shell_as_root !== 'boolean'
    || (s.shell_as_root && !s.shell)
    || s.folders.length + s.services.length > 64) return null
  const folders = []
  for (const f of s.folders) {
    if (!f || typeof f.id !== 'string' || typeof f.path !== 'string' || !['ReadOnly', 'ReadWrite'].includes(f.mode)) return null
    folders.push({ id: f.id, path: f.path, mode: f.mode })
  }
  const services = []
  for (const v of s.services) {
    if (!v || typeof v.id !== 'string' || typeof v.target !== 'string' || !['Tcp', 'Udp'].includes(v.protocol)) return null
    services.push({ id: v.id, target: v.target, protocol: v.protocol })
  }
  return { folders, services, shell: s.shell, device_network: s.device_network, shell_as_root: s.shell_as_root }
}

function canonicalLifetime(l) {
  if (l === 'UntilEnded') return 'UntilEnded'
  if (l && typeof l === 'object' && Object.keys(l).length === 1 && isU64(l.ExpiresAt)) return { ExpiresAt: l.ExpiresAt }
  return null
}

const STATES = ['Offered', 'Active', 'Ended', 'Expired', 'Declined']
const RELATIONSHIPS = ['Owned', 'External', 'Delegated', 'Temporary']

/// An AgreementSnapshot rebuilt in declaration order, or null if malformed.
export function canonicalSnapshot(s) {
  if (!s || typeof s !== 'object') return null
  const spec = canonicalSpec(s.spec)
  const lifetime = canonicalLifetime(s.lifetime)
  if (!isHex64(s.id) || !isU64(s.revision) || !isBytes32(s.peer) || !isBytes32(s.host_peer)
    || typeof s.name !== 'string' || s.name.length > 256 || !RELATIONSHIPS.includes(s.relationship)
    || !spec || !lifetime || !isU64(s.claim_expires_at) || !STATES.includes(s.state)
    || !(s.accepted_revision === null || isU64(s.accepted_revision))) return null
  return {
    id: s.id, revision: s.revision, peer: [...s.peer], host_peer: [...s.host_peer], name: s.name,
    relationship: s.relationship, spec, lifetime, claim_expires_at: s.claim_expires_at,
    state: s.state, accepted_revision: s.accepted_revision,
  }
}

export const offerDigest = (binding, spec, lifetime, claim) =>
  sha256(json(['tunlion/temporary-offer/v1', binding.offer_id, binding.revision, binding.host_peer, spec, lifetime, claim]))

export const reviewBytes = (s) => concat(enc.encode('tunlion/access-review/v1\0'), json(s))

export const acceptanceBytes = (s) => concat(enc.encode('tunlion/access-accept/v1\0'),
  json([s.id, s.revision, s.peer, s.host_peer, s.name, s.relationship, s.spec, s.lifetime, s.claim_expires_at]))

const expired = (lifetime, now) => lifetime !== 'UntilEnded' && now >= lifetime.ExpiresAt

/// AuthenticatedReview::verify without the signature: why this offer may not
/// be shown, or null. `localPeer` is this browser's device key (32 bytes).
export function offerProblem(binding, s, localPeer, now) {
  const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i])
  if (!eq(s.host_peer, binding.host_peer) || !eq(s.peer, [...localPeer]) || eq(s.peer, s.host_peer)
    || s.id !== binding.offer_id || s.revision !== binding.revision || s.relationship !== 'Temporary'
    || s.state !== 'Offered' || s.accepted_revision !== null) return 'the offer does not match the code'
  if (expired(s.lifetime, now) || s.claim_expires_at <= now) return 'the offer has expired'
  // The card shows every grant it asks the guest to accept; device
  // networking has no line here, so an offer carrying it is refused.
  if (s.spec.device_network) return 'the offer includes device networking, which this page cannot show'
  if (!eq([...offerDigest(binding, s.spec, s.lifetime, s.claim_expires_at)], binding.offer_digest)) return 'the offer does not match the code'
  return specProblem(s.spec)
}

/// AccessSpec::validate: unique non-empty ids (at most 128 characters),
/// absolute folder paths, and service targets on one specific address and a
/// nonzero port. Why `spec` is malformed, or null. Pure.
export function specProblem(spec) {
  if (spec.folders.length + spec.services.length > 64) return 'the offer names too many resources'
  const ids = new Set()
  for (const id of [...spec.folders.map((f) => f.id), ...spec.services.map((s) => s.id)]) {
    if (!id || id.length > 128 || ids.has(id)) return 'the offer was malformed'
    ids.add(id)
  }
  const absolute = (p) => p.startsWith('/') || /^[A-Za-z]:[\\/]/.test(p) || p.startsWith('\\\\')
  if (spec.folders.some((f) => !absolute(f.path) || f.path.length > 4096)) return 'the offer was malformed'
  for (const s of spec.services) {
    const m = s.target.match(/^\[([^\]]+)\]:(\d+)$/) || s.target.match(/^([^:]+):(\d+)$/)
    if (!m || Number(m[2]) < 1 || Number(m[2]) > 65535) return 'the offer was malformed'
    const ip = m[1].toLowerCase()
    if (ip === '0.0.0.0' || ip === '::' || /^ff/.test(ip) || /^(22[4-9]|23\d)\./.test(ip)) return 'the offer was malformed'
  }
  return null
}

/// Rust AccessSpec::is_subset_of: every kept resource byte-for-byte the
/// same, and nothing added (a shell, root for the shell, or device
/// networking). Pure.
export function specNarrows(next, prev) {
  const same = (a, b) => JSON.stringify(a) === JSON.stringify(b)
  return next.folders.every((f) => prev.folders.some((p) => same(p, f)))
    && next.services.every((s) => prev.services.some((p) => same(p, s)))
    && (!next.shell || prev.shell)
    && (!next.device_network || prev.device_network)
    && (!next.shell_as_root || prev.shell_as_root)
}

/// Rust Lifetime::no_longer_than. Pure.
export function lifetimeNoLonger(next, prev) {
  if (prev === 'UntilEnded') return true
  return next !== 'UntilEnded' && next.ExpiresAt <= prev.ExpiresAt
}

/// Whether the web app should close its terminal for this view: only an
/// active agreement whose scope has the shell keeps one open. Pure.
export const terminalMustClose = (view) => !(view.phase === 'active' && view.shell)

/// AuthenticatedReview::review_revision without the signature: why a new
/// revision of the agreement under review may not be taken, or null. The
/// host may change what it shares (its "Change what's shared" and "Set a
/// time limit"), never who the agreement is between. Pure.
export function revisionProblem(prev, s, now) {
  const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i])
  if (s.id !== prev.id || !eq(s.peer, prev.peer) || !eq(s.host_peer, prev.host_peer)
    || s.relationship !== prev.relationship || s.name !== prev.name
    || s.claim_expires_at !== prev.claim_expires_at) return 'the changed offer is not for this agreement'
  if (s.revision <= prev.revision) return 'the changed offer is older than the one in force'
  if (['Ended', 'Declined', 'Expired'].includes(s.state)) return 'the agreement has ended'
  if (expired(s.lifetime, now)) return 'the offer has expired'
  if (s.spec.device_network) return 'the offer includes device networking, which this page cannot show'
  return specProblem(s.spec)
}

/// What the guest is offered, in the words the CLI's review uses. Pure.
export function scopeLines(spec) {
  const lines = []
  for (const f of spec.folders) lines.push(`Folder ${f.path} · ${f.mode === 'ReadWrite' ? 'read & write' : 'read-only'}`)
  for (const s of spec.services) lines.push(`Service ${s.target}`)
  if (spec.shell) lines.push(spec.shell_as_root ? 'Shell on that device, as root' : "Shell on that device, as its owner's account")
  return lines
}

/// Seconds left before the time limit, or null for until-ended. Pure.
export const secondsLeft = (lifetime, now) => (lifetime === 'UntilEnded' ? null : Math.max(0, lifetime.ExpiresAt - now))

/// The card's time line, from the signed lifetime and nothing else: "for
/// 30 min more (ends at 16:10)", or "until they end it". `clock(at)` words a
/// Unix time as the local clock. The one place the browser decides what end
/// to show. Pure.
export function untilLine(lifetime, now, clock = (at) => new Date(at * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })) {
  const left = secondsLeft(lifetime || 'UntilEnded', now)
  return left == null ? 'until they end it' : `for ${durationLabel(left)} more (ends at ${clock(lifetime.ExpiresAt)})`
}

/// "9 min", "1 h 5 min", "40 s". Pure.
export function durationLabel(secs) {
  if (secs < 60) return `${secs} s`
  if (secs < 3600) return `${Math.ceil(secs / 60)} min`
  const h = Math.floor(secs / 3600)
  const m = Math.floor((secs % 3600) / 60)
  return m ? `${h} h ${m} min` : `${h} h`
}

/// The guest's agreement state machine, started once the PAKE confirmed.
///   phase: 'proving' -> 'review' -> 'accepting' -> 'active' -> 'ended'
///   ended carries `reason`.
/// Injected: send(control), sign(bytes) -> Promise<sig bytes>,
/// verify(pub bytes, msg bytes, sig bytes) -> Promise<bool>, now() -> seconds,
/// onChange(view) for the UI.
export class TemporaryGuest {
  constructor({ binding, secret, localPeer, send, sign, verify, now = () => Math.floor(Date.now() / 1000), onChange = () => {} }) {
    this.binding = binding
    this.session = sessionValue(secret)
    this.local = localPeer
    this.host = Uint8Array.from(binding.host_peer)
    this.send = send
    this.sign = sign
    this.verify = verify
    this.now = now
    this.onChange = onChange
    this.phase = 'proving'
    this.hostProven = false
    this.snapshot = null
    this.reason = null
    this._chain = Promise.resolve()
  }

  /// Send our possession proof. Call once, when the link is up.
  async start() {
    const msg = possessionMessage(this.binding, this.session, 'recipient', this.local, this.host)
    const sig = await this.sign(msg)
    this.send({ type: 'access-possession', v: 1, peer: hex(this.local), signature: hex(sig) })
  }

  view() {
    const s = this.snapshot
    return {
      phase: this.phase, reason: this.reason,
      scope: s ? scopeLines(s.spec) : [], shell: !!s?.spec.shell, lifetime: s?.lifetime || null,
    }
  }

  _set(phase, reason = null) {
    this.phase = phase
    if (reason) this.reason = reason
    this.onChange(this.view())
  }

  /// End locally and say why. Idempotent.
  end(reason) {
    if (this.phase === 'ended') return
    this._set('ended', reason)
  }

  /// Leave on purpose: tell the host, which ends the agreement for both.
  leave() {
    if (this.phase === 'ended') return
    this.send({ type: 'access-end', v: 1, id: this.binding.offer_id })
    this.end('you ended it')
  }

  /// Whether the time limit has been reached, allowing the two devices'
  /// clocks LIMIT_SKEW_SECS of difference (the host ends it on its clock).
  limitReached() {
    const l = this.snapshot?.lifetime
    return !!l && l !== 'UntilEnded' && this.now() + LIMIT_SKEW_SECS >= l.ExpiresAt
  }

  /// The time limit passed: stop here even before the host's frame arrives.
  tick() {
    if (this.phase !== 'ended' && this.snapshot && expired(this.snapshot.lifetime, this.now())) this.end('the time limit was reached')
  }

  /// Accept the offer under review. Only this signs the acceptance.
  async accept() {
    if (this.phase !== 'review') return
    this._set('accepting')
    const s = this.snapshot
    const sig = await this.sign(acceptanceBytes(s))
    this.send({ type: 'access-accept', v: 1, id: s.id, revision: s.revision, signature: hex(sig) })
  }

  decline() {
    if (this.phase !== 'review') return
    this.send({ type: 'access-decline', v: 1, id: this.snapshot.id, revision: this.snapshot.revision })
    this.end('you declined it')
  }

  /// The frame that opens the shell on the accepted revision.
  ptyOpen(sid, cols, rows) {
    const s = this.snapshot
    if (this.phase !== 'active' || !s?.spec.shell) return null
    return { type: 'access-open', v: 1, id: s.id, revision: s.revision, sid, kind: 'pty', cols, rows, term: 'xterm-256color' }
  }

  /// Feed an `access-*` control. Serialized: each waits for the previous.
  onControl(msg) {
    this._chain = this._chain.then(() => this._control(msg)).catch((e) => this.end(String(e?.message || e)))
    return this._chain
  }

  async _control(msg) {
    if (this.phase === 'ended') {
      // The end exchange continues after we stopped: a repeated End gets the
      // same receipt, and the host's receipt for our End gets a confirmation.
      if (msg?.id !== this.binding.offer_id) return
      if (msg.type === 'access-end') this.send({ type: 'access-ended', v: 1, id: msg.id })
      if (msg.type === 'access-ended') this.send({ type: 'access-end-confirmed', v: 1, id: msg.id })
      return
    }
    if (msg?.v !== 1) throw new Error('the other device sent an unsupported message')
    switch (msg.type) {
      case 'access-possession': {
        const peer = unhex(msg.peer)
        const sig = unhex(msg.signature)
        if (!peer || peer.length !== 32 || !sig || sig.length !== 64 || hex(peer) !== hex(this.host)) throw new Error('the other device is not the one that made the code')
        const ok = await this.verify(this.host, possessionMessage(this.binding, this.session, 'host', this.host, this.local), sig)
        if (!ok) throw new Error('the other device could not prove it made the code')
        this.hostProven = true
        return
      }
      case 'access-offer': {
        if (!this.hostProven) throw new Error('the offer arrived before the other device proved itself')
        const s = canonicalSnapshot(msg.snapshot)
        const sig = unhex(msg.signature)
        if (!s || !sig || sig.length !== 64) throw new Error('the offer was malformed')
        // The first offer is checked against the code; a later revision (the
        // host changed what it shares or its time limit) against the
        // agreement in force.
        const problem = this.snapshot ? revisionProblem(this.snapshot, s, this.now()) : offerProblem(this.binding, s, this.local, this.now())
        if (problem) throw new Error(problem)
        if (!(await this.verify(this.host, reviewBytes(s), sig))) throw new Error('the offer was not signed by the device that made the code')
        // The host's "accepted" is a claim, not a fact: the guest checks it.
        // Only a narrowing (its own subset and lifetime checks) of an
        // agreement this guest accepted and is using applies without a new
        // signature; anything else, whatever the host says, is reviewed.
        const prev = this.snapshot
        const inPlace = prev && this.phase === 'active'
          && prev.state === 'Active' && prev.accepted_revision === prev.revision
          && s.state === 'Active' && s.accepted_revision === s.revision
          && specNarrows(s.spec, prev.spec) && lifetimeNoLonger(s.lifetime, prev.lifetime)
        this.snapshot = s
        if (inPlace) {
          this._set('active')
        } else {
          s.state = 'Offered'
          s.accepted_revision = null
          this._set('review')
        }
        return
      }
      case 'access-active': {
        const s = this.snapshot
        if (this.phase !== 'accepting' || !s || msg.id !== s.id || msg.revision !== s.revision) throw new Error('activation does not match the accepted scope')
        s.state = 'Active'
        s.accepted_revision = s.revision
        this._set('active')
        return
      }
      case 'access-end':
        if (msg.id !== this.binding.offer_id) throw new Error('wrong agreement')
        this.send({ type: 'access-ended', v: 1, id: this.binding.offer_id })
        // At the time limit the host ends it too, and its End can arrive
        // before this page's own once-a-second check: that is still the
        // time limit, not the other device choosing to end it.
        this.end(this.limitReached() ? 'the time limit was reached' : 'the other device ended it')
        return
      case 'access-ended':
      case 'access-end-confirmed':
        if (msg.id !== this.binding.offer_id) throw new Error('wrong agreement')
        if (msg.type === 'access-ended') this.send({ type: 'access-end-confirmed', v: 1, id: this.binding.offer_id })
        this.end(this.reason || 'it ended')
        return
      default:
        throw new Error('the other device sent an unsupported message')
    }
  }
}
