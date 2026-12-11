// PROTOCOL: the browser half of the SPAKE2 code ceremony (the CLI's
// send::ceremony::Ceremony; keep the two in step). Pure state: the SPAKE2
// session is injected (lib/pairing.js passes the WASM one), and it owns no
// timer. The caller calls tick() on its own cadence and the ceremony decides
// whether a re-send is due.
//
// C30: no single emit may be load-bearing. Our element, then our confirmation,
// is re-sent on a bounded backoff (RESEND_FIRST_MS, doubling to RESEND_CAP_MS)
// until the peer's confirmation verifies. Every copy is the SAME element and
// the SAME MAC: one SPAKE2 session per ceremony, so a re-send is never another
// password guess. A copy of a peer message we already processed is idempotent:
// a re-sent element is ignored (K comes from the first), and a re-sent
// confirmation after we confirmed is answered once with our same confirmation
// (the peer is still waiting for it), never verified as a second attempt.
//
// A confirmation binds the link it was made on. Two browsers already in one
// room have a link before the code is claimed, and the claimer then leaves and
// re-joins that room, so the ceremony can start on the old link and finish on
// a fresh one. A peer's confirmation made for the old link can arrive after we
// moved to the new one. It verifies against that old link's fingerprints, so
// it is a stale copy from a peer that holds K, not a wrong code: ignore it and
// wait for the copy made for this link (the peer's re-send binds its current
// link). Only a confirmation that matches no link of ours refuses the code.

import { bindingFrom, sameBinding, temporaryCaps, confirmCanon, PURPOSE } from './temporaryAccess.js'

// No compatibility: a PAKE frame of any other version is a build without the
// ML-KEM exchange, and pairing with it is refused.
export const PAKE_VERSION = 3
export const OLD_PEER = 'the other device runs a tunlion version without the current pairing key exchange; update both devices, then pair again'

export const RESEND_FIRST_MS = 250
export const RESEND_CAP_MS = 2000

/// Delay before the re-send that follows re-send number `step` (0-based):
/// 250, 500, 1000, then 2000 ms from there on.
export function resendDelay(step) {
  return Math.min(RESEND_FIRST_MS * 2 ** Math.min(step, 8), RESEND_CAP_MS)
}

/// A single v2 pairing attempt with one peer. Drives:
///   start → (send our element over signal) → finish on peer's element →
///   once K AND both fingerprints known → send confirm MAC → verify peer's →
///   on success: derive the pinned secret (HKDF(K)).
///
/// `session` is the pairing session, SPAKE2 plus ML-KEM-768 (message/kemKey/
/// finish/ciphertext/absorbCiphertext/hasKey/ourConfirm/verifyPeerConfirm/
/// secret). The side whose element sorts lower decapsulates; the other sends
/// its ciphertext on its confirmation, so the lower side confirms second. `sendSignal(data)` relays an opaque payload to
/// the peer via the server. `getFingerprints()` returns {mine, theirs} once SDP
/// is exchanged (or null). `getStaleFingerprints()` returns the {mine, theirs}
/// of earlier, closed links to the same peer (newest first).
/// What a person sees when the other side reports that the code did not match
/// (the CLI's PEER_REFUSED). Unauthenticated: it only ends a ceremony that has
/// not settled.
export const PEER_REFUSED = 'the other device could not confirm the code: wrong code, or the connection is being tampered with'

export class PakeCeremony {
  constructor({ nameplate, caps, capsCanon, session, sendSignal, getFingerprints, getStaleFingerprints = () => [], now = () => Date.now(), claimer = false }) {
    this.nameplate = nameplate
    // A claimer (this browser entered the code) follows the host's purpose:
    // when the host's first element names temporary access, this ceremony
    // becomes that one (see temporaryAccess.js), with no way back.
    this.claimer = claimer
    this.temporary = null // { binding } once the host's element named it
    this.caps = caps
    this.capsCanon = capsCanon
    this.session = session
    this.sendSignal = sendSignal
    this.getFingerprints = getFingerprints
    this.getStaleFingerprints = getStaleFingerprints
    this.now = now
    this.staleConfirms = 0 // peer confirmations made for an earlier link, ignored
    this.msg = session.message()
    this.ek = session.kemKey()
    this.sentMsg = false
    this.sentConfirm = false
    this.haveK = false
    this.secret = null // set ONLY after confirmation passes
    this._refused = false // our check of the peer's confirmation failed
    this.aborted = null // abort reason if the pairing was refused
    this.abortKind = null // 'confirm-failed' | 'peer-refused' | 'old-peer' | 'protocol'
    this._pendingConfirmMac = null // a confirm that arrived before fingerprints
    this._resendAt = null
    this._resendStep = 0
  }

  /// Send our SPAKE2 element (idempotent). Call once the peer sid is known.
  sendOurMessage() {
    if (this.sentMsg) return
    // `np` names whose ceremony this is: concurrent codes from one device
    // share a room, and a peer of another code must not answer or fail it.
    this.sendSignal(this._msgPayload())
    this.sentMsg = true
    this._arm()
  }

  /// Try to send our key-confirmation MAC once K + both fingerprints exist.
  tryConfirm() {
    if (this.sentConfirm || !this.haveK || this.aborted) return
    const payload = this._confirmPayload()
    if (!payload) return
    this.sendSignal(payload)
    this.sentConfirm = true
    this._arm()
    // A confirm from the peer may have arrived first; process it now.
    if (this._pendingConfirmMac && !this.secret) this._verify(this._pendingConfirmMac)
  }

  /// The link to the peer was replaced: send our current message on the next
  /// tick instead of waiting out the backoff, so the peer gets a confirmation
  /// bound to the new link promptly.
  relinked() {
    if (this.secret || this.aborted || this._resendAt == null) return
    this._resendStep = 0
    this._resendAt = this.now()
  }

  /// Re-send the current message if its backoff slot is due. Call on a short
  /// cadence while the ceremony is live; a no-op once confirmed or refused.
  tick() {
    if (this.secret || this.aborted || this._resendAt == null) return
    // Fingerprints may have become known since the last step.
    if (!this.sentConfirm) this.tryConfirm()
    const now = this.now()
    if (now < this._resendAt) return
    this._resendStep += 1
    this._resendAt = now + resendDelay(this._resendStep)
    const payload = this.sentConfirm ? this._confirmPayload() : this._msgPayload()
    if (payload) this.sendSignal(payload)
  }

  /// Handle an inbound opaque signal. Returns true if it was a PAKE message
  /// (and thus consumed); false if it should fall through to WebRTC.
  onSignal(data) {
    const pake = data?.type === 'pake-msg' || data?.type === 'pake-confirm' || data?.type === 'pake-refused'
    if (pake && data.v !== PAKE_VERSION) {
      // A settled ceremony keeps its outcome: a stray old frame changes nothing.
      if (!this.secret) { this.aborted = OLD_PEER; this.abortKind = 'old-peer' }
      return true
    }
    // The peer's confirmation check failed: end a ceremony that has not settled.
    if (data?.type === 'pake-refused') {
      // Only before we settle, and only from a peer that took part (we hold K).
      if (!this.secret && this.haveK) { this.aborted = PEER_REFUSED; this.abortKind = 'peer-refused' }
      return true
    }
    // Our check of the peer's confirmation failed, and the peer re-sends it
    // until it hears why: answer each copy with the refusal again (it carries
    // nothing), so a lost refusal does not leave the peer waiting. Nothing
    // else is consumed once aborted.
    if (this._refused && data?.type === 'pake-confirm') {
      this.sendSignal(this._refusal())
      return true
    }
    if ((data?.type === 'pake-msg' || data?.type === 'pake-confirm') && !this._purposeMatches(data)) return true
    if (data?.type === 'pake-msg') {
      if (!this.haveK) this._absorb(data.msg, data.ek)
      return true
    }
    if (data?.type === 'pake-confirm') {
      // Our copy of the peer's element was lost: its confirmation carries
      // the same element, so derive K from that first.
      if (!this.haveK && data.msg) {
        this._absorb(data.msg, data.ek)
        if (this.aborted) return true
      }
      // The encapsulating side's confirmation carries the ciphertext (only
      // the first one counts).
      if (this.haveK && data.ct && !this.session.hasKey()) {
        if (!this.session.absorbCiphertext(b64d(data.ct))) {
          this.aborted = 'malformed key-exchange ciphertext'
          this.abortKind = 'protocol'
          return true
        }
      }
      const mac = b64d(data.mac)
      if (!this.session.hasKey()) {
        // Out-of-order: stash until K is derived.
        this._pendingConfirmMac = mac
        return true
      }
      if (this.secret) {
        if (!data.answer) this._answerDuplicate(mac)
        return true
      }
      this._verify(mac)
      return true
    }
    return false
  }

  // The purpose every PAKE payload must carry. An ordinary ceremony accepts
  // none; a temporary one only the host's role and the exact binding. The
  // host's first element may turn a claimer's ceremony temporary (before K,
  // and only then); our element is then re-sent with the purpose, the SAME
  // element, so it is never a second password guess.
  _purposeMatches(data) {
    if (this.aborted) return false
    if (!this.temporary && this.claimer && !this.haveK && data.type === 'pake-msg') {
      let binding = null
      try { binding = bindingFrom(data) } catch (e) {
        this.aborted = String(e?.message || e)
        this.abortKind = 'protocol'
        return false
      }
      if (binding) {
        this.temporary = { binding }
        this.caps = [temporaryCaps(binding)]
        this.capsCanon = this.caps[0]
        if (this.sentMsg) {
          this.sendSignal(this._msgPayload())
          this._arm()
        }
        return true
      }
    }
    const ok = this.temporary
      ? data.purpose === PURPOSE && data.access_role === 'host' && sameBinding(safeBinding(data), this.temporary.binding)
      : data.purpose === undefined && data.access_binding === undefined
    if (!ok) { this.aborted = 'pairing purpose/binding mismatch; temporary access cannot fall back to an ordinary pairing'; this.abortKind = 'protocol' }
    return ok
  }

  // The canon the confirmation MAC binds: the caps, and for temporary access
  // also which fingerprint is the host's (theirs) and which is ours.
  _canon(fps) {
    return this.temporary ? confirmCanon(this.capsCanon, fps.theirs, fps.mine) : this.capsCanon
  }

  _decorate(payload) {
    if (!this.temporary) return payload
    return { ...payload, purpose: PURPOSE, access_binding: this.temporary.binding, access_role: 'recipient' }
  }

  _absorb(msgB64, ekB64) {
    const r = this.session.finish(b64d(msgB64), ekB64 ? b64d(ekB64) : new Uint8Array())
    if (r === 'malformed') {
      this.aborted = 'malformed key-exchange message'
      this.abortKind = 'protocol'
      return
    }
    // 'wait': we encapsulate and this copy had no key; the element's own
    // payload brings it.
    if (r !== 'ok') return
    this.haveK = true
    this.tryConfirm()
  }

  _verify(mac) {
    const fps = this.getFingerprints()
    if (!fps || !this.session.hasKey()) {
      // Can't verify without fingerprints; stash and retry on tryConfirm.
      this._pendingConfirmMac = mac
      return
    }
    if (this.session.verifyPeerConfirm(fps.mine, fps.theirs, this._canon(fps), mac)) {
      // CONFIRMED. Derive the pinned secret from K (agreed, never transmitted).
      this.secret = this.session.secret()
      // Ours may not have gone out yet (the fingerprints arrived with theirs).
      this.tryConfirm()
    } else if (this._madeForStaleLink(mac)) {
      this.staleConfirms += 1
    } else {
      this.aborted = 'key confirmation failed: wrong code or tampering (a server cannot forge this)'
      this.abortKind = 'confirm-failed'
      // Tell the other side, so it ends with this instead of waiting out its deadline.
      this._refused = true
      this.sendSignal(this._refusal())
    }
  }

  // The peer's MAC verifies against an earlier link's fingerprints: it holds K
  // and made this copy before the link was replaced. It confirms nothing here.
  _madeForStaleLink(mac) {
    let stale = []
    try { stale = this.getStaleFingerprints() || [] } catch {}
    return stale.some((fps) => fps?.mine && fps?.theirs
      && this.session.verifyPeerConfirm(fps.mine, fps.theirs, this._canon(fps), mac))
  }

  // Already confirmed, and the peer re-sent its confirmation: it has not heard
  // ours. Answer with the same one, marked `answer` so a peer that is itself
  // confirmed never answers back (two confirmed sides would ping-pong). The
  // outcome is fixed; a copy that does not verify (an old link's) changes
  // nothing and is never a second attempt.
  _answerDuplicate(mac) {
    const fps = this.getFingerprints()
    if (!fps || !this.session.verifyPeerConfirm(fps.mine, fps.theirs, this._canon(fps), mac)) return
    const payload = this._confirmPayload()
    if (!payload) return
    this.sendSignal({ ...payload, answer: true })
    this.sentConfirm = true
  }

  _arm() {
    this._resendStep = 0
    this._resendAt = this.now() + RESEND_FIRST_MS
  }

  _refusal() {
    return { type: 'pake-refused', v: PAKE_VERSION, np: this.nameplate }
  }

  _msgPayload() {
    return this._decorate({ type: 'pake-msg', v: PAKE_VERSION, msg: b64(this.msg), ek: b64(this.ek), np: this.nameplate })
  }

  // Deterministic in K, the fingerprints and the caps, so every copy is the
  // same. It carries our element too (`msg`), for a peer whose copy of the
  // element was lost.
  _confirmPayload() {
    const fps = this.getFingerprints()
    if (!fps) return null
    const mac = this.session.ourConfirm(fps.mine, fps.theirs, this._canon(fps))
    if (!mac) return null
    const payload = { type: 'pake-confirm', v: PAKE_VERSION, mac: b64(mac), msg: b64(this.msg), caps: this.caps, np: this.nameplate }
    const ct = this.session.ciphertext()
    if (ct) payload.ct = b64(ct)
    return this._decorate(payload)
  }
}

function safeBinding(data) {
  try { return bindingFrom(data) } catch { return null }
}

// Minimal base64 helpers for the opaque element, key, ciphertext and MAC payloads.
function b64(bytes) {
  let s = ''
  for (const b of bytes) s += String.fromCharCode(b)
  return btoa(s)
}
function b64d(str) {
  const s = atob(str)
  const out = new Uint8Array(s.length)
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i)
  return out
}
