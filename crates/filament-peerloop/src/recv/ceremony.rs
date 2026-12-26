//! Shared SPAKE2 key-agreement ceremony, used by BOTH `pair` and the transfer
//! path (`send --code` / `recv <code>`).
//!
//! The pairing command historically inlined the whole L1-a SPAKE2 ceremony in
//! `pair_cmd`. The transfer path had NO PAKE at all (it used the legacy
//! server-minted v1 code, and `send --remember` handed a plaintext secret over
//! the DataChannel). This module factors the ceremony out so the two flows run
//! the IDENTICAL handshake and differ ONLY in what they do with the result:
//!
//!   * `pair`    : run the ceremony, then PERSIST the agreed secret (a known
//!                 device) via `devices_store_v2`.
//!   * transfer  : run the ceremony, VERIFY it, then DISCARD the secret. The
//!                 ceremony authenticates the link (mutual auth, MITM-detectable
//!                 via the DTLS-fingerprint-bound confirmation MAC); the transfer
//!                 keeps no lasting trust. "Link with mutual auth, then forget."
//!
//! SECURITY INVARIANTS (shared by both callers, enforced here):
//!   - The PAKE words (password) NEVER cross the signaling server. Only the
//!     numeric nameplate is sent (by the caller, via pair-create / pair-claim).
//!     This module only ever relays the opaque 33-byte SPAKE2 element and the
//!     32-byte confirmation MAC over the `signal` channel.
//!   - The confirmation MAC binds BOTH sides' DTLS fingerprints (and the agreed
//!     caps), so a server/relay that substitutes a DTLS cert is DETECTED and the
//!     ceremony ABORTS, agreeing nothing.
//!   - The agreed secret is HKDF(K): agreed on both sides, never transmitted.
//!     The transfer caller throws it away; only `pair` (or `--remember`) stores.
//!
//! This is a pure protocol state machine: it never touches the network or the
//! `Conn`. The caller drives it from its event loop, feeding in the peer's
//! signal payloads and the link's DTLS fingerprints, and relaying the opaque
//! payloads this module produces. That keeps it unit-testable end to end (two
//! in-process ceremonies, no sockets), see the tests at the bottom.

use filament_pair::{PairError, Session, WIRE_VERSION as PAKE_VERSION};
use serde_json::{json, Value};
use filament_transport::clock::Instant;

use crate::retry::Resend;

/// What a person sees when the other side reports that the code did not match
/// (its confirmation check failed). Unauthenticated: it only ends a ceremony
/// that has not settled, which dropping frames could do anyway.
pub(crate) const PEER_REFUSED: &str = "the other device could not confirm the code: wrong code, or the connection is being tampered with";

/// Why a pairing with a build that predates the ML-KEM exchange is refused.
pub(crate) const OLD_PEER: &str = "the other device runs a tunlion version without the current pairing \
key exchange; update both devices, then pair again";

/// The capability set v2 first-pairing / ephemeral transfer-auth agrees on.
/// "transfer" is the L0 baseline (always allowed); deny-by-default future caps
/// are NOT granted here. BOTH sides MAC the identical canonical string or
/// confirmation fails (spec §8 / gate 5), so this default is fixed.
pub fn pair_v2_caps() -> Vec<String> {
    vec!["transfer".to_string()]
}

/// Base64 (no external dep). Used only for the 33-byte SPAKE2 element / 32-byte
/// MAC opaque payloads on the signal relay. Mirrors the browser's b64.
pub fn b64_encode(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | (b[2] as u32);
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            T[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let s: Vec<u8> = s
        .bytes()
        .filter(|&b| b != b'=' && !b.is_ascii_whitespace())
        .collect();
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    for chunk in s.chunks(4) {
        let mut n = 0u32;
        let mut bits = 0;
        for &c in chunk {
            n = (n << 6) | val(c)?;
            bits += 6;
        }
        n <<= 24 - bits;
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    Some(out)
}

/// Outcome of feeding an inbound `signal` payload into the ceremony.
#[derive(Debug)]
pub enum Inbound {
    /// The payload WAS a PAKE message (consumed). The caller must NOT route it
    /// into the WebRTC signal path. Drive the ceremony again afterwards.
    Consumed,
    /// The payload was malformed key-exchange material. The caller MUST abort
    /// the ceremony loudly (agree nothing) with this message.
    Abort(String),
    /// Not a PAKE payload (it is SDP/ICE); fall through to the WebRTC path.
    Ignored,
    /// A re-sent copy of the peer's confirmation, which this ceremony already
    /// verified: the peer is still waiting for OURS, so it was lost. Relay this
    /// payload (our same confirmation) back to that peer. Nothing else changed;
    /// it is not a new ceremony step and never a second attempt.
    Reply(Value),
}

/// One SPAKE2 ceremony with one peer. Holds all the protocol state the loops
/// previously inlined (the live session, our element, derived K, the sent-flags)
/// so both `pair` and the transfer path drive it identically.
pub struct Ceremony {
    /// The agreed capability set (relayed in the confirm payload) and its
    /// canonical form (fed to the MAC).
    caps: Vec<String>,
    caps_canon: String,
    /// Introduction scope byte (0x00 User, 0x01 Device), MANDATORY, bound into
    /// the confirmation transcript alongside caps + sorted DTLS fingerprints.
    /// Derived from the authenticated introduction token; no default.
    scope: u8,
    /// The pairing session: SPAKE2 plus the ML-KEM-768 exchange. Holds our
    /// element and encapsulation key, and the session key once both halves
    /// are in (held until confirmation, then HKDF'd to the secret).
    session: Session,
    /// The agreed pinned secret (HKDF(K)); set ONLY after confirmation passes.
    secret: Option<String>,
    /// The DTLS fingerprint pair (mine, theirs) the verified confirmation MAC
    /// bound. Set together with `secret`, never on its own: it names the one
    /// transport the confirmed session ran on.
    confirmed_fingerprints: Option<(String, String)>,
    /// The fingerprint pairs of the links this ceremony has run on, newest
    /// last (at most 4). A confirmation made for an earlier one comes from a
    /// peer that holds K after the link was replaced: a stale copy, never a
    /// wrong code (the browser's rule, pakePairing.js `_madeForStaleLink`).
    links_seen: Vec<(String, String)>,
    stale_confirms: u32,
    /// Abort reason if the ceremony was refused (wrong code / tampering / etc.).
    aborted: Option<String>,
    /// The refusal to tell the peer, once, after our confirmation check failed.
    refusal_out: Option<Value>,
    sent_msg: bool,
    sent_confirm: bool,
    /// Re-sends whichever of our element / confirmation is current until the
    /// peer's confirmation is verified (see [`Resend`]).
    resend: Resend,
    /// The public routing nameplate this ceremony is for. Carried (as `np`) on
    /// every payload so a peer can tell whose ceremony a message belongs to:
    /// two concurrent `send --code` on one device share the sender's auto room,
    /// and a receiver claiming one code meets BOTH senders there. The nameplate
    /// already crosses the server (pair-create / pair-claim); it is routing, not
    /// a secret, and changing it cannot make a ceremony agree (SPAKE2 binds it).
    nameplate: String,
    /// The peer said it can take a direct QUIC connection (`"direct": true` on
    /// its PAKE payloads). A browser cannot, and never says so. Promoting a
    /// browser to direct QUIC tears down the WebRTC link it is using, and the
    /// re-established link never came back, so a code transfer to a browser
    /// stalled forever after "authenticated". Only routing, not a secret: a
    /// server that strips it just keeps the transfer on WebRTC.
    peer_direct: bool,
    /// The peer can move a live transfer to direct QUIC at a frame boundary
    /// (`handoff`, the make-before-break promotion). An older CLI advertises
    /// `direct` without this and still tears its WebRTC link down at confirm.
    peer_handoff: bool,
}

/// Who a pairing ceremony should run with, given one inbound PAKE payload.
///
/// A claimer joins the code creator's ROOM, and everyone else on that network
/// is in the room too. Binding the ceremony to the first link that came up let
/// a bystander (another browser tab, another device on the same Wi-Fi) take
/// the creator's place: our element went to it, the creator never heard from
/// us, and pairing stalled about one time in four. The creator's own element
/// names our nameplate, so it identifies the real partner.
#[derive(Debug, PartialEq, Eq)]
pub enum Partner {
    /// From the peer we are bound to (or nobody yet): feed the ceremony.
    Ours,
    /// The real partner, and we bound a bystander: switch and resend.
    Switch,
    /// Another code's ceremony, or a stray after K: not ours, ignore it.
    Ignore,
}

/// Pure: see [`Partner`]. `addressed` is [`addressed_to`] for our nameplate
/// (None for an untagged payload from an old peer, treated as ours).
pub fn partner_for(
    bound: Option<&str>,
    from: &str,
    is_msg: bool,
    addressed: Option<bool>,
    has_k: bool,
) -> Partner {
    if addressed == Some(false) {
        return Partner::Ignore;
    }
    match bound {
        None => Partner::Ours,
        Some(b) if b == from => Partner::Ours,
        Some(_) if is_msg && addressed == Some(true) && !has_k => Partner::Switch,
        Some(_) => Partner::Ignore,
    }
}

/// Is this PAKE payload for the ceremony on `nameplate`? `Some(true)` when the
/// payload names our nameplate, `Some(false)` when it names a DIFFERENT one
/// (another code's ceremony sharing the room: never ours to answer or to fail
/// on), `None` when it names none (a build that predates the tag). Pure.
pub fn addressed_to(data: &Value, nameplate: &str) -> Option<bool> {
    data["np"].as_str().map(|np| np == nameplate)
}

impl Ceremony {
    /// Begin a symmetric SPAKE2 ceremony. `password` is the spoken words,
    /// `nameplate` the numeric routing suffix. Both sides MUST pass identical
    /// password AND nameplate (the SPAKE2 identity) or they derive different K.
    /// `scope` is the introduction scope byte (0x00 User-scoped "reach me",
    /// 0x01 Device-scoped), MANDATORY, derived from the authenticated
    /// introduction token (or the fixed convention for plain pair). Both sides
    /// must pass the SAME scope byte or confirmation fails (confused-deputy
    /// prevention). There is no default: every production call site must
    /// explicitly pass the scope it derived from the token.
    pub fn new(password: &str, nameplate: &str, caps: Vec<String>, scope: u8) -> Self {
        let caps_canon = filament_pair::canonical_caps(&caps);
        let session = Session::start(password.as_bytes(), nameplate.as_bytes());
        Ceremony {
            caps,
            caps_canon,
            scope,
            session,
            secret: None,
            confirmed_fingerprints: None,
            links_seen: Vec::new(),
            stale_confirms: 0,
            aborted: None,
            refusal_out: None,
            sent_msg: false,
            sent_confirm: false,
            resend: Resend::default(),
            nameplate: nameplate.to_string(),
            peer_direct: false,
            peer_handoff: false,
        }
    }

    /// Re-mint with a FRESH nameplate (and optionally fresh words) after a
    /// server `taken` collision. Resets the session and the sent-flag so the new
    /// element goes out. The caller re-emits `pair-create {nameplate}`.
    /// Scope is preserved (same introduction).
    pub fn restart(&mut self, password: &str, nameplate: &str) {
        self.session = Session::start(password.as_bytes(), nameplate.as_bytes());
        self.nameplate = nameplate.to_string();
        self.secret = None;
        self.confirmed_fingerprints = None;
        self.aborted = None;
        self.sent_msg = false;
        self.sent_confirm = false;
        self.resend = Resend::default();
    }

    /// Explicitly re-mint with a new scope (if the introduction token's scope
    /// changes, which should be rare). Used only in tests for scope-downgrade.
    #[cfg(test)]
    pub fn restart_with_scope(&mut self, password: &str, nameplate: &str, scope: u8) {
        self.session = Session::start(password.as_bytes(), nameplate.as_bytes());
        self.nameplate = nameplate.to_string();
        self.scope = scope;
        self.secret = None;
        self.confirmed_fingerprints = None;
        self.aborted = None;
        self.sent_msg = false;
        self.sent_confirm = false;
        self.resend = Resend::default();
    }

    pub fn secret(&self) -> Option<&String> {
        self.secret.as_ref()
    }

    /// The DTLS fingerprint pair `(mine, theirs)` this ceremony's confirmation
    /// verified over, once (and only once) it confirmed and was not refused.
    pub fn confirmed_fingerprints(&self) -> Option<(&str, &str)> {
        if self.secret.is_none() || self.aborted.is_some() {
            return None;
        }
        self.confirmed_fingerprints
            .as_ref()
            .map(|(mine, theirs)| (mine.as_str(), theirs.as_str()))
    }

    /// Did this ceremony confirm over exactly this transport? `mine`/`theirs`
    /// are a link's DTLS fingerprints in the order `Peer::fingerprints` gives
    /// them (ours, the peer's), the same order the confirmation bound.
    pub fn confirmed_transport(&self, mine: &str, theirs: &str) -> bool {
        self.confirmed_fingerprints() == Some((mine, theirs))
    }

    /// Our element as a `signal` payload, without marking it sent: for a
    /// claimer offering it to every peer that comes up in the room before the
    /// creator has spoken (only the creator, who holds the code, can use it).
    pub fn msg_payload(&self) -> Value {
        json!({
            "type": "pake-msg", "v": PAKE_VERSION,
            "msg": b64_encode(self.session.message()),
            "ek": b64_encode(self.session.kem_key()),
            "np": self.nameplate,
            "direct": true,
            "handoff": 1,
        })
    }

    /// Send our element again, to a new partner: the peer it went to was a
    /// bystander in the room, not the other side of this code. Only possible
    /// before K is derived (after that the ceremony is committed to its peer).
    /// Returns whether the send was re-armed.
    pub fn rearm_msg(&mut self) -> bool {
        if self.session.has_k() {
            return false;
        }
        self.sent_msg = false;
        true
    }
    /// The abort reason, if the ceremony was refused. Callers normally act on the
    /// `Inbound::Abort` returned by `on_signal`; this accessor is used by the
    /// module's own tests to assert the terminal state.
    #[cfg(test)]
    pub fn aborted(&self) -> Option<&String> {
        self.aborted.as_ref()
    }

    /// The refusal frame to send the peer, once, after our confirmation check
    /// failed: so the other side ends with "wrong code" instead of waiting
    /// out its deadline. Callers send it before acting on the abort.
    pub fn take_refusal(&mut self) -> Option<Value> {
        self.refusal_out.take()
    }

    /// The opaque `signal` payload carrying our SPAKE2 element: the first time
    /// it is asked for, then again on the [`Resend`] backoff until our
    /// confirmation supersedes it (that carries the element too). The caller
    /// relays the returned JSON to the peer (`{to, data: <this>}`) and simply
    /// calls this every tick. Every copy is the same element: one SPAKE2
    /// session per ceremony, so a re-send is never another guess.
    pub fn take_msg_payload(&mut self) -> Option<Value> {
        self.take_msg_payload_at(Instant::now())
    }

    pub(crate) fn take_msg_payload_at(&mut self, now: Instant) -> Option<Value> {
        if !self.sent_msg {
            self.sent_msg = true;
            self.resend.arm(now);
        } else if self.sent_confirm || !self.unsettled() || !self.resend.due(now) {
            return None;
        }
        Some(self.msg_payload())
    }

    /// The opaque `signal` payload carrying our key-confirmation MAC, once K is
    /// derived: the first time it is asked for, then again on the [`Resend`]
    /// backoff until the peer's confirmation verifies. Needs both DTLS
    /// fingerprints (so the MAC binds them) AND the introduction scope byte (so
    /// a scope downgrade is detected). `None` until ready / between re-sends.
    pub fn take_confirm_payload(&mut self, my_fp: &str, their_fp: &str) -> Option<Value> {
        self.take_confirm_payload_at(my_fp, their_fp, Instant::now())
    }

    pub(crate) fn take_confirm_payload_at(&mut self, my_fp: &str, their_fp: &str, now: Instant) -> Option<Value> {
        self.note_link(my_fp, their_fp);
        self.session.key()?;
        // A refused ceremony sends nothing more. The decapsulating side gets
        // its key only from the peer's confirmation, so a refusal can come
        // before its own first confirmation would have gone out.
        if self.aborted.is_some() {
            return None;
        }
        if !self.sent_confirm {
            self.sent_confirm = true;
            self.resend.arm(now);
        } else if !self.unsettled() || !self.resend.due(now) {
            return None;
        }
        self.confirm_payload(my_fp, their_fp)
    }

    /// Neither confirmed nor refused: our current message still needs re-sending.
    fn unsettled(&self) -> bool {
        self.secret.is_none() && self.aborted.is_none()
    }

    /// Our confirmation for this link. Deterministic in K, the fingerprints, the
    /// caps and the scope, so every copy (and a reply to a duplicate) is the
    /// same. It also carries our element (`msg`): a peer whose copy of the
    /// element was lost derives K from it instead of refusing a confirmation
    /// that arrived before key exchange.
    fn confirm_payload(&self, my_fp: &str, their_fp: &str) -> Option<Value> {
        let k = self.session.key()?;
        // Scope byte is MANDATORY and is derived from the authenticated
        // introduction token (or the fixed convention for plain pair).
        let canon = self.caps_canon.clone();
        let mac = filament_pair::our_confirm(k, my_fp, their_fp, &canon, self.scope);
        let mut payload = json!({
            "type": "pake-confirm", "v": PAKE_VERSION,
            "mac": b64_encode(&mac),
            "msg": b64_encode(self.session.message()),
            "caps": self.caps.clone(),
            "scope": self.scope,
            "np": self.nameplate,
            "direct": true,
            "handoff": 1,
        });
        // The encapsulating side's ciphertext rides on its confirmation; the
        // decapsulating side cannot confirm before it has it.
        if let Some(ct) = self.session.ciphertext() {
            payload["ct"] = json!(b64_encode(ct));
        }
        Some(payload)
    }

    /// Whether the peer's element was consumed (SPAKE2 done; this ceremony
    /// is committed to its peer). The session key may still wait for the
    /// peer's ciphertext.
    pub fn has_k(&self) -> bool {
        self.session.has_k()
    }

    /// Borrow the session key once both the SPAKE2 and ML-KEM halves are in
    /// (for sealing identity-expose and enrolment frames).
    pub fn k(&self) -> Option<&Vec<u8>> {
        self.session.key()
    }

    /// Our SPAKE2 element: tests pick which side encapsulates from it.
    #[cfg(test)]
    pub(crate) fn element(&self) -> &[u8] {
        self.session.message()
    }

    /// Whether the peer can take a direct QUIC connection. False for a
    /// browser: callers must then keep the WebRTC link instead of promoting.
    pub fn peer_supports_direct(&self) -> bool {
        self.peer_direct
    }

    /// Whether the peer runs the make-before-break promotion. Without it the
    /// promotion must behave as the peer expects (tear down at confirm), or
    /// the peer's teardown and our handoff would race on a dying link.
    pub fn peer_supports_handoff(&self) -> bool {
        self.peer_direct && self.peer_handoff
    }

    /// Scope byte (mandatory, no default).
    pub fn scope(&self) -> u8 {
        self.scope
    }

    /// Canonical caps string (for possession binding).
    pub fn caps_canon(&self) -> &str {
        &self.caps_canon
    }

    /// Feed an inbound `signal` payload. PAKE messages are consumed; SDP/ICE is
    /// ignored (falls through to the WebRTC path). A `pake-confirm` carries the
    /// fingerprints to verify against (the caller supplies the link's current
    /// fingerprints). On a verified confirm the secret is derived.
    pub fn on_signal(&mut self, data: &Value, fps: Option<(&str, &str)>) -> Inbound {
        if matches!(
            data["type"].as_str(),
            Some("pake-msg") | Some("pake-confirm")
        ) && data["direct"].as_bool() == Some(true)
        {
            self.peer_direct = true;
            if data["handoff"].as_u64() == Some(1) {
                self.peer_handoff = true;
            }
        }
        // No compatibility: a payload of any other version is a build without
        // the ML-KEM exchange, and pairing with it is refused.
        if matches!(data["type"].as_str(), Some("pake-msg") | Some("pake-confirm") | Some("pake-refused"))
            && data["v"].as_u64() != Some(PAKE_VERSION)
        {
            // A settled ceremony keeps its outcome: a stray old frame after
            // confirmation changes nothing.
            if self.secret.is_some() {
                return Inbound::Consumed;
            }
            self.aborted = Some(OLD_PEER.to_string());
            return Inbound::Abort(OLD_PEER.to_string());
        }
        match data["type"].as_str() {
            // A re-sent element after K is a no-op: K comes from the FIRST
            // element only (the SPAKE2 session is consumed), so neither a copy
            // nor a different element can buy another guess.
            Some("pake-msg") => match self.absorb_element(data) {
                Ok(()) => Inbound::Consumed,
                Err(abort) => abort,
            },
            // The peer's confirmation check failed. Ends only a ceremony that
            // has not settled (a confirmed one keeps its outcome).
            Some("pake-refused") => {
                // Only a peer that took part (it holds our element, we hold
                // its K) can have checked a confirmation: before K, or after
                // we settled, the frame changes nothing.
                if self.secret.is_some() || !self.has_k() {
                    return Inbound::Consumed;
                }
                self.aborted = Some(PEER_REFUSED.to_string());
                Inbound::Abort(PEER_REFUSED.to_string())
            }
            Some("pake-confirm") => {
                // Our copy of the peer's element was lost: its confirmation
                // carries the same element, so derive K from that first.
                if !self.session.has_k() && data.get("msg").is_some() {
                    if let Err(abort) = self.absorb_element(data) {
                        return abort;
                    }
                }
                // The encapsulating side's confirmation carries the ciphertext
                // (only the first one counts).
                if let Some(ct) = data["ct"].as_str() {
                    let ct = b64_decode(ct).unwrap_or_default();
                    if self.session.has_k() && self.session.absorb_ciphertext(&ct).is_err() {
                        self.aborted = Some("malformed key-exchange ciphertext".to_string());
                        return Inbound::Abort("malformed key-exchange ciphertext (abort)".to_string());
                    }
                }
                let Some(k) = self.session.key().map(|k| zeroize::Zeroizing::new(k.clone())) else {
                    return Inbound::Abort(
                        "confirmation arrived before key exchange (abort)".to_string(),
                    );
                };
                let recv_mac = data["mac"].as_str().and_then(b64_decode).unwrap_or_default();
                // Without this link's fingerprints there is nothing to verify the
                // MAC against yet. Verify nothing, agree nothing: the peer re-sends
                // its confirmation until ours arrives, and a later copy is checked.
                let Some((my_fp, their_fp)) = fps else {
                    return Inbound::Consumed;
                };
                self.note_link(my_fp, their_fp);
                // We MAC against OUR fixed caps + scope, so a server that rewrites the
                // relayed `caps` or `scope` field cannot make the MAC verify. Scope
                // byte is read from the authenticated token, not a local guess.
                let verified = filament_pair::verify_peer_confirm(
                    &k,
                    my_fp,
                    their_fp,
                    &self.caps_canon,
                    self.scope,
                    &recv_mac,
                );
                // Already confirmed: this is a re-send, so the peer has not heard
                // our confirmation. Answer with the same one, marked `answer` so
                // a peer that is itself confirmed never answers back (two
                // confirmed sides would otherwise ping-pong). It is never a second
                // attempt: the outcome was fixed by the first verification, and a
                // copy that does not verify (an old link's) changes nothing.
                if self.secret.is_some() {
                    if !verified || data["answer"].as_bool() == Some(true) {
                        return Inbound::Consumed;
                    }
                    self.sent_confirm = true;
                    return match self.confirm_payload(my_fp, their_fp) {
                        Some(mut reply) => {
                            reply["answer"] = json!(true);
                            Inbound::Reply(reply)
                        }
                        None => Inbound::Consumed,
                    };
                }
                if verified {
                    self.secret = Some(filament_pair::secret_from_k(&k));
                    self.confirmed_fingerprints = Some((my_fp.to_string(), their_fp.to_string()));
                    Inbound::Consumed
                } else if self.made_for_earlier_link(&k, my_fp, their_fp, &recv_mac) {
                    // Made for a link that has since been replaced: the peer
                    // holds K and re-sends for the current link. Ignore it.
                    self.stale_confirms += 1;
                    Inbound::Consumed
                } else {
                    self.aborted = Some("key confirmation failed".to_string());
                    self.refusal_out = Some(json!({ "type": "pake-refused", "v": PAKE_VERSION, "np": self.nameplate }));
                    Inbound::Abort(
                        "key confirmation failed: wrong code, or the connection is being tampered with (a server cannot forge this)".to_string(),
                    )
                }
            }
            _ => Inbound::Ignored,
        }
    }

    /// Remember the link this ceremony is running on (see `links_seen`).
    fn note_link(&mut self, mine: &str, theirs: &str) {
        if self.links_seen.last().is_some_and(|(m, t)| m == mine && t == theirs) {
            return;
        }
        self.links_seen.retain(|(m, t)| !(m == mine && t == theirs));
        self.links_seen.push((mine.to_string(), theirs.to_string()));
        if self.links_seen.len() > 4 {
            self.links_seen.remove(0);
        }
    }

    /// Does `mac` verify for a link this ceremony ran on before the current one?
    fn made_for_earlier_link(&self, k: &[u8], current_mine: &str, current_theirs: &str, mac: &[u8]) -> bool {
        self.links_seen.iter()
            .filter(|(m, t)| !(m == current_mine && t == current_theirs))
            .any(|(mine, theirs)| filament_pair::verify_peer_confirm(k, mine, theirs, &self.caps_canon.clone(), self.scope, mac))
    }

    /// Times a confirmation made for a replaced link was ignored.
    pub fn stale_confirms(&self) -> u32 {
        self.stale_confirms
    }

    /// Consume the peer's element (`data["msg"]`) and, when this side
    /// encapsulates, its encapsulation key (`data["ek"]`), once. Later copies
    /// are no-ops: the SPAKE2 session is consumed by the first. A copy without
    /// the key the encapsulating side needs (a confirmation re-carrying the
    /// element) consumes nothing and waits for the element's own payload.
    fn absorb_element(&mut self, data: &Value) -> Result<(), Inbound> {
        if self.session.has_k() {
            return Ok(());
        }
        let peer_el = data["msg"].as_str().and_then(b64_decode).unwrap_or_default();
        let peer_ek = data["ek"].as_str().and_then(b64_decode);
        match self.session.finish(&peer_el, peer_ek.as_deref()) {
            Ok(()) | Err(PairError::NeedKemKey) => Ok(()),
            Err(PairError::Malformed) => Err(Inbound::Abort("malformed key-exchange message (abort)".to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fps_for(a_is_lo: bool) -> ((&'static str, &'static str), (&'static str, &'static str)) {
        // Distinct fingerprints; each side passes (mine, theirs).
        let a = "SHA-256 AA:BB:CC";
        let b = "SHA-256 DD:EE:FF";
        if a_is_lo {
            ((a, b), (b, a))
        } else {
            ((a, b), (b, a))
        }
    }

    /// Two fresh ceremonies, the first on the ENCAPSULATING side (its element
    /// sorts higher): it can confirm as soon as it has the peer's element and
    /// key, while the second waits for its ciphertext. Roles come from random
    /// elements, so draw until they fall this way.
    fn enc_dec(pw_a: &str, pw_b: &str, np: &str, caps: Vec<String>, scope: u8) -> (Ceremony, Ceremony) {
        loop {
            let a = Ceremony::new(pw_a, np, caps.clone(), scope);
            let b = Ceremony::new(pw_b, np, caps.clone(), scope);
            if a.element() > b.element() {
                return (a, b);
            }
        }
    }

    // Run a full two-party ceremony in process and return both outcomes.
    // Scope is MANDATORY: for plain pair (device-to-device) both sides use
    // Device-scoped (0x01), derived from the fixed convention for pair.
    // Scope byte is read from the authenticated token, not a local guess.
    fn run_pair(pw_a: &str, pw_b: &str, np: &str) -> (Ceremony, Ceremony) {
        // Fixed convention for plain pair: Device-scoped (device-to-device).
        // Both sides derive scope from the authenticated token, so honest ends match.
        let scope = filament_id::IntroScope::Device.to_byte();
        let (mut a, mut b) = enc_dec(pw_a, pw_b, np, pair_v2_caps(), scope);
        let ((a_mine, a_theirs), (b_mine, b_theirs)) = fps_for(true);

        // Exchange elements.
        let a_msg = a.take_msg_payload().unwrap();
        let b_msg = b.take_msg_payload().unwrap();
        assert!(matches!(b.on_signal(&a_msg, None), Inbound::Consumed));
        assert!(matches!(a.on_signal(&b_msg, None), Inbound::Consumed));
        assert!(a.has_k() && b.has_k());

        // Exchange confirms (each binds its OWN fingerprint view). The
        // decapsulating side has no session key until the encapsulating
        // side's confirmation brings the ciphertext.
        assert!(b.take_confirm_payload(b_mine, b_theirs).is_none(), "no key before the ciphertext");
        let a_conf = a.take_confirm_payload(a_mine, a_theirs).unwrap();
        assert!(a_conf["ct"].is_string(), "the encapsulating side's confirmation carries the ciphertext");
        let _ = b.on_signal(&a_conf, Some((b_mine, b_theirs)));
        if let Some(b_conf) = b.take_confirm_payload(b_mine, b_theirs) {
            let _ = a.on_signal(&b_conf, Some((a_mine, a_theirs)));
        }
        (a, b)
    }

    #[test]
    fn honest_ceremony_agrees_same_secret() {
        let (a, b) = run_pair("brave-otter", "brave-otter", "314");
        assert!(a.secret().is_some(), "A agreed a secret");
        assert!(b.secret().is_some(), "B agreed a secret");
        assert_eq!(a.secret(), b.secret(), "both sides agree the SAME secret");
        assert_eq!(a.secret().unwrap().len(), 64);
        assert!(a.aborted().is_none() && b.aborted().is_none());
    }

    /// A wrong code: the decapsulating side's check fails first and it never
    /// confirms. It hands back one refusal frame, and the encapsulating side
    /// ends on it with the wrong-code sentence instead of waiting out its
    /// deadline. Both password orders.
    #[test]
    fn a_wrong_code_reaches_the_encapsulating_side_as_a_refusal() {
        for (pa, pb) in [("brave-otter", "tidy-walrus"), ("tidy-walrus", "brave-otter")] {
            let (mut a, mut b) = run_pair(pa, pb, "314");
            assert!(b.aborted().is_some(), "the decapsulating side refused");
            assert!(a.aborted().is_none(), "the encapsulating side is still waiting");
            let refusal = b.take_refusal().expect("a refusal for the peer");
            assert_eq!(refusal["type"], "pake-refused");
            assert!(b.take_refusal().is_none(), "sent once");
            match a.on_signal(&refusal, None) {
                Inbound::Abort(why) => assert_eq!(why, PEER_REFUSED),
                other => panic!("expected the refusal, got {other:?}"),
            }
            assert!(a.secret().is_none() && b.secret().is_none());
        }
    }

    /// A settled ceremony keeps its outcome: neither a refusal nor a stray
    /// old-version frame after confirmation aborts it.
    #[test]
    fn a_settled_ceremony_ignores_a_late_refusal_or_old_frame() {
        let (mut a, mut b) = run_pair("brave-otter", "brave-otter", "314");
        assert!(a.secret().is_some() && b.secret().is_some());
        assert!(b.take_refusal().is_none(), "an honest run refuses nothing");
        let late = json!({ "type": "pake-refused", "v": PAKE_VERSION, "np": "314" });
        assert!(matches!(a.on_signal(&late, None), Inbound::Consumed));
        let old = json!({ "type": "pake-confirm", "v": 2, "np": "314", "mac": "x" });
        assert!(matches!(a.on_signal(&old, None), Inbound::Consumed));
        assert!(a.aborted().is_none() && a.secret().is_some());
    }

    /// A refusal before this side holds K can come from anyone (no peer could
    /// have checked a confirmation yet): it changes nothing.
    #[test]
    fn a_refusal_before_k_changes_nothing() {
        let scope = filament_id::IntroScope::Device.to_byte();
        let (mut a, _b) = enc_dec("brave-otter", "brave-otter", "314", pair_v2_caps(), scope);
        let early = json!({ "type": "pake-refused", "v": PAKE_VERSION, "np": "314" });
        assert!(matches!(a.on_signal(&early, None), Inbound::Consumed));
        assert!(a.aborted().is_none() && !a.has_k());
    }

    #[test]
    fn wrong_password_aborts_no_secret() {
        let (a, b) = run_pair("brave-otter", "tidy-walrus", "314");
        // Different passwords -> different K -> confirmation fails on both sides.
        assert!(a.secret().is_none(), "A agrees nothing on a wrong code");
        assert!(b.secret().is_none(), "B agrees nothing on a wrong code");
        assert!(a.aborted().is_some() || b.aborted().is_some());
    }

    #[test]
    fn fingerprint_mismatch_aborts() {
        // A server-substituted DTLS cert => the two sides see different peer
        // fingerprints => confirmation MAC fails => abort, no secret.
        // Scope: fixed convention Device-scoped for plain pair, derived from token.
        let scope = filament_id::IntroScope::Device.to_byte();
        let (mut a, mut b) = enc_dec("brave-otter", "brave-otter", "314", pair_v2_caps(), scope);
        let a_msg = a.take_msg_payload().unwrap();
        let b_msg = b.take_msg_payload().unwrap();
        b.on_signal(&a_msg, None);
        a.on_signal(&b_msg, None);
        // A's view: own=AA, peer=MITM_A. B's view: own=BB, peer=MITM_B.
        let a_conf = a
            .take_confirm_payload("SHA-256 AA", "SHA-256 MITM-A")
            .unwrap();
        let r = b.on_signal(&a_conf, Some(("SHA-256 BB", "SHA-256 MITM-B")));
        assert!(matches!(r, Inbound::Abort(_)));
        assert!(b.secret().is_none());
    }

    #[test]
    fn confirm_before_key_exchange_aborts() {
        let scope = filament_id::IntroScope::Device.to_byte();
        let mut a = Ceremony::new("brave-otter", "314", pair_v2_caps(), scope);
        let stray = json!({ "type": "pake-confirm", "v": PAKE_VERSION, "mac": b64_encode(&[0u8; 32]), "caps": ["transfer"] });
        let r = a.on_signal(&stray, Some(("SHA-256 AA", "SHA-256 BB")));
        assert!(matches!(r, Inbound::Abort(_)));
    }

    #[test]
    fn non_pake_signal_is_ignored() {
        let scope = filament_id::IntroScope::Device.to_byte();
        let mut a = Ceremony::new("brave-otter", "314", pair_v2_caps(), scope);
        let sdp = json!({ "type": "description", "description": { "type": "offer" } });
        assert!(matches!(a.on_signal(&sdp, None), Inbound::Ignored));
    }

    #[test]
    fn b64_roundtrips() {
        for n in 0..40usize {
            let data: Vec<u8> = (0..n).map(|i| (i * 7 + 3) as u8).collect();
            assert_eq!(b64_decode(&b64_encode(&data)).unwrap(), data);
        }
    }

    // ---- Gate #2 (server-can't-derive): NEGATIVE security test ----
    // A relay/MITM that does NOT know the password cannot derive K and cannot
    // silently substitute its own key. It runs its own SPAKE2 under a WRONG
    // password, injects its element toward A, and the confirmation MAC MUST
    // fail on A's side, agreeing ZERO secret. Per the ledger rule, an auth
    // feature is VERIFIED only if this negative test exists.
    #[test]
    fn gate2_spake2_substitution_detected() {
        // Honest A and B with the same password. A fake relay (C) does NOT know
        // the password; it guesses wrong and substitutes ITS element for B's
        // when forwarding to A. A must detect the tampering and abort.
        let pw_a = "brave-otter";
        let np = "314";
        let caps = pair_v2_caps();
        let scope = filament_id::IntroScope::Device.to_byte();
        let mut a = Ceremony::new(pw_a, np, caps.clone(), scope);
        let mut b = Ceremony::new(pw_a, np, caps.clone(), scope);
        // The fake relay C runs its own SPAKE2 with a GUESSED password.
        let relay_pw = "tidy-walrus"; // wrong password
        // A must be the encapsulating side against the relay to confirm at all
        // (otherwise it waits for a ciphertext and never sends a MAC).
        let mut relay = loop {
            let relay = Ceremony::new(relay_pw, np, caps.clone(), scope);
            if relay.element() < a.element() {
                break relay;
            }
        };

        // A sends its element; relay receives it for forwarding.
        let a_msg = a.take_msg_payload().unwrap();
        // B sends its element; relay intercepts it.
        let b_msg = b.take_msg_payload().unwrap();
        // Relay sends its OWN element (under wrong password) to A.
        let relay_msg = relay.take_msg_payload().unwrap();

        // A receives the relay's (forged) element instead of B's.
        assert!(matches!(a.on_signal(&relay_msg, None), Inbound::Consumed));
        assert!(
            a.has_k(),
            "A derived K from the forged element (different K)"
        );

        // B receives A's element honestly.
        assert!(matches!(b.on_signal(&a_msg, None), Inbound::Consumed));
        assert!(b.has_k(), "B derived K from A's element");

        // Now the confirmation step. Both sides have different K.
        let a_conf = a.take_confirm_payload("SHA-256 A", "SHA-256 MITM").unwrap();
        // B verifies A's confirm under B's OWN K. Since K differs, it MUST fail.
        let r = b.on_signal(&a_conf, Some(("SHA-256 B", "SHA-256 A")));
        // The MITM substitution must be DETECTED: confirmation fails.
        assert!(
            matches!(r, Inbound::Abort(_)),
            "Gate #2 BROKEN: MITM substitution undetected, {r:?}"
        );
        assert!(
            b.secret().is_none(),
            "Gate #2 BROKEN: B agreed a secret despite MITM"
        );
        assert!(
            b.aborted().is_some(),
            "Gate #2: confirmed abort flag is set"
        );
        // A also has no secret (the relay never completed the ceremony).
        assert!(
            a.secret().is_none(),
            "Gate #2: A agreed nothing (ceremony incomplete)"
        );
    }

    // ---- Gate #2b: relay cannot derive the password from relayed bytes ----
    // The password NEVER appears in any relayed payload (spec gate:relay-blind).
    #[test]
    fn gate2b_password_never_in_relayed_payloads() {
        let scope = filament_id::IntroScope::Device.to_byte();
        let (mut a, mut b) = enc_dec("brave-otter", "brave-otter", "314", pair_v2_caps(), scope);
        let a_msg = a.take_msg_payload().unwrap();
        let b_msg = b.take_msg_payload().unwrap();
        // The password "brave-otter" must not appear in either payload.
        for payload in &[&a_msg, &b_msg] {
            let s = serde_json::to_string(payload).unwrap();
            assert!(
                !s.contains("brave-otter"),
                "Gate #2b BROKEN: password leaked in payload: {s}"
            );
        }
        b.on_signal(&a_msg, None);
        a.on_signal(&b_msg, None);
        let a_conf = a.take_confirm_payload("SHA-256 A", "SHA-256 B").unwrap();
        b.on_signal(&a_conf, Some(("SHA-256 B", "SHA-256 A")));
        let b_conf = b.take_confirm_payload("SHA-256 B", "SHA-256 A").unwrap();
        for payload in &[&a_conf, &b_conf] {
            let s = serde_json::to_string(payload).unwrap();
            assert!(
                !s.contains("brave-otter"),
                "Gate #2b BROKEN: password leaked in confirm payload: {s}"
            );
        }
    }

    #[test]
    fn scope_downgrade_detected() {
        let pw = "brave-otter";
        let np = "314";
        let caps = pair_v2_caps();
        let scope_user = filament_id::IntroScope::User.to_byte();
        let scope_device = filament_id::IntroScope::Device.to_byte();
        let (mut a, mut b) = loop {
            let a = Ceremony::new(pw, np, caps.clone(), scope_user);
            let b = Ceremony::new(pw, np, caps.clone(), scope_device);
            if a.element() > b.element() {
                break (a, b);
            }
        };
        let a_msg = a.take_msg_payload().unwrap();
        let b_msg = b.take_msg_payload().unwrap();
        b.on_signal(&a_msg, None);
        a.on_signal(&b_msg, None);
        let a_conf = a.take_confirm_payload("SHA-256 AA", "SHA-256 BB").unwrap();
        let r = b.on_signal(&a_conf, Some(("SHA-256 BB", "SHA-256 AA")));
        assert!(
            matches!(r, Inbound::Abort(_)),
            "scope downgrade must be detected"
        );
        assert!(b.secret().is_none());
    }

    // Two concurrent codes on one device share a room. Every payload names its
    // nameplate, so a peer can tell another code's ceremony from its own
    // without running it (the concurrent-send defect: a receiver of code 1
    // handshook with code 2's sender, which then refused its own transfer).
    #[test]
    fn a_bystander_bound_at_link_up_gives_way_to_the_real_partner() {
        // Bound to a bystander; the creator's element names our nameplate.
        assert_eq!(
            partner_for(Some("desk"), "phone", true, Some(true), false),
            Partner::Switch
        );
        // The same from the peer we are bound to.
        assert_eq!(
            partner_for(Some("phone"), "phone", true, Some(true), false),
            Partner::Ours
        );
        // Another code's ceremony never feeds ours.
        assert_eq!(
            partner_for(Some("phone"), "other", true, Some(false), false),
            Partner::Ignore
        );
        assert_eq!(
            partner_for(None, "other", true, Some(false), false),
            Partner::Ignore
        );
        // Once K is derived the ceremony is committed.
        assert_eq!(
            partner_for(Some("phone"), "desk", true, Some(true), true),
            Partner::Ignore
        );
        // A confirm from someone else is never a reason to switch.
        assert_eq!(
            partner_for(Some("phone"), "desk", false, Some(true), false),
            Partner::Ignore
        );
        // Nobody bound yet: the first speaker is ours (old untagged peers too).
        assert_eq!(partner_for(None, "phone", true, None, false), Partner::Ours);
        // Re-arming our element works only before K.
        let (mut a, mut b) = (
            Ceremony::new("pw", "314", pair_v2_caps(), 1),
            Ceremony::new("pw", "314", pair_v2_caps(), 1),
        );
        assert!(a.take_msg_payload().is_some());
        assert!(a.take_msg_payload().is_none());
        assert!(a.rearm_msg());
        assert!(a.take_msg_payload().is_some());
        let bm = b.take_msg_payload().unwrap();
        a.on_signal(&bm, None);
        assert!(!a.rearm_msg());
    }

    #[test]
    fn payloads_name_their_nameplate() {
        let scope = filament_id::IntroScope::Device.to_byte();
        let (mut a, mut b) = enc_dec("brave-otter", "brave-otter", "314", pair_v2_caps(), scope);
        let a_msg = a.take_msg_payload().unwrap();
        let b_msg = b.take_msg_payload().unwrap();
        assert_eq!(addressed_to(&a_msg, "314"), Some(true));
        assert_eq!(addressed_to(&a_msg, "2718"), Some(false));
        assert_eq!(addressed_to(&json!({"type": "pake-msg"}), "314"), None);
        b.on_signal(&a_msg, None);
        a.on_signal(&b_msg, None);
        let conf = a.take_confirm_payload("SHA-256 A", "SHA-256 B").unwrap();
        assert_eq!(addressed_to(&conf, "314"), Some(true));
        assert_eq!(addressed_to(&conf, "999"), Some(false));
        // A restart on a fresh nameplate re-tags.
        let mut c = Ceremony::new("brave-otter", "314", pair_v2_caps(), scope);
        c.restart("brave-otter", "4242");
        let c_msg = c.take_msg_payload().unwrap();
        assert_eq!(addressed_to(&c_msg, "4242"), Some(true));
        assert_eq!(addressed_to(&c_msg, "314"), Some(false));
    }

    /// Two CLIs tell each other they can go direct; a browser's payloads carry
    /// no `direct` field, so a CLI facing one keeps the WebRTC link.
    #[test]
    fn only_a_peer_that_says_so_is_promoted_to_direct() {
        let (a, b) = run_pair("brave-otter", "brave-otter", "314");
        assert!(a.peer_supports_direct() && b.peer_supports_direct());

        let scope = filament_id::IntroScope::Device.to_byte();
        let mut cli = Ceremony::new("brave-otter", "314", pair_v2_caps(), scope);
        let mut browser_side = Ceremony::new("brave-otter", "314", pair_v2_caps(), scope);
        let mut from_browser = browser_side.take_msg_payload().unwrap();
        from_browser.as_object_mut().unwrap().remove("direct");
        assert!(matches!(
            cli.on_signal(&from_browser, None),
            Inbound::Consumed
        ));
        assert!(!cli.peer_supports_direct());
    }

    /// A `pake-msg` lost in the relay leaves the peer deriving K from our
    /// confirmation's element. The direct/handoff advertisement must ride that
    /// frame too, or the peer never races and the promotion is skipped.
    #[test]
    fn the_direct_advertisement_rides_the_confirmation_when_the_element_is_lost() {
        // `b` encapsulates, so it confirms from `a`'s element alone.
        let (mut b, mut a) = honest();
        let am = a.take_msg_payload().unwrap();
        // `b`'s element never reaches `a`: the relay lost that frame.
        assert!(matches!(b.on_signal(&am, None), Inbound::Consumed));
        assert!(!a.peer_supports_direct() && !a.peer_supports_handoff());
        let bc = b.take_confirm_payload(B_FPS.0, B_FPS.1).unwrap();
        assert_eq!(bc["direct"], json!(true), "the confirmation carries the advertisement");
        assert_eq!(bc["handoff"], json!(1));
        assert!(matches!(a.on_signal(&bc, Some(A_FPS)), Inbound::Consumed));
        assert!(a.secret().is_some(), "K came from the confirmation's element");
        assert!(a.peer_supports_direct(), "direct is known without the element frame");
        assert!(a.peer_supports_handoff(), "handoff is known without the element frame");
    }

    // ---- C30: the ceremony over a relay that loses or repeats frames --------

    #[derive(Clone, Copy, PartialEq)]
    enum Fate {
        Deliver,
        Drop,
        Twice,
    }

    const A_FPS: (&str, &str) = ("SHA-256 AA", "SHA-256 BB");
    const B_FPS: (&str, &str) = ("SHA-256 BB", "SHA-256 AA");

    /// Drive two ceremonies the way the event loops do (each tick: take our
    /// element, then our confirmation; deliver what the relay lets through;
    /// relay any `Reply` back), in REAL time on a 10 ms tick, until both settle
    /// or `bound` passes. `fate(side, kind, n)` decides the n-th (1-based) copy
    /// of `kind` sent by `side`. Uses only the drivers' API, so it runs the
    /// same against a build without re-sends. Returns the elapsed time and
    /// every payload each side put on the wire.
    fn run_lossy(
        a: &mut Ceremony,
        b: &mut Ceremony,
        fate: impl Fn(char, &str, usize) -> Fate,
        bound: std::time::Duration,
    ) -> (std::time::Duration, Vec<Value>, Vec<Value>) {
        let started = filament_transport::clock::Instant::now();
        let mut wire: (Vec<Value>, Vec<Value>) = (Vec::new(), Vec::new());
        let mut counts = std::collections::HashMap::<(char, String), usize>::new();
        let mut queue: std::collections::VecDeque<(char, Value)> = Default::default();
        let mut send = |side: char, v: Value, queue: &mut std::collections::VecDeque<(char, Value)>, wire: &mut (Vec<Value>, Vec<Value>)| {
            let kind = v["type"].as_str().unwrap_or("").to_string();
            let n = counts.entry((side, kind.clone())).or_default();
            *n += 1;
            if side == 'a' { wire.0.push(v.clone()) } else { wire.1.push(v.clone()) }
            match fate(side, &kind, *n) {
                Fate::Drop => {}
                Fate::Deliver => queue.push_back((side, v)),
                Fate::Twice => {
                    queue.push_back((side, v.clone()));
                    queue.push_back((side, v));
                }
            }
        };
        let settled = |c: &Ceremony| c.secret().is_some() || c.aborted().is_some();
        loop {
            for (side, c, fps) in [('a', &mut *a, A_FPS), ('b', &mut *b, B_FPS)] {
                if let Some(v) = c.take_msg_payload() {
                    send(side, v, &mut queue, &mut wire);
                }
                if c.has_k() {
                    if let Some(v) = c.take_confirm_payload(fps.0, fps.1) {
                        send(side, v, &mut queue, &mut wire);
                    }
                }
            }
            while let Some((from, v)) = queue.pop_front() {
                let (to, side, fps) = if from == 'a' { (&mut *b, 'b', B_FPS) } else { (&mut *a, 'a', A_FPS) };
                if let Inbound::Reply(r) = to.on_signal(&v, Some(fps)) {
                    send(side, r, &mut queue, &mut wire);
                }
            }
            if (settled(a) && settled(b)) || started.elapsed() > bound {
                return (started.elapsed(), wire.0, wire.1);
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    /// A link replaced mid-ceremony (a stuck-attempt rebuild on a relayed
    /// path): the peer's confirmation made for the OLD link arrives after
    /// this side moved to the new one. It is a stale copy from a peer that
    /// holds K, never a wrong code: ignored, and the copy for the new link
    /// confirms. A MAC that verifies for no link of ours still refuses. Both
    /// KEM roles: the decapsulating side gets its key from the stale copy's
    /// ciphertext and still tells it from a wrong code.
    #[test]
    fn a_confirmation_for_a_replaced_link_is_ignored_not_a_wrong_code() {
        const A_OLD: (&str, &str) = ("SHA-256 A0", "SHA-256 B0");
        const B_OLD: (&str, &str) = ("SHA-256 B0", "SHA-256 A0");
        // `a` encapsulates: it receives `b`'s confirmation for the old link.
        let (mut a, mut b) = honest();
        let a_msg = a.take_msg_payload().unwrap();
        let b_msg = b.take_msg_payload().unwrap();
        b.on_signal(&a_msg, None);
        a.on_signal(&b_msg, None);
        // Both confirm on the first link, then the link is rebuilt.
        let a_old_conf = a.take_confirm_payload(A_OLD.0, A_OLD.1).unwrap();
        assert!(matches!(b.on_signal(&a_old_conf, Some(B_OLD)), Inbound::Consumed));
        let b_old_conf = b.take_confirm_payload(B_OLD.0, B_OLD.1).unwrap();
        // A now runs on the new link; B's copy for the old one arrives.
        assert!(matches!(a.on_signal(&b_old_conf, Some(A_FPS)), Inbound::Consumed));
        assert!(a.secret().is_none() && a.aborted().is_none(), "a stale copy is not a wrong code");
        assert_eq!(a.stale_confirms(), 1);
        // B re-sends for the new link: confirmed.
        let b_new_conf = b.confirm_payload(B_FPS.0, B_FPS.1).unwrap();
        assert!(matches!(a.on_signal(&b_new_conf, Some(A_FPS)), Inbound::Consumed));
        assert!(a.secret().is_some());

        // `b` decapsulates: it ran on the old link before it had its key, and
        // `a`'s confirmation for that link (with the ciphertext) arrives on the new one.
        let (mut a, mut b) = honest();
        let a_msg = a.take_msg_payload().unwrap();
        let b_msg = b.take_msg_payload().unwrap();
        b.on_signal(&a_msg, None);
        a.on_signal(&b_msg, None);
        assert!(b.take_confirm_payload(B_OLD.0, B_OLD.1).is_none(), "no key before the ciphertext");
        let a_old_conf = a.take_confirm_payload(A_OLD.0, A_OLD.1).unwrap();
        assert!(matches!(b.on_signal(&a_old_conf, Some(B_FPS)), Inbound::Consumed));
        assert!(b.k().is_some(), "the stale copy's ciphertext still gives the key");
        assert!(b.secret().is_none() && b.aborted().is_none(), "a stale copy is not a wrong code");
        assert_eq!(b.stale_confirms(), 1);
        let a_new_conf = a.confirm_payload(A_FPS.0, A_FPS.1).unwrap();
        assert!(matches!(b.on_signal(&a_new_conf, Some(B_FPS)), Inbound::Consumed));
        assert!(b.secret().is_some());
        assert_eq!(a.k(), b.k());

        // Control: a MAC made for a link this side never ran on still refuses.
        let (mut c, mut d) = honest();
        let c_msg = c.take_msg_payload().unwrap();
        let d_msg = d.take_msg_payload().unwrap();
        d.on_signal(&c_msg, None);
        c.on_signal(&d_msg, None);
        let c_conf = c.take_confirm_payload(A_FPS.0, A_FPS.1).unwrap();
        assert!(matches!(d.on_signal(&c_conf, Some(B_FPS)), Inbound::Consumed));
        let d_other = d.confirm_payload("SHA-256 B9", "SHA-256 A9").unwrap();
        assert!(matches!(c.on_signal(&d_other, Some(A_FPS)), Inbound::Abort(_)));
        assert!(c.secret().is_none() && c.aborted().is_some());
    }

    /// `a` encapsulates, `b` decapsulates (see `enc_dec`).
    fn honest() -> (Ceremony, Ceremony) {
        let scope = filament_id::IntroScope::Device.to_byte();
        enc_dec("brave-otter", "brave-otter", "314", pair_v2_caps(), scope)
    }

    /// The observed hang: each ceremony message went out exactly once, so one
    /// lost relay frame left both sides waiting out the 60 s budget. Losing the
    /// FIRST copy of every message (both elements, both confirmations) must
    /// still confirm, in well under 3 s.
    #[test]
    fn losing_the_first_copy_of_every_ceremony_message_still_confirms_fast() {
        let (mut a, mut b) = honest();
        let (took, _, _) = run_lossy(
            &mut a,
            &mut b,
            |_, _, n| if n == 1 { Fate::Drop } else { Fate::Deliver },
            std::time::Duration::from_secs(3),
        );
        eprintln!("first copies lost: settled after {took:?}");
        assert!(a.aborted().is_none() && b.aborted().is_none(), "{:?} {:?}", a.aborted(), b.aborted());
        assert!(a.secret().is_some() && b.secret().is_some(), "no confirmation within {took:?}");
        assert_eq!(a.secret(), b.secret());
        assert!(took < std::time::Duration::from_secs(3), "took {took:?}");
    }

    /// One side's element lost, the other's delivered: the side that derived K
    /// confirms, and that confirmation reaches a peer that has no K yet. It
    /// carries the element, so the peer derives K from it instead of refusing.
    #[test]
    fn a_lost_element_is_carried_by_the_confirmation() {
        let (mut a, mut b) = honest();
        let (took, _, _) = run_lossy(
            &mut a,
            &mut b,
            |side, kind, n| if side == 'a' && kind == "pake-msg" && n == 1 { Fate::Drop } else { Fate::Deliver },
            std::time::Duration::from_secs(3),
        );
        assert!(b.aborted().is_none(), "b refused: {:?}", b.aborted());
        assert!(a.secret().is_some() && a.secret() == b.secret(), "no confirmation within {took:?}");
    }

    /// Our confirmation lost AFTER we verified the peer's: we have stopped
    /// re-sending, so the peer's re-sent confirmation must be answered.
    #[test]
    fn a_confirmed_side_answers_the_peers_resent_confirmation() {
        let (mut a, mut b) = honest();
        let (took, _, wire_b) = run_lossy(
            &mut a,
            &mut b,
            |side, kind, n| if side == 'b' && kind == "pake-confirm" && n == 1 { Fate::Drop } else { Fate::Deliver },
            std::time::Duration::from_secs(3),
        );
        assert!(a.secret().is_some() && a.secret() == b.secret(), "no confirmation within {took:?}");
        assert!(
            wire_b.iter().any(|v| v["answer"].as_bool() == Some(true)),
            "b answered a's re-sent confirmation"
        );
    }

    /// Every frame delivered twice: idempotent on both sides, one K, no abort,
    /// and a copy is never counted as a second attempt.
    #[test]
    fn duplicated_ceremony_messages_are_idempotent() {
        let (mut a, mut b) = honest();
        let (_, wire_a, wire_b) = run_lossy(&mut a, &mut b, |_, _, _| Fate::Twice, std::time::Duration::from_secs(3));
        assert!(a.aborted().is_none() && b.aborted().is_none());
        assert!(a.secret().is_some() && a.secret() == b.secret());

        let k = b.k().cloned();
        let secret = b.secret().cloned();
        let a_msg = wire_a.iter().find(|v| v["type"] == "pake-msg").unwrap().clone();
        let a_conf = wire_a.iter().find(|v| v["type"] == "pake-confirm" && v.get("answer").is_none()).unwrap().clone();
        // `b` decapsulates: with every frame doubled, its first confirmation
        // can be the answer to `a`'s second copy.
        let b_conf = wire_b.iter().find(|v| v["type"] == "pake-confirm").unwrap().clone();
        // A re-sent element after K changes nothing.
        assert!(matches!(b.on_signal(&a_msg, Some(B_FPS)), Inbound::Consumed));
        assert_eq!(b.k().cloned(), k);
        // A re-sent confirmation is answered with our same confirmation, marked.
        let Inbound::Reply(answer) = b.on_signal(&a_conf, Some(B_FPS)) else { panic!("no answer") };
        assert_eq!(answer["mac"], b_conf["mac"]);
        assert_eq!(answer["answer"], json!(true));
        assert_eq!(b.secret().cloned(), secret);
        // An answer is never answered: two confirmed sides do not ping-pong.
        assert!(matches!(a.on_signal(&answer, Some(A_FPS)), Inbound::Consumed));
        // A copy that does not verify (an old link's fingerprints) is not a
        // second attempt: it neither refuses nor re-agrees the ceremony.
        assert!(matches!(b.on_signal(&a_conf, Some(("SHA-256 BB", "SHA-256 OLD"))), Inbound::Consumed));
        assert_eq!(b.secret().cloned(), secret);
        assert!(b.aborted().is_none());
    }

    /// A re-send is the SAME element on the documented backoff (never a fresh
    /// SPAKE2 session per retry, which would hand an attacker another guess),
    /// and re-sends stop once the ceremony is refused.
    #[test]
    fn resends_repeat_the_same_element_on_backoff_and_stop_when_refused() {
        let scope = filament_id::IntroScope::Device.to_byte();
        let mut a = Ceremony::new("brave-otter", "314", pair_v2_caps(), scope);
        let t0 = Instant::now();
        let first = a.take_msg_payload_at(t0).unwrap();
        let ms = |n: u64| t0 + std::time::Duration::from_millis(n);
        assert!(a.take_msg_payload_at(ms(249)).is_none());
        let mut at = Vec::new();
        for t in (250..=6000).step_by(10) {
            if let Some(v) = a.take_msg_payload_at(ms(t)) {
                assert_eq!(v, first, "every copy is the same element");
                at.push(t);
            }
        }
        assert_eq!(at, vec![250, 750, 1750, 3750, 5750]);

        // Wrong code: the confirmation fails once, the ceremony is refused, and
        // nothing more goes out however long the loop keeps ticking.
        // `b` encapsulates (its element sorts higher), so `a` has no key and
        // cannot confirm until `b`'s confirmation brings the ciphertext.
        let mut b = loop {
            let b = Ceremony::new("brave-ottar", "314", pair_v2_caps(), scope);
            if b.element() > a.element() {
                break b;
            }
        };
        let b_msg = b.take_msg_payload_at(t0).unwrap();
        assert!(matches!(a.on_signal(&b_msg, None), Inbound::Consumed));
        assert!(matches!(b.on_signal(&first, None), Inbound::Consumed));
        assert!(a.take_confirm_payload_at(A_FPS.0, A_FPS.1, ms(6000)).is_none());
        let b_conf = b.take_confirm_payload_at(B_FPS.0, B_FPS.1, ms(6000)).unwrap();
        assert!(matches!(a.on_signal(&b_conf, Some(A_FPS)), Inbound::Abort(_)));
        assert!(matches!(a.on_signal(&b_conf, Some(A_FPS)), Inbound::Abort(_)), "a copy cannot rescue it");
        assert!(a.secret().is_none());
        for t in (6000..=20000).step_by(10) {
            assert!(a.take_msg_payload_at(ms(t)).is_none());
            assert!(a.take_confirm_payload_at(A_FPS.0, A_FPS.1, ms(t)).is_none());
        }
    }

    /// A confirmation that arrives before this link's fingerprints are known
    /// verifies nothing and refuses nothing: a later copy is checked.
    #[test]
    fn a_confirmation_before_fingerprints_waits_for_a_copy() {
        let (mut a, mut b) = honest();
        let a_msg = a.take_msg_payload().unwrap();
        let b_msg = b.take_msg_payload().unwrap();
        b.on_signal(&a_msg, None);
        a.on_signal(&b_msg, None);
        let a_conf = a.take_confirm_payload(A_FPS.0, A_FPS.1).unwrap();
        assert!(matches!(b.on_signal(&a_conf, None), Inbound::Consumed));
        assert!(b.secret().is_none() && b.aborted().is_none());
        assert!(matches!(b.on_signal(&a_conf, Some(B_FPS)), Inbound::Consumed));
        assert!(b.secret().is_some());
    }

    /// No compatibility: a payload from a build without the ML-KEM exchange
    /// (an older version, no encapsulation key) refuses the ceremony with a
    /// sentence that says what to do.
    #[test]
    fn a_peer_without_the_kem_exchange_is_refused() {
        let (mut a, mut b) = honest();
        let mut old = b.take_msg_payload().unwrap();
        old["v"] = json!(2);
        old.as_object_mut().unwrap().remove("ek");
        match a.on_signal(&old, None) {
            Inbound::Abort(why) => assert!(why.contains("update both devices"), "{why}"),
            other => panic!("expected a refusal, got {other:?}"),
        }
        assert!(!a.has_k() && a.secret().is_none());
    }

    /// The ciphertext rides the confirmation and is bound into the session
    /// key: a relay that flips one byte of it makes confirmation fail.
    #[test]
    fn a_tampered_ciphertext_fails_confirmation() {
        let (mut a, mut b) = honest();
        let (am, bm) = (a.take_msg_payload().unwrap(), b.take_msg_payload().unwrap());
        b.on_signal(&am, None);
        a.on_signal(&bm, None);
        let mut conf = a.take_confirm_payload(A_FPS.0, A_FPS.1).unwrap();
        let mut ct = b64_decode(conf["ct"].as_str().unwrap()).unwrap();
        ct[7] ^= 0x01;
        conf["ct"] = json!(b64_encode(&ct));
        assert!(matches!(b.on_signal(&conf, Some(B_FPS)), Inbound::Abort(_)));
        assert!(b.secret().is_none());
    }

    /// A device of the build before the one link protocol version sends
    /// pairing frames of version 3: the ceremony is refused at its first
    /// frame with the version sentence, whichever end offers the link key
    /// exchange (mesh-matrix fleet_mixed, cross_join: the owner offered it,
    /// the old joiner closed the channel, and `add` said "the other device
    /// disconnected before setup finished").
    #[test]
    fn a_pairing_frame_of_the_build_before_is_refused_with_the_version_sentence() {
        let scope = filament_id::IntroScope::Device.to_byte();
        let mut new_cli = Ceremony::new("brave-otter", "314", pair_v2_caps(), scope);
        let mut old_side = Ceremony::new("brave-otter", "314", pair_v2_caps(), scope);
        let mut from_old = old_side.take_msg_payload().unwrap();
        from_old["v"] = json!(3);
        match new_cli.on_signal(&from_old, None) {
            Inbound::Abort(why) => assert_eq!(why, OLD_PEER),
            _ => panic!("a version 3 pairing frame was taken"),
        }
        assert!(new_cli.secret().is_none());
    }

    /// Two current CLIs advertise the make-before-break handoff. A 0.9.1 CLI
    /// sends `direct` but no `handoff` (its payload, byte for byte, minus the
    /// new field): facing it, the promotion must behave the old way.
    #[test]
    fn only_a_peer_that_advertises_handoff_is_handed_off() {
        let (a, b) = run_pair("brave-otter", "brave-otter", "314");
        assert!(a.peer_supports_handoff() && b.peer_supports_handoff());

        let scope = filament_id::IntroScope::Device.to_byte();
        let mut new_cli = Ceremony::new("brave-otter", "314", pair_v2_caps(), scope);
        let mut old_side = Ceremony::new("brave-otter", "314", pair_v2_caps(), scope);
        let mut from_old = old_side.take_msg_payload().unwrap();
        assert_eq!(from_old["handoff"], json!(1), "a current CLI must advertise it");
        from_old.as_object_mut().unwrap().remove("handoff");
        assert!(matches!(new_cli.on_signal(&from_old, None), Inbound::Consumed));
        assert!(new_cli.peer_supports_direct(), "0.9.1 still goes direct");
        assert!(!new_cli.peer_supports_handoff(), "0.9.1 cannot answer path-promote");
    }

    /// The confirmed transport is exactly the fingerprint pair the verified
    /// confirmation bound, recorded only on verification. A later copy of the
    /// peer's confirmation that verifies over DIFFERENT fingerprints (a rebuilt
    /// link) is answered as a duplicate and adds no authority for that link.
    #[test]
    fn the_confirmed_transport_is_the_pair_the_confirmation_verified_over() {
        let (mut a, mut b) = honest();
        let a_msg = a.take_msg_payload().unwrap();
        let b_msg = b.take_msg_payload().unwrap();
        b.on_signal(&a_msg, None);
        a.on_signal(&b_msg, None);
        let a_conf = a.take_confirm_payload(A_FPS.0, A_FPS.1).unwrap();
        // Before verification nothing is confirmed.
        assert_eq!(b.confirmed_fingerprints(), None);
        assert!(!b.confirmed_transport(B_FPS.0, B_FPS.1));
        assert!(matches!(b.on_signal(&a_conf, Some(B_FPS)), Inbound::Consumed));
        // Positive control: recorded on verify, in (mine, theirs) order.
        assert!(b.secret().is_some());
        assert_eq!(b.confirmed_fingerprints(), Some(B_FPS));
        assert!(b.confirmed_transport(B_FPS.0, B_FPS.1));
        assert!(!b.confirmed_transport(B_FPS.1, B_FPS.0), "the order is (mine, theirs)");
        // The same K over a rebuilt link's fingerprints: it verifies, so it
        // is answered, but the confirmed transport does not move.
        let rebuilt: (&str, &str) = ("SHA-256 CC", "SHA-256 BB");
        let a_conf_rebuilt = a.confirm_payload(rebuilt.0, rebuilt.1).unwrap();
        let b_view = (rebuilt.1, rebuilt.0);
        assert!(matches!(b.on_signal(&a_conf_rebuilt, Some(b_view)), Inbound::Reply(_)));
        assert_eq!(b.confirmed_fingerprints(), Some(B_FPS));
        assert!(!b.confirmed_transport(b_view.0, b_view.1));
    }
}
