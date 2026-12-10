//! The pairing ceremony's frames and the pure rules over them.
//!
//! Moved out of the CLI's `pair_cmd` so the headless pairing driver
//! ([`super::driver`]) and the CLI read one copy: the sealed `enrol-offer`,
//! `enrol-grant` and `identity-expose` frames, their acknowledgements, the
//! browser key challenge, and the decisions that say what a finished pairing
//! became. Nothing here prints, prompts or touches a file.

use filament_transport::clock::Instant;
use serde_json::{json, Value};
use std::time::Duration;

/// The `--json` result word for how a code pairing ended, for the program
/// that showed the code: `member` (certified here, or already this owner's),
/// `external` (one of my devices was asked, but it holds another identity:
/// paired, not one of yours), `paired`, `browser` (a browser claimed it:
/// paired, never a member) or `unconfirmed` (certified, but the device did
/// not confirm it). None for an outcome that is an error. Pure.
pub fn outcome_word(o: &EnrolOutcome, owner_asked_own: bool, certified_here: bool, already_same_owner: bool) -> Option<&'static str> {
    match o {
        EnrolOutcome::Fine if certified_here || already_same_owner => Some("member"),
        EnrolOutcome::Fine if owner_asked_own => Some("external"),
        EnrolOutcome::Fine | EnrolOutcome::DeviceNoAnswer => Some("paired"),
        EnrolOutcome::OwnerBrowserNotFleet => Some("browser"),
        EnrolOutcome::OwnerUnconfirmed => Some("unconfirmed"),
        EnrolOutcome::OwnerNotEnrolled { .. } | EnrolOutcome::DeviceGrantRefused(_) => None,
    }
}

/// Whether the "filed as EXTERNAL" notice applies: only when this side asked
/// for one of its own devices and the peer turned out to hold a different
/// identity. Pure.
pub fn external_notice_applies(
    asked_for_own_device: bool,
    same_person: bool,
    joined_mesh: bool,
    issued_cert: bool,
    peer_has_identity: bool,
) -> bool {
    asked_for_own_device && !same_person && !joined_mesh && !issued_cert && peer_has_identity
}

/// The device that certified this one in a code pairing, as the inviter a
/// consent may record: the grant's owner certificate, under the same fleet
/// key as this device's new certificate, both verifying now. Pure.
pub fn grant_inviter(grant: &Value, now: u64) -> Option<crate::own_enrol::Inviter> {
    let mine = filament_id::DeviceCert::from_json(&grant["device_cert"])?;
    let owner = filament_id::DeviceCert::from_json(&grant["owner_cert"])?;
    (owner.user_pub == mine.user_pub && owner.verify(now).is_ok() && mine.verify(now).is_ok())
        .then_some(crate::own_enrol::Inviter { device: owner.device_pub, fleet_user: owner.user_pub })
}

/// The inviter a code pairing may record, believed only about the ceremony
/// partner itself: [`grant_inviter`], and only when the grant's owner
/// certificate names `partner_device`, the key the partner proved in its
/// identity exchange on this link. A valid certificate for ANOTHER device of
/// the same owner names no inviter: the partner cannot vouch for a device
/// other than itself. Pure.
pub fn partner_grant_inviter(grant: &Value, partner_device: Option<[u8; 32]>, now: u64) -> Option<crate::own_enrol::Inviter> {
    let inviter = grant_inviter(grant, now)?;
    (partner_device == Some(inviter.device)).then_some(inviter)
}

/// What a device says when the other device's grant names an owner
/// certificate for a different device than the one it paired with: the
/// pairing stands, the owner's mesh is not taken. One sentence for every
/// surface. Pure.
pub fn inviter_refused_line(peer: &str) -> String {
    format!(
        "{peer}'s owner certificate names a different device, so this device did not join {peer}'s devices. \
         You can still send each other files; to join, ask {peer} to run tunlion add again."
    )
}

/// How long a certless device waits once the owner said a person is deciding
/// whether it is one of theirs (`enrol-hold`). Bounded by the code's lifetime.
pub const ENROL_HOLD_WAIT: Duration = Duration::from_secs(300);
/// How long the owner waits for the device to confirm it stored the
/// certificate issued after that question, before keeping it a pairing.
pub const ENROL_ACK_WAIT: Duration = Duration::from_secs(15);

/// How often a certless device re-sends its key offer until the other side
/// answers it (hold, grant or decline). A single send was lost exactly like the
/// PAKE messages #597 fixed, and then the device silently stayed a pairing.
pub const ENROL_OFFER_RESEND: Duration = Duration::from_millis(1000);
/// How long an owner that was asked for "one of my devices" waits, after the
/// key exchange, for a certless device's offer before saying it did not come.
pub const ENROL_OFFER_WAIT: Duration = Duration::from_secs(20);

/// The sealed `enrol-offer` a certless device sends: its device key, proven by
/// a signature over this ceremony's confirmation MAC (so it cannot be replayed
/// into another ceremony), sealed under the PAKE key. `sign` signs with the
/// device key. Pure over its inputs.
pub fn build_enrol_offer(
    k: &[u8],
    my_fp: &str,
    their_fp: &str,
    caps_canon: &str,
    scope: u8,
    device_pub: [u8; 32],
    name: &str,
    sign: &dyn Fn(&[u8]) -> Option<[u8; 64]>,
) -> Option<Value> {
    let cmv: [u8; 32] = filament_pair::our_confirm(k, my_fp, their_fp, caps_canon, scope).try_into().ok()?;
    let pmsg = filament_id::possession_msg(
        0x01,
        &cmv,
        scope,
        &filament_id::caps_digest(caps_canon),
        &[0u8; 32],
        &device_pub,
        &[0u8; 32],
    );
    let psig = sign(&pmsg)?;
    let inner = json!({
        "device_pub": hex::encode(device_pub),
        "possession_sig": hex::encode(psig),
        "name": name,
    });
    let (n, sealed) = filament_id::seal_plaintext(&filament_id::sealing_key_from_k(k), inner.to_string().as_bytes()).ok()?;
    Some(json!({"type": "enrol-offer", "v": 1, "hold": true, "nonce": hex::encode(n), "sealed": hex::encode(sealed)}))
}

/// What a finished pairing did about "one of my devices", from either side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnrolOutcome {
    /// Nothing to report: enrolled, already the same owner's, or never asked.
    Fine,
    /// OWNER SIDE, asked for one of its devices: the peer did not become one.
    OwnerNotEnrolled { offer_seen: bool, failed_proof: bool },
    /// OWNER SIDE, asked for one of its devices, but the peer identified itself
    /// as a browser: the pairing is real (files and shell), the fleet
    /// enrolment is impossible and is not a failure.
    OwnerBrowserNotFleet,
    /// OWNER SIDE: certified, but the device never said it stored it.
    OwnerUnconfirmed,
    /// DEVICE SIDE: offered its key, nobody answered.
    DeviceNoAnswer,
    /// DEVICE SIDE: a certificate arrived and was refused.
    DeviceGrantRefused(String),
}

#[derive(Debug, Clone)]
pub struct EnrolOutcomeInputs {
    pub owner_asked_own: bool,
    pub certified_here: bool,
    pub already_same_owner: bool,
    pub peer_presented_cert: bool,
    /// The PAKE partner announced, on its transport hint, that it is a browser.
    /// Advisory device-kind evidence only: it can explain why a pairing is not
    /// a fleet enrolment, never admit one or excuse a failed key proof.
    pub peer_is_browser: bool,
    pub offer_seen: bool,
    pub offer_failed_proof: bool,
    pub unconfirmed_grant: bool,
    pub offered_here: bool,
    pub joined_here: bool,
    pub declined: bool,
    pub grant_refused: Option<String>,
}

/// Pure. A peer that already holds another identity is the EXTERNAL notice's
/// case (`external_notice_applies`), not this one.
pub fn enrolment_outcome(i: EnrolOutcomeInputs) -> EnrolOutcome {
    if i.owner_asked_own && !i.certified_here && !i.already_same_owner && (!i.peer_presented_cert || i.peer_is_browser) {
        // A browser holds a device key but cannot join a fleet (design
        // section 12), so it never offers one for enrolment: that is its
        // normal outcome, not a failed enrolment. Only the explicit browser
        // marker earns this; a missing or malformed key offer from any other
        // peer stays the failure below.
        if i.peer_is_browser && !i.offer_seen && !i.offer_failed_proof && !i.joined_here {
            return EnrolOutcome::OwnerBrowserNotFleet;
        }
        return EnrolOutcome::OwnerNotEnrolled {
            offer_seen: i.offer_seen,
            failed_proof: i.offer_failed_proof,
        };
    }
    if i.certified_here && i.unconfirmed_grant {
        return EnrolOutcome::OwnerUnconfirmed;
    }
    if i.offered_here && !i.joined_here {
        if let Some(why) = i.grant_refused {
            return EnrolOutcome::DeviceGrantRefused(why);
        }
        if !i.declined {
            return EnrolOutcome::DeviceNoAnswer;
        }
    }
    EnrolOutcome::Fine
}

/// How long a pairing by code lasts when nothing else is chosen. A browser
/// pair is short (design section 12: a browser holds no long-lived
/// membership), and an outsider's pair ends by default (section 3, rule 4).
pub const BROWSER_PAIR_LIFETIME: u64 = 24 * 3600;
pub const OUTSIDER_PAIR_LIFETIME: u64 = 24 * 3600;

/// The peer certificate a pairing records: the one it showed, unless this side
/// certified the peer during the ceremony and what it showed is only its
/// self-certificate. Then the record is the issued certificate (the branch
/// for no shown certificate writes it, with its bound). Pure.
pub fn cert_to_record(shown: Option<filament_id::DeviceCert>, issued_here: bool) -> Option<filament_id::DeviceCert> {
    shown.filter(|c| !(issued_here && c.is_self_cert()))
}

/// How long a browser partner has, after the PAKE confirmed, to prove its
/// device key before the pairing fails.
pub const BROWSER_KEY_WAIT: Duration = Duration::from_secs(15);
pub const BROWSER_CHALLENGE_RESEND: Duration = Duration::from_secs(1);
/// The browser partner answered that it holds no device key.
pub const BROWSER_NO_KEY: &str = "it holds no device key";
/// The browser partner answered that this link names no single certificate.
pub const BROWSER_NO_LINK: &str = "its connection names no single certificate";
/// A proof that cannot be checked yet (this link's fingerprints are not known).
pub const BROWSER_PROOF_NOT_YET: &str = "a link-bound proof on a link whose fingerprints are not known";

/// The challenge a pairing sends its browser partner, so the browser proves
/// the device key the pairing's `Pair` and grants will name. One nonce per
/// pairing, re-sent until answered or the wait ends.
#[derive(Default)]
pub struct BrowserKeyChallenge {
    nonce: Option<[u8; 32]>,
    own: Option<[u8; 32]>,
    started: Option<Instant>,
    resend_at: Option<Instant>,
    pub refused: Option<String>,
}

impl BrowserKeyChallenge {
    /// The challenge to send now, if one is due (the first, or a re-send).
    pub fn due(&mut self, now: Instant, own: &[u8; 32]) -> Option<Value> {
        if self.resend_at.is_some_and(|at| now < at) {
            return None;
        }
        let nonce = *self.nonce.get_or_insert_with(|| {
            use ring::rand::SecureRandom;
            let mut n = [0u8; 32];
            ring::rand::SystemRandom::new().fill(&mut n).expect("system randomness");
            n
        });
        self.own = Some(*own);
        self.started.get_or_insert(now);
        self.resend_at = Some(now + BROWSER_CHALLENGE_RESEND);
        Some(json!({
            "type": "identity-nonce-challenge",
            "nonce": hex::encode(nonce),
            "receiver_device_pub": hex::encode(own),
            "binding_type": 0x03,
        }))
    }

    /// Whether `nonce` (hex) is this pairing's challenge.
    pub fn nonce_is(&self, nonce: Option<&str>) -> bool {
        self.nonce.is_some_and(|n| nonce == Some(hex::encode(n).as_str()))
    }

    pub fn expired(&self, now: Instant) -> bool {
        self.started.is_some_and(|t| now >= t + BROWSER_KEY_WAIT)
    }

    /// Check the browser's answer: link-bound (`0x03`) to `fps` (ours,
    /// theirs), for the nonce we sent, signed by the key its certificate names.
    pub fn check(&self, v: &Value, fps: Option<(&str, &str)>) -> std::result::Result<filament_id::DeviceCert, &'static str> {
        let (Some(nonce), Some(own)) = (self.nonce.as_ref(), self.own) else {
            return Err("no challenge was sent");
        };
        if v["binding_type"].as_u64() != Some(0x03) {
            return Err("not a link-bound proof");
        }
        crate::recv::identity::check_expose(v, nonce, Some(own), fps)
    }
}

/// Whether this signal is the browser's explicit device-kind hint. The hint is
/// advisory and unauthenticated (it arrives before PAKE); it is used ONLY to
/// word the outcome of a completed pairing, never to admit a device. `direct`
/// alone is a transport fact, not a kind: a native peer may run without direct.
/// Pure.
pub fn browser_hint(data: &Value) -> bool {
    data["type"].as_str() == Some("transport-hint")
        && data["client"].as_str() == Some("browser")
}

/// What the owner device does with a certless device's offer of its key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrolOfferDecision {
    /// The operator already said "one of mine" (`add <name>`, `--for device`).
    Certify,
    /// Ask the person at THIS (owner) device, once.
    Ask,
    /// Refuse: an ordinary pairing.
    Decline,
}

/// The facts the decision rests on, named so a test can state each rule.
#[derive(Debug, Clone, Copy)]
pub struct EnrolOfferInputs {
    /// This device holds the owner key, so only it can sign.
    pub owner_here: bool,
    /// The operator said "a device of mine" before the code was shown.
    pub operator_said_own: bool,
    /// The operator said "someone else" (`--for person`).
    pub operator_said_person: bool,
    /// The offer opened under this ceremony's key AND its possession proof
    /// verified: it came from the ceremony partner, for a key that partner holds.
    pub offer_opened: bool,
    /// The device can wait for a person to answer (`hold`).
    pub peer_can_hold: bool,
    /// A person is here to ask: a terminal, not a script or `--json`.
    pub can_ask: bool,
    /// This ceremony already asked or certified once.
    pub already_asked: bool,
}

/// The one rule for turning a pairing into "one of your devices". The owner
/// key signs only on an explicit owner decision made on the owner device: said
/// up front, or answered here. Never from what the other side claims, never in
/// a script, never twice per ceremony. Pure.
pub fn enrol_offer_decision(i: EnrolOfferInputs) -> EnrolOfferDecision {
    if !i.owner_here || !i.offer_opened {
        return EnrolOfferDecision::Decline;
    }
    if i.operator_said_own {
        return if i.already_asked { EnrolOfferDecision::Decline } else { EnrolOfferDecision::Certify };
    }
    if i.operator_said_person || !i.peer_can_hold || !i.can_ask || i.already_asked {
        return EnrolOfferDecision::Decline;
    }
    EnrolOfferDecision::Ask
}

/// Open a certless device's sealed `enrol-offer` and check that it proves
/// possession of the key it offers, bound to THIS ceremony (the confirmation
/// MAC over K and both link fingerprints). Returns the proven device key.
/// Refuses our own key (a reflection) and fails closed when our own key is
/// unknown. Pure over its inputs.
pub fn open_enrol_offer(
    k: &[u8],
    my_fp: &str,
    their_fp: &str,
    caps_canon: &str,
    scope: u8,
    data: &Value,
    own_device_pub: Option<[u8; 32]>,
) -> Option<[u8; 32]> {
    let nonce = hex::decode(data.get("nonce")?.as_str()?).ok()?;
    let sealed = hex::decode(data.get("sealed")?.as_str()?).ok()?;
    let nonce: [u8; 12] = nonce.try_into().ok()?;
    let pt = filament_id::open_sealed(&filament_id::sealing_key_from_k(k), &nonce, &sealed).ok()?;
    let inner: Value = serde_json::from_slice(&pt).ok()?;
    let dpub: [u8; 32] = hex::decode(inner.get("device_pub")?.as_str()?).ok()?.try_into().ok()?;
    let sig: [u8; 64] = hex::decode(inner.get("possession_sig")?.as_str()?).ok()?.try_into().ok()?;
    let (lo, hi) = filament_pair::sort_fps(my_fp, their_fp);
    let (_send, expect_dir) = filament_pair::confirm_dirs(my_fp, lo);
    let expected: [u8; 32] = filament_pair::confirm_mac(k, expect_dir, lo, hi, caps_canon, scope).try_into().ok()?;
    let msg = filament_id::possession_msg(
        0x01,
        &expected,
        scope,
        &filament_id::caps_digest(caps_canon),
        &[0u8; 32],
        &dpub,
        &[0u8; 32],
    );
    filament_id::verify_possession_sig(&dpub, &msg, &sig).ok()?;
    match own_device_pub {
        Some(own) if own != dpub => Some(dpub),
        _ => None,
    }
}

/// Open a peer's sealed `identity-expose` and check everything it claims: the
/// seal (only this ceremony's K opens it), the certificate's own signature and
/// lifetime, the possession signature over this session's confirmation MAC,
/// and that it is not our own device key reflected back. `Err` names the check
/// that refused it. Pure: the caller supplies the link's fingerprints and our
/// device key (`None` when it could not be read, which refuses).
pub fn open_identity_expose(
    data: &Value,
    k: &[u8],
    fps: Option<(&str, &str)>,
    caps_canon: &str,
    scope: u8,
    own_dpub: Option<[u8; 32]>,
    now: u64,
) -> std::result::Result<filament_id::DeviceCert, &'static str> {
    let nonce = data["nonce"].as_str().and_then(|h| hex::decode(h).ok()).ok_or("nonce missing")?;
    let nonce: [u8; 12] = nonce.as_slice().try_into().map_err(|_| "nonce is not 12 bytes")?;
    let sealed = data["sealed"].as_str().and_then(|h| hex::decode(h).ok()).ok_or("sealed body missing")?;
    let plain = filament_id::open_sealed(&filament_id::sealing_key_from_k(k), &nonce, &sealed)
        .map_err(|_| "seal does not open under this ceremony's key")?;
    let inner: Value = serde_json::from_slice(&plain).map_err(|_| "sealed body is not JSON")?;
    let cert = filament_id::DeviceCert::from_json(&inner["cert"]).ok_or("no certificate in it")?;
    cert.verify(now).map_err(|_| "certificate does not verify")?;
    let sig = inner["possession_sig"].as_str().and_then(|h| hex::decode(h).ok()).ok_or("possession signature missing")?;
    let sig: [u8; 64] = sig.as_slice().try_into().map_err(|_| "possession signature is not 64 bytes")?;
    // Session-bound: the MAC binds K, both DTLS fingerprints, caps and scope.
    let (my_fp, their_fp) = fps.ok_or("this link's fingerprints are not known")?;
    let (lo, hi) = filament_pair::sort_fps(my_fp, their_fp);
    let (_send, expect_dir) = filament_pair::confirm_dirs(my_fp, lo);
    let mac = filament_pair::confirm_mac(k, expect_dir, lo, hi, caps_canon, scope);
    let cmv: [u8; 32] = mac.as_slice().try_into().map_err(|_| "confirmation MAC is not 32 bytes")?;
    // Reconstruct cert_hash locally from parsed cert fields (never hash a
    // sender-framed blob). For the PAKE path receiver_device_pub MUST be zeros.
    let msg = filament_id::possession_msg(
        0x01,
        &cmv,
        scope,
        &filament_id::caps_digest(caps_canon),
        &filament_id::cert_hash(&cert),
        &cert.device_pub,
        &[0u8; 32],
    );
    filament_id::verify_possession_sig(&cert.device_pub, &msg, &sig)
        .map_err(|_| "possession signature does not verify for this session")?;
    // Anti-reflection, narrowed to device_pub (#41). LOAD-BEARING on this 0x01
    // (PAKE) path: receiver_device_pub is zeroed in the possession message, so
    // message binding does NOT carry the receiver identity, and THIS comparison
    // is the only thing preventing a reflection. Do not remove it as redundant.
    // A same-owner fleet device has a DIFFERENT device_pub under the same user
    // key, so it is correctly admitted. Fail closed without our own key.
    match own_dpub {
        Some(own) if own == cert.device_pub => Err("it is this device's own key, reflected back"),
        Some(_) => Ok(cert),
        None => Err("this device's own key could not be read, so a reflection cannot be ruled out"),
    }
}

/// Our sealed `identity-expose`: this device's certificate and a possession
/// signature over this ceremony's confirmation MAC, sealed under the PAKE key.
/// `sign` signs with the device key. Pure over its inputs; the caller builds it
/// once and every copy it sends is these bytes.
pub fn build_identity_expose(
    k: &[u8],
    my_fp: &str,
    their_fp: &str,
    caps_canon: &str,
    scope: u8,
    cert: &filament_id::DeviceCert,
    sign: &dyn Fn(&[u8]) -> Option<[u8; 64]>,
) -> Option<Value> {
    let cmv: [u8; 32] = filament_pair::our_confirm(k, my_fp, their_fp, caps_canon, scope).try_into().ok()?;
    let dpub = cert.device_pub;
    let pmsg = filament_id::possession_msg(
        0x01,
        &cmv,
        scope,
        &filament_id::caps_digest(caps_canon),
        &filament_id::cert_hash(cert),
        &dpub,
        &[0u8; 32],
    );
    let psig = sign(&pmsg)?;
    let inner = json!({"cert": cert.to_json(), "possession_sig": hex::encode(psig), "device_pub": hex::encode(dpub)});
    let (n, sealed) = filament_id::seal_plaintext(&filament_id::sealing_key_from_k(k), inner.to_string().as_bytes()).ok()?;
    Some(json!({"type": "identity-expose", "v": 2, "nonce": hex::encode(n), "sealed": hex::encode(sealed)}))
}

// PROTOCOL LITERAL: frozen, do not rename (sealed body of identity-expose-ack).
const EXPOSE_ACK_PLAIN: &str = "tunlion-identity-expose-ack-v1:";

/// The acknowledgement of the peer's `identity-expose` whose nonce is `of`,
/// sealed under this ceremony's key so only the peer can read it and the
/// server cannot make one up. Built once per pairing.
pub fn seal_expose_ack(k: &[u8], of: &str) -> Option<Value> {
    let (n, sealed) = filament_id::seal_plaintext(
        &filament_id::sealing_key_from_k(k),
        format!("{EXPOSE_ACK_PLAIN}{of}").as_bytes(),
    )
    .ok()?;
    Some(json!({
        "type": crate::expose::ACK_TYPE,
        "v": 1,
        "nonce": hex::encode(n),
        "sealed": hex::encode(sealed),
    }))
}

/// Open an `identity-expose-ack`: the nonce of the frame it acknowledges, or
/// `None` when it does not open under this ceremony's key.
pub fn open_expose_ack(k: &[u8], data: &Value) -> Option<String> {
    let nonce: [u8; 12] = hex::decode(data["nonce"].as_str()?).ok()?.as_slice().try_into().ok()?;
    let sealed = hex::decode(data["sealed"].as_str()?).ok()?;
    let plain = filament_id::open_sealed(&filament_id::sealing_key_from_k(k), &nonce, &sealed).ok()?;
    String::from_utf8(plain).ok()?.strip_prefix(EXPOSE_ACK_PLAIN).map(str::to_string)
}

/// A refusal from [`open_identity_expose`] as the exchange sees it: the two
/// that only mean "not yet" are checked again on a later copy; every other
/// one would refuse every copy, since every copy is the same bytes.
pub fn expose_verdict_for_refusal(why: &str) -> crate::expose::Verdict {
    use crate::expose::Verdict;
    match why {
        "no key exchange yet" | "this link's fingerprints are not known" => Verdict::NotYet,
        other => Verdict::Refused(other.to_string()),
    }
}

/// What a pairing that could not deliver or receive a certificate says. It
/// failed, on this side: nothing was stored here.
pub fn expose_unmet_msg(unmet: &crate::expose::Unmet, peer: &str) -> String {
    use crate::expose::Unmet;
    match unmet {
        Unmet::CertMissing => format!(
            "pairing did not finish: {peer} said it would send its device certificate, and it never arrived. \
             Nothing was stored; run the pairing again with a FRESH code"
        ),
        Unmet::CertRefused(why) => format!(
            "pairing REFUSED: {peer}'s device certificate did not verify ({why}). \
             Nothing was stored; ask for a FRESH code"
        ),
        Unmet::NotAcknowledged => format!(
            "pairing did not finish: {peer} never confirmed it received this device's certificate. \
             Nothing was stored here; run the pairing again with a FRESH code"
        ),
    }
}

pub fn invitation_not_a_code_msg() -> String {
    "that is an invitation, not a pairing code.\n  \
     Run `tunlion join` and paste it at the prompt; it is cleared from the terminal after reading.\n  \
     If you saved it to a file: `tunlion join --invite-file <path>`.\n  \
     Invitation material is deliberately never read from the command line, where it would land in `ps` output and shell history."
        .to_string()
}

/// The default enrolment ceiling for a device added over a spoken code when
/// `--allow` was not given: the same inbox-transfer default the invitation path
/// gives a device. Mount and shell are deliberate `--allow` opt-ins, because
/// pairing alone never yields a shell.
pub fn default_device_ceiling() -> Vec<String> {
    // The shared invitation default is inbox transfer only. Mount is an
    // explicit opt-in; existing enrolled devices keep the ceiling they have.
    vec!["transfer".to_string()]
}