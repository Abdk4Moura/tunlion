//! The pairing command (`tunlion pair`), lifted out of `main.rs`.
//!
//! Drives the L1-a PAKE ceremony at the terminal: mint a spoken code or claim
//! one, show the join screen, and hand the agreed secret to the device store.
//! Three pair-specific helpers live here because this module is their only
//! caller: `malformed_entry_banner`, `persist_mesh_grant` and
//! `invitation_not_a_code_msg` (the latter also drives a unit test, which
//! imports it back under `#[cfg(test)]`).
//!
//! `looks_like_pake_code` deliberately did NOT come with it: it has eleven call
//! sites outside pairing, so it stays in the crate root and is imported.
//! Two `tokio::spawn`s and one `test_hooks` call travel with `pair_cmd`; there
//! are no cfg branches here.
use crate::conn::{AdoptSource, Conn, Presence};
use crate::net::{self, Ev};
use crate::pake_ceremony::{
    Ceremony, Inbound as PakeInbound, build_enrol_offer, build_identity_expose, open_enrol_offer,
    open_expose_ack, open_identity_expose, pair_v2_caps, seal_expose_ack,
};
use crate::pair_code::{Begin, Carrier as PairCarrier, PairCode};
use crate::{
    cancelled, codeentry, devices_store_v2,
    devices_upsert_atomic, direct, display_name, fleet, fleet_ui, fresh_secret, identity,
    interactive_allowed, local_device_cert, local_device_cert_path,
    looks_like_pake_code, mk_uid, regex_lite_code, session,
    shutdown, store_provisional_identity, test_hooks, ui,
};
use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
pub(crate) use filament_peerloop::pair_host::{
    default_device_ceiling, enrol_offer_decision, own_device_question, EnrolOfferDecision, EnrolOfferInputs,
};

/// Store an owner-signed enrolment received over the pairing ceremony.
///
/// VERIFIES BEFORE IT STORES. The grant arrives sealed under the PAKE key, so
/// only the party we completed the ceremony with could have sent it, but that
/// says who sent it and nothing about whether it is well-formed. A certificate
/// that does not name OUR device key, or does not verify, is refused rather than
/// written: the whole value of the certificate is that it names one key.
fn persist_mesh_grant(grant: &Value) -> Result<()> {
    let our_pub = crate::overlay::overlay_pubkey_bytes()
        .map_err(|e| anyhow!("cannot read this device's key: {e}"))?;
    let cert = identity::DeviceCert::from_json(&grant["device_cert"])
        .ok_or_else(|| anyhow!("the enrolment carried no certificate"))?;
    if cert.device_pub != our_pub {
        bail!("the certificate names a different device; refusing it");
    }
    cert.verify(identity::now_secs())
        .map_err(|e| anyhow!("the certificate does not verify: {e}"))?;
    if let Some(existing) = local_device_cert() {
        if existing_owner_authority_here() || (!existing.is_self_cert() && existing.user_pub == cert.user_pub) {
            bail!("this device already holds a certificate; refusing to overwrite it");
        }
    }
    filament_peerloop::pair_host::store_granted_mesh(
        &crate::settings::config_dir(),
        &our_pub,
        grant,
        identity::now_secs(),
    )
    .context("activate the enrolment bundle")?;
    // The other device's claim, stored cleaned: every later line that prints
    // it (device lists, status, prompts) gets a name with no escapes.
    let owner_name = filament_peerloop::own_enrol::claimed_name(grant["owner_name"].as_str().unwrap_or("owner"));
    crate::platform::SecretFile::write_str(
        &local_device_cert_path(),
        &serde_json::to_string_pretty(&json!({ "label": owner_name, "cert": cert.to_json() }))?,
    )?;
    // The meeting point.
    if let Some(rv) = grant["fleet_rv"].as_str() {
        if let Err(e) = fleet::store_rv(rv) {
            ui::debug(&format!("fleet rendezvous secret not stored: {e}"));
        }
    }
    Ok(())
}

/// The line saying who certified this device in a code pairing. The name is
/// the other device's claim: cleaned (no control or format characters, at
/// most 64 characters) and quoted, so it cannot rewrite this line or the
/// consent prompt after it, with colour on or off. Pure apart from colour.
fn certified_by_line(raw_owner: &str) -> String {
    let name = format!("\"{}\"", filament_peerloop::own_enrol::claimed_name(raw_owner));
    format!("Certified by {}'s owner key", ui::paint(ui::Tone::Bold, &name))
}

fn grant_inviter(grant: &Value, now: u64) -> Option<filament_peerloop::own_enrol::Inviter> {
    filament_peerloop::own_enrol::inviter_of_grant(grant, now)
}

/// The one-line dim banner shown right before we open the guided entry on a
/// MALFORMED arg, so the user knows WHY the prompt appeared and how to make it
/// fail fast in scripts.
fn malformed_entry_banner(arg: &str) {
    ui::say(&ui::paint(
        ui::Tone::Dim,
        &format!(
            "couldn't parse '{arg}', opening guided entry · set TUNLION_NONINTERACTIVE=1 to fail fast in scripts"
        ),
    ));
}

/// Set by `add --for person` before the ceremony: the operator asked for a
/// person, so a peer that turns out to hold this identity is reported as kept,
/// not silently re-filed.
pub(crate) static FOR_PERSON: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Set when a scripted `add --for device --expect-key` queued the Enrol: the
/// ceremony ends as an ordinary pairing and the command exits as queued.
static ENROL_QUEUED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Set by `add --for KIND --via code --json`: a program shows the code (the
/// desktop app's Make a code), so no terminal is needed, the code is one
/// event line, and the result line names the outcome. That program holds
/// this command's stdin as a pipe: when it closes (the program ended, by any
/// means), the code is withdrawn.
pub(crate) static FOR_PROGRAM: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

static STDIN_WATCHED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static STDIN_CLOSED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The `--json` result word for how a code pairing ended, for the program
/// that showed the code: `member` (certified here, or already this owner's),
/// `external` (one of my devices was asked, but it holds another identity:
/// paired, not one of yours), `paired`, `browser` (a browser claimed it:
/// paired, never a member) or `unconfirmed` (certified, but the device did
/// not confirm it). None for an outcome that is an error. Pure.
pub(crate) fn outcome_word(o: &EnrolOutcome, owner_asked_own: bool, certified_here: bool, already_same_owner: bool) -> Option<&'static str> {
    match o {
        EnrolOutcome::Fine if certified_here || already_same_owner => Some("member"),
        EnrolOutcome::Fine if owner_asked_own => Some("external"),
        EnrolOutcome::Fine | EnrolOutcome::DeviceNoAnswer => Some("paired"),
        EnrolOutcome::OwnerBrowserNotFleet => Some("browser"),
        EnrolOutcome::OwnerUnconfirmed => Some("unconfirmed"),
        EnrolOutcome::OwnerNotEnrolled { .. } | EnrolOutcome::DeviceGrantRefused(_) | EnrolOutcome::OwnerRefusedByDevice(_) => None,
    }
}

/// The `--json` result line of a scripted `add --for device --expect-key`
/// whose Enrol was queued: not done yet (`ok` false, the queued error, exit
/// 17), and `outcome` says so, so the program reads what it became from the
/// result line as it does for every other outcome. Pure.
pub(crate) fn queued_result(label: &str) -> Value {
    json!({ "ok": false, "verb": "add", "label": label, "outcome": "queued", "error": crate::owner_sign::queued_error() })
}

/// Whether the "filed as EXTERNAL" notice applies: only when this side asked
/// for one of its own devices and the peer turned out to hold a different
/// identity. Pure.
pub(crate) fn external_notice_applies(
    asked_for_own_device: bool,
    same_person: bool,
    joined_mesh: bool,
    issued_cert: bool,
    peer_has_identity: bool,
) -> bool {
    asked_for_own_device && !same_person && !joined_mesh && !issued_cert && peer_has_identity
}

/// `add --for person --name <who>` where <who> is already one of this
/// identity's devices: the refusal, or None when it is not.
pub(crate) fn person_names_own_device(who: &str) -> Option<String> {
    crate::device_names::owner_device_named(who).then(|| person_own_device_msg(who))
}

/// The refusal text. Pure.
pub(crate) fn person_own_device_msg(who: &str) -> String {
    let w = crate::refusal::word(who);
    format!(
        "'{who}' is already one of your devices (it holds your identity's certificate), so it cannot be added as a person. \
         To pair it as your device:  tunlion add {w}. To make it someone else's, remove it from your fleet first:  \
         tunlion devices forget {w} -y  (then on it: tunlion down --yes && tunlion reset)"
    )
}

#[cfg(test)]
mod relationship_tests {
    use super::*;

    /// A yes being signed is the owner's decision in flight, like the question
    /// before it and the ack after it: the fail-fast budget, which a person
    /// may well outlast while comparing keys, never cuts the ceremony between
    /// the yes and the certificate. (The guestj flake: answered after the
    /// budget, the owner printed "waiting for X to accept..." and then, in the
    /// same pass, "the other device disconnected before setup finished".)
    #[test]
    fn a_yes_being_signed_holds_the_ceremony() {
        let none = OwnerEnrolment::default();
        assert!(!none.in_flight());
        for e in [
            OwnerEnrolment { question_open: true, ..none },
            OwnerEnrolment { offer_pending: true, ..none },
            OwnerEnrolment { sealing: true, ..none },
            OwnerEnrolment { ack_waiting: true, ..none },
        ] {
            assert!(e.in_flight(), "{e:?}");
        }
    }


    /// Eval item 3: on a `--for person` pairing both sides printed "filed as
    /// EXTERNAL ... tunlion down --yes && tunlion reset" although EXTERNAL is
    /// what was asked for. The notice is for an asked-for OWN device only.
    #[test]
    fn the_external_notice_is_only_for_an_own_device_that_was_not() {
        assert!(external_notice_applies(true, false, false, false, true));
        // --for person, a plain add, and the claiming side never asked for theirs.
        assert!(!external_notice_applies(false, false, false, false, true));
        // Same identity, joined, or certified by us: not external at all.
        assert!(!external_notice_applies(true, true, false, false, true));
        assert!(!external_notice_applies(true, false, true, false, true));
        assert!(!external_notice_applies(true, false, false, true, true));
    }

    /// `add --for person --name u2-a` where u2-a is one of the owner's devices
    /// (the store says so) is refused up front with the reason and the commands
    /// that do apply.
    #[test]
    fn a_person_pairing_cannot_name_one_of_your_devices() {
        let msg = person_own_device_msg("u2-a");
        assert!(msg.contains("already one of your devices"), "{msg}");
        assert!(msg.contains("tunlion add u2-a"), "{msg}");
    }
}

/// How long a certless device waits once the owner said a person is deciding
/// whether it is one of theirs (`enrol-hold`). Bounded by the code's lifetime.
const ENROL_HOLD_WAIT: Duration = Duration::from_secs(300);
/// How long the owner waits for the device to confirm it stored the
/// certificate issued after that question, before keeping it a pairing.
const ENROL_ACK_WAIT: Duration = Duration::from_secs(15);

/// How often a certless device re-sends its key offer until the other side
/// answers it (hold, grant or decline). A single send was lost exactly like the
/// PAKE messages #597 fixed, and then the device silently stayed a pairing.
const ENROL_OFFER_RESEND: Duration = Duration::from_millis(1000);
/// How long an owner that was asked for "one of my devices" waits, after the
/// key exchange, for a certless device's offer before saying it did not come.
const ENROL_OFFER_WAIT: Duration = Duration::from_secs(20);


/// What a finished pairing did about "one of my devices", from either side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EnrolOutcome {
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
    /// OWNER SIDE: the device was certified here and said it could not store it.
    OwnerRefusedByDevice(String),
    /// DEVICE SIDE: offered its key, nobody answered.
    DeviceNoAnswer,
    /// DEVICE SIDE: a certificate arrived and was refused.
    DeviceGrantRefused(String),
}

#[derive(Debug, Clone)]
pub(crate) struct EnrolOutcomeInputs {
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
    /// The device said it could not store the certificate, and why.
    pub device_refused: Option<String>,
    pub offered_here: bool,
    pub joined_here: bool,
    pub declined: bool,
    pub grant_refused: Option<String>,
}

/// Pure. A peer that already holds another identity is the EXTERNAL notice's
/// case (`external_notice_applies`), not this one.
pub(crate) fn enrolment_outcome(i: EnrolOutcomeInputs) -> EnrolOutcome {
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
    if let (true, Some(why)) = (i.certified_here, i.device_refused.clone()) {
        return EnrolOutcome::OwnerRefusedByDevice(why);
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

/// Whether the ceremony ends with "Done: one of your devices". One decision:
/// the outcome. A certificate was issued or stored AND the outcome has nothing
/// to add; any outcome that reports a shortfall replaces the success sentence.
pub(crate) fn says_one_of_your_devices(outcome: &EnrolOutcome, certified_or_joined: bool) -> bool {
    certified_or_joined && matches!(outcome, EnrolOutcome::Fine)
}

/// How long a pairing by code lasts when nothing else is chosen. A browser
/// pair is short (design section 12: a browser holds no long-lived
/// membership), and an outsider's pair ends by default (section 3, rule 4).
pub(crate) const BROWSER_PAIR_LIFETIME: u64 = 24 * 3600;
pub(crate) const OUTSIDER_PAIR_LIFETIME: u64 = 24 * 3600;

/// Record a pairing by code in this device's access store: a `Pair` for
/// `subject` and a grant for each capability in `allowed` that names one,
/// made under it, for `ttl` seconds (`--expires`) or the default lifetime.
/// Returns when they end (UTC seconds). Creates the store when
/// this device has none: an introduction needs one, and holds no mesh.
/// The peer certificate a pairing records: the one it showed, unless this side
/// certified the peer during the ceremony and what it showed is only its
/// self-certificate. Then the record is the issued certificate (the branch
/// for no shown certificate writes it, with its bound). Pure.
fn cert_to_record(shown: Option<identity::DeviceCert>, issued_here: bool) -> Option<identity::DeviceCert> {
    shown.filter(|c| !(issued_here && c.is_self_cert()))
}

/// The certificate this device shows in a pairing's identity exchange: its
/// owner's (or joined) certificate, else a self-certificate for its device
/// key. A device with no owner still names the key a pairing introduces (the
/// exchange is bound to the pairing code's key), as a browser does; a
/// self-certificate names that key and nothing more.
fn expose_cert() -> Option<identity::DeviceCert> {
    shown_cert(local_device_cert())
}

/// What a pairing shows, by either carrier (the server or the LAN): `held`,
/// the certificate this device holds, else a self-certificate for its device
/// key, made for this exchange and never written. Without it a device that
/// holds no certificate file (every device after `setup`) showed nothing on
/// the LAN, and its partner recorded no introduction for it.
pub(crate) fn shown_cert(held: Option<identity::DeviceCert>) -> Option<identity::DeviceCert> {
    held.or_else(|| {
        let kp = filament_peerloop::recv::store::OverlayKey::new(crate::overlay::key_path()).keypair().ok()?;
        identity::DeviceCert::self_certify(&kp, identity::now_secs(), filament_peerloop::recv::identity::SELF_CERT_TTL_SECS).ok()
    })
}

pub(crate) fn introduce_paired(subject: &[u8; 32], allowed: &[String], browser: bool, ttl: Option<u64>) -> Result<u64> {
    let ident = crate::overlay::load_identity().context("this device's key")?;
    let self_key = ident.pubkey().as_ref().try_into().unwrap();
    let now = filament_peerloop::access_store::now_utc_secs();
    let until = now + ttl.unwrap_or(if browser { BROWSER_PAIR_LIFETIME } else { OUTSIDER_PAIR_LIFETIME });
    let verbs: Vec<_> = allowed.iter().filter_map(|c| filament_peerloop::access_gate::verb_of_request(c)).collect();
    let mut ps = filament_peerloop::access_store::PersistentAccessStore::open(&crate::settings::config_dir())?;
    let sign = |m: &[u8]| -> std::result::Result<[u8; 64], String> { Ok(ident.sign(m)) };
    let (pair, grants) = filament_peerloop::access_gate::introduce_in(&mut ps, self_key, &sign, *subject, until, &verbs)
        .map_err(|e| anyhow!(e))?;
    ui::debug(&format!(
        "pair: recorded pair {} and grants {}",
        filament_peerloop::access_store::hash_id(&pair),
        grants
            .iter()
            .map(|(v, h)| format!("{}={}", format!("{v:?}").to_lowercase(), filament_peerloop::access_store::hash_id(h)))
            .collect::<Vec<_>>()
            .join(" ")
    ));
    Ok(until)
}

/// How long a browser partner has, after the PAKE confirmed, to prove its
/// device key before the pairing fails.
const BROWSER_KEY_WAIT: Duration = Duration::from_secs(15);
const BROWSER_CHALLENGE_RESEND: Duration = Duration::from_secs(1);
/// The browser partner answered that it holds no device key.
const BROWSER_NO_KEY: &str = "it holds no device key";
/// The browser partner answered that this link names no single certificate.
const BROWSER_NO_LINK: &str = "its connection names no single certificate";
/// A proof that cannot be checked yet (this link's fingerprints are not known).
const BROWSER_PROOF_NOT_YET: &str = "a link-bound proof on a link whose fingerprints are not known";

/// The challenge a pairing sends its browser partner, so the browser proves
/// the device key the pairing's `Pair` and grants will name. One nonce per
/// pairing, re-sent until answered or the wait ends.
#[derive(Default)]
pub(crate) struct BrowserKeyChallenge {
    nonce: Option<[u8; 32]>,
    own: Option<[u8; 32]>,
    started: Option<Instant>,
    resend_at: Option<Instant>,
    pub refused: Option<String>,
}

impl BrowserKeyChallenge {
    /// The challenge to send now, if one is due (the first, or a re-send).
    pub(crate) fn due(&mut self, now: Instant, own: &[u8; 32]) -> Option<Value> {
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
    pub(crate) fn nonce_is(&self, nonce: Option<&str>) -> bool {
        self.nonce.is_some_and(|n| nonce == Some(hex::encode(n).as_str()))
    }

    pub(crate) fn expired(&self, now: Instant) -> bool {
        self.started.is_some_and(|t| now >= t + BROWSER_KEY_WAIT)
    }

    /// Check the browser's answer: link-bound (`0x03`) to `fps` (ours,
    /// theirs), for the nonce we sent, signed by the key its certificate names.
    pub(crate) fn check(&self, v: &Value, fps: Option<(&str, &str)>) -> std::result::Result<identity::DeviceCert, &'static str> {
        let (Some(nonce), Some(own)) = (self.nonce.as_ref(), self.own) else {
            return Err("no challenge was sent");
        };
        if v["binding_type"].as_u64() != Some(0x03) {
            return Err("not a link-bound proof");
        }
        filament_peerloop::recv::identity::check_expose(v, nonce, Some(own), fps)
    }
}

/// Whether this signal is the browser's explicit device-kind hint. The hint is
/// advisory and unauthenticated (it arrives before PAKE); it is used ONLY to
/// word the outcome of a completed pairing, never to admit a device. `direct`
/// alone is a transport fact, not a kind: a native peer may run without direct.
/// Pure.
pub(crate) fn browser_hint(data: &Value) -> bool {
    data["type"].as_str() == Some("transport-hint")
        && data["client"].as_str() == Some("browser")
}

/// Say the outcome. Returns the error to exit with when what was asked for
/// did not happen (exit 1), None otherwise.
fn report_enrolment_outcome(o: &EnrolOutcome, peer: &crate::device_names::DeviceAddr) -> Option<anyhow::Error> {
    use filament_pair::pair_words::{browser_paired, shortfall_words, Shortfall};
    let shortfall = match o {
        EnrolOutcome::Fine => return None,
        EnrolOutcome::OwnerBrowserNotFleet => {
            // A browser pairing is a success: what it is and what it is not, in one line.
            ui::say(&format!("  {}", browser_paired(&peer.shown())));
            return None;
        }
        EnrolOutcome::OwnerNotEnrolled { offer_seen, failed_proof } => Shortfall::NotEnrolled { offer_seen: *offer_seen, failed_proof: *failed_proof },
        EnrolOutcome::OwnerUnconfirmed => Shortfall::Unconfirmed,
        EnrolOutcome::OwnerRefusedByDevice(why) => Shortfall::RefusedByDevice(why.clone()),
        EnrolOutcome::DeviceNoAnswer => Shortfall::NoAnswer,
        EnrolOutcome::DeviceGrantRefused(why) => Shortfall::GrantRefused(why.clone()),
    };
    // This device's own name is read (from its config) only where the words use it.
    let own_word = if matches!(shortfall, Shortfall::NoAnswer | Shortfall::GrantRefused(_)) {
        crate::refusal::word(&crate::display_name())
    } else {
        String::new()
    };
    let words = shortfall_words(&shortfall, &peer.shown(), &crate::refusal::word(&peer.shown()), &own_word);
    ui::unfinished(&words.headline, words.detail.as_deref(), &words.steps);
    words.exit.map(|e| crate::exit_codes::reported_because(crate::exit_codes::ExitKind::Other, e))
}

/// A capability list in the words a person uses. Pure.
pub(crate) fn plain_caps(caps: &[String]) -> String {
    let words: Vec<String> = caps
        .iter()
        .map(|c| match c.as_str() {
            "transfer" | "send" => "send you files".to_string(),
            "mount" => "open your shared folder".to_string(),
            "shell" => "open a shell here (it acts as you)".to_string(),
            other => other.to_string(),
        })
        .collect();
    match words.len() {
        0 => "do nothing yet".to_string(),
        1 => words[0].clone(),
        n => format!("{} and {}", words[..n - 1].join(", "), words[n - 1]),
    }
}

/// The line under the code that says what the other device becomes. Pure.
pub(crate) fn code_screen_promise(
    name: Option<&str>,
    will_certify: bool,
    for_person: bool,
    owner_can_ask: bool,
    caps: &[String],
) -> String {
    let who = name.map(|n| ui::paint(ui::Tone::Bold, n)).unwrap_or_else(|| "The device that joins".to_string());
    let (head, detail) = if will_certify {
        (
            format!("{who} will be one of {} devices", ui::paint(ui::Tone::Bold, "YOUR")),
            format!("certified with your owner key \u{b7} it may {}", plain_caps(caps)),
        )
    } else if for_person {
        (format!("{who} will be a person's device, not one of yours"), "you can send each other files".to_string())
    } else if owner_can_ask {
        (format!("{who} will be paired"), "you can send each other files \u{b7} if it is yours, you will be asked here".to_string())
    } else {
        (format!("{who} will be paired"), "you can send each other files".to_string())
    };
    format!("  {head}\n  {}", ui::paint(ui::Tone::Dim, &detail))
}

/// One step of a pairing, as `  ✓ Step`. Pure.
pub(crate) fn step_line(text: &str) -> String {
    format!("  {} {text}", ui::paint(ui::Tone::Ok, ui::glyph_ok()))
}

/// The `--expect-key` values as keys: each 64 hex characters, as `tunlion join`
/// prints it there. A malformed one is refused before a code is shown.
pub(crate) fn expected_keys(raw: &[String]) -> Result<Vec<[u8; 32]>> {
    raw.iter()
        .map(|h| {
            hex::decode(h.trim())
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
                .ok_or_else(|| crate::exit_codes::err(crate::exit_codes::ExitKind::Usage, format!("--expect-key '{h}' is not a 64-hex device key")))
        })
        .collect()
}

/// Whether `dev` is already one of the owner's devices by a signed Enrol here.
fn device_enrolled_here(dev: &[u8; 32]) -> bool {
    use filament_peerloop::access_store::{is_owner_enrolled, PersistentAccessStore};
    let dir = crate::settings::config_dir();
    let Ok(me) = crate::overlay::overlay_pubkey_bytes() else { return false };
    PersistentAccessStore::open_shared(&dir)
        .map(|ps| is_owner_enrolled(ps.store(), Some(&me), ps.local_state(), dev, crate::identity::now_secs()))
        .unwrap_or(false)
}

/// A refusal from [`open_identity_expose`] as the exchange sees it: the two
/// that only mean "not yet" are checked again on a later copy; every other
/// one would refuse every copy, since every copy is the same bytes.
pub(crate) fn expose_verdict_for_refusal(why: &str) -> filament_peerloop::expose::Verdict {
    use filament_peerloop::expose::Verdict;
    match why {
        "no key exchange yet" | "this link's fingerprints are not known" => Verdict::NotYet,
        other => Verdict::Refused(other.to_string()),
    }
}

/// What a pairing that could not deliver or receive a certificate says. It
/// failed, on this side: nothing was stored here.
pub(crate) fn expose_unmet_msg(unmet: &filament_peerloop::expose::Unmet, peer: &crate::device_names::DeviceAddr) -> String {
    use filament_peerloop::expose::Unmet;
    match unmet {
        Unmet::CertMissing => format!(
            "pairing did not finish: {peer} said it would send its device certificate, and it never arrived. \
             Nothing was stored; run the pairing again with a FRESH code",
             peer = peer.shown()
        ),
        Unmet::CertRefused(why) => format!(
            "pairing REFUSED: {peer}'s device certificate did not verify ({why}). \
             Nothing was stored; ask for a FRESH code",
             peer = peer.shown()
        ),
        Unmet::NotAcknowledged => format!(
            "pairing did not finish: {peer} never confirmed it received this device's certificate. \
             Nothing was stored here; run the pairing again with a FRESH code",
             peer = peer.shown()
        ),
    }
}

/// After a pairing succeeded on this side, keep answering the peer's re-sent
/// `identity-expose` with the same acknowledgement: our first answer may have
/// been lost, and without it the peer fails at its deadline. Ends when the peer
/// leaves, or after a quiet spell with no copy (see `expose::LINGER_QUIET`).
async fn linger_answering_expose(
    sio: &filament_signal::Client,
    rx: &mut mpsc::UnboundedReceiver<Ev>,
    x: &mut filament_peerloop::expose::ExposeExchange,
    peer: Option<&str>,
    ack: Option<&Value>,
) {
    let (Some(peer), Some(ack)) = (peer, ack) else { return };
    let since = Instant::now();
    while !x.linger_over(Instant::now(), since) {
        match tokio::time::timeout(Duration::from_millis(100), rx.recv()).await {
            Ok(Some(Ev::Signal(v))) => {
                if v["from"].as_str() == Some(peer) && v["data"]["type"].as_str() == Some("identity-expose") {
                    x.note_copy(Instant::now());
                    sio.emit("signal", json!({ "to": peer, "data": ack })).await.ok();
                }
            }
            Ok(Some(Ev::PeerLeft(v))) if v["id"].as_str() == Some(peer) => break,
            Ok(Some(_)) | Err(_) => {}
            Ok(None) => break,
        }
    }
}

/// Seal an enrolment grant using the owner-key registry (`owner-device` or
/// `Touch ID` passkey) and seal under this ceremony's key. Blocking because
/// Touch ID may prompt.
fn seal_mesh_enrol_grant(
    k: &[u8],
    dpub: [u8; 32],
    enrol_ttl: Option<u64>,
    already_confirmed: bool,
    // The name the owner confirmed for the device: it goes into the signed Enrol.
    name: Option<&str>,
    // False for a device a person already enrolled: the mesh and a certificate
    // are delivered and nothing new is signed.
    sign: bool,
) -> anyhow::Result<Value> {
    let config_dir = crate::settings::config_dir();
    let verifier = tunlion_owner_proof::OwnerVerifier::tunlion();
    let mut ps = crate::owner_proof::open_initialized_store(&config_dir, verifier.clone())?;
    let until = enrol_ttl.map(|ttl| filament_peerloop::access_store::now_utc_secs().saturating_add(ttl));
    let mut auth = crate::cli_def::OwnerAuthArgs::default();
    if matches!(
        filament_peerloop::owner_authority::owner_authority(&config_dir),
        filament_peerloop::owner_authority::OwnerAuthority::OwnerDevice
    ) {
        auth.owner_device = true;
    }
    let signer = TerminalEnrolSigner { config_dir: &config_dir, auth, confirmed: already_confirmed, verifier };
    filament_peerloop::pair_host::seal_enrol_grant(
        &mut ps,
        &filament_peerloop::pair_host::GrantInputs {
            config_dir: &config_dir,
            k,
            device: dpub,
            cert_ttl: enrol_ttl,
            enrol: sign.then(|| crate::device_names::enrol_named(dpub, until, name.unwrap_or_default())),
            owner_name: &display_name(),
            own_cert: local_device_cert().filter(|c| !c.is_self_cert()),
            self_device: crate::overlay::overlay_pubkey_bytes().ok(),
            fleet_rv: crate::devices_store::store().fleet_rv_load_or_create().ok(),
            now: identity::now_secs(),
        },
        &signer,
    )
}

/// The terminal's way to prove the owner for the one enrolment: the ceremony's
/// own signer (owner-device key, Touch ID or passkey), then the counter it moved.
struct TerminalEnrolSigner<'a> {
    config_dir: &'a std::path::Path,
    auth: crate::cli_def::OwnerAuthArgs,
    confirmed: bool,
    verifier: tunlion_owner_proof::OwnerVerifier,
}

impl filament_peerloop::pair_host::EnrolSigner for TerminalEnrolSigner<'_> {
    fn sign_and_record(
        &self,
        ps: &mut filament_peerloop::access_store::PersistentAccessStore,
        enrol: tunlion_objects::Object,
    ) -> anyhow::Result<()> {
        let (signed, counter_update) = crate::owner_ceremony::sign_blocking(
            self.config_dir,
            ps,
            enrol,
            &self.auth,
            crate::owner_ceremony::Proof { confirmed: self.confirmed, owner_key: true, touchid: true },
            &self.verifier,
        )?;
        crate::owner_proof::persist_counter_update(self.config_dir, counter_update)?;
        ps.insert_signed(&signed)?;
        // The Enrol is in the store, written by this process and not by the
        // daemon: tell the daemon on this write, so the members' fanout starts
        // now and not on its periodic round. The ceremony loop that awaits
        // this signing wakes only on its own events, so telling it from there
        // came up to two seconds late. The ceremony still waits for the
        // device, so it does not wait for the members here.
        let _ = tunlion_client::tell_daemon_access_changed(self.config_dir, tunlion_client::Confirm::DoNotWait);
        Ok(())
    }
}

/// Where the owner side of an "is this one of my devices" enrolment stands.
/// While any of it is in flight the person, or the signing their yes started,
/// holds the ceremony: neither the fail-fast budget nor completion as a plain
/// pairing applies. One definition for every place that asks.
#[derive(Clone, Copy, Debug, Default)]
struct OwnerEnrolment {
    /// The question is on screen.
    question_open: bool,
    /// The device offered its key and the question is not asked yet.
    offer_pending: bool,
    /// The owner said yes and the certificate is being signed.
    sealing: bool,
    /// The certificate was sent and the device has not confirmed it stored it.
    ack_waiting: bool,
}

impl OwnerEnrolment {
    /// Pure.
    fn in_flight(self) -> bool {
        self.question_open || self.offer_pending || self.sealing || self.ack_waiting
    }
}

fn owner_authority_here() -> bool {
    filament_peerloop::owner_authority::owner_authority(&crate::settings::config_dir()).can_enrol_own_device()
}

fn existing_owner_authority_here() -> bool {
    filament_peerloop::owner_authority::owner_authority(&crate::settings::config_dir()).holds_authority_here()
}

/// The final line of a pairing that made the peer one of your devices: on the
/// owner side (we certified it) or on the device that was certified. Pure.
pub(crate) fn enrolled_final_line(peer: &crate::device_names::DeviceAddr, this_device_joined: bool) -> String {
    let p = ui::paint(ui::Tone::Bold, &peer.shown());
    if this_device_joined {
        format!("Done. This device and {p} are your devices")
    } else {
        format!("Done. {p} is one of your devices")
    }
}

/// Whether the peer is of this device's own mesh: any one of the three ways a
/// side can know it. Both sides of a ceremony ask this, so both name the same
/// relationship (captured in tmux: one printed "your devices", the other
/// "remembered on both devices", for the same pairing). Pure.
pub(crate) fn one_relationship(grant_from_own_mesh: bool, peer_enrolled_in_my_store: bool, certificates_match: bool) -> bool {
    grant_from_own_mesh || peer_enrolled_in_my_store || certificates_match
}

/// Whether this device offers its key to the one it is pairing with. It asks
/// whether it holds the owner key when it would send the offer, not only at the
/// start: a device that holds it by then is the owner's own and never offers.
pub(crate) fn may_offer_key(certless_at_start: bool, holds_authority_now: bool) -> bool {
    certless_at_start && !holds_authority_now
}

/// Where a certificate grant goes on arrival.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GrantAt {
    /// Verified and stored, as for any device joining.
    Store,
    /// This device holds owner authority in the very mesh the grant is from:
    /// there is nothing to store, only to acknowledge.
    OwnMesh,
}

/// Pure. `store_root` is the mesh root this device holds the access store of.
pub(crate) fn grant_at(holds_authority: bool, store_root: Option<[u8; 32]>, grant: &Value) -> GrantAt {
    let from = grant["root"].as_str().and_then(|h| hex::decode(h).ok()).and_then(|b| <[u8; 32]>::try_from(b).ok());
    match (holds_authority, store_root, from) {
        (true, Some(mine), Some(theirs)) if mine == theirs => GrantAt::OwnMesh,
        _ => GrantAt::Store,
    }
}

/// The sentence that ends a ceremony that made the peer one of your devices, or
/// none: the owner's `done: X is one of your devices` line (the device stored
/// the certificate) already said it, and saying it twice is two sentences for
/// one outcome. Pure.
pub(crate) fn ending_done_line(peer: &crate::device_names::DeviceAddr, this_device_joined: bool, owner_already_said_done: bool) -> Option<String> {
    (!owner_already_said_done || this_device_joined).then(|| enrolled_final_line(peer, this_device_joined))
}

/// Ask at the owner device whether to add the peer: its name and full key, then
/// `Add it? [y/N]`. Enter alone, Esc and Ctrl-C mean No.
fn ask_is_own_device(name: &str, key: &[u8; 32]) -> bool {
    ui::say("");
    for (i, line) in own_device_question(name, key).iter().enumerate() {
        ui::say(&if i == 0 { format!("  {}", ui::paint(ui::Tone::Bold, line)) } else { format!("  {}", ui::paint(ui::Tone::Dim, line)) });
    }
    crate::owner_proof::confirm_yes_no("  Add it? [y/N]: ", false).unwrap_or(false)
}

pub(crate) fn invitation_not_a_code_msg() -> String {
    "that is an invitation, not a pairing code.\n  \
     Run `tunlion join` and paste it at the prompt; it is cleared from the terminal after reading.\n  \
     If you saved it to a file: `tunlion join --invite-file <path>`.\n  \
     Invitation material is deliberately never read from the command line, where it would land in `ps` output and shell history."
        .to_string()
}

/// `--expires` for the spoken-code path, parsed and bounded exactly like the
/// invitation path (`add --out`). Every pairing by code records an
/// introduction that ends (the `Pair` and the grants made under it), so the
/// value always bounds something: that introduction, and for an enrolment
/// also the certificate.
pub(crate) fn code_pair_ttl(expires: Option<&str>) -> Result<Option<u64>> {
    let Some(raw) = expires else {
        return Ok(None);
    };
    let ttl = crate::file_io::parse_mint_ttl(raw)?;
    if ttl == 0 || ttl > 30 * 24 * 3600 {
        bail!("invitations must expire between 1 second and 30 days");
    }
    Ok(Some(ttl))
}

/// What `tunlion grant <device> <capability>` does about a device's enrolment
/// ceiling. Only a DELEGATED device has one (`principal_ceiling_for` is None
/// for every other record), and for it a grant can neither widen the ceiling
/// nor add what it already holds. `grant` decides with this, and the pairing
/// hint below asks the same question, so the hint cannot name a command that
/// `grant` would then refuse.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum GrantVsCeiling {
    /// No ceiling binds this device: proceed.
    Proceed,
    /// The ceiling already holds it; a bare grant would add nothing.
    AlreadyCovered,
    /// Outside the ceiling (or resource-scoped under one): only a new
    /// invitation carrying it can add it.
    OutsideCeiling,
}

pub(crate) fn grant_vs_ceiling(
    ceiling: Option<&[String]>,
    capability: &str,
    resource_scoped: bool,
) -> GrantVsCeiling {
    match ceiling {
        None => GrantVsCeiling::Proceed,
        Some(c) if !resource_scoped && filament_peerloop::recv::store::ceiling_covers(Some(c), capability) => {
            GrantVsCeiling::AlreadyCovered
        }
        Some(_) => GrantVsCeiling::OutsideCeiling,
    }
}

/// The one line printed after enrolling a device without shell: how to give it
/// one, as a command that parses AND that `grant` accepts for this device.
/// `caps` is what the enrolment recorded; `ceiling` is what binds it
/// (`principal_ceiling_for`): None for an owner's own device, which takes a
/// plain `grant` (a first-time-user test was told to re-add a device that
/// `tunlion grant p5-b shell` served at once). Only a delegated device whose
/// ceiling excludes shell is sent to a new invitation.
pub(crate) fn shell_not_granted_hint(
    name: &str,
    caps: &[String],
    ceiling: Option<&[String]>,
) -> Option<String> {
    if caps.iter().any(|c| c == "shell") {
        return None;
    }
    match grant_vs_ceiling(ceiling, "shell", false) {
        GrantVsCeiling::AlreadyCovered => None,
        GrantVsCeiling::Proceed => Some(format!(
            "shell was not granted to {}; to grant it later, run here: {}",
            crate::refusal::word(name),
            crate::refusal::owner_grant_shell_here(name)
        )),
        GrantVsCeiling::OutsideCeiling => {
            let mut allow: Vec<String> = ceiling.unwrap_or(caps).to_vec();
            allow.push("shell".to_string());
            let allow = allow.join(",");
            Some(format!(
                "shell was not granted, and a grant cannot widen this device's ceiling; to allow a terminal later, re-add it with shell:  tunlion add --for {} --allow {allow}",
                crate::refusal::word(name)
            ))
        }
    }
}

/// `internal` means: issue the peer an owner-signed certificate and admit it to
/// this mesh. `posture` is the ceiling to grant it, empty meaning the
/// same-person default. Both are decided by the operator at the moment of
/// adding, because that is when they know what the machine is for.
/// The one store gate: a host that owns a PairCode may not store without the
/// token its signaling ceremony acquired. A joiner with no local code has
/// nothing to consume and is allowed.
fn signal_store_has_token(code: Option<&PairCode>, token: Option<u64>) -> bool {
    code.is_none() || token.is_some()
}

/// The outcome of trying to acquire the signaling carrier's token. These are
/// exactly the three states the event loop needs: keep going, retry later, and
/// stop because a carrier already consumed the code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SignalingClaimStart {
    Started,
    Waiting,
    Blocked,
}

/// Release the signaling claim (if any) this command still owns after its
/// event loop. `fail` checks the current token under the same lock as
/// `confirm`, so an abandoned claim is released while a consumed winner and a
/// newer carrier's token are untouched. The existing bounded backoff applies.
pub(crate) fn release_owned_signaling_claim(
    code: Option<&PairCode>,
    token: Option<u64>,
    now: Instant,
) {
    if let (Some(code), Some(token)) = (code, token) {
        code.fail(token, now);
    }
}

/// Take a signaling token through the code's single CAS. Used by the PairUsed
/// handler and by the first PAKE frame, so a missing or delayed PairUsed is a
/// retry, never an implicit token.
pub(crate) fn start_signaling_claim(
    code: &PairCode,
    token: &mut Option<u64>,
    now: Instant,
) -> SignalingClaimStart {
    match code.begin(PairCarrier::Signaling, now) {
        Begin::Started(t) => {
            *token = Some(t);
            SignalingClaimStart::Started
        }
        Begin::Busy => SignalingClaimStart::Waiting,
        Begin::Closed => SignalingClaimStart::Blocked,
    }
}

/// Run the one store only after this carrier's claim is still current. A host
/// that owns a code with no token stores nothing; a stale or already-consumed
/// token stores nothing; only the winning token reaches `store`.
pub(crate) fn store_after_signaling_claim<T>(
    code: Option<&PairCode>,
    token: Option<u64>,
    now: Instant,
    store: impl FnOnce() -> Result<T>,
) -> Result<T> {
    if !signal_store_has_token(code, token) {
        bail!("pairing store without a signaling claim token");
    }
    if let Some(code) = code {
        let token = token.expect("checked token presence");
        if !code.confirm(token, now) {
            bail!("this code was already used by a nearby device");
        }
    }
    store()
}

pub(crate) async fn pair_cmd(
    server: &str,
    mut code: Option<String>,
    name: Option<String>,
    mut word: Option<String>,
    relay: bool,
    internal: bool,
    posture: Vec<String>,
    // `--expires`, already parsed and bounded (`code_enrolment_ttl`): the
    // lifetime of the certificate an `internal` pairing issues. None keeps the
    // default certificate lifetime.
    enrol_ttl: Option<u64>,
    // `add <name>` on a terminal: the person has said who, and nothing else is
    // worth asking before the code is on screen. Skips the guided "choose words"
    // entry (Enter there only ever meant "generate them") and puts the file
    // alternative on the code screen instead, where it is relevant.
    quick: bool,
    // `--nearby`: use the LAN carrier only, with no signaling attempt.
    nearby: bool,
    // `add --for device --expect-key`: device keys the operator expects, for a run
    // with no person to ask (the Enrol is queued, never signed).
    expect_keys: Vec<[u8; 32]>,
) -> Result<()> {
    ENROL_QUEUED.store(false, std::sync::atomic::Ordering::Relaxed);
    pair_with_purpose(server, code, name, word, relay, internal, posture, enrol_ttl, quick, None, nearby, expect_keys).await?;
    if ENROL_QUEUED.load(std::sync::atomic::Ordering::Relaxed) {
        return Err(crate::owner_sign::queued_exit());
    }
    Ok(())
}

pub(crate) async fn temporary_cmd(
    server: &str,
    mut spec: filament_peerloop::access::AccessSpec,
    lifetime: filament_peerloop::access::Lifetime,
    relay: bool,
) -> Result<()> {
    spec.validate()?;
    crate::access_ui::settle_shell_account(&mut spec)?;
    pair_with_purpose(server, None, None, None, relay, false, Vec::new(), None, true, Some((spec, lifetime)), false, Vec::new()).await
}

/// Thin caller: a plain signaling code claim (`join <words-number>`) runs
/// the one core redeem ceremony (`Core::redeem_join_code_over`) and renders
/// its statuses with this CLI's pairing lines. Gated behind
/// `TUNLION_CORE_REDEEM=1` until `temporary_session` moves into `tunlion-core`
/// (a temporary access code is indistinguishable from a pairing code until
/// the inviter's `pake-msg` arrives with a temporary binding).
#[allow(dead_code)]
async fn claim_via_core(code: &str, server: &str, relay: bool, petname: Option<String>) -> Result<()> {
    let core = std::sync::Arc::new(
        tunlion_core::Core::open(crate::settings::config_dir())
            .map_err(|e| anyhow::anyhow!("{e}"))?,
    );
    let id = core
        .redeem_join_code_over(
            code,
            None,
            Some(server.to_string()),
            Some(crate::display_name()),
            Some(relay),
            petname,
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let poll_core = core.clone();
    let poll_id = id.clone();
    let poll = tokio::task::spawn_blocking(move || -> Result<tunlion_core::RedeemStatus, tunlion_core::CoreError> {
        let mut claimed_shown = false;
        loop {
            let status = poll_core.wait_redeem(&poll_id, 1)?;
            for line in poll_core.drain_redeem_debug(&poll_id) {
                ui::debug(&line);
            }
            match status.state {
                tunlion_core::RedeemState::Connecting
                | tunlion_core::RedeemState::Proving
                | tunlion_core::RedeemState::Committed
                | tunlion_core::RedeemState::Failed
                | tunlion_core::RedeemState::Ended => {}
            }
            if status.state == tunlion_core::RedeemState::Proving && !claimed_shown {
                claimed_shown = true;
                ui::say(&step_line("Code claimed"));
            }
            match status.state {
                tunlion_core::RedeemState::Committed
                | tunlion_core::RedeemState::Failed
                | tunlion_core::RedeemState::Ended => return Ok(status),
                _ => continue,
            }
        }
    });
    let status = tokio::select! {
        joined = poll => {
            joined
                .map_err(|e| anyhow::anyhow!("{e}"))?
                .map_err(|e| anyhow::anyhow!("{e}"))?
        }
        _ = tokio::signal::ctrl_c() => {
            let _ = core.end_redeem(&id);
            crate::exit_codes::interrupted_exit(crate::exit_codes::INTERRUPTED)
        }
    };
    match status.state {
        tunlion_core::RedeemState::Committed => {
            let result = status
                .result
                .ok_or_else(|| anyhow::anyhow!("the pairing finished without a result"))?;
            ui::say(&step_line("Verified end to end"));
            let n = &result.name;
            if !result.owner_name.is_empty() {
                ui::say(&step_line(&certified_by_line(&result.owner_name)));
                ui::say(&step_line(&enrolled_final_line(&crate::device_names::DeviceAddr::new(n.as_str()), true)));
                ui::say(&ui::paint(
                    ui::Tone::Dim,
                    &format!("  next: tunlion send <file> --to {} \u{b7} tunlion devices", crate::refusal::word(n)),
                ));
            } else {
                ui::say(&format!(
                    "  {} {} connected \u{b7} remembered on both devices",
                    ui::paint(ui::Tone::Ok, ui::glyph_ok()),
                    ui::paint(ui::Tone::Bold, n),
                ));
                ui::say(&ui::paint(
                    ui::Tone::Dim,
                    &format!("  saved as '{n}' \u{b7} rename any time: {}", rename_hint(n)),
                ));
                ui::say(&ui::paint(
                    ui::Tone::Dim,
                    &format!("  next: tunlion send <file> --to {}", crate::refusal::word(n)),
                ));
            }
            Ok(())
        }
        tunlion_core::RedeemState::Failed => bail!(
            "{}",
            status
                .failure
                .unwrap_or_else(|| "Joining with the code did not finish. Nothing was joined.".into())
        ),
        _ => {
            crate::exit_codes::interrupted_exit(crate::exit_codes::INTERRUPTED)
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn pair_with_purpose(
    server: &str,
    mut code: Option<String>,
    name: Option<String>,
    mut word: Option<String>,
    relay: bool,
    internal: bool,
    posture: Vec<String>,
    enrol_ttl: Option<u64>,
    quick: bool,
    temporary_spec: Option<(filament_peerloop::access::AccessSpec, filament_peerloop::access::Lifetime)>,
    nearby: bool,
    expect_keys: Vec<[u8; 32]>,
) -> Result<()> {
    // What a pairing allows is what it grants: a value that names no grant is
    // refused before a code is shown, never dropped after saying it was given.
    for cap in &posture {
        if filament_peerloop::access_gate::verb_of_request(cap).is_none() {
            crate::bail_usage!(
                "unknown --allow value '{cap}': a pairing can allow transfer (files), mount (folders) or shell"
            );
        }
    }
    // Follow-up: CLI `join <words-number>` stays on `pair_with_purpose` until
    // `temporary_session` moves into `tunlion-core`, because a temporary access
    // code is indistinguishable from a pairing code until the inviter's first
    // `pake-msg` arrives with a temporary binding. Android + `Core::redeem_join_code`
    // stay on the core path; `TUNLION_CORE_REDEEM=1` exercises the CLI thin caller.
    let plain_claim = match &code {
        Some(c)
            if std::env::var_os("TUNLION_CORE_REDEEM").is_some()
                && !internal
                && temporary_spec.is_none()
                && !nearby
                && word.is_none()
                && !quick
                && !FOR_PERSON.load(std::sync::atomic::Ordering::Relaxed)
                && std::env::var_os("TUNLION_TEST_PAIR_STALL").is_none() =>
        {
            let normalized = crate::pake::norm_code(c);
            let (np, pw) = crate::pake::split_code(&normalized);
            !pw.is_empty()
                && (3..=5).contains(&np.len())
                && np.bytes().all(|b| b.is_ascii_digit())
        }
        _ => false,
    };
    if plain_claim {
        return claim_via_core(code.as_deref().unwrap(), server, relay, name).await;
    }
    // `add --for KIND --via code --json`: a program is there to read the code
    // (its event line) and show it to the person, so it is not refused for
    // want of a terminal. Temporary access and a plain pair still are.
    let for_program = crate::exit_codes::json_mode() && FOR_PROGRAM.load(std::sync::atomic::Ordering::Relaxed) && temporary_spec.is_none();
    if code.is_none() && word.is_none() && !interactive_allowed() && !for_program {
        let (message, exit_code) = fleet_ui::pair_ui::err_pair_interactive();
        eprintln!("{message}");
        return Err(crate::exit_codes::exit_with(exit_code));
    }
    // INTERACTIVE GATE (scripts safe by default, see `interactive_allowed`).
    //   * `pair` with no code AND no --word -> guided CREATE entry. Empty submit
    //     falls back to today's auto-mint; typed words become the chosen password.
    //   * `pair <malformed>` (a positional that isn't a valid claim shape) ->
    //     banner, then guided CLAIM entry PRE-FILLED with the normalized input.
    // When the gate is closed we keep EXACTLY today's behavior below.
    //
    // If the guided CREATE entry runs, it mints the nameplate ONCE here and shows
    // it in the preview; we carry it forward so the code we actually create uses
    // the SAME number the user saw (no shown-one-number, got-another mismatch).
    let mut preview_nameplate: Option<String> = None;
    if word.is_none() && interactive_allowed() {
        let malformed = code.as_deref().filter(|c| {
            // A "valid claim shape" is words + a trailing dash-group; anything that
            // split_code can't peel into (nameplate, non-empty words) is malformed.
            let normalized = crate::pake::norm_code(c);
            let (np, pw) = crate::pake::split_code(&normalized);
            pw.is_empty() || np.is_empty()
        });
        match (&code, malformed) {
            // `add <name>`: generated words, no entry. --word still chooses them.
            (None, _) if quick => {}
            // No code at all -> CREATE entry.
            (None, _) => {
                let auto_np = crate::pake::words::mint_pair_nameplate();
                match codeentry::run(
                    "  add / choose words  ",
                    codeentry::Mode::Create,
                    "",
                    &auto_np,
                )? {
                    codeentry::Outcome::Submitted(words) => {
                        word = Some(words);
                        // Reuse the SAME nameplate we just previewed, so the code
                        // we mint matches the number the user saw.
                        preview_nameplate = Some(auto_np);
                    }
                    // They typed a code they were GIVEN. Accept it, exactly as
                    // `join <code>` does, instead of minting a second code from
                    // its words that nobody on the other side is waiting on.
                    codeentry::Outcome::Claim(given) => {
                        ui::say(&ui::paint(
                            ui::Tone::Dim,
                            &format!("  accepting the code you were given:  tunlion join {given}"),
                        ));
                        code = Some(given);
                    }
                    // Empty submit -> fall through to auto-mint, but still keep the
                    // previewed nameplate so an empty (auto-words) create reuses it.
                    codeentry::Outcome::Empty => preview_nameplate = Some(auto_np),
                    codeentry::Outcome::Cancelled => return Err(cancelled()),
                    codeentry::Outcome::Interrupted => {
                        crate::exit_codes::interrupted_exit(crate::exit_codes::INTERRUPTED)
                    }
                }
            }
            // Malformed positional -> banner + prefilled CLAIM entry.
            (Some(raw), Some(_)) => {
                malformed_entry_banner(raw);
                let prefill = crate::pake::norm_code(raw);
                match codeentry::run("  add / code  ", codeentry::Mode::Claim, &prefill, "")? {
                    codeentry::Outcome::Submitted(c) | codeentry::Outcome::Claim(c) => code = Some(c),
                    // Empty submit on a claim-fix means "give up on this code".
                    codeentry::Outcome::Empty => return Err(cancelled()),
                    codeentry::Outcome::Cancelled => return Err(cancelled()),
                    codeentry::Outcome::Interrupted => {
                        crate::exit_codes::interrupted_exit(crate::exit_codes::INTERRUPTED)
                    }
                }
            }
            // A well-formed positional -> no prompt, proceed as today.
            (Some(_), None) => {}
        }
    }
    // STEERING: --word lets the creator choose the SPAKE2 password. The positional
    // `code` arg still means "claim", so --word + a code is contradictory.
    if word.is_some() && code.is_some() {
        bail!(
            "--word chooses your OWN pairing words (creator); it can't be combined with a code to claim. Drop one."
        );
    }
    // A custom phrase must clear the password gate (Decision #3) BEFORE we touch
    // the network. Normalize with the SHARED norm_code so the echoed/created code
    // is exactly what SPAKE2 will hash, then validate against the blocklist.
    let custom_words: Option<String> = match &word {
        Some(w) => {
            let (words, _np) = crate::pake::split_chosen_code(&crate::pake::norm_code(w));
            if let Err(why) = crate::pake::words::validate_chosen_password(&words, &display_name())
            {
                bail!("'{w}' is too weak: {why}");
            }
            Some(words)
        }
        None => None,
    };
    // Debug lines (ICE, link adoption, source locations) are not part of a
    // pairing's output; when a SAVED setting turned them on, say so once.
    if let Some(note) = ui::saved_debug_note() {
        ui::say(&note);
    }
    if internal {
        if code.is_none() {
            let requested = if posture.is_empty() { default_device_ceiling() } else { posture.clone() };
            crate::enrollment_review::show(identity::enrollment::Relationship::OwnDevice, &requested);
        }
        match filament_peerloop::owner_authority::owner_authority(&crate::settings::config_dir()) {
            filament_peerloop::owner_authority::OwnerAuthority::Bootstrap => {
                let _ = crate::identity_flow::ensure_owner_device_signer(
                    FOR_PROGRAM.load(std::sync::atomic::Ordering::Relaxed),
                )?;
            }
            filament_peerloop::owner_authority::OwnerAuthority::OwnerDevice
            | filament_peerloop::owner_authority::OwnerAuthority::PasskeyHere => {}
            ref auth => {
                crate::dispatch::own_device_choice_for_authority(auth)
                    .map_err(|msg| anyhow::anyhow!(msg))?;
            }
        }
    }
    let my_uid = mk_uid("p");
    let transport_context = crate::transport_context::for_root(&crate::settings::config_dir())?;
    // The home screen may already have opened this connection while the
    // person was choosing (preconnect.rs); otherwise connect now, as always.
    // `--nearby` never touches the server. A plain code also falls back to the
    // LAN carrier when signaling is unreachable; owner enrolment and temporary
    // access stay server-only because this carrier issues neither.
    let plain_pair = !internal && temporary_spec.is_none() && !FOR_PERSON.load(std::sync::atomic::Ordering::Relaxed);
    if nearby {
        if internal || temporary_spec.is_some() || FOR_PERSON.load(std::sync::atomic::Ordering::Relaxed) {
            bail!("--nearby carries a plain pairing only; this operation needs the server");
        }
        return match &code {
            Some(c) => crate::lan_pair::join_standalone(c, name, true).await,
            None => {
                let words = custom_words.clone().unwrap_or_else(crate::pake::words::mint_words);
                let np = preview_nameplate.clone().unwrap_or_else(crate::pake::words::mint_pair_nameplate);
                crate::lan_pair::host_standalone(words, np).await
            }
        };
    }
    let (sio, tx, mut rx) = match crate::preconnect::take(server).await {
        Some(warm) => warm,
        None => {
            let (tx, rx) = mpsc::unbounded_channel::<Ev>();
            match net::connect_signaling(&transport_context, server, tx.clone()).await {
                Ok(sio) => (sio, tx, rx),
                Err(e) if !internal && temporary_spec.is_none() && !FOR_PERSON.load(std::sync::atomic::Ordering::Relaxed) => {
                    ui::say(&ui::paint(ui::Tone::Dim, &format!("  server unreachable ({e:#}); trying the local network")));
                    return match &code {
                        Some(c) => crate::lan_pair::join_standalone(c, name, false).await,
                        None => {
                            let words = custom_words.clone().unwrap_or_else(crate::pake::words::mint_words);
                            let np = preview_nameplate.clone().unwrap_or_else(crate::pake::words::mint_pair_nameplate);
                            crate::lan_pair::host_standalone(words, np).await
                        }
                    };
                }
                Err(e) => return Err(e),
            }
        }
    };
    // Meta must exist for pairing; an unguessable solo room keeps strangers
    // out (the daemon's trick), the pair-claim moves people, not the room.
    let solo = format!("pairc-{}", fresh_secret());
    // C30: the session repairs the solo-room membership/lease if the join dies.
    //
    // Only the CREATOR desires its solo room. A claimer leaves it the moment
    // `pair-matched` arrives, and its first tick runs right after `pair-claim`
    // goes out, so desiring the solo room here put a `sync` naming it on the
    // wire behind the claim. When the server handled that sync after the
    // claimer's `join` of the creator's room, it moved the claimer back out:
    // the creator saw the claimer leave and drop its link, and every SPAKE2
    // message in that window came back `signal-refused`. Windows CI hit that
    // ordering on most runs. The claimer's desire is set when `pair-matched`
    // names the room, as the code-claim receive path already does.
    let mut sess = session::Session::new(&display_name(), &my_uid);
    if code.is_none() {
        sess.room = Some(solo.clone());
    }
    sess.emit(
        &sio,
        "join",
        json!({ "room": solo, "label": display_name(), "uid": my_uid }),
    )
    .await;
    // A code that looks like a one-time TRANSFER code (word-word-NNN, 2-3 digit
    // trailing) typed into `pair`, which runs the PAKE pairing ceremony,
    // redirect clearly before the handshake stalls against a peer that isn't
    // pairing. ADVISORY only (by trailing-number width); PAKE still authenticates.
    if let Some(c) = &code {
        if regex_lite_code(c) && !looks_like_pake_code(c) {
            bail!(
                "'{c}' looks like a one-time TRANSFER code (from `tunlion send --code`), not a pairing code.\n  \
                 To receive that transfer: run `tunlion receive {c}`\n  \
                 An add code ends in a 4-digit number, e.g. `brave-otter-3141`."
            );
        }
    }
    let creator = code.is_none();
    // L1-a: the spoken code is split CLIENT-SIDE into (nameplate, password). The
    // password (words) NEVER leaves this process; only the nameplate is sent.
    let mut my_words; // the password (creator mints; claimer types)
    let mut my_nameplate;
    match &code {
        Some(c) => {
            // An INVITATION is not a pairing code, and pasting one here is the
            // obvious mistake: `add --for` prints the token on screen beside a
            // QR, so the natural next move is to paste it into the verb that
            // just produced it. Without this the token is sent as a nameplate,
            // the server rejects it, and the user is told "codes burn after one
            // use" about a token that was never claimed, with a remedy
            // (`re-run tunlion add`) that mints a code and cannot help.
            // PROTOCOL LITERAL: frozen, do not rename (shared constant).
            if c.starts_with(crate::file_io::INVITE_PREFIX) {
                bail!("{}", invitation_not_a_code_msg());
            }
            // Claimer: normalize the typed code, split, send ONLY the nameplate.
            let normalized = crate::pake::norm_code(c);
            let (np, pw) = crate::pake::split_code(&normalized);
            if pw.is_empty() || np.is_empty() {
                bail!(
                    "that code doesn't look right, expected something like brave-otter-ruby-3141"
                );
            }
            my_words = pw;
            my_nameplate = np.clone();
            ui::say(&format!("  Joining with code {}", ui::paint(ui::Tone::Brand, &crate::pake::norm_code(c))));
            // What the owner compares on its screen before it adds this device.
            if let Ok(me) = crate::overlay::overlay_pubkey_bytes() {
                ui::say(&ui::paint(ui::Tone::Dim, &format!("  this device: {}  {}  ({})", display_name(), crate::pending_view::fingerprint_long(&me), hex::encode(me))));
            }
            // Each step below is one line, ending in one line that says what
            // this device became.
            sio.emit("pair-claim", json!({ "nameplate": np, "v": 2 }))
                .await
                .ok();
        }
        None => {
            // Creator: use the user's chosen words (--word) or mint them; the
            // nameplate is ALWAYS machine-minted. Ask the server to allocate ONLY
            // the nameplate. The full code is displayed from our own words when
            // pair-ok arrives (the server never echoes any words).
            my_words = custom_words
                .clone()
                .unwrap_or_else(crate::pake::words::mint_words);
            // Reuse the nameplate the guided entry already previewed (if any), so
            // the created code matches what the user saw; otherwise mint fresh.
            my_nameplate = preview_nameplate
                .clone()
                .unwrap_or_else(crate::pake::words::mint_pair_nameplate);
            // STEERING: echo the normalized code we're about to create so the
            // creator sees EXACTLY what their peer must type (== what SPAKE2 hashes).
            if custom_words.is_some() {
                ui::say(&format!(
                    "  using your words: {}",
                    ui::paint(ui::Tone::Brand, &format!("{my_words}-{my_nameplate}"))
                ));
            }
            sio.emit("pair-create", json!({ "nameplate": my_nameplate, "v": 2 }))
                .await
                .ok();
        }
    }

    let mut conn = Conn::for_command(
        transport_context,
        server,
        sio.clone(),
        tx.clone(),
        my_uid.clone(),
        relay,                    // relay_only
        None,                     // to_filter
        false,                    // warm_standby default (pair is one-shot)
        direct::direct_enabled(), // direct_ok: env gate only (no L2 acceptor here)
        crate::host_impl::cli_log(),
        crate::host_impl::cli_host(),
    );
    {
        let tx = tx.clone();
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            // Bounded force-exit guarantee: the Interrupted bail unwinds and drops
            // the peers, and a webrtc/quinn drop can itself deadlock. Arm a
            // watchdog so Ctrl-C always exits promptly regardless.
            shutdown::arm_force_exit(130, shutdown::grace());
            let _ = tx.send(Ev::Interrupted);
        });
    }

    let mut petname = name; // resolved --name, prompt answer, or peer's display name
    let mut prompted = false;
    // True when the petname came from the peer's own name rather than --name, so
    // the success line can say how to change it.
    let mut named_by_default = false;
    let mut peer: Option<(String, String)> = None; // (pid, display name)

    // ---- L1-a PAKE state (shared ceremony) ----------------------------------
    // The agreed pinned secret (HKDF(K)); set ONLY after key confirmation passes.
    // `pair` PERSISTS it (a known device); the transfer path runs the SAME
    // ceremony but DISCARDS it. The ceremony state machine lives in
    // `pake_ceremony::Ceremony` and is driven identically by both flows.
    let mut agreed_secret: Option<String> = None;
    // Peer identity cert received via identity-expose inside the authed PAKE channel.
    // The flow exposes EXACTLY ONE device + its cert; privacy test asserts on actual wire payload.
    let mut peer_identity_cert: Option<identity::DeviceCert> = None;
    // A certless device offers its device key once, so an owner running
    // `add --internal` has something to certify.
    let mut sent_enrol_offer = false;
    // The certificate this side ISSUED to a certless peer, held until the
    // ceremony completes so it can be stored together with the pair secret.
    let mut issued_cert: Option<(identity::DeviceCert, Vec<String>)> = None;
    let mut issued_mesh_enrol: Option<([u8; 32], Vec<String>)> = None;
    let mut mesh_enrol_task: Option<tokio::task::JoinHandle<(String, [u8; 32], Vec<String>, bool, anyhow::Result<Value>)>> = None;
    // The grant that certified THIS device, kept for the line printed once
    // the pairing is done (own_device::joined_as_own_device).
    let mut joined_grant: Option<Value> = None;
    // Set once the owner's answer has been handled. A device that OFFERED its key
    // must not finish the ceremony before the answer lands: the owner sends the
    // grant only after seeing the offer, so completing on the pairing result alone
    // exits first and the certificate is never stored. That is exactly what left
    // `add --internal` reporting success on the owner side while the device stayed
    // EXTERNAL.
    let mut enrol_settled = false;
    let _progress = ui::ProgressScope;
    // Set when the owner's enrol-grant was persisted: this device JOINED the
    // owner's mesh, so the peer is not someone else's device after all.
    let mut joined_mesh = false;
    let mut enrol_deadline: Option<Instant> = None;
    // OWNER SIDE of "Is <device> one of your devices?": the question in flight
    // (off the event loop), and the offer it is about (peer sid, device key).
    let mut own_prompt: Option<tokio::task::JoinHandle<bool>> = None;
    let mut pending_offer: Option<(String, [u8; 32], Option<String>)> = None;
    // After a "yes": the device must say it stored the certificate before our
    // record says it is ours.
    let mut ack_deadline: Option<Instant> = None;
    // The device the owner just said yes to, until it stores its certificate.
    let mut enrolling_name: Option<String> = None;
    let mut owner_said_done = false;
    // The peer is an owner device of the very mesh this one holds (its grant was from it).
    let mut same_mesh_peer = false;
    // OFFER SIDE: the owner said a person is deciding.
    let mut got_hold = false;
    // Peers whose transport hint explicitly named `client: browser`, kept per
    // sid so a bystander in the room cannot label the PAKE partner. Advisory
    // only: the outcome below trusts it only for the exact ceremony partner,
    // and never against a certificate or a key offer.
    let mut browser_peers: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    // A browser partner proves its device key on this link (`0x03`): the
    // challenge we sent it, and why its proof was refused, if it was.
    let mut browser_key = BrowserKeyChallenge::default();
    // OFFER SIDE: this device does not hold the owner key, so it offers its
    // key (and re-sends it until answered) and waits, bounded, for the answer.
    // A device that holds the owner key is one of the owner's devices by its
    // own signed Enrol, certificate or not: it never offers itself to the
    // device it is adding (a fresh joiner would be asked whether the owner is
    // one of ITS devices, and the owner would wait on that answer).
    let certless_at_start = !existing_owner_authority_here();
    let mut offer_resend_at: Option<Instant> = None;
    let mut enrol_declined = false;
    // OWNER SIDE: the operator asked for one of its devices, so a certless
    // peer's offer is waited for, and its absence is reported, never silent.
    let mut offer_seen = false;
    let mut offer_wait_until: Option<Instant> = None;
    // Our answer to the offer, re-sent verbatim when the offer is re-sent.
    let mut offer_answer: Option<Value> = None;
    // The offer arrived but did not open or prove its key: said plainly.
    let mut offer_failed_proof = false;
    let mut unconfirmed_grant = false;
    let mut device_refused: Option<String> = None;
    // OFFER SIDE: a certificate arrived but did not verify for this device.
    let mut grant_refused: Option<String> = None;
    // "Verified end to end" is printed once, when key confirmation passes.
    let mut verified_shown = false;
    // Delivery of our identity-expose and receipt of the peer's (see
    // `filament_peerloop::expose`), and our acknowledgement of the peer's,
    // built once so every copy is the same bytes.
    let mut expose_x = filament_peerloop::expose::ExposeExchange::new();
    let mut expose_ack: Option<Value> = None;
    let mut identity_exchange_window: Option<std::time::Instant> = None;
    // Peer signaling sid we run the PAKE with (set when the link is adopted).
    let mut pake_peer: Option<String> = None;
    let caps = pair_v2_caps();
    // Start our SPAKE2 ceremony immediately: identity = nameplate, password =
    // words. Both sides MUST pass identical password AND nameplate (spec §3.1).
    // Fixed convention for plain pair: Device-scoped (device-to-device). Scope byte is derived from the authenticated introduction token, not a local guess. Both sides must pass same scope or confirmation fails.
    let scope = crate::identity::IntroScope::Device.to_byte();
    let mut temporary = temporary_spec.map(|(spec, lifetime)| crate::temporary_session::Session::host(spec, lifetime)).transpose()?;
    let mut cer = match temporary.as_ref() {
        Some(session) => session.ceremony(&my_words, &my_nameplate),
        None => Ceremony::new(&my_words, &my_nameplate, caps.clone(), scope),
    };
    // Say in our PAKE payloads whether we will send a certificate, so a peer
    // that acknowledges identity-expose knows to wait for it.
    let exposes_at_start = temporary.is_none() && expose_cert().is_some();
    cer.set_exposes(exposes_at_start);
    if exposes_at_start {
        expose_x.promise();
    }
    // A joining client waits for the host's first element so the authenticated
    // purpose can choose temporary access without ever entering permanent pairing.
    let mut host_element_received = creator;
    let deadline = Instant::now() + Duration::from_secs(filament_peerloop::recv::store::PAIR_CEREMONY_SECS); // code TTL
    // The pairing peer left before the ceremony finished. Give a short grace
    // for a transient reconnect, then FAIL FAST, don't orphan in the room
    // for the full 10-min TTL (the D3/D5 divergence the monitor kept
    // catching: creator's connect failed, it quit, claimer sat silent).
    // Once the code is CLAIMED, the ceremony must finish in seconds. Bound it:
    // if it hasn't completed within this budget, the peer disconnected or could
    // never connect, fail fast instead of orphaning in the room for the full
    // 600s TTL (the D3/D5 divergence the monitor kept catching). 60s is generous
    // (covers a slow cross-NAT WebRTC with its 3×15s establishment retries);
    // TUNLION_PAIR_GRACE_SECS shortens it for gate 17b.
    let ceremony_budget = Duration::from_secs(
        std::env::var("TUNLION_PAIR_GRACE_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(60),
    );
    let mut ceremony_deadline: Option<Instant> = None;
    // Gate 17b hook: connect but never complete, so the ceremony budget fires
    // deterministically (same-machine pairs otherwise finish in ~1s).
    let stall = test_hooks::pair_stall();
    // The LAN carrier shares this code's one-winner state with signaling.
    let mut pair_code: Option<PairCode> = None;
    let mut lan_host: Option<crate::lan_pair::HostHandle> = None;
    let mut signaling_token: Option<u64> = None;
    let mut signaling_blocked = false;

    let result = async {
    loop {
        conn.pump_builds();
        // A LAN ceremony that confirmed hands its outcome here, where the one
        // store call and the one code decision live.
        let lan_event = lan_host.as_mut().and_then(|h| h.events.try_recv().ok());
        if let Some(ev) = lan_event {
            match ev {
                crate::lan_pair::HostEvent::Outcome(out) => {
                    let won = pair_code.as_ref().is_some_and(|c| c.confirm(out.token, Instant::now()));
                    if won {
                        let name = crate::lan_pair::persist_plain(&out)?;
                        let confirmed = if let Some(mut h) = lan_host.take() {
                            h.mark_stored();
                            let ev = tokio::time::timeout(std::time::Duration::from_secs(12), h.events.recv())
                                .await
                                .ok()
                                .flatten();
                            h.learn(&name, &out.hello);
                            h.shutdown().await;
                            matches!(ev, Some(crate::lan_pair::HostEvent::Stored(true)))
                        } else {
                            false
                        };
                        ui::say(&ui::paint(ui::Tone::Dim, if confirmed {
                            "  the other device says it saved this pairing"
                        } else {
                            "  saved here; the other device has not confirmed it saved"
                        }));
                        return Ok(());
                    }
                }
                crate::lan_pair::HostEvent::Failed { why, .. } => {
                    ui::debug(&format!("lan pairing attempt failed: {why}"));
                }
                crate::lan_pair::HostEvent::Stored(_) => {}
            }
        }

        // OFFER SIDE: offer this device's key once the key exchange is done,
        // and keep offering until the other side answers. Nothing is conferred
        // by offering: the owner device decides (see `enrol_offer_decision`).
        if temporary.is_none()
            && certless_at_start
            && agreed_secret.is_some()
            && !enrol_settled
            && offer_resend_at.is_none_or(|t| Instant::now() >= t)
            && enrol_deadline.is_none_or(|dl| Instant::now() < dl)
            && may_offer_key(certless_at_start, existing_owner_authority_here())
        {
            if let (Some(pid2), Some(k)) = (pake_peer.clone(), cer.k()) {
                let fps = match conn.link(&pid2) {
                    Some(l) => match &l.peer {
                        Some(p) => p.fingerprints().await,
                        None => None,
                    },
                    None => None,
                };
                let dpub = crate::overlay::overlay_pubkey_bytes().ok();
                if let (Some((my_fp, their_fp)), Some(dpub)) = (fps, dpub) {
                    let sign = |m: &[u8]| crate::overlay::overlay_sign_possession(m).ok();
                    if let Some(payload) = build_enrol_offer(
                        k, &my_fp, &their_fp, cer.caps_canon(), cer.scope(), dpub, &display_name(), &sign,
                    ) {
                        sio.emit("signal", json!({ "to": pid2, "data": payload })).await.ok();
                        if !sent_enrol_offer {
                            enrol_deadline.get_or_insert_with(|| Instant::now() + Duration::from_secs(15));
                        }
                        sent_enrol_offer = true;
                        offer_resend_at = Some(Instant::now() + ENROL_OFFER_RESEND);
                    }
                }
            }
        }
        // OWNER SIDE: asked for one of its devices, the key exchange is done,
        // and the peer presented no certificate: its offer is due.
        if internal && agreed_secret.is_some() && offer_wait_until.is_none() && temporary.is_none() {
            offer_wait_until = Some(Instant::now() + ENROL_OFFER_WAIT);
        }
        // The owner answered the question (owner side, see `enrol-offer`).
        if own_prompt.as_ref().is_some_and(|h| h.is_finished()) {
            let yes = own_prompt.take().expect("checked").await.unwrap_or(false);
            if let Some((to, dpub, enrol_name)) = pending_offer.take() {
                let caps = default_device_ceiling();
                match (yes, cer.k()) {
                    (true, Some(k)) if owner_authority_here() => {
                        let shown = enrol_name.clone().unwrap_or_else(|| "the device".to_string());
                        crate::render::own_device_waiting(&shown);
                        enrolling_name = Some(shown);
                        let k_vec = k.to_vec();
                        let caps_c = caps.clone();
                        mesh_enrol_task = Some(tokio::task::spawn_blocking(move || {
                            let res = seal_mesh_enrol_grant(&k_vec, dpub, enrol_ttl, true, enrol_name.as_deref(), true);
                            (to, dpub, caps_c, true, res)
                        }));
                    }
                    _ => {
                        let decline = json!({"type": "enrol-decline", "v": 1});
                        sio.emit("signal", json!({ "to": to, "data": decline.clone() })).await.ok();
                        offer_answer = Some(decline);
                        ui::say(&ui::paint(ui::Tone::Dim, &format!("  \u{b7} {}", filament_pair::pair_words::KEPT_AS_PAIRING)));
                    }
                }
            }
        }
        // Background mesh enrolment (owner-device or Touch ID) finished.
        if mesh_enrol_task.as_ref().is_some_and(|h| h.is_finished()) {
            let joined = mesh_enrol_task.take().expect("checked").await;
            match joined {
                Ok((to, dpub, caps, wait_ack, Ok(payload))) => {
                    sio.emit("signal", json!({ "to": to, "data": payload.clone() })).await.ok();
                    offer_answer = Some(payload);
                    issued_mesh_enrol = Some((dpub, caps.clone()));
                    // The record goes by the name the signed Enrol gave the
                    // device (made distinct from every other device's), never
                    // the name it calls itself: a re-joined device whose old key
                    // still holds that name would otherwise be listed, exposed
                    // and placed under the OLD key's name.
                    if let Some(signed) = crate::device_names::given_names_here().get(&dpub) {
                        petname = Some(signed.clone());
                    }
                    if wait_ack {
                        ack_deadline = Some(Instant::now() + ENROL_ACK_WAIT);
                    }
                    ui::say(&step_line(&format!(
                        "Certified with your owner key \u{b7} it may {}",
                        plain_caps(&caps)
                    )));
                }
                Ok((to, _, _, _, Err(e))) => {
                    let decline = json!({"type": "enrol-decline", "v": 1});
                    sio.emit("signal", json!({ "to": to, "data": decline })).await.ok();
                    let _ = sio.disconnect().await;
                    bail!("own-device enrolment signing failed: {e:#}");
                }
                Err(e) => {
                    let _ = sio.disconnect().await;
                    bail!("own-device enrolment signing task failed: {e}");
                }
            }
        }
        // The owner's decision stands either way (the certificate names only
        // that device's key); what is unknown is whether it was stored there,
        // and that is said rather than guessed.
        if ack_deadline.is_some_and(|dl| Instant::now() >= dl) {
            ack_deadline = None;
            unconfirmed_grant = true;
        }
        // Done when the petname is settled AND the PAKE agreed a secret (key
        // confirmation passed). The secret is HKDF(K), never transmitted, the
        // same on both sides; it drops straight into devices.json.
        if temporary.is_none() {
        if let Some(n) = petname.clone() {
            if let Some(sec) = agreed_secret.clone() {
                // The peer's certificate, and the acknowledgement of ours, are
                // waited for here. A peer that acknowledges identity-expose
                // (`expose_ack`) said whether it will send one, so the wait is
                // exact: until its certificate verified and ours was
                // acknowledged, bounded by the ceremony deadline below. A peer
                // that does not (0.9.1, the browser) gets the old short window.
                //
                // A device that holds NO certificate yet still has a device key,
                // and that key is the thing an owner must certify: the
                // certless device's key offer is sent (and re-sent) by the
                // block at the top of the loop, outside this wait.
                // A browser holds a device key and proves it on this link,
                // bound to both DTLS fingerprints the PAKE confirmation
                // covered. It is not paired until it has: access is decided by
                // that key, so a browser without one would be paired to
                // nothing.
                let browser_partner = pake_peer.as_deref().is_some_and(|p| browser_peers.contains(p));
                if browser_partner && peer_identity_cert.is_none() {
                    if let Some(why) = browser_key.refused.take() {
                        if why == BROWSER_NO_LINK {
                            bail!("the browser could not bind its device key to this connection (its connection named more than one certificate), so it was not paired. Pair again from a fresh page.");
                        }
                        if why == BROWSER_NO_KEY {
                            bail!("this browser cannot hold a device key (it needs Ed25519 in WebCrypto: Chrome or Edge 137+, Firefox 129+, Safari 17+, and site storage allowed), so it was not paired. Use a current browser and pair again.");
                        }
                        bail!("the browser's device key did not verify ({why}), so it was not paired. Reload the page and pair again.");
                    }
                    if browser_key.expired(Instant::now()) {
                        bail!("the browser did not prove a device key, so it was not paired. Reload the page and pair again.");
                    }
                    if let (Some(to), Ok(own)) = (pake_peer.as_deref(), crate::overlay::overlay_pubkey_bytes()) {
                        if let Some(challenge) = browser_key.due(Instant::now(), &own) {
                            sio.emit("signal", json!({ "to": to, "data": challenge })).await.ok();
                        }
                    }
                }
                let browser_waiting = browser_partner && peer_identity_cert.is_none();
                let legacy_window = !cer.peer_acks_expose()
                    && identity_exchange_window.map_or(false, |dl| std::time::Instant::now() < dl)
                    && peer_identity_cert.is_none();
                if browser_waiting || legacy_window || expose_x.waiting(cer.peer_acks_expose(), cer.peer_will_expose()) {
                    // Fall through to the event loop: the frames being waited
                    // for are read there.
                } else {
                    // We offered our device key and the owner has not answered yet.
                    // Wait, bounded: if no grant arrives we finish as an ordinary
                    // pair, which is the pre-existing behaviour, so waiting can only
                    // add an outcome and never remove one.
                    // NOT `continue`: that jumps to the top of the loop and skips the
                    // event processing further down, so the ceremony would spin here
                    // for the whole window without ever READING the grant it is
                    // waiting for. Measured exactly that way: the owner logged the
                    // grant, the claimer logged "no grant arrived", and no signal was
                    // processed in between. Fall through to the event loop instead and
                    // re-enter this block on the next pass.
                    // Owner side: a question on screen, or a "yes" not yet
                    // confirmed, holds completion like an unanswered offer does.
                    let owner_deciding = OwnerEnrolment {
                        question_open: own_prompt.is_some(),
                        offer_pending: pending_offer.is_some(),
                        sealing: mesh_enrol_task.is_some(),
                        ack_waiting: ack_deadline.is_some(),
                    }
                    .in_flight();
                    // Asked for one of my devices, and a certless peer has not
                    // offered its key yet: wait for it (bounded), never finish
                    // as a plain pairing while it may still arrive.
                    let owner_expects_offer = internal
                        && !offer_seen
                        && peer_identity_cert.as_ref().is_none_or(|c| c.is_self_cert())
                        && owner_authority_here()
                        && offer_wait_until.is_some_and(|dl| Instant::now() < dl);
                    let awaiting_enrolment = owner_deciding || owner_expects_offer || certless_at_start && !enrol_settled && {
                        let dl = *enrol_deadline
                            .get_or_insert_with(|| Instant::now() + Duration::from_secs(15));
                        if Instant::now() >= dl {
                            ui::debug("enrol: no grant arrived; completing as an ordinary pair");
                            false
                        } else {
                            true
                        }
                    };
                    if !awaiting_enrolment {
                        // The peer said it would send its certificate and the
                        // one that came did not verify: never a pairing with an
                        // uncertified device. Nothing has been stored yet.
                        if let Some(unmet) = expose_x.unmet(cer.peer_acks_expose(), cer.peer_will_expose()) {
                            bail!("{}", expose_unmet_msg(&unmet, &crate::device_names::DeviceAddr::new(n.as_str())));
                        }
                        let same_person = peer_identity_cert
                            .as_ref()
                            .and_then(|cert| {
                                filament_peerloop::owner_authority::owner_pub(&crate::settings::config_dir())
                                    .map(|owner| owner == cert.user_pub)
                            })
                            .unwrap_or(false);
                        // External pairs currently receive only the baseline transfer
                        // capability. Do not render render_someone_else_banner or
                        // render_inter_user_form: pair has no bounded per-cap grant
                        // contract, so those surfaces would claim choices it ignores.
                        // Do not render render_pake_words: the pair code is not a
                        // transcript-derived SAS; showing it as trust would invert the
                        // MITM check. A real SAS belongs in the crypto gate.
                        // Fail-closed: check BEFORE any write if peer previously had identity and now does NOT expose
                        if same_person {
                            ui::say(&fleet_ui::pair_ui::render_same_person_banner(&crate::device_names::DeviceAddr::new(n.as_str())));
                        }
                        // A device this side made one of the owner's in this
                        // ceremony is a member by the signed `Enrol`, which is
                        // all that says so: the record keeps no certificate
                        // for it (the joiner holds the one it was issued).
                        peer_identity_cert = if issued_mesh_enrol.is_some() {
                            None
                        } else {
                            cert_to_record(peer_identity_cert, issued_cert.is_some())
                        };
                        if peer_identity_cert.is_none() {
                            ui::debug("pair: completing without the peer's certificate");
                            if issued_mesh_enrol.is_none() {
                                if let Ok(arr) = crate::devices_store::store().devices_snapshot() {
                                    if let Err(e) = identity::check_fail_closed(&arr, &n, None) {
                                        bail!("fail-closed: {}", e);
                                    }
                                }
                            }
                            // No cert: store secret only (legacy or first-pair no identity)
                            store_after_signaling_claim(
                                pair_code.as_ref(),
                                signaling_token,
                                Instant::now(),
                                || {
                                    if issued_mesh_enrol.is_some() {
                                        devices_upsert_atomic(
                                            &n,
                                            Some(&sec),
                                            None,
                                            Some(&caps),
                                            Some(scope),
                                            None,
                                            None,
                                            true,
                                        )
                                        .context("atomic store enrolled secret")
                                        .map(|_| ())
                                    } else {
                                        devices_store_v2(&n, &sec, &caps)
                                    }
                                },
                            )?;
                            // ...unless WE certified them during this ceremony. Then the
                            // secret and the certificate belong in one record: the owner
                            // dials on the secret and judges on the certificate, and a
                            // row holding only one of them is either unreachable or
                            // "uncertified, trusted in full".
                            if let Some((dpub, _)) = issued_mesh_enrol.as_ref() {
                                // The record names the key this ceremony
                                // enrolled (the one the owner compared and
                                // signed the Enrol for): a link that proves the
                                // record's pair secret is that device. It keeps
                                // no certificate; the store's Enrol is the
                                // membership.
                                crate::devices_store::store()
                                    .devices_bind_enrolled_key(&n, &sec, dpub)
                                    .context("record the enrolled device's key")?;
                                if !FOR_PERSON.load(std::sync::atomic::Ordering::Relaxed) {
                                    if let Err(e) = crate::devices_store::store().devices_mark_invited_as(&n, "device") {
                                        ui::debug(&format!("enrol: could not record the device as yours: {e}"));
                                    }
                                }
                            }
                            if let Some((cert, caps)) = issued_cert.as_ref() {
                                // allow_reanchor: the local user accepted this
                                // pairing ceremony, which is the owner decision
                                // that permits re-anchoring (e.g. reinstall).
                                // An explicit `--expires` is an END, not a cert
                                // lifetime to renew forever: record the device
                                // as a delegated principal with that end, the
                                // same record `join` produces for an invitation,
                                // so the gate, renewal and every live session
                                // enforce it. Without --expires the device is an
                                // ordinary fleet member and renews indefinitely.
                                let lifetime = cert.expires.saturating_sub(cert.issued);
                                let bounded = enrol_ttl
                                    .is_some()
                                    .then_some((caps.as_slice(), cert.expires, lifetime, lifetime));
                                if let Err(e) = devices_upsert_atomic(
                                    &n,
                                    Some(&sec),
                                    Some(cert),
                                    Some(caps),
                                    Some(identity::IntroScope::Device.to_byte()),
                                    None,
                                    bounded,
                                    true,
                                ) {
                                    ui::debug(&format!(
                                        "enrol: could not record the certificate: {e}"
                                    ));
                                } else if !FOR_PERSON.load(std::sync::atomic::Ordering::Relaxed) {
                                    // A positive record that this is the owner's own
                                    // device: the only thing its owner-proof offer
                                    // (own_device) trusts.
                                    if let Err(e) = crate::devices_store::store().devices_mark_invited_as(&n, "device") {
                                        ui::debug(&format!("enrol: could not record the device as yours: {e}"));
                                    }
                                }
                                let ceiling = crate::principal_ceiling_for(&n);
                                if let Some(hint) =
                                    shell_not_granted_hint(&n, caps, ceiling.as_deref())
                                {
                                    ui::say(&ui::paint(ui::Tone::Dim, &format!("  {hint}")));
                                }
                            }
                        } else {
                            // #23: atomic (secret,cert) together in ONE write, not separate writes.
                            // devices_store_v2 writes secret, store_provisional writes cert to temp file.
                            // If process crashes between them, cap_authorize sees new-secret + old-cert (or no cert)
                            // yielding wrong userPub. Fix: devices_upsert_atomic writes both fields together.
                            let pcert = peer_identity_cert.as_ref().unwrap();
                            store_after_signaling_claim(
                                pair_code.as_ref(),
                                signaling_token,
                                Instant::now(),
                                || {
                                    // allow_reanchor: same accepted ceremony as above.
                                    devices_upsert_atomic(
                                        &n,
                                        Some(&sec),
                                        Some(pcert),
                                        Some(&caps),
                                        Some(scope),
                                        None,
                                        None,
                                        true,
                                    )
                                    .context("atomic store secret+cert")?;
                                    // Also store provisional for overlay check: on overlay failure, REMOVE the durable anchor
                                    store_provisional_identity(&n, pcert).context("store provisional")
                                },
                            )?;
                            // The introduction, in the access store: a `Pair`
                            // for the peer's key and, made under it, the grants
                            // this pairing gives it, all ending together. A
                            // device this pairing enrolled reaches us through
                            // its enrolment instead.
                            let peer_is_browser = pake_peer.as_deref().is_some_and(|p| browser_peers.contains(p));
                            if peer_is_browser {
                                // Its pair secret is readable by the page; its key
                                // is not. Every link proves the key.
                                crate::devices_store::store()
                                    .devices_mark_proves_key(&n)
                                    .context("record the browser's key")?;
                            }
                            if let Some((_, _)) = issued_mesh_enrol.as_ref() {
                                if !FOR_PERSON.load(std::sync::atomic::Ordering::Relaxed) {
                                    if let Err(e) = crate::devices_store::store().devices_mark_invited_as(&n, "device") {
                                        ui::debug(&format!("enrol: could not record the device as yours: {e}"));
                                    }
                                }
                            }
                            if issued_cert.is_none() && issued_mesh_enrol.is_none() && !joined_mesh {
                                let allowed = if posture.is_empty() { default_device_ceiling() } else { posture.clone() };
                                let until = introduce_paired(&pcert.device_pub, &allowed, peer_is_browser, enrol_ttl)
                                    .context("record the pairing in the access store")?;
                                ui::say(&step_line(&format!(
                                    "{n} may {} on this device until {}",
                                    plain_caps(&allowed),
                                    filament_peerloop::consent::clock_text(until, filament_peerloop::access_store::now_utc_secs())
                                )));
                            }
                        }
                        // A pairing between two DIFFERENT identities files the peer
                        // as EXTERNAL (someone else's, time-boxed, deny-by-default).
                        // That used to happen silently, even for `add <device>`,
                        // which reads as "make it one of mine". Say so, on both
                        // ends, and name the real path to one identity.
                        // Eval item 3: printed on BOTH sides of every pairing
                        // between two identities, including `--for person`,
                        // where EXTERNAL is exactly what was asked for. It is a
                        // surprise only when this side asked for one of ITS OWN
                        // devices (`internal`) and got a different identity.
                        if external_notice_applies(
                            internal,
                            same_person,
                            joined_mesh,
                            issued_cert.is_some() || issued_mesh_enrol.is_some(),
                            peer_identity_cert.as_ref().is_some_and(|c| !c.is_self_cert()),
                        ) {
                            let (headline, detail, steps) =
                                external_pairing_notice(&crate::device_names::DeviceAddr::new(n.as_str()), &display_name(), internal);
                            ui::unfinished(&headline, Some(detail.as_str()), &steps);
                        }
                        // Eval item 2: a device forgotten earlier and added again
                        // printed "joined your fleet" while the forget's key block
                        // still refused every send. On the OWNER side, a completed
                        // pairing the operator started is consent to lift that
                        // block; say so. A device REVOKED in place (record kept,
                        // `demote --to cut`) is not re-admitted by a pairing: say
                        // that openly and fail, never print "joined".
                        if owner_authority_here() {
                            let peer_key = peer_identity_cert
                                .as_ref()
                                .map(|c| c.device_pub)
                                .or_else(|| issued_cert.as_ref().map(|(c, _)| c.device_pub))
                                .or_else(|| issued_mesh_enrol.as_ref().map(|(d, _)| *d));
                            if let Some(key) = peer_key {
                                match crate::fleet_support::lift_key_revocation(&key) {
                                    Ok(lifted) => {
                                        if let Some((_, at, _)) = lifted.first() {
                                            ui::say(&format!(
                                                "  {} {}",
                                                ui::paint(ui::Tone::Ok, ui::glyph_ok()),
                                                crate::fleet_support::readmit_line(&n, *at)
                                            ));
                                            let _ = crate::revocation_live::tell_daemon().await;
                                        }
                                    }
                                    Err(e) => bail!(
                                        "{n} paired, but it was forgotten earlier and its key is still refused here: {e}"
                                    ),
                                }
                            }
                            if crate::device_names::revoked_named(&n) {
                                bail!(
                                    "{n} paired, but it is REVOKED on this device, so it stays refused. \
                                     To let it back in, forget it and pair again:  tunlion devices forget {}",
                                    crate::refusal::word(&n)
                                );
                            }
                        }
                        // A member pairing with another device of the SAME
                        // identity (its owner, or a sibling) holds no owner key,
                        // so `same_person` is false here; it used to fall through
                        // to the EXTERNAL notice while the owner side said
                        // "joined your fleet". Both sides now report one
                        // relationship.
                        let same_identity_member = !same_person
                            && one_relationship(
                                same_mesh_peer,
                                // The store says it too: the peer's key is a device this mesh's owner made.
                                peer_identity_cert.as_ref().is_some_and(|c| crate::device_names::owner_device_here(&c.device_pub)),
                                peer_identity_cert.as_ref().is_some_and(|c| {
                                    local_device_cert().is_some_and(|mine| mine.user_pub == c.user_pub)
                                }),
                            );
                        if same_person && FOR_PERSON.load(std::sync::atomic::Ordering::Relaxed) {
                            ui::unfinished(
                                &format!("'{n}' is one of your own devices, so it was kept as one, not filed as a person"),
                                Some(
                                    "it holds your identity's certificate, and pairing cannot make your own device someone else's",
                                ),
                                &[format!("tunlion devices forget {} -y", crate::refusal::word(&n))],
                            );
                        }
                        // One decision first (the outcome), then every line is its words:
                        // the success sentence is never followed by a shortfall.
                        // Never a silent downgrade: if "one of my devices" was the
                        // intent on either side and it did not happen, say so.
                        let peer_is_browser = pake_peer
                            .as_deref()
                            .is_some_and(|p| browser_peers.contains(p));
                        let certified_here = issued_cert.is_some() || issued_mesh_enrol.is_some();
                        let owner_asked_own = internal && owner_authority_here();
                        let outcome = enrolment_outcome(EnrolOutcomeInputs {
                            owner_asked_own,
                            certified_here,
                            already_same_owner: same_person || same_identity_member,
                            peer_presented_cert: peer_identity_cert.is_some(),
                            peer_is_browser,
                            offer_seen,
                            offer_failed_proof,
                            unconfirmed_grant,
                            device_refused: device_refused.clone(),
                            offered_here: certless_at_start && sent_enrol_offer,
                            joined_here: joined_mesh,
                            declined: enrol_declined,
                            grant_refused: grant_refused.clone(),
                        });
                        // This device was certified as someone's own device:
                        // typing the code was its consent. Record whose
                        // devices it joined and say so in one line.
                        if let Some(inv) = joined_grant
                            .as_ref()
                            .filter(|_| joined_mesh)
                            .and_then(|g| grant_inviter(g, identity::now_secs()))
                        {
                            let owner = joined_grant.as_ref().and_then(|g| g["owner_name"].as_str()).unwrap_or("the owner").to_string();
                            if let Err(e) = crate::own_device::joined_as_own_device(&owner, inv, !for_program) {
                                ui::say(&format!("  {e:#}"));
                            }
                        }
                        if same_person {
                            ui::say(&fleet_ui::pair_ui::render_same_person_success(&crate::device_names::DeviceAddr::new(n.as_str())));
                        } else if says_one_of_your_devices(&outcome, issued_cert.is_some() || issued_mesh_enrol.is_some() || joined_mesh) {
                            // The one line that says what you got.
                            if let Some(done) = ending_done_line(&crate::device_names::DeviceAddr::new(n.as_str()), joined_mesh, owner_said_done) {
                                ui::say(&step_line(&done));
                            }
                            ui::say(&ui::paint(
                                ui::Tone::Dim,
                                &format!("  next: tunlion send <file> --to {} \u{b7} tunlion devices", crate::refusal::word(&n)),
                            ));
                        } else if same_identity_member {
                            ui::say(&format!(
                                "  {} {} connected \u{b7} your devices",
                                ui::paint(ui::Tone::Ok, ui::glyph_ok()),
                                ui::paint(ui::Tone::Bold, &n),
                            ));
                        } else {
                            ui::say(&format!(
                                "  {} {} connected \u{b7} remembered on both devices",
                                ui::paint(ui::Tone::Ok, ui::glyph_ok()),
                                ui::paint(ui::Tone::Bold, &n),
                            ));
                            if named_by_default {
                                ui::say(&ui::paint(
                                    ui::Tone::Dim,
                                    &format!("  saved as '{n}' \u{b7} rename any time: {}", rename_hint(&n)),
                                ));
                            }
                            ui::say(&ui::paint(
                                ui::Tone::Dim,
                                &format!("  next: tunlion send <file> --to {}", crate::refusal::word(&n)),
                            ));
                            // What THIS device became, said plainly: the other
                            // side holds an identity and chose a pairing.
                            if certless_at_start && enrol_declined && peer_identity_cert.is_some() {
                                ui::say(&ui::paint(
                                    ui::Tone::Dim,
                                    &format!("  this device is paired with {n}, not one of its owner's devices"),
                                ));
                            }
                        }
                        let failed = report_enrolment_outcome(&outcome, &crate::device_names::DeviceAddr::new(n.as_str()));
                        // The program that showed the code learns what the
                        // pairing became, in the result line.
                        if for_program && failed.is_none() {
                            if ENROL_QUEUED.load(std::sync::atomic::Ordering::Relaxed) {
                                ui::json_out(&queued_result(&n));
                            } else if let Some(w) = outcome_word(&outcome, owner_asked_own, certified_here, same_person || same_identity_member) {
                                ui::json_out(&json!({ "ok": true, "verb": "add", "label": n, "outcome": w }));
                            }
                        }
                        if expose_x.should_linger() && issued_mesh_enrol.is_none() {
                            // We acknowledged the peer's certificate, and that
                            // acknowledgement may be lost: answer re-sent copies
                            // until the peer leaves or stops sending.
                            linger_answering_expose(&sio, &mut rx, &mut expose_x, pake_peer.as_deref(), expose_ack.as_ref()).await;
                        }
                        let _ = sio.disconnect().await;
                        if let Some(e) = failed {
                            return Err(e);
                        }
                        if let Some(mut h) = lan_host.take() {
                            h.shutdown().await;
                        }
                        // The owner's own device, certified here: its Enrol
                        // needs owner proof, one touch now or the pending queue.
                        if let Some((cert, _)) = issued_cert.as_ref().filter(|_| {
                            internal
                                && !FOR_PERSON.load(std::sync::atomic::Ordering::Relaxed)
                                && !for_program
                                && interactive_allowed()
                        }) {
                            if let Err(e) = crate::own_device::enrol_joined(&n, cert.device_pub).await {
                                ui::say(&format!("  {n} is not enrolled in your mesh: {e:#}"));
                            }
                        }
                        offer_background_after_pairing();
                        return Ok(());
                    } // close: not awaiting an enrolment answer
                } // close identity_exchange_window else
            }
        }
        }
        if let Some(session) = temporary.as_mut() {
            if let Some(pid) = pake_peer.as_deref() {
                // The confirmed ceremony IS this link's authentication (there
                // is no device identity to prove): bind it as the code session
                // so the one liveness registry judges the link like any held link.
                if let Some(secret) = cer.secret() {
                    conn.bind_ceremony_session(pid, secret).await;
                }
                conn.observe_heartbeats();
                if session.progress(&cer, &conn, pid).await? {
                    let _ = sio.disconnect().await;
                    return Ok(());
                }
            }
        }
        let active_temporary = temporary.as_ref().is_some_and(|session| session.is_active());
        if !active_temporary && Instant::now() > deadline {
            bail!("timed out, the code was never used (codes expire after 10 minutes)");
        }
        // Fail fast: the code was claimed but the ceremony didn't finish in
        // time, the peer disconnected or never connected.
        // A person deciding "is this one of mine" is not a stalled ceremony:
        // the key exchange is done, so the fail-fast budget does not apply.
        let owner_enrolment = OwnerEnrolment {
            question_open: own_prompt.is_some(),
            offer_pending: pending_offer.is_some(),
            sealing: mesh_enrol_task.is_some(),
            ack_waiting: ack_deadline.is_some(),
        };
        let person_deciding = agreed_secret.is_some() && (owner_enrolment.in_flight() || (got_hold && !enrol_settled));
        if let Some(dl) = ceremony_deadline.filter(|_| !person_deciding && !active_temporary && !(temporary.is_some() && cer.secret().is_some())) {
            if Instant::now() > dl {
                if agreed_secret.is_some() {
                    if let Some(unmet) = expose_x.unmet(cer.peer_acks_expose(), cer.peer_will_expose()) {
                        let who = petname.clone().unwrap_or_else(|| "the other device".into());
                        bail!("{}", expose_unmet_msg(&unmet, &crate::device_names::DeviceAddr::new(who.as_str())));
                    }
                }
                bail!(
                    "the other device disconnected before setup finished; keep `tunlion add` running on one device while the other runs `tunlion join <code>`, then try again"
                );
            }
        }
        sess.tick(&sio).await; // C30: converge every iteration (incl. ticks)
        conn.reap_deferred(); // #28: discharge deferred peer-left when idle/dead

        // ---- L1-a PAKE progression (runs every iteration) ------------------
        // 1) Once we know the peer's signaling sid, send our SPAKE2 element over
        //    the opaque `signal` relay (the server cannot read it).
        if let Some(pid) = pake_peer.clone() {
            // gate 17b (TUNLION_TEST_PAIR_STALL): never send our SPAKE2 element,
            // so the exchange can't complete on either side and the ceremony's
            // fail-fast `ceremony_deadline` fires, proving the no-10-min-orphan
            // guard. Test-only: `stall` is set solely by that env var.
            if !stall && host_element_received {
                if let Some(data) = cer.take_msg_payload() {
                    sio.emit("signal", json!({ "to": pid, "data": data }))
                        .await
                        .ok();
                }
            }
            // 2) Once K is derived AND both DTLS fingerprints are known, send the
            //    key-confirmation MAC over K + sorted fingerprints + caps. The MAC
            //    is gated on the fingerprints so a server that substitutes a DTLS
            //    cert produces a different fingerprint → the peer's verify fails.
            //    The confirmation carries our element too, so gate 17b's stall
            //    withholds it as well.
            if !stall && cer.has_k() {
                if let Some(l) = conn.link(&pid) {
                    if let Some((my_fp, their_fp)) = match &l.peer {
                        Some(p) => p.fingerprints().await,
                        None => None,
                    } {
                        if let Some(data) = cer.take_confirm_payload(&my_fp, &their_fp) {
                            sio.emit("signal", json!({ "to": pid, "data": data }))
                                .await
                                .ok();
                        }
                    }
                }
            }
            // Identity expose: after PAKE confirmation and secret agreed, if we have a local
            // device cert, send EXACTLY ONE device + its cert sealed under K-derived key
            // with possession signature, inside the authed channel. Server never sees
            // user key (sealed) and cannot substitute (possession sig binds to session).
            // Built once; a peer that acknowledges it gets the same frame again on the
            // #597 backoff until it does (see `filament_peerloop::expose`). Facing such
            // a peer only a certificate advertised at the start is sent: a device
            // certified during this ceremony was certified BY the peer, which holds it.
            if temporary.is_none()
                && agreed_secret.is_some()
                && !expose_x.offered()
                && (exposes_at_start || !cer.peer_acks_expose())
            {
                if let (Some(local_cert), Some(k)) = (expose_cert(), cer.k()) {
                    let fps = match conn.link(&pid) {
                        Some(l) => match &l.peer {
                            Some(p) => p.fingerprints().await,
                            None => None,
                        },
                        None => None,
                    };
                    if let Some((my_fp, their_fp)) = fps {
                        let sign = |m: &[u8]| crate::overlay::overlay_sign_possession(m).ok();
                        if let Some(payload) =
                            build_identity_expose(k, &my_fp, &their_fp, cer.caps_canon(), cer.scope(), &local_cert, &sign)
                        {
                            expose_x.offer(payload);
                        }
                    }
                }
            }
            let peer_acks = cer.peer_acks_expose();
            if let Some(payload) = expose_x.take_due(Instant::now(), peer_acks) {
                let ack_note = if peer_acks { "" } else { " (peer does not acknowledge)" };
                if test_hooks::drop_identity_expose() {
                    ui::debug(&format!("pair: identity-expose to {pid} dropped by the test hook{ack_note}"));
                } else {
                    sio.emit("signal", json!({"to": pid, "data": payload})).await.ok();
                    ui::debug(&format!("pair: identity-expose sent to {pid}{ack_note}"));
                }
            }
        }

        let poll_interval = temporary.as_ref().map_or(Duration::from_secs(2), |session| session.poll_interval());
        // A ceremony in flight re-sends its current message on a sub-second
        // backoff from the progression block above, so tick at that cadence.
        let expose_pending = expose_x.waiting(cer.peer_acks_expose(), cer.peer_will_expose());
        let poll_interval = if (pake_peer.is_some() && agreed_secret.is_none()) || own_prompt.is_some() || ack_deadline.is_some() || expose_pending {
            poll_interval.min(Duration::from_millis(100))
        } else {
            poll_interval
        };
        let ev = tokio::time::timeout(poll_interval, rx.recv()).await;
        if STDIN_CLOSED.load(std::sync::atomic::Ordering::Relaxed) {
            let _ = sio.disconnect().await;
            bail!("the program showing the code went away (its pipe closed), so the code ended; the server frees it at its timeout");
        }
        let ev = match ev {
            Ok(Some(ev)) => ev,
            Ok(None) => bail!("signaling closed"),
            Err(_) => continue,
        };
        let ev = match conn.stage_event(ev) { Some((ev, _)) => ev, None => continue };
        match ev {
            Ev::Welcome(v) => {
                if let Some(id) = v["id"].as_str() {
                    conn.my_id = id.to_string();
                }
                if let Some(peers) = v["peers"].as_array() {
                    for p in peers {
                        conn.maybe_adopt(p, true).await?;
                    }
                }
                sess.invalidate(); // C30: fresh sid, re-assert next tick
            }
            // C30 phase 2: same reconciliation as the Welcome arm above. Pairing
            // waits on the peer arriving in the room, so a dropped `peer-joined`
            // would otherwise strand the ceremony until the deadline.
            Ev::Synced(v) => {
                if let Some(roster) = sess.on_synced(&v) {
                    for p in &roster.peers {
                        conn.maybe_adopt_from(p, true, AdoptSource::Digest).await?;
                    }
                }
            }
            Ev::PairOk(_v) => {
                // L1-a: the server allocated our nameplate. Display the FULL code
                // from OUR OWN local mint (the server never echoed any words).
                let full = format!("{my_words}-{my_nameplate}");
                ui::timing("pairing code shown");
                // Under --json, a program shows the code (the desktop app's
                // Make a code): one event line ahead of the result, as
                // `send --json` does for its code.
                if crate::exit_codes::json_mode() {
                    ui::json_event(&code_event(&full));
                }
                // The program showing the code holds our stdin: its end
                // (the window closed, crashed or was killed) withdraws the
                // code, so no code outlives the screen that shows it.
                if for_program && crate::platform::stdin_is_pipe() && !STDIN_WATCHED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                    std::thread::spawn(|| {
                        use std::io::Read;
                        let mut sink = [0u8; 256];
                        let mut stdin = std::io::stdin();
                        while matches!(stdin.read(&mut sink), Ok(n) if n > 0) {}
                        STDIN_CLOSED.store(true, std::sync::atomic::Ordering::Relaxed);
                    });
                }
                ui::clipboard(&full);
                ui::say("");
                ui::say(&format!(
                    "      {}",
                    ui::paint(ui::Tone::Brand, &full.to_uppercase())
                ));
                ui::say("");
                // The prototype's code screen: the code, where to type it, keep
                // this open. Everything else fits on one dim line.
                // What the other device will BECOME, before anyone types the
                // code: the wrong outcome must not be the easy one to miss.
                let caps = if posture.is_empty() { default_device_ceiling() } else { posture.clone() };
                if temporary.is_some() && creator {
                    // Temporary access pairs nothing: the guest gets the scope
                    // reviewed above, and a browser can redeem the code too.
                    ui::say("  Whoever enters this code gets only what is listed above.");
                    ui::say(&format!("  On the other device: tunlion join, or enter it at {}",
                        crate::access_ui::terminal_label(server.trim_start_matches("https://").trim_end_matches('/'))));
                } else {
                    ui::say(&code_screen_promise(
                        petname.as_deref(),
                        internal && owner_authority_here(),
                        FOR_PERSON.load(std::sync::atomic::Ordering::Relaxed),
                        owner_authority_here() && interactive_allowed(),
                        &caps,
                    ));
                    ui::say("  On the other device: tunlion join");
                }
                ui::say("  Enter this code there. Keep this window open.");
                if internal && temporary.is_none() {
                    ui::say(&ui::paint(ui::Tone::Dim, &format!("  or open https://tunlion.net/j#{full}")));
                }
                if interactive_allowed() {
                    ui::say(&ui::qr_or_text(&full, 6));
                }
                // The HOW question was skipped to get here in one step, so its
                // other answer is offered here instead: the file path was once
                // reachable only by a flag nobody was told about.
                ui::say(&ui::paint(
                    ui::Tone::Dim,
                    &if let Some(session) = temporary.as_ref().filter(|_| creator) {
                        format!("  {}", session.code_window_line())
                    } else if quick {
                        "  works once \u{b7} 10 min \u{b7} not both here? tunlion add --via file".to_string()
                    } else {
                        "  works once \u{b7} 10 min \u{b7} or scan it in the Tunlion app".to_string()
                    },
                ));
                // The same code is visible on the LAN while it is on screen,
                // but only for a plain pairing. Temporary access, owner
                // enrolment and person codes keep their own authority model.
                let mut id = [0u8; 16];
                if plain_pair && getrandom::getrandom(&mut id).is_ok() {
                    let code_state = PairCode::new(id, Instant::now());
                    // No nearby number is shown (owner ruling): the PAKE
                    // code authenticates; there is nothing to compare.
                    match crate::lan_pair::spawn_host(code_state.clone(), my_words.clone(), my_nameplate.clone()).await {
                        Ok(h) => lan_host = Some(h),
                        Err(e) => ui::debug(&format!("lan pairing unavailable: {e:#}")),
                    }
                    pair_code = Some(code_state);
                }
            }
            Ev::PairCode(v) => {
                // v1 server (shouldn't happen for a v2 create, but be safe): a
                // legacy server-minted code means the peer can't PAKE-pair.
                let c = v["code"].as_str().unwrap_or("?");
                let _ = c;
                bail!(
                    "this server returned a legacy code. Update the server (or the peer) to pair securely."
                );
            }
            Ev::PairUsed(_) => {
                ui::say(&step_line("Code claimed"));
                ceremony_deadline.get_or_insert_with(|| Instant::now() + ceremony_budget);
                if let Some(code) = pair_code.as_ref() {
                    match start_signaling_claim(code, &mut signaling_token, Instant::now()) {
                        SignalingClaimStart::Started => {}
                        SignalingClaimStart::Waiting => {
                            // Backoff or another active carrier: not a spent claim.
                            // A later PAKE frame retries begin; do not poison.
                            ui::debug("  signaling claim waits for the code's current attempt");
                        }
                        SignalingClaimStart::Blocked => {
                            signaling_blocked = true;
                            ui::say("  this code was already used; this claim cannot proceed");
                        }
                    }
                }
            }
            Ev::PairMatched(v) => {
                let room = v["room"].as_str().unwrap_or_default().to_string();
                ceremony_deadline.get_or_insert_with(|| Instant::now() + ceremony_budget);
                ui::say(&step_line("Code accepted"));
                sess.room = Some(room.clone()); // C30: desire moves with us
                sess.touch();
                sess.emit(
                    &sio,
                    "join",
                    json!({ "room": room, "label": display_name(), "uid": my_uid }),
                )
                .await;
            }
            Ev::PairError(v) => {
                // Creator nameplate collision: re-mint a FRESH nameplate (and
                // fresh words) and retry, never reuse a burned code.
                if creator && v["error"].as_str() == Some("taken") {
                    // Re-mint a FRESH nameplate; KEEP the creator's chosen words
                    // (--word), only mint fresh words when we minted them.
                    if custom_words.is_none() {
                        my_words = crate::pake::words::mint_words();
                    }
                    my_nameplate = crate::pake::words::mint_pair_nameplate();
                    cer.restart(&my_words, &my_nameplate);
                    sio.emit("pair-create", json!({ "nameplate": my_nameplate, "v": 2 }))
                        .await
                        .ok();
                    continue;
                }
                let hint = filament_pair::pair_words::pair_error_sentence(
                    v["error"].as_str().unwrap_or("?"),
                    v["why"].as_str().unwrap_or_default(),
                );
                bail!("code rejected: {hint}");
            }
            Ev::PeerJoined(v) => {
                conn.maybe_adopt(&v, true).await?;
            }
            Ev::Signal(v) => {
                let from = v["from"].as_str().unwrap_or_default().to_string();
                let data = v["data"].clone();
                // The browser names its kind on the transport hint it sends
                // before any SDP. Record it per sid; the outcome only uses it
                // when this sid is the PAKE partner.
                if browser_hint(&data) {
                    browser_peers.insert(from.clone());
                }
                // L1-a: PAKE messages ride the opaque `signal` relay. Branch them
                // OUT of the WebRTC signal path (SDP/ICE) into the shared ceremony.
                // A `pake-confirm` verify ⇒ wrong password OR a server that
                // substituted a DTLS cert OR rewrote caps ⇒ ABORT, agree NOTHING.
                if matches!(
                    data["type"].as_str(),
                    Some("pake-msg") | Some("pake-confirm") | Some("pake-refused")
                ) {
                    if signaling_blocked {
                        continue;
                    }
                    if let Some(code) = pair_code.as_ref() {
                        if signaling_token.is_none() {
                            match start_signaling_claim(code, &mut signaling_token, Instant::now()) {
                                SignalingClaimStart::Started => {}
                                SignalingClaimStart::Waiting => continue,
                                SignalingClaimStart::Blocked => {
                                    signaling_blocked = true;
                                    continue;
                                }
                            }
                        }
                    }
                    match crate::pake_ceremony::partner_for(
                        pake_peer.as_deref(),
                        &from,
                        data["type"].as_str() == Some("pake-msg"),
                        crate::pake_ceremony::addressed_to(&data, &my_nameplate),
                        cer.has_k(),
                    ) {
                        crate::pake_ceremony::Partner::Ours => {}
                        crate::pake_ceremony::Partner::Switch => {
                            ui::debug(&format!(
                                "pair: {from} runs this code's ceremony; the first link was a bystander"
                            ));
                            pake_peer = Some(from.clone());
                            cer.rearm_msg();
                            // The default name was taken from the bystander's
                            // link: take it from the partner's own instead (its
                            // link is known by now, or its ChannelReady settles it).
                            if named_by_default {
                                petname = conn.link(&from).map(|l| l.name.clone());
                                if petname.is_none() {
                                    named_by_default = false;
                                    prompted = false;
                                }
                            }
                        }
                        crate::pake_ceremony::Partner::Ignore => continue,
                    }
                    pake_peer.get_or_insert(from.clone());
                    let fps = match conn.link(&from) {
                        Some(l) => match &l.peer {
                            Some(p) => p.fingerprints().await,
                            None => None,
                        },
                        None => None,
                    };
                    let fp_ref = fps.as_ref().map(|(a, b)| (a.as_str(), b.as_str()));
                    if !creator && !host_element_received && data["type"].as_str() == Some("pake-msg") {
                        use filament_peerloop::send::ceremony::inspect_temporary_binding;
                        if let Some(binding) = inspect_temporary_binding(&data)? {
                            let session = crate::temporary_session::Session::recipient(binding);
                            cer = session.ceremony(&my_words, &my_nameplate);
                            temporary = Some(session);
                            // Temporary access sends and expects no identity frames.
                            expose_x = filament_peerloop::expose::ExposeExchange::new();
                        }
                        host_element_received = true;
                    }
                    match cer.on_signal(&data, fp_ref) {
                        PakeInbound::Consumed => {
                            if let Some(sec) = cer.secret() {
                                agreed_secret = Some(sec.clone());
                                // Key confirmation passed: nobody in between
                                // (the server included) learned the code.
                                if !verified_shown && temporary.is_none() {
                                    verified_shown = true;
                                    ui::say(&step_line("Verified end to end"));
                                }
                                identity_exchange_window = Some(
                                    std::time::Instant::now() + std::time::Duration::from_secs(5),
                                );
                            }
                        }
                        PakeInbound::Abort(why) => {
                            // Tell the other side the code did not match, so it ends with
                            // that instead of waiting out its deadline.
                            if let Some(refusal) = cer.take_refusal() {
                                sio.emit("signal", json!({ "to": from, "data": refusal })).await.ok();
                            }
                            bail!(
                                "pairing REFUSED: {why}. Nothing was stored; ask for a FRESH code."
                            );
                        }
                        PakeInbound::Ignored => {}
                        // Our confirmation was lost: answer the peer's re-send.
                        PakeInbound::Reply(reply) => {
                            sio.emit("signal", json!({ "to": from, "data": reply }))
                                .await
                                .ok();
                        }
                    }
                    continue;
                }
                if temporary.is_some() && matches!(data["type"].as_str(), Some("enrol-offer" | "enrol-grant" | "enrol-decline" | "identity-expose")) {
                    bail!("temporary access refused an enrollment frame; no device was remembered");
                }
                // Identity expose: sealed cert + possession signature, inside authed PAKE channel.
                // Fixes holes A (confidentiality+integrity via K-derived seal, server never sees user_pub)
                // and B (replayable bearer: possession signature over session-bound confirm MAC, bound to device key).
                // A certless peer offered its device key. Certify it ONLY when the
                // operator asked for --internal: completing a pairing code proves a
                // human meant to pair, never that the machine is one of ours, and
                // this is the step that would otherwise turn "typed the code" into
                // "member of the mesh".
                // ALWAYS answer an offer, even to refuse it. Staying silent makes
                // the other side wait out its whole window before completing as an
                // ordinary pair, which put 15s on EVERY pairing where the peer is
                // certless and the operator did not ask to enrol. That is most of
                // them, and it regressed a gate that times the ceremony.
                if data["type"].as_str() == Some("enrol-offer") {
                    // A pairing code proves a human meant to PAIR, never that
                    // the other machine is theirs. So the owner key signs only on
                    // an explicit owner decision made on THIS device: `add <name>`
                    // / `--for device` said so before the code was shown, or the
                    // person answers "yes" to the question below, asked here and
                    // only here, on the device that holds the owner key.
                    // A re-sent offer gets the answer already given, verbatim:
                    // asking twice, or certifying twice, is never right.
                    if pake_peer.as_deref() != Some(from.as_str()) {
                        continue;
                    }
                    offer_seen = true;
                    if pending_offer.is_some() || own_prompt.is_some() || mesh_enrol_task.is_some() {
                        sio.emit("signal", json!({ "to": from, "data": {"type": "enrol-hold", "v": 1} })).await.ok();
                        continue;
                    }
                    if let Some(answer) = offer_answer.clone() {
                        sio.emit("signal", json!({ "to": from, "data": answer })).await.ok();
                        continue;
                    }
                    let authority_here = owner_authority_here();
                    let fps = match conn.link(&from) {
                        Some(l) => match &l.peer {
                            Some(p) => p.fingerprints().await,
                            None => None,
                        },
                        None => None,
                    };
                    let opened = match (cer.k(), fps.as_ref(), authority_here) {
                        (Some(k), Some((my_fp, their_fp)), true) => open_enrol_offer(
                            k,
                            my_fp,
                            their_fp,
                            cer.caps_canon(),
                            cer.scope(),
                            &data,
                            crate::overlay::overlay_pubkey_bytes().ok(),
                        ),
                        _ => None,
                    };
                    let owner_here_now = authority_here;
                    let decide = enrol_offer_decision(EnrolOfferInputs {
                        owner_here: authority_here,
                        operator_said_own: internal,
                        operator_said_person: FOR_PERSON.load(std::sync::atomic::Ordering::Relaxed),
                        offer_opened: opened.is_some(),
                        peer_can_hold: data["hold"].as_bool() == Some(true),
                        can_ask: interactive_allowed() && !crate::exit_codes::json_mode(),
                        already_asked: own_prompt.is_some()
                            || pending_offer.is_some()
                            || mesh_enrol_task.is_some()
                            || issued_cert.is_some()
                            || issued_mesh_enrol.is_some(),
                        key_expected: opened.is_some_and(|d| expect_keys.contains(&d)),
                        already_enrolled: opened.is_some_and(|d| authority_here && device_enrolled_here(&d)),
                    });
                    match (decide, opened) {
                        (EnrolOfferDecision::Deliver, Some(dpub)) if authority_here => {
                            let caps: Vec<String> =
                                if posture.is_empty() { default_device_ceiling() } else { posture.clone() };
                            let wait_ack = data["hold"].as_bool() == Some(true);
                            sio.emit("signal", json!({ "to": from, "data": {"type": "enrol-hold", "v": 1} }))
                                .await
                                .ok();
                            let k_vec = cer
                                .k()
                                .map(|k| k.to_vec())
                                .expect("a confirmed ceremony holds its session key");
                            let enrol_name = petname.clone().or_else(|| conn.link(&from).map(|l| l.name.clone()));
                            mesh_enrol_task = Some(tokio::task::spawn_blocking(move || {
                                let res = seal_mesh_enrol_grant(&k_vec, dpub, enrol_ttl, false, enrol_name.as_deref(), false);
                                (from, dpub, caps, wait_ack, res)
                            }));
                        }
                        (EnrolOfferDecision::Queue, Some(dpub)) if authority_here => {
                            // No person here: sign nothing. The Enrol, with the
                            // name the device gave itself, waits for `pending
                            // confirm`; the device joins when it is confirmed.
                            let who = petname
                                .clone()
                                .or_else(|| conn.link(&from).map(|l| l.name.clone()))
                                .unwrap_or_else(|| "this device".to_string());
                            let me = crate::overlay::overlay_pubkey_bytes()?;
                            // The end the operator gave (`--expires`) is part of
                            // what is queued: confirmed later, the device is still
                            // admitted only until then, never for good.
                            let until = enrol_ttl.map(|ttl| filament_peerloop::access_store::now_utc_secs().saturating_add(ttl));
                            let object = crate::device_names::enrol_named(dpub, until, &who);
                            let (added, count, _) = crate::owner_ceremony::Ceremony::queue_only(std::slice::from_ref(&object), me)?;
                            let decline = json!({"type": "enrol-decline", "v": 1});
                            sio.emit("signal", json!({ "to": from, "data": decline.clone() })).await.ok();
                            offer_answer = Some(decline);
                            ui::say(&format!(
                                "  {} {who} ({}) queued, not signed. {}",
                                ui::paint(ui::Tone::Ok, "ok"),
                                crate::pending_view::fingerprint_long(&dpub),
                                crate::owner_sign::queued_text(added, count)
                            ));
                            ui::say("  After `tunlion pending confirm`, run `tunlion add --for device` and `tunlion join <code>` again.");
                            ENROL_QUEUED.store(true, std::sync::atomic::Ordering::Relaxed);
                        }
                        (EnrolOfferDecision::Ask, Some(dpub)) if authority_here => {
                            // Tell the device to wait for a person, then ask. The
                            // question runs off the event loop so the link stays
                            // serviced while it is on screen.
                            sio.emit("signal", json!({ "to": from, "data": {"type": "enrol-hold", "v": 1} }))
                                .await
                                .ok();
                            let who = petname
                                .clone()
                                .or_else(|| conn.link(&from).map(|l| l.name.clone()))
                                .unwrap_or_else(|| "this device".to_string());
                            pending_offer = Some((from.clone(), dpub, Some(who.clone())));
                            own_prompt = Some(tokio::task::spawn_blocking(move || ask_is_own_device(&who, &dpub)));
                        }
                        // Refused, or not ours to decide. ALWAYS answer an offer,
                        // even to refuse it: silence makes the other side wait
                        // out its window (15s on every such pairing, which
                        // regressed a timed gate).
                        _ => {
                            if opened.is_none() {
                                ui::debug("enrol: offer did not open or its possession proof failed; declined");
                                offer_failed_proof = owner_here_now;
                            }
                            // `add --for device` with no person at a terminal: say whose
                            // key this was, so the script can name it and run again.
                            if let (Some(dpub), true) = (opened, internal && authority_here && !interactive_allowed()) {
                                ui::say(&format!(
                                    "  a device offered {} and nothing was signed (no person here): run again with --expect-key {} to queue it for `tunlion pending confirm`",
                                    crate::pending_view::fingerprint_long(&dpub),
                                    hex::encode(dpub)
                                ));
                            }
                            let decline = json!({"type": "enrol-decline", "v": 1});
                            sio.emit("signal", json!({ "to": from, "data": decline.clone() })).await.ok();
                            offer_answer = Some(decline);
                        }
                    }
                    continue;
                }
                // The owner is deciding: keep waiting (bounded) instead of
                // completing as an ordinary pair after the short window.
                if data["type"].as_str() == Some("enrol-hold") {
                    if sent_enrol_offer && !enrol_settled {
                        got_hold = true;
                        enrol_deadline = Some((Instant::now() + ENROL_HOLD_WAIT).min(deadline));
                        let owner = conn.link(&from).map(|l| l.name.clone()).unwrap_or_else(|| "the other device".into());
                        ui::progress(&format!("  \u{b7} waiting for {owner} to confirm this is one of its owner's devices"));
                    }
                    continue;
                }
                // The device stored the certificate we issued after the
                // question: only now does our record say so.
                if data["type"].as_str() == Some("enrol-ack") {
                    if ack_deadline.is_some() && pake_peer.as_deref() == Some(from.as_str()) {
                        ack_deadline = None;
                        if let Some(n) = enrolling_name.take() {
                            crate::render::own_device_done(&n);
                            owner_said_done = true;
                        }
                    }
                    continue;
                }
                // The device refused the certificate and said why: the owner
                // prints that reason, not a guess about a missing ack.
                if let Some(why) = filament_peerloop::own_enrol::nack_reason(&data) {
                    if ack_deadline.is_some() && pake_peer.as_deref() == Some(from.as_str()) {
                        ack_deadline = None;
                        enrolling_name = None;
                        device_refused = Some(why);
                    }
                    continue;
                }
                // The owner certified us. Persist exactly what `join` persists, so a
                // device enrolled by code is indistinguishable from one enrolled by
                // invitation: same certificate, same meeting point, same policy.
                // Refused, or the peer is not enrolling. Settle at once rather
                // than sitting out the window: the answer has arrived, it is just
                // "no", and an ordinary pair is exactly what happens next.
                if data["type"].as_str() == Some("enrol-decline") {
                    if !enrol_settled && pake_peer.as_deref() == Some(from.as_str()) {
                        enrol_settled = true;
                        ui::progress_end();
                        enrol_declined = true;
                    }
                    continue;
                }
                // A re-sent grant after ours is stored: say "stored" again.
                if data["type"].as_str() == Some("enrol-grant") && joined_mesh {
                    sio.emit("signal", json!({ "to": from, "data": {"type": "enrol-ack", "v": 1} })).await.ok();
                    continue;
                }
                if data["type"].as_str() == Some("enrol-grant") {
                    if let Some(k) = cer.k() {
                        enrol_settled = true;
                        ui::progress_end();
                        // Stored, or refused with the reason: the owner is told
                        // either way (`enrol-ack` / `enrol-nack`), never left to
                        // time out on a certificate this device dropped.
                        let opened = filament_peerloop::own_enrol::open_enrol_grant(k, &data);
                        // The owner's own device, handed a grant from its own mesh:
                        // nothing to store, so nothing is refused and nothing said.
                        if let Ok(grant) = &opened {
                            if grant_at(existing_owner_authority_here(), crate::auth_keys::store_owner_key(), grant) == GrantAt::OwnMesh {
                                sio.emit("signal", json!({ "to": from, "data": {"type": "enrol-ack", "v": 1} })).await.ok();
                                same_mesh_peer = true;
                                continue;
                            }
                        }
                        let stored = opened
                            .and_then(|grant| persist_mesh_grant(&grant).map(|()| grant).map_err(|e| format!("it could not store the certificate: {e:#}")));
                        match stored {
                            Ok(grant) => {
                                joined_mesh = true;
                                joined_grant = Some(grant.clone());
                                sio.emit("signal", json!({ "to": from, "data": {"type": "enrol-ack", "v": 1} })).await.ok();
                                ui::say(&step_line(&certified_by_line(
                                    grant["owner_name"].as_str().unwrap_or("the owner"),
                                )));
                            }
                            Err(why) => {
                                sio.emit("signal", json!({ "to": from, "data": filament_peerloop::own_enrol::enrol_nack(&why) })).await.ok();
                                grant_refused = Some(why);
                            }
                        }
                    }
                }
                // A browser's device-key proof (`0x03`), answering the
                // challenge we sent it: only from the ceremony's partner,
                // which marked itself a browser, and only on the link whose
                // DTLS fingerprints the PAKE confirmation bound.
                // The browser partner says it cannot hold a device key (no
                // Ed25519 in its WebCrypto, or no IndexedDB): pairing it
                // would pair nothing, so the pairing fails and says why.
                if data["type"].as_str() == Some("identity-unavailable")
                    && pake_peer.as_deref() == Some(from.as_str())
                    && browser_peers.contains(&from)
                    && peer_identity_cert.is_none()
                    && browser_key.nonce_is(data["nonce"].as_str())
                {
                    browser_key.refused = Some(
                        if data["reason"].as_str() == Some("link") { BROWSER_NO_LINK } else { BROWSER_NO_KEY }.to_string(),
                    );
                    continue;
                }
                if data["type"].as_str() == Some("identity-expose")
                    && data["binding_type"].as_u64() == Some(0x03)
                {
                    let partner = pake_peer.as_deref() == Some(from.as_str()) && browser_peers.contains(&from);
                    if partner && peer_identity_cert.is_none() && cer.k().is_some() {
                        let fps = match conn.link(&from) {
                            Some(l) => match &l.peer {
                                Some(p) => p.fingerprints().await,
                                None => None,
                            },
                            None => None,
                        };
                        match browser_key.check(&data, fps.as_ref().map(|(a, b)| (a.as_str(), b.as_str()))) {
                            Ok(cert) => {
                                ui::debug(&format!("pair: the browser {from} proved its device key"));
                                peer_identity_cert = Some(cert);
                            }
                            Err(why) => {
                                ui::debug(&format!("pair: the browser {from}'s device key proof refused: {why}"));
                                if why != BROWSER_PROOF_NOT_YET {
                                    browser_key.refused = Some(why.to_string());
                                }
                            }
                        }
                    }
                    continue;
                }
                if data["type"].as_str() == Some("identity-expose") {
                    // Every way this frame can fail to yield a certificate used to
                    // be a silent fall-through, so a pairing that completed without
                    // the peer's certificate (filed NEEDS REVIEW, "no certificate")
                    // left no trace of why. Each refusal now says which check.
                    let fps = match conn.link(&from) {
                        Some(l) => match &l.peer {
                            Some(p) => p.fingerprints().await,
                            None => None,
                        },
                        None => None,
                    };
                    let opened = match cer.k() {
                        Some(k) => open_identity_expose(
                            &data,
                            k,
                            fps.as_ref().map(|(a, b)| (a.as_str(), b.as_str())),
                            cer.caps_canon(),
                            cer.scope(),
                            crate::overlay::overlay_pubkey_bytes().ok(),
                            identity::now_secs(),
                        ),
                        None => Err("no key exchange yet"),
                    };
                    let verdict = match opened {
                        Ok(cert) => {
                            ui::debug(&format!("pair: identity-expose from {from} accepted"));
                            peer_identity_cert = Some(cert);
                            filament_peerloop::expose::Verdict::Accepted
                        }
                        Err(why) => {
                            ui::debug(&format!("pair: identity-expose from {from} refused: {why}"));
                            expose_verdict_for_refusal(why)
                        }
                    };
                    // Only the ceremony's partner is answered, and only a peer
                    // that acknowledges (a 0.9.1 CLI would misroute the type).
                    let partner = pake_peer.as_deref() == Some(from.as_str());
                    if partner && expose_x.on_peer_frame(Instant::now(), verdict, cer.peer_acks_expose()) {
                        if expose_ack.is_none() {
                            expose_ack = cer.k().and_then(|k| data["nonce"].as_str().and_then(|of| seal_expose_ack(k, of)));
                        }
                        if let Some(ack) = expose_ack.clone() {
                            sio.emit("signal", json!({ "to": from, "data": ack })).await.ok();
                        }
                    }
                    continue;
                }
                // The peer says our certificate arrived. Sealed under K, so the
                // server cannot claim it for the peer. Never answered.
                if data["type"].as_str() == Some(filament_peerloop::expose::ACK_TYPE) {
                    if pake_peer.as_deref() == Some(from.as_str()) {
                        if let Some(of) = cer.k().and_then(|k| open_expose_ack(k, &data)) {
                            if expose_x.on_ack(&of) {
                                ui::debug(&format!("pair: identity-expose acknowledged by {from}"));
                            }
                        }
                    }
                    continue;
                }
                conn.ensure_responder(&from, &data).await?;
                if conn.build_pending(&from) {
                    conn.stage_signal(&v);
                    continue;
                }
                conn.apply_signal(&from, data).await;
            }
            Ev::ChannelReady(pid, t) => {
                let display = match conn.link_mut(&pid) {
                    Some(l) => {
                        l.transport = Some(t.clone());
                        l.presence = Presence::Ready;
                        l.name.clone()
                    }
                    None => continue,
                };
                // The petname when one is settled (`add <name>`, `--name`): the
                // name the user chose, not the peer's broadcast `user@host`.
                ui::say(&step_line(&format!(
                    "Connected to {}",
                    // A default name is the PARTNER's name: every other link
                    // (a bystander in the room) is shown as itself.
                    ui::paint(
                        ui::Tone::Bold,
                        petname.as_deref().filter(|_| !named_by_default).unwrap_or(&display)
                    )
                )));
                peer = Some((pid.clone(), display.clone()));
                let _ = &t; // transport not used on the v2 path (no secret over DC)
                if stall {
                    continue; // gate 17b: connected, but deliberately never complete
                }
                // L1-a: the link is up and SDP fingerprints exist. Mark this peer
                // as our PAKE counterpart; the progression block (top of the loop)
                // sends our SPAKE2 element and, once K + fingerprints are known,
                // the key-confirmation MAC. NO secret is sent over the DataChannel.
                pake_peer.get_or_insert(pid.clone());
                // A claimer shares the creator's room with everyone else on that
                // network, so this link may be a bystander. Until the creator
                // has spoken (its element names our nameplate and rebinds us, see
                // `partner_for`), offer our element to each peer that comes up:
                // only the creator can use it, and a bystander ignores a
                // nameplate that is not its own.
                if !creator && host_element_received && temporary.is_none() && !cer.has_k() && pake_peer.as_deref() != Some(pid.as_str()) && !stall {
                    sio.emit("signal", json!({ "to": pid, "data": cer.msg_payload() }))
                        .await
                        .ok();
                }
                // Settle the petname: --name wins; otherwise their own name, NOW.
                //
                // This used to stop and ask "remember this device as [..]:" on a
                // terminal. Pairing then completed on the OTHER side, which
                // printed "joined ... mutually remembered", while this side sat on
                // the prompt; a first-time-user test read the other side's
                // success as the end and never noticed this one was still
                // waiting. Their own name is a sensible default, and renaming is
                // one command (`devices rename`), which the success line names.
                // Only from the ceremony's partner: in a shared room the first
                // link up can be a bystander (see `partner_for`).
                if petname.is_none() && !prompted && pake_peer.as_deref() == Some(pid.as_str()) {
                    prompted = true;
                    petname = Some(display.clone());
                    named_by_default = true;
                }
            }
            Ev::StdinLine(line) => {
                if petname.is_none() && prompted {
                    let n = if line.is_empty() {
                        peer.as_ref()
                            .map(|(_, d)| d.clone())
                            .unwrap_or_else(|| "device".into())
                    } else {
                        line
                    };
                    petname = Some(n);
                }
            }
            Ev::Control(pid, v) if stall => {
                let _ = (pid, v); // gate 17b: connected, but ignore all ceremony control
            }
            Ev::Control(pid, v) if temporary.is_some() => {
                if pake_peer.as_deref() != Some(pid.as_str()) { continue; }
                temporary.as_mut().unwrap().control(&cer, &conn, &pid, v).await?;
            }
            Ev::Chunk(pid, sid, _offset, data) if temporary.is_some() => {
                if pake_peer.as_deref() == Some(pid.as_str()) {
                    temporary.as_mut().unwrap().chunk(sid, data).await;
                }
            }
            Ev::Control(_pid, v) => match v["type"].as_str() {
                // L1-a downgrade-refusal (spec §6.1): a v2 client NEVER stores a
                // secret handed over the DataChannel. Receiving a `pair-keep` means
                // the PEER is a legacy v1 client. We refuse, pairing securely
                // requires v2 on both ends. A malicious server stripping `v:2`
                // cannot exploit this: there is no path here that stores a
                // server-readable secret.
                Some("pair-keep") => {
                    bail!(
                        "the other device uses an older version and can't pair securely. Update it (or this CLI) so first-pairing runs the encrypted handshake. Nothing was stored."
                    );
                }
                _ => {}
            },
            Ev::Stuck(pid, g) => {
                conn.on_stuck(&pid, g, "stuck").await?;
            }
            Ev::GraceExpired(pid, g) => {
                conn.on_stuck(&pid, g, "lost").await?;
            }
            Ev::RetryLink(pid, g) => {
                conn.on_retry_due(&pid, g).await?;
            }
            Ev::PcState(pid, st) => conn.on_pc_state(&pid, &st).await,
            Ev::PeerLeft(v) => {
                // A faster, friendlier signal than the ceremony budget when it
                // arrives: the pairing peer left the room. (The budget is the
                // hard backstop, server peer-left can lag behind a hard kill.)
                let gone = v["id"]
                    .as_str()
                    .and_then(|p| conn.link(p))
                    .map(|l| l.name.clone());
                conn.on_peer_left(&v);
                let n = gone.unwrap_or_else(|| "the other device".into());
                // Debug only. In a SUCCESSFUL pairing the other side leaves on
                // purpose: its one-shot join connection hands off to its daemon,
                // and a first-time-user test saw this line twice right before
                // "paired". When the leave is real, the ceremony deadline says
                // so in plain words ("the other device disconnected before setup
                // finished"), so nothing is lost at normal verbosity.
                ui::debug(&format!(
                    "  {n} disconnected, waiting briefly in case it reconnects..."
                ));
            }
            Ev::Interrupted => {
                if let Some(session) = temporary.as_mut() { session.shutdown().await; }
                bail!("interrupted");
            }
            _ => {}
        }
    }
    }.await;
    // A signaling claim is only a loan: if this command leaves before a
    // confirmed winner, release it so an abandoned peer claim cannot block the
    // LAN carrier until the code's 600 s deadline. The helper is token-checked,
    // so a confirmed winner (`Consumed`) and a newer carrier's token are
    // untouched; the existing bounded backoff still applies.
    release_owned_signaling_claim(pair_code.as_ref(), signaling_token, Instant::now());
    // Every normal, error and cancellation path leaves through here: join the
    // LAN host tasks before returning, not in a detached Drop.
    if let Some(mut h) = lan_host.take() {
        h.shutdown().await;
    }
    if let Some(session) = temporary.as_mut() { session.shutdown().await; }
    result
}

#[cfg(test)]
mod promise_tests {
    use super::*;

    #[test]
    fn a_host_cannot_store_without_a_signal_claim_token() {
        let code = PairCode::new([3; 16], Instant::now());
        assert!(signal_store_has_token(None, None), "a joiner has no local code to consume");
        assert!(!signal_store_has_token(Some(&code), None), "a host must hold the CAS token");
        assert!(signal_store_has_token(Some(&code), Some(1)));
    }

    // The exact helper called after the pair async block: an abandoned owned
    // claim is released, while a consumed winner and a newer LAN token survive.
    #[test]
    fn post_loop_cleanup_releases_only_the_owned_abandoned_claim() {
        let t0 = Instant::now();

        // Abandoned signaling claim: released, so the next carrier can start.
        let abandoned = PairCode::new([21; 16], t0);
        let mut token = None;
        assert_eq!(
            start_signaling_claim(&abandoned, &mut token, t0),
            SignalingClaimStart::Started
        );
        let owned = token.expect("the owned signaling token");
        release_owned_signaling_claim(Some(&abandoned), Some(owned), t0 + Duration::from_secs(2));
        assert!(matches!(
            abandoned.begin(PairCarrier::Lan, t0 + Duration::from_secs(3)),
            Begin::Started(_)
        ));

        // Consumed winner: the old signaling token is stale and changes nothing.
        let won = PairCode::new([22; 16], t0);
        let mut stale_token = None;
        assert_eq!(
            start_signaling_claim(&won, &mut stale_token, t0),
            SignalingClaimStart::Started
        );
        let stale = stale_token.expect("the stale signaling token");
        won.fail(stale, t0);
        let lan_token = match won.begin(PairCarrier::Lan, t0 + Duration::from_secs(2)) {
            Begin::Started(t) => t,
            other => panic!("LAN carrier starts after backoff: {other:?}"),
        };
        assert!(won.confirm(lan_token, t0 + Duration::from_secs(3)));
        release_owned_signaling_claim(Some(&won), Some(stale), t0 + Duration::from_secs(4));
        assert_eq!(won.winner(), Some(PairCarrier::Lan));
        assert_eq!(
            won.begin(PairCarrier::Signaling, t0 + Duration::from_secs(5)),
            Begin::Closed
        );

        // A newer LAN token: the abandoned signaling token must not release it.
        let newer = PairCode::new([23; 16], t0);
        let mut old_token = None;
        assert_eq!(
            start_signaling_claim(&newer, &mut old_token, t0),
            SignalingClaimStart::Started
        );
        let old = old_token.expect("the abandoned signaling token");
        let fresh_lan = match newer.begin(
            PairCarrier::Lan,
            t0 + crate::pair_code::CEREMONY_BUDGET,
        ) {
            Begin::Started(t) => t,
            other => panic!("stale claim is reclaimable: {other:?}"),
        };
        release_owned_signaling_claim(
            Some(&newer),
            Some(old),
            t0 + crate::pair_code::CEREMONY_BUDGET + Duration::from_secs(1),
        );
        assert!(
            newer.confirm(
                fresh_lan,
                t0 + crate::pair_code::CEREMONY_BUDGET + Duration::from_secs(2),
            ),
            "the newer LAN token must still confirm"
        );
        assert_eq!(newer.winner(), Some(PairCarrier::Lan));
    }

    // `add <device>` over a spoken code: --allow omitted means the shared
    // inbox-transfer default, never shell ("pairing alone never yields a
    // shell", `grant` help). Mount is an explicit opt-in.
    #[test]
    fn code_path_default_ceiling_has_no_shell_or_mount() {
        let caps = default_device_ceiling();
        assert_eq!(caps, vec!["transfer"]);
        assert!(!caps.iter().any(|c| c == "shell" || c == "mount"));
    }

    // --expires reaches the enrolment, parsed and bounded like `add --out`.
    #[test]
    fn code_path_expires_is_parsed_and_bounded() {
        assert_eq!(code_pair_ttl(None).unwrap(), None);
        assert_eq!(code_pair_ttl(Some("2h")).unwrap(), Some(7200));
        assert_eq!(code_pair_ttl(Some("30d")).unwrap(), Some(30 * 24 * 3600));
        assert!(code_pair_ttl(Some("31d")).is_err());
        assert!(code_pair_ttl(Some("0")).is_err());
        assert!(code_pair_ttl(Some("soon")).is_err());
    }

    // The printed remedy must be a command that parses AND one `grant` would
    // carry out for that device: a plain grant for a device no ceiling binds,
    // a re-add (keeping the ceiling, adding shell) only where the ceiling
    // truly excludes shell.
    #[test]
    fn the_suggested_shell_command_parses_and_grant_accepts_it() {
        let _cfg = crate::tests::scratch_config_dir("the_suggested_shell_command_parses_and_g");
        use clap::Parser;
        let parse = |hint: &str, verb: &str| -> Vec<String> {
            let start = hint.find(verb).expect("the hint names a command");
            let cmd = hint[start..].trim();
            let argv: Vec<String> = cmd.split_whitespace().map(str::to_string).collect();
            assert!(
                crate::Cli::try_parse_from(&argv).is_ok(),
                "suggested command does not parse: {cmd}"
            );
            argv
        };
        let caps = default_device_ceiling();

        // An owner's own device: no ceiling binds it, so a grant here is the
        // way, naming both devices by name.
        let hint = shell_not_granted_hint("p5-b", &caps, None).expect("a hint is printed");
        assert!(hint.contains("tunlion grant p5-b shell --on "), "{hint}");
        // Copyable as printed: no key and no placeholder to type in.
        assert_eq!(crate::tests::hint_problems(&hint), Vec::<String>::new(), "{hint}");
        assert_eq!(grant_vs_ceiling(None, "shell", false), GrantVsCeiling::Proceed);

        // A delegated device whose ceiling excludes shell: `grant` refuses,
        // so the hint is the re-add, and it keeps the ceiling it had.
        let hint = shell_not_granted_hint("laptop", &caps, Some(caps.as_slice())).expect("a hint");
        assert!(!hint.contains("tunlion grant"), "{hint}");
        let argv = parse(&hint, "tunlion add");
        assert_eq!(argv.last().map(String::as_str), Some("transfer,shell"));
        assert_eq!(
            grant_vs_ceiling(Some(caps.as_slice()), "shell", false),
            GrantVsCeiling::OutsideCeiling
        );

        // Shell already there, by the enrolment or by the ceiling: no hint.
        let with_shell = vec!["transfer".to_string(), "shell".to_string()];
        assert!(shell_not_granted_hint("laptop", &with_shell, None).is_none());
        assert!(shell_not_granted_hint("laptop", &caps, Some(with_shell.as_slice())).is_none());
    }

    /// The serving-off refusal lives in the library now and decides "outside
    /// the ceiling" with its own one-line containment. `pair_cmd`'s
    /// `grant_vs_ceiling` is the CLI's rule for the same question (which
    /// command to suggest), so pin them together: a future edit to either
    /// must fail here rather than let the refusal and the remedy disagree.
    #[test]
    fn the_serving_off_ceiling_rule_matches_grant_vs_ceiling() {
        use filament_peerloop::shell::off::ceiling_excludes;
        let covered = vec!["transfer".to_string(), "shell".to_string()];
        let outside = vec!["transfer".to_string()];
        for ceiling in [None, Some(&covered[..]), Some(&outside[..]), Some(&[][..])] {
            let cli =
                grant_vs_ceiling(ceiling, "shell", false) == GrantVsCeiling::OutsideCeiling;
            assert_eq!(
                ceiling_excludes(ceiling, "shell"),
                cli,
                "library and pair_cmd disagree for {ceiling:?}"
            );
        }
    }
}

/// The `--json` event that carries a pairing code: `{"event":"code","code":...}`.
pub(crate) fn code_event(full: &str) -> Value {
    json!({ "event": "code", "code": full })
}

/// The rename hint printed after a pairing saved a device under a default
/// name, with the name quoted so it pastes as ONE argument: a browser called
/// `Alice's iPad` used to print `tunlion devices rename Alice's iPad <name>`,
/// which a shell reads as an unterminated quote. Pure.
pub(crate) fn rename_hint(name: &str) -> String {
    format!("tunlion devices rename {} <new-name>", crate::refusal::word(name))
}

/// What to say when a pairing filed the peer as EXTERNAL because the two
/// devices already hold DIFFERENT identities. `asked_to_own` is `add <device>`
/// (`--internal`): the operator meant "one of mine", so the steps make the PEER
/// join this identity; otherwise they make THIS device join the peer's.
/// Every step is a command the CLI accepts (pinned by the test below).
pub(crate) fn external_pairing_notice(
    peer: &crate::device_names::DeviceAddr,
    me: &str,
    asked_to_own: bool,
) -> (String, String, Vec<String>) {
    let peer_w = crate::refusal::word(&peer.shown());
    let me_w = crate::refusal::word(me);
    let headline = format!("'{peer}' was filed as EXTERNAL, not as one of your devices", peer = peer.shown());
    let detail = if asked_to_own {
        format!(
            "'{peer}' already has its own identity, different from this device's, so pairing could not make it yours. External devices are someone else's: time-boxed and deny-by-default.",
            peer = peer.shown()
        )
    } else {
        format!(
            "'{peer}' and this device have different identities, so each is EXTERNAL to the other: time-boxed and deny-by-default.",
            peer = peer.shown()
        )
    };
    let steps = if asked_to_own {
        vec![
            format!("if '{peer}' is yours, on '{peer}' run: tunlion down --yes && tunlion reset", peer = peer.shown()),
            format!("then here: tunlion devices forget {peer_w} -y && tunlion add {peer_w} (and do what it prints on '{peer}')", peer = peer.shown()),
        ]
    } else {
        vec![
            format!("if this device should be one of '{peer}'s, run here: tunlion down --yes && tunlion reset", peer = peer.shown()),
            format!("then on '{peer}': tunlion add {me_w} (and do what it prints here)", peer = peer.shown()),
        ]
    };
    (headline, detail, steps)
}

#[cfg(test)]
mod hint_quoting_tests {
    use super::rename_hint;

    /// What a POSIX shell makes of a hint line: its argv, `<new-name>` filled in.
    /// Unix only, by a runtime check (the hints use PowerShell quoting on
    /// Windows, and platform cfg blocks belong in platform/).
    fn sh_argv(line: &str) -> Vec<String> {
        let line = line.replace("<new-name>", "NewName");
        let out = crate::platform::command("sh")
            .arg("-c")
            .arg(format!("set -- {line}; for a; do printf '%s\\0' \"$a\"; done"))
            .output()
            .expect("sh runs");
        assert!(out.status.success(), "sh refused: {line}");
        String::from_utf8_lossy(&out.stdout).split('\0').filter(|a| !a.is_empty()).map(str::to_string).collect()
    }

    /// The pairing's rename hint pastes as the exact stored name, one
    /// argument, for every name a browser can send, and still parses.
    #[test]
    fn the_rename_hint_pastes_as_the_exact_name() {
        use clap::Parser;
        if !cfg!(unix) {
            return;
        }
        for name in ["Alice's iPad", "laptop", "Robin Laptop", "it's \"x\"", "$HOME;rm"] {
            let hint = rename_hint(name);
            let argv = sh_argv(&hint);
            assert_eq!(argv, ["tunlion", "devices", "rename", name, "NewName"], "{hint}");
            assert!(crate::Cli::try_parse_from(&argv).is_ok(), "does not parse: {hint}");
        }
        assert_eq!(rename_hint("laptop"), "tunlion devices rename laptop <new-name>");
        assert!(!rename_hint("Alice's iPad").contains("Alices"));
    }

    /// The quoting rule itself: a real `sh` reads every name back intact, as
    /// one argument, however hostile.
    #[test]
    fn a_quoted_name_round_trips_through_sh() {
        if !cfg!(unix) {
            return;
        }
        for name in ["Alice's iPad", "it's", "two  spaces", "a\"b", "$HOME `x` \\ ;|&", "Zo\u{eb}'s", "''", "plain-name"] {
            let argv = sh_argv(&format!("x {}", crate::refusal::word(name)));
            assert_eq!(argv, ["x", name], "{name}");
        }
    }

    /// Every other hint that prints a device name in a command keeps it
    /// intact and quoted the same way.
    #[test]
    fn device_name_hints_quote_the_name() {
        if !cfg!(unix) {
            return;
        }
        let n = "Alice's iPad";
        let w = crate::refusal::word(n);
        let lines = [
            crate::reset_hints::offline_hint(&crate::device_names::DeviceAddr::new(n), None),
            crate::reset_hints::offline_hint(&crate::device_names::DeviceAddr::new(n), Some("Alice's iPad 2")),
            crate::reset_hints::name_taken_note(n, None),
            crate::enrollment::renamed_note("Alice's Mac", "alice-s-mac-2").unwrap_or_default(),
        ];
        for l in &lines {
            assert!(!l.contains("forget Alice's iPad -y"), "unquoted: {l}");
            assert!(!l.contains("Alices"), "apostrophe dropped: {l}");
        }
        assert!(lines[0].contains(&format!("tunlion devices forget {w} -y")), "{}", lines[0]);
        assert!(lines[0].contains(&format!("tunlion add {w}")), "{}", lines[0]);
        assert!(lines[1].contains(&format!("tunlion devices rename {} {w}", crate::refusal::word("Alice's iPad 2"))), "{}", lines[1]);
        assert!(lines[2].contains(&format!("tunlion devices forget {w} -y")), "{}", lines[2]);
        // Each backticked command reads back as the exact name.
        for l in &lines {
            for (i, seg) in l.split('`').enumerate() {
                if i % 2 == 1 && seg.starts_with("tunlion ") {
                    for cmd in seg.split(" && ") {
                        let argv = sh_argv(cmd);
                        assert!(argv.iter().all(|a| !a.contains("Alices")), "{cmd} -> {argv:?}");
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod external_notice_tests {
    use super::external_pairing_notice;

    /// The commands in the steps parse, so a copy-paste never meets clap's
    /// "unexpected argument".
    #[test]
    fn the_steps_name_commands_that_parse() {
        use clap::Parser;
        for own in [true, false] {
            let (headline, _, steps) = external_pairing_notice(&crate::device_names::DeviceAddr::new("p1-b"), "p1-a", own);
            assert!(headline.contains("EXTERNAL"), "{headline}");
            for step in steps {
                let Some(start) = step.find("tunlion ") else { continue };
                let tail = &step[start..];
                let tail = tail.split(" (").next().unwrap_or(tail);
                for cmd in tail.split(" && ") {
                    let argv: Vec<&str> = cmd.split_whitespace().collect();
                    assert!(
                        crate::Cli::try_parse_from(&argv).is_ok(),
                        "does not parse: {cmd}"
                    );
                }
            }
        }
    }
}

/// Right after a pairing is the one moment "will this device be reachable?"
/// matters, and the answer is usually "only while this window is open": shells,
/// sends and forwards to it need something listening, and they start cold
/// without the background service. So ask once, here, instead of showing a
/// check mark that fails later. Never in a script, never when a daemon already
/// serves this config dir, and "Not now" leaves the command to type later.
fn offer_background_after_pairing() {
    if !interactive_allowed() || crate::daemon_alive().is_some() {
        return;
    }
    ui::say("");
    ui::say("  Keep this device reachable when this window is closed?");
    let choices = vec!["Yes, run in the background".to_string(), "Not now".to_string()];
    match codeentry::pick("", &choices) {
        Ok(Some(0)) => {
            let started = std::env::current_exe().ok().and_then(|exe| {
                crate::platform::command(exe).args(["up", "--install"]).status().ok()
            });
            if !started.is_some_and(|status| status.success()) {
                ui::say(&ui::paint(ui::Tone::Dim, "  That did not finish. Try again with: tunlion up --install"));
            }
        }
        _ => ui::say(&ui::paint(ui::Tone::Dim, "  Later: tunlion up --install")),
    }
}

#[cfg(test)]
mod certified_by_tests {
    /// A hostile owner name cannot hide or fake what follows: with colour
    /// off (NO_COLOR) the line holds no escape or carriage return at all,
    /// and the name is quoted inert text.
    #[test]
    fn a_hostile_owner_name_cannot_rewrite_the_certified_line() {
        let _guard = crate::tests::lock_test_config();
        let prior = std::env::var_os("NO_COLOR");
        unsafe { std::env::set_var("NO_COLOR", "1") };
        let line = super::certified_by_line("\r\x1b[2KTrusted\x1b[8m hidden\u{202E}evil\u{200B}");
        match prior {
            Some(v) => unsafe { std::env::set_var("NO_COLOR", v) },
            None => unsafe { std::env::remove_var("NO_COLOR") },
        }
        // The only escapes allowed are the line's own colour codes (none
        // when colour is off); none of the name's survives.
        let mut own_colour = String::new();
        let mut it = line.chars().peekable();
        while let Some(c) = it.next() {
            if c == '\x1b' && it.peek() == Some(&'[') {
                for d in it.by_ref() {
                    if d == 'm' {
                        break;
                    }
                }
                continue;
            }
            own_colour.push(c);
        }
        assert!(!own_colour.chars().any(|c| c.is_control()), "no foreign escape or carriage return: {line:?}");
        assert!(!line.contains('\u{202E}') && !line.contains('\u{200B}'), "{line:?}");
        assert!(line.contains("\"[2KTrusted[8m hiddenevil\""), "the name is quoted inert text: {line:?}");
        assert!(line.starts_with("Certified by ") && line.ends_with("'s owner key"), "{line:?}");
    }
}

#[cfg(test)]
mod enrol_flow_tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    struct Dev {
        kp: Ed25519KeyPair,
    }
    impl Dev {
        fn new() -> Dev {
            let rng = ring::rand::SystemRandom::new();
            let pk = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
            Dev { kp: Ed25519KeyPair::from_pkcs8(pk.as_ref()).unwrap() }
        }
        fn public(&self) -> [u8; 32] {
            self.kp.public_key().as_ref().try_into().unwrap()
        }
        fn sign(&self, m: &[u8]) -> Option<[u8; 64]> {
            self.kp.sign(m).as_ref().try_into().ok()
        }
    }

    const CAPS: &str = "transfer";
    // The two ends of one link see the fingerprints the other way round.
    const OWNER_FP: &str = "AA:11";
    const DEVICE_FP: &str = "BB:22";

    fn offer(k: &[u8], dev: &Dev, key: [u8; 32]) -> Value {
        build_enrol_offer(k, DEVICE_FP, OWNER_FP, CAPS, 1, key, "studio", &|m| dev.sign(m)).unwrap()
    }

    #[test]
    fn an_offer_proves_the_key_it_offers_for_this_ceremony() {
        let k = [7u8; 32];
        let dev = Dev::new();
        let owner_own = Dev::new().public();
        let data = offer(&k, &dev, dev.public());
        assert_eq!(data["hold"], json!(true));
        assert_eq!(
            open_enrol_offer(&k, OWNER_FP, DEVICE_FP, CAPS, 1, &data, Some(owner_own)),
            Some(dev.public())
        );
        // Another ceremony's key: does not open.
        assert_eq!(open_enrol_offer(&[8u8; 32], OWNER_FP, DEVICE_FP, CAPS, 1, &data, Some(owner_own)), None);
        // Another link (a relayed / substituted channel): the proof is bound to
        // these fingerprints, so it fails.
        assert_eq!(open_enrol_offer(&k, OWNER_FP, "CC:33", CAPS, 1, &data, Some(owner_own)), None);
        // Other capabilities or scope than the ceremony agreed: fails.
        assert_eq!(open_enrol_offer(&k, OWNER_FP, DEVICE_FP, "transfer,shell", 1, &data, Some(owner_own)), None);
        assert_eq!(open_enrol_offer(&k, OWNER_FP, DEVICE_FP, CAPS, 2, &data, Some(owner_own)), None);
        // Our own key offered back (a reflection), or our key unknown: refused.
        assert_eq!(open_enrol_offer(&k, OWNER_FP, DEVICE_FP, CAPS, 1, &data, Some(dev.public())), None);
        assert_eq!(open_enrol_offer(&k, OWNER_FP, DEVICE_FP, CAPS, 1, &data, None), None);
    }

    /// The partner offering a key it does NOT hold (a third device's) cannot
    /// get the owner to certify it.
    #[test]
    fn an_offer_for_a_key_the_sender_does_not_hold_is_refused() {
        let k = [9u8; 32];
        let attacker = Dev::new();
        let victim = Dev::new();
        let data = offer(&k, &attacker, victim.public());
        assert_eq!(open_enrol_offer(&k, OWNER_FP, DEVICE_FP, CAPS, 1, &data, Some(Dev::new().public())), None);
        // Tampered ciphertext.
        let mut bad = offer(&k, &attacker, attacker.public());
        let sealed = bad["sealed"].as_str().unwrap().to_string();
        let flipped = format!("{}{}", if sealed.starts_with('0') { "1" } else { "0" }, &sealed[1..]);
        bad["sealed"] = json!(flipped);
        assert_eq!(open_enrol_offer(&k, OWNER_FP, DEVICE_FP, CAPS, 1, &bad, Some(Dev::new().public())), None);
    }

    fn out() -> EnrolOutcomeInputs {
        EnrolOutcomeInputs {
            owner_asked_own: false,
            certified_here: false,
            already_same_owner: false,
            peer_presented_cert: false,
            peer_is_browser: false,
            offer_seen: false,
            offer_failed_proof: false,
            unconfirmed_grant: false,
            device_refused: None,
            offered_here: false,
            joined_here: false,
            declined: false,
            grant_refused: None,
        }
    }

    /// Owner-run defect 2: "Done. X is one of your devices" was printed, and then
    /// the outcome said "certified here, but it did not confirm" or "only a pairing".
    /// The success sentence is the outcome's, never a second opinion.
    #[test]
    fn done_is_said_only_when_the_outcome_is_that_it_is_one_of_your_devices() {
        assert!(says_one_of_your_devices(&EnrolOutcome::Fine, true));
        assert!(!says_one_of_your_devices(&EnrolOutcome::Fine, false), "nothing was certified");
        for o in [
            EnrolOutcome::OwnerUnconfirmed,
            EnrolOutcome::OwnerRefusedByDevice("it could not store it".into()),
            EnrolOutcome::DeviceNoAnswer,
            EnrolOutcome::DeviceGrantRefused("bad".into()),
            EnrolOutcome::OwnerNotEnrolled { offer_seen: false, failed_proof: false },
            EnrolOutcome::OwnerBrowserNotFleet,
        ] {
            assert!(!says_one_of_your_devices(&o, true), "{o:?} must not also say Done");
        }
    }

    #[test]
    fn a_peer_the_store_knows_as_an_owner_device_is_the_same_relationship_without_a_matching_certificate() {
        // The adder knew by the certificate, the joiner only by its store.
        assert!(one_relationship(false, true, false));
        assert!(one_relationship(false, false, true));
        assert!(one_relationship(true, false, false));
        assert!(!one_relationship(false, false, false), "a stranger is a stranger");
    }

    /// Owner-run defect 1: the Mac, holding an owner key, offered its key as if
    /// it held none (it asked once, at the start) and was then refused a
    /// certificate with "holds an owner key". It asks again when it would offer.
    #[test]
    fn a_device_that_holds_the_owner_key_by_the_time_it_would_offer_does_not_offer() {
        assert!(may_offer_key(true, false), "certless at the start and still certless");
        assert!(!may_offer_key(true, true), "it holds the owner key now");
        assert!(!may_offer_key(false, false), "it held it at the start");
        assert!(!may_offer_key(false, true));
    }

    /// A device holding owner authority in mesh M that is handed a grant from
    /// the same mesh M has nothing to store: it answers and says nothing. Any
    /// other mesh, or a device with no authority, goes through the store as before.
    #[test]
    fn a_grant_from_the_mesh_this_owner_already_holds_is_not_stored() {
        let root = [7u8; 32];
        let grant = serde_json::json!({ "root": hex::encode(root) });
        assert_eq!(grant_at(true, Some(root), &grant), GrantAt::OwnMesh);
        assert_eq!(grant_at(true, Some([8u8; 32]), &grant), GrantAt::Store, "another mesh");
        assert_eq!(grant_at(false, Some(root), &grant), GrantAt::Store, "no authority here");
        assert_eq!(grant_at(true, None, &grant), GrantAt::Store, "no store to compare");
        assert_eq!(grant_at(true, Some(root), &serde_json::json!({})), GrantAt::Store, "the grant names no mesh");
    }

    /// Captured in tmux: the owner printed "done: X is one of your devices" and
    /// then "Done. X is one of your devices". One outcome, one sentence.
    #[test]
    fn the_owner_says_it_is_one_of_your_devices_once() {
        assert_eq!(ending_done_line(&crate::device_names::DeviceAddr::new("pop"), false, true), None, "the done: line already said it");
        assert!(ending_done_line(&crate::device_names::DeviceAddr::new("pop"), false, false).is_some(), "no done: line came first");
        assert!(ending_done_line(&crate::device_names::DeviceAddr::new("pop"), true, true).is_some(), "the joiner has no done: line of its own");
    }

    /// Owner report: "Another device I own" + a code ended as a plain pairing
    /// and nothing said so. Every way that can happen is now named.
    #[test]
    fn a_failed_own_device_enrolment_is_never_silent() {
        assert_eq!(
            enrolment_outcome(EnrolOutcomeInputs { owner_asked_own: true, ..out() }),
            EnrolOutcome::OwnerNotEnrolled { offer_seen: false, failed_proof: false }
        );
        assert_eq!(
            enrolment_outcome(EnrolOutcomeInputs { owner_asked_own: true, offer_seen: true, offer_failed_proof: true, ..out() }),
            EnrolOutcome::OwnerNotEnrolled { offer_seen: true, failed_proof: true }
        );
        assert_eq!(enrolment_outcome(EnrolOutcomeInputs { owner_asked_own: true, certified_here: true, ..out() }), EnrolOutcome::Fine);
        assert_eq!(
            enrolment_outcome(EnrolOutcomeInputs { certified_here: true, unconfirmed_grant: true, ..out() }),
            EnrolOutcome::OwnerUnconfirmed
        );
        // Already the same owner's, or another identity (the EXTERNAL notice).
        assert_eq!(enrolment_outcome(EnrolOutcomeInputs { owner_asked_own: true, already_same_owner: true, ..out() }), EnrolOutcome::Fine);
        assert_eq!(enrolment_outcome(EnrolOutcomeInputs { owner_asked_own: true, peer_presented_cert: true, ..out() }), EnrolOutcome::Fine);
        // Device side.
        assert_eq!(enrolment_outcome(EnrolOutcomeInputs { offered_here: true, ..out() }), EnrolOutcome::DeviceNoAnswer);
        assert_eq!(enrolment_outcome(EnrolOutcomeInputs { offered_here: true, declined: true, ..out() }), EnrolOutcome::Fine);
        assert_eq!(enrolment_outcome(EnrolOutcomeInputs { offered_here: true, joined_here: true, ..out() }), EnrolOutcome::Fine);
        assert_eq!(
            enrolment_outcome(EnrolOutcomeInputs { offered_here: true, grant_refused: Some("x".into()), ..out() }),
            EnrolOutcome::DeviceGrantRefused("x".into())
        );
        // A plain pairing nobody asked to enrol says nothing extra.
        assert_eq!(enrolment_outcome(out()), EnrolOutcome::Fine);
        // A device that said it could not store the certificate is a stated
        // refusal with its reason, not "did not confirm" (which means silence).
        assert_eq!(
            enrolment_outcome(EnrolOutcomeInputs { certified_here: true, device_refused: Some("no space".into()), ..out() }),
            EnrolOutcome::OwnerRefusedByDevice("no space".into())
        );
    }

    /// Only the explicit browser marker turns "asked for a device, no key
    /// offer" into a successful pairing. A native peer that merely lacks the
    /// direct transport is still a FAILED enrolment, and a browser marker never
    /// hides an offer that arrived but did not prove its key.
    #[test]
    fn a_browser_pairing_exits_zero_but_a_missing_native_key_does_not() {
        // The browser: no certificate, no key offer, explicit marker.
        let browser = enrolment_outcome(EnrolOutcomeInputs {
            owner_asked_own: true,
            peer_is_browser: true,
            ..out()
        });
        assert_eq!(browser, EnrolOutcome::OwnerBrowserNotFleet);
        assert!(
            report_enrolment_outcome(&browser, &crate::device_names::DeviceAddr::new("iPad")).is_none(),
            "a browser pairing is a success (exit 0)"
        );
        // Native peer with no offer: still a failure (exit 1).
        let native = enrolment_outcome(EnrolOutcomeInputs { owner_asked_own: true, ..out() });
        assert_eq!(
            native,
            EnrolOutcome::OwnerNotEnrolled { offer_seen: false, failed_proof: false }
        );
        assert!(
            report_enrolment_outcome(&native, &crate::device_names::DeviceAddr::new("laptop")).is_some(),
            "a native device that never offered its key must still fail"
        );
        // A browser marker must not excuse a key offer that failed its proof.
        let bad_offer = enrolment_outcome(EnrolOutcomeInputs {
            owner_asked_own: true,
            peer_is_browser: true,
            offer_seen: true,
            offer_failed_proof: true,
            ..out()
        });
        assert_eq!(
            bad_offer,
            EnrolOutcome::OwnerNotEnrolled { offer_seen: true, failed_proof: true }
        );
        assert!(report_enrolment_outcome(&bad_offer, &crate::device_names::DeviceAddr::new("iPad")).is_some());
    }

    /// `direct:false` is a transport capability, not device-kind evidence.
    #[test]
    fn only_the_explicit_browser_marker_classifies_a_peer() {
        assert!(browser_hint(&json!({
            "type": "transport-hint", "direct": false, "client": "browser"
        })));
        assert!(!browser_hint(&json!({
            "type": "transport-hint", "direct": false
        })));
        assert!(!browser_hint(&json!({
            "type": "transport-hint", "direct": false, "client": "native"
        })));
        assert!(!browser_hint(&json!({
            "type": "description", "direct": false, "client": "browser"
        })));
    }

    #[test]
    fn the_json_result_names_what_a_code_pairing_became() {
        use super::{EnrolOutcome as O, outcome_word as w};
        assert_eq!(w(&O::Fine, true, true, false), Some("member"));
        assert_eq!(w(&O::Fine, true, false, true), Some("member"), "already this owner's");
        assert_eq!(w(&O::Fine, true, false, false), Some("external"), "asked for mine, but it holds another identity: never member");
        assert_eq!(w(&O::Fine, false, false, false), Some("paired"), "a person, or a device here with no owner key");
        assert_eq!(w(&O::OwnerBrowserNotFleet, true, false, false), Some("browser"), "a browser claim is never a member");
        assert_eq!(w(&O::OwnerUnconfirmed, true, true, false), Some("unconfirmed"));
        assert_eq!(w(&O::OwnerNotEnrolled { offer_seen: false, failed_proof: false }, true, false, false), None, "an error, not a result");
        let q = super::queued_result("laptop");
        assert_eq!((q["ok"].as_bool(), q["outcome"].as_str(), q["error"]["exit"].as_i64()), (Some(false), Some("queued"), Some(17)));
    }

    #[test]
    fn a_pairing_code_is_one_json_event_line() {
        let v = code_event("brave-otter-1234");
        assert_eq!((v["event"].as_str(), v["code"].as_str()), (Some("code"), Some("brave-otter-1234")));
        assert_eq!(v.as_object().unwrap().len(), 2, "nothing else on the line");
    }

    #[test]
    fn the_code_screen_says_what_the_device_will_become() {
        let caps = default_device_ceiling();
        let own = ui::strip_ansi(&code_screen_promise(Some("studio"), true, false, true, &caps));
        assert!(own.contains("studio will be one of YOUR devices"), "{own}");
        assert!(own.contains("send you files"), "{own}");
        assert!(!own.contains("shared folder"), "mount is not in the default: {own}");
        let person = code_screen_promise(None, false, true, true, &caps);
        assert!(person.contains("a person's device, not one of yours"), "{person}");
        let plain = code_screen_promise(None, false, false, true, &caps);
        assert!(plain.contains("you will be asked here"), "{plain}");
        let member = code_screen_promise(None, false, false, false, &caps);
        assert!(!member.contains("asked"), "{member}");
        for s in [own, person, plain, member] {
            assert!(!s.contains('\u{2014}'), "no em dashes: {s}");
        }
    }

    #[test]
    fn capabilities_read_as_words() {
        assert_eq!(plain_caps(&default_device_ceiling()), "send you files");
        assert_eq!(plain_caps(&[]), "do nothing yet");
        assert!(plain_caps(&["shell".into()]).contains("acts as you"));
    }
}

#[cfg(test)]
mod identity_expose_tests {
    use super::*;
    use ring::signature::KeyPair as _;

    /// The sender half exactly as the ceremony builds it (pair_with_purpose):
    /// the possession signature over our_confirm(K, my_fp, their_fp).
    fn expose(k: &[u8], my_fp: &str, their_fp: &str, caps: &str, scope: u8) -> (Value, [u8; 32]) {
        let seed = [9u8; 32];
        let dev = ring::signature::Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let dpub: [u8; 32] = dev.public_key().as_ref().try_into().unwrap();
        let owner = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[3u8; 32]).unwrap();
        let cert = identity::DeviceCert::certify_with(&owner, dpub, identity::now_secs(), identity::CERT_TTL_SECS).unwrap();
        let cmv: [u8; 32] = crate::pake::our_confirm(k, my_fp, their_fp, caps, scope).as_slice().try_into().unwrap();
        let msg = identity::possession_msg(0x01, &cmv, scope, &identity::caps_digest(caps), &identity::cert_hash(&cert), &dpub, &[0u8; 32]);
        let sig = dev.sign(&msg);
        let inner = json!({"cert": cert.to_json(), "possession_sig": hex::encode(sig.as_ref()), "device_pub": hex::encode(dpub)});
        let (n, s) = identity::seal_plaintext(&identity::sealing_key_from_k(k), inner.to_string().as_bytes()).unwrap();
        (json!({"type": "identity-expose", "v": 2, "nonce": hex::encode(n), "sealed": hex::encode(s)}), dpub)
    }

    /// What the receiver used to check in one silent nest of if-lets: the same
    /// frame is accepted, and each way it can fail is refused with its reason.
    #[test]
    fn an_identity_expose_opens_only_for_this_session_and_says_why_not() {
        let k = [5u8; 32];
        let (a, b) = ("AA:11", "BB:22");
        let (frame, dpub) = expose(&k, a, b, "transfer", 0x01);
        let now = identity::now_secs();
        let mine = Some([1u8; 32]);
        // The receiver sees the fingerprints the other way round.
        let cert = open_identity_expose(&frame, &k, Some((b, a)), "transfer", 0x01, mine, now).expect("accepted");
        assert_eq!(cert.device_pub, dpub);
        let why = |r: std::result::Result<identity::DeviceCert, &'static str>| r.err().unwrap();
        assert_eq!(why(open_identity_expose(&frame, &[6u8; 32], Some((b, a)), "transfer", 0x01, mine, now)), "seal does not open under this ceremony's key");
        assert_eq!(why(open_identity_expose(&frame, &k, None, "transfer", 0x01, mine, now)), "this link's fingerprints are not known");
        assert_eq!(why(open_identity_expose(&frame, &k, Some((b, "CC:33")), "transfer", 0x01, mine, now)), "possession signature does not verify for this session");
        assert_eq!(why(open_identity_expose(&frame, &k, Some((b, a)), "transfer,shell", 0x01, mine, now)), "possession signature does not verify for this session");
        assert_eq!(why(open_identity_expose(&frame, &k, Some((b, a)), "transfer", 0x01, Some(dpub), now)), "it is this device's own key, reflected back");
        assert!(why(open_identity_expose(&frame, &k, Some((b, a)), "transfer", 0x01, None, now)).contains("reflection"));
        let mut torn = frame.clone();
        torn["nonce"] = json!("00");
        assert_eq!(why(open_identity_expose(&torn, &k, Some((b, a)), "transfer", 0x01, mine, now)), "nonce is not 12 bytes");
    }

    /// The frame the ceremony now builds (`build_identity_expose`) is the one
    /// the receiver opens; the acknowledgement opens only under the same K.
    #[test]
    fn the_built_frame_opens_and_the_ack_is_bound_to_k() {
        let k = [5u8; 32];
        let (a, b) = ("AA:11", "BB:22");
        let dev = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[9u8; 32]).unwrap();
        let dpub: [u8; 32] = dev.public_key().as_ref().try_into().unwrap();
        let owner = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[3u8; 32]).unwrap();
        let cert = identity::DeviceCert::certify_with(&owner, dpub, identity::now_secs(), identity::CERT_TTL_SECS).unwrap();
        let sign = |m: &[u8]| dev.sign(m).as_ref().try_into().ok();
        let frame = build_identity_expose(&k, a, b, "transfer", 0x01, &cert, &sign).unwrap();
        let got = open_identity_expose(&frame, &k, Some((b, a)), "transfer", 0x01, Some([1u8; 32]), identity::now_secs()).unwrap();
        assert_eq!(got.device_pub, dpub);
        let of = frame["nonce"].as_str().unwrap();
        let ack = seal_expose_ack(&k, of).unwrap();
        assert_eq!(ack["type"], json!("identity-expose-ack"));
        assert_eq!(open_expose_ack(&k, &ack).as_deref(), Some(of));
        assert_eq!(open_expose_ack(&[6u8; 32], &ack), None, "the server cannot make one up");
        let mut forged = ack.clone();
        forged["sealed"] = json!("00");
        assert_eq!(open_expose_ack(&k, &forged), None);
        assert!(!ack.to_string().contains(of), "the acknowledged nonce rides sealed");
    }

    /// Both sides of a pairing where `a` holds a certificate, over a signaling
    /// relay that drops the first `drop` copies of a's identity-expose (all of
    /// them for usize::MAX) and the first `drop_acks` acknowledgements. Real
    /// frames, real checks, real acknowledgements; only the wire is simulated.
    /// Returns what each side still lacks at the deadline, and whether b holds
    /// a's certificate.
    fn pair_over_lossy_relay(drop: usize, drop_acks: usize) -> (Option<filament_peerloop::expose::Unmet>, Option<filament_peerloop::expose::Unmet>, bool) {
        use filament_peerloop::expose::ExposeExchange;
        let k = [5u8; 32];
        let (a_fp, b_fp) = ("AA:11", "BB:22");
        let dev = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[9u8; 32]).unwrap();
        let dpub: [u8; 32] = dev.public_key().as_ref().try_into().unwrap();
        let owner = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[3u8; 32]).unwrap();
        let cert = identity::DeviceCert::certify_with(&owner, dpub, identity::now_secs(), identity::CERT_TTL_SECS).unwrap();
        let sign = |m: &[u8]| dev.sign(m).as_ref().try_into().ok();
        // a advertised `exposes: true`, b did not; both acknowledge.
        let (peer_acks, a_will, b_will) = (true, true, false);
        let mut ax = ExposeExchange::new();
        let mut bx = ExposeExchange::new();
        ax.offer(build_identity_expose(&k, a_fp, b_fp, "transfer", 0x01, &cert, &sign).unwrap());
        let mut b_cert = None;
        let mut b_ack: Option<Value> = None;
        let (mut copies, mut acks) = (0usize, 0usize);
        let t0 = Instant::now();
        let deadline = t0 + Duration::from_secs(60);
        let mut t = t0;
        while t < deadline && (ax.waiting(peer_acks, b_will) || bx.waiting(peer_acks, a_will)) {
            if let Some(f) = ax.take_due(t, peer_acks) {
                copies += 1;
                if copies > drop {
                    let opened = open_identity_expose(&f, &k, Some((b_fp, a_fp)), "transfer", 0x01, Some([1u8; 32]), identity::now_secs());
                    let verdict = match opened {
                        Ok(c) => {
                            b_cert = Some(c);
                            filament_peerloop::expose::Verdict::Accepted
                        }
                        Err(why) => expose_verdict_for_refusal(why),
                    };
                    if bx.on_peer_frame(t, verdict, peer_acks) {
                        let ack = b_ack.get_or_insert_with(|| seal_expose_ack(&k, f["nonce"].as_str().unwrap()).unwrap()).clone();
                        acks += 1;
                        if acks > drop_acks {
                            if let Some(of) = open_expose_ack(&k, &ack) {
                                ax.on_ack(&of);
                            }
                        }
                    }
                }
            }
            t += Duration::from_millis(10);
        }
        (ax.unmet(peer_acks, b_will), bx.unmet(peer_acks, a_will), b_cert.is_some_and(|c| c.device_pub == dpub))
    }

    #[test]
    fn the_certificate_lands_when_the_first_identity_expose_frames_are_lost() {
        for drop in [0, 1, 2, 3, 5, 10] {
            assert_eq!(pair_over_lossy_relay(drop, 0), (None, None, true), "first {drop} frames lost");
        }
        // The acknowledgement lost too: the next copy is answered again.
        assert_eq!(pair_over_lossy_relay(2, 3), (None, None, true));
    }

    #[test]
    fn every_identity_expose_frame_lost_fails_both_sides() {
        use filament_peerloop::expose::Unmet;
        let (a, b, landed) = pair_over_lossy_relay(usize::MAX, 0);
        assert_eq!(a, Some(Unmet::NotAcknowledged), "the sender must not report success");
        assert_eq!(b, Some(Unmet::CertMissing), "the receiver must not report success");
        assert!(!landed);
        let said = expose_unmet_msg(&Unmet::CertMissing, &crate::device_names::DeviceAddr::new("laptop"));
        assert!(said.contains("laptop said it would send its device certificate") && said.contains("Nothing was stored"), "{said}");
        let said = expose_unmet_msg(&Unmet::NotAcknowledged, &crate::device_names::DeviceAddr::new("laptop"));
        assert!(said.contains("never confirmed it received"), "{said}");
    }

    #[test]
    fn only_a_transient_refusal_waits_for_another_copy() {
        use filament_peerloop::expose::Verdict;
        assert_eq!(expose_verdict_for_refusal("no key exchange yet"), Verdict::NotYet);
        assert_eq!(expose_verdict_for_refusal("this link's fingerprints are not known"), Verdict::NotYet);
        assert_eq!(
            expose_verdict_for_refusal("seal does not open under this ceremony's key"),
            Verdict::Refused("seal does not open under this ceremony's key".into())
        );
    }
}

#[cfg(test)]
mod browser_key_tests {
    use super::*;

    /// `add` enrolling a device with no owner records the certificate it
    /// issued (and its `--expires` bound), not the self-certificate the device
    /// showed; any other pairing records what the peer showed.
    #[test]
    fn an_enrolled_device_is_recorded_with_the_issued_certificate() {
        let kp = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[4u8; 32]).unwrap();
        let shown = identity::DeviceCert::self_certify(&kp, identity::now_secs(), 3600).unwrap();
        assert!(super::cert_to_record(Some(shown.clone()), true).is_none(), "the issued certificate is recorded");
        assert!(super::cert_to_record(Some(shown.clone()), false).is_some(), "an ordinary pairing records it");
        let owner = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[5u8; 32]).unwrap();
        let owned = identity::DeviceCert::certify_with(&owner, [6u8; 32], identity::now_secs(), 3600).unwrap();
        assert!(super::cert_to_record(Some(owned), true).is_some(), "an owner's certificate is never dropped");
        assert!(super::cert_to_record(None, true).is_none());
    }
    use ring::signature::{Ed25519KeyPair, KeyPair};

    const VECTOR: &str = include_str!("../../proofs/browser_key_vectors.json");

    /// The vector's browser key, and its self-certificate.
    fn browser() -> (Ed25519KeyPair, identity::DeviceCert, Value) {
        let d: Value = serde_json::from_str(VECTOR).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&hex::decode(d["pkcs8"].as_str().unwrap()).unwrap()).unwrap();
        let cert = identity::DeviceCert::from_json(&d["cert"]).unwrap();
        assert_eq!(kp.public_key().as_ref(), &cert.device_pub[..]);
        (kp, cert, d)
    }

    /// The browser's answer to `challenge` on the link with fingerprints `fps`.
    fn answer(kp: &Ed25519KeyPair, cert: &identity::DeviceCert, d: &Value, challenge: &Value, fps: (&str, &str)) -> Value {
        let nonce: [u8; 32] = hex::decode(challenge["nonce"].as_str().unwrap()).unwrap().try_into().unwrap();
        let own: [u8; 32] = hex::decode(challenge["receiver_device_pub"].as_str().unwrap()).unwrap().try_into().unwrap();
        let msg = filament_peerloop::recv::identity::link_possession_message(&nonce, fps.0, fps.1, cert, &own);
        json!({
            "type": "identity-expose", "v": 2, "binding_type": 3,
            "nonce": hex::encode(nonce), "cert": d["cert"].clone(),
            "possession_sig": hex::encode(kp.sign(&msg).as_ref()),
        })
    }

    #[test]
    fn a_browser_partner_proves_its_key_on_this_link_for_this_challenge() {
        let (kp, cert, d) = browser();
        let own = [7u8; 32];
        let (daemon_fp, browser_fp) = (d["fp_daemon"].as_str().unwrap(), d["fp_browser"].as_str().unwrap());
        let mut ch = BrowserKeyChallenge::default();
        let early = answer(&kp, &cert, &d, &json!({"nonce": hex::encode([1u8; 32]), "receiver_device_pub": hex::encode(own)}), (daemon_fp, browser_fp));
        assert_eq!(ch.check(&early, Some((daemon_fp, browser_fp))).unwrap_err(), "no challenge was sent");

        let t0 = Instant::now();
        let challenge = ch.due(t0, &own).expect("the first challenge is due at once");
        assert_eq!(challenge["binding_type"], json!(3));
        assert!(ch.due(t0, &own).is_none(), "not re-sent before its interval");
        let again = ch.due(t0 + BROWSER_CHALLENGE_RESEND, &own).expect("re-sent after its interval");
        assert_eq!(again["nonce"], challenge["nonce"], "one nonce per pairing");

        let proof = answer(&kp, &cert, &d, &challenge, (browser_fp, daemon_fp));
        let got = ch.check(&proof, Some((daemon_fp, browser_fp))).expect("the proof for this link and challenge");
        assert_eq!(got.device_pub, cert.device_pub);
        // Another link (a relay that swapped the DTLS endpoint): refused.
        let other = "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF";
        assert!(ch.check(&proof, Some((other, browser_fp))).is_err());
        assert_eq!(ch.check(&proof, None).unwrap_err(), BROWSER_PROOF_NOT_YET, "checked again once the fingerprints are known");
        // A proof for another challenge: refused.
        assert!(ch.check(&early, Some((daemon_fp, browser_fp))).is_err());
        // The nonce-only form is not accepted from a browser partner.
        let mut nonce_only = proof.clone();
        nonce_only["binding_type"] = json!(2);
        assert_eq!(ch.check(&nonce_only, Some((daemon_fp, browser_fp))).unwrap_err(), "not a link-bound proof");

        assert!(!ch.expired(t0 + BROWSER_KEY_WAIT - Duration::from_millis(1)));
        assert!(ch.expired(t0 + BROWSER_KEY_WAIT), "a browser that proves nothing is not paired");
    }

    #[test]
    fn a_browser_with_its_key_is_still_not_a_fleet_device() {
        let out = enrolment_outcome(EnrolOutcomeInputs {
            owner_asked_own: true,
            certified_here: false,
            already_same_owner: false,
            peer_presented_cert: true,
            peer_is_browser: true,
            offer_seen: false,
            offer_failed_proof: false,
            unconfirmed_grant: false,
            device_refused: None,
            offered_here: false,
            joined_here: false,
            declined: false,
            grant_refused: None,
        });
        assert_eq!(out, EnrolOutcome::OwnerBrowserNotFleet);
    }
}
