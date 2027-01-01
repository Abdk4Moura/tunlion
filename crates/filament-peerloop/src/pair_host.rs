//! The host half of `add --for device --via code`, shared by the terminal and
//! the core. This file holds the rules and the one grant builder that half runs
//! on; the CLI and the core both call them, neither keeps a copy.

use std::path::Path;

use anyhow::Context as _;
use base64::Engine as _;
use serde_json::{json, Value};
use tunlion_objects::Object;

use crate::access_store::PersistentAccessStore;
pub use crate::own_confirm::{ANSWER_NO, ANSWER_YES, CONFIRM_EVENT, PERSON_HERE};

/// Signs and records the one `Enrol` a yes buys. The person's consent has
/// already been given on the screen that asked; an implementation proves the
/// owner (a terminal's owner-device key or passkey, a phone's chip key),
/// inserts what it signed into `ps` and persists whatever counter it moved.
/// It asks nothing: a second question here would be a second consent.
pub trait EnrolSigner {
    fn sign_and_record(&self, ps: &mut PersistentAccessStore, enrol: Object) -> anyhow::Result<()>;
}

/// What the grant is made of. Everything a terminal or a phone resolves
/// differently comes in as a value, so the builder reads no global.
pub struct GrantInputs<'a> {
    /// The config directory the owner's stores live in.
    pub config_dir: &'a Path,
    /// The ceremony key the grant is sealed under.
    pub k: &'a [u8],
    /// The device being enrolled.
    pub device: [u8; 32],
    /// How long its certificate lasts; none: the shared default.
    pub cert_ttl: Option<u64>,
    /// The `Enrol` to sign for it, named; none: a device a person already
    /// enrolled, which is delivered the mesh and a certificate and nothing new
    /// is signed.
    pub enrol: Option<Object>,
    /// The owner device's display name, shown to the joining device.
    pub owner_name: &'a str,
    /// This device's own certificate, when it holds one that is not self-made.
    pub own_cert: Option<filament_id::DeviceCert>,
    /// This device's key, to certify itself under the owner key when it holds no cert.
    pub self_device: Option<[u8; 32]>,
    /// The fleet rendezvous secret, created if missing.
    pub fleet_rv: Option<String>,
    pub now: u64,
}

/// Sign the `Enrol` (through `signer`, the one signing door), then seal the
/// grant that gives the device the mesh and its certificate. The only place an
/// owner enrolment is signed for a joining device.
pub fn seal_enrol_grant(
    ps: &mut PersistentAccessStore,
    input: &GrantInputs<'_>,
    signer: &dyn EnrolSigner,
) -> anyhow::Result<Value> {
    if let Some(enrol) = &input.enrol {
        signer.sign_and_record(ps, enrol.clone())?;
    }
    let mesh_frames: Vec<String> = ps
        .store()
        .iter()
        .map(|(_, s)| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s.encode()))
        .collect();
    let mut grant = json!({
        "type": "enrol-grant",
        "owner_name": input.owner_name,
        "mesh_frames": mesh_frames,
        "root": hex::encode(ps.store().root()),
    });
    if let Ok(owner_kp) = crate::owner_authority::load_owner_device_signer(input.config_dir) {
        let ttl = input.cert_ttl.unwrap_or(filament_id::CERT_TTL_SECS);
        let device_cert = filament_id::DeviceCert::certify_with(&owner_kp, input.device, input.now, ttl)
            .map_err(|e| anyhow::anyhow!("certify enrolled device: {e}"))?;
        grant["device_cert"] = device_cert.to_json();
        if let Some(owner_cert) = &input.own_cert {
            grant["owner_cert"] = owner_cert.to_json();
        } else if let Some(self_dev) = input.self_device {
            if let Ok(owner_cert) = filament_id::DeviceCert::certify_with(&owner_kp, self_dev, input.now, ttl) {
                grant["owner_cert"] = owner_cert.to_json();
            }
        }
    }
    if let Some(rv) = &input.fleet_rv {
        grant["fleet_rv"] = json!(rv);
    }
    let sk = filament_id::sealing_key_from_k(input.k);
    let (nonce, sealed) = filament_id::seal_plaintext(&sk, grant.to_string().as_bytes())
        .map_err(|e| anyhow::anyhow!("seal enrol grant: {e}"))
        .context("seal the grant")?;
    Ok(json!({
        "type": "enrol-grant",
        "v": 1,
        "nonce": hex::encode(nonce),
        "sealed": hex::encode(sealed),
    }))
}

/// The joiner's side of the grant: store the mesh it carries, which already
/// holds the owner-signed `Enrol` for this device, so the device is a member
/// the moment this returns. Verified against the mesh root the grant names and
/// refused unless the bundle enrols THIS device. One place for every joiner.
/// Returns whether the grant carried a mesh at all.
pub fn store_granted_mesh(
    config_dir: &Path,
    our_key: &[u8; 32],
    grant: &Value,
    now: u64,
) -> anyhow::Result<bool> {
    let (Some(root_hex), Some(frames)) = (grant["root"].as_str(), grant["mesh_frames"].as_array()) else {
        return Ok(false);
    };
    let root: [u8; 32] = hex::decode(root_hex)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| anyhow::anyhow!("the enrolment carried an invalid mesh root"))?;
    let mut raw = Vec::with_capacity(frames.len());
    for f in frames {
        let s = f.as_str().ok_or_else(|| anyhow::anyhow!("the enrolment carried a malformed frame"))?;
        raw.push(
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(s)
                .map_err(|_| anyhow::anyhow!("the enrolment carried an invalid frame"))?,
        );
    }
    if raw.is_empty() {
        return Ok(false);
    }
    let verifier = tunlion_owner_proof::OwnerVerifier::tunlion();
    crate::access_store::replace_from_join_bundle(config_dir, our_key, root, &raw, now, &verifier)
        .map(|_| true)
}

/// What the owner device does with a certless device's offer of its key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrolOfferDecision {
    /// Ask the person at THIS (owner) device, once: they see the device's name
    /// and full key, and the owner key signs only on their yes.
    Ask,
    /// No person is here, but the operator named this device's key
    /// (`--expect-key`): queue its Enrol for `pending confirm`. Signs nothing.
    Queue,
    /// A person already enrolled this device (signed, confirmed): give it the
    /// mesh. Signs nothing new.
    Deliver,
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
    /// The offering device's key is one the operator named with `--expect-key`.
    pub key_expected: bool,
    /// The offering device is already one of the owner's, by a signed Enrol.
    pub already_enrolled: bool,
}

/// The one rule for turning a pairing into "one of your devices". The owner
/// key signs only on a person's yes at the owner device, who sees the name and
/// the full key; a script queues, and signs nothing. Never from what the other side claims, never in
/// a script, never twice per ceremony. Pure.
pub fn enrol_offer_decision(i: EnrolOfferInputs) -> EnrolOfferDecision {
    if !i.owner_here || !i.offer_opened {
        return EnrolOfferDecision::Decline;
    }
    if i.operator_said_own {
        if i.already_asked {
            return EnrolOfferDecision::Decline;
        }
        if i.already_enrolled {
            return EnrolOfferDecision::Deliver;
        }
        if i.can_ask && i.peer_can_hold {
            return EnrolOfferDecision::Ask;
        }
        return if !i.can_ask && i.key_expected { EnrolOfferDecision::Queue } else { EnrolOfferDecision::Decline };
    }
    if i.operator_said_person || !i.peer_can_hold || !i.can_ask || i.already_asked {
        return EnrolOfferDecision::Decline;
    }
    EnrolOfferDecision::Ask
}







/// One signing the host must run (off its event loop: the owner key may prompt).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignJob {
    /// The peer the grant goes to.
    pub to: String,
    pub device: [u8; 32],
    /// The name the owner confirmed for the device: it goes into the signed Enrol.
    pub name: Option<String>,
    /// The person answered yes at this device: the owner key signs a new Enrol.
    /// False for a device a person already enrolled: the mesh and a certificate
    /// are delivered and nothing new is signed.
    pub asked: bool,
    /// The device holds its answer until it stores the grant and says so.
    pub wait_ack: bool,
}

/// What the host does with one `enrol-offer`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OfferStep {
    /// Busy with this device (a question open, or a signing running): tell it
    /// to hold.
    Hold,
    /// Already answered: send the same answer again, verbatim.
    Replay(Value),
    /// Tell the device to hold, then ask the person once.
    Ask { device: [u8; 32], name: String },
    /// Sign now, no question.
    Sign(SignJob),
    /// No person here: queue the Enrol for `pending confirm`, sign nothing,
    /// answer with `frame`.
    Queue { device: [u8; 32], name: String, frame: Value },
    /// Refuse: send `frame`. `proof_failed` is set when this device holds the
    /// owner key and the offer did not open or its possession proof failed.
    Decline { frame: Value, proof_failed: bool },
}

/// What the host does with the person's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnswerStep {
    /// No question was open.
    None,
    Sign(SignJob),
    Decline(Value),
}

fn decline_frame() -> Value {
    json!({"type": "enrol-decline", "v": 1})
}

/// The owner side of one own-device pairing: the one place that remembers
/// whether the person was asked, what they said, and what was answered. Pure
/// transitions; the caller runs the question and the signing and reports back.
/// `already_asked` is this machine's own memory, not something a caller keeps.
#[derive(Debug, Default)]
pub struct OwnDeviceHost {
    /// The question is on screen: (peer, device, name).
    asking: Option<(String, [u8; 32], String)>,
    /// A signing is running.
    signing: bool,
    /// The answer already given, resent verbatim to a repeated offer.
    answer: Option<Value>,
}

impl OwnDeviceHost {
    pub fn on_offer(&mut self, from: &str, mut i: EnrolOfferInputs, opened: Option<[u8; 32]>, name: &str) -> OfferStep {
        if self.asking.is_some() || self.signing {
            return OfferStep::Hold;
        }
        if let Some(answer) = &self.answer {
            return OfferStep::Replay(answer.clone());
        }
        i.offer_opened = opened.is_some();
        match (enrol_offer_decision(i), opened) {
            (EnrolOfferDecision::Deliver, Some(device)) => {
                self.signing = true;
                OfferStep::Sign(SignJob { to: from.into(), device, name: Some(name.into()), asked: false, wait_ack: i.peer_can_hold })
            }
            (EnrolOfferDecision::Queue, Some(device)) => {
                let frame = decline_frame();
                self.answer = Some(frame.clone());
                OfferStep::Queue { device, name: name.into(), frame }
            }
            (EnrolOfferDecision::Ask, Some(device)) => {
                self.asking = Some((from.into(), device, name.into()));
                OfferStep::Ask { device, name: name.into() }
            }
            _ => {
                let frame = decline_frame();
                self.answer = Some(frame.clone());
                OfferStep::Decline { frame, proof_failed: i.owner_here && opened.is_none() }
            }
        }
    }

    /// The person answered. A yes signs only where the owner key is held.
    pub fn on_answer(&mut self, yes: bool, owner_here: bool) -> AnswerStep {
        let Some((to, device, name)) = self.asking.take() else { return AnswerStep::None };
        if yes && owner_here {
            self.signing = true;
            return AnswerStep::Sign(SignJob { to, device, name: Some(name), asked: true, wait_ack: true });
        }
        let frame = decline_frame();
        self.answer = Some(frame.clone());
        AnswerStep::Decline(frame)
    }

    /// The signing finished; `grant` is what was sent. A failure leaves the
    /// host refusing nothing it has not signed.
    pub fn on_signed(&mut self, grant: Option<Value>) {
        self.signing = false;
        if let Some(g) = grant {
            self.answer = Some(g);
        }
    }

    /// The question is on screen.
    pub fn asking(&self) -> bool {
        self.asking.is_some()
    }

    /// A question or signing is open.
    pub fn busy(&self) -> bool {
        self.asking.is_some() || self.signing
    }
}

/// What the owner device shows before it asks: the device's name, its full
/// key (compared with the joining device's own screen), and what yes does. Pure.
pub fn own_device_question(name: &str, key: &[u8; 32]) -> Vec<String> {
    vec![
        own_device_ask(name),
        format!("  name:  {name}"),
        format!("  key:   {}", crate::owner_words::fingerprint_long(key)),
        format!("  full:  {}", hex::encode(key)),
        OWN_DEVICE_COMPARE.to_string(),
    ]
}

/// The question's first line. Pure.
pub fn own_device_ask(name: &str) -> String {
    format!("{name} asks to be one of your devices.")
}

/// What the person does before answering, and what yes does.
pub const OWN_DEVICE_COMPARE: &str = "Compare this name and key with the joining device's screen. Yes signs it in with your owner key; a code only proves someone typed it, not whose device it is.";

/// Where the owner device puts "is this one of your devices?" to the person
/// at it. A question has no other way out: whichever channel asks, the owner
/// key signs only on that person's yes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AskChannel {
    /// `add` at a terminal: the prompt, answered on the keyboard.
    Terminal,
    /// `add --json` run by a program that holds its stdin and said a person
    /// answers there (the desktop app): a `confirm` event line
    /// ([`confirm_event`]) on stdout, answered by one `{"answer":"yes"|"no"}`
    /// line on stdin ([`confirm_answer`]).
    Program,
    /// The app hosting the ceremony itself (the phone's core): its screen
    /// shows the question and the app hands back the answer.
    AppScreen,
    /// Nobody can be asked (a script, `</dev/null`, `--json` with no program
    /// holding stdin): nothing is signed.
    Nobody,
}

impl AskChannel {
    pub fn can_ask(self) -> bool {
        self != AskChannel::Nobody
    }
}

/// The facts the channel rests on, named so a test can state each rule.
#[derive(Debug, Clone, Copy, Default)]
pub struct AskFacts {
    /// An app's own screen hosts the ceremony (the phone's core).
    pub app_screen: bool,
    /// The output is for a program (`--json`).
    pub json: bool,
    /// A terminal person may be prompted: stdin is a terminal and neither
    /// `--no-interactive`, `--json` nor `TUNLION_NONINTERACTIVE` said no.
    pub terminal: bool,
    /// The program holding this command's stdin as a pipe said a person
    /// answers there ([`PERSON_HERE`], the desktop app's Make a code). A pipe
    /// alone is not a person: a script or a test harness holds one too.
    pub program_has_person: bool,
}

/// The one rule for whether, and where, `add` asks the person at the owner
/// device. `--json` never prompts on a terminal: it asks the program that
/// holds its stdin, or nobody. Pure.
pub fn ask_channel(f: AskFacts) -> AskChannel {
    if f.app_screen {
        AskChannel::AppScreen
    } else if f.json {
        if f.program_has_person { AskChannel::Program } else { AskChannel::Nobody }
    } else if f.terminal {
        AskChannel::Terminal
    } else {
        AskChannel::Nobody
    }
}

/// The `--json` event that asks the program's person: the same name and key
/// the terminal prompt shows ([`own_device_question`], also in `lines`). Pure.
pub fn confirm_event(name: &str, key: &[u8; 32]) -> Value {
    json!({
        "event": CONFIRM_EVENT,
        "name": name,
        "key": crate::owner_words::fingerprint_long(key),
        "full": hex::encode(key),
        "ask": own_device_ask(name),
        "compare": OWN_DEVICE_COMPARE,
        "lines": own_device_question(name, key),
    })
}

/// Is this stdin line the program's [`PERSON_HERE`]? Pure.
pub fn person_here(line: &str) -> bool {
    same_line(line, PERSON_HERE)
}

/// `line` is the JSON of `wire` (spacing aside).
fn same_line(line: &str, wire: &str) -> bool {
    serde_json::from_str::<Value>(line.trim()).is_ok_and(|v| serde_json::from_str::<Value>(wire).is_ok_and(|w| v == w))
}

/// The program's answer to a [`confirm_event`], from one stdin line:
/// [`ANSWER_YES`] or [`ANSWER_NO`]. Anything else is not an answer. Pure.
pub fn confirm_answer(line: &str) -> Option<bool> {
    if same_line(line, ANSWER_YES) {
        Some(true)
    } else if same_line(line, ANSWER_NO) {
        Some(false)
    } else {
        None
    }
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


#[cfg(test)]
mod tests {
    use super::*;

    fn host_inputs() -> EnrolOfferInputs {
        base()
    }
    const DEV: [u8; 32] = [9u8; 32];

    #[test]
    fn the_owner_is_asked_once_and_no_signs_nothing() {
        let mut h = OwnDeviceHost::default();
        // The first offer is asked, once.
        let step = h.on_offer("peer", host_inputs(), Some(DEV), "Laptop");
        assert_eq!(step, OfferStep::Ask { device: DEV, name: "Laptop".into() });
        // A re-sent offer while the question is open is told to hold, not asked again.
        assert_eq!(h.on_offer("peer", host_inputs(), Some(DEV), "Laptop"), OfferStep::Hold);
        // "No" signs nothing and the same decline answers every later copy.
        let declined = match h.on_answer(false, true) {
            AnswerStep::Decline(frame) => frame,
            other => panic!("a no must decline, got {other:?}"),
        };
        assert_eq!(declined["type"], "enrol-decline");
        assert_eq!(h.on_offer("peer", host_inputs(), Some(DEV), "Laptop"), OfferStep::Replay(declined));
    }

    #[test]
    fn a_yes_signs_for_exactly_the_asked_device_and_waits_for_the_ack() {
        let mut h = OwnDeviceHost::default();
        h.on_offer("peer", host_inputs(), Some(DEV), "Laptop");
        let job = match h.on_answer(true, true) {
            AnswerStep::Sign(job) => job,
            other => panic!("a yes must sign, got {other:?}"),
        };
        assert_eq!((job.to.as_str(), job.device, job.name.as_deref(), job.wait_ack), ("peer", DEV, Some("Laptop"), true));
        // Signing in flight: another copy holds.
        assert_eq!(h.on_offer("peer", host_inputs(), Some(DEV), "Laptop"), OfferStep::Hold);
        // Only one answer per question: a second yes signs nothing more.
        assert!(matches!(h.on_answer(true, true), AnswerStep::None));
        // A yes where the owner key is not held here is a decline, not a signature.
        let mut h = OwnDeviceHost::default();
        h.on_offer("peer", host_inputs(), Some(DEV), "Laptop");
        assert!(matches!(h.on_answer(true, false), AnswerStep::Decline(_)));
    }

    #[test]
    fn a_device_already_enrolled_is_delivered_without_a_question() {
        let mut h = OwnDeviceHost::default();
        let mut i = host_inputs();
        i.operator_said_own = true;
        i.already_enrolled = true;
        match h.on_offer("peer", i, Some(DEV), "Laptop") {
            OfferStep::Sign(job) => assert!(!job.asked && job.wait_ack),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn an_offer_that_did_not_open_is_declined_and_the_decline_is_replayed() {
        let mut h = OwnDeviceHost::default();
        let first = h.on_offer("peer", host_inputs(), None, "Laptop");
        let OfferStep::Decline { frame, proof_failed } = first else { panic!("{first:?}") };
        assert!(proof_failed);
        assert_eq!(h.on_offer("peer", host_inputs(), None, "Laptop"), OfferStep::Replay(frame));
    }

    /// Where the question goes: a terminal prompt, a JSON event for the
    /// program holding stdin, the app's screen, or nobody.
    #[test]
    fn the_question_goes_to_the_one_channel_a_person_is_on() {
        let f = AskFacts::default;
        // A terminal, not --json: the prompt.
        assert_eq!(ask_channel(AskFacts { terminal: true, ..f() }), AskChannel::Terminal);
        // --json never prompts on a terminal: a program holding stdin that said
        // a person is at it is asked with an event; else (a script, a harness
        // holding a pipe) nobody is.
        assert_eq!(ask_channel(AskFacts { json: true, program_has_person: true, ..f() }), AskChannel::Program);
        assert_eq!(ask_channel(AskFacts { json: true, terminal: true, program_has_person: true, ..f() }), AskChannel::Program);
        assert_eq!(ask_channel(AskFacts { json: true, ..f() }), AskChannel::Nobody);
        assert_eq!(ask_channel(AskFacts { json: true, terminal: true, ..f() }), AskChannel::Nobody);
        // No terminal, no --json (a script, </dev/null): nobody, whatever holds stdin.
        assert_eq!(ask_channel(f()), AskChannel::Nobody);
        assert_eq!(ask_channel(AskFacts { program_has_person: true, ..f() }), AskChannel::Nobody);
        // The phone's core: its screen.
        assert_eq!(ask_channel(AskFacts { app_screen: true, ..f() }), AskChannel::AppScreen);
        // Only Nobody cannot ask, and then an own-device offer signs nothing.
        for c in [AskChannel::Terminal, AskChannel::Program, AskChannel::AppScreen] {
            assert!(c.can_ask());
            assert_eq!(
                enrol_offer_decision(EnrolOfferInputs { operator_said_own: true, can_ask: c.can_ask(), ..base() }),
                EnrolOfferDecision::Ask
            );
        }
        assert!(!AskChannel::Nobody.can_ask());
        assert_eq!(
            enrol_offer_decision(EnrolOfferInputs { operator_said_own: true, can_ask: AskChannel::Nobody.can_ask(), ..base() }),
            EnrolOfferDecision::Decline
        );
    }

    /// The event carries what the terminal shows; only a plain yes or no on
    /// stdin is an answer.
    #[test]
    fn the_program_sees_the_terminal_question_and_answers_yes_or_no() {
        let key = [7u8; 32];
        let e = confirm_event("pixel", &key);
        assert_eq!(e["event"], "confirm");
        assert_eq!(e["name"], "pixel");
        assert_eq!(e["key"], crate::owner_words::fingerprint_long(&key));
        assert_eq!(e["full"], hex::encode(key));
        assert_eq!(e["lines"], json!(own_device_question("pixel", &key)));
        let lines = own_device_question("pixel", &key);
        assert_eq!((e["ask"].as_str(), e["compare"].as_str()), (Some(lines[0].as_str()), lines.last().map(String::as_str)));
        assert_eq!(confirm_answer(r#"{"answer":"yes"}"#), Some(true));
        assert_eq!(confirm_answer(" {\"answer\":\"no\"}\n"), Some(false));
        for not in ["yes", "y", "", r#"{"answer":true}"#, r#"{"answer":"YES"}"#, r#"{"answer":"maybe"}"#, "next-proof"] {
            assert_eq!(confirm_answer(not), None, "{not:?}");
        }
        assert!(person_here(PERSON_HERE) && person_here(" {\"person\":\"here\"}\n"));
        assert_eq!(confirm_answer(PERSON_HERE), None, "saying a person is here answers nothing");
        for not in ["", "here", r#"{"person":"gone"}"#, r#"{"answer":"yes"}"#, "next-proof"] {
            assert!(!person_here(not), "{not:?}");
        }
    }

    fn base() -> EnrolOfferInputs {
        EnrolOfferInputs {
            owner_here: true,
            operator_said_own: false,
            operator_said_person: false,
            offer_opened: true,
            peer_can_hold: true,
            can_ask: true,
            already_asked: false,
            key_expected: false,
            already_enrolled: false,
        }
    }

    /// The owner key signs only on an owner decision made on the owner device.
    #[test]
    fn only_the_owner_device_decides_and_only_once() {
        // Said up front: still a person answers, who sees the name and the full key.
        assert_eq!(enrol_offer_decision(EnrolOfferInputs { operator_said_own: true, ..base() }), EnrolOfferDecision::Ask);
        // Said up front, no person (script, --json): nothing is signed. With the
        // device's key named by --expect-key the enrolment is queued for
        // `pending confirm`; without it, refused.
        assert_eq!(
            enrol_offer_decision(EnrolOfferInputs { operator_said_own: true, can_ask: false, key_expected: true, ..base() }),
            EnrolOfferDecision::Queue
        );
        assert_eq!(
            enrol_offer_decision(EnrolOfferInputs { operator_said_own: true, can_ask: false, ..base() }),
            EnrolOfferDecision::Decline
        );
        // A key named by --expect-key never signs at a terminal: the person still answers.
        assert_eq!(
            enrol_offer_decision(EnrolOfferInputs { operator_said_own: true, key_expected: true, ..base() }),
            EnrolOfferDecision::Ask
        );
        // A device a person already enrolled (signed, confirmed) is delivered its
        // mesh without a new signature.
        for can_ask in [true, false] {
            assert_eq!(
                enrol_offer_decision(EnrolOfferInputs { operator_said_own: true, can_ask, already_enrolled: true, ..base() }),
                EnrolOfferDecision::Deliver
            );
        }
        // An enrolled device offered under a code said to be for a person, or on a
        // device without the owner key, is not delivered anything.
        assert_eq!(
            enrol_offer_decision(EnrolOfferInputs { operator_said_person: true, already_enrolled: true, ..base() }),
            EnrolOfferDecision::Decline
        );
        // No variant signs by itself: the decision type has no "certify".
        assert!(!tunlion_source_scan::source!("pair_host.rs").contains(&format!("EnrolOfferDecision::{}", "Certify")));
        // Not said: ask the person here.
        assert_eq!(enrol_offer_decision(base()), EnrolOfferDecision::Ask);
        // A device WITHOUT the owner key can never certify or ask, whatever the
        // operator said: a stranger's pairing with a member stays a pairing.
        for own in [true, false] {
            assert_eq!(
                enrol_offer_decision(EnrolOfferInputs { owner_here: false, operator_said_own: own, ..base() }),
                EnrolOfferDecision::Decline
            );
        }
        // An offer that did not open under this ceremony or prove its key.
        for own in [true, false] {
            assert_eq!(
                enrol_offer_decision(EnrolOfferInputs { offer_opened: false, operator_said_own: own, ..base() }),
                EnrolOfferDecision::Decline
            );
        }
        // "Someone else's device" was said: never asked, never certified.
        assert_eq!(enrol_offer_decision(EnrolOfferInputs { operator_said_person: true, ..base() }), EnrolOfferDecision::Decline);
        // No person to ask (script, --json): no silent elevation.
        assert_eq!(enrol_offer_decision(EnrolOfferInputs { can_ask: false, ..base() }), EnrolOfferDecision::Decline);
        // A device that cannot wait for an answer is not asked.
        assert_eq!(enrol_offer_decision(EnrolOfferInputs { peer_can_hold: false, ..base() }), EnrolOfferDecision::Decline);
        // Once per ceremony.
        assert_eq!(enrol_offer_decision(EnrolOfferInputs { already_asked: true, ..base() }), EnrolOfferDecision::Decline);
        assert_eq!(
            enrol_offer_decision(EnrolOfferInputs { already_asked: true, operator_said_own: true, ..base() }),
            EnrolOfferDecision::Decline
        );
    }

    #[test]
    fn the_question_names_the_device_and_the_stakes() {
        let lines = own_device_question("studio", &[0xab; 32]);
        let all = lines.join("\n");
        assert!(all.contains("studio"), "{all}");
        assert!(all.contains(&hex::encode([0xab; 32])), "the full key is shown, not a prefix: {all}");
        assert!(all.contains("owner key"), "{all}");
    }


    struct Door {
        calls: std::cell::RefCell<Vec<Object>>,
        phrase: tunlion_owner_proof::phrase::RecoveryPhrase,
    }
    impl EnrolSigner for Door {
        fn sign_and_record(&self, ps: &mut PersistentAccessStore, enrol: Object) -> anyhow::Result<()> {
            let sk = self.phrase.signing_key();
            let pk = sk.public_key();
            ps.insert_signed(&tunlion_objects::Signed::sign(enrol.clone(), pk, |m| sk.sign(m).to_vec()))?;
            self.calls.borrow_mut().push(enrol);
            Ok(())
        }
    }

    fn rooted() -> (tempfile::TempDir, PersistentAccessStore, Door) {
        let dir = tempfile::tempdir().unwrap();
        let phrase = tunlion_owner_proof::phrase::RecoveryPhrase::generate().unwrap();
        let sk = phrase.signing_key();
        let pk = sk.public_key();
        let mut ps = PersistentAccessStore::open(dir.path()).unwrap();
        ps.set_root(tunlion_objects::owner_fingerprint(&pk)).unwrap();
        let cred = tunlion_objects::Credential {
            kind: tunlion_objects::CredKind::Phrase,
            key: pk.clone(),
            label: "phrase".into(),
            held_on: None,
        };
        ps.insert_signed(&tunlion_objects::Signed::sign(Object::Genesis { cred }, pk, |m| sk.sign(m).to_vec())).unwrap();
        (dir, ps, Door { calls: Default::default(), phrase })
    }

    fn inputs<'a>(dir: &'a Path, k: &'a [u8], enrol: Option<Object>) -> GrantInputs<'a> {
        GrantInputs {
            config_dir: dir,
            k,
            device: [7; 32],
            cert_ttl: None,
            enrol,
            owner_name: "owner-box",
            own_cert: None,
            self_device: None,
            fleet_rv: None,
            now: 1_000,
        }
    }

    fn open_grant(k: &[u8], payload: &Value) -> Value {
        let nonce: [u8; 12] = hex::decode(payload["nonce"].as_str().unwrap()).unwrap().try_into().unwrap();
        let sealed = hex::decode(payload["sealed"].as_str().unwrap()).unwrap();
        let plain = filament_id::open_sealed(&filament_id::sealing_key_from_k(k), &nonce, &sealed).unwrap();
        serde_json::from_slice(&plain).unwrap()
    }

    /// The one door: the Enrol is signed exactly once, through the signer, and
    /// the grant that carries the mesh already holds it.
    #[test]
    fn the_enrol_is_signed_once_through_the_signer_and_sealed_into_the_grant() {
        let (dir, mut ps, door) = rooted();
        let k = [9u8; 32];
        let enrol = Object::Enrol { device: [7; 32], until: None, name: Some("peer".into()) };
        let payload = seal_enrol_grant(&mut ps, &inputs(dir.path(), &k, Some(enrol.clone())), &door).unwrap();
        assert_eq!(door.calls.borrow().as_slice(), &[enrol]);
        let grant = open_grant(&k, &payload);
        assert_eq!(grant["owner_name"], "owner-box");
        let frames = grant["mesh_frames"].as_array().unwrap();
        assert!(frames.len() >= 2, "the mesh (genesis and the new Enrol) travels with the grant");
        assert_eq!(grant["root"].as_str().unwrap(), hex::encode(ps.store().root()));
    }

    /// Name this device by a local certificate record (only an enrolled
    /// member retires a pairing, so the hook asks which device this is).
    fn name_this_device(dir: &Path, me: [u8; 32]) {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let cert = filament_id::DeviceCert::certify_with(&kp, me, 1, u64::MAX / 2).unwrap();
        crate::recv::store::DeviceStore::open(dir)
            .write_local_device_cert_record(&json!({"name": "me", "cert": cert.to_json()}))
            .unwrap();
    }

    fn write_pairing(dir: &Path, records: &[([u8; 32], &str)]) {
        let body: Vec<Value> = records
            .iter()
            .map(|(k, label)| json!({"label": label, "secret": format!("secret-{label}"), "deviceKey": hex::encode(k)}))
            .collect();
        crate::recv::store::write_devices_json(dir, serde_json::to_vec(&body).unwrap()).unwrap();
    }

    /// One key, one relationship: the owner that enrols a device no longer
    /// holds a pairing for that device's key; another device's pairing stays.
    #[test]
    fn enrolling_a_device_retires_the_owner_side_pairing_for_its_key() {
        let (dir, mut ps, door) = rooted();
        // This device (the owner's, [6; 32]) is itself an enrolled member.
        let me = [6u8; 32];
        let sk = door.phrase.signing_key();
        for o in [Object::Mesh { window: 86_400, until: None }, Object::Enrol { device: me, until: None, name: Some("owner-box".into()) }] {
            ps.insert_signed(&tunlion_objects::Signed::sign(o, sk.public_key(), |m| sk.sign(m).to_vec())).unwrap();
        }
        name_this_device(dir.path(), me);
        write_pairing(dir.path(), &[([7; 32], "peer"), ([8; 32], "bystander")]);
        let store = crate::recv::store::DeviceStore::open(dir.path());
        assert!(store.pairing_for_key(&[7; 32]).is_some(), "the fixture holds the pairing");
        let k = [9u8; 32];
        let enrol = Object::Enrol { device: [7; 32], until: None, name: Some("peer".into()) };
        seal_enrol_grant(&mut ps, &inputs(dir.path(), &k, Some(enrol)), &door).unwrap();
        let store = crate::recv::store::DeviceStore::open(dir.path());
        assert!(store.pairing_for_key(&[7; 32]).is_none(), "the pairing for the enrolled key is retired");
        assert!(store.pairing_for_key(&[8; 32]).is_some(), "another device's pairing stays");
    }

    /// The same on the joining side: storing the grant retires the pairing the
    /// joiner holds for the owner device that certified it.
    #[test]
    fn joining_an_owner_retires_the_joiner_side_pairing_for_the_owner_key() {
        use ring::signature::{Ed25519KeyPair, KeyPair as _};
        let (dir, mut ps, door) = rooted();
        let sk = door.phrase.signing_key();
        let pk = sk.public_key();
        ps.insert_signed(&tunlion_objects::Signed::sign(Object::Mesh { window: 86_400, until: None }, pk, |m| sk.sign(m).to_vec())).unwrap();
        let k = [9u8; 32];
        let joiner = [7u8; 32];
        let owner_device = [5u8; 32];
        // The owner's own device is a member of its mesh, so the bundle carries it.
        ps.insert_signed(&tunlion_objects::Signed::sign(
            Object::Enrol { device: owner_device, until: None, name: Some("owner-box".into()) },
            sk.public_key(),
            |m| sk.sign(m).to_vec(),
        ))
        .unwrap();
        let enrol = Object::Enrol { device: joiner, until: None, name: Some("peer".into()) };
        let payload = seal_enrol_grant(&mut ps, &inputs(dir.path(), &k, Some(enrol)), &door).unwrap();
        let mut grant = open_grant(&k, &payload);
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let fleet = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let _ = fleet.public_key();
        grant["device_cert"] = filament_id::DeviceCert::certify_with(&fleet, joiner, 1_000, 3_600).unwrap().to_json();
        grant["owner_cert"] = filament_id::DeviceCert::certify_with(&fleet, owner_device, 1_000, 3_600).unwrap().to_json();

        let joiner_dir = tempfile::tempdir().unwrap();
        name_this_device(joiner_dir.path(), joiner);
        write_pairing(joiner_dir.path(), &[(owner_device, "owner-box"), ([8; 32], "bystander")]);
        assert!(store_granted_mesh(joiner_dir.path(), &joiner, &grant, 1_000).unwrap());
        let store = crate::recv::store::DeviceStore::open(joiner_dir.path());
        assert!(store.pairing_for_key(&owner_device).is_none(), "the pairing for the owner's key is retired");
        assert!(store.pairing_for_key(&[8; 32]).is_some(), "another device's pairing stays");
    }

    /// A device a person already enrolled is delivered the mesh and nothing new
    /// is signed.
    #[test]
    fn an_already_enrolled_device_is_delivered_without_a_new_signature() {
        let (dir, mut ps, door) = rooted();
        let k = [9u8; 32];
        let before = ps.store().iter().count();
        seal_enrol_grant(&mut ps, &inputs(dir.path(), &k, None), &door).unwrap();
        assert!(door.calls.borrow().is_empty());
        assert_eq!(ps.store().iter().count(), before);
    }

    /// The grant already carries the owner-signed Enrol; the joiner that opens
    /// it stands as a member the moment it is stored, before any gossip.
    #[test]
    fn a_joiner_that_stores_the_grant_is_a_member_at_once() {
        let (dir, mut ps, door) = rooted();
        let sk = door.phrase.signing_key();
        let pk = sk.public_key();
        ps.insert_signed(&tunlion_objects::Signed::sign(Object::Mesh { window: 86_400, until: None }, pk, |m| sk.sign(m).to_vec())).unwrap();
        let k = [9u8; 32];
        let joiner = [7u8; 32];
        let enrol = Object::Enrol { device: joiner, until: None, name: Some("peer".into()) };
        let payload = seal_enrol_grant(&mut ps, &inputs(dir.path(), &k, Some(enrol)), &door).unwrap();
        let grant = open_grant(&k, &payload);

        let joiner_dir = tempfile::tempdir().unwrap();
        let stored = store_granted_mesh(joiner_dir.path(), &joiner, &grant, 1_000).unwrap();
        assert!(stored, "the grant carried a mesh");
        let after = PersistentAccessStore::open(joiner_dir.path()).unwrap();
        let standing = crate::access_store::standing_of(after.store(), Some(&joiner), after.local_state(), &joiner, 1_000);
        assert_eq!(standing, crate::access_store::Standing::InMesh);
    }
}
