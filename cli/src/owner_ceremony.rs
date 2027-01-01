//! The ONE ceremony for every owner-signed action: freeze, unfreeze, rename,
//! remove, grant, revoke, never, and an owner enrolling a device that joined.
//!
//! Request -> consent -> sign -> result, in one place:
//!
//! 1. [`Ceremony::begin_owner_unlock`] (then [`Ceremony::reaching`]) decides how this run goes (a person at the prompt,
//!    a passkey challenge, or no one: queue for `pending confirm`) from the
//!    terminal and the flags, once.
//! 2. [`Ceremony::ask`] shows the screen and takes the person's choices with
//!    exactly ONE consent. Without a person it asks nothing and answers the
//!    defaults.
//! 3. [`Ceremony::finish`] signs, queues or prints the challenge. A person who
//!    confirmed the screen is never asked again by the signer: the owner key
//!    held here signs behind the OS gate (Touch ID still asks for the touch);
//!    the recovery phrase is asked for only where the owner-key model says so
//!    (no key here), never as a second "are you sure".
//! 4. The command renders the [`Outcome`] (text or `--json`) with the real
//!    reason; it makes no signing decision itself.
//!
//! No command calls `owner_sign` or the owner-proof signer directly: a guard
//! (`no_command_signs_an_owner_object_outside_the_ceremony`) holds that.

use anyhow::Result;
use filament_peerloop::access_store::PersistentAccessStore;
use tunlion_objects::{DeviceKey, Object, Signed};

use crate::cli_def::OwnerAuthArgs;
use crate::exit_codes::{err, ExitKind};
use crate::owner_proof::confirm_yes_no;
use crate::owner_sign::{self, Mode};
use crate::ui;

/// One entry of a consent screen.
pub(crate) enum Entry {
    /// Text the person reads.
    Say(String),
    /// A choice about one item, answered before the final question.
    Ask { prompt: String, default_yes: bool },
}

/// What the person is shown and asked. `question` is the one consent.
pub(crate) struct Screen {
    pub entries: Vec<Entry>,
    pub question: String,
    pub default_yes: bool,
}

/// What the run came to. The command prints it.
pub(crate) enum Outcome {
    Signed(Signed),
    Queued { added: usize, count: usize, review: bool },
    /// The passkey challenge was printed; nothing is signed.
    Challenged,
}

pub(crate) struct Ceremony {
    mode: Mode,
    /// The person's yes to the screen's consent question ([`Ceremony::ask`]),
    /// which the signer takes so it does not ask again. Empty where the
    /// screen has no question of its own and the signer's single prompt is
    /// the consent.
    consent: std::cell::RefCell<Option<crate::consent::Consent>>,
    /// Queued because no unlock reached the owner, on a device that holds an
    /// owner key: it is confirmed here, at this device's terminal
    /// ([`confirm_here`]).
    confirm_here: bool,
}

/// THE rule for where an owner action queued by an unattended run is
/// confirmed: on this device, at its terminal (`tunlion pending confirm`),
/// when this device holds an owner key that no unattended unlock can use (a
/// file owner key: a Linux primary); on the owner's primary device
/// otherwise. The window reads it from the CLI's answer and never decides it:
/// on the primary itself it once said "Waiting for your primary device".
/// Pure.
pub(crate) fn confirm_here(unlock_reachable: bool, owner_key_here: bool) -> bool {
    !unlock_reachable && owner_key_here
}

/// What `pending confirm` runs as, where [`confirm_here`] says it is done here.
pub(crate) const CONFIRM_HERE_ARGV: [&str; 2] = ["pending", "confirm"];

impl Ceremony {
    /// How this run goes, once, from the terminal and the flags
    /// ([`owner_sign::mode_here_unlock`]): an unattended --json run with no
    /// --yes and no named proof unlocks the owner key (phone, then Touch ID /
    /// Windows Hello / the OS password) instead of queueing.
    pub(crate) fn begin_owner_unlock(json: bool, yes: bool, auth: &OwnerAuthArgs) -> Result<Ceremony> {
        // An owner action is never taken from a remote session: refused
        // before anything is shown, asked or queued.
        crate::consent::refuse_remote()?;
        Ok(Ceremony { mode: owner_sign::mode_here_unlock(json, yes, auth)?, consent: Default::default(), confirm_here: false })
    }

    /// [`Ceremony::begin_owner_unlock`] with the unlock settled for `objects`:
    /// an unattended run reaches the owner (the phone, then Touch ID, Windows
    /// Hello or the OS password) where this device can reach a proof for
    /// every one of them, and queues where it cannot. The one ceremony every
    /// owner action takes: the desktop runs them as `--json` with a person at
    /// the window, and a queue there said "Waiting for your primary device"
    /// on the primary device itself, with nothing to confirm it.
    pub(crate) fn reaching(self, config_dir: &std::path::Path, ps: &PersistentAccessStore, me: &DeviceKey, objects: &[Object]) -> Ceremony {
        if !self.unlocks() {
            return self;
        }
        let reachable = !objects.is_empty() && objects.iter().all(|o| crate::owner_proof::unattended_unlock_reachable(config_dir, ps, me, o));
        let here = !reachable && confirm_here(reachable, crate::owner_proof::owner_key_here(config_dir, ps));
        Ceremony { confirm_here: here, ..self.queue_without_unlock(reachable) }
    }

    /// Where this run's queued change is confirmed ([`confirm_here`]).
    pub(crate) fn confirms_here(&self) -> bool {
        self.confirm_here && self.mode == Mode::Queue
    }

    /// [`Ceremony::begin_owner_unlock`]'s run, queued instead where the
    /// unlock has nothing to use here ([`owner_sign::unlock_or_queue`]).
    pub(crate) fn queue_without_unlock(self, unlock_reachable: bool) -> Ceremony {
        Ceremony { mode: owner_sign::unlock_or_queue(self.mode, unlock_reachable), ..self }
    }

    /// Whether this run would sign through the unattended owner unlock.
    pub(crate) fn unlocks(&self) -> bool {
        self.mode == Mode::Unlock
    }

    /// A person is at the prompt: names may be asked for, the screen is shown.
    pub(crate) fn attended(&self) -> bool {
        self.mode == Mode::Sign
    }

    /// Show the screen and take the choices; the answers come back in the
    /// order of the `Ask` entries. Without a person: no output, no question,
    /// the defaults. A "no" to the consent is "cancelled".
    pub(crate) fn ask(&self, screen: &Screen) -> Result<Vec<bool>> {
        let mut answers = Vec::new();
        if !self.attended() {
            for e in &screen.entries {
                if let Entry::Ask { default_yes, .. } = e {
                    answers.push(*default_yes);
                }
            }
            return Ok(answers);
        }
        for e in &screen.entries {
            match e {
                Entry::Say(text) => ui::say(text),
                Entry::Ask { prompt, default_yes } => {
                    answers.push(confirm_yes_no(&prompt_with_choice(prompt, *default_yes), *default_yes)?);
                }
            }
        }
        match crate::consent::at_terminal(&prompt_with_choice(&screen.question, screen.default_yes), screen.default_yes)? {
            Some(consent) => *self.consent.borrow_mut() = Some(consent),
            None => return Err(err(ExitKind::Usage, "cancelled")),
        }
        Ok(answers)
    }

    /// Sign (one confirmation, already given), queue for `pending confirm`, or
    /// print the challenge. `allow_rank1` false refuses the owner-device key.
    pub(crate) async fn finish(
        &self,
        ps: &mut PersistentAccessStore,
        objects: &[Object],
        me: DeviceKey,
        auth: &OwnerAuthArgs,
        json: bool,
        allow_rank1: bool,
    ) -> Result<Outcome> {
        match self.mode {
            Mode::Challenge => {
                owner_sign::challenge(ps, objects, me, auth, json)?;
                Ok(Outcome::Challenged)
            }
            Mode::Queue => {
                let (added, count, review) = owner_sign::queue(objects, me)?;
                Ok(Outcome::Queued { added, count, review })
            }
            Mode::Sign => Ok(Outcome::Signed(owner_sign::sign_now(ps, objects, me, auth, allow_rank1, self.consent.borrow_mut().take()).await?)),
            Mode::Unlock => Ok(Outcome::Signed(owner_sign::sign_now_unattended(ps, objects, me, auth, crate::owner_proof::objects_allow_touchid(objects)).await?)),
        }
    }

    /// A choice about the whole screen, asked before its consent (a person
    /// only; nothing without one).
    pub(crate) fn choose(&self, prompt: &str, default_yes: bool) -> Result<bool> {
        if !self.attended() {
            return Ok(default_yes);
        }
        confirm_yes_no(&prompt_with_choice(prompt, default_yes), default_yes)
    }

    /// Queue without signing (an offer that waits for a person): the one way a
    /// command puts a change on the `pending` list.
    pub(crate) fn queue_only(objects: &[Object], me: DeviceKey) -> Result<(usize, usize, bool)> {
        owner_sign::queue(objects, me)
    }
}

/// `prompt [Y/n]: ` or `prompt [y/N]: `. Pure.
pub(crate) fn prompt_with_choice(prompt: &str, default_yes: bool) -> String {
    format!("{prompt} [{}]: ", if default_yes { "Y/n" } else { "y/N" })
}

/// How `pending confirm` gets its owner proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConfirmWay {
    /// A person at the terminal confirms the screen, then the owner key
    /// held here signs.
    Attended,
    /// No terminal (the desktop window's `--json`), no `--yes`, no proof
    /// named: the owner unlock `freeze` and `remove` use, the phone, then
    /// this device's Touch ID key. Rank 2 only: never the key in a file,
    /// never the phrase.
    Unlock,
    /// `--yes`: the proof the flags name (the phrase on stdin, an
    /// assertion); nothing held here is offered.
    Named,
}

/// The way for this run. `can_prompt`: a terminal and no `--json`. Pure.
/// The unlock is taken exactly where `freeze` and `remove` take it
/// ([`owner_sign::mode_unlock`]).
pub(crate) fn confirm_way(can_prompt: bool, yes: bool, auth: &OwnerAuthArgs) -> Result<ConfirmWay> {
    if owner_sign::mode_unlock(can_prompt, yes, auth).ok() == Some(Mode::Unlock) {
        return Ok(ConfirmWay::Unlock);
    }
    if can_prompt && !yes {
        return Ok(ConfirmWay::Attended);
    }
    if yes {
        return Ok(ConfirmWay::Named);
    }
    Err(err(
        ExitKind::Usage,
        "confirming pending changes in non-interactive mode requires --yes, or --json alone for the owner unlock (phone, then Touch ID)",
    ))
}

/// `pending confirm`: the queued changes are one batch the person confirms
/// once, then the owner key signs it (behind the OS gate, no second question)
/// and it is recorded and the queue emptied. With `--yes` and no person the
/// queue is signed as it stands, with no key held here offered. With
/// `--json` alone (the desktop window) the owner unlock signs it, rank 2
/// only ([`ConfirmWay::Unlock`]).
pub(crate) async fn confirm_queue(
    config_dir: &std::path::Path,
    plan: &crate::owner_proof::BatchPlan,
    auth: &OwnerAuthArgs,
    verifier: &tunlion_owner_proof::OwnerVerifier,
    yes: bool,
    interactive: bool,
    self_dev: DeviceKey,
) -> Result<Signed> {
    use crate::owner_proof as op;
    let mut ps = op::open_initialized_store(config_dir, verifier.clone())?;
    let way = confirm_way(interactive, yes, auth)?;
    let attended = way == ConfirmWay::Attended;
    crate::consent::refuse_remote()?;
    let c = Ceremony { mode: if attended { Mode::Sign } else { Mode::Queue }, consent: Default::default(), confirm_here: false };
    if attended {
        ui::say(&format!("Pending changes ({}):", plan.items.len()));
        for line in op::pending_lines_here(&plan.items, &plan.queuers, &plan.notes, &self_dev) {
            ui::say(&line);
        }
        // Another device queued something: Review is the default action.
        let review = plan.needs_review && c.choose("  [Review] Inspect each item before signing?", true)?;
        let mut entries = Vec::new();
        if review {
            let names = op::pending_names(&plan.items);
            let (now, tz) = (filament_peerloop::access_store::now_utc_secs(), crate::pending_view::local_tz());
            for (idx, (it, qname)) in plan.items.iter().zip(&plan.queuers).enumerate() {
                entries.push(Entry::Say(format!(
                    "  [{}/{}] {} ({})",
                    idx + 1,
                    plan.items.len(),
                    crate::pending_view::sentence(&it.object, &names, now, &tz),
                    op::queued_from(it, qname.as_deref(), &self_dev),
                )));
            }
        }
        let (question, default_yes) =
            if review { ("  Sign and apply this batch?", false) } else { ("  Confirm and apply these changes?", true) };
        c.ask(&Screen { entries, question: question.into(), default_yes })?;
    }
    let creds = op::collect_credentials(ps.store(), Some(&self_dev), ps.local_state(), filament_peerloop::access_store::now_utc_secs());
    let (signed, counter) = match way {
        // Rank 2 only: the phone, then this device's Touch ID key, each
        // offered only when a rank-2 key may sign this batch.
        ConfirmWay::Unlock => op::sign_with_owner_auth_unattended(
            config_dir,
            &ps,
            Some(&self_dev),
            plan.batch_object.clone(),
            op::batch_allows_touchid(&plan.items, &creds),
            verifier,
        )?,
        ConfirmWay::Named | ConfirmWay::Attended => {
            let touchid = op::pending_confirm_allows_touchid(&plan.items, &creds, interactive, yes);
            sign_blocking(
                config_dir,
                &ps,
                plan.batch_object.clone(),
                auth,
                Proof { given: c.consent.borrow_mut().take(), owner_key: op::pending_confirm_allows_rank1(&plan.items, interactive, yes) && touchid, touchid },
                verifier,
            )?
        }
    };
    ps.insert_signed(&signed).map_err(|e| err(ExitKind::Denied, format!("{e}")))?;
    op::persist_counter_update(config_dir, counter)?;
    // What was signed leaves the queue; what this plan left queued stays.
    op::save_pending_entries(config_dir, &plan.rest)?;
    // A confirmed rename of this device is its name from now on: the name is
    // asked of `device_name::this_device` each time, so nothing here keeps a copy.
    crate::membership_confirm::after_change().await;
    Ok(signed)
}

/// How a blocking signer is allowed to prove the owner.
pub(crate) struct Proof {
    /// The person already confirmed this exact change on a screen: their
    /// consent, which the signer takes instead of asking again.
    pub given: Option<crate::consent::Consent>,
    /// The owner-device key may sign.
    pub owner_key: bool,
    /// Touch ID may sign.
    pub touchid: bool,
}

/// Sign `object` with owner proof from code that runs outside a command's
/// screen (the code join's enrolment after "Add it?", join keys, a roaming
/// credential): the same signer, through the ceremony's one door.
pub(crate) fn sign_blocking(
    config_dir: &std::path::Path,
    ps: &PersistentAccessStore,
    object: Object,
    auth: &OwnerAuthArgs,
    proof: Proof,
    verifier: &tunlion_owner_proof::OwnerVerifier,
) -> Result<(Signed, Option<(String, u32)>)> {
    crate::owner_proof::sign_with_owner_auth(config_dir, ps, object, auth, proof.owner_key, proof.touchid, verifier, proof.given)
}

/// Sign `object` after a person said yes to it (`consent`: a code join's
/// "Add it?", at the terminal or in a program's window such as the desktop):
/// the owner-device key held here signs with that yes, asking nothing more.
/// Without one, a yes in a program's window takes the unattended owner unlock
/// (the phone, then Touch ID, Windows Hello or the OS password), never the
/// phrase; a terminal's yes takes the signer's prompt with the yes given. The
/// same signers, through the ceremony's one door.
pub(crate) fn sign_after_yes(
    config_dir: &std::path::Path,
    ps: &PersistentAccessStore,
    object: Object,
    auth: &OwnerAuthArgs,
    verifier: &tunlion_owner_proof::OwnerVerifier,
    consent: crate::consent::Consent,
) -> Result<(Signed, Option<(String, u32)>)> {
    let me = crate::overlay::overlay_pubkey_bytes().ok();
    if let Some(key) = crate::consent::file_key_here(config_dir, ps, me.as_ref()) {
        return Ok((key.sign(object, &consent)?, None));
    }
    if consent.way() == crate::consent::Way::Program {
        return crate::owner_proof::sign_with_owner_auth_unattended(config_dir, ps, me.as_ref(), object, true, verifier);
    }
    sign_blocking(config_dir, ps, object, auth, Proof { given: Some(consent), owner_key: true, touchid: true }, verifier)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A Linux primary (a file owner key, no OS prompt) confirms a queued
    /// owner action itself, at its terminal; a device with no owner key
    /// leaves it to the primary; a reachable unlock never queues at all.
    #[test]
    fn a_queued_owner_action_is_confirmed_where_the_owner_key_is() {
        assert!(confirm_here(false, true), "the primary with a file owner key");
        assert!(!confirm_here(false, false), "no owner key here: the primary confirms it");
        assert!(!confirm_here(true, true), "an unlock reached the owner: nothing was queued");
        assert_eq!(CONFIRM_HERE_ARGV, ["pending", "confirm"]);
    }

    #[test]
    fn the_consent_prompt_shows_its_default() {
        assert_eq!(prompt_with_choice("  Remove b now?", false), "  Remove b now? [y/N]: ");
        assert_eq!(prompt_with_choice("  Revoke it too?", true), "  Revoke it too? [Y/n]: ");
    }

    /// Without a person nothing is asked and the choices are their defaults,
    /// in order.
    #[test]
    fn an_unattended_run_answers_the_defaults_and_asks_nothing() {
        let c = Ceremony { mode: Mode::Queue, consent: Default::default(), confirm_here: false };
        let screen = Screen {
            entries: vec![
                Entry::Say("Remove b".into()),
                Entry::Ask { prompt: "keep one".into(), default_yes: true },
                Entry::Ask { prompt: "keep two".into(), default_yes: false },
            ],
            question: "Remove b now?".into(),
            default_yes: false,
        };
        assert_eq!(c.ask(&screen).unwrap(), vec![true, false]);
        assert!(!c.attended());
    }

    /// The signer asks nothing a person has not already been asked: every
    /// signing path of the ceremony is the confirmed one.
    #[test]
    fn a_confirmed_ceremony_signs_without_a_second_question() {
        let src = tunlion_source_scan::source!("owner_ceremony.rs");
        let finish = &src[src.find("pub(crate) async fn finish").unwrap()..src.find("pub(crate) fn queue_only").unwrap()];
        assert!(finish.contains("self.consent.borrow_mut().take()"), "finish signs with the consent the screen took, exactly when it asked");
    }

    /// No command signs an owner object, queues one or prints its challenge
    /// itself, whichever key source it uses (an owner key, Touch ID, a
    /// roaming key, the phrase): the ceremony is the only caller of the signer
    /// and the queue. `owner_proof.rs` defines the signer and calls it nowhere.
    /// (Pure scan of the CLI's production sources.)
    #[test]
    fn no_command_signs_an_owner_object_outside_the_ceremony() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let allowed = ["owner_ceremony.rs", "owner_sign.rs"];
        let needles = [
            "owner_sign::sign_now(",
            "owner_sign::queue(",
            "owner_sign::challenge(",
            "sign_with_owner_auth(",
            "sign_with_owner_auth_confirmed(",
        ];
        let mut offenders = Vec::new();
        let mut stack = vec![dir];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).unwrap().flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                    continue;
                }
                let name = p.file_name().unwrap().to_string_lossy().to_string();
                if !name.ends_with(".rs") || allowed.contains(&name.as_str()) || name == "tests.rs" || name.ends_with("_tests.rs") {
                    continue;
                }
                let src = tunlion_source_scan::production(&tunlion_source_scan::read(&p));
                let src = src.as_str();
                for n in needles {
                    // The signer's own definitions (and the docs naming them)
                    // are not callers.
                    let calls = src.lines().filter(|l| {
                        let t = l.trim_start();
                        l.contains(n) && !t.starts_with("//") && !t.contains("fn ")
                    });
                    if calls.count() > 0 {
                        offenders.push(format!("{name}: {n}"));
                    }
                }
            }
        }
        assert!(offenders.is_empty(), "owner objects must be signed through owner_ceremony: {offenders:#?}");
    }

    /// The enrolment a code join buys is signed in one place: the shared
    /// grant builder, through the signer's one door. `pair_cmd.rs` calls the
    /// owner signer only from the `EnrolSigner` implementation, never from the
    /// ceremony's own code.
    #[test]
    fn the_code_join_enrol_is_signed_only_through_the_shared_door() {
        let src = tunlion_source_scan::source!("pair_cmd.rs");
        let src = &src[..src.find("\n#[cfg(test)]\nmod enrol_flow_tests").unwrap_or(src.len())];
        let door = src.find("impl filament_peerloop::pair_host::EnrolSigner for").expect("the terminal's EnrolSigner");
        // The impl is the last item of its block; everything else in the file is outside the door.
        let end = src[door..].find("\n}\n").map(|e| door + e + 3).unwrap();
        let outside = format!("{}{}", &src[..door], &src[end..]);
        for n in ["sign_blocking(", "sign_with_owner_auth", "insert_signed(", "persist_counter_update("] {
            assert!(!outside.contains(n), "the code join must sign through pair_host::seal_enrol_grant, not call {n}");
        }
    }

    /// `pending confirm`'s way, over every input: a person at a terminal
    /// confirms; `--json` with no `--yes` and no proof named takes the owner
    /// unlock, exactly where `freeze` and `remove` do (`mode_unlock`);
    /// `--yes` signs with the proof named; anything else is refused.
    #[test]
    fn pending_confirm_unlocks_where_freeze_does() {
        for bits in 0u8..64 {
            let b = |i: u8| bits & (1 << i) != 0;
            let (can_prompt, yes) = (b(0), b(1));
            let auth = OwnerAuthArgs {
                phrase_file: b(2).then(|| "-".to_string()),
                assertion_file: b(3).then(|| std::path::PathBuf::from("a.json")),
                owner_device: b(4),
                challenge: b(5),
                ..OwnerAuthArgs::default()
            };
            let at = format!("can_prompt={can_prompt} yes={yes} phrase={} assertion={} primary={} challenge={}", b(2), b(3), b(4), b(5));
            let named = b(2) || b(3) || b(4);
            let unlock_like_freeze = owner_sign::mode_unlock(can_prompt, yes, &auth).ok() == Some(Mode::Unlock);
            let want = if can_prompt && !yes {
                Some(ConfirmWay::Attended)
            } else if !yes && !named && !b(5) {
                Some(ConfirmWay::Unlock)
            } else if yes {
                Some(ConfirmWay::Named)
            } else {
                None
            };
            let got = confirm_way(can_prompt, yes, &auth).ok();
            assert_eq!(got, want, "{at}");
            assert_eq!(got == Some(ConfirmWay::Unlock), unlock_like_freeze, "not freeze's rule: {at}");
        }
    }

    /// The unlock signs only with rank 2: the arm of `confirm_queue` that
    /// takes it calls the no-terminal signer, which offers the phone and this
    /// device's Touch ID key, and nothing there reaches the owner key in a
    /// file or the phrase. A rank-1 key unlocked into a rank-2 confirmation
    /// would be the escalation the rank rule forbids.
    #[test]
    fn the_unlock_never_reaches_the_file_key_or_the_phrase() {
        let src = tunlion_source_scan::source!("owner_ceremony.rs");
        let body = &src[src.find("pub(crate) async fn confirm_queue(").unwrap()..src.find("/// How a blocking signer is allowed").unwrap()];
        let arm = &body[body.find("ConfirmWay::Unlock =>").expect("the unlock arm")..];
        let arm = &arm[..arm.find("ConfirmWay::Named").expect("the arm after it")];
        assert!(arm.contains("sign_with_owner_auth_unattended("), "{arm}");
        for n in ["sign_blocking(", "owner_key", "allows_rank1", "phrase"] {
            assert!(!arm.contains(n), "the unlock arm names {n}: {arm}");
        }
        let op = tunlion_source_scan::source!("owner_proof.rs");
        // The signer picks its way through `unattended_way` (the one reading
        // of what an unattended unlock can use, shared with the rename's
        // queue-or-unlock choice): the way is read there, so the Touch ID key
        // is offered there, and none of the three reaches a file key or the
        // phrase.
        let body_of = |f: &str| {
            let from = op.find(f).unwrap_or_else(|| panic!("no {f}"));
            let end = from + op[from..].find("\n}\n").unwrap();
            &op[from..end]
        };
        for (f, offers) in [
            ("pub(crate) fn sign_with_owner_auth_unattended(", "unattended_way("),
            ("pub(crate) fn unattended_way(", "offered_touchid_key("),
            ("fn phone_first_unattended(", "offered_touchid_key("),
        ] {
            let signer = body_of(f);
            for n in ["owner_device", "interactive_offer", "load_owner_device_key", "RecoveryPhrase", "phrase_file", "Ed25519KeyPair"] {
                assert!(!signer.contains(n), "{f} reaches {n}");
            }
            assert!(signer.contains(offers), "{f} offers no Touch ID key (through {offers})");
        }
        let signer = body_of("pub(crate) fn sign_with_owner_auth_unattended(");
        assert!(signer.contains("UnattendedWay::TouchId =>") && signer.contains("sign_object_named("), "the signer signs with the Touch ID key the way names");
    }

    /// `pending confirm` is the ceremony too: its command owns no consent
    /// question, no signing and no recording of its own.
    #[test]
    fn pending_confirm_is_the_ceremony_not_a_second_path() {
        let src = tunlion_source_scan::source!("owner_proof.rs");
        let from = src.find("pub(crate) async fn pending_cmd(").unwrap();
        let body = &src[from..src.find("/// The passkey test signers").unwrap()];
        let confirm = &body[body.find("PendingAction::Confirm").unwrap()..body.find("PendingAction::Clear").unwrap()];
        for n in ["sign_with_owner_auth", "insert_signed(", "confirm_yes_no(", "persist_counter_update("] {
            assert!(!confirm.contains(n), "pending confirm must not call {n} itself");
        }
        assert!(confirm.contains("owner_ceremony::confirm_queue("));
    }

    /// What a removal offers and signs is the shared plan
    /// (`filament_peerloop::owner_plan`): the terminal keeps no rule of its own,
    /// so the app and the desktop render the same screen.
    #[test]
    fn the_removal_screen_is_the_shared_plan() {
        let src = tunlion_source_scan::source!("freeze_cmd.rs");
        let production = tunlion_source_scan::production(&src);
        let production = production.as_str();
        for own in ["fn default_keep", "fn keepable", "fn plan_keep", "fn undone", "fn needs_rank2", "fn protected_devices"] {
            assert!(!production.contains(own), "freeze_cmd defines {own} itself instead of owner_plan");
        }
        assert!(production.contains("removal_items(") && production.contains("removal_objects("));
    }
}
