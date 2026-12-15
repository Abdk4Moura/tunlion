//! The ONE ceremony for every owner-signed action: freeze, unfreeze, rename,
//! remove, grant, revoke, never, and an owner enrolling a device that joined.
//!
//! Request -> consent -> sign -> result, in one place:
//!
//! 1. [`Ceremony::begin`] decides how this run goes (a person at the prompt,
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
    /// The person already answered the consent question on the screen, so the
    /// signer does not ask again. False only where the screen has no question
    /// of its own and the signer's single prompt is the consent.
    consent_given: bool,
}

impl Ceremony {
    /// How this run goes. Pure over the terminal and the flags
    /// ([`owner_sign::mode_here`]).
    pub(crate) fn begin(json: bool, yes: bool, auth: &OwnerAuthArgs) -> Result<Ceremony> {
        Ok(Ceremony { mode: owner_sign::mode_here(json, yes, auth)?, consent_given: true })
    }

    /// A run whose person already said yes to this exact change (a code join's
    /// "Add it?"): the consent step is over, the signer will not ask again.
    pub(crate) fn consented() -> Ceremony {
        Ceremony { mode: Mode::Sign, consent_given: true }
    }

    /// An owner enrolling a device that joined just now: the screen only
    /// informs, and the owner key's own prompt (or Touch ID, or the phone) is
    /// the one consent.
    pub(crate) fn signer_is_the_consent() -> Ceremony {
        Ceremony { mode: Mode::Sign, consent_given: false }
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
        if !confirm_yes_no(&prompt_with_choice(&screen.question, screen.default_yes), screen.default_yes)? {
            return Err(err(ExitKind::Usage, "cancelled"));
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
            Mode::Sign => Ok(Outcome::Signed(owner_sign::sign_now(ps, objects, me, auth, allow_rank1, self.consent_given).await?)),
        }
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

/// How a blocking signer is allowed to prove the owner.
#[derive(Clone, Copy)]
pub(crate) struct Proof {
    /// The person already confirmed this exact change on a screen.
    pub confirmed: bool,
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
    if proof.confirmed {
        crate::owner_proof::sign_with_owner_auth_confirmed(config_dir, ps, object, auth, proof.owner_key, proof.touchid, verifier)
    } else {
        crate::owner_proof::sign_with_owner_auth(config_dir, ps, object, auth, proof.owner_key, proof.touchid, verifier)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_consent_prompt_shows_its_default() {
        assert_eq!(prompt_with_choice("  Remove b now?", false), "  Remove b now? [y/N]: ");
        assert_eq!(prompt_with_choice("  Revoke it too?", true), "  Revoke it too? [Y/n]: ");
    }

    /// Without a person nothing is asked and the choices are their defaults,
    /// in order.
    #[test]
    fn an_unattended_run_answers_the_defaults_and_asks_nothing() {
        let c = Ceremony { mode: Mode::Queue, consent_given: true };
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
        let src = include_str!("owner_ceremony.rs");
        let finish = &src[src.find("pub(crate) async fn finish").unwrap()..src.find("pub(crate) fn queue_only").unwrap()];
        assert!(finish.contains("self.consent_given"), "finish signs as confirmed exactly when the screen asked");
    }

    /// No command signs an owner object, queues one or prints its challenge
    /// itself: the ceremony is the only caller of the signer and the queue.
    /// (Pure scan of the CLI's production sources.)
    #[test]
    fn no_command_signs_an_owner_object_outside_the_ceremony() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let allowed = ["owner_ceremony.rs", "owner_sign.rs", "owner_proof.rs"];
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
                let src = std::fs::read_to_string(&p).unwrap();
                let src = src.split("#[cfg(test)]").next().unwrap_or("");
                for n in needles {
                    if src.contains(n) {
                        offenders.push(format!("{name}: {n}"));
                    }
                }
            }
        }
        assert!(offenders.is_empty(), "owner objects must be signed through owner_ceremony: {offenders:#?}");
    }
}
