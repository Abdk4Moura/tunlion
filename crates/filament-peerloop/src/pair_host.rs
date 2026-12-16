//! The host half of `add --for device --via code`, shared by the terminal and
//! the core. This file holds the rules that half runs on; the CLI and the core
//! both call them, neither keeps a copy. Pure: no terminal, no store, no socket.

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







/// What the owner device shows before it asks: the device's name, its full
/// key (compared with the joining device's own screen), and what yes does. Pure.
pub fn own_device_question(name: &str, key: &[u8; 32]) -> Vec<String> {
    vec![
        format!("{name} asks to be one of your devices."),
        format!("  name:  {name}"),
        format!("  key:   {}", crate::owner_words::fingerprint_long(key)),
        format!("  full:  {}", hex::encode(key)),
        "Compare this name and key with the joining device's screen. Yes signs it in with your owner key; a code only proves someone typed it, not whose device it is.".to_string(),
    ]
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
        assert!(!include_str!("pair_host.rs").contains(&format!("EnrolOfferDecision::{}", "Certify")));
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

}
