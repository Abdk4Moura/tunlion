//! What a person is told when the server refuses a pairing code. One table:
//! the CLI, the core (Android) and the browser read it, so a refusal says the
//! same thing on every surface. The browser reads `table_json()` through the
//! checked-in `frontend/src/lib/pairWords.json`, which a test keeps equal.

/// The joiner-side sentence when the inviter says the code is spent.
pub const CODE_ALREADY_USED: &str = "This code was already used by another device.";

/// The kinds of refusal a person can act on differently.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairFailure {
    BadNameplate,
    SenderGone,
    Unknown,
    Taken,
    SlowDown,
    UpdateRequired,
    Other,
}

/// Every kind, in the order the table lists them.
pub const ALL: [PairFailure; 7] = [
    PairFailure::BadNameplate,
    PairFailure::SenderGone,
    PairFailure::Unknown,
    PairFailure::Taken,
    PairFailure::SlowDown,
    PairFailure::UpdateRequired,
    PairFailure::Other,
];

/// Which kind a server `pair-error` (its `error` and additive `why`) is.
/// Already-used is claimed only when the server said taken or used.
pub fn classify(error: &str, why: &str) -> PairFailure {
    if error == "taken" || why.contains("used") || why.contains("taken") {
        return PairFailure::Taken;
    }
    match (error, why) {
        (_, "bad-nameplate") => PairFailure::BadNameplate,
        (_, "sender-gone") => PairFailure::SenderGone,
        (_, "unknown") => PairFailure::Unknown,
        ("slow-down", _) => PairFailure::SlowDown,
        ("update-required", _) => PairFailure::UpdateRequired,
        _ => PairFailure::Other,
    }
}

/// The key the browser's table is looked up by.
pub fn key(f: PairFailure) -> &'static str {
    match f {
        PairFailure::BadNameplate => "bad-nameplate",
        PairFailure::SenderGone => "sender-gone",
        PairFailure::Unknown => "unknown",
        PairFailure::Taken => "taken",
        PairFailure::SlowDown => "slow-down",
        PairFailure::UpdateRequired => "update-required",
        PairFailure::Other => "other",
    }
}

/// What was seen, without a remedy.
pub fn seen(f: PairFailure) -> &'static str {
    match f {
        PairFailure::BadNameplate => "That code is not valid.",
        PairFailure::SenderGone => "That code is not waiting for anyone any more.",
        PairFailure::Unknown => "That code does not match a waiting device. It may be mistyped, expired or already used.",
        PairFailure::Taken => CODE_ALREADY_USED,
        PairFailure::SlowDown => "Too many tries just now.",
        PairFailure::UpdateRequired => "This server needs a newer app for joining with a code.",
        PairFailure::Other => "The code was not accepted.",
    }
}

/// What to do next, in words every surface can say.
pub fn remedy(f: PairFailure) -> &'static str {
    match f {
        PairFailure::BadNameplate => "Check the words and number (a full code looks like brave-otter-ruby-3141), then enter it again.",
        PairFailure::SenderGone => "Ask the other device for a fresh code.",
        PairFailure::Unknown | PairFailure::Taken | PairFailure::Other => {
            "A code works once and expires after 10 minutes, so ask for a fresh one."
        }
        PairFailure::SlowDown => "Wait a moment, then try again.",
        PairFailure::UpdateRequired => "Update the app, then try again.",
    }
}

/// What every surface prints: what was seen, the remedy and, unless the code
/// was already used (then it is the other device that joined), that nothing was
/// joined.
pub fn sentence(f: PairFailure) -> String {
    let tail = if f == PairFailure::Taken { "" } else { " Nothing was joined." };
    format!("{} {}{tail}", seen(f), remedy(f))
}

/// The sentence for a server `pair-error`.
pub fn pair_error_sentence(error: &str, why: &str) -> String {
    sentence(classify(error, why))
}

/// Server refusals the browser's lookup is checked against: each (error, why)
/// and the kind Rust says it is.
const CASES: [(&str, &str); 12] = [
    ("invalid", "bad-nameplate"),
    ("invalid", "sender-gone"),
    ("invalid", "unknown"),
    ("invalid", ""),
    ("taken", ""),
    ("invalid", "used"),
    ("invalid", "taken"),
    ("slow-down", ""),
    ("update-required", ""),
    ("?", ""),
    ("", ""),
    ("slow-down", "unknown"),
];

/// The table as JSON for the browser: `words` (key -> sentence) and `cases`
/// (error, why -> key), the page's own classifier is tested against the cases.
pub fn table_json() -> String {
    let words: Vec<String> = ALL.iter().map(|f| format!("    {:?}: {:?}", key(*f), sentence(*f))).collect();
    let cases: Vec<String> =
        CASES.iter().map(|(e, w)| format!("    [{e:?}, {w:?}, {:?}]", key(classify(e, w)))).collect();
    format!("{{\n  \"words\": {{\n{}\n  }},\n  \"cases\": [\n{}\n  ]\n}}\n", words.join(",\n"), cases.join(",\n"))
}

// -------------------------------------------------------- how a ceremony ended
// The sentences a pairing ceremony ends in when it stopped short of the owner's
// devices. The CLI prints them; nothing else spells them.

/// A ceremony that did not end as one of the owner's devices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Shortfall {
    /// Owner side, asked for one of its devices: the peer did not become one.
    NotEnrolled { offer_seen: bool, failed_proof: bool },
    /// Owner side: certified, but the device never said it stored it.
    Unconfirmed,
    /// Owner side: certified, and the device said it could not store it.
    RefusedByDevice(String),
    /// Device side: offered its key, nobody answered.
    NoAnswer,
    /// Device side: a certificate arrived and was refused.
    GrantRefused(String),
}

/// What is said about a shortfall: the headline, one line of why, the steps
/// that finish it, and the sentence the exit status carries (when it fails).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShortfallWords {
    pub headline: String,
    pub detail: Option<String>,
    pub steps: Vec<String>,
    pub exit: Option<String>,
}

/// `peer` is the other device's shown name; `peer_word` and `own_word` are the
/// names as they are typed after `tunlion add` (the peer's, and this device's).
pub fn shortfall_words(s: &Shortfall, peer: &str, peer_word: &str, own_word: &str) -> ShortfallWords {
    match s {
        Shortfall::NotEnrolled { offer_seen, failed_proof } => ShortfallWords {
            headline: format!("{peer} is paired, but it did NOT become one of your devices"),
            detail: Some(if *failed_proof {
                format!("{peer} offered its key, but the offer did not prove it holds that key, so nothing was signed")
            } else if *offer_seen {
                format!("{peer} offered its key, but it was not certified")
            } else {
                format!("{peer} never offered its device key (it may run an older tunlion, or the connection dropped)")
            }),
            steps: vec![format!("update tunlion on {peer}, then run `tunlion add {peer_word}` here and `tunlion join <code>` on {peer}")],
            exit: Some(format!("{peer} is paired, but it did not become one of your devices")),
        },
        Shortfall::Unconfirmed => ShortfallWords {
            headline: format!("{peer} was certified here, but it did not confirm it stored the certificate"),
            detail: Some(format!("if `tunlion devices` on {peer} does not list this device under your devices, send the certificate again")),
            steps: vec![resend_certificate(peer)],
            exit: None,
        },
        Shortfall::RefusedByDevice(why) => ShortfallWords {
            headline: format!("{peer} was certified here, but {why}"),
            detail: Some("it is not one of your devices yet".into()),
            steps: vec![format!("fix that on {peer}, then {}", resend_certificate(peer))],
            exit: None,
        },
        Shortfall::NoAnswer => ShortfallWords {
            headline: format!("{peer} did not answer whether this device is one of its owner's devices, so this is only a pairing"),
            detail: None,
            steps: vec![format!("to make it one: on {peer} run `tunlion add {own_word}`, then the `tunlion join` line it prints, here")],
            exit: None,
        },
        Shortfall::GrantRefused(why) => ShortfallWords {
            headline: format!("{peer} sent a certificate this device could not accept, so this is only a pairing"),
            detail: Some(why.clone()),
            steps: vec![format!("on {peer}: `tunlion add {own_word}`, then the `tunlion join` line it prints, here")],
            exit: Some(format!("{peer} sent a certificate this device could not accept")),
        },
    }
}

/// The step that delivers the certificate again to a device the owner already
/// certified. Not `tunlion add <name>`: the name is taken by that very device,
/// so it is refused. An own-device code with no name is not, and the device's
/// signed Enrol is found and delivered without a new question or signature
/// (`filament_peerloop::pair_host::enrol_offer_decision`, `already_enrolled`).
fn resend_certificate(peer: &str) -> String {
    format!("`tunlion add --for device` here, then `tunlion join <code>` on {peer}")
}

/// `up` with a join key made in another mesh than the one this device holds:
/// refused before anything is signed, and what to do.
pub const JOIN_KEY_OTHER_MESH: &str = "this device already belongs to another mesh than this key's, so the key was not used and nothing was joined; to join that mesh instead, run `tunlion reset` here first (this removes this device's own mesh), then join again";

/// The owner answered no: the pairing stays, without a certificate.
pub const KEPT_AS_PAIRING: &str = "kept as a pairing: files only, no owner certificate";

/// A browser is paired and cannot join a fleet: said as a success, in one line.
pub fn browser_paired(peer: &str) -> String {
    format!("{peer} is paired \u{b7} a browser reaches this device through what this pairing granted it, but cannot join your fleet, so it is not one of your devices")
}

/// ONE NAME RULE: a device is given a name another device of the mesh still
/// holds (a reset device's earlier self, say). Nothing is refused: the new
/// device is listed as `given` (the name with its key's first four hex digits;
/// `None` while its key is not known yet), and the line names the command that
/// frees the name. Every way a device gets a name says this one line.
pub fn name_held(name: &str, holder: &str, given: Option<&str>) -> String {
    let listed = match given {
        Some(g) => g.to_string(),
        None => format!("{name}-<first four hex digits of its key>"),
    };
    format!("{name} is held by another device of this mesh, so the new device is listed as {listed}; `tunlion remove {holder}` frees the name")
}

/// Said by a reset on a device that held an owner credential of its own. The
/// credential is listed only by the stores that hold its record, and this
/// device cannot know whether its record reached any other (a credential
/// added while cut off reached none, and the reset wiped the one store that
/// held it): so the line says only what is true either way, the condition
/// and the command that retires it, with the device's mesh name. Pure.
pub fn reset_credential_stays_listed(mesh_name: &str) -> String {
    format!("if another of your devices already has this device's owner credential, it stays listed there; remove it from one of them with `tunlion remove {mesh_name}`")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_held_name_says_the_name_given_and_the_command_that_frees_it() {
        let w = name_held("dev-c", "dev-c", Some("dev-c-1bec"));
        assert!(w.contains("listed as dev-c-1bec") && w.contains("`tunlion remove dev-c` frees the name"), "{w}");
        assert!(name_held("dev-c", "dev-c", None).contains("listed as dev-c-<first four hex digits of its key>"));
    }

    #[test]
    fn a_reset_says_the_credential_stays_listed_only_where_its_record_reached() {
        let w = reset_credential_stays_listed("dev-a");
        assert!(w.starts_with("if another of your devices already has this device's owner credential, it stays listed there"), "{w}");
        assert!(w.ends_with("remove it from one of them with `tunlion remove dev-a`"), "{w}");
        assert!(!w.contains("stays listed until"), "no unconditional claim about other stores: {w}");
    }

    #[test]
    fn a_refusal_says_what_was_seen_and_that_nothing_was_joined() {
        for f in ALL {
            let s = sentence(f);
            assert!(s.ends_with("Nothing was joined.") || f == PairFailure::Taken, "{f:?}: {s}");
            assert!(s.contains(remedy(f)), "{f:?} says what to do");
            for raw in ["sender-gone", "bad-nameplate", "update-required", "slow-down"] {
                assert!(!s.contains(raw), "a raw server token reached the person: {s}");
            }
        }
        assert_eq!(classify("invalid", "unknown"), PairFailure::Unknown);
        assert_eq!(classify("invalid", "sender-gone"), PairFailure::SenderGone);
        assert_eq!(classify("invalid", "bad-nameplate"), PairFailure::BadNameplate);
        assert_eq!(classify("slow-down", ""), PairFailure::SlowDown);
        assert_eq!(classify("update-required", ""), PairFailure::UpdateRequired);
        assert_eq!(classify("?", ""), PairFailure::Other);
    }

    /// Already-used is claimed only when the server said taken or used.
    #[test]
    fn already_used_is_claimed_only_when_the_server_said_so() {
        assert!(pair_error_sentence("taken", "").starts_with(CODE_ALREADY_USED));
        assert!(pair_error_sentence("invalid", "used").starts_with(CODE_ALREADY_USED));
        for (e, w) in [("invalid", "unknown"), ("invalid", "sender-gone"), ("slow-down", ""), ("?", "")] {
            assert!(!pair_error_sentence(e, w).starts_with(CODE_ALREADY_USED), "{e} {w}");
        }
    }

    /// Every shortfall names the peer, says what to do, and a shortfall that
    /// fails the run carries its own exit sentence.
    #[test]
    fn every_shortfall_names_the_peer_and_what_to_do() {
        let all = [
            Shortfall::NotEnrolled { offer_seen: false, failed_proof: false },
            Shortfall::NotEnrolled { offer_seen: true, failed_proof: false },
            Shortfall::NotEnrolled { offer_seen: true, failed_proof: true },
            Shortfall::Unconfirmed,
            Shortfall::RefusedByDevice("it could not store it".into()),
            Shortfall::NoAnswer,
            Shortfall::GrantRefused("expired".into()),
        ];
        for sf in all {
            let w = shortfall_words(&sf, "pop", "pop", "me");
            assert!(w.headline.contains("pop"), "{sf:?}");
            assert!(w.steps.iter().all(|t| t.contains("tunlion ")), "{sf:?}: {:?}", w.steps);
            assert!(!w.headline.contains("remove"), "a pairing shortfall is not a removal: {}", w.headline);
        }
        assert!(shortfall_words(&Shortfall::NoAnswer, "pop", "pop", "me").exit.is_none());
        assert!(shortfall_words(&Shortfall::GrantRefused("x".into()), "pop", "pop", "me").exit.is_some());
        assert!(browser_paired("web").starts_with("web is paired"));
    }

    /// A device already certified here cannot be added again by its name
    /// (`tunlion add pop` is refused: pop is already one of your devices), so
    /// the steps for it never name it after `tunlion add`.
    #[test]
    fn a_certified_device_is_never_told_to_add_it_by_name_again() {
        for sf in [Shortfall::Unconfirmed, Shortfall::RefusedByDevice("it could not store it".into())] {
            let w = shortfall_words(&sf, "pop", "pop", "me");
            assert!(w.steps.iter().all(|t| !t.contains("tunlion add pop")), "{sf:?}: {:?}", w.steps);
            assert!(w.steps.iter().any(|t| t.contains("`tunlion add --for device` here, then `tunlion join <code>` on pop")), "{sf:?}: {:?}", w.steps);
        }
    }

    #[test]
    #[ignore]
    fn print_pair_words() {
        print!("{}", table_json());
    }
}
