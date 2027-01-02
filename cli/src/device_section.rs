//! The section a listed device files under and the detail rows its page
//! shows, decided once for every list: the CLI's `devices` (its text and
//! `--json`, which the desktop renders) and the phone's core. The desktop
//! includes this file by path (`tunlion-desktop-common`) and so does the
//! core (`tunlion-core`), so it depends on nothing. Pure.
//!
//! A device the owner removed is in no section: removal forgets it (each
//! device drops its record of it when the signed removal reaches it), and a
//! record not yet dropped is not listed either. A frozen device of the
//! owner's stays one of the owner's, marked frozen.

/// Where a listed device files. The wire word ([`Section::word`]) is the
/// `tier` of `devices --json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Section {
    /// One of the owner's devices (enrolled, or enrolled and frozen).
    Fleet,
    /// A runner: a CI lease or a borrowed box, listed while it lasts.
    Ephemeral,
    /// Someone else's device: a person the owner invited, or a peer that
    /// holds another identity.
    External,
    /// Paired by a code here, on a device with no identity of its own.
    Paired,
    /// Paired by code with no certificate: not certified as anyone's.
    NeedsReview,
}

/// Every section, in the order the lists show them.
pub const SECTIONS: [Section; 5] = [Section::Fleet, Section::Ephemeral, Section::External, Section::Paired, Section::NeedsReview];

impl Section {
    /// The wire word (`devices --json` `tier`) and the text list's heading.
    pub fn word(self) -> &'static str {
        match self {
            Section::Fleet => "FLEET",
            Section::Ephemeral => "EPHEMERAL",
            Section::External => "EXTERNAL",
            Section::Paired => "PAIRED",
            Section::NeedsReview => "NEEDS REVIEW",
        }
    }

    /// The section a wire word names; None for a word no section has.
    pub fn from_word(word: &str) -> Option<Section> {
        SECTIONS.into_iter().find(|s| s.word() == word)
    }

    /// What the text list says under its heading.
    pub fn about(self) -> &'static str {
        match self {
            Section::Fleet => "your devices",
            Section::Ephemeral => "CI and borrowed boxes, removed when they end",
            Section::External => "other people, time-boxed, deny-by-default",
            Section::Paired => "you can send each other files",
            Section::NeedsReview => "paired by code, no certificate (an old browser pairing is one)",
        }
    }

    /// The heading a window and the phone show over the section.
    pub fn heading(self) -> &'static str {
        match self {
            Section::Fleet => "Your devices",
            Section::Ephemeral => "Temporary devices",
            Section::External => "People",
            Section::Paired => "Paired",
            Section::NeedsReview => "Needs review",
        }
    }

    /// One of the owner's own (listed as yours, with no person mark).
    pub fn is_own(self) -> bool {
        matches!(self, Section::Fleet | Section::Ephemeral)
    }

    /// The word a device picker shows beside a name (`send`, `mount`).
    pub fn picker_word(self) -> &'static str {
        match self {
            Section::Fleet | Section::Ephemeral => "MY DEVICE",
            Section::External => "EXTERNAL",
            Section::Paired | Section::NeedsReview => "PAIRED",
        }
    }

    /// Whether `devices forget` of a device here drops only this device's
    /// record of it: people and paired devices. Forgetting one of the
    /// owner's devices would be removing it (`remove`).
    pub fn forgettable(self) -> bool {
        matches!(self, Section::External | Section::Paired | Section::NeedsReview)
    }
}

/// What decides a listed device's section. Pure data.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SectionFacts {
    /// The owner's signed objects make it one of the owner's devices,
    /// frozen or not (`access_store::is_owner_device_listed`).
    pub owner_device: bool,
    /// The owner removed it (`Standing::listed_apart`).
    pub removed: bool,
    /// Its standing could not be read (the access store exists and did not
    /// open): no verdict, so it is not listed as if it were outside.
    pub standing_unknown: bool,
    /// Its record is a runner's (a CI lease, a borrowed box).
    pub ephemeral: bool,
    /// The owner invited it as a person (`add --for person`).
    pub invited_as_person: bool,
    /// Its record carries a certificate.
    pub certified: bool,
    /// This device holds an identity of its own (an owner key, or the owner
    /// it joined under).
    pub holds_identity: bool,
}

/// THE section of a listed device; None for one that is not listed (the
/// owner removed it, or its standing could not be read). A certificate naming the owner says who signed it, not
/// whose device it is: only `owner_device` files under Fleet, and a person
/// the owner invited is someone else's whatever it holds. Pure.
pub fn section_of(f: &SectionFacts) -> Option<Section> {
    if f.removed || f.standing_unknown {
        return None;
    }
    Some(if f.ephemeral {
        Section::Ephemeral
    } else if f.owner_device && !f.invited_as_person {
        Section::Fleet
    } else if !f.certified {
        Section::NeedsReview
    } else if f.holds_identity || f.invited_as_person {
        Section::External
    } else {
        // No identity here: whatever the peer holds, nobody here to call it
        // "other people".
        Section::Paired
    })
}

/// What a device's detail rows say. Pure data.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DetailFacts {
    /// Its section; None for a temporary member with no record.
    pub section: Option<Section>,
    /// A temporary member: a member of the mesh that nobody chose as one of
    /// the owner's own devices (the class, never how it joined).
    pub temporary_member: bool,
    /// The named groups it is in.
    pub groups: Vec<String>,
    /// What the invitation that admitted it allows (a delegated device).
    pub invitation_allows: Vec<String>,
    /// What is granted here and not yet delivered to it, by name.
    pub on_its_way: Vec<String>,
    /// Its state word when not active: "frozen", "revoked", "expired",
    /// "lapsed" (`Standing::word`, the record's state).
    pub state: Option<String>,
    /// When all its access here ends, if it does.
    pub access_ends: Option<u64>,
    /// What became of the last change made here for it, when that is known.
    pub last_change: Option<LastChange>,
}

/// What became of the last change made here for a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LastChange {
    /// Recorded here, not yet delivered to it.
    OnItsWay,
    /// Delivered to it, at this time when known.
    Delivered(Option<u64>),
}

/// One Details row: a label, the words, and a time the client writes in its
/// own time words after them (`at`). Writing a time is rendering: which rows
/// there are, and what they say, is decided here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetailRow {
    pub label: &'static str,
    pub value: String,
    pub at: Option<u64>,
}

impl DetailRow {
    fn says(label: &'static str, value: impl Into<String>) -> DetailRow {
        DetailRow { label, value: value.into(), at: None }
    }
}

/// THE rows a device's folded Details show: only facts that are known and
/// apply. Nothing is listed as unknown or unsupported, and no raw key. Every
/// client renders these and adds none. Pure.
pub fn detail_rows(f: &DetailFacts) -> Vec<DetailRow> {
    let mut rows = Vec::new();
    let joined = match (f.temporary_member, f.section) {
        (true, _) => Some("Temporary member"),
        (false, Some(Section::Fleet)) => Some("Your device"),
        (false, Some(Section::Ephemeral)) => Some("Your device, for a while (ends when it leaves)"),
        (false, Some(Section::NeedsReview)) => Some("Paired, not yet one of your devices"),
        (false, Some(Section::External)) if !f.invitation_allows.is_empty() => Some("With an invitation"),
        (false, Some(Section::External | Section::Paired)) => Some("Paired with a code"),
        (false, None) => None,
    };
    if let Some(j) = joined {
        rows.push(DetailRow::says("Joined", j));
    }
    if !f.groups.is_empty() {
        rows.push(DetailRow::says("Groups", f.groups.join(", ")));
    }
    if !f.invitation_allows.is_empty() {
        rows.push(DetailRow::says("Invitation allows", f.invitation_allows.join(", ")));
    }
    if !f.on_its_way.is_empty() {
        rows.push(DetailRow::says("On its way to it", f.on_its_way.join(", ")));
    }
    match f.last_change {
        // Said once: the pending actions above already say it.
        Some(LastChange::OnItsWay) if f.on_its_way.is_empty() => rows.push(DetailRow::says("Last change", "On its way to it")),
        Some(LastChange::Delivered(at)) => rows.push(DetailRow { label: "Last change", value: "Delivered".into(), at }),
        _ => {}
    }
    if let Some(at) = f.access_ends {
        rows.push(DetailRow { label: "Access ends", value: String::new(), at: Some(at) });
    }
    let state = match f.state.as_deref() {
        Some("frozen") => Some("Frozen by your owner"),
        Some("revoked") => Some("Cut off"),
        Some("expired") => Some("Its access ended"),
        Some("lapsed") => Some("Its access lapsed"),
        _ => None,
    };
    if let Some(s) = state {
        rows.push(DetailRow::says("State", s));
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    fn own(f: SectionFacts) -> SectionFacts {
        SectionFacts { owner_device: true, holds_identity: true, ..f }
    }

    /// Model: each kind of device, in good standing, frozen (still the
    /// owner's device for the list) and removed (not listed at all).
    #[test]
    fn the_section_of_each_kind_of_device() {
        let cert = SectionFacts { certified: true, ..Default::default() };
        let kinds = [
            ("own, via a code", own(SectionFacts::default()), Section::Fleet),
            ("own, via a join key", own(cert), Section::Fleet),
            ("own, read on a member with no identity", SectionFacts { holds_identity: false, ..own(cert) }, Section::Fleet),
            ("a person", SectionFacts { invited_as_person: true, holds_identity: true, ..cert }, Section::External),
            ("a person, owner-enrolled certificate", SectionFacts { invited_as_person: true, owner_device: true, ..cert }, Section::External),
            ("someone's device", SectionFacts { holds_identity: true, ..cert }, Section::External),
            ("paired here with no identity", cert, Section::Paired),
            ("paired by code, no certificate", SectionFacts::default(), Section::NeedsReview),
            ("a runner", SectionFacts { ephemeral: true, ..cert }, Section::Ephemeral),
        ];
        for (was, f, section) in kinds {
            assert_eq!(section_of(&f), Some(section), "{was}");
            assert_eq!(section_of(&SectionFacts { removed: true, ..f }), None, "{was}: a removed device is listed");
            assert_eq!(section_of(&SectionFacts { standing_unknown: true, ..f }), None, "{was}: listed on a standing nobody read");
        }
        for s in SECTIONS {
            assert_eq!(Section::from_word(s.word()), Some(s));
        }
        assert_eq!(Section::from_word("REMOVED"), None);
        assert!(Section::External.forgettable() && Section::Paired.forgettable() && Section::NeedsReview.forgettable());
        assert!(!Section::Fleet.forgettable() && !Section::Ephemeral.forgettable());
    }

    /// Detail rows: only known facts that apply, never unknown, unsupported
    /// or a raw key; a frozen device says so.
    #[test]
    fn detail_rows_say_only_what_is_known() {
        let banned = ["unknown", "unsupported", "n/a", "not available", "unavailable", "none"];
        for section in SECTIONS.map(Some).into_iter().chain([None]) {
            for state in [None, Some("frozen"), Some("revoked"), Some("expired"), Some("lapsed"), Some("active"), Some("??")] {
                for groups in [vec![], vec!["ci".to_string()]] {
                    let f = DetailFacts { section, state: state.map(str::to_string), groups, ..Default::default() };
                    for DetailRow { label, value, at } in detail_rows(&f) {
                        let text = format!("{label} {value}").to_lowercase();
                        assert!(!value.trim().is_empty() || at.is_some(), "{section:?}/{state:?}: empty {label}");
                        assert!(banned.iter().all(|b| !text.contains(b)), "{section:?}/{state:?}: {text}");
                    }
                }
            }
        }
        let frozen = detail_rows(&DetailFacts { section: Some(Section::Fleet), state: Some("frozen".into()), ..Default::default() });
        assert_eq!(frozen, [DetailRow::says("Joined", "Your device"), DetailRow::says("State", "Frozen by your owner")]);
        assert!(detail_rows(&DetailFacts::default()).is_empty(), "nothing known, nothing said");
        let key = detail_rows(&DetailFacts { temporary_member: true, groups: vec!["ci".into()], ..Default::default() });
        assert_eq!(key, [DetailRow::says("Joined", "Temporary member"), DetailRow::says("Groups", "ci")]);
        // When its access ends, and what became of the last change: a time the
        // client writes in its own words; "on its way" said once.
        let timed = detail_rows(&DetailFacts {
            section: Some(Section::External),
            invitation_allows: vec!["shell".into()],
            last_change: Some(LastChange::Delivered(Some(5))),
            access_ends: Some(9),
            ..Default::default()
        });
        assert_eq!(
            timed,
            [
                DetailRow::says("Joined", "With an invitation"),
                DetailRow::says("Invitation allows", "shell"),
                DetailRow { label: "Last change", value: "Delivered".into(), at: Some(5) },
                DetailRow { label: "Access ends", value: String::new(), at: Some(9) },
            ]
        );
        let pending = |on: Vec<String>| detail_rows(&DetailFacts { on_its_way: on, last_change: Some(LastChange::OnItsWay), ..Default::default() });
        assert_eq!(pending(vec![]), [DetailRow::says("Last change", "On its way to it")]);
        assert_eq!(pending(vec!["Terminal".into()]), [DetailRow::says("On its way to it", "Terminal")]);
    }
}
