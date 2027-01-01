// Surface 3a-3e: `devices` — full/empty/degraded/falling-out/promote.
//
// Pure render functions for the device listing surfaces.

use crate::ui::{self, Tone};

/// A device entry for rendering.
#[derive(Debug, Clone)]
pub struct DeviceEntry {
    pub name: String,
    /// The device's key: what a row is ABOUT. Two devices can go by one name
    /// (a reset device and its replacement); the key never repeats.
    pub key: Option<[u8; 32]>,
    pub tier: DeviceTier,
    /// A warm link is held open RIGHT NOW. `None` = the warm-link data is
    /// unavailable on this platform/daemon (no control channel), so the row
    /// omits the status rather than asserting a falsehood (#217).
    pub online: Option<bool>,
    /// The held link's route word when it is not the ordinary one: `lan` for
    /// a link met by local discovery with no server.
    pub route: Option<String>,
    /// The row's verdict when something is wrong (revoked, expired, review,
    /// ...): its one word, in place of liveness. None for a healthy row.
    pub verdict: Option<Verdict>,
    /// A few plain words that go with the verdict: "no certificate",
    /// "certificate expired Dec 3". What it may do is in `devices --json`.
    pub detail: String,
    /// When its access ends, e.g. "access ends in 3d"; empty for none. Not a
    /// certificate's expiry, which is in `devices --json`.
    pub countdown: String,
    pub last_seen: Option<String>, // e.g. "2h ago"
}

/// A row's verdict: the word, its severity, and whether the device's access
/// has ended (an ended CI worker is counted, not listed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verdict {
    pub word: &'static str,
    pub tone: Tone,
    pub ended: bool,
}

/// Device tier (fleet / external / needs-review / paired / ephemeral).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceTier {
    Fleet,
    External,
    NeedsReview,
    /// This device has no identity of its own (it paired by code and never
    /// joined anyone), so "other people" and "needs review" mean nothing here:
    /// the honest word is paired.
    Paired,
    /// Enrolled with a runner invitation (a CI lease, a borrowed box): listed
    /// while it exists and removed when its lease or offline budget ends or it
    /// departs. Never a fleet member, so it is kept out of FLEET.
    Ephemeral,
    /// The owner removed it (`tunlion remove`): no longer one of the owner's
    /// devices, and never a person's or a paired device because a record of
    /// it is left here. It can no longer reach anything; forgetting it drops
    /// that record. Decided by `device_view::row_tier` alone.
    Removed,
}

/// What the REMOVED section holds, in one line: the devices the owner removed
/// for good that this device still holds a record of. They reach nothing;
/// forgetting one drops its record here and changes nothing anywhere else.
pub const REMOVED_SECTION: &str = "removed for good, can no longer reach anything; forget drops the record here";

/// `render_devices_for` on the owner device.
#[cfg(test)]
pub fn render_devices(devices: &[DeviceEntry], pending_requests: usize) -> String {
    render_devices_for(devices, pending_requests, true, name_width(devices.iter().map(|d| d.name.as_str())))
}

/// The one fix line under the NEEDS REVIEW section, said once for the
/// section, in prose: what the rows are and what to do, naming the actions
/// and no command to paste (the owner's rule for this screen). `owner_here`:
/// this device holds the owner key, so adding happens here. Pure.
pub fn review_hint(owner_here: bool) -> &'static str {
    if owner_here {
        "forget strangers; add the ones that are yours"
    } else {
        "forget strangers; add yours on your primary device"
    }
}

/// The width of the name column: the longest name, at least 12, at most 32
/// (a longer name ends in an ellipsis). Shared by every block of the list so
/// the columns line up. Pure.
pub fn name_width<'a>(names: impl IntoIterator<Item = &'a str>) -> usize {
    names.into_iter().map(|n| n.chars().count()).max().unwrap_or(0).clamp(12, 32)
}

/// A name in a column `w` wide: padded, or cut with an ellipsis. Pure.
pub fn name_cell(name: &str, w: usize) -> String {
    if name.chars().count() > w {
        let cut: String = name.chars().take(w - 1).collect();
        format!("{cut}\u{2026}")
    } else {
        format!("{name:<w$}")
    }
}

/// A section heading, `doctor`'s way: the name in bold, then what it holds,
/// dim. Rows sit indented under it.
fn heading(name: &str, what: &str) -> String {
    format!("  {}  {}", ui::paint(Tone::Bold, name), ui::paint(Tone::Dim, what))
}

/// One status cell: the word in its colour, padded to the column.
pub fn status_cell(word: &str, tone: Tone) -> String {
    format!("{}{}", ui::paint(tone, word), " ".repeat(9usize.saturating_sub(word.len())))
}

/// Render the full device list, `doctor`'s way: a bold heading per section,
/// then one row per device: the name in an aligned column, ONE status word,
/// the row's verdict coloured by severity (revoked, expired, review, ...) or,
/// when nothing is wrong, its liveness, then a short plain detail.
/// Capabilities, addresses and a valid certificate's expiry are in `devices
/// --json`. `w` is the name column's width (`name_width` over every name the
/// screen shows). `owner_here` picks where the NEEDS REVIEW fix line sends you (see `review_hint`).
pub fn render_devices_for(
    devices: &[DeviceEntry],
    pending_requests: usize,
    owner_here: bool,
    w: usize,
) -> String {
    if devices.is_empty() && pending_requests == 0 {
        return render_empty();
    }
    // One bold title, as `doctor` opens with.
    let mut lines = vec![ui::paint(Tone::Bold, TITLE), String::new()];

    if devices.is_empty() {
        lines.push(ui::paint(Tone::Dim, "  No devices yet."));
        lines.push(String::new());
    }
    let tier = |t: DeviceTier| devices.iter().filter(move |d| d.tier == t);
    let section = |lines: &mut Vec<String>, name: &str, what: &str, rows: Vec<&DeviceEntry>| {
        if rows.is_empty() {
            return;
        }
        lines.push(heading(name, what));
        lines.extend(rows.iter().map(|d| render_device_row(d, w)));
        lines.push(String::new());
    };

    section(&mut lines, "FLEET", "your devices", tier(DeviceTier::Fleet).collect());
    // A device the owner enrolled without a name goes by its key name: say how
    // to name it (the one resolver reads the key name back).
    let unnamed: Vec<(String, String)> = tier(DeviceTier::Fleet)
        .filter(|d| d.name.starts_with("key "))
        .filter_map(|d| d.key.as_ref())
        .map(|k| {
            (
                filament_peerloop::device_ref::DeviceRef::for_key(k, None).key_name,
                filament_peerloop::device_name::own_name(None, "", Some(k)),
            )
        })
        .collect();
    if !unnamed.is_empty() {
        let at = lines.len().saturating_sub(1);
        for (i, (kn, suggested)) in unnamed.iter().enumerate() {
            lines.insert(
                at + i,
                ui::paint(Tone::Dim, &format!("    unnamed, to name it: tunlion devices rename {kn} {suggested}  (or any name)")),
            );
        }
    }

    // CI leases and borrowed boxes. The ones whose access ended and that are
    // not online are counted, not listed: a busy CI leaves dozens. One that
    // ended but still connects keeps its row: that is worth seeing.
    let (ended, live): (Vec<&DeviceEntry>, Vec<&DeviceEntry>) = tier(DeviceTier::Ephemeral)
        .partition(|d| d.verdict.is_some_and(|v| v.ended) && d.online != Some(true));
    if !live.is_empty() || !ended.is_empty() {
        lines.push(heading("EPHEMERAL", "CI and borrowed boxes, removed when they end"));
        lines.extend(live.iter().map(|d| render_device_row(d, w)));
        if !ended.is_empty() {
            let n = ended.len();
            lines.push(format!(
                "    {} {}{}",
                name_cell(&format!("{n} ended"), w),
                status_cell("ended", Tone::Dim),
                ui::paint(Tone::Dim, if n == 1 { "no access; removed when its record lapses" } else { "no access; removed when their records lapse" })
            ));
        }
        lines.push(String::new());
    }

    section(&mut lines, "EXTERNAL", "other people, time-boxed, deny-by-default", tier(DeviceTier::External).collect());

    section(&mut lines, "PAIRED", "you can send each other files", tier(DeviceTier::Paired).collect());

    section(&mut lines, "REMOVED", REMOVED_SECTION, tier(DeviceTier::Removed).collect());

    // One fix line for the section, under the detail column, as `doctor`
    // writes its fixes.
    let review: Vec<_> = tier(DeviceTier::NeedsReview).collect();
    if !review.is_empty() {
        section(&mut lines, "NEEDS REVIEW", "paired by code, no certificate (an old browser pairing is one)", review);
        // Under the detail column, unless that would run past 80 columns.
        let hint = review_hint(owner_here);
        let indent = (4 + w + 1 + 9).min(80 - hint.chars().count());
        let fix = format!("{}{}", " ".repeat(indent), ui::paint(Tone::Warn, hint));
        lines.insert(lines.len() - 1, fix);
    }

    if pending_requests > 0 {
        lines.push(format!(
            "  {} {} \u{b7} tunlion requests",
            pending_requests,
            if pending_requests == 1 { "request waiting" } else { "requests waiting" }
        ));
    }
    while lines.last().is_some_and(String::is_empty) {
        lines.pop();
    }
    lines.join("\n")
}

/// One row: name, one status word, a short plain detail. The word is the
/// row's verdict in its severity colour when something is wrong, else its
/// liveness (#217: unknown liveness says so and is never "offline"); where
/// the verdict takes the word, liveness moves into the detail.
fn liveness(d: &DeviceEntry) -> (&'static str, Tone) {
    match d.online {
        Some(true) => ("online", Tone::Ok),
        Some(false) => ("offline", Tone::Dim),
        _ => ("unknown", Tone::Dim),
    }
}

/// A row's one word and its colour: the verdict when there is one, else the
/// liveness. Pure.
pub fn row_word(d: &DeviceEntry) -> (&'static str, Tone) {
    d.verdict.map_or_else(|| liveness(d), |v| (v.word, v.tone))
}

fn render_device_row(d: &DeviceEntry, w: usize) -> String {
    let (live, _) = liveness(d);
    let (word, tone) = row_word(d);
    let mut detail: Vec<String> = Vec::new();
    if !d.detail.is_empty() {
        detail.push(d.detail.clone());
    }
    if !d.countdown.is_empty() {
        detail.push(d.countdown.clone());
    }
    if d.verdict.is_some() && d.online.is_some() {
        detail.push(live.to_string());
    }
    if d.online == Some(true) && d.route.as_deref() == Some("lan") {
        detail.push("on the LAN".to_string());
    }
    if d.online != Some(true) {
        if let Some(seen) = &d.last_seen {
            detail.push(format!("last seen {seen}"));
        }
    }
    format!("    {} {}{}", name_cell(&d.name, w), status_cell(word, tone), ui::paint(Tone::Dim, &detail.join(", ")))
        .trim_end()
        .to_string()
}

/// What an invitation was made for, in the words `add` uses. Pure.
pub fn invitation_kind_word(kind: Option<&str>) -> &'static str {
    match kind {
        Some("device") => "your device",
        Some("person") => "a person",
        Some("runner") => "runner, temporary",
        _ => "invitation",
    }
}

/// One INVITATIONS row: name, kind, ceiling, uses left, expiry, age. Pure but
/// for paint.
pub fn render_invitation_row(o: &crate::armed::Outstanding, now: u64) -> String {
    format!("    {}", invitation_row_text(o, now))
}

/// The row's text without its indent and glyph, for a picker. Pure but for
/// paint.
pub fn invitation_row_text(o: &crate::armed::Outstanding, now: u64) -> String {
    let allow = match &o.allow {
        Some(a) if a.is_empty() => "nothing".to_string(),
        Some(a) => a
            .iter()
            .cloned()
            .collect::<Vec<_>>()
            .join(" "),
        None => "ceiling not recorded".to_string(),
    };
    let ends = format!(
        "expires in {}",
        crate::device_view::remaining_span(o.expires.saturating_sub(now))
    );
    let mut line = format!(
        "{:<16} {:<18} {:<22} {:<22} {}",
        o.label(),
        invitation_kind_word(o.kind.as_deref()),
        allow,
        o.uses_phrase(),
        ends
    );
    if let Some(made) = o.created {
        line.push_str(&format!(
            "  {}",
            ui::paint(Tone::Dim, &format!("(made {})", crate::reset_hints::ago(now.saturating_sub(made))))
        ));
    }
    line
}

/// The INVITATIONS section of `devices`: every invitation that can still be
/// claimed, and the one command that withdraws one. `None` when there are
/// none, so the section is omitted rather than shown empty. Pure but for
/// paint.
pub fn render_invitations(list: &[crate::armed::Outstanding], now: u64) -> Option<String> {
    if list.is_empty() {
        return None;
    }
    let mut lines = vec![heading("INVITATIONS", "not used up yet: anyone holding the file can still join")];
    for o in list {
        lines.push(render_invitation_row(o, now));
    }
    lines.push(ui::paint(
        Tone::Dim,
        &format!(
            "    withdraw one so it can never be claimed, by its name: tunlion add --withdraw {}",
            crate::refusal::word(&list[0].name.clone().unwrap_or_else(|| list[0].id().to_string()))
        ),
    ));
    lines.push(String::new());
    Some(lines.join("\n"))
}

/// Put the INVITATIONS block after a rendered device list. Pure.
pub fn with_invitations(rendered: &str, block: &str) -> String {
    format!("{rendered}\n\n{}", block.trim_end())
}

/// Render the empty devices list.
pub fn render_empty() -> String {
    format!(
        "{TITLE}\n\n\
         No devices yet.\n\
         Add in person:        tunlion add\n\
         Invite securely:      tunlion add --for person",
        TITLE = ui::paint(Tone::Bold, TITLE)
    )
}

/// The list's one title, as `doctor` opens with its own.
const TITLE: &str = "tunlion devices: who this device knows";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_devices() {
        let s = render_empty();
        assert!(s.contains("No devices yet"), "must show empty message");
        assert!(s.contains("tunlion add"), "must suggest add");
        assert!(s.contains("tunlion add --for person"), "must suggest the bounded invite");
    }

    /// A device the owner enrolled without a name shows by its key name; the
    /// section says how to name it.
    #[test]
    fn an_unnamed_fleet_device_says_how_to_name_it() {
        let key = [0x1b; 32];
        let key_name = filament_peerloop::device_ref::DeviceRef::for_key(&key, None).key_name;
        let row = |name: &str, key: Option<[u8; 32]>| DeviceEntry {
            key,
            name: name.into(),
            tier: DeviceTier::Fleet,
            verdict: None,
            online: Some(false),
            route: None,
            detail: String::new(),
            countdown: String::new(),
            last_seen: None,
        };
        let s = render_devices(&[row("pixel", Some([2; 32])), row("key 1b1b 1b1b", Some(key))], 0);
        let suggested = filament_peerloop::device_name::own_name(None, "", Some(&key));
        assert!(s.contains(&format!("tunlion devices rename {key_name} {suggested}")), "{s}");
        let named = render_devices(&[row("pixel", Some([2; 32]))], 0);
        assert!(!named.contains("rename"), "a named device needs no hint: {named}");
    }

    #[test]
    fn full_device_list() {
        let devices = vec![
            DeviceEntry {
                key: None,
                name: "pixel-7".into(),
                tier: DeviceTier::Fleet,
                verdict: None,
                online: Some(true),
                route: None,
                detail: String::new(),
                countdown: "expires in 9m".into(),
                last_seen: None,
            },
            DeviceEntry {
                key: None,
                name: "carol".into(),
                tier: DeviceTier::External,
                verdict: None,
                online: Some(true),
                route: None,
                detail: String::new(),
                countdown: "expires in 4m".into(),
                last_seen: None,
            },
        ];
        let s = render_devices(&devices, 0);
        assert!(s.contains("FLEET"), "must show fleet section");
        assert!(s.contains("EXTERNAL"), "must show external section");
        assert!(s.contains("pixel-7"), "must show fleet device");
        assert!(s.contains("carol"), "must show external device");
    }

    #[test]
    fn an_ephemeral_device_is_listed_apart_from_the_fleet() {
        let devices = vec![
            DeviceEntry {
                key: None,
                name: "laptop".into(),
                tier: DeviceTier::Fleet,
                verdict: None,
                online: Some(true),
                route: None,
                detail: String::new(),
                countdown: String::new(),
                last_seen: None,
            },
            DeviceEntry {
                key: None,
                name: "ci-worker-3".into(),
                tier: DeviceTier::Ephemeral,
                verdict: None,
                online: Some(true),
                route: None,
                detail: String::new(),
                countdown: String::new(),
                last_seen: Some("just now".into()),
            },
        ];
        let s = crate::ui::strip_ansi(&render_devices(&devices, 0));
        let fleet = s.find("FLEET").expect("fleet section");
        let eph = s.find("EPHEMERAL").expect("ephemeral section");
        let worker = s.find("ci-worker-3").expect("worker row");
        let laptop = s.find("laptop").expect("laptop row");
        assert!(fleet < laptop && laptop < eph && eph < worker, "{s}");
    }

    #[test]
    fn needs_review_section() {
        let devices = vec![
            DeviceEntry {
                key: None,
                name: "old-laptop".into(),
                tier: DeviceTier::NeedsReview,
                verdict: None,
                online: Some(false),
                route: None,
                detail: "no certificate".into(),
                countdown: String::new(),
                last_seen: None,
            },
        ];
        let s = render_devices(&devices, 0);
        assert!(s.contains("NEEDS REVIEW"), "must show review section");
        assert!(s.contains("old-laptop"), "must show review device");
        // #240: this used to assert the row said "promote to continue" and
        // printed `tunlion devices promote <name>`. The verb does not exist,
        // clap rejects it, and the owner hit exactly that on his own machines.
        // The test pinned the defect, so it is inverted: the row must state the
        // condition and prescribe no action it cannot deliver.
        assert!(!s.contains("promote"), "must not prescribe a verb that does not exist: {s}");
        assert!(!s.contains("legacy trust"), "must not leak internal jargon: {s}");
        assert!(!s.contains("trusted in full"), "must not claim full trust: {s}");
        // The heading says what such a row is, in words.
        assert!(s.contains("paired by code, no certificate") && s.contains("old browser pairing"), "{s}");
        // One fix line for the section, not one per row: short prose that
        // names the actions, with no command to paste.
        let two = vec![devices[0].clone(), DeviceEntry { name: "old-tab".into(), ..devices[0].clone() }];
        let s2 = ui::strip_ansi(&render_devices(&two, 0));
        assert_eq!(s2.matches("forget strangers").count(), 1, "one fix line per section: {s2}");
        let fix = s2.lines().find(|l| l.contains("forget strangers")).unwrap();
        assert!(fix.chars().count() <= 80, "fits 80 columns with its indent: {fix:?}");
        assert!(!fix.contains("tunlion") && !fix.contains('`') && !fix.contains('<'), "no command to paste: {fix}");
        // At the fix-line indent, under the detail column, as doctor writes it.
        let row = s2.lines().find(|l| l.contains("old-laptop")).unwrap();
        let detail_col = row.find("no certificate").unwrap();
        assert_eq!(fix.find("forget strangers").unwrap(), detail_col, "{s2}");
        // A wide name column moves it left rather than past 80 columns.
        let wide = vec![DeviceEntry { name: "x".repeat(32), ..devices[0].clone() }];
        let s3 = ui::strip_ansi(&render_devices(&wide, 0));
        assert!(s3.lines().all(|l| !l.contains("forget strangers") || l.chars().count() <= 80), "{s3}");
        // On a device without the owner key, adding happens on the owner device.
        let member = render_devices_for(&devices, 0, false, 12);
        assert!(member.contains("on your primary device"), "{member}");
        assert!(!s.contains("on your primary device"), "{s}");
    }

    /// Owner report: on a device with no identity, the owner that paired it
    /// was filed under "EXTERNAL / other people, time-boxed, deny-by-default".
    #[test]
    fn a_device_with_no_identity_says_paired() {
        let devices = vec![DeviceEntry {
            key: None,
            name: "dvps".into(),
            tier: DeviceTier::Paired,
            verdict: None,
            online: Some(true),
            route: None,
            detail: "files".into(),
            countdown: String::new(),
            last_seen: Some("just now".into()),
        }];
        let s = ui::strip_ansi(&render_devices(&devices, 0));
        assert!(s.contains("PAIRED  you can send each other files"), "{s}");
        assert!(!s.contains("EXTERNAL") && !s.contains("other people"), "{s}");
        assert!(s.contains("dvps"), "{s}");
    }

    fn invitation(name: Option<&str>, kind: &str, total: Option<Option<u64>>, uses: u64) -> crate::armed::Outstanding {
        crate::armed::Outstanding {
            key_id: "0123456789abcdef".repeat(4),
            name: name.map(str::to_string),
            kind: Some(kind.to_string()),
            allow: Some(vec!["transfer".into(), "shell".into()]),
            uses,
            total,
            expires: 10_000 + 30 * 86_400,
            created: Some(10_000 - 3_600),
        }
    }

    /// "We need to see all our invites": every outstanding invitation gets a
    /// row naming who it was for, what it allows, uses left, expiry and age,
    /// with the one command that takes it back.
    #[test]
    fn outstanding_invitations_are_listed_with_the_way_to_withdraw_them() {
        let list = vec![
            invitation(Some("ci"), "device", Some(Some(20)), 1),
            invitation(Some("alice"), "person", Some(None), 0),
            invitation(None, "runner", None, 2),
        ];
        let s = ui::strip_ansi(&render_invitations(&list, 10_000).unwrap());
        assert!(s.contains("INVITATIONS"), "{s}");
        let ci = s.lines().find(|l| l.contains(" ci ")).expect("ci row");
        assert!(ci.contains("your device") && ci.contains("19 of 20 left"), "{ci}");
        assert!(ci.contains("transfer shell") && !ci.contains("OWNER-EQUIVALENT"), "{ci}");
        assert!(ci.contains("expires in 30d") && ci.contains("made 1h ago"), "{ci}");
        assert!(s.contains("alice") && s.contains("any number, not used yet"), "{s}");
        // Unnamed: listed by its id, which `add --withdraw` accepts.
        assert!(s.contains("(0123456789ab)") && s.contains("2 used"), "{s}");
        // The way to withdraw names a real one, ready to run.
        assert!(s.contains("tunlion add --withdraw ci"), "{s}");
        assert!(!s.contains('\u{2014}') && !s.contains('\u{2013}'), "no em or en dash: {s}");
        assert_eq!(render_invitations(&[], 1_000), None, "no section when there are none");
    }

    #[test]
    fn the_invitations_block_follows_the_list() {
        let devices = vec![DeviceEntry {
            key: None,
            name: "laptop".into(),
            tier: DeviceTier::Fleet,
            verdict: None,
            online: Some(true),
            route: None,
            detail: String::new(),
            countdown: String::new(),
            last_seen: None,
        }];
        let list = render_devices(&devices, 0);
        assert!(!list.contains("local index"), "the closing note is cut: {list}");
        let out = with_invitations(&list, "BLOCK");
        assert_eq!(out.lines().last(), Some("BLOCK"), "{out}");
        let empty = ui::strip_ansi(&with_invitations(&render_empty(), "BLOCK"));
        assert!(empty.starts_with("tunlion devices: who this device knows") && empty.contains("No devices yet.") && empty.ends_with("BLOCK"), "{empty}");
    }

    /// `doctor`'s shape: plain headings, an aligned name column, one status
    /// word that is the only colour, a short plain detail. No filled or half
    /// dots anywhere, no capability tokens, no addresses.
    #[test]
    fn the_list_reads_like_doctor() {
        let row = |name: &str, tier, online, detail: &str| DeviceEntry {
            key: None,
            name: name.into(),
            tier,
            verdict: None,
            online,
            route: None,
            detail: detail.into(),
            countdown: String::new(),
            last_seen: Some("2h ago".into()),
        };
        let devices = vec![
            row("studio", DeviceTier::Fleet, Some(true), ""),
            row("a-much-longer-name", DeviceTier::Fleet, Some(false), ""),
            row("carol", DeviceTier::External, Some(true), ""),
            row("old-laptop", DeviceTier::NeedsReview, Some(false), "no certificate"),
            row("sib", DeviceTier::Fleet, None, "known via owner"),
        ];
        let raw = render_devices(&devices, 0);
        let s = ui::strip_ansi(&raw);
        for dot in ['\u{25cf}', '\u{25d0}', '\u{25cb}', '\u{25c7}', '\u{21b3}'] {
            assert!(!s.contains(dot), "no {dot} in the list: {s}");
        }
        assert!(!s.contains("OWNER-EQUIVALENT") && !s.contains("  /  "), "{s}");
        // The status word starts in the same column on every row.
        let col = |name: &str| {
            let l = s.lines().find(|l| l.trim_start().starts_with(name)).unwrap();
            ["online", "offline", "unknown"].iter().filter_map(|w| l.find(w)).min()
        };
        assert_eq!(col("studio"), col("a-much-longer-name"), "{s}");
        assert_eq!(col("studio"), col("old-laptop"), "{s}");
        // Offline says when it was last seen; online does not.
        assert!(s.lines().any(|l| l.contains("a-much-longer-name") && l.contains("last seen 2h ago")), "{s}");
        assert!(!s.lines().any(|l| l.contains("studio") && l.contains("last seen")), "{s}");
        // Unknown liveness is never "offline" (#217).
        assert!(s.lines().any(|l| l.contains("sib") && l.contains("unknown")), "{s}");
    }

    /// CI workers whose access ended, and that are not online, are counted
    /// on one line, not listed. One that ended but still connects keeps its
    /// row, with its verdict.
    #[test]
    fn ended_ci_workers_collapse_to_one_line() {
        let ended = Verdict { word: "expired", tone: Tone::Err, ended: true };
        let row = |n: &str, online, verdict| DeviceEntry {
            key: None,
            name: n.into(),
            tier: DeviceTier::Ephemeral,
            verdict,
            online,
            route: None,
            detail: String::new(),
            countdown: String::new(),
            last_seen: None,
        };
        let mut devices: Vec<DeviceEntry> = (1..=5).map(|n| row(&format!("ci-worker-{n}"), Some(false), Some(ended))).collect();
        devices.push(row("ci-live", Some(true), None));
        devices.push(row("ci-revoked-online", Some(true), Some(Verdict { word: "revoked", tone: Tone::Err, ended: true })));
        let s = ui::strip_ansi(&render_devices(&devices, 0));
        assert!(s.contains("5 ended") && s.contains("no access"), "{s}");
        assert!(!s.contains("ci-worker-1") && !s.contains("ci-worker-5"), "{s}");
        assert!(s.contains("ci-live"), "a live worker keeps its row: {s}");
        assert!(s.contains("ci-revoked-online"), "an ended worker that still connects keeps its row: {s}");
    }

    /// The status word is the row's VERDICT, as in doctor: a revoked,
    /// expired or review device never shows a green "online"; its liveness
    /// moves into the detail.
    #[test]
    fn the_word_is_the_verdict_not_liveness() {
        let d = DeviceEntry {
            key: None,
            name: "stolen".into(),
            tier: DeviceTier::Fleet,
            verdict: Some(Verdict { word: "revoked", tone: Tone::Err, ended: true }),
            online: Some(true),
            route: None,
            detail: String::new(),
            countdown: String::new(),
            last_seen: None,
        };
        assert_eq!(row_word(&d), ("revoked", Tone::Err), "the verdict, coloured by severity");
        let w = 12;
        let row = ui::strip_ansi(&render_device_row(&d, w));
        assert!(row[4 + w + 1..].starts_with("revoked"), "{row}");
        assert!(row.ends_with("online"), "liveness in the detail: {row}");
        // A healthy row's word is its liveness.
        assert_eq!(row_word(&DeviceEntry { verdict: None, ..d.clone() }), ("online", Tone::Ok));
    }

    /// A name longer than the column ends in an ellipsis, so a cut name is
    /// never mistaken for the whole name.
    #[test]
    fn a_long_name_ends_in_an_ellipsis() {
        assert_eq!(name_cell("short", 8), "short   ");
        assert_eq!(name_cell("a-name-that-is-far-too-long", 8), "a-name-\u{2026}");
        assert_eq!(name_width(["a".repeat(40).as_str()]), 32);
    }

    #[test]
    fn pending_requests_count() {
        let s = render_devices(&[], 2);
        assert!(s.contains("2"), "must show request count");
        assert!(s.contains("tunlion requests"), "must suggest tunlion requests");
    }
}
