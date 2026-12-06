// Surface 3a-3e: `devices` — full/empty/degraded/falling-out/promote.
//
// Pure render functions for the device listing surfaces.

use crate::ui::{self, Tone};

/// A device entry for rendering.
#[derive(Debug, Clone)]
pub struct DeviceEntry {
    pub name: String,
    pub tier: DeviceTier,
    /// A warm link is held open RIGHT NOW. `None` = the warm-link data is
    /// unavailable on this platform/daemon (no control channel), so the row
    /// omits the status rather than asserting a falsehood (#217).
    pub online: Option<bool>,
    /// The held link's route word when it is not the ordinary one: `lan` for
    /// a link met by local discovery with no server.
    pub route: Option<String>,
    /// A short plain state, empty when there is nothing to say: "no access
    /// (revoked)", "no certificate". What it may do is in `devices --json`.
    pub detail: String,
    /// When its access ends, e.g. "access ends in 3d"; empty for none. Not a
    /// certificate's expiry, which is in `devices --json`.
    pub countdown: String,
    pub last_seen: Option<String>, // e.g. "2h ago"
}

/// Device tier (fleet / external / needs-review / mesh-roster).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceTier {
    Fleet,
    External,
    NeedsReview,
    /// A sibling learned from the owner-signed mesh roster: known by name and
    /// key, but no direct channel yet (sibling-to-sibling is not in v1). Liveness
    /// is unknown (#217), so the row must not assert online/idle/offline.
    MeshRoster,
    /// This device has no identity of its own (it paired by code and never
    /// joined anyone), so "other people" and "needs review" mean nothing here:
    /// the honest word is paired.
    Paired,
    /// Enrolled with a runner invitation (a CI lease, a borrowed box): listed
    /// while it exists and removed when its lease or offline budget ends or it
    /// departs. Never a fleet member, so it is kept out of FLEET.
    Ephemeral,
}

/// `render_devices_for` on the owner device.
#[cfg(test)]
pub fn render_devices(devices: &[DeviceEntry], pending_requests: usize, roster_heading: Option<String>) -> String {
    render_devices_for(devices, pending_requests, roster_heading, true)
}

/// The one hint under the NEEDS REVIEW section, said once for the section:
/// what such a row is (a pairing by code with no certificate; an old browser
/// pairing is one), how to remove one, and how to make it one of yours, each
/// with a real name from the section. `owner_here`: this device holds the
/// owner key, so `add` here is the step that certifies; `add` prints the
/// `join` line to run on the device. Pure.
pub fn review_hint(names: &[&str], owner_here: bool) -> String {
    let n = crate::refusal::word(names.first().copied().unwrap_or_default());
    let which = if names.len() == 1 { "it" } else { "one" };
    let add = if owner_here {
        format!("tunlion add {n}")
    } else {
        format!("tunlion add {n} on your owner device")
    };
    format!(
        "no certificate: paired by code, not one of your devices (an old browser pairing looks like this). Remove {which}: tunlion devices forget {n} \u{b7} yours? {add} prints what to run on it"
    )
}

/// The section heading: plain words, the section's name then what it holds.
fn heading(name: &str, what: &str) -> String {
    format!("  {name}  {}", ui::paint(Tone::Dim, what))
}

/// Render the full device list, `doctor`'s way: a heading per section in
/// plain words, then one row per device: the name in an aligned column, ONE
/// status word (the only colour, and only for state), then a short plain
/// detail. Capabilities, addresses and certificate expiry are in `devices
/// --json`. `roster_heading` is the already-honest heading for the
/// mesh-roster section (epoch + when received, or the expired note); `Some`
/// renders the section, `None` omits it. `owner_here` picks where the NEEDS
/// REVIEW hint sends you (see `review_hint`).
pub fn render_devices_for(
    devices: &[DeviceEntry],
    pending_requests: usize,
    roster_heading: Option<String>,
    owner_here: bool,
) -> String {
    if devices.is_empty() && pending_requests == 0 && roster_heading.is_none() {
        return render_empty();
    }
    let w = devices.iter().map(|d| d.name.chars().count()).max().unwrap_or(0).clamp(12, 32);
    let mut lines = vec![];

    if devices.is_empty() && roster_heading.is_none() {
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

    // CI leases and borrowed boxes. The ones whose access ended are counted,
    // not listed: a busy CI leaves dozens.
    let (ended, live): (Vec<&DeviceEntry>, Vec<&DeviceEntry>) =
        tier(DeviceTier::Ephemeral).partition(|d| d.detail.starts_with("no access"));
    if !live.is_empty() || !ended.is_empty() {
        lines.push(heading("EPHEMERAL", "CI and borrowed boxes, removed when they end"));
        lines.extend(live.iter().map(|d| render_device_row(d, w)));
        if !ended.is_empty() {
            let n = ended.len();
            lines.push(format!(
                "  {:<w$} {}",
                format!("{n} ended"),
                ui::paint(Tone::Dim, if n == 1 { "no access; removed when its record lapses" } else { "no access; removed when their records lapse" })
            ));
        }
        lines.push(String::new());
    }

    section(&mut lines, "EXTERNAL", "other people, time-boxed, deny-by-default", tier(DeviceTier::External).collect());

    // Rendered whenever a roster was received (fresh OR expired), so "no
    // other devices in the mesh" and "roster expired" read differently from
    // "no roster yet" (which omits the section entirely).
    if let Some(h) = roster_heading {
        let (name, what) = h.split_once("  /  ").unwrap_or((h.as_str(), ""));
        lines.push(heading(name, what));
        let rows: Vec<_> = tier(DeviceTier::MeshRoster).collect();
        if rows.is_empty() {
            lines.push(ui::paint(Tone::Dim, "  (no other devices listed)"));
        }
        lines.extend(rows.iter().map(|d| render_device_row(d, w)));
        lines.push(String::new());
    }

    section(&mut lines, "PAIRED", "you can send each other files", tier(DeviceTier::Paired).collect());

    // One hint for the section, not one per row.
    let review: Vec<_> = tier(DeviceTier::NeedsReview).collect();
    if !review.is_empty() {
        let names: Vec<&str> = review.iter().map(|d| d.name.as_str()).collect();
        section(&mut lines, "NEEDS REVIEW", "paired, not yet one of your devices", review);
        lines.insert(lines.len() - 1, format!("  {}", ui::paint(Tone::Dim, &review_hint(&names, owner_here))));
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

/// One row: name, one status word, a short plain detail. The status word is
/// the only colour: online or offline (#217: unknown liveness says so and is
/// never "offline").
fn render_device_row(d: &DeviceEntry, w: usize) -> String {
    let (word, tone) = match d.online {
        Some(true) => ("online", Tone::Ok),
        Some(false) if d.tier != DeviceTier::MeshRoster => ("offline", Tone::Dim),
        _ => ("unknown", Tone::Dim),
    };
    let mut detail: Vec<String> = Vec::new();
    if !d.detail.is_empty() {
        detail.push(d.detail.clone());
    }
    if !d.countdown.is_empty() {
        detail.push(d.countdown.clone());
    }
    if d.online == Some(true) && d.route.as_deref() == Some("lan") {
        detail.push("on the LAN".to_string());
    }
    if d.online != Some(true) {
        if let Some(seen) = &d.last_seen {
            detail.push(format!("last seen {seen}"));
        }
    }
    let name: String = d.name.chars().take(w).collect();
    format!("  {name:<w$} {}{} {}", ui::paint(tone, word), " ".repeat(8 - word.len()), ui::paint(Tone::Dim, &detail.join(", ")))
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
    format!("  {}", invitation_row_text(o, now))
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
            "  withdraw one so it can never be claimed, by its name: tunlion add --withdraw {}",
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
        "No devices yet.\n\
         Add in person:        tunlion add\n\
         Invite securely:      tunlion add --for person"
    )
}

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

    #[test]
    fn full_device_list() {
        let devices = vec![
            DeviceEntry {
                name: "pixel-7".into(),
                tier: DeviceTier::Fleet,
                online: Some(true),
                route: None,
                detail: String::new(),
                countdown: "expires in 9m".into(),
                last_seen: None,
            },
            DeviceEntry {
                name: "carol".into(),
                tier: DeviceTier::External,
                online: Some(true),
                route: None,
                detail: String::new(),
                countdown: "expires in 4m".into(),
                last_seen: None,
            },
        ];
        let s = render_devices(&devices, 0, None);
        assert!(s.contains("FLEET"), "must show fleet section");
        assert!(s.contains("EXTERNAL"), "must show external section");
        assert!(s.contains("pixel-7"), "must show fleet device");
        assert!(s.contains("carol"), "must show external device");
    }

    #[test]
    fn an_ephemeral_device_is_listed_apart_from_the_fleet() {
        let devices = vec![
            DeviceEntry {
                name: "laptop".into(),
                tier: DeviceTier::Fleet,
                online: Some(true),
                route: None,
                detail: String::new(),
                countdown: String::new(),
                last_seen: None,
            },
            DeviceEntry {
                name: "ci-worker-3".into(),
                tier: DeviceTier::Ephemeral,
                online: Some(true),
                route: None,
                detail: String::new(),
                countdown: String::new(),
                last_seen: Some("just now".into()),
            },
        ];
        let s = crate::ui::strip_ansi(&render_devices(&devices, 0, None));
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
                name: "old-laptop".into(),
                tier: DeviceTier::NeedsReview,
                online: Some(false),
                route: None,
                detail: "no certificate".into(),
                countdown: String::new(),
                last_seen: None,
            },
        ];
        let s = render_devices(&devices, 0, None);
        assert!(s.contains("NEEDS REVIEW"), "must show review section");
        assert!(s.contains("old-laptop"), "must show review device");
        // #240: this used to assert the row said "promote to continue" and
        // printed `tunlion devices promote <name>`. The verb does not exist,
        // clap rejects it, and the owner hit exactly that on his own machines.
        // The test pinned the defect, so it is inverted: the row must state the
        // condition and prescribe no action it cannot deliver.
        assert!(!s.contains("promote"), "must not prescribe a verb that does not exist: {s}");
        assert!(!s.contains("legacy trust"), "must not leak internal jargon: {s}");
        // Eval item 7: the hint names the exact command that resolves it.
        assert!(s.contains("tunlion add old-laptop"), "must give the exact command: {s}");
        assert!(!s.contains("trusted in full"), "must not claim full trust: {s}");
        assert!(!s.contains("re-pair to scope it"), "a hint with no command: {s}");
        // Said once for the section, not once per row, and with no backtick
        // commands: plain text with the real names filled in.
        let two = vec![devices[0].clone(), DeviceEntry { name: "old-tab".into(), ..devices[0].clone() }];
        let s2 = ui::strip_ansi(&render_devices(&two, 0, None));
        assert_eq!(s2.matches("no certificate: paired by code").count(), 1, "one hint per section: {s2}");
        let hint = s2.lines().find(|l| l.contains("paired by code")).unwrap();
        assert!(hint.contains("tunlion devices forget old-laptop") && hint.contains("yours? tunlion add old-laptop"), "{hint}");
        assert!(hint.contains("browser pairing") && !hint.contains('`') && !hint.contains('<'), "{hint}");
        // On a device without the owner key, `add` is sent to the owner device.
        let member = render_devices_for(&devices, 0, None, false);
        assert!(member.contains("on your owner device"), "{member}");
        assert!(!s.contains("on your owner device"), "{s}");
    }

    /// Owner report: on a device with no identity, the owner that paired it
    /// was filed under "EXTERNAL / other people, time-boxed, deny-by-default".
    #[test]
    fn a_device_with_no_identity_says_paired() {
        let devices = vec![DeviceEntry {
            name: "dovm".into(),
            tier: DeviceTier::Paired,
            online: Some(true),
            route: None,
            detail: "files".into(),
            countdown: String::new(),
            last_seen: Some("just now".into()),
        }];
        let s = ui::strip_ansi(&render_devices(&devices, 0, None));
        assert!(s.contains("PAIRED  you can send each other files"), "{s}");
        assert!(!s.contains("EXTERNAL") && !s.contains("other people"), "{s}");
        assert!(s.contains("dovm"), "{s}");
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
            name: "laptop".into(),
            tier: DeviceTier::Fleet,
            online: Some(true),
            route: None,
            detail: String::new(),
            countdown: String::new(),
            last_seen: None,
        }];
        let list = render_devices(&devices, 0, None);
        assert!(!list.contains("local index"), "the closing note is cut: {list}");
        let out = with_invitations(&list, "BLOCK");
        assert_eq!(out.lines().last(), Some("BLOCK"), "{out}");
        let empty = with_invitations(&render_empty(), "BLOCK");
        assert!(empty.starts_with("No devices yet.") && empty.ends_with("BLOCK"), "{empty}");
    }

    /// `doctor`'s shape: plain headings, an aligned name column, one status
    /// word that is the only colour, a short plain detail. No filled or half
    /// dots anywhere, no capability tokens, no addresses.
    #[test]
    fn the_list_reads_like_doctor() {
        let row = |name: &str, tier, online, detail: &str| DeviceEntry {
            name: name.into(),
            tier,
            online,
            route: None,
            detail: detail.into(),
            countdown: String::new(),
            last_seen: Some("2h ago".into()),
        };
        let devices = vec![
            row("pop-os", DeviceTier::Fleet, Some(true), ""),
            row("a-much-longer-name", DeviceTier::Fleet, Some(false), ""),
            row("carol", DeviceTier::External, Some(true), ""),
            row("old-laptop", DeviceTier::NeedsReview, Some(false), "no certificate"),
            row("sib", DeviceTier::MeshRoster, None, "known via owner"),
        ];
        let raw = render_devices(&devices, 0, Some("MESH  /  your owner's other devices".into()));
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
        assert_eq!(col("pop-os"), col("a-much-longer-name"), "{s}");
        assert_eq!(col("pop-os"), col("old-laptop"), "{s}");
        // Offline says when it was last seen; online does not.
        assert!(s.lines().any(|l| l.contains("a-much-longer-name") && l.contains("last seen 2h ago")), "{s}");
        assert!(!s.lines().any(|l| l.contains("pop-os") && l.contains("last seen")), "{s}");
        // Unknown liveness is never "offline" (#217).
        assert!(s.lines().any(|l| l.contains("sib") && l.contains("unknown")), "{s}");
    }

    /// CI workers whose access ended are counted on one line, not listed.
    #[test]
    fn ended_ci_workers_collapse_to_one_line() {
        let ended = |n: u8| DeviceEntry {
            name: format!("ci-worker-{n}"),
            tier: DeviceTier::Ephemeral,
            online: Some(false),
            route: None,
            detail: "no access (expired)".into(),
            countdown: String::new(),
            last_seen: None,
        };
        let mut devices: Vec<DeviceEntry> = (1..=5).map(ended).collect();
        devices.push(DeviceEntry { name: "ci-live".into(), detail: String::new(), online: Some(true), ..ended(9) });
        devices[1].detail = "no access (revoked)".into();
        let s = ui::strip_ansi(&render_devices(&devices, 0, None));
        assert!(s.contains("5 ended") && s.contains("no access"), "{s}");
        assert!(!s.contains("ci-worker-1") && !s.contains("ci-worker-2"), "{s}");
        assert!(s.contains("ci-live"), "a live worker keeps its row: {s}");
    }

    #[test]
    fn pending_requests_count() {
        let s = render_devices(&[], 2, None);
        assert!(s.contains("2"), "must show request count");
        assert!(s.contains("tunlion requests"), "must suggest tunlion requests");
    }
}
