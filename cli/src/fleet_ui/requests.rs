// Surface 3f-3h: `requests` — full/empty/approve-guard/deny.
//
// Pure render functions for the consent request listing.

use crate::ui::{self, Tone};

/// A pending request entry for rendering.
#[derive(Debug, Clone)]
pub struct RequestEntry {
    pub id: u64,
    pub peer: String,
    pub capability: String,
    pub ago: String,           // e.g. "3m ago"
    pub via: Option<String>,   // omitted when request provenance is unavailable
    pub fingerprint: Option<String>,
    pub is_deliberate: bool,
    /// What it asked for, and the time it asked (the asked window is shown
    /// from then: "for 3 days, until Thu 4 Dec 04:15 UTC").
    pub wants: Option<filament_peerloop::consent::Ask>,
    pub asked_at: u64,
    /// The access the device already holds for this capability, when some
    /// but not all of the ask is covered: `Some(end)`.
    pub holds_until: Option<u64>,
}

/// The approve command a row suggests: the bare form, which grants what was
/// asked. An ask for no end needs `--for never` (or a terminal) on purpose,
/// so that row names it. Pure.
pub fn approve_command(r: &RequestEntry) -> String {
    match r.wants {
        Some(filament_peerloop::consent::Ask::NoEnd) => format!("tunlion requests approve {} --for never", r.id),
        _ => format!("tunlion requests approve {}", r.id),
    }
}

/// The asked window in words. Pure.
pub fn asked_window(r: &RequestEntry) -> String {
    match r.wants {
        Some(ask) => crate::ask_window::window_phrase(ask, r.asked_at),
        None => "no window named (approve grants 1 hour)".to_string(),
    }
}

/// Render the full requests list.
pub fn render_requests(requests: &[RequestEntry]) -> String {
    if requests.is_empty() {
        return render_empty();
    }

    let count = requests.len();
    let mut lines = vec![
        format!(
            "  {} {}",
            ui::paint(Tone::Bold, &format!("{count}")),
            ui::paint(Tone::Dim, "waiting"),
        ),
        format!("  {}", ui::paint(Tone::Dim, "updated just now")),
        String::new(),
    ];

    for r in requests.iter() {
        // The row is labelled with the request's own id: the number every
        // command takes. A list position changes as asks come and go; the id
        // the owner reads must be the id the command acts on.
        let idx = r.id;
        let cap_display = if r.is_deliberate {
            format!("{} {}", capability_label(&r.capability), ui::paint(Tone::Warn, ui::glyph_warn()))
        } else {
            capability_label(&r.capability).to_string()
        };

        lines.push(format!(
            "  {idx}   {} {} wants to  {cap_display}",
            ui::paint(Tone::Warn, ui::glyph_extern()),
            ui::paint(Tone::Warn, &r.peer),
        ));
        if let Some(via) = r.via.as_deref().filter(|via| !via.is_empty()) {
            lines.push(format!("         asked {} · {}", r.ago, via));
        } else {
            lines.push(format!("         asked {}", r.ago));
        }
        let window = asked_window(r);
        lines.push(format!(
            "         {}",
            if matches!(r.wants, Some(filament_peerloop::consent::Ask::NoEnd)) {
                ui::paint(Tone::Warn, &window)
            } else {
                window
            }
        ));
        if let Some(t) = r.holds_until {
            lines.push(format!(
                "         {}",
                ui::paint(Tone::Dim, &format!("already has it until {}; approving extends it", crate::ask_window::end_text(t)))
            ));
        }

        if let Some(ref fp) = r.fingerprint {
            lines.push(format!("         fingerprint {fp} [compare]"));
        }

        if r.is_deliberate {
            lines.push(format!(
                "         {} {}",
                ui::paint(Tone::Warn, ui::glyph_warn()),
                deliberate_explanation(&r.capability),
            ));
            lines.push(format!(
                "         [ {} ]   [ {} ]",
                ui::paint(Tone::Bold, &approve_command(r)),
                ui::paint(Tone::Dim, &format!("tunlion requests deny {}", r.id)),
            ));
        } else {
            lines.push(format!(
                "         [ {} ]   [ {} ]",
                ui::paint(Tone::Bold, &approve_command(r)),
                ui::paint(Tone::Dim, &format!("tunlion requests deny {}", r.id)),
            ));
        }
        lines.push(String::new());
    }

    // This used to offer `tunlion requests --notify 'notify-send %s'` as a hook.
    // `requests` has no --notify flag and nothing implements one, so the line
    // told the user to type a usage error. Say only what is true.
    lines.push(ui::paint(Tone::Dim, "  Nothing pushes to you yet; check `tunlion requests` for new ones."));

    lines.join("\n")
}

fn capability_label(capability: &str) -> &str {
    match capability {
        "transfer" => "send you files",
        "shell" => "OWNER-EQUIVALENT shell",
        "mount" => "write to mounted dirs",
        "all-ports" => "reach ALL ports",
        other => other,
    }
}

fn deliberate_explanation(capability: &str) -> &str {
    match capability {
        "shell" => "this is deliberate access, owner-equivalent: a real terminal that can act as you on this machine",
        "mount" => "this is deliberate access: it can change or delete your files",
        "all-ports" => "this is deliberate access: it reaches ports beyond those exposed",
        _ => "this is deliberate access",
    }
}

/// Render the empty requests list.
pub fn render_empty() -> String {
    ui::paint(Tone::Dim, "  Nothing waiting. Requests from other people show up here (pull: no tray needed yet).")
}

/// Render the approve guard for deliberate access.
pub fn render_approve_guard(request_id: u64, cap: &str) -> String {
    let label = filament_peerloop::owner_words::capability_name(cap);
    format!(
        "{err} request {request_id} asks for {label}, which is deliberate access. Name it and bound it:\n  {fix}",
        err = ui::paint(Tone::Err, ui::glyph_err()),
        fix = format!("tunlion requests approve {request_id} --allow {} --for 1h", crate::refusal::word(cap)),
    )
}

/// Render the approve success message. `end_words`: how long it lasts, from
/// [`filament_peerloop::consent::access_end_words`] ("until ...", ending
/// with a full stop).
pub fn render_approve_success(peer_name: &crate::device_names::DeviceAddr, cap: &str, end_words: &str) -> String {
    let label = if cap == "shell" {
        "act as you through a shell (OWNER-EQUIVALENT)"
    } else {
        cap
    };
    format!(
        "{ok} {peer_name} can {label} {end_words}",
        ok = ui::paint(Tone::Ok, ui::glyph_ok()), peer_name = peer_name.shown())
}

/// Render the deny success message.
pub fn render_deny_success(peer_name: &crate::device_names::DeviceAddr) -> String {
    format!(
        "{ok} Denied. {peer_name} was told nothing was shared. No trace kept.",
        ok = ui::paint(Tone::Ok, ui::glyph_ok()), peer_name = peer_name.shown())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_requests() {
        let s = render_empty();
        assert!(s.contains("Nothing waiting"), "must show empty message");
        assert!(s.contains("pull"), "must mention pull model");
    }

    #[test]
    fn full_request_list() {
        let requests = vec![
            RequestEntry {
                id: 1,
                peer: "carol".into(),
                capability: "send files".into(),
                ago: "3m ago".into(),
                via: Some("via one-time word \"amber-lantern-ferry\"".into()),
                fingerprint: Some("7f3a 9c21...".into()),
                is_deliberate: false,
                wants: None,
                asked_at: 0,
                holds_until: None,
            },
            RequestEntry {
                id: 2,
                peer: "dave".into(),
                capability: "open a shell".into(),
                ago: "18m ago".into(),
                via: Some("introduced by carol".into()),
                fingerprint: None,
                is_deliberate: true,
                wants: None,
                asked_at: 0,
                holds_until: None,
            },
        ];
        let s = render_requests(&requests);
        assert!(s.contains("carol"), "must show first peer");
        assert!(s.contains("dave"), "must show second peer");
        assert!(s.contains("send files"), "must show capability");
        assert!(s.contains("deliberate access"), "must flag deliberate");
        assert!(s.contains("approve 1"), "must show approve for id 1");
        assert!(s.contains("deny 2"), "must show deny for id 2");
    }

    #[test]
    fn request_with_fingerprint() {
        let requests = vec![
            RequestEntry {
                id: 1,
                peer: "carol".into(),
                capability: "send files".into(),
                ago: "3m ago".into(),
                via: None,
                fingerprint: Some("7f3a 9c21...".into()),
                is_deliberate: false,
                wants: None,
                asked_at: 0,
                holds_until: None,
            },
        ];
        let s = render_requests(&requests);
        assert!(s.contains("7f3a 9c21"), "must show fingerprint");
        assert!(s.contains("[compare]"), "must show compare hint");
    }

    #[test]
    fn deliberate_request_warns() {
        let requests = vec![
            RequestEntry {
                id: 2,
                peer: "dave".into(),
                capability: "shell".into(),
                ago: "18m ago".into(),
                via: Some("introduced by carol".into()),
                fingerprint: None,
                is_deliberate: true,
                wants: None,
                asked_at: 0,
                holds_until: None,
            },
        ];
        let s = render_requests(&requests);
        assert!(s.contains("deliberate access"), "must flag deliberate");
        assert!(s.contains("real terminal"), "must explain what shell means");
        assert!(s.contains("requests approve 2"), "must show the parseable approve command");
    }

    #[test]
    fn non_deliberate_request_has_no_warning() {
        let requests = vec![RequestEntry {
            id: 1,
            peer: "carol".into(),
            capability: "transfer".into(),
            ago: "3m ago".into(),
            via: None,
            fingerprint: None,
            is_deliberate: false,
            wants: None,
            asked_at: 0,
            holds_until: None,
        }];
        let s = render_requests(&requests);
        assert!(!s.contains("deliberate access"), "transfer must not render deliberate warning");
        assert!(!s.contains("⚠"), "transfer must not render warning glyph");
    }

    #[test]
    fn approve_guard() {
        let s = render_approve_guard(2, "shell");
        assert!(s.contains("request 2"), "must show request id");
        assert!(s.contains("shell"), "must show capability");
        assert!(s.contains("deliberate"), "must flag deliberate");
        assert!(s.contains("requests approve 2"), "must show the parseable approve command");
    }

    #[test]
    fn approve_success() {
        let s = render_approve_success(&crate::device_names::DeviceAddr::new("carol"), "send files", "until 15:12.");
        assert!(s.contains("carol"), "must show peer name");
        assert!(s.contains("send files"), "must show capability");
        assert!(s.contains("can send files until 15:12."), "must show the end: {s}");
    }

    #[test]
    fn deny_success() {
        let s = render_deny_success(&crate::device_names::DeviceAddr::new("carol"));
        assert!(s.contains("carol"), "must show peer name");
        assert!(s.contains("Denied"), "must confirm denial");
        assert!(s.contains("No trace kept"), "must confirm no trace");
    }

    /// No em dash in what `tunlion requests` prints (the lab read "(pull — no
    /// tray needed yet)").
    #[test]
    fn requests_output_has_no_em_dash() {
        let mut all = vec![render_empty(), render_approve_guard(7, "shell"), render_approve_guard(8, "mount")];
        for cap in ["shell", "mount", "all-ports", "other"] {
            all.push(deliberate_explanation(cap).to_string());
        }
        for s in all {
            assert!(!s.contains('\u{2014}'), "em dash in user-facing text: {s}");
        }
    }

    fn entry(id: u64, wants: Option<filament_peerloop::consent::Ask>) -> RequestEntry {
        RequestEntry {
            id,
            peer: "work-macbook-pro".into(),
            capability: "shell".into(),
            ago: "12m ago".into(),
            via: None,
            fingerprint: None,
            is_deliberate: true,
            wants,
            asked_at: 1_796_032_800,
            holds_until: None,
        }
    }

    /// The owner saw row "1" and a command for request 3. The label, the
    /// command and the id are one number now.
    #[test]
    fn the_row_label_is_the_id_the_commands_take() {
        let s = render_requests(&[entry(3, None)]);
        assert!(s.contains("  3   "), "{s}");
        assert!(!s.contains("  1   "), "{s}");
        assert!(s.contains("tunlion requests approve 3"), "{s}");
        assert!(s.contains("tunlion requests deny 3"), "{s}");
        assert!(!s.contains("--for 1h"), "the bare approve is suggested: {s}");
    }

    #[test]
    fn a_row_shows_the_asked_window() {
        use filament_peerloop::consent::Ask;
        let s = render_requests(&[entry(4, Some(Ask::For(3 * 86400)))]);
        assert!(s.contains("for 3 days, until Thu 3 Dec 10:00 UTC"), "{s}");
        let s = render_requests(&[entry(5, Some(Ask::NoEnd))]);
        assert!(s.contains("NO END"), "{s}");
        assert!(s.contains("tunlion requests approve 5 --for never"), "{s}");
        let mut partly = entry(6, Some(Ask::For(7 * 86400)));
        partly.holds_until = Some(1_796_032_800 + 3600);
        let s = render_requests(&[partly]);
        assert!(s.contains("already has it until Mon 30 Nov 11:00 UTC"), "{s}");
    }
}
