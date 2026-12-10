//! The asker's half of "Ask my phone" (design spec, API v1 to v1.2, section
//! 10.4): the bridge's own functions and types (`filament_peerloop::owner_ask`,
//! PR B), re-exported so the CLI names one module.
//!
//! One wrapper stays here: [`asker_line`] prints only names with every
//! control, bidirectional and zero-width character removed
//! (`access_target::shown`), whatever the bridge was handed, because those
//! words reach a terminal and `--json`.

pub use filament_peerloop::owner_ask::{
    ask_offered, ask_receivers, poll_ask, published, start_ask, withdraw_ask, AskError, AskEvent, AskReceiver, AskStarted,
    AskerLine, Approval, DeclineReason, NO_TERMINAL_LINE,
};

/// The bridge's `asker_line` (section 3's words, exactly), over names made
/// safe to print first.
pub fn asker_line(
    ev: &AskEvent,
    receivers: &[AskReceiver],
    number: u8,
    expires_at: u64,
    utc_offset_minutes: i32,
    interactive: bool,
) -> AskerLine {
    let clean = |n: &str| crate::access_target::shown(n);
    let receivers: Vec<AskReceiver> = receivers.iter().map(|r| AskReceiver { name: clean(&r.name), ..r.clone() }).collect();
    let ev = match ev {
        AskEvent::Waiting { offline } => AskEvent::Waiting { offline: offline.iter().map(|n| clean(n)).collect() },
        AskEvent::Seen { phone } => AskEvent::Seen { phone: clean(phone) },
        AskEvent::Accepted { phone, approval } => AskEvent::Accepted { phone: clean(phone), approval: approval.clone() },
        AskEvent::Declined { phone, reason } => AskEvent::Declined { phone: clean(phone), reason: *reason },
        other => other.clone(),
    };
    filament_peerloop::owner_ask::asker_line(&ev, &receivers, number, expires_at, utc_offset_minutes, interactive)
}

/// W7 local time, the bridge's (tests read it).
#[cfg(test)]
pub(crate) fn local_time(at: u64, utc_offset_minutes: i32, now: u64) -> String {
    filament_peerloop::owner_ask::card::local_time(at, now, utc_offset_minutes).unwrap_or_default()
}

#[cfg(test)]
fn now_secs() -> u64 {
    filament_peerloop::access_store::now_utc_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rx(name: &str) -> AskReceiver {
        AskReceiver { device: [1; 32], name: name.into(), online: true }
    }

    /// Every row of section 3's table, word for word.
    #[test]
    fn the_asker_lines_are_the_spec_words() {
        let one = [rx("Pixel")];
        let line = |ev: AskEvent, i: bool| asker_line(&ev, &one, 42, 0, 0, i).main;
        assert_eq!(line(AskEvent::Waiting { offline: vec![] }, true), "Asking Pixel. Choose 42 on your phone. Esc for other ways.");
        assert_eq!(line(AskEvent::Waiting { offline: vec![] }, false), "Asking Pixel. Choose 42 on your phone.");
        assert_eq!(
            line(AskEvent::Seen { phone: "Pixel".into() }, true),
            "Pixel is showing it. Choose 42 on your phone. Esc for other ways."
        );
        let declined = |r| line(AskEvent::Declined { phone: "Pixel".into(), reason: r }, true);
        assert_eq!(declined(DeclineReason::Declined), "Declined on Pixel. Nothing was signed.");
        assert_eq!(declined(DeclineReason::WrongNumber), "The number chosen on Pixel didn't match. Nothing was signed.");
        assert_eq!(declined(DeclineReason::CannotShow), "Pixel can't show this change, so it can't approve it.");
        assert_eq!(declined(DeclineReason::KeyNotCounting), "Pixel's owner key doesn't count now. Nothing was used.");
        assert_eq!(line(AskEvent::Expired, true), "Pixel didn't answer within 10 minutes. Nothing was signed.");
        assert_eq!(line(AskEvent::Withdrawn, true), "Withdrawn. Nothing was signed.");
        let two = [rx("Pixel"), rx("Fold")];
        assert_eq!(
            asker_line(&AskEvent::Waiting { offline: vec![] }, &two, 17, 0, 0, true).main,
            "Asking your phones (Pixel, Fold). Choose 17 on your phone. Esc for other ways."
        );
    }

    /// A phone's name comes from a record: control characters (so escape
    /// sequences) and bidirectional controls never reach the terminal.
    #[test]
    fn a_phone_name_is_printed_safely() {
        let evil = "Pix\u{1b}]0;x\u{7}el\u{202e}\u{2066}";
        let all = [rx(evil)];
        for ev in [
            AskEvent::Waiting { offline: vec![evil.into()] },
            AskEvent::Seen { phone: evil.into() },
            AskEvent::Declined { phone: evil.into(), reason: DeclineReason::Declined },
            AskEvent::Expired,
        ] {
            let l = asker_line(&ev, &all, 42, now_secs() + 600, 0, true);
            for text in std::iter::once(&l.main).chain(l.second.as_ref()) {
                assert!(!text.chars().any(|c| c.is_control() || ('\u{202a}'..='\u{202e}').contains(&c) || ('\u{2066}'..='\u{2069}').contains(&c)), "{text:?}");
                assert!(text.contains("Pix]0;xel"), "{text:?}");
            }
        }
    }

    /// The offline line is dim and second; its end is local time (W7).
    #[test]
    fn the_offline_line_names_the_end_in_local_time() {
        let now = 1_800_000_000; // Fri 15 Jan 2027 08:00 UTC
        assert_eq!(local_time(now + 600, 0, now), "08:10");
        assert_eq!(local_time(now + 600, 90, now), "09:40");
        assert_eq!(local_time(now + 86_400, 0, now), "Sat 16 Jan 08:00");
        assert_eq!(local_time(now + 365 * 86_400, 0, now), "Sat 15 Jan 2028 08:00");
        let l = asker_line(&AskEvent::Waiting { offline: vec!["Pixel".into()] }, &[rx("Pixel")], 42, now_secs() + 600, 0, true);
        let second = l.second.expect("offline line");
        assert!(second.starts_with("Pixel is offline. It sees this when it is back, until "), "{second}");
        assert!(asker_line(&AskEvent::Waiting { offline: vec![] }, &[rx("Pixel")], 42, 0, 0, true).second.is_none());
    }
}
