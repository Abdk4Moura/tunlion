//! The asker's half of "Ask my phone", as frozen in the design spec (API v1,
//! section 10.4): the functions and types the CLI codes against.
//!
//! A STUB until the bridge lands (`filament_peerloop::owner_ask`, PR B). The
//! shapes, names and words here are that API's, so moving to the bridge is a
//! `use` of the real module in place of this file. Until then nothing here can
//! reach a phone: [`ask_receivers`] returns no receiver, so no owner-proof
//! prompt offers "Ask my phone" and every command behaves as before. The
//! flows are exercised through [`crate::phone_ask::AskCore`], scripted in
//! tests (and, under the `test-hooks` feature, from a file for the pty
//! tests).
//!
//! [`asker_line`] and [`NO_TERMINAL_LINE`] carry the section 3 words exactly:
//! all user-facing words for an ask come from the core (P3), and the CLI
//! never composes its own sentence for one.

use std::path::Path;

use tunlion_objects::{AskPayload, DeviceKey, Hash, PublicKey, Signed};

/// A device that can receive an ask: one of the owner's phones, holding a
/// live passkey credential held on itself (its security chip).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AskReceiver {
    pub device: DeviceKey,
    pub name: String,
    pub online: bool,
}

/// The phones that would receive an ask from this device now. Empty: no "Ask
/// my phone" row.
///
/// Stub: always empty until the bridge lands.
pub fn ask_receivers(_dir: &Path, _now: u64) -> Vec<AskReceiver> {
    Vec::new()
}

/// Whether `ask` may go to a phone: its object accepts a passkey (rank 2)
/// and the phone can show it (section 2's table).
///
/// Stub: never, until the bridge lands.
pub fn ask_offered(_dir: &Path, _ask: &AskPayload) -> bool {
    false
}

/// An ask that was signed, stored and pushed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AskStarted {
    pub ask_id: Hash,
    /// The two-digit number the person matches on the phone (10 to 99).
    pub number: u8,
    pub receivers: Vec<AskReceiver>,
    /// UTC seconds: this device's own clock at the start, plus `ASK_TTL`.
    pub expires_at: u64,
}

/// Why an ask could not be started, withdrawn or claimed (v1.1, 10.7).
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(dead_code)] // the bridge's variants; the stub builds only some
pub enum AskError {
    NotReady(String),
    NoReceiver,
    NotOffered,
    /// The ask is closed (withdrawn, expired, or a decline is held).
    NotOpen,
    Io(String),
}

impl std::fmt::Display for AskError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AskError::NotReady(why) | AskError::Io(why) => f.write_str(why),
            AskError::NoReceiver => f.write_str("no phone can receive an ask"),
            AskError::NotOffered => f.write_str("this change cannot go to a phone"),
            AskError::NotOpen => f.write_str("the ask is no longer open"),
        }
    }
}

impl std::error::Error for AskError {}

/// Sign an `OwnerAsk` for `ask` with this device's key, store it and push it.
///
/// Stub: refuses, until the bridge lands.
pub fn start_ask(_dir: &Path, _ask: AskPayload, _now: u64) -> Result<AskStarted, AskError> {
    Err(AskError::NotReady("asking a phone is not available in this build".into()))
}

/// Why a phone said no, as its direct link reports it: for display only
/// (section 9). The signed `Answer` alone is the authority that it declined.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeclineReason {
    Declined,
    WrongNumber,
    CannotShow,
    KeyNotCounting,
    KeyUnusable,
}

/// What an accepted ask carries (v1.1): the signed object, or for lockdown
/// off the chip key and its signature over the lockdown-off message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Approval {
    Object(Signed),
    LockdownOff { key: PublicKey, sig: Vec<u8> },
}

/// Where an ask stands now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AskEvent {
    /// Names of the receivers not reachable now.
    Waiting { offline: Vec<String> },
    Seen { phone: String },
    /// Verified (fleet verifier, a live key in this view, the exact object):
    /// publish it now.
    Accepted { phone: String, approval: Approval },
    Declined { phone: String, reason: DeclineReason },
    Expired,
    Withdrawn,
}

/// The ask's state from the store and the link inbox.
///
/// Stub: an ask the stub never started has ended.
pub fn poll_ask(_dir: &Path, _ask_id: &Hash, _now: u64) -> AskEvent {
    AskEvent::Withdrawn
}

/// Withdraw the ask (Esc, Cancel, Ctrl-C).
///
/// Stub: nothing to withdraw.
pub fn withdraw_ask(_dir: &Path, _ask_id: &Hash) -> Result<(), AskError> {
    Ok(())
}

/// The claim made BEFORE publishing an accepted ask (v1.1): Ok only while
/// the ask is open with no decline held, and then the ask is closed as
/// published. Publish only after Ok (ASK-CLOSE).
///
/// Stub: no ask is ever open.
pub fn published(_dir: &Path, _ask_id: &Hash) -> Result<(), AskError> {
    Err(AskError::NotOpen)
}

/// The asker's words for an event: the live line and, when a phone is
/// offline, a dim second line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AskerLine {
    pub main: String,
    pub second: Option<String>,
}

/// The section 3 table, exactly. `interactive` drops the key legend ("Esc
/// for other ways."), which only a live terminal can honour.
pub fn asker_line(
    ev: &AskEvent,
    receivers: &[AskReceiver],
    number: u8,
    expires_at: u64,
    utc_offset_minutes: i32,
    interactive: bool,
) -> AskerLine {
    let all = phones(&receivers.iter().map(|r| r.name.clone()).collect::<Vec<_>>());
    // A name comes from a record another device may have written: printed
    // only once control and bidirectional characters are gone.
    let one = |p: &str| crate::access_target::shown(p);
    let legend = if interactive { " Esc for other ways." } else { "" };
    let main = match ev {
        AskEvent::Waiting { .. } => format!("Asking {all}. Choose {number:02} on your phone.{legend}"),
        AskEvent::Seen { phone } => format!("{} is showing it. Choose {number:02} on your phone.{legend}", one(phone)),
        AskEvent::Accepted { phone, .. } => format!("Accepted on {}.", one(phone)),
        AskEvent::Declined { phone, reason } => match (reason, one(phone)) {
            (DeclineReason::Declined, phone) => format!("Declined on {phone}. Nothing was signed."),
            (DeclineReason::WrongNumber, phone) => format!("The number chosen on {phone} didn't match. Nothing was signed."),
            (DeclineReason::CannotShow, phone) => format!("{phone} can't show this change, so it can't approve it."),
            (DeclineReason::KeyNotCounting | DeclineReason::KeyUnusable, phone) => {
                format!("{phone}'s owner key doesn't count now. Nothing was used.")
            }
        },
        AskEvent::Expired => format!("{all} didn't answer within 10 minutes. Nothing was signed."),
        AskEvent::Withdrawn => "Withdrawn. Nothing was signed.".to_string(),
    };
    let second = match ev {
        AskEvent::Waiting { offline } if !offline.is_empty() => {
            let end = local_time(expires_at, utc_offset_minutes, now_secs());
            Some(format!("{} is offline. It sees this when it is back, until {end}.", phones(offline)))
        }
        _ => None,
    };
    AskerLine { main, second }
}

/// No terminal, so nobody can read the number: no ask is sent (C8). The CLI
/// appends two spaces and the command to run in a terminal (C4).
pub const NO_TERMINAL_LINE: &str =
    "This needs your approval, and nobody is at this terminal to ask your phone. Run it in a terminal:";

/// `{phone}`: one name, or `your phones ({a}, {b})`, each made safe to
/// print (`access_target::shown`).
fn phones(names: &[String]) -> String {
    let names: Vec<String> = names.iter().map(|n| crate::access_target::shown(n)).collect();
    match names.as_slice() {
        [one] => one.clone(),
        _ => format!("your phones ({})", names.join(", ")),
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// W7: `15:35` today, `Thu 10 Dec 15:35` another day, the year added only
/// when it is not this year. Pure.
pub(crate) fn local_time(at: u64, utc_offset_minutes: i32, now: u64) -> String {
    use chrono::{DateTime, Datelike, FixedOffset};
    let Some(tz) = FixedOffset::east_opt(utc_offset_minutes * 60) else { return String::new() };
    let local = |t: u64| DateTime::from_timestamp(t as i64, 0).map(|d| d.with_timezone(&tz));
    let (Some(when), Some(today)) = (local(at), local(now)) else { return String::new() };
    if when.date_naive() == today.date_naive() {
        when.format("%H:%M").to_string()
    } else if when.year() == today.year() {
        when.format("%a %-d %b %H:%M").to_string()
    } else {
        when.format("%a %-d %b %Y %H:%M").to_string()
    }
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
