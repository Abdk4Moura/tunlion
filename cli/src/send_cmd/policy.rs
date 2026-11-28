//! Pure decisions the send loop consults: its time windows, who may run the
//! code ceremony, and when a stalled link counts as in flight.

use super::*;

/// The establishment window: `--timeout` first, then TUNLION_SEND_TIMEOUT,
/// then 60 s. Zero means "wait without limit". Pure.
pub(crate) fn establish_window(flag: Option<u64>, env: Option<&str>) -> Duration {
    let secs = flag
        .or_else(|| env.and_then(|v| v.trim().parse::<u64>().ok()))
        .unwrap_or(60);
    Duration::from_secs(secs)
}

/// A code send's establishment window: `--timeout`, then TUNLION_SEND_TIMEOUT,
/// then the code's lifetime (`claim`). Pure.
pub(crate) fn code_establish_window(flag: Option<u64>, env: Option<&str>, claim: Duration) -> Duration {
    if flag.is_none() && env.and_then(|v| v.trim().parse::<u64>().ok()).is_none() {
        return claim;
    }
    establish_window(flag, env)
}

/// How long the code really stays usable: the server's `ttl`, cut to the
/// send's own window when that is shorter (0 = no limit). Pure.
pub(crate) fn code_expiry_secs(ttl: u64, establish: Duration) -> u64 {
    if establish.is_zero() { ttl } else { ttl.min(establish.as_secs()) }
}

/// "10 min", or "45 s" under two minutes. Pure.
pub(crate) fn code_expiry_words(secs: u64) -> String {
    if secs >= 120 { format!("{} min", secs / 60) } else { format!("{secs} s") }
}

/// How long a known device may show no presence at all before `send` calls it
/// offline: 10 s (TUNLION_SEND_OFFLINE_SECS overrides), never longer than the
/// establishment window, and `None` when that window is unlimited. Pure.
pub(crate) fn offline_window(establish: Duration, env: Option<&str>) -> Option<Duration> {
    if establish.is_zero() {
        return None;
    }
    let secs = env
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(10);
    Some(Duration::from_secs(secs).min(establish))
}

/// Who may run this send's code ceremony. Decided per PAKE message.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PakePartner {
    /// From the peer already running our ceremony: feed it.
    Ours,
    /// The first peer to open OUR ceremony: it becomes the partner.
    Latch,
    /// Anyone else: ignore it entirely. It may not feed, latch or abort.
    NotOurs,
}

/// Concurrent `send --code` on one device share the sender's auto room (the
/// server moves a claimer into its creator's CURRENT room), so a receiver that
/// claimed another code meets this sender as well and runs its ceremony here.
/// The sender used to latch whoever spoke first and abort the whole transfer on
/// that peer's (necessarily) failed confirmation: code 2's sender refused its
/// own, never-claimed code, and code 1's sender could lock onto code 2's
/// receiver. A message is ours when it names our nameplate (`np`), or, from a
/// build that names none, once our code has actually been claimed. Only a
/// `pake-msg` opens a ceremony; a confirm cannot come first. Pure.
pub(crate) fn pake_partner(
    latched: Option<&str>,
    from: &str,
    is_msg: bool,
    addressed: Option<bool>,
    code_claimed: bool,
) -> PakePartner {
    match latched {
        Some(p) if p == from => PakePartner::Ours,
        Some(_) => PakePartner::NotOurs,
        None => {
            let ours = match addressed {
                Some(mine) => mine,
                None => code_claimed,
            };
            if ours && is_msg {
                PakePartner::Latch
            } else {
                PakePartner::NotOurs
            }
        }
    }
}

/// What the code ceremony's budget running out means.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PakeExpiry {
    /// Our claimer started the ceremony and did not finish it.
    Unfinished,
    /// A peer connected after the claim and NOBODY ran a ceremony at all: the
    /// only case where "the other device is older" is actually true.
    OlderPeer,
    /// Only other codes' receivers spoke. Not a failure of this transfer.
    KeepWaiting,
}

/// "Older version" was the message for every expiry, including a receiver of
/// another code that ran a ceremony against us (a current build by
/// definition). Say it only when no peer ran one. Pure.
pub(crate) fn pake_expiry(partner_latched: bool, any_pake_heard: bool) -> PakeExpiry {
    match (partner_latched, any_pake_heard) {
        (true, _) => PakeExpiry::Unfinished,
        (false, false) => PakeExpiry::OlderPeer,
        (false, true) => PakeExpiry::KeepWaiting,
    }
}

/// Whether the send's stall watchdog has a transfer in flight on its link.
/// Streaming (accepted, not all sent) always is. An offer still waiting for
/// its answer is too, but only on a channel that is already dead: waiting on
/// an answer moves no bytes, so judging it by the byte clock would cut off a
/// receiver that is simply deciding, while a dead channel can never carry the
/// answer at all. Without this, a receiver whose channel died before its
/// `file-accept` reached us (a half-open link) left the send waiting out its
/// 60 s answer bound instead of re-dialing as it does mid-transfer. Pure.
pub(super) fn stall_watch_in_flight(streaming: bool, offer_unanswered: bool, severed: bool) -> bool {
    streaming || (offer_unanswered && severed)
}

/// Whether the link an offer waits on is half-open: the offer is unanswered,
/// no person is deciding (a `file-pending` receiver is alive and says so), and
/// a peer that sends a keepalive has been silent past `DC_PEER_SILENT`.
/// `keepalive_silence_ms` is `None` for a peer whose silence means nothing (a
/// browser, or a transport with its own keepalive verdict). Pure.
pub(super) fn offer_link_half_open(
    offer_unanswered: bool,
    receiver_asking: bool,
    keepalive_silence_ms: Option<u64>,
) -> bool {
    offer_unanswered && !receiver_asking && net::peer_silent(keepalive_silence_ms)
}

#[cfg(test)]
mod stall_watch_tests {
    use super::{offer_link_half_open, stall_watch_in_flight};
    use filament_transport::net::DC_PEER_SILENT;

    /// The chaos replay's half-open link: the receiver's channel died before
    /// its file-accept reached us, and the send waited out its 60 s answer
    /// bound on a link that read alive because our own writes still drained.
    #[test]
    fn a_silent_receiver_with_an_offer_out_is_half_open() {
        let silent = Some(DC_PEER_SILENT.as_millis() as u64);
        let heard = Some(DC_PEER_SILENT.as_millis() as u64 - 1);
        assert!(offer_link_half_open(true, false, silent));
        // Heard within the bound: still waiting on a live receiver.
        assert!(!offer_link_half_open(true, false, heard));
        // A person is deciding: the receiver said so, it is not gone.
        assert!(!offer_link_half_open(true, true, silent));
        // Nothing owed: an idle link's silence is not ours to act on.
        assert!(!offer_link_half_open(false, false, silent));
        // A peer that sends no keepalive (a browser) is never judged by it.
        assert!(!offer_link_half_open(true, false, None));
    }

    #[test]
    fn an_unanswered_offer_on_a_dead_channel_is_in_flight() {
        // Streaming is in flight whatever the channel says.
        assert!(stall_watch_in_flight(true, false, false));
        assert!(stall_watch_in_flight(true, true, true));
        // The half-open link: the answer can never arrive, so repair it.
        assert!(stall_watch_in_flight(false, true, true));
        // A live channel waiting on a receiver that is deciding: not a stall.
        assert!(!stall_watch_in_flight(false, true, false));
        // Nothing outstanding: nothing to repair, dead or not.
        assert!(!stall_watch_in_flight(false, false, true));
        assert!(!stall_watch_in_flight(false, false, false));
    }
}

#[cfg(test)]
mod code_window_tests {
    use super::{
        code_establish_window, code_expiry_secs, code_expiry_words, pake_expiry, pake_partner,
        PakeExpiry, PakePartner,
    };
    use std::time::Duration;

    #[test]
    fn another_codes_receiver_never_runs_this_ceremony() {
        // Run B: code 2's sender, never claimed, met code 1's receiver in the
        // shared room. Tagged with code 1's nameplate: not ours.
        assert_eq!(pake_partner(None, "r1", true, Some(false), false), PakePartner::NotOurs);
        // Even after our code is claimed, a message for another nameplate is
        // not ours (Run A: code 1's sender latched code 2's receiver).
        assert_eq!(pake_partner(None, "r2", true, Some(false), true), PakePartner::NotOurs);
        // Our claimer's tagged message opens the ceremony.
        assert_eq!(pake_partner(None, "r1", true, Some(true), true), PakePartner::Latch);
        assert_eq!(pake_partner(None, "r1", true, Some(true), false), PakePartner::Latch);
        // An untagged build counts only once our code was claimed.
        assert_eq!(pake_partner(None, "r1", true, None, false), PakePartner::NotOurs);
        assert_eq!(pake_partner(None, "r1", true, None, true), PakePartner::Latch);
        // A confirm cannot open a ceremony.
        assert_eq!(pake_partner(None, "r1", false, Some(true), true), PakePartner::NotOurs);
        // Once latched: only that peer, and nobody else, even with our tag.
        assert_eq!(pake_partner(Some("r1"), "r1", false, Some(true), true), PakePartner::Ours);
        assert_eq!(pake_partner(Some("r1"), "r2", true, Some(true), true), PakePartner::NotOurs);
    }

    #[test]
    fn older_version_only_when_nobody_ran_a_ceremony() {
        assert_eq!(pake_expiry(false, false), PakeExpiry::OlderPeer);
        assert_eq!(pake_expiry(false, true), PakeExpiry::KeepWaiting);
        assert_eq!(pake_expiry(true, true), PakeExpiry::Unfinished);
        assert_eq!(pake_expiry(true, false), PakeExpiry::Unfinished);
    }

    /// A code send advertised "expires in 10 min" and gave up after 60 s.
    #[test]
    fn a_code_send_waits_as_long_as_it_advertises() {
        let claim = Duration::from_secs(600);
        let w = code_establish_window(None, None, claim);
        assert_eq!(w, claim);
        assert_eq!(code_expiry_words(code_expiry_secs(600, w)), "10 min");
        let w = code_establish_window(Some(30), None, claim);
        assert_eq!(w, Duration::from_secs(30));
        assert_eq!(code_expiry_words(code_expiry_secs(600, w)), "30 s");
        let w = code_establish_window(None, Some("90"), claim);
        assert_eq!(code_expiry_secs(600, w), 90);
        assert_eq!(code_expiry_secs(600, Duration::ZERO), 600);
    }
}
