//! What `send` says, and how long it really waits, when its receiver goes away.
//!
//! The blind run found three untrue sentences here: "the other device
//! disconnected, waiting up to 120s" (the wait was the 45 s unannounced rejoin
//! window, and the sender gave up after ~15 s anyway, through the delivery-ack
//! fallback), a roster line that read as an empty name ("the other device
//! disconnected"), and a wait for a code receiver that could never return
//! because its code had burned. The sentences are built here, from the window
//! the sender actually enforces.

/// The line when the receiver disconnects mid-transfer. `who` is its name when
/// it has a real one; `by_code` is a send to a one-time code.
pub fn disconnect_line(who: Option<&str>, secs: u64, by_code: bool) -> String {
    let who = who
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .map(|n| format!("'{n}'"))
        .unwrap_or_else(|| "the receiver".to_string());
    let mut line = format!("  {who} disconnected; waiting up to {secs}s for it to come back");
    if by_code {
        line.push_str(
            ". The code is used up, so `receive <code>` cannot rejoin: if it does not come back, \
             run the same `tunlion send` again for a new code",
        );
    }
    line
}

/// The error when the receiver did not come back within the window. Says
/// "unreachable" (exit 6 under the taxonomy) and the one way on that works.
pub fn receiver_gone_message(secs: u64, by_code: bool) -> String {
    let way_on = if by_code {
        "The code is used up: run the same `tunlion send` again for a new code. A receiver that \
         kept a partial and receives into the same folder continues from it"
    } else {
        "Run the same `tunlion send` again once it is back; it continues from any partial the \
         receiver kept"
    };
    format!("the receiver is unreachable: it disconnected and did not come back within {secs}s. {way_on}")
}

/// The error when the stall ladder runs out of attempts on the active link.
/// Pure. `down_secs` is how long the link has been down when a channel had
/// been up, None when none ever was.
///
/// Once a channel was up, the receiver went away mid-send, and the end says
/// so the way the link-down clock does: unreachable, with the way on for a
/// spent code. When a dead channel started counting as a stall (so the ladder
/// re-dials it), a frozen receiver used up the re-dials well inside the rejoin
/// window, and the send ended with "lost the receiving peer ... re-run the same
/// `tunlion send`", which for a code send is advice that cannot work: the code
/// is spent (gate 11). Before any channel came up, nothing was ever reached
/// and the attempt count is the honest account.
pub fn ladder_exhausted_message(down_secs: Option<u64>, attempts: u32, by_code: bool) -> String {
    match down_secs {
        Some(secs) => receiver_gone_message(secs, by_code),
        None => format!(
            "lost the receiving peer after {attempts} attempts; the partial is kept, re-run the same `tunlion send` to resume"
        ),
    }
}

/// How often a send that is waiting says so. `exec` uses the same 7 s.
pub const HEARTBEAT: std::time::Duration = std::time::Duration::from_secs(7);

/// How long a send keeps looking for its receiver once the link it had is
/// gone, when the receiver neither left the server nor said it was stepping
/// away. Before this the bound was the 120 s `REJOIN_WINDOW` (the window is
/// only shortened when a peer-left arrives), so a send whose link died while
/// the receiver stayed on the server ran past any bound a caller could hold:
/// chaos findings 22b3f2a918 and 83e2d5588e, a warm send whose daemon link
/// died and whose re-dials never landed, still "trying to reconnect" at 90 s.
/// Long enough for the daemon's repair (`WARM_RETRY_WINDOW`, 30 s) and a dial
/// of the send's own after it; with the time to notice a dead link (at most
/// about 20 s) it ends a send well inside 90 s.
pub const LINK_DOWN_WINDOW: std::time::Duration = std::time::Duration::from_secs(45);

/// How long a link that came back must stay up before the down clock restarts.
/// A dial that connects and dies again within seconds is not the receiver
/// back: when each such flap restarted the clock, a send kept re-dialing past
/// any bound (the debug replay of 83e2d5588e: a local-network link up for 7 s,
/// then three more dials).
pub const LINK_UP_CONFIRM: std::time::Duration = std::time::Duration::from_secs(10);

/// The window the down clock enforces. A receiver that left the server
/// (`receiver_left`) or announced that it steps away (`away`) gets the rejoin
/// window opened for it (`rejoin_window`, the one the send printed). Otherwise
/// the shorter of that window and [`LINK_DOWN_WINDOW`]. Pure.
pub fn link_down_window(
    rejoin_window: std::time::Duration,
    receiver_left: bool,
    away: bool,
) -> std::time::Duration {
    if receiver_left || away {
        rejoin_window
    } else {
        rejoin_window.min(LINK_DOWN_WINDOW)
    }
}

/// A link that came back counts as back only while its receiver has been heard
/// within this long (two of the `state` frames every receiver sends every
/// 10 s). One that reads up while its receiver says nothing is not the
/// receiver back: the 83e2d5588e replay on the first fix had a fresh WebRTC
/// link come up 50 s into the send, its receiver silent from then on, and the
/// clock restarted by it.
pub const LINK_UP_HEARD: std::time::Duration = std::time::Duration::from_secs(20);

/// How much later than the moment the loop first saw the link up a word must
/// arrive to count as the receiver heard on it. A data channel stamps "last
/// heard" when it opens, just before the loop sees it up, so a receiver that
/// never says a word reads as silent for about as long as the link has been
/// up. The old 2 s slack the other way counted that stamp as a word: a late
/// link with a silent receiver restarted the down clock after 10 s and the
/// send ran past its bound (send-warm-link-lost-during-outage, 1-2/12).
const HEARD_AFTER_UP: std::time::Duration = std::time::Duration::from_millis(500);

/// How long the send's link to its receiver has been down, across every way
/// it can be: no transport, a dead one, or one whose receiver (a peer that
/// keepalives) has been silent for the whole window. One clock for the warm
/// link, the wait for the daemon's repaired link and the send's own dials, so
/// moving between them never restarts it; only a link that stays up for
/// [`LINK_UP_CONFIRM`] with its receiver heard does.
#[derive(Debug, Default, Clone)]
pub struct DownClock {
    down_since: Option<std::time::Instant>,
    up_since: Option<std::time::Instant>,
}

impl DownClock {
    /// Feed one observation at `now`. `down`: there is no live link. `silent`:
    /// how long a receiver that keepalives has sent nothing on the link that
    /// reads up (None when its silence means nothing). Returns true when the
    /// link counts as down. Silence of at least `window` is down, and dates
    /// the clock from the last time the receiver was heard. While a down
    /// episode is open, a link that came back but whose receiver has not been
    /// heard on it since is still down.
    pub fn observe(
        &mut self,
        now: std::time::Instant,
        down: bool,
        silent: Option<std::time::Duration>,
        window: std::time::Duration,
    ) -> bool {
        self.observe_owed(now, down, silent, false, window)
    }

    /// [`DownClock::observe`], told whether the receiver owes this send an
    /// answer (`owed`: an offer, first or resume, it has not answered, or the
    /// delivery-ack for bytes that all left). While
    /// an episode is open and an answer is owed, a link that reads up, even one
    /// whose receiver talks on it, is not the receiver back: the clock keeps
    /// running until it answers. A daemon whose `state` frames trickle through
    /// a lossy path is alive, but a send whose re-offer it never answers is
    /// not being received (2026-11-28, send-warm-link-lost-during-outage: the
    /// warm send rode the daemon's repaired local-network link, bravo's state
    /// frames kept it reading heard, the re-offer went unanswered and the send
    /// ran past 90 s).
    pub fn observe_owed(
        &mut self,
        now: std::time::Instant,
        down: bool,
        silent: Option<std::time::Duration>,
        owed: bool,
        window: std::time::Duration,
    ) -> bool {
        let silent_out = silent.filter(|s| *s >= window);
        if down || silent_out.is_some() {
            self.up_since = None;
            let since = self.down_since.get_or_insert(now);
            if let Some(last_heard) = silent_out.and_then(|s| now.checked_sub(s)) {
                if last_heard < *since {
                    *since = last_heard;
                }
            }
            return true;
        }
        let up = *self.up_since.get_or_insert(now);
        let up_for = now.saturating_duration_since(up);
        // Unknown silence (a transport whose peer sends no keepalive) is
        // taken as heard, as before: only a known silence holds the clock.
        // Heard since up: the last word is later than the moment the link
        // was first seen up (silence shorter than the uptime), not a stamp
        // set as the link opened.
        let heard_since_up = silent.is_none_or(|s| s + HEARD_AFTER_UP <= up_for);
        if !heard_since_up {
            return self.down_since.is_some();
        }
        if self.down_since.is_none() {
            return false;
        }
        if owed {
            return true;
        }
        // An episode is open and the link reads up. A receiver that answered
        // the link's opening exchange and then went quiet is not back: under
        // 50 % loss a direct link carried the hello burst in its first second
        // and nothing after it (the 2026-11-28 send-warm-link-lost-during-outage
        // debug replay: one frame in 35 s). Counting that one burst as heard
        // restarted the clock 10 s later, and the silence then needed a whole
        // window to count, so the send ran past 90 s. The receiver must still
        // be talking: silent for LINK_UP_HEARD (two missed `state` frames) is
        // down again, on the episode's own clock, and only a word heard after
        // the link has been up for LINK_UP_CONFIRM ends the episode.
        if silent.is_some_and(|s| s >= LINK_UP_HEARD) {
            return true;
        }
        let heard_after_confirm = match silent {
            Some(s) => s + LINK_UP_CONFIRM <= up_for,
            None => up_for >= LINK_UP_CONFIRM,
        };
        if heard_after_confirm {
            self.down_since = None;
        }
        false
    }

    /// Since when the link has been down (kept while a link that came back is
    /// not yet confirmed).
    pub fn down_since(&self) -> Option<std::time::Instant> {
        self.down_since
    }

    /// Nothing is owed any more: forget the episode.
    pub fn clear(&mut self) {
        self.down_since = None;
        self.up_since = None;
    }

    /// Down for longer than `window`.
    pub fn expired(&self, now: std::time::Instant, window: std::time::Duration) -> bool {
        self.down_since
            .is_some_and(|s| now.saturating_duration_since(s) > window)
    }
}

/// When the receiver last said anything on the send's active link, as the send
/// loop saw its frames arrive, for a transport that does not track it itself
/// (direct QUIC and local-network links: `heard_ms` and `keepalive_silence_ms`
/// are None there). Without it the down clock took such a link's silence as
/// heard, so a direct link whose receiver never answered the offer restarted
/// the clock 10 s after it came up and the send outlived its 90 s bound
/// (send-warm-link-lost-during-outage). Every receiver sends a `state` frame
/// on each open link every 10 s, so silence here is meaningful.
///
/// `link` identifies one transport (not the peer id, which a re-dial keeps):
/// a new one starts with nothing heard, timed from when it was first seen, as
/// a data channel's own stamp is.
#[derive(Debug, Default, Clone)]
pub struct LinkHeard {
    link: Option<usize>,
    seen: Option<std::time::Instant>,
    last: Option<std::time::Instant>,
}

impl LinkHeard {
    fn on(&mut self, link: usize, now: std::time::Instant) {
        if self.link != Some(link) {
            self.link = Some(link);
            self.seen = Some(now);
            self.last = None;
        }
    }

    /// A frame from the receiver arrived on `link`.
    pub fn heard(&mut self, link: usize, now: std::time::Instant) {
        self.on(link, now);
        self.last = Some(now);
    }

    /// How long the receiver has said nothing on `link`.
    pub fn silence(&mut self, link: usize, now: std::time::Instant) -> std::time::Duration {
        self.on(link, now);
        let from = self.last.or(self.seen).unwrap_or(now);
        now.saturating_duration_since(from)
    }
}

/// The identity [`LinkHeard`] keys on: the transport object itself.
pub fn link_identity<T: ?Sized>(t: &std::sync::Arc<T>) -> usize {
    std::sync::Arc::as_ptr(t) as *const () as usize
}

/// The progress line for a send that is waiting on its peer, or None when
/// there is nothing to say. A peer frozen or killed mid-send used to mean a
/// minute of silence before the error. `heard_ms` is how long since the peer
/// last sent anything (None when the link does not track it). Pure.
pub fn still_waiting_line(
    peer: &str,
    established: bool,
    elapsed: std::time::Duration,
    heard_ms: Option<u64>,
    unfinished: bool,
) -> Option<String> {
    if !unfinished {
        return None;
    }
    if !established {
        return Some(format!("  still waiting for {peer} to connect ({}s)", elapsed.as_secs()));
    }
    match heard_ms? {
        h if h < HEARTBEAT.as_millis() as u64 => None,
        u64::MAX => Some(format!(
            "  still waiting for {peer}: the link is down, trying to reconnect ({}s)",
            elapsed.as_secs()
        )),
        h => Some(format!("  still waiting for {peer}: no answer for {}s", h / 1000)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_waiting_send_says_so_and_a_flowing_one_does_not() {
        let s = std::time::Duration::from_secs(21);
        let l = still_waiting_line("bravo", false, s, None, true).unwrap();
        assert!(l.contains("still waiting for bravo") && l.contains("21s"), "{l}");
        let l = still_waiting_line("bravo", true, s, Some(14_200), true).unwrap();
        assert!(l.contains("no answer for 14s"), "{l}");
        assert!(still_waiting_line("bravo", true, s, Some(800), true).is_none());
        assert!(still_waiting_line("bravo", true, s, Some(14_200), false).is_none());
        assert!(still_waiting_line("bravo", true, s, None, true).is_none());
    }

    /// The window printed is the window passed in (the one enforced), and an
    /// empty name is never printed as a name.
    #[test]
    fn the_disconnect_line_states_the_real_window_and_a_real_name() {
        let l = disconnect_line(Some(""), 25, false);
        assert!(l.starts_with("  the receiver disconnected; waiting up to 25s"), "{l}");
        assert!(!l.contains("120s") && !l.contains("  disconnected"), "{l}");
        let named = disconnect_line(Some("laptop"), 25, false);
        assert!(named.contains("'laptop' disconnected"), "{named}");
        let code = disconnect_line(None, 25, true);
        assert!(code.contains("code is used up") && code.contains("new code"), "{code}");
    }

    /// A send that had a channel says the receiver is unreachable and, for a
    /// spent code, that a new code is the way on; one that never connected
    /// keeps the attempt count.
    #[test]
    fn an_exhausted_ladder_after_a_link_says_unreachable() {
        let m = ladder_exhausted_message(Some(41), 5, true);
        assert!(m.contains("receiver is unreachable") && m.contains("within 41s"), "{m}");
        assert!(m.contains("new code") && !m.contains("lost the receiving peer"), "{m}");
        let n = ladder_exhausted_message(None, 5, true);
        assert!(n.starts_with("lost the receiving peer after 5 attempts"), "{n}");
    }

    /// Chaos 22b3f2a918 / 83e2d5588e: a send whose receiver never left the
    /// server waited out the 120 s rejoin window; it gets LINK_DOWN_WINDOW. A
    /// receiver that left, or said it steps away, keeps the window it got.
    #[test]
    fn a_receiver_that_did_not_leave_gets_the_link_down_window() {
        use std::time::Duration;
        let rejoin = Duration::from_secs(120);
        assert_eq!(link_down_window(rejoin, false, false), LINK_DOWN_WINDOW);
        assert_eq!(link_down_window(rejoin, true, false), rejoin);
        assert_eq!(link_down_window(rejoin, false, true), rejoin);
        // A shorter window already in force stays.
        let short = Duration::from_secs(10);
        assert_eq!(link_down_window(short, false, false), short);
        // With the time to notice a dead link, the bound ends a send inside
        // the 90 s every chaos send is held to.
        assert!(LINK_DOWN_WINDOW + Duration::from_secs(21) + Duration::from_secs(15) < Duration::from_secs(90));
    }

    /// The 83e2d5588e debug replay: the link went down, a local-network link
    /// came up for 7 s and died, then more dials. Each flap restarted the
    /// clock, so it never ran out. A flap shorter than LINK_UP_CONFIRM keeps
    /// it running; a link that stays up restarts it.
    #[test]
    fn a_flapping_link_does_not_restart_the_down_clock() {
        use std::time::{Duration, Instant};
        let w = LINK_DOWN_WINDOW;
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut c = DownClock::default();
        assert!(c.observe(at(20), true, None, w));
        assert!(!c.observe(at(25), false, None, w));
        assert!(!c.observe(at(31), false, None, w));
        assert_eq!(c.down_since(), Some(at(20)), "a 6 s flap is not the receiver back");
        assert!(c.observe(at(32), true, None, w));
        assert!(!c.expired(at(64), w));
        assert!(c.expired(at(66), w), "down since 20 s, window 45 s");
        // A link that stays up for the confirm time restarts the clock.
        let mut c = DownClock::default();
        c.observe(at(20), true, None, w);
        c.observe(at(25), false, None, w);
        c.observe(at(25) + LINK_UP_CONFIRM, false, None, w);
        assert_eq!(c.down_since(), None);
    }

    /// The first fix's 83e2d5588e failure: the warm link died 10 s in, a cold
    /// link came up at 50 s and its receiver never said a word on it. That
    /// link is not the receiver back: the clock keeps running and ends the
    /// send, instead of restarting and waiting a whole window of silence.
    #[test]
    fn a_link_back_whose_receiver_says_nothing_is_still_down() {
        use std::time::{Duration, Instant};
        let w = LINK_DOWN_WINDOW;
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut c = DownClock::default();
        assert!(c.observe(at(10), true, None, w));
        // Up at 50 s; the receiver was last heard before that and not since.
        // Up at 50 s with only the stamp set as it opened: no word since up,
        // so while the episode is open it is still down.
        assert!(c.observe(at(50), false, Some(Duration::ZERO), w), "no word since up");
        assert!(c.observe(at(60), false, Some(Duration::from_secs(13)), w));
        assert!(c.observe(at(61), false, Some(Duration::from_secs(14)), w));
        assert_eq!(c.down_since(), Some(at(10)));
        assert!(c.expired(at(61), w));
        // The same link with its receiver talking (state every 10 s) is back.
        let mut c = DownClock::default();
        c.observe(at(10), true, None, w);
        assert!(c.observe(at(50), false, Some(Duration::ZERO), w), "nothing heard since up yet");
        assert!(!c.observe(at(55), false, Some(Duration::from_secs(4)), w), "heard 1 s after up");
        assert!(!c.observe(at(59), false, Some(Duration::from_secs(8)), w));
        assert_eq!(c.down_since(), Some(at(10)), "only the opening exchange heard so far");
        assert!(!c.observe(at(60), false, Some(Duration::ZERO), w), "its next state frame");
        assert_eq!(c.down_since(), None, "up 10 s and still heard: the clock restarts");
    }

    /// The residual send-warm-link-lost-during-outage hang: a data channel
    /// stamps "last heard" when it opens, so a late link whose receiver never
    /// says a word reads as silent for exactly as long as it has been up.
    /// That stamp is not a word: the clock must keep running and end the send
    /// at down_since + window, not restart 10 s after the link came up.
    #[test]
    fn a_link_with_only_its_open_stamp_does_not_restart_the_down_clock() {
        use std::time::{Duration, Instant};
        let w = LINK_DOWN_WINDOW;
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut c = DownClock::default();
        assert!(c.observe(at(20), true, None, w));
        // Opened at 44.8 s, first seen up at 45 s; silence tracks the uptime.
        let opened = t0 + Duration::from_millis(44_800);
        for s in 45..=66 {
            let now = at(s);
            assert!(c.observe(now, false, Some(now - opened), w), "{s}s: only the open stamp");
        }
        assert_eq!(c.down_since(), Some(at(20)));
        assert!(c.expired(at(66), w), "down since 20 s, window 45 s");
        // The same link whose receiver speaks 3 s after up and keeps talking
        // (its next state frame 10 s later) is back.
        let mut c = DownClock::default();
        c.observe(at(20), true, None, w);
        assert!(c.observe(at(45), false, Some(at(45) - opened), w));
        for s in 48..=57 {
            assert!(!c.observe(at(s), false, Some(at(s) - at(48)), w), "{s}s: heard at 48 s");
        }
        assert_eq!(c.down_since(), Some(at(20)), "one word after up is not yet the receiver back");
        assert!(!c.observe(at(58), false, Some(Duration::ZERO), w));
        assert_eq!(c.down_since(), None, "up 10 s and heard after that: the clock restarts");
    }

    /// The 2026-11-28 debug replay of send-warm-link-lost-during-outage on
    /// a0631b0a7 (finding 83e2d5588e, repetition 4/12): the warm link died, the
    /// send's own direct link to bravo came up 62 s in, bravo's opening
    /// exchange arrived and then nothing (bravo read one frame on that link in
    /// 35 s). The clock restarted 10 s after the link came up and the silence
    /// then needed a whole window, so the send was still running at 90 s.
    /// Now the opening exchange does not end the episode, and 20 s of silence
    /// is down again on the episode's clock: the send ends.
    #[test]
    fn a_receiver_heard_only_as_the_link_opened_does_not_restart_the_clock() {
        use std::time::{Duration, Instant};
        let w = LINK_DOWN_WINDOW;
        let t0 = Instant::now();
        let ms = |m: u64| t0 + Duration::from_millis(m);
        let mut c = DownClock::default();
        assert!(c.observe(ms(29_000), true, None, w), "the warm link is gone");
        // Up at 62 s, the opening exchange at 62.6 s, then silence.
        assert!(c.observe(ms(62_000), false, Some(Duration::ZERO), w));
        let mut now = 62_600;
        while now < 82_600 {
            let silent = Duration::from_millis(now - 62_600);
            assert!(!c.observe(ms(now), false, Some(silent), w), "{now} ms: heard recently");
            assert_eq!(c.down_since(), Some(ms(29_000)), "{now} ms: the episode stays open");
            now += 500;
        }
        assert!(c.observe(ms(82_600), false, Some(LINK_UP_HEARD), w), "silent 20 s: down");
        assert_eq!(c.down_since(), Some(ms(29_000)), "on the episode's own clock");
        assert!(c.expired(ms(82_600), w), "down since 29 s, window 45 s: the send ends");
    }

    /// The 2026-11-28 replay of send-warm-link-lost-during-outage on the first
    /// version of this fix (987027d8c, ci-worker-dovm-4, 3 of 24 still O2):
    /// the warm send rode the daemon's repaired local-network link, bravo's
    /// state frames kept arriving now and then, and the re-offer was never
    /// answered. A receiver that talks but does not answer the offer it owes
    /// is not back: the episode keeps its clock and the send ends. The answer
    /// ends that, and the link is then judged as any other.
    #[test]
    fn a_link_back_whose_receiver_owes_an_answer_is_still_down() {
        use std::time::{Duration, Instant};
        let w = LINK_DOWN_WINDOW;
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut c = DownClock::default();
        assert!(c.observe_owed(at(10), true, None, true, w), "the warm link is gone");
        // Up at 37 s; the receiver is heard every few seconds, the re-offer
        // made on it is never answered.
        for s in 37..=56 {
            let silent = Some(Duration::from_secs(s % 4));
            assert!(c.observe_owed(at(s), false, silent, true, w), "{s}s: the offer is owed");
        }
        assert_eq!(c.down_since(), Some(at(10)));
        assert!(c.expired(at(56), w), "down since 10 s, window 45 s: the send ends");
        // The same link whose receiver answers at 40 s is back once it has
        // been up 10 s and is still heard.
        let mut c = DownClock::default();
        c.observe_owed(at(10), true, None, true, w);
        assert!(c.observe_owed(at(37), false, Some(Duration::ZERO), true, w));
        assert!(c.observe_owed(at(39), false, Some(Duration::from_secs(1)), true, w));
        assert!(!c.observe_owed(at(40), false, Some(Duration::ZERO), false, w), "answered");
        assert_eq!(c.down_since(), Some(at(10)));
        assert!(!c.observe_owed(at(47), false, Some(Duration::ZERO), false, w));
        assert_eq!(c.down_since(), None, "answered, up 10 s and heard: the clock restarts");
        // Outside an episode an owed answer changes nothing (the no-answer
        // bound covers a first offer).
        let mut c = DownClock::default();
        assert!(!c.observe_owed(at(5), false, Some(Duration::from_secs(1)), true, w));
        assert_eq!(c.down_since(), None);
    }

    /// Silence on a transport that does not track it, from the frames the
    /// send loop sees: a new transport starts with nothing heard, a frame
    /// resets it, and a re-dial (a new transport for the same peer) starts over.
    #[test]
    fn link_heard_times_silence_per_transport() {
        use std::time::{Duration, Instant};
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut h = LinkHeard::default();
        assert_eq!(h.silence(1, at(10)), Duration::ZERO, "first seen now");
        assert_eq!(h.silence(1, at(14)), Duration::from_secs(4), "nothing heard since it was seen");
        h.heard(1, at(15));
        assert_eq!(h.silence(1, at(18)), Duration::from_secs(3));
        assert_eq!(h.silence(2, at(20)), Duration::ZERO, "a new transport");
        assert_eq!(h.silence(2, at(25)), Duration::from_secs(5), "the old one's words do not count");
        h.heard(3, at(26));
        assert_eq!(h.silence(3, at(27)), Duration::from_secs(1));
        let a = std::sync::Arc::new(5u8);
        let b = std::sync::Arc::new(5u8);
        assert_eq!(link_identity(&a), link_identity(&a.clone()));
        assert_ne!(link_identity(&a), link_identity(&b));
    }

    /// A link that reads up while its receiver has said nothing for the whole
    /// window is down, dated from when the receiver was last heard, so the
    /// send ends now instead of one window later.
    #[test]
    fn a_silent_receiver_counts_as_down_from_when_it_was_last_heard() {
        use std::time::{Duration, Instant};
        let w = LINK_DOWN_WINDOW;
        let t0 = Instant::now();
        let mut c = DownClock::default();
        assert!(!c.observe(t0, false, Some(w - Duration::from_secs(1)), w));
        let now = t0 + Duration::from_secs(1);
        assert!(c.observe(now, false, Some(w + Duration::from_secs(1)), w));
        assert!(c.expired(now, w));
        c.clear();
        assert_eq!(c.down_since(), None);
    }

    #[test]
    fn giving_up_says_unreachable_and_the_way_on() {
        let m = receiver_gone_message(25, true);
        assert!(m.contains("unreachable") && m.contains("within 25s"), "{m}");
        assert!(m.contains("new code"), "{m}");
        assert!(!m.contains("partial state kept"), "{m}");
        let k = receiver_gone_message(25, false);
        assert!(!k.contains("code"), "{k}");
    }
}
