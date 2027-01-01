//! Whether, and when, a link to a peer may be built or adopted: THE one
//! decision ([`Conn::may_build`]) every path asks before it starts one.
//!
//! A link "proves" when its verdict first reads Up (identity proven and a
//! heartbeat answered). A link that leaves without having proved is an
//! unproven build ([`Conn::note_build_unproven`]); each one in a row pushes the
//! next build of that peer back ([`unproven_backoff`]), and a link that proves
//! clears the count ([`Conn::note_link_proved`]). A local network change clears
//! every count: it is new evidence for every path.
//!
//! Every path asks here: a WebRTC build or responder (`prepare_build`), a direct
//! dial or the answer to the peer's direct dial (`start_direct_inner`), a LAN
//! link's adoption (`lan_glue::on_linked`), the verdict redial and the retry
//! ladder (through those, and the ladder's timer takes its delay from here).
//! The peer's own attempts are not a reason to build sooner: on the live mesh
//! (2027-01-01, the owner's Mac and dovm) each side's offers lifted the other's
//! sid retirement (`Conn::note_sid_contact`) and every lift started a fresh
//! build, so a link that could not prove was rebuilt every 15 to 20 s from both
//! ends for twelve minutes. Contact still lifts the retirement (the sid is
//! there); it does not touch this count.
//! (`crates/tunlion-source-guards/tests/build_pacing_guard.rs`)

use std::collections::HashMap;
use std::time::Duration;

use filament_transport::clock::Instant;

use super::{Conn, MEMBER_HEAL_BOUND};

/// What [`Conn::may_build`] answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pace {
    /// A build may start now.
    Now,
    /// Not before this: the peer's last builds ended unproven.
    NotBefore(Instant),
}

/// Per peer: the unproven builds in a row, when the last one ended, and the
/// link generations already counted or proven (a link is counted once).
#[derive(Debug, Clone, Default)]
pub(crate) struct BuildPacing {
    peers: HashMap<String, Unproven>,
}

#[derive(Debug, Clone, Copy)]
struct Unproven {
    count: u32,
    last_end: Instant,
    counted: Option<u32>,
    proven: Option<u32>,
}

/// How long after the last of `count` unproven builds in a row the next may
/// start: the first rebuild is free (a peer that rebuilt its connection, a
/// repair after one dead link), then 1 s, doubling, capped at
/// [`MEMBER_HEAL_BOUND`]. The cap is the
/// daemon's bound on finding a healed path (a member is dialled again at
/// least that often), so a path that heals on the far side is still found
/// within it; below it the doubling keeps a peer that never proves from being
/// rebuilt faster than its builds can fail. Pure.
pub fn unproven_backoff(count: u32) -> Duration {
    if count <= 1 {
        return Duration::ZERO;
    }
    Duration::from_secs(1u64 << (count - 2).min(16)).min(MEMBER_HEAL_BOUND)
}

/// [`Conn::may_build`] over its facts. Pure.
pub fn pace(count: u32, last_end: Instant, now: Instant) -> Pace {
    let at = last_end + unproven_backoff(count);
    if now >= at { Pace::Now } else { Pace::NotBefore(at) }
}

impl BuildPacing {
    fn pace(&self, pid: &str, now: Instant) -> Pace {
        self.peers.get(pid).map_or(Pace::Now, |u| pace(u.count, u.last_end, now))
    }

    fn unproven(&mut self, pid: &str, generation: u32, now: Instant) {
        let u = self.peers.entry(pid.to_string()).or_insert(Unproven { count: 0, last_end: now, counted: None, proven: None });
        if u.counted == Some(generation) || u.proven == Some(generation) {
            return;
        }
        u.count = u.count.saturating_add(1);
        u.last_end = now;
        u.counted = Some(generation);
    }

    fn proved(&mut self, pid: &str, generation: u32, now: Instant) {
        self.peers.insert(pid.to_string(), Unproven { count: 0, last_end: now, counted: None, proven: Some(generation) });
    }
}

impl Conn {
    /// May a link to `pid` be built or adopted now? THE decision; see the
    /// module. Every path that starts a build or files a link asks it.
    pub fn may_build(&self, pid: &str) -> Pace {
        self.pacing.pace(pid, Instant::now())
    }

    /// `pid`'s link generation `generation` ended, or was given up, without
    /// having proved. Counted once per generation; a proven one never.
    pub(crate) fn note_build_unproven(&mut self, pid: &str, generation: u32) {
        self.pacing.unproven(pid, generation, Instant::now());
    }

    /// `pid`'s link generation `generation` proved (its verdict read Up):
    /// builds of it start at once again.
    pub(crate) fn note_link_proved(&mut self, pid: &str, generation: u32) {
        self.pacing.proved(pid, generation, Instant::now());
    }

    /// A local network change: every path is new, so no past failure paces
    /// a build.
    pub(crate) fn forget_build_pacing(&mut self) {
        self.pacing = BuildPacing::default();
    }

    /// Log line for a build `pacing` refused.
    pub(crate) fn note_build_paced(&self, pid: &str, what: &str, at: Instant) {
        self.log.debug(&format!(
            "tunlion: {what} for {pid} not started: its last links ended unproven, next in {} ms",
            at.saturating_duration_since(Instant::now()).as_millis()
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A peer whose links never prove is rebuilt on a bounded, backed-off
    /// schedule: each unproven end pushes the next build back, doubling, and
    /// never further than the heal bound; a proof clears it.
    #[test]
    fn unproven_builds_back_off_to_the_heal_bound() {
        let waits: Vec<u64> = (0..10).map(|n| unproven_backoff(n).as_secs()).collect();
        assert_eq!(waits, vec![0, 0, 1, 2, 4, 8, 16, 30, 30, 30]);
        let mut p = BuildPacing::default();
        let t0 = Instant::now();
        assert_eq!(p.pace("sid", t0), Pace::Now, "a first build is never paced");
        p.unproven("sid", 1, t0);
        assert_eq!(p.pace("sid", t0), Pace::Now, "the first rebuild is free");
        p.unproven("sid", 2, t0);
        p.unproven("sid", 2, t0);
        assert_eq!(p.pace("sid", t0), Pace::NotBefore(t0 + Duration::from_secs(1)), "one generation counts once");
        assert_eq!(p.pace("sid", t0 + Duration::from_secs(1)), Pace::Now);
        p.unproven("sid", 3, t0);
        assert_eq!(p.pace("sid", t0 + Duration::from_secs(1)), Pace::NotBefore(t0 + Duration::from_secs(2)));
        assert_eq!(p.pace("other", t0), Pace::Now, "paced per peer");
        p.proved("sid", 4, t0);
        assert_eq!(p.pace("sid", t0), Pace::Now, "a proof clears the count");
        p.unproven("sid", 4, t0);
        p.unproven("sid", 5, t0);
        assert_eq!(p.pace("sid", t0), Pace::Now, "a generation that proved is never counted unproven");
    }
}
