//! Link liveness and route predicates.
//!
//! Pure over booleans the caller has already read off a peer or a transport: this
//! module never touches a `Transport`, a socket or a terminal, so each decision is
//! one expression, unit-testable, and identical at every call site. Before these
//! were named functions the same expressions were retyped per call site, and a
//! transcription error in one of them is exactly how #246's livelock survived.
//!
//! [`RevokeRecheck`] is the request-shaped form of the same question: a serving
//! loop that answers one request at a time does not own a ticker, so it asks the
//! host at most once per interval. The mechanism lives here; the verdict is still
//! [`HostServices::live_session_cut`], and the interval is still
//! [`HostServices::revoke_recheck_interval`], so the CLI's env knob and its
//! revocation store stay the single source.

use filament_transport::clock::Instant;
use std::time::Duration;

use crate::host::{HostServices, LiveCut};

/// #246: a link is dead only when nothing is serving AND its WebRTC peer is
/// not still making progress. `peer_live` is `Peer::is_live` (anything but
/// Failed/Closed); `transport_dead` describes the direct transport. A WebRTC
/// link that just finished `establish` is (peer_live=true, no transport) and
/// therefore alive: it has no transport YET, but its ICE agent is working. Named as a
/// function so the decision is one expression, unit-testable, and stable
/// across call sites.
pub fn link_dead_for(peer_live: bool, transport_dead: bool) -> bool {
    !peer_live && transport_dead
}

/// #246: a link counts as live when its transport serves or the WebRTC peer is still making progress. The peer clause is what lets a
/// Normal re-dial yield to an establish that is still underway instead of
/// arming a fresh direct attempt (whose fallback timer would then tear the
/// establish down).
pub fn link_has_live_for(peer_live: bool, primary_ok: bool) -> bool {
    peer_live || primary_ok
}

/// Whether a link CARRIES anything: its transport serves, or the
/// WebRTC peer reached Connected. Narrower than [`link_has_live_for`] on
/// purpose: an attempt still gathering or checking ICE is progress for a
/// re-dial decision, but it is no evidence the far end still exists. The
/// roster asks this one. A sid the server reports gone keeps its roster entry
/// only while a link to it really carries traffic; an in-flight attempt
/// toward it used to count as live, so a departed visitor whose retry ladder
/// was mid-attempt at every digest was never forgotten, and warm-hold dialled
/// it from that stale entry without bound.
pub fn link_carries_for(peer_connected: bool, primary_ok: bool) -> bool {
    peer_connected || primary_ok
}

/// Whether an establish may proceed on STUN alone when the config API is slow.
/// Not under a forced relay, which needs the TURN credentials only the API has.
pub fn ice_fallback_allowed(relay_only: bool) -> bool {
    !relay_only
}

/// `--relay` promises to hide this machine's address from the peer. Direct
/// transport cannot keep that promise: its `transport-offer` carries our host
/// and public candidates, and dialing the peer's candidates hands it our source
/// address. So a relay-mode session never takes direct, whatever else asked for
/// it (env gate, L2 acceptor, daemon anti-glare). Decided here once, at Conn
/// construction, and `direct_ok` is never widened afterwards, so send, receive,
/// pair and the `up` daemon all inherit it. Runtime escalation to relay
/// (`relay_only` set later) is a different thing and is not this flag.
pub fn direct_permitted(relay_only: bool, direct_ok: bool) -> bool {
    direct_ok && !relay_only
}

/// Why a live session ends now: the ONE answer a serving loop takes from its
/// tick, whatever loop it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionEnd {
    /// The words the close carries.
    pub reason: String,
    /// The refusal code that cause is: the close frame carries it, so the
    /// initiator never reads the cause out of the words.
    pub code: crate::refusal::Code,
    /// When the access this session rode ended, if it ended on schedule (an
    /// invitation's end, or a grant the owner gave an end): the cause reads as
    /// an end, with its time, and not as a revoke.
    pub ended_at: Option<u64>,
    /// The host's cut (revoked, expired, forgotten) when that was the cause.
    pub cut: Option<LiveCut>,
}

impl SessionEnd {
    /// The words and the code, as the peer will read them.
    pub fn refused(&self) -> crate::refusal::Refused {
        crate::refusal::Refused::coded(self.reason.clone(), self.code)
    }

    /// Whether this end is an expiry: the access reached the end it was given.
    pub fn is_expiry(&self) -> bool {
        self.ended_at.is_some() || self.code == crate::refusal::Code::Expired
    }

    /// The `l2-close` that ends stream `sid` with this cause.
    pub fn close_frame(&self, sid: u32) -> serde_json::Value {
        self.refused().close_frame(sid)
    }
}

/// The refusal code of a host cut's cause. One mapping, here.
/// The log line for a live stream a cut ended. The revoked and expired lines
/// are what the gate scripts read; any other end names its reason.
pub fn stream_cut_line(cause: Option<crate::host::LiveCutCause>, reason: &str) -> String {
    use crate::host::LiveCutCause as C;
    match cause {
        Some(C::Revoked) => "l2: peer revoked, closing the live stream".to_string(),
        Some(C::Expired) => "l2: peer access expired, closing the live stream".to_string(),
        Some(C::Forgotten) => "l2: peer forgotten, closing the live stream".to_string(),
        None => format!("l2: access ended, closing the live stream ({reason})"),
    }
}

/// The log line for a lan hello from a link whose identity is not proven.
pub fn lan_hello_ignored_line(pid: &str) -> String {
    format!("lan: hello from {pid} ignored (identity not proven)")
}

fn cut_code(cause: crate::host::LiveCutCause) -> crate::refusal::Code {
    use crate::host::LiveCutCause as C;
    use crate::refusal::Code;
    match cause {
        C::Revoked => Code::CertRevoked,
        C::Expired => Code::Expired,
        C::Forgotten => Code::Unrecognized,
    }
}

/// The record's half and the engine's half of "is this session still allowed",
/// composed once. `withdrawn` is the engine's answer for the ask the session
/// was admitted for (`Some(refusal)` when the grant it rides is gone); the host
/// supplies the record's half ([`HostServices::live_session_cut`], the
/// peer's lapsed deadline). The session ends when either does; a host cut's
/// reason wins (an expiry must read as one, a revocation as one), then the
/// withdrawn grant's, then the revoked reason for a lapsed deadline alone.
/// Each loop used to line these three questions up itself. Pure over the host.
pub fn session_end(host: &dyn HostServices, idev: Option<&[u8; 32]>, withdrawn: Option<crate::refusal::Refusal>) -> Option<SessionEnd> {
    let cut = host.live_session_cut(idev);
    let lapsed = matches!(host.peer_liveness_alive(idev), Some(false));
    if cut.is_none() && withdrawn.is_none() && !lapsed {
        return None;
    }
    let (reason, code, ended_at) = match (&cut, withdrawn) {
        (Some(c), _) => (c.reason.clone(), cut_code(c.cause), c.expires_at),
        (None, Some(w)) => (w.reason, w.code, w.ended_at),
        (None, None) => (filament_cap::capability::REVOKED_REASON.to_string(), crate::refusal::Code::Revoked, None),
    };
    Some(SessionEnd { reason, code, ended_at, cut })
}

/// What a live session's peer standing in the access store ends it as
/// ([`crate::access_store::PeerStanding`]), the refusal handed to
/// [`session_end`] as its withdrawn half. A cut device's session ends as
/// revoked. A store this device did not read just now ends it too (fail
/// closed, as every other consumer refuses on `Unknown`), but as busy, in
/// the words that say so, never as revoked. An admitted peer keeps it.
/// The one decision every live session asks of the cut snapshot. Pure.
pub fn standing_end(standing: crate::access_store::PeerStanding) -> Option<crate::refusal::Refusal> {
    use crate::access_store::PeerStanding;
    use crate::refusal::{Code, Refusal};
    match standing {
        PeerStanding::Admitted => None,
        PeerStanding::Cut => Some(Refusal {
            reason: filament_cap::capability::REVOKED_REASON.to_string(),
            ..Refusal::new(Code::Revoked, None)
        }),
        PeerStanding::Unknown => Some(Refusal {
            reason: crate::access_store::STANDING_UNKNOWN.to_string(),
            ..Refusal::new(Code::Busy, None)
        }),
    }
}

/// The rate-limited live-session re-check a request-shaped serving loop uses.
///
/// A mount server answers one request at a time and has no ticker; asking the
/// host's store on every operation would re-read the device store per read
/// (#235). This keeps the cadence in one place: the interval is the host's
/// ([`HostServices::revoke_recheck_interval`]) and the verdict is the host's
/// ([`HostServices::live_session_cut`]), exactly as the ticker-driven loops ask
/// them.
pub struct RevokeRecheck {
    last: Instant,
    interval: Duration,
    /// The lockdown generation at the last recheck: a change is due at once.
    lockdown_gen: u64,
}

impl RevokeRecheck {
    pub fn new(interval: Duration) -> Self {
        Self { last: Instant::now(), interval, lockdown_gen: crate::access_gate::lockdown_generation() }
    }

    /// The re-check interval this instance was built with.
    pub fn interval(&self) -> Duration {
        self.interval
    }

    /// Whether the interval has run out; when it has, the next one starts.
    /// A caller that asks more than one question per tick asks them all on
    /// a `true`.
    pub fn due(&mut self) -> bool {
        // Lockdown changed since the last recheck: ask now, at the very next
        // request, not after the interval (a mount or a sync asked per frame).
        let gen = crate::access_gate::lockdown_generation();
        if self.last.elapsed() < self.interval && gen == self.lockdown_gen {
            return false;
        }
        self.last = Instant::now();
        self.lockdown_gen = gen;
        true
    }

    /// None while the interval runs; otherwise the host's live-cut verdict.
    /// The interval bound keeps a per-request cadence cheap.
    pub fn cut(
        &mut self,
        host: &dyn HostServices,
        device_pub: Option<&[u8; 32]>,
    ) -> Option<LiveCut> {
        if !self.due() {
            return None;
        }
        host.live_session_cut(device_pub)
    }
}

#[cfg(test)]
mod tests {
    /// A live session's standing ends it: a cut as revoked, a store not read
    /// just now as busy with its own words (never "revoked"), an admitted
    /// peer not at all.
    #[test]
    fn a_live_session_ends_on_every_refusing_standing_and_only_a_cut_is_revoked() {
        use crate::access_store::PeerStanding;
        use crate::refusal::Code;
        assert!(super::standing_end(PeerStanding::Admitted).is_none());
        let cut = super::standing_end(PeerStanding::Cut).expect("a cut ends the session");
        assert_eq!((cut.code, cut.reason.as_str()), (Code::Revoked, filament_cap::capability::REVOKED_REASON));
        let unknown = super::standing_end(PeerStanding::Unknown).expect("an unread store ends it (fail closed)");
        assert_eq!(unknown.code, Code::Busy);
        assert_eq!(unknown.reason, crate::access_store::STANDING_UNKNOWN);
        assert!(!unknown.reason.contains("revoked"));
        for s in [PeerStanding::Admitted, PeerStanding::Cut, PeerStanding::Unknown] {
            assert_eq!(super::standing_end(s).is_some(), s.refuses(), "{s:?}: ends exactly when the standing refuses");
        }
    }

    use super::*;

    /// The gate scripts (l2-revoke, mount-revoke, invite-expiry) grep these.
    #[test]
    fn the_stream_end_lines_the_gates_read_are_unchanged() {
        use crate::host::LiveCutCause as C;
        assert_eq!(stream_cut_line(Some(C::Revoked), "x"), "l2: peer revoked, closing the live stream");
        assert_eq!(stream_cut_line(Some(C::Expired), "x"), "l2: peer access expired, closing the live stream");
        assert_eq!(stream_cut_line(None, "access ended at 5"), "l2: access ended, closing the live stream (access ended at 5)");
        assert_eq!(lan_hello_ignored_line("p1"), "lan: hello from p1 ignored (identity not proven)");
    }
    use crate::host::{HostServices, LiveCutCause};

    /// A host whose verdict is fixed; the only state under test is the interval.
    struct CutHost {
        cut: Option<LiveCut>,
        calls: std::sync::atomic::AtomicUsize,
    }

    impl HostServices for CutHost {
        fn settings_get_str(&self, _key: &str) -> Option<String> {
            None
        }
        fn pairings(&self) -> Vec<crate::recv::store::Pairing> { Vec::new() }
        fn is_self_uid(&self, _my_uid: &str, _peer_uid: Option<&str>) -> bool {
            false
        }
        fn rejoin_unwarned(&self) -> Duration {
            Duration::from_secs(1)
        }
        fn relay_banner(&self) -> String {
            String::new()
        }
        fn relay_forbidden(&self) -> bool {
            false
        }
        fn channel_of(&self, _secret: &str) -> String {
            String::new()
        }
        fn fleet_rv_present(&self) -> bool {
            false
        }
        fn live_session_cut(&self, _idev: Option<&[u8; 32]>) -> Option<LiveCut> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.cut.clone()
        }
    }

    #[test]
    fn a_healthy_host_is_never_cut_and_is_not_asked_before_the_interval() {
        let host = CutHost { cut: None, calls: Default::default() };
        let mut recheck = RevokeRecheck::new(Duration::from_secs(60));
        assert!(recheck.cut(&host, None).is_none());
        assert_eq!(host.calls.load(std::sync::atomic::Ordering::Relaxed), 0);
    }

    #[test]
    fn an_elapsed_interval_returns_the_hosts_verdict_verbatim() {
        let host = CutHost {
            cut: Some(LiveCut {
                cause: LiveCutCause::Expired,
                expires_at: Some(1_760_384_363),
                reason: "access expired at 2025-10-13 19:39:23 UTC".into(),
            }),
            calls: Default::default(),
        };
        let mut recheck = RevokeRecheck::new(Duration::ZERO);
        let cut = recheck.cut(&host, None).expect("an elapsed interval asks the host");
        assert_eq!(cut.cause, LiveCutCause::Expired);
        assert_eq!(cut.expires_at, Some(1_760_384_363));
        assert_eq!(cut.reason, "access expired at 2025-10-13 19:39:23 UTC");
        assert_eq!(recheck.interval(), Duration::ZERO);
        assert_eq!(host.calls.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    /// A host whose two record answers are chosen per test.
    struct Rec {
        cut: Option<LiveCut>,
        alive: Option<bool>,
    }
    impl HostServices for Rec {
        fn settings_get_str(&self, _key: &str) -> Option<String> {
            None
        }
        fn pairings(&self) -> Vec<crate::host::Pairing> {
            Vec::new()
        }
        fn is_self_uid(&self, _my_uid: &str, _peer_uid: Option<&str>) -> bool {
            false
        }
        fn rejoin_unwarned(&self) -> Duration {
            Duration::from_secs(1)
        }
        fn relay_banner(&self) -> String {
            String::new()
        }
        fn relay_forbidden(&self) -> bool {
            false
        }
        fn channel_of(&self, _secret: &str) -> String {
            String::new()
        }
        fn fleet_rv_present(&self) -> bool {
            false
        }
        fn live_session_cut(&self, _idev: Option<&[u8; 32]>) -> Option<LiveCut> {
            self.cut.clone()
        }
        fn peer_liveness_alive(&self, _idev: Option<&[u8; 32]>) -> Option<bool> {
            self.alive
        }
    }
    fn expired() -> LiveCut {
        LiveCut { cause: LiveCutCause::Expired, expires_at: Some(5), reason: "access ended at 5".into() }
    }

    /// The three cases the audit asked for, through the one call.
    #[test]
    fn a_session_ends_when_either_the_record_or_the_grant_says_so() {
        let dev = [1u8; 32];
        // record fine + grant withdrawn -> ended, with the grant's words
        let h = Rec { cut: None, alive: Some(true) };
        let grant_ended = || {
            let mut r = crate::refusal::Refusal::new(crate::refusal::Code::NotGranted, None);
            r.reason = "grant ended".into();
            r
        };
        let end = session_end(&h, Some(&dev), Some(grant_ended())).unwrap();
        assert_eq!(end.reason, "grant ended");
        assert_eq!(end.code, crate::refusal::Code::NotGranted);
        assert!(end.cut.is_none());
        // record expired + grant fine -> ended, with the record's words
        let h = Rec { cut: Some(expired()), alive: Some(true) };
        let end = session_end(&h, Some(&dev), None).unwrap();
        assert_eq!(end.reason, "access ended at 5");
        assert_eq!(end.code, crate::refusal::Code::Expired);
        assert!(end.cut.is_some());
        // the record's reason wins over a withdrawn grant
        assert_eq!(session_end(&h, Some(&dev), Some(grant_ended())).unwrap().reason, "access ended at 5");
        // both fine -> not ended; an unresolvable identity has no opinion
        assert!(session_end(&Rec { cut: None, alive: Some(true) }, Some(&dev), None).is_none());
        assert!(session_end(&Rec { cut: None, alive: None }, None, None).is_none());
        // a lapsed deadline alone ends it as a revocation, never as an end
        let end = session_end(&Rec { cut: None, alive: Some(false) }, Some(&dev), None).unwrap();
        assert_eq!(end.reason, filament_cap::capability::REVOKED_REASON);
    }
}
