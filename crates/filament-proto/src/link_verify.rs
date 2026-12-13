//! Relay-to-direct upgrade verify: has a direct standby earned the cutover?
//! Pure decisions over caller-supplied observations. No timers, no transport.

/// What to do with a connected direct standby on this verify tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyAction {
    /// First look at this standby: start the verify window now.
    StartWindow,
    /// The heartbeat failed or the path went idle past the guard: discard the
    /// standby, stay on relay, back off (the no-flap guard).
    Discard,
    /// Still inside the window and holding: keep watching.
    Wait,
    /// Moved data continuously for the whole window: cut over to direct.
    Upgrade,
}

/// Successful verify beats a standby must accumulate before the cutover.
/// Beats are the loop's samples of the data path; elapsed time alone races
/// loop cadence, so a standby that dies after its first few KB (the GAP-6
/// flaky shape) could earn Upgrade by outwaiting the window at slow
/// cadences without ever being observed failing. Requiring sustained
/// samples makes the freeze observable first at every cadence; a healthy
/// standby simply takes longer to accumulate them when the loop is sparse.
pub const MIN_VERIFY_BEATS: u32 = 300;

/// Judge a direct standby. Pure.
///
///   elapsed_ms     time since the verify window started; None = not started
///   beat_ok        this tick's bounded heartbeat over the standby succeeded
///   idle_ms        the standby's idle time right now
///   verify_idle_ms the idle guard: at or past it the standby has regressed
///   verify_ms      how long it must hold before the cutover
///   beats_ok       successful beats accumulated since the window started
///   min_beats      sustained-sample floor for the cutover (see MIN_VERIFY_BEATS)
///
/// The window starts on the first look whatever that look saw; every later look
/// discards on a failed beat or an idle path before it can upgrade.
pub fn decide_upgrade_verify(
    elapsed_ms: Option<u64>,
    beat_ok: bool,
    idle_ms: u64,
    verify_idle_ms: u64,
    verify_ms: u64,
    beats_ok: u32,
    min_beats: u32,
) -> VerifyAction {
    let Some(elapsed) = elapsed_ms else {
        return VerifyAction::StartWindow;
    };
    if !beat_ok || idle_ms >= verify_idle_ms {
        return VerifyAction::Discard;
    }
    if elapsed >= verify_ms && beats_ok >= min_beats {
        VerifyAction::Upgrade
    } else {
        VerifyAction::Wait
    }
}
