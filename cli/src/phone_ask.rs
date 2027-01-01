//! "Ask my phone" in every owner-proof prompt (design spec, sections 3 and
//! 10.4; D5, D9).
//!
//! When the owner has a phone that can receive an ask and the object accepts
//! a passkey, the prompt asks the phone at once (D5): one live line shows the
//! two-digit number and the state (C14). Esc withdraws and opens the picker
//! of the other ways, the phone row still first. A decline is final for the
//! action: no weaker way is offered after it (C11).
//!
//! Without a terminal no ask is sent, since nobody can read the number: one
//! line, prose plus the command to run in a terminal (C4, C8). A `--json` run
//! with no proof given sends the ask, waits, and prints its one JSON document
//! when the ask closes (D9); `requests --json` shows the number and the state
//! meanwhile ([`rows`]).
//!
//! A served shell or exec never asks the phone: refused first, before
//! anything is asked. An accident guard on the session marker, as for
//! lockdown off (a process can drop the marker); the boundary is the person
//! matching the number and touching the phone.
//!
//! The core's half is [`crate::owner_ask_api`] (a stub of API v1 until the
//! bridge lands); this module reaches it only through [`AskCore`], so every
//! flow is tested with a scripted phone.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use tunlion_objects::{AskPayload, Hash};

use crate::codeentry::Waited;
use crate::exit_codes::{err, ExitKind, Reported};
use crate::owner_ask_api::{self as api, AskError, AskEvent, AskReceiver, AskStarted, AskerLine, DeclineReason};
pub(crate) use crate::owner_ask_api::Approval;

/// How often the asker polls its ask (API v1: every 250 ms).
pub(crate) const POLL_EVERY: Duration = Duration::from_millis(250);

/// The core's asker API, so the flows run against a scripted phone in tests.
pub(crate) trait AskCore {
    fn receivers(&self, now: u64) -> Vec<AskReceiver>;
    fn offered(&self, ask: &AskPayload) -> bool;
    fn start(&self, ask: AskPayload, now: u64) -> Result<AskStarted, AskError>;
    fn poll(&self, ask_id: &Hash, now: u64) -> AskEvent;
    fn withdraw(&self, ask_id: &Hash) -> Result<(), AskError>;
    fn published(&self, ask_id: &Hash) -> Result<(), AskError>;
}

/// The core, for the config directory `dir`.
struct Core(PathBuf);

impl AskCore for Core {
    fn receivers(&self, now: u64) -> Vec<AskReceiver> {
        api::ask_receivers(&self.0, now)
    }
    fn offered(&self, ask: &AskPayload) -> bool {
        api::ask_offered(&self.0, ask)
    }
    fn start(&self, ask: AskPayload, now: u64) -> Result<AskStarted, AskError> {
        api::start_ask(&self.0, ask, now)
    }
    fn poll(&self, ask_id: &Hash, now: u64) -> AskEvent {
        api::poll_ask(&self.0, ask_id, now)
    }
    fn withdraw(&self, ask_id: &Hash) -> Result<(), AskError> {
        api::withdraw_ask(&self.0, ask_id)
    }
    fn published(&self, ask_id: &Hash) -> Result<(), AskError> {
        api::published(&self.0, ask_id)
    }
}

/// The core for this config directory. Under the `test-hooks` feature,
/// `TUNLION_TEST_PHONE_ASK` names a script that plays the phone instead
/// (cli/tests/phone_ask_pty.rs).
pub(crate) fn core(dir: &Path) -> Box<dyn AskCore> {
    #[cfg(feature = "test-hooks")]
    if let Some(s) = scripted::Scripted::from_env_blocking() {
        return Box::new(s);
    }
    Box::new(Core(dir.to_path_buf()))
}

fn now() -> u64 {
    filament_peerloop::access_store::now_utc_secs()
}

/// This machine's offset from UTC now, for local times (W7).
pub(crate) fn utc_offset_minutes() -> i32 {
    chrono::Local::now().offset().local_minus_utc() / 60
}

// ------------------------------------------------------------ the offer --

/// This process runs in a shell or exec a tunlion daemon served.
pub(crate) fn served_marked() -> bool {
    std::env::var_os(filament_peerloop::shell::user_env::REMOTE_SESSION_ENV).is_some()
}

/// Whether this owner-proof prompt asks the phone, and for what. The served
/// session is refused FIRST: nothing else is consulted and nothing is asked.
/// Then the object must accept a passkey (`rank2_ok`), a phone must be able
/// to receive, and the core must be able to show the payload on it. Pure
/// but for the core.
pub(crate) fn offer(core: &dyn AskCore, payload: AskPayload, rank2_ok: bool, served: bool, now: u64) -> Option<AskPayload> {
    if served || !rank2_ok {
        return None;
    }
    if core.receivers(now).is_empty() || !core.offered(&payload) {
        return None;
    }
    Some(payload)
}

// ----------------------------------------------------------- the picker --

/// One way to give owner proof, as the picker names it (section 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Way {
    Phone,
    /// Touch ID on a Mac, Windows Hello on a PC: this device's chip key.
    Chip,
    /// This device's owner key held in a file (rank 1).
    OwnerKey,
    Phrase,
}

/// The picker's row for `way`. Pure.
pub(crate) fn way_label(way: Way) -> &'static str {
    match way {
        Way::Phone => "Ask my phone",
        Way::Chip => {
            if cfg!(windows) {
                "Windows Hello"
            } else {
                "Touch ID"
            }
        }
        Way::OwnerKey => "This device's owner key",
        Way::Phrase => "Recovery phrase",
    }
}

/// The picker's rows: the phone first when it may be asked again, then the
/// other ways in the order offered, the recovery phrase always last (R3).
/// Pure.
pub(crate) fn picker_rows(phone: bool, others: &[Way]) -> Vec<Way> {
    let mut rows = Vec::new();
    if phone {
        rows.push(Way::Phone);
    }
    rows.extend(others.iter().copied().filter(|w| !matches!(w, Way::Phone | Way::Phrase)));
    rows.push(Way::Phrase);
    rows
}

// --------------------------------------------------------- the terminal --

/// What one poll of the ask shows: a line while it is open, or how it ended.
pub(crate) enum Tick {
    Show(AskerLine),
    Done(AskEvent),
    /// A signal or a closed stdin: end the wait as an interrupt.
    Stop,
}

/// A picker answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Pick {
    Row(Way),
    /// Esc: back out of the command.
    Back,
    Interrupted,
}

/// The terminal the interactive flow talks to: the real one, or a script.
pub(crate) trait AskUi {
    /// Wait on one live line, redrawn from `tick`, until it is done or Esc or
    /// Ctrl-C is pressed. The live line is gone when this returns.
    fn wait(&mut self, tick: &mut dyn FnMut() -> Tick) -> Waited<AskEvent>;
    /// A permanent line.
    fn say(&mut self, line: &str);
    fn pick(&mut self, rows: &[Way]) -> Pick;
}

/// The real terminal: the live block for the line (C14), the shared picker.
pub(crate) struct TermUi;

impl TermUi {
    fn rows(line: &AskerLine) -> Vec<String> {
        let mut rows = vec![format!("  {}", line.main)];
        if let Some(s) = &line.second {
            rows.push(format!("  {}", crate::ui::paint(crate::ui::Tone::Dim, s)));
        }
        rows
    }
}

impl AskUi for TermUi {
    fn wait(&mut self, tick: &mut dyn FnMut() -> Tick) -> Waited<AskEvent> {
        // One line only: retries and connect chatter stay hushed (C14).
        let level = crate::ui::hush();
        let live = crate::ui::caps().live;
        let mut last: Option<AskerLine> = None;
        let waited = crate::codeentry::wait_live(POLL_EVERY, || match tick() {
            Tick::Stop => Some(None),
            Tick::Show(line) => {
                if last.as_ref() != Some(&line) {
                    if live {
                        crate::ui::block_show(&Self::rows(&line));
                    } else {
                        // TERM=dumb: each new state once, as a full line.
                        for r in Self::rows(&line) {
                            crate::ui::critical(&r);
                        }
                    }
                    last = Some(line);
                }
                None
            }
            Tick::Done(ev) => Some(Some(ev)),
        });
        crate::ui::block_end();
        crate::ui::restore_verbosity(level);
        match waited {
            Ok(Waited::Done(Some(ev))) => Waited::Done(ev),
            Ok(Waited::Esc) => Waited::Esc,
            // A signal, Ctrl-C, or a terminal that cannot be read: no person
            // to wait for.
            _ => Waited::Interrupted,
        }
    }

    fn say(&mut self, line: &str) {
        crate::render::indented_line(line);
    }

    fn pick(&mut self, rows: &[Way]) -> Pick {
        let items: Vec<String> = rows.iter().map(|w| way_label(*w).to_string()).collect();
        let opts = crate::codeentry::PickOpts { collapse: Some(crate::codeentry::Collapse::Erase), ..Default::default() };
        match crate::codeentry::pick_opts("", &items, opts) {
            Ok(crate::codeentry::Picked::Item(i)) => Pick::Row(rows[i]),
            Ok(crate::codeentry::Picked::Interrupted) => Pick::Interrupted,
            Ok(_) | Err(_) => Pick::Back,
        }
    }
}

// -------------------------------------------------- one ask, at a terminal --

/// How one ask ended at a terminal.
#[derive(Debug)]
enum AskEnd {
    Accepted { approval: Approval },
    /// Declined or the wrong number: final for this action (C11).
    Final(String),
    /// Withdrawn, expired, or the phone cannot answer: the picker next. The
    /// phone row stays when asking again could help.
    Fallback { phone_again: bool },
    Interrupted,
}

/// What the interactive prompt settled on.
#[derive(Debug)]
pub(crate) enum Chosen {
    /// The phone signed and the ask was claimed for publishing (v1.1):
    /// publish it now.
    Phone(Approval),
    /// Another way, picked by the person: the caller runs it.
    Way(Way),
}

/// Why the interactive prompt stopped without a signature.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Stop {
    /// The phone said no; the line is printed. Exit 4.
    Declined(String),
    /// Esc in the picker. Exit 4.
    Cancelled,
    /// Ctrl-C; the line is printed. Exit 130.
    Interrupted,
}

/// What the picker's Esc prints.
pub(crate) const CANCELLED_LINE: &str = "Cancelled. Nothing was signed.";

/// What prints when the phone's approval does not check out here.
pub(crate) const UNVERIFIED_LINE: &str = "Your phone's answer didn't verify here. Nothing was signed.";

/// The check this device makes of a phone's approval before it claims it
/// (defence in depth: the core checked it too). Ok, or why not (`-v`).
pub(crate) type Vet<'a> = &'a dyn Fn(&Approval, &[AskReceiver]) -> Result<(), String>;

/// Whether `approval` is a person's approval of exactly `asked`, by a key of
/// the phone asked: the signed object is the asked one (byte for byte), its
/// signer is a live owner credential here of rank 2 or more held on one of
/// the receivers (or the recovery phrase), and the signature verifies with
/// `verifier` (user verification required for a passkey). Pure but for the
/// verifier.
pub(crate) fn vet_approval(
    creds: &[crate::owner_proof::CredentialSummary],
    receivers: &[AskReceiver],
    verifier: &dyn tunlion_objects::Verifier,
    asked: &AskPayload,
    approval: &Approval,
) -> Result<(), String> {
    let (signer, message, sig) = match (asked, approval) {
        (AskPayload::Object(o), Approval::Object(signed)) => {
            if signed.object != **o {
                return Err("the signed object is not the one asked".into());
            }
            (&signed.signer, crate::owner_proof::signing_bytes_for(o, &signed.signer), &signed.sig)
        }
        (AskPayload::LockdownOff { challenge, device }, Approval::LockdownOff { key, sig }) => {
            (key, filament_peerloop::access_gate::lockdown_off_message(challenge, device), sig)
        }
        _ => return Err("the answer is for another kind of change".into()),
    };
    let cred = creds
        .iter()
        .find(|c| c.key == *signer && c.live)
        .ok_or("the signer is not a live owner credential here")?;
    if cred.rank < 2 {
        return Err("the signer's rank is too low".into());
    }
    let held_on_receiver = cred.held_on.as_deref().is_some_and(|h| {
        receivers.iter().any(|r| filament_peerloop::access_store::device_id(&r.device) == h)
    });
    // The recovery phrase signs only for the scripted phone of the tests; a
    // real phone signs with its chip key.
    let phrase = cfg!(any(test, feature = "test-hooks")) && cred.kind == tunlion_objects::CredKind::Phrase;
    if !held_on_receiver && !phrase {
        return Err("the signer is not a key held on the phone asked".into());
    }
    if !verifier.verify(signer, &message, sig) {
        return Err("the signature does not verify with user verification".into());
    }
    Ok(())
}

/// How an accepted ask settled here.
enum Settled {
    Claimed(Approval),
    /// The process is ending (code): withdrawn, nothing published.
    Stopped(i32),
    /// Refused here or by the core's claim: the line to print.
    Refused(String),
}

fn withdraw(core: &dyn AskCore, dir: &Path, started: &AskStarted) {
    if let Err(e) = core.withdraw(&started.ask_id) {
        crate::ui::debug(&format!("  withdrawing the ask: {e}"));
    }
    rows::record(dir, started, &AskEvent::Withdrawn, now());
}

/// After an accept, in order: a stop that came meanwhile withdraws and
/// publishes nothing; the approval is checked here; then the claim (v1.1),
/// after which the caller publishes.
fn settle(core: &dyn AskCore, dir: &Path, started: &AskStarted, approval: Approval, vet: Vet<'_>, stopped: &dyn Fn() -> Option<i32>) -> Settled {
    if let Some(code) = stopped() {
        withdraw(core, dir, started);
        return Settled::Stopped(code);
    }
    if let Err(why) = vet(&approval, &started.receivers) {
        crate::ui::debug(&format!("  the phone's approval was refused here: {why}"));
        withdraw(core, dir, started);
        return Settled::Refused(UNVERIFIED_LINE.to_string());
    }
    match claim(core, &started.ask_id) {
        Ok(()) => Settled::Claimed(approval),
        Err(line) => Settled::Refused(line),
    }
}

/// How many `start`s are sending now, and its signal: an interrupt waits for
/// them to return (woken when the count falls), so the ask each one sent is
/// withdrawn too ([`withdraw_on_exit`]).
static STARTING: (Mutex<usize>, std::sync::Condvar) = (Mutex::new(0), std::sync::Condvar::new());

/// Start the ask and record it as open before anything else can happen.
fn start(core: &dyn AskCore, dir: &Path, payload: &AskPayload) -> Result<AskStarted, AskError> {
    *STARTING.0.lock().unwrap_or_else(|e| e.into_inner()) += 1;
    let r = core.start(payload.clone(), now());
    if let Ok(s) = &r {
        open_ask(dir, s.ask_id);
        rows::record(dir, s, &AskEvent::Waiting { offline: Vec::new() }, now());
    }
    {
        let mut n = STARTING.0.lock().unwrap_or_else(|e| e.into_inner());
        *n = n.saturating_sub(1);
    }
    STARTING.1.notify_all();
    r
}

/// What prints when the approval window closes before the phone answers (a
/// challenge another device issued lives shorter than an ask): nothing is
/// signed, and no other way runs over a dead challenge.
pub(crate) const WINDOW_CLOSED_LINE: &str = "The approval window closed before your phone answered. Nothing was signed.";

fn ask_once(core: &dyn AskCore, dir: &Path, payload: &AskPayload, ui: &mut dyn AskUi, vet: Vet<'_>, deadline: Option<std::time::Instant>) -> AskEnd {
    // While an ask is open, SIGINT and SIGTERM withdraw it first (C10).
    let _signals = SignalGuard::install();
    let started = match start(core, dir, payload) {
        Ok(s) => s,
        Err(e) => {
            crate::ui::debug(&format!("  the phone was not asked: {e}"));
            return AskEnd::Fallback { phone_again: false };
        }
    };
    let id = started.ask_id;
    let offset = utc_offset_minutes();
    let line = |ev: &AskEvent| api::asker_line(ev, &started.receivers, started.number, started.expires_at, offset, true);
    let closed = || deadline.is_some_and(|d| std::time::Instant::now() >= d);
    let waited = if stop_code().is_some() {
        Waited::Interrupted
    } else {
        ui.wait(&mut || {
            if stop_code().is_some() || closed() {
                return Tick::Stop;
            }
            let ev = core.poll(&id, now());
            rows::record(dir, &started, &ev, now());
            match ev {
                AskEvent::Waiting { .. } | AskEvent::Seen { .. } => Tick::Show(line(&ev)),
                done => Tick::Done(done),
            }
        })
    };
    let end = match waited {
        Waited::Done(ev) => {
            let words = line(&ev).main;
            if !matches!(ev, AskEvent::Accepted { .. }) {
                ui.say(&words);
            }
            match ev {
                AskEvent::Accepted { approval, .. } => match settle(core, dir, &started, approval, vet, &stop_code) {
                    Settled::Claimed(approval) => {
                        ui.say(&words);
                        AskEnd::Accepted { approval }
                    }
                    Settled::Stopped(_) => {
                        ui.say(&line(&AskEvent::Withdrawn).main);
                        AskEnd::Interrupted
                    }
                    Settled::Refused(line) => {
                        ui.say(&line);
                        AskEnd::Final(line)
                    }
                },
                AskEvent::Declined { reason: DeclineReason::Declined | DeclineReason::WrongNumber, .. } => AskEnd::Final(words),
                AskEvent::Declined { .. } => AskEnd::Fallback { phone_again: false },
                // Withdrawn from outside this process (`requests deny`, another
                // device): ended, nothing signed. Only the person's own Esc
                // here goes on to the other ways.
                AskEvent::Withdrawn => AskEnd::Final(words),
                AskEvent::Expired => AskEnd::Fallback { phone_again: true },
                AskEvent::Waiting { .. } | AskEvent::Seen { .. } => AskEnd::Fallback { phone_again: true },
            }
        }
        Waited::Interrupted if closed() && stop_code().is_none() => {
            withdraw(core, dir, &started);
            ui.say(WINDOW_CLOSED_LINE);
            AskEnd::Final(WINDOW_CLOSED_LINE.to_string())
        }
        Waited::Esc | Waited::Interrupted => {
            withdraw(core, dir, &started);
            ui.say(&line(&AskEvent::Withdrawn).main);
            if waited == Waited::Esc {
                AskEnd::Fallback { phone_again: true }
            } else {
                AskEnd::Interrupted
            }
        }
    };
    close_ask(&started.ask_id);
    end
}

/// At a terminal: ask the phone at once (D5); on Esc, expiry or a phone that
/// cannot answer, the picker of the other ways, the phone row first. A
/// decline ends it (C11): nothing else is offered after it. `vet` checks
/// the phone's approval before it is claimed.
pub(crate) fn interactive(
    core: &dyn AskCore,
    dir: &Path,
    payload: &AskPayload,
    others: &[Way],
    ui: &mut dyn AskUi,
    vet: Vet<'_>,
    deadline: Option<std::time::Instant>,
) -> Result<Chosen, Stop> {
    loop {
        let phone_again = match ask_once(core, dir, payload, ui, vet, deadline) {
            AskEnd::Accepted { approval } => return Ok(Chosen::Phone(approval)),
            AskEnd::Final(line) => return Err(Stop::Declined(line)),
            AskEnd::Interrupted => return Err(Stop::Interrupted),
            AskEnd::Fallback { phone_again } => phone_again,
        };
        match ui.pick(&picker_rows(phone_again, others)) {
            Pick::Row(Way::Phone) => continue,
            Pick::Row(way) => return Ok(Chosen::Way(way)),
            Pick::Back => {
                ui.say(CANCELLED_LINE);
                return Err(Stop::Cancelled);
            }
            Pick::Interrupted => return Err(Stop::Interrupted),
        }
    }
}

/// The error a [`Stop`] ends the command with. An interrupt exits at once,
/// after the withdraw: 130 for Ctrl-C, 143 for SIGTERM.
pub(crate) fn stop_error(stop: Stop) -> anyhow::Error {
    match stop {
        Stop::Declined(line) => anyhow::Error::new(Reported(ExitKind::Denied, Some(line))),
        Stop::Cancelled => anyhow::Error::new(Reported(ExitKind::Denied, Some(CANCELLED_LINE.to_string()))),
        Stop::Interrupted => crate::exit_codes::interrupted_exit(stop_code().unwrap_or(crate::exit_codes::INTERRUPTED)),
    }
}

// --------------------------------------------- no terminal: --json (D9) --

/// How an unattended ask ended without stopping the run.
#[derive(Debug)]
pub(crate) enum Unattended {
    /// The phone signed, the approval checked out here, and the ask was
    /// claimed: publish it.
    Approved(Approval),
    /// Withdrawn by someone else (`requests deny <ask_id>`, the desktop's
    /// way to Touch ID at once), expired, or a phone that cannot answer it:
    /// the run goes on to the next proof in section 3's order (v1.2). The
    /// error is the run's failure when no next proof exists.
    Next(anyhow::Error),
}

/// The `--json` event a run prints as soon as its ask is sent, before it
/// waits: the desktop shows the number of THIS ask only, never one it read
/// from a file another process could write.
pub(crate) fn started_event(s: &AskStarted) -> serde_json::Value {
    serde_json::json!({
        "event": "owner_ask",
        "ask_id": hex::encode(s.ask_id),
        "number": s.number,
        "phones": s.receivers.iter().map(|r| crate::access_target::shown(&r.name)).collect::<Vec<_>>(),
        "expires_at": s.expires_at,
    })
}

/// A `--json` run with no proof given (D9, v1.2): send the ask, announce it
/// (`announce`, the [`started_event`] line), wait for it to close. Only "the
/// phone could not be asked" goes on to the next proof: the ask could not be
/// sent, it expired unanswered, or the phone cannot show it or its key does
/// not count. A decline, a wrong number, or a withdraw (by anyone) ends the
/// run with nothing signed (C11): withdrawing the ask is never a way to a
/// Touch ID prompt. Past `deadline` (a challenge's own end) the run ends too,
/// nothing signed. Nothing is drawn meanwhile (C9).
///
/// `stopped` is polled between polls of the ask and again before an accept
/// is claimed: `Some(code)` when the process must end (SIGINT, SIGTERM, or
/// stdin closed by the parent, the desktop's Cancel): the ask is withdrawn
/// first, nothing is published, and the error is [`Stopped`].
///
/// `chose_other` is the person's own choice of another proof, made through
/// this process's stdin (the desktop's "Use Touch ID instead", see
/// [`ParentWatch`]): the ask is withdrawn here and the run goes on to the
/// next proof. It is never read from the ask's state, so a withdraw from
/// outside (`requests deny`, another device) still ends the run.
pub(crate) fn unattended(
    core: &dyn AskCore,
    dir: &Path,
    payload: &AskPayload,
    mut sleep: impl FnMut(Duration),
    stopped: &dyn Fn() -> Option<i32>,
    chose_other: &dyn Fn() -> bool,
    vet: Vet<'_>,
    announce: &mut dyn FnMut(&AskStarted),
    deadline: Option<std::time::Instant>,
) -> anyhow::Result<Unattended> {
    let started = match start(core, dir, payload) {
        Ok(s) => s,
        // The phone could not be asked at all: the next proof.
        Err(e) => return Ok(Unattended::Next(err(ExitKind::Unreachable, format!("refused: your phone was not asked: {e}")))),
    };
    announce(&started);
    let offset = utc_offset_minutes();
    let stop = |code: i32| {
        withdraw(core, dir, &started);
        close_ask(&started.ask_id);
        Err(anyhow::Error::new(Stopped(code)))
    };
    let ev = loop {
        if let Some(code) = stopped() {
            return stop(code);
        }
        if deadline.is_some_and(|d| std::time::Instant::now() >= d) {
            withdraw(core, dir, &started);
            close_ask(&started.ask_id);
            return Err(err(ExitKind::Unreachable, WINDOW_CLOSED_LINE));
        }
        if chose_other() {
            withdraw(core, dir, &started);
            close_ask(&started.ask_id);
            return Ok(Unattended::Next(err(ExitKind::Denied, CHOSE_OTHER_LINE)));
        }
        let ev = core.poll(&started.ask_id, now());
        rows::record(dir, &started, &ev, now());
        match ev {
            AskEvent::Waiting { .. } | AskEvent::Seen { .. } => sleep(POLL_EVERY),
            done => break done,
        }
    };
    let line = api::asker_line(&ev, &started.receivers, started.number, started.expires_at, offset, false).main;
    let out = match ev {
        AskEvent::Accepted { approval, .. } => match settle(core, dir, &started, approval, vet, stopped) {
            Settled::Claimed(a) => Ok(Unattended::Approved(a)),
            Settled::Stopped(code) => Err(anyhow::Error::new(Stopped(code))),
            Settled::Refused(line) => Err(err(ExitKind::Denied, line)),
        },
        AskEvent::Declined { reason: DeclineReason::Declined | DeclineReason::WrongNumber, .. } => Err(err(ExitKind::Denied, line)),
        // Withdrawn by anyone: ended, nothing signed, no next proof.
        AskEvent::Withdrawn => Err(err(ExitKind::Denied, line)),
        AskEvent::Expired => Ok(Unattended::Next(err(ExitKind::Unreachable, line))),
        // CannotShow, KeyNotCounting, KeyUnusable: the phone cannot answer.
        _ => Ok(Unattended::Next(err(ExitKind::Denied, line))),
    };
    close_ask(&started.ask_id);
    out
}

/// The line kept for a run that has no next proof after the person chose one.
const CHOSE_OTHER_LINE: &str = "You chose another way instead of your phone. Nothing was signed.";


/// An unattended wait ended by its parent: the exit code to end with (130
/// for SIGINT or a closed stdin, 143 for SIGTERM). The ask is withdrawn.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Stopped(pub(crate) i32);

impl std::fmt::Display for Stopped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Withdrawn. Nothing was signed.")
    }
}

impl std::error::Error for Stopped {}

/// Set by the signal handler [`SignalGuard`] installs, or by the stdin
/// watcher: the exit code to stop with.
static STOP: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);


/// An interrupt the `--json` handler caught: recorded here too, so a run
/// between an accept and its claim sees it and publishes nothing.
pub(crate) fn note_interrupt(code: i32) {
    note_stop(&STOP, code);
}

/// The first stop wins. Pure but for the cell.
fn note_stop(cell: &std::sync::atomic::AtomicI32, code: i32) {
    let _ = cell.compare_exchange(0, code, std::sync::atomic::Ordering::SeqCst, std::sync::atomic::Ordering::SeqCst);
}

/// The exit code a caught signal or a closed stdin asked for.
pub(crate) fn stop_code() -> Option<i32> {
    match STOP.load(std::sync::atomic::Ordering::SeqCst) {
        0 => None,
        code => Some(code),
    }
}

extern "C" fn on_signal(sig: i32) {
    // Async-signal-safe: one atomic store.
    STOP.store(128 + sig, std::sync::atomic::Ordering::SeqCst);
}

/// While an ask is open, SIGINT and SIGTERM set [`STOP`] instead of ending
/// the process at once, so the ask is withdrawn first; the handlers before
/// are restored when the guard drops. A no-op where the `--json` interrupt
/// handler already catches them (it withdraws through [`withdraw_on_exit`]).
pub(crate) struct SignalGuard {
    _catch: Option<crate::platform::InterruptCatch>,
}

impl SignalGuard {
    pub(crate) fn install() -> SignalGuard {
        if crate::exit_codes::interrupt_armed() {
            return SignalGuard { _catch: None };
        }
        SignalGuard { _catch: Some(crate::platform::catch_interrupts(on_signal)) }
    }
}

/// What ends an unattended wait from outside: SIGINT and SIGTERM (the
/// guard), and stdin closing when it is a pipe (the desktop holds it open
/// while it waits; `</dev/null` is not a pipe and never stops the wait), on
/// every OS. A line `next-proof` on that stdin is the person's own choice of the
/// next proof over the phone (`program_stdin::NEXT_PROOF`).
pub(crate) struct ParentWatch {
    _signals: SignalGuard,
}

impl ParentWatch {
    /// The process's one stdin reader ([`crate::program_stdin`]) hears the
    /// parent: started here when nothing started it yet (an `add` already
    /// did), never a second one. Its end stops the wait (`note_interrupt`).
    pub(crate) fn start() -> ParentWatch {
        let signals = SignalGuard::install();
        let stdin = crate::program_stdin::start();
        if stdin.closed() {
            note_interrupt(crate::exit_codes::INTERRUPTED);
        }
        ParentWatch { _signals: signals }
    }

    pub(crate) fn stopped(&self) -> Option<i32> {
        stop_code()
    }

    /// The parent chose the next proof over the phone (stdin line).
    pub(crate) fn chose_other(&self) -> bool {
        crate::program_stdin::heard().next_proof()
    }
}

// ------------------------------------------------- no terminal: a pipe --

/// The pipe's one line (C8): no ask is sent, since nobody can read the
/// number. Prose, then this very command to run in a terminal (C4). `args`
/// are the command's arguments after the program name.
pub(crate) fn no_terminal_line(args: &[String]) -> String {
    format!("{}  tunlion {}", api::NO_TERMINAL_LINE, terminal_command(args))
}

/// The command as a person types it at a terminal: the same arguments, minus
/// the opt-out that made this run non-interactive, each quoted only when a
/// shell needs it. Owner proof never takes a secret argument (the phrase
/// comes only from stdin), so nothing here is one. Pure.
pub(crate) fn terminal_command(args: &[String]) -> String {
    args.iter()
        .filter(|a| a.as_str() != "--no-interactive")
        .map(|a| shell_word(a))
        .collect::<Vec<_>>()
        .join(" ")
}

fn shell_word(a: &str) -> String {
    let plain = !a.is_empty()
        && a.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | ':' | '=' | ',' | '@' | '+'));
    if plain {
        a.to_string()
    } else {
        format!("'{}'", a.replace('\'', r"'\''"))
    }
}

/// The pipe's refusal: the line, printed as is, exit 2 (as the other ways of
/// owner proof without a terminal).
pub(crate) fn no_terminal_error() -> anyhow::Error {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let line = no_terminal_line(&args);
    crate::ui::critical(&line);
    anyhow::Error::new(Reported(ExitKind::Usage, Some(line)))
}

// ------------------------------------------------ the ask after it ends --

/// The asks this process left waiting, each under its own id: withdrawn on
/// an interrupt. One slot used to hold "the" open ask, so an ask that ended
/// cleared whichever ask was open, another one's included, and the interrupt
/// then withdrew nothing (an_interrupt_during_the_send_withdraws_the_ask
/// failed under load: another ask in the process ended first).
static OPEN: Mutex<Vec<(PathBuf, Hash)>> = Mutex::new(Vec::new());

/// `id` was sent from `dir` and is waiting.
fn open_ask(dir: &Path, id: Hash) {
    if let Ok(mut o) = OPEN.lock() {
        o.push((dir.to_path_buf(), id));
    }
}

/// `id` ended (answered, withdrawn, expired): only it leaves the open set.
fn close_ask(id: &Hash) {
    if let Ok(mut o) = OPEN.lock() {
        o.retain(|(_, open)| open != id);
    }
}

/// An interrupt (Ctrl-C or SIGTERM under `--json`) ends the command: the ask
/// it left waiting could still be accepted, so it is withdrawn first (C10).
/// Idempotent.
pub(crate) fn withdraw_on_exit() {
    // An ask being sent now is recorded the moment `start` returns.
    withdraw_open_with(&|dir| core(dir));
}

/// [`withdraw_on_exit`] with the core `core_for` gives.
fn withdraw_open_with(core_for: &dyn Fn(&Path) -> Box<dyn AskCore>) {
    withdraw_open_where(core_for, &|_| true)
}

/// [`withdraw_open_with`] for the open asks sent from a dir `mine` takes.
fn withdraw_open_where(core_for: &dyn Fn(&Path) -> Box<dyn AskCore>, mine: &dyn Fn(&Path) -> bool) {
    // A send in flight records its ask when it returns: wait for that (woken
    // by it), within the bound an interrupt allows.
    {
        let n = STARTING.0.lock().unwrap_or_else(|e| e.into_inner());
        let _ = STARTING.1.wait_timeout_while(n, Duration::from_secs(3), |n| *n > 0);
    }
    let taken: Vec<(PathBuf, Hash)> = match OPEN.lock() {
        Ok(mut o) => {
            let (taken, kept): (Vec<_>, Vec<_>) = o.drain(..).partition(|(dir, _)| mine(dir));
            *o = kept;
            taken
        }
        Err(_) => return,
    };
    for (dir, id) in taken {
        let _ = core_for(&dir).withdraw(&id);
        rows::close(&dir, &id, "withdrawn", now());
    }
}

/// `requests deny <ask_id>` with a full 64-hex ask id (v1.2): withdraw this
/// device's own ask, as Esc does. The asking run sees it withdrawn and, in
/// `--json`, goes on to its next proof.
pub(crate) fn withdraw_by_id(dir: &Path, hex_id: &str) -> anyhow::Result<()> {
    withdraw_by_id_as(&*core(dir), dir, hex_id, served_marked())
}

/// A served session never withdraws this device's ask: that would move the
/// asking run on to its next proof from afar.
pub(crate) const SERVED_DENY: &str =
    "refused: a request to your phone is withdrawn only by someone at this device, never from a remote session";

/// [`withdraw_by_id`] for a given core, served or not; refused first when
/// served. Pure but for the core.
pub(crate) fn withdraw_by_id_as(core: &dyn AskCore, dir: &Path, hex_id: &str, served: bool) -> anyhow::Result<()> {
    if served {
        return Err(err(ExitKind::Denied, SERVED_DENY));
    }
    let id = ask_id_arg(hex_id).ok_or_else(|| err(ExitKind::Usage, "an ask id is 64 hex digits"))?;
    core.withdraw(&id).map_err(|e| err(ExitKind::Denied, format!("refused: {e}")))?;
    rows::close(dir, &id, "withdrawn", now());
    Ok(())
}

/// A full 64-hex ask id. Pure.
pub(crate) fn ask_id_arg(s: &str) -> Option<Hash> {
    if s.len() != 64 {
        return None;
    }
    hex::decode(s).ok()?.try_into().ok()
}

/// What is printed when an accepted ask can no longer be claimed (it was
/// withdrawn, expired or a decline arrived first): nothing is published.
pub(crate) const NOT_CLAIMED_LINE: &str = "The request closed before it was used. Nothing was published.";

/// Claim an accepted ask BEFORE publishing its object (API v1.1): only an
/// ask still open with no decline held may be published (ASK-CLOSE). The
/// caller publishes only after Ok.
fn claim(core: &dyn AskCore, id: &Hash) -> Result<(), String> {
    core.published(id).map_err(|e| {
        crate::ui::debug(&format!("  claiming the ask: {e}"));
        NOT_CLAIMED_LINE.to_string()
    })
}

// ------------------------------------------- `requests --json` owner_asks --

/// This device's own open or just-closed asks, for `requests --json`
/// (`owner_asks`, section 10.5): the asker records each state as it polls,
/// so another process (the desktop) reads the number and the state while the
/// ask is open.
pub(crate) mod rows {
    use super::*;
    use crate::api_types::OwnerAskRow;
    use serde::{Deserialize, Serialize};

    /// A closed ask stays in the report this long, so the row does not
    /// vanish under the pointer (G6).
    pub(crate) const KEEP_CLOSED_SECS: u64 = 60;

    /// Beside the core's own book (`owner-asks.json`): this file holds only
    /// what the report shows.
    const FILE: &str = "owner-ask-lines.json";

    #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
    pub(crate) struct Stored {
        pub(crate) row: OwnerAskRow,
        /// The ask's phones, for the expired line of an ask whose asker
        /// stopped without closing it.
        pub(crate) receivers: Vec<String>,
        pub(crate) closed_at: Option<u64>,
    }

    fn path(dir: &Path) -> PathBuf {
        crate::owner_proof::access_dir(dir).join(FILE)
    }

    fn load(dir: &Path) -> Vec<Stored> {
        std::fs::read(path(dir)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    fn save(dir: &Path, rows: &[Stored]) {
        let p = path(dir);
        let Ok(bytes) = serde_json::to_vec(rows) else { return };
        let tmp = p.with_extension("json.tmp");
        if std::fs::write(&tmp, bytes).is_ok() {
            let _ = std::fs::rename(&tmp, &p);
        }
    }

    fn state(ev: &AskEvent) -> (&'static str, Option<&'static str>) {
        match ev {
            AskEvent::Waiting { .. } => ("waiting", None),
            AskEvent::Seen { .. } => ("seen", None),
            AskEvent::Accepted { .. } => ("accepted", None),
            AskEvent::Declined { reason, .. } => (
                "declined",
                Some(match reason {
                    DeclineReason::Declined => "declined",
                    DeclineReason::WrongNumber => "wrong_number",
                    DeclineReason::CannotShow => "cannot_show",
                    DeclineReason::KeyNotCounting => "key_not_counting",
                    DeclineReason::KeyUnusable => "key_unusable",
                }),
            ),
            AskEvent::Expired => ("expired", None),
            AskEvent::Withdrawn => ("withdrawn", None),
        }
    }

    /// The row for `ev`: the interactive words, as the CLI shows them. Pure
    /// but for the core's time words.
    pub(crate) fn row(started: &AskStarted, ev: &AskEvent, offset: i32) -> OwnerAskRow {
        let line = api::asker_line(ev, &started.receivers, started.number, started.expires_at, offset, true);
        let ui_line = api::asker_line(ev, &started.receivers, started.number, started.expires_at, offset, false);
        let (st, reason) = state(ev);
        OwnerAskRow {
            ask_id: hex::encode(started.ask_id),
            number: started.number,
            phones: started.receivers.iter().map(|r| crate::access_target::shown(&r.name)).collect(),
            state: st.to_string(),
            reason: reason.map(str::to_string),
            line: line.main,
            second_line: line.second,
            line_ui: ui_line.main,
            second_line_ui: ui_line.second,
            expires_at: started.expires_at,
        }
    }

    /// Record `ev` for the ask `started`, when it changed. Best effort: the
    /// report is a view, never the ask itself.
    pub(crate) fn record(dir: &Path, started: &AskStarted, ev: &AskEvent, now: u64) {
        let row = row(started, ev, utc_offset_minutes());
        let mut all = load(dir);
        let open = matches!(ev, AskEvent::Waiting { .. } | AskEvent::Seen { .. });
        match all.iter_mut().find(|s| s.row.ask_id == row.ask_id) {
            Some(s) if s.row == row => return,
            Some(s) => {
                s.row = row;
                s.closed_at = if open { None } else { s.closed_at.or(Some(now)) };
            }
            None => all.push(Stored {
                row,
                receivers: started.receivers.iter().map(|r| r.name.clone()).collect(),
                closed_at: (!open).then_some(now),
            }),
        }
        all.retain(|s| keep(s, now));
        save(dir, &all);
    }

    /// Mark the ask `id` closed as `state` (an interrupt's withdraw).
    pub(crate) fn close(dir: &Path, id: &Hash, state: &str, now: u64) {
        let mut all = load(dir);
        let hex_id = hex::encode(id);
        if let Some(s) = all.iter_mut().find(|s| s.row.ask_id == hex_id) {
            s.row.state = state.to_string();
            s.row.reason = None;
            s.row.line = api::asker_line(&AskEvent::Withdrawn, &[], s.row.number, s.row.expires_at, 0, true).main;
            s.row.line_ui = api::asker_line(&AskEvent::Withdrawn, &[], s.row.number, s.row.expires_at, 0, false).main;
            s.row.second_line = None;
            s.row.second_line_ui = None;
            s.closed_at = Some(now);
            save(dir, &all);
        }
    }

    fn keep(s: &Stored, now: u64) -> bool {
        match s.closed_at {
            Some(at) => now.saturating_sub(at) <= KEEP_CLOSED_SECS,
            None => now <= s.row.expires_at + KEEP_CLOSED_SECS,
        }
    }

    /// The report's rows at `now`: open asks, and closed ones for
    /// [`KEEP_CLOSED_SECS`]. An ask still open past its end (its asker
    /// stopped) reads as expired. Pure.
    pub(crate) fn report_rows(stored: &[Stored], now: u64, offset: i32) -> Vec<OwnerAskRow> {
        stored
            .iter()
            .filter(|s| keep(s, now))
            .map(|s| {
                if s.closed_at.is_none() && now > s.row.expires_at {
                    let receivers: Vec<AskReceiver> =
                        s.receivers.iter().map(|n| AskReceiver { device: [0; 32], name: n.clone(), online: false }).collect();
                    let line = api::asker_line(&AskEvent::Expired, &receivers, s.row.number, s.row.expires_at, offset, true);
                    let ui_line = api::asker_line(&AskEvent::Expired, &receivers, s.row.number, s.row.expires_at, offset, false);
                    OwnerAskRow {
                        state: "expired".into(),
                        reason: None,
                        line: line.main,
                        second_line: None,
                        line_ui: ui_line.main,
                        second_line_ui: None,
                        ..s.row.clone()
                    }
                } else {
                    s.row.clone()
                }
            })
            .collect()
    }

    /// The rows for this device now.
    pub(crate) fn report(dir: &Path, now: u64) -> Vec<OwnerAskRow> {
        report_rows(&load(dir), now, utc_offset_minutes())
    }

    /// The rows `requests --json` shows: none to a served session, which
    /// must never read the number a person matches on the phone.
    pub(crate) fn report_for(dir: &Path, now: u64, served: bool) -> Vec<OwnerAskRow> {
        if served {
            return Vec::new();
        }
        report(dir, now)
    }
}

/// `requests --json` `proofs`: "phone" first when a phone can receive an ask
/// (section 10.5). Pure.
pub(crate) fn proofs_with_phone(mut proofs: Vec<String>, phone: bool) -> Vec<String> {
    proofs.retain(|p| p != "phone");
    if phone {
        proofs.insert(0, "phone".to_string());
    }
    proofs
}

/// Whether a phone can receive an ask from this device now (never from a
/// served session).
pub(crate) fn phone_can_receive(dir: &Path) -> bool {
    !served_marked() && !core(dir).receivers(now()).is_empty()
}

// ------------------------------------------------- the scripted phone --

/// A phone played from a script: the unit tests' and, under `test-hooks`,
/// the pty tests' (`TUNLION_TEST_PHONE_ASK` names the script file). Each
/// ask follows its own list of events, keyed by poll count; an accepted
/// event signs the exact payload with the script's recovery phrase, so the
/// command that asked publishes a signature its store accepts.
#[cfg(any(test, feature = "test-hooks"))]
pub(crate) mod scripted {
    use super::*;
    use serde::Deserialize;
    use tunlion_objects::{Object, PublicKey, Signed};

    #[derive(Clone, Debug, Deserialize)]
    pub(crate) struct Rx {
        pub(crate) name: String,
        #[serde(default = "yes")]
        pub(crate) online: bool,
    }

    #[derive(Clone, Debug, Deserialize)]
    pub(crate) struct Ev {
        /// Shown from this poll on (the first poll is 1).
        pub(crate) at_poll: u32,
        /// waiting, seen, accepted, declined, expired, withdrawn.
        pub(crate) kind: String,
        #[serde(default)]
        pub(crate) phone: Option<String>,
        #[serde(default)]
        pub(crate) offline: Vec<String>,
        /// declined, wrong_number, cannot_show, key_not_counting, key_unusable.
        #[serde(default)]
        pub(crate) reason: Option<String>,
        /// An accepted event whose claim the core refuses (a decline from
        /// another phone held first).
        #[serde(default)]
        pub(crate) decline_held: bool,
    }

    fn yes() -> bool {
        true
    }

    #[derive(Clone, Debug, Default, Deserialize)]
    pub(crate) struct Script {
        pub(crate) receivers: Vec<Rx>,
        #[serde(default = "yes")]
        pub(crate) offered: bool,
        /// The n-th ask follows `asks[n]` (the last list repeats).
        pub(crate) asks: Vec<Vec<Ev>>,
        /// The 12 words that sign an accepted ask.
        #[serde(default)]
        pub(crate) phrase: Option<String>,
        /// Where each call is logged, one line each (start, withdraw,
        /// published), for a test in another process.
        #[serde(default)]
        pub(crate) log: Option<PathBuf>,
    }

    #[derive(Default)]
    struct State {
        starts: usize,
        polls: u32,
        open: Option<(Hash, usize, AskPayload, bool)>,
        /// The last event polled refuses its claim.
        refuse_claim: bool,
        log: Vec<String>,
    }

    pub(crate) struct Scripted {
        script: Script,
        state: Mutex<State>,
    }

    impl Scripted {
        pub(crate) fn new(script: Script) -> Scripted {
            Scripted { script, state: Mutex::new(State::default()) }
        }

        #[cfg(feature = "test-hooks")]
        pub(crate) fn from_env_blocking() -> Option<Scripted> {
            let path = std::env::var_os("TUNLION_TEST_PHONE_ASK")?;
            let raw = std::fs::read(path).ok()?;
            serde_json::from_slice(&raw).ok().map(Scripted::new)
        }

        /// Every call so far, in order.
        #[allow(dead_code)] // the unit tests read it; the pty tests read the log
        pub(crate) fn calls(&self) -> Vec<String> {
            self.state.lock().map(|s| s.log.clone()).unwrap_or_default()
        }

        fn note_blocking(&self, st: &mut State, line: String) {
            if let Some(p) = &self.script.log {
                use std::io::Write;
                if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(p) {
                    let _ = writeln!(f, "{line}");
                }
            }
            st.log.push(line);
        }

        fn rx(&self) -> Vec<AskReceiver> {
            self.script
                .receivers
                .iter()
                .enumerate()
                .map(|(i, r)| AskReceiver { device: [i as u8 + 1; 32], name: r.name.clone(), online: r.online })
                .collect()
        }

        pub(crate) fn sign(&self, payload: &AskPayload) -> Approval {
            let words = self.script.phrase.clone().unwrap_or_default();
            let Ok(phrase) = tunlion_owner_proof::phrase::RecoveryPhrase::parse(&words) else {
                return Approval::LockdownOff { key: PublicKey::ed25519([0; 32]), sig: vec![] };
            };
            let sk = phrase.signing_key();
            match payload {
                AskPayload::Object(o) => Approval::Object(Signed::sign((**o).clone(), sk.public_key(), |m| sk.sign(m).to_vec())),
                AskPayload::LockdownOff { challenge, device } => {
                    let m = filament_peerloop::access_gate::lockdown_off_message(challenge, device);
                    Approval::LockdownOff { key: sk.public_key(), sig: sk.sign(&m).to_vec() }
                }
            }
        }
    }

    fn reason(r: Option<&str>) -> DeclineReason {
        match r {
            Some("wrong_number") => DeclineReason::WrongNumber,
            Some("cannot_show") => DeclineReason::CannotShow,
            Some("key_not_counting") => DeclineReason::KeyNotCounting,
            Some("key_unusable") => DeclineReason::KeyUnusable,
            _ => DeclineReason::Declined,
        }
    }

    impl AskCore for Scripted {
        fn receivers(&self, _now: u64) -> Vec<AskReceiver> {
            self.rx()
        }
        fn offered(&self, _ask: &AskPayload) -> bool {
            self.script.offered
        }
        fn start(&self, ask: AskPayload, now: u64) -> Result<AskStarted, AskError> {
            let mut st = self.state.lock().map_err(|_| AskError::Io("poisoned".into()))?;
            if self.script.asks.is_empty() {
                return Err(AskError::NoReceiver);
            }
            let n = st.starts;
            st.starts += 1;
            st.polls = 0;
            let object = Object::OwnerAsk { at: now, nonce: [n as u8; 16], ask: ask.clone() };
            let ask_id = Signed::sign(object, PublicKey::ed25519([0; 32]), |_| Vec::new()).hash();
            let number = tunlion_access::owner_ask::number(&ask_id);
            st.open = Some((ask_id, n.min(self.script.asks.len() - 1), ask, false));
            self.note_blocking(&mut st, format!("start {number:02}"));
            Ok(AskStarted { ask_id, number, receivers: self.rx(), expires_at: now + tunlion_access::owner_ask::ASK_TTL as u64 })
        }
        fn poll(&self, ask_id: &Hash, _now: u64) -> AskEvent {
            let Ok(mut st) = self.state.lock() else { return AskEvent::Withdrawn };
            st.polls += 1;
            let polls = st.polls;
            let Some((id, which, payload, withdrawn)) = st.open.clone() else { return AskEvent::Withdrawn };
            if id != *ask_id || withdrawn {
                return AskEvent::Withdrawn;
            }
            let Some(ev) = self.script.asks[which].iter().rev().find(|e| e.at_poll <= polls) else {
                return AskEvent::Waiting { offline: Vec::new() };
            };
            st.refuse_claim = ev.decline_held;
            let phone = ev.phone.clone().unwrap_or_else(|| self.script.receivers.first().map(|r| r.name.clone()).unwrap_or_default());
            match ev.kind.as_str() {
                "seen" => AskEvent::Seen { phone },
                "accepted" => AskEvent::Accepted { phone, approval: self.sign(&payload) },
                "declined" => AskEvent::Declined { phone, reason: reason(ev.reason.as_deref()) },
                "expired" => AskEvent::Expired,
                "withdrawn" => AskEvent::Withdrawn,
                _ => AskEvent::Waiting { offline: ev.offline.clone() },
            }
        }
        fn withdraw(&self, ask_id: &Hash) -> Result<(), AskError> {
            let mut st = self.state.lock().map_err(|_| AskError::Io("poisoned".into()))?;
            if let Some(open) = st.open.as_mut().filter(|o| o.0 == *ask_id) {
                open.3 = true;
            }
            self.note_blocking(&mut st, "withdraw".into());
            Ok(())
        }
        fn published(&self, ask_id: &Hash) -> Result<(), AskError> {
            let mut st = self.state.lock().map_err(|_| AskError::Io("poisoned".into()))?;
            let open = st.open.as_ref().is_some_and(|o| o.0 == *ask_id && !o.3);
            if !open || st.refuse_claim {
                self.note_blocking(&mut st, "claim refused".into());
                return Err(AskError::NotOpen);
            }
            if let Some(o) = st.open.as_mut() {
                o.3 = true;
            }
            self.note_blocking(&mut st, "published".into());
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::scripted::{Ev, Rx, Script, Scripted};
    use super::*;
    use tunlion_objects::{Object, Signed};

    /// The approval check, passed (its own tests are below).
    const OK_VET: Vet<'static> = &|_, _| Ok(());

    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    fn ev(at_poll: u32, kind: &str) -> Ev {
        Ev { at_poll, kind: kind.into(), phone: None, offline: vec![], reason: None, decline_held: false }
    }

    fn declined(at_poll: u32, reason: &str) -> Ev {
        Ev { reason: Some(reason.into()), ..ev(at_poll, "declined") }
    }

    fn phone(asks: Vec<Vec<Ev>>) -> Scripted {
        Scripted::new(Script {
            receivers: vec![Rx { name: "Pixel".into(), online: true }],
            offered: true,
            asks,
            phrase: Some(PHRASE.into()),
            log: None,
        })
    }

    fn payload() -> AskPayload {
        AskPayload::Object(Box::new(Object::KeyRevoke { key_id: [7; 8], at: 1 }))
    }

    /// A scripted terminal: Esc or Ctrl-C after `key_after` polls of the
    /// n-th wait, the picker's answers in order, everything printed kept.
    #[derive(Default)]
    struct Script2 {
        keys: Vec<Option<(u32, Waited<AskEvent>)>>,
        picks: Vec<Pick>,
        waits: usize,
        out: Vec<String>,
        pickers: Vec<Vec<Way>>,
    }

    impl AskUi for Script2 {
        fn wait(&mut self, tick: &mut dyn FnMut() -> Tick) -> Waited<AskEvent> {
            let key = self.keys.get(self.waits).cloned().flatten();
            self.waits += 1;
            let mut n = 0;
            loop {
                n += 1;
                if let Some((at, k)) = &key {
                    if n > *at {
                        return k.clone();
                    }
                }
                match tick() {
                    Tick::Show(l) => {
                        if self.out.last() != Some(&format!("live: {}", l.main)) {
                            self.out.push(format!("live: {}", l.main));
                        }
                        if let Some(s) = l.second {
                            self.out.push(format!("live2: {s}"));
                        }
                    }
                    Tick::Done(e) => return Waited::Done(e),
                    Tick::Stop => return Waited::Interrupted,
                }
                assert!(n < 10_000, "the wait never ended");
            }
        }
        fn say(&mut self, line: &str) {
            self.out.push(line.to_string());
        }
        fn pick(&mut self, rows: &[Way]) -> Pick {
            self.pickers.push(rows.to_vec());
            if self.picks.is_empty() {
                Pick::Back
            } else {
                self.picks.remove(0)
            }
        }
    }

    fn dir() -> tempfile_dir::Dir {
        tempfile_dir::Dir::new()
    }

    mod tempfile_dir {
        /// A scratch config dir. Holding it holds the lock that keeps the
        /// tests of the process-wide open ask ([`super::super::OPEN`]) from
        /// running at once: one test's `set_open(None)` after another's
        /// `start` made `withdraw_open_with` find no ask.
        pub(crate) struct Dir(pub(crate) std::path::PathBuf, #[allow(dead_code)] std::sync::MutexGuard<'static, ()>);
        impl Dir {
            pub(crate) fn new() -> Dir {
                use std::sync::atomic::{AtomicUsize, Ordering};
                static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
                let guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
                static N: AtomicUsize = AtomicUsize::new(0);
                let p = std::env::temp_dir().join(format!("tl-phone-ask-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
                std::fs::create_dir_all(p.join("access")).unwrap();
                Dir(p, guard)
            }
        }
        impl Drop for Dir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
    }

    /// The ask starts at once, the live line shows the two-digit number and
    /// the state as it moves, and an accepted ask returns the phone's
    /// signature over the exact object.
    #[test]
    fn the_number_is_shown_and_an_accepted_ask_signs_the_object() {
        let d = dir();
        let core = phone(vec![vec![ev(3, "seen"), ev(6, "accepted")]]);
        let mut ui = Script2::default();
        let got = interactive(&core, &d.0, &payload(), &[Way::Phrase], &mut ui, OK_VET, None).unwrap();
        let Chosen::Phone(Approval::Object(signed)) = got else { panic!("not the phone") };
        let AskPayload::Object(o) = payload() else { unreachable!() };
        assert_eq!(signed.object, *o, "the phone signed the exact object");
        assert_eq!(core.calls().last().unwrap(), "published", "claimed before it is returned for publishing");
        let n = core.calls()[0].trim_start_matches("start ").to_string();
        assert_eq!(n.len(), 2, "two digits");
        assert_eq!(
            ui.out,
            [
                format!("live: Asking Pixel. Choose {n} on your phone. Esc for other ways."),
                format!("live: Pixel is showing it. Choose {n} on your phone. Esc for other ways."),
                "Accepted on Pixel.".to_string(),
            ]
        );
        assert!(ui.pickers.is_empty(), "no picker after an accept");
    }

    /// Esc withdraws the ask (signed, through the core), says so, and opens
    /// the picker with the phone row still first and the phrase last.
    #[test]
    fn esc_withdraws_and_opens_the_picker_phone_first() {
        let d = dir();
        let core = phone(vec![vec![ev(1, "waiting")]]);
        let mut ui = Script2 { keys: vec![Some((2, Waited::Esc))], picks: vec![Pick::Row(Way::Chip)], ..Default::default() };
        let got = interactive(&core, &d.0, &payload(), &[Way::Chip, Way::OwnerKey, Way::Phrase], &mut ui, OK_VET, None).unwrap();
        assert!(matches!(got, Chosen::Way(Way::Chip)));
        assert_eq!(core.calls()[1], "withdraw");
        assert_eq!(ui.out.last().unwrap(), "Withdrawn. Nothing was signed.");
        assert_eq!(ui.pickers, [vec![Way::Phone, Way::Chip, Way::OwnerKey, Way::Phrase]]);
        let labels: Vec<_> = ui.pickers[0].iter().map(|w| way_label(*w)).collect();
        assert_eq!(labels[0], "Ask my phone");
        assert_eq!(*labels.last().unwrap(), "Recovery phrase");
    }

    /// Picking the phone row asks again: a fresh ask, a fresh number.
    #[test]
    fn the_phone_row_asks_again() {
        let d = dir();
        let core = phone(vec![vec![ev(1, "waiting")], vec![ev(2, "accepted")]]);
        let mut ui = Script2 { keys: vec![Some((1, Waited::Esc)), None], picks: vec![Pick::Row(Way::Phone)], ..Default::default() };
        assert!(matches!(interactive(&core, &d.0, &payload(), &[Way::Phrase], &mut ui, OK_VET, None).unwrap(), Chosen::Phone { .. }));
        let calls = core.calls();
        assert_eq!(calls.iter().filter(|c| c.starts_with("start")).count(), 2, "{calls:?}");
    }

    /// A decline is final: its line, then nothing else is offered (no
    /// picker, no weaker way), and the command fails with exit 4. The wrong
    /// number is a decline too.
    #[test]
    fn a_decline_is_final() {
        for (reason, words) in [
            ("declined", "Declined on Pixel. Nothing was signed."),
            ("wrong_number", "The number chosen on Pixel didn't match. Nothing was signed."),
        ] {
            let d = dir();
            let core = phone(vec![vec![ev(1, "seen"), declined(3, reason)]]);
            let mut ui = Script2 { picks: vec![Pick::Row(Way::Phrase)], ..Default::default() };
            let stop = interactive(&core, &d.0, &payload(), &[Way::Chip, Way::OwnerKey, Way::Phrase], &mut ui, OK_VET, None).unwrap_err();
            assert_eq!(stop, Stop::Declined(words.to_string()));
            assert!(ui.pickers.is_empty(), "{reason}: a way was offered after a decline");
            assert_eq!(ui.out.last().unwrap(), words);
            assert!(!core.calls().contains(&"withdraw".to_string()));
            let e = stop_error(stop);
            assert_eq!(crate::exit_codes::classify(&e), ExitKind::Denied);
        }
    }

    /// v1.1: an accept is claimed BEFORE it is published. A claim the core
    /// refuses (a decline held first, the ask closed) publishes nothing and
    /// ends the action; no other way is offered.
    #[test]
    fn an_accept_whose_claim_is_refused_publishes_nothing() {
        let d = dir();
        let core = phone(vec![vec![Ev { decline_held: true, ..ev(2, "accepted") }]]);
        let mut ui = Script2 { picks: vec![Pick::Row(Way::Phrase)], ..Default::default() };
        let stop = interactive(&core, &d.0, &payload(), &[Way::Phrase], &mut ui, OK_VET, None).unwrap_err();
        assert_eq!(stop, Stop::Declined(NOT_CLAIMED_LINE.to_string()));
        assert!(ui.pickers.is_empty());
        assert!(!ui.out.iter().any(|l| l.starts_with("Accepted")), "{:?}", ui.out);
        assert_eq!(core.calls().last().unwrap(), "claim refused");

        let core = phone(vec![vec![Ev { decline_held: true, ..ev(2, "accepted") }]]);
        let e = unattended(&core, &d.0, &payload(), |_| {}, &|| None, &|| false, OK_VET, &mut |_| {}, None).unwrap_err();
        assert_eq!(e.to_string(), NOT_CLAIMED_LINE, "a refused claim stops the run");
    }

    /// Expiry: the core's words, then the picker with the phone row (asking
    /// again may reach it). Nothing is withdrawn: the ask is closed.
    #[test]
    fn an_expired_ask_says_so_then_the_picker() {
        let d = dir();
        let core = phone(vec![vec![Ev { offline: vec!["Pixel".into()], ..ev(1, "waiting") }, ev(4, "expired")]]);
        let mut ui = Script2 { picks: vec![Pick::Row(Way::Phrase)], ..Default::default() };
        let got = interactive(&core, &d.0, &payload(), &[Way::Phrase], &mut ui, OK_VET, None).unwrap();
        assert!(matches!(got, Chosen::Way(Way::Phrase)));
        assert!(ui.out.iter().any(|l| l.starts_with("live2: Pixel is offline. It sees this when it is back, until ")), "{:?}", ui.out);
        assert!(ui.out.contains(&"Pixel didn't answer within 10 minutes. Nothing was signed.".to_string()));
        assert_eq!(ui.pickers, [vec![Way::Phone, Way::Phrase]]);
        assert!(!core.calls().contains(&"withdraw".to_string()));
    }

    /// A phone that cannot answer this (cannot show it, its key does not
    /// count) is not a person saying no: the picker, without the phone row.
    #[test]
    fn a_phone_that_cannot_answer_leads_to_the_picker_without_it() {
        for (reason, words) in [
            ("cannot_show", "Pixel can't show this change, so it can't approve it."),
            ("key_not_counting", "Pixel's owner key doesn't count now. Nothing was used."),
        ] {
            let d = dir();
            let core = phone(vec![vec![declined(2, reason)]]);
            let mut ui = Script2 { picks: vec![Pick::Row(Way::Phrase)], ..Default::default() };
            interactive(&core, &d.0, &payload(), &[Way::Chip, Way::Phrase], &mut ui, OK_VET, None).unwrap();
            assert_eq!(ui.out.last().unwrap(), words);
            assert_eq!(ui.pickers, [vec![Way::Chip, Way::Phrase]], "{reason}");
        }
    }

    /// Ctrl-C withdraws the ask first, says so, and stops (exit 130 in the
    /// caller); Esc in the picker cancels with exit 4.
    #[test]
    fn ctrl_c_withdraws_and_esc_in_the_picker_cancels() {
        let d = dir();
        let core = phone(vec![vec![ev(1, "waiting")]]);
        let mut ui = Script2 { keys: vec![Some((1, Waited::Interrupted))], ..Default::default() };
        assert_eq!(interactive(&core, &d.0, &payload(), &[Way::Phrase], &mut ui, OK_VET, None).unwrap_err(), Stop::Interrupted);
        assert_eq!(core.calls()[1], "withdraw");
        assert_eq!(ui.out.last().unwrap(), "Withdrawn. Nothing was signed.");

        let core = phone(vec![vec![ev(1, "waiting")]]);
        let mut ui = Script2 { keys: vec![Some((1, Waited::Esc))], picks: vec![Pick::Back], ..Default::default() };
        assert_eq!(interactive(&core, &d.0, &payload(), &[Way::Phrase], &mut ui, OK_VET, None).unwrap_err(), Stop::Cancelled);
        assert_eq!(ui.out.last().unwrap(), CANCELLED_LINE);
    }

    /// A served session is refused first: the core is not even asked who
    /// could receive. The object must accept a passkey, a phone must exist,
    /// and the core must be able to show it.
    #[test]
    fn a_served_session_never_asks_the_phone() {
        struct Counting(std::cell::Cell<u32>, Scripted);
        impl AskCore for Counting {
            fn receivers(&self, now: u64) -> Vec<AskReceiver> {
                self.0.set(self.0.get() + 1);
                self.1.receivers(now)
            }
            fn offered(&self, a: &AskPayload) -> bool {
                self.0.set(self.0.get() + 1);
                self.1.offered(a)
            }
            fn start(&self, a: AskPayload, now: u64) -> Result<AskStarted, AskError> {
                self.0.set(self.0.get() + 1);
                self.1.start(a, now)
            }
            fn poll(&self, id: &Hash, now: u64) -> AskEvent {
                self.1.poll(id, now)
            }
            fn withdraw(&self, id: &Hash) -> Result<(), AskError> {
                self.1.withdraw(id)
            }
            fn published(&self, id: &Hash) -> Result<(), AskError> {
                self.1.published(id)
            }
        }
        let c = Counting(std::cell::Cell::new(0), phone(vec![vec![ev(1, "accepted")]]));
        assert!(offer(&c, payload(), true, true, 1).is_none());
        assert_eq!(c.0.get(), 0, "a served session consulted the core");
        assert!(offer(&c, payload(), false, false, 1).is_none(), "a phrase-only object never reaches the phone");
        assert!(offer(&c, payload(), true, false, 1).is_some());
        let none = Scripted::new(Script { receivers: vec![], asks: vec![vec![]], ..Default::default() });
        assert!(offer(&none, payload(), true, false, 1).is_none(), "no receiver, no row");
        let unshown = Scripted::new(Script { receivers: vec![Rx { name: "Pixel".into(), online: true }], offered: false, asks: vec![vec![]], ..Default::default() });
        assert!(offer(&unshown, payload(), true, false, 1).is_none(), "a payload the phone cannot show");
    }

    /// D9: `--json` with no proof asks and waits with nothing drawn; an
    /// accept returns the signature, a decline or expiry is the command's
    /// failure (one JSON document, by the error report), with the core's
    /// words without the key legend.
    #[test]
    fn unattended_asks_waits_and_closes_once() {
        let d = dir();
        let core = phone(vec![vec![ev(2, "seen"), ev(4, "accepted")]]);
        let mut slept = 0;
        let got = unattended(&core, &d.0, &payload(), |_| slept += 1, &|| None, &|| false, OK_VET, &mut |_| {}, None).unwrap();
        assert_eq!(slept, 3);
        assert!(matches!(got, Unattended::Approved(Approval::Object(Signed { object: Object::KeyRevoke { .. }, .. }))));

        // A decline or a wrong number stops the run: no next proof (C11).
        for reason in ["declined", "wrong_number"] {
            let core = phone(vec![vec![declined(2, reason)]]);
            let e = unattended(&core, &d.0, &payload(), |_| {}, &|| None, &|| false, OK_VET, &mut |_| {}, None).unwrap_err();
            assert_eq!(crate::exit_codes::classify(&e), ExitKind::Denied);
        }

        // Expired, or withdrawn by someone else: the next proof (v1.2),
        // with the failure kept for a run that has none.
        let core = phone(vec![vec![ev(2, "expired")]]);
        let Unattended::Next(e) = unattended(&core, &d.0, &payload(), |_| {}, &|| None, &|| false, OK_VET, &mut |_| {}, None).unwrap() else { panic!("not next") };
        assert_eq!(crate::exit_codes::classify(&e), ExitKind::Unreachable);
        assert_eq!(e.to_string(), "Pixel didn't answer within 10 minutes. Nothing was signed.");
        // Withdrawn by anyone ends the run with nothing signed: a withdraw is
        // never a way to the next proof's prompt.
        let core = phone(vec![vec![ev(2, "withdrawn")]]);
        let e = unattended(&core, &d.0, &payload(), |_| {}, &|| None, &|| false, OK_VET, &mut |_| {}, None).unwrap_err();
        assert_eq!(e.to_string(), "Withdrawn. Nothing was signed.");
        assert_eq!(crate::exit_codes::classify(&e), ExitKind::Denied);
        // Only "the phone could not be asked" goes on: the ask not sent, a
        // phone that cannot show it, or one whose key does not count.
        let none = Scripted::new(Script { receivers: vec![Rx { name: "Pixel".into(), online: true }], asks: vec![], ..Default::default() });
        assert!(matches!(unattended(&none, &d.0, &payload(), |_| {}, &|| None, &|| false, OK_VET, &mut |_| {}, None).unwrap(), Unattended::Next(_)), "not sent");
        for reason in ["cannot_show", "key_not_counting", "key_unusable"] {
            let core = phone(vec![vec![declined(2, reason)]]);
            assert!(matches!(unattended(&core, &d.0, &payload(), |_| {}, &|| None, &|| false, OK_VET, &mut |_| {}, None).unwrap(), Unattended::Next(_)), "{reason}");
        }
    }

    /// The desktop's Cancel (#1116): SIGTERM, SIGINT or a closed stdin end a
    /// `--json` wait, and the open ask is withdrawn before the process goes.
    #[test]
    fn a_stopped_unattended_wait_withdraws_its_ask() {
        for code in [130, 143] {
            let d = dir();
            let core = phone(vec![vec![ev(1, "waiting"), ev(50, "accepted")]]);
            let polls = std::cell::Cell::new(0);
            let e = unattended(&core, &d.0, &payload(), |_| polls.set(polls.get() + 1), &|| (polls.get() >= 2).then_some(code), &|| false, OK_VET, &mut |_| {}, None).unwrap_err();
            assert_eq!(e.downcast_ref::<Stopped>(), Some(&Stopped(code)));
            assert_eq!(core.calls().last().unwrap(), "withdraw");
            assert_eq!(rows::report(&d.0, now())[0].state, "withdrawn");
        }
    }

    /// E1: a stop that lands between the accept and the claim withdraws the
    /// ask and publishes nothing; the run ends with the signal's code.
    #[test]
    fn a_stop_after_the_accept_publishes_nothing() {
        let d = dir();
        let core = phone(vec![vec![ev(1, "waiting"), ev(2, "accepted")]]);
        let checks = std::cell::Cell::new(0);
        let stopped = || {
            checks.set(checks.get() + 1);
            // The loop checks before each of its two polls; the third check
            // is the one after the accept.
            (checks.get() >= 3).then_some(143)
        };
        let e = unattended(&core, &d.0, &payload(), |_| {}, &stopped, &|| false, OK_VET, &mut |_| {}, None).unwrap_err();
        assert_eq!(e.downcast_ref::<Stopped>(), Some(&Stopped(143)));
        let calls = core.calls();
        assert_eq!(calls.last().unwrap(), "withdraw", "{calls:?}");
        assert!(!calls.contains(&"published".to_string()), "claimed after a stop: {calls:?}");
    }

    /// E3: an approval that does not check out here is never claimed: the
    /// ask is withdrawn, the action ends with exit 4, nothing is offered after.
    #[test]
    fn an_approval_that_does_not_verify_is_refused() {
        let refuse: Vet<'static> = &|_, _| Err("not the asked object".into());
        let d = dir();
        let core = phone(vec![vec![ev(2, "accepted")]]);
        let mut ui = Script2 { picks: vec![Pick::Row(Way::Phrase)], ..Default::default() };
        let stop = interactive(&core, &d.0, &payload(), &[Way::Phrase], &mut ui, refuse, None).unwrap_err();
        assert_eq!(stop, Stop::Declined(UNVERIFIED_LINE.to_string()));
        assert!(ui.pickers.is_empty());
        assert!(!ui.out.iter().any(|l| l.starts_with("Accepted")), "{:?}", ui.out);
        let calls = core.calls();
        assert!(calls.contains(&"withdraw".to_string()) && !calls.contains(&"published".to_string()), "{calls:?}");

        let core = phone(vec![vec![ev(2, "accepted")]]);
        let e = unattended(&core, &d.0, &payload(), |_| {}, &|| None, &|| false, refuse, &mut |_| {}, None).unwrap_err();
        assert_eq!(e.to_string(), UNVERIFIED_LINE);
        assert_eq!(crate::exit_codes::classify(&e), ExitKind::Denied);
        assert!(!core.calls().contains(&"published".to_string()));
    }

    /// E3, the check itself: the exact object, a live key of rank 2 or more
    /// held on a phone asked (or the phrase), a signature that verifies.
    #[test]
    fn the_approval_check_holds_the_phone_to_the_exact_object() {
        use crate::owner_proof::CredentialSummary;
        use tunlion_objects::{CredKind, PublicKey};
        let phrase = tunlion_owner_proof::phrase::RecoveryPhrase::parse(PHRASE).unwrap();
        let sk = phrase.signing_key();
        let key = sk.public_key();
        let cred = |kind, rank, held_on: Option<String>, live| CredentialSummary {
            kind,
            rank,
            label: "k".into(),
            key: key.clone(),
            key_hex: String::new(),
            alg: "ed25519",
            held_on,
            live,
            removed: false,
            state: "live",
        };
        let rx = [AskReceiver { device: [5; 32], name: "Pixel".into(), online: true }];
        let on_phone = Some(filament_peerloop::access_store::device_id(&[5; 32]));
        let elsewhere = Some(filament_peerloop::access_store::device_id(&[6; 32]));
        let asked = payload();
        let AskPayload::Object(o) = &asked else { unreachable!() };
        let good = Approval::Object(Signed::sign((**o).clone(), key.clone(), |m| sk.sign(m).to_vec()));
        let v = tunlion_owner_proof::OwnerVerifier { rp: tunlion_owner_proof::webauthn::RelyingParty::tunlion(), check: tunlion_owner_proof::webauthn::UserCheck::Verification };
        let check = |creds: &[CredentialSummary], a: &Approval| vet_approval(creds, &rx, &v, &asked, a);

        assert!(check(&[cred(CredKind::Passkey, 2, on_phone.clone(), true)], &good).is_ok());
        assert!(check(&[cred(CredKind::Phrase, 3, None, true)], &good).is_ok());
        assert!(check(&[cred(CredKind::Passkey, 2, elsewhere, true)], &good).is_err(), "a key on another device");
        assert!(check(&[cred(CredKind::Passkey, 2, None, true)], &good).is_err(), "a key held on no phone asked");
        assert!(check(&[cred(CredKind::Passkey, 2, on_phone.clone(), false)], &good).is_err(), "a key that does not count");
        assert!(check(&[cred(CredKind::Device, 1, on_phone.clone(), true)], &good).is_err(), "rank 1");
        assert!(check(&[], &good).is_err(), "no such key here");
        let other = Approval::Object(Signed::sign(Object::KeyRevoke { key_id: [8; 8], at: 1 }, key.clone(), |m| sk.sign(m).to_vec()));
        assert!(check(&[cred(CredKind::Passkey, 2, on_phone.clone(), true)], &other).is_err(), "another object");
        let Approval::Object(mut forged) = good.clone() else { unreachable!() };
        forged.sig[0] ^= 1;
        assert!(check(&[cred(CredKind::Passkey, 2, on_phone.clone(), true)], &Approval::Object(forged)).is_err(), "a bad signature");
        let lockdown = Approval::LockdownOff { key: PublicKey::ed25519([0; 32]), sig: vec![] };
        assert!(check(&[cred(CredKind::Passkey, 2, on_phone, true)], &lockdown).is_err(), "another kind of answer");
    }

    /// F1's half here: the run announces its own ask (id and number) on
    /// stdout before it waits, so the desktop never takes a number from a
    /// file another process could write.
    #[test]
    fn the_run_announces_its_own_ask_before_it_waits() {
        let d = dir();
        let core = phone(vec![vec![ev(3, "accepted")]]);
        let polled_before = std::cell::Cell::new(None);
        let mut announced = Vec::new();
        let polls = std::cell::Cell::new(0);
        unattended(&core, &d.0, &payload(), |_| polls.set(polls.get() + 1), &|| None, &|| false, OK_VET, &mut |s| {
            polled_before.set(Some(polls.get()));
            announced.push(started_event(s));
        }, None)
        .unwrap();
        assert_eq!(polled_before.get(), Some(0), "announced before any wait");
        assert_eq!(announced.len(), 1);
        let e = &announced[0];
        let n = core.calls()[0].trim_start_matches("start ").to_string();
        assert_eq!(e["event"], "owner_ask");
        assert_eq!(e["ask_id"].as_str().unwrap().len(), 64);
        assert_eq!(format!("{:02}", e["number"].as_u64().unwrap()), n);
        assert_eq!(e["phones"], serde_json::json!(["Pixel"]));
    }

    /// Two asks in one process, and one of them ends while the other still
    /// waits: the interrupt then withdraws the one still waiting. One slot
    /// used to hold "the" open ask, and an ask that ended cleared it whichever
    /// ask it held, so the interrupt withdrew nothing.
    #[test]
    fn an_ask_that_ends_leaves_another_open_ask_to_be_withdrawn() {
        struct Fwd(std::sync::Arc<Scripted>);
        impl AskCore for Fwd {
            fn receivers(&self, n: u64) -> Vec<AskReceiver> {
                self.0.receivers(n)
            }
            fn offered(&self, a: &AskPayload) -> bool {
                self.0.offered(a)
            }
            fn start(&self, a: AskPayload, n: u64) -> Result<AskStarted, AskError> {
                self.0.start(a, n)
            }
            fn poll(&self, id: &Hash, n: u64) -> AskEvent {
                self.0.poll(id, n)
            }
            fn withdraw(&self, id: &Hash) -> Result<(), AskError> {
                self.0.withdraw(id)
            }
            fn published(&self, id: &Hash) -> Result<(), AskError> {
                self.0.published(id)
            }
        }
        let d = dir();
        let waiting = std::sync::Arc::new(phone(vec![vec![ev(1, "waiting")]]));
        let held = start(&Fwd(waiting.clone()), &d.0, &payload()).unwrap();
        // Another ask of this process runs to its end meanwhile.
        let other = phone(vec![vec![ev(1, "accepted")]]);
        let another = AskPayload::Object(Box::new(Object::KeyRevoke { key_id: [8; 8], at: 2 }));
        unattended(&other, &d.0, &another, |_| {}, &|| None, &|| false, OK_VET, &mut |_| {}, None).unwrap();
        let w = waiting.clone();
        withdraw_open_with(&move |_| Box::new(Fwd(w.clone())) as Box<dyn AskCore>);
        assert_eq!(waiting.calls().last().map(String::as_str), Some("withdraw"), "{:?} (ask {})", waiting.calls(), hex::encode(held.ask_id));
    }

    /// An interrupt that lands while the ask is being sent waits for the
    /// send to return, then withdraws it.
    #[test]
    fn an_interrupt_during_the_send_withdraws_the_ask() {
        // `.1` is set once the sender is inside the send, so the test waits for
        // that instead of guessing how long a loaded machine takes to start it.
        struct Slow(std::sync::Arc<Scripted>, std::sync::Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>);
        impl AskCore for Slow {
            fn receivers(&self, n: u64) -> Vec<AskReceiver> {
                self.0.receivers(n)
            }
            fn offered(&self, a: &AskPayload) -> bool {
                self.0.offered(a)
            }
            fn start(&self, a: AskPayload, n: u64) -> Result<AskStarted, AskError> {
                {
                    let (entered, signal) = &*self.1;
                    *entered.lock().unwrap() = true;
                    signal.notify_all();
                }
                std::thread::sleep(Duration::from_millis(600));
                self.0.start(a, n)
            }
            fn poll(&self, id: &Hash, n: u64) -> AskEvent {
                self.0.poll(id, n)
            }
            fn withdraw(&self, id: &Hash) -> Result<(), AskError> {
                self.0.withdraw(id)
            }
            fn published(&self, id: &Hash) -> Result<(), AskError> {
                self.0.published(id)
            }
        }
        let d = dir();
        let shared = std::sync::Arc::new(phone(vec![vec![ev(1, "waiting")]]));
        let entered = std::sync::Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let (dir2, s2, e2) = (d.0.clone(), shared.clone(), entered.clone());
        let sender = std::thread::spawn(move || start(&Slow(s2, e2), &dir2, &payload()).unwrap().ask_id);
        {
            let (flag, signal) = &*entered;
            let (flag, _) = signal
                .wait_timeout_while(flag.lock().unwrap(), Duration::from_secs(10), |inside| !*inside)
                .unwrap();
            assert!(*flag, "the sender never entered the send");
        }
        let (s3, e3) = (shared.clone(), entered.clone());
        // Only this test's ask: other tests in the process (the end-to-end
        // ones) have asks of their own open meanwhile.
        let mine = d.0.clone();
        withdraw_open_where(&move |_| Box::new(Slow(s3.clone(), e3.clone())) as Box<dyn AskCore>, &move |p| p == mine);
        sender.join().unwrap();
        assert_eq!(shared.calls().last().unwrap(), "withdraw", "{:?}", shared.calls());
    }

    /// The `--json` interrupt handler's stop is recorded once (the first
    /// wins), where the pre-claim check reads it.
    #[test]
    fn an_interrupt_is_noted_for_the_claim_check() {
        let cell = std::sync::atomic::AtomicI32::new(0);
        note_stop(&cell, 143);
        note_stop(&cell, 130);
        assert_eq!(cell.load(std::sync::atomic::Ordering::SeqCst), 143);
    }

    /// A served session neither withdraws an ask (`requests deny`) nor reads
    /// its number (`requests --json`).
    #[test]
    fn a_served_session_neither_withdraws_nor_reads_the_number() {
        let d = dir();
        let core = phone(vec![vec![ev(1, "waiting")]]);
        let started = core.start(payload(), now()).unwrap();
        rows::record(&d.0, &started, &AskEvent::Waiting { offline: vec![] }, now());
        let id = hex::encode(started.ask_id);
        let e = withdraw_by_id_as(&core, &d.0, &id, true).unwrap_err();
        assert_eq!(e.to_string(), SERVED_DENY);
        assert!(!core.calls().contains(&"withdraw".to_string()));
        assert!(rows::report_for(&d.0, now(), true).is_empty());
        assert_eq!(rows::report_for(&d.0, now(), false).len(), 1);
        withdraw_by_id_as(&core, &d.0, &id, false).unwrap();
        assert_eq!(core.calls().last().unwrap(), "withdraw");
        assert_eq!(rows::report_for(&d.0, now(), false)[0].state, "withdrawn");
    }

    /// At a terminal, a withdraw from outside (`requests deny`, another
    /// device) ends the run, nothing signed and no picker; the person's own
    /// Esc is what opens the other ways.
    #[test]
    fn an_outside_withdraw_ends_a_terminal_run() {
        let d = dir();
        let core = phone(vec![vec![ev(2, "withdrawn")]]);
        let mut ui = Script2 { picks: vec![Pick::Row(Way::Chip)], ..Default::default() };
        let stop = interactive(&core, &d.0, &payload(), &[Way::Chip, Way::Phrase], &mut ui, OK_VET, None).unwrap_err();
        assert_eq!(stop, Stop::Declined("Withdrawn. Nothing was signed.".to_string()));
        assert!(ui.pickers.is_empty(), "no other way after an outside withdraw");
    }

    /// The desktop's "Use Touch ID instead" reaches a phone proof through the
    /// process's one stdin reader, the one `add` started for its question:
    /// a `next-proof` line sent while the phone is asked withdraws the ask
    /// and goes on to the next proof.
    #[test]
    fn a_next_proof_line_during_a_phone_proof_reaches_it_through_the_one_reader() {
        let d = dir();
        let core = phone(vec![vec![ev(1, "waiting")]]);
        let (heard, feed) = crate::program_stdin::tests::fed();
        feed.send(b"{\"person\":\"here\"}\n".to_vec()).unwrap();
        crate::program_stdin::tests::until("the person", || heard.person_here());
        let sleep = |_| {
            if !heard.next_proof() {
                feed.send(b"next-proof\n".to_vec()).unwrap();
                crate::program_stdin::tests::until("next-proof", || heard.next_proof());
            }
        };
        let Unattended::Next(e) = unattended(&core, &d.0, &payload(), sleep, &|| None, &|| heard.next_proof(), OK_VET, &mut |_| {}, None).unwrap() else {
            panic!("not next")
        };
        assert_eq!(e.to_string(), CHOSE_OTHER_LINE);
        assert!(core.calls().contains(&"withdraw".to_string()), "the ask is withdrawn by this run");
    }

    /// The person's own choice of the next proof (the desktop's "Use Touch ID
    /// instead", a line on stdin) withdraws the ask and goes on to the next
    /// proof; the same withdraw from outside still ends the run.
    #[test]
    fn the_persons_choice_goes_on_but_an_outside_withdraw_ends() {
        let d = dir();
        let core = phone(vec![vec![ev(1, "waiting")]]);
        let chose = std::cell::Cell::new(false);
        let Unattended::Next(e) = unattended(&core, &d.0, &payload(), |_| chose.set(true), &|| None, &|| chose.get(), OK_VET, &mut |_| {}, None).unwrap() else {
            panic!("not next")
        };
        assert_eq!(e.to_string(), CHOSE_OTHER_LINE);
        assert!(core.calls().contains(&"withdraw".to_string()), "the ask is withdrawn by this run");
        assert_eq!(rows::report_for(&d.0, now(), false)[0].state, "withdrawn");
        // Withdrawn on the wire, with no choice made: the run ends.
        let core = phone(vec![vec![ev(2, "withdrawn")]]);
        let e = unattended(&core, &d.0, &payload(), |_| {}, &|| None, &|| false, OK_VET, &mut |_| {}, None).unwrap_err();
        assert_eq!(crate::exit_codes::classify(&e), ExitKind::Denied);
    }

    /// F2: a challenge another device issued lives shorter than an ask. Past
    /// its end the run withdraws the ask and ends, nothing signed, at a
    /// terminal and without one; nothing else is offered over it.
    #[test]
    fn the_wait_ends_with_the_challenge() {
        let past = Some(std::time::Instant::now());
        let d = dir();
        let core = phone(vec![vec![ev(1, "waiting")]]);
        let e = unattended(&core, &d.0, &payload(), |_| {}, &|| None, &|| false, OK_VET, &mut |_| {}, past).unwrap_err();
        assert_eq!(e.to_string(), WINDOW_CLOSED_LINE);
        assert_eq!(core.calls().last().unwrap(), "withdraw");
        let core = phone(vec![vec![ev(1, "waiting")]]);
        let mut ui = Script2 { picks: vec![Pick::Row(Way::Chip)], ..Default::default() };
        let stop = interactive(&core, &d.0, &payload(), &[Way::Chip, Way::Phrase], &mut ui, OK_VET, past).unwrap_err();
        assert_eq!(stop, Stop::Declined(WINDOW_CLOSED_LINE.to_string()));
        assert!(ui.pickers.is_empty(), "no other way over a dead challenge");
        assert_eq!(core.calls().last().unwrap(), "withdraw");
    }

    /// While a `--json` ask waits, `requests --json` reads its number and
    /// state; once closed, the row stays a minute and goes.
    #[test]
    fn the_report_rows_follow_the_ask() {
        let d = dir();
        let core = phone(vec![vec![ev(2, "seen"), ev(3, "accepted")]]);
        let mut seen_rows = Vec::new();
        let dir_path = d.0.clone();
        unattended(&core, &d.0, &payload(), |_| seen_rows.push(rows::report(&dir_path, now())), &|| None, &|| false, OK_VET, &mut |_| {}, None).unwrap();
        let first = &seen_rows[0][0];
        assert_eq!(first.state, "waiting");
        assert_eq!(first.phones, ["Pixel"]);
        assert_eq!(first.ask_id.len(), 64);
        assert_eq!(first.line, format!("Asking Pixel. Choose {:02} on your phone. Esc for other ways.", first.number));
        assert_eq!(first.line_ui, format!("Asking Pixel. Choose {:02} on your phone.", first.number), "the desktop's words carry no key");
        assert_eq!(seen_rows[1][0].state, "seen");
        let done = rows::report(&d.0, now());
        assert_eq!(done[0].state, "accepted");
        assert!(rows::report(&d.0, now() + rows::KEEP_CLOSED_SECS + 1).is_empty());
    }

    /// An ask whose asker stopped without closing it reads as expired after
    /// its end.
    #[test]
    fn an_abandoned_ask_reads_as_expired() {
        let started = AskStarted {
            ask_id: [3; 32],
            number: 42,
            receivers: vec![AskReceiver { device: [1; 32], name: "Pixel".into(), online: true }],
            expires_at: 1000,
        };
        let stored = rows::Stored {
            row: rows::row(&started, &AskEvent::Waiting { offline: vec![] }, 0),
            receivers: vec!["Pixel".into()],
            closed_at: None,
        };
        assert_eq!(rows::report_rows(std::slice::from_ref(&stored), 999, 0)[0].state, "waiting");
        let late = &rows::report_rows(std::slice::from_ref(&stored), 1001, 0)[0];
        assert_eq!(late.state, "expired");
        assert_eq!(late.line, "Pixel didn't answer within 10 minutes. Nothing was signed.");
        assert!(rows::report_rows(&[stored], 1000 + rows::KEEP_CLOSED_SECS + 1, 0).is_empty());
    }

    /// `requests deny` takes an ask by its full 64-hex id only (v1.2); a
    /// request number or a short prefix is not an ask id.
    #[test]
    fn an_ask_id_is_64_hex_digits() {
        let id = "ab".repeat(32);
        assert_eq!(ask_id_arg(&id), Some([0xab; 32]));
        assert_eq!(ask_id_arg("7"), None);
        assert_eq!(ask_id_arg(&id[..12]), None);
        assert_eq!(ask_id_arg(&"zz".repeat(32)), None);
        assert!(<crate::Cli as clap::Parser>::try_parse_from(["tunlion", "requests", "deny", id.as_str()]).is_ok());
        assert!(<crate::Cli as clap::Parser>::try_parse_from(["tunlion", "requests", "deny", "7"]).is_ok());
    }

    /// `proofs` lists "phone" first when a phone can receive, once.
    #[test]
    fn proofs_list_the_phone_first() {
        let p = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(proofs_with_phone(p(&["owner_key_file", "passkey"]), true), p(&["phone", "owner_key_file", "passkey"]));
        assert_eq!(proofs_with_phone(p(&["owner_key_file"]), false), p(&["owner_key_file"]));
        assert_eq!(proofs_with_phone(p(&["passkey", "phone"]), true), p(&["phone", "passkey"]));
    }

    /// The pipe's line: the spec's prose, two spaces, then this very
    /// command, which parses as typed, with the opt-out dropped and nothing
    /// secret (owner proof takes no secret argument).
    #[test]
    fn the_pipe_line_is_prose_then_a_command_that_parses() {
        let args: Vec<String> = ["join-key", "create", "--group", "ci", "--reusable", "--no-interactive"].iter().map(|s| s.to_string()).collect();
        let line = no_terminal_line(&args);
        assert_eq!(
            line,
            "This needs your approval, and nobody is at this terminal to ask your phone. Run it in a terminal:  tunlion join-key create --group ci --reusable"
        );
        let cmd = line.split("  ").nth(1).unwrap();
        let argv: Vec<&str> = cmd.split(' ').collect();
        assert!(<crate::Cli as clap::Parser>::try_parse_from(&argv).is_ok(), "{cmd}");
        assert_eq!(terminal_command(&["grant".into(), "my laptop".into(), "it's".into()]), "grant 'my laptop' 'it'\\''s'");
    }

    /// The picker's rows: the phone first only when it may be asked again,
    /// the phrase always last and once.
    #[test]
    fn the_picker_rows_keep_their_order() {
        assert_eq!(picker_rows(true, &[Way::Chip, Way::Phrase]), [Way::Phone, Way::Chip, Way::Phrase]);
        assert_eq!(picker_rows(false, &[Way::Phrase, Way::Chip]), [Way::Chip, Way::Phrase]);
        assert_eq!(picker_rows(false, &[]), [Way::Phrase]);
    }

    /// The hint scan (ergonomics 7.4) over every line this flow can print:
    /// no secret, no hex leading a row, no default-yes, no decorative glyph,
    /// no em dash, no capitals beyond the acronyms, no jargon, no zone; and
    /// the printed command is prose plus a command (C4).
    #[test]
    fn the_hint_scan_passes_on_every_line() {
        let rx = [AskReceiver { device: [1; 32], name: "Pixel".into(), online: false }];
        let mut lines: Vec<String> = Vec::new();
        let events = [
            AskEvent::Waiting { offline: vec!["Pixel".into()] },
            AskEvent::Seen { phone: "Pixel".into() },
            AskEvent::Accepted { phone: "Pixel".into(), approval: phone(vec![vec![]]).sign_for_test(&payload()) },
            AskEvent::Expired,
            AskEvent::Withdrawn,
        ];
        let reasons = [
            DeclineReason::Declined,
            DeclineReason::WrongNumber,
            DeclineReason::CannotShow,
            DeclineReason::KeyNotCounting,
            DeclineReason::KeyUnusable,
        ];
        let all = events.into_iter().chain(reasons.map(|r| AskEvent::Declined { phone: "Pixel".into(), reason: r }));
        for ev in all {
            for interactive in [true, false] {
                let l = api::asker_line(&ev, &rx, 42, now() + 600, 0, interactive);
                lines.push(l.main);
                lines.extend(l.second);
            }
        }
        lines.extend([Way::Phone, Way::Chip, Way::OwnerKey, Way::Phrase].map(|w| way_label(w).to_string()));
        lines.push(CANCELLED_LINE.to_string());
        lines.push(NOT_CLAIMED_LINE.to_string());
        lines.push(no_terminal_line(&["join-key".into(), "create".into(), "--group".into(), "ci".into()]));
        let acronyms = ["PC", "ID", "USB", "VPN", "SSH", "DNS", "IP", "OS"];
        for l in &lines {
            assert!(!l.contains('\u{2014}') && !l.contains(" \u{2013} "), "em dash: {l}");
            assert!(!l.contains("[Y/n]"), "default yes: {l}");
            assert!(!l.chars().any(|c| "●◐✓✔✗✘→⚠".contains(c) || (c as u32) >= 0x1F300), "glyph: {l}");
            for w in l.split(|c: char| !c.is_ascii_alphabetic()) {
                assert!(w.len() < 3 || !w.chars().all(|c| c.is_ascii_uppercase()) || acronyms.contains(&w), "caps {w}: {l}");
            }
            let lower = l.to_lowercase();
            for j in ["capabilit", "principal", "ceiling", "ttl", "owner-equivalent", "deliberate access", "srflx", "utc", "tlk_", "sk-ant-"] {
                assert!(!lower.contains(j), "jargon or secret {j}: {l}");
            }
            let first = l.split_whitespace().next().unwrap_or("");
            assert!(!(first.len() >= 6 && first.chars().all(|c| c.is_ascii_hexdigit())), "hex leads: {l}");
            assert!(!l.contains("abandon"), "a phrase word: {l}");
        }
        // C4: prose first, then the command after two spaces.
        let pipe = lines.last().unwrap();
        let (prose, cmd) = pipe.split_once("  ").unwrap();
        assert!(prose.ends_with(':') && cmd.starts_with("tunlion "), "{pipe}");
    }

    impl Scripted {
        fn sign_for_test(&self, p: &AskPayload) -> Approval {
            self.sign(p)
        }
    }
}


/// End to end against the REAL bridge (`filament_peerloop::owner_ask`), in
/// process: two config directories, the asker's and the phone's, each with
/// the owner's store (a phone holding a P-256 chip key, declared by the
/// phrase). The asker runs this module's flow on the real core; the phone
/// takes the ask from the asker's push frame into its own book, answers
/// there, and its reply frame reaches the asker's book, as the daemons carry
/// them over a direct link.
#[cfg(test)]
mod bridge_e2e {
    use super::*;
    use filament_peerloop::access_store::PersistentAccessStore;
    use filament_peerloop::owner_ask::{book, link, PHONE_CHIP_LABEL};
    use filament_peerloop::recv::store::OverlayKey;
    use tunlion_objects::{owner_fingerprint, Alg, CredKind, Credential, Object, PublicKey, Signed};

    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    struct Two {
        asker_dir: PathBuf,
        phone_dir: PathBuf,
        asker: tunlion_objects::DeviceKey,
        phone: tunlion_objects::DeviceKey,
        chip: (ring::signature::EcdsaKeyPair, [u8; 33]),
    }

    impl Drop for Two {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.asker_dir);
            let _ = std::fs::remove_dir_all(&self.phone_dir);
        }
    }

    fn two(tag: &str) -> Two {
        let base = std::env::temp_dir().join(format!("tl-ask-e2e-{tag}-{}", std::process::id()));
        let (asker_dir, phone_dir) = (base.join("asker"), base.join("phone"));
        for d in [&asker_dir, &phone_dir] {
            let _ = std::fs::remove_dir_all(d);
            std::fs::create_dir_all(d.join("access")).unwrap();
        }
        let asker = OverlayKey::in_dir(&asker_dir).public_key_bytes().unwrap();
        let phone = OverlayKey::in_dir(&phone_dir).public_key_bytes().unwrap();
        let chip = crate::owner_proof::gen_p256();
        let phrase = tunlion_owner_proof::phrase::RecoveryPhrase::parse(PHRASE).unwrap();
        let sk = phrase.signing_key();
        let by_phrase = |o: Object| Signed::sign(o, sk.public_key(), |m| sk.sign(m).to_vec());
        let objects = [
            by_phrase(Object::Genesis {
                cred: Credential { kind: CredKind::Phrase, key: sk.public_key(), label: "paper".into(), held_on: None },
            }),
            by_phrase(Object::Mesh { window: 86_400, until: None }),
            by_phrase(Object::Enrol { device: asker, until: None, name: None }),
            by_phrase(Object::Enrol { device: phone, until: None, name: None }),
            by_phrase(Object::CredAdd {
                cred: Credential {
                    kind: CredKind::Passkey,
                    key: PublicKey { alg: Alg::P256, key: chip.1.to_vec() },
                    label: PHONE_CHIP_LABEL.into(),
                    held_on: Some(phone),
                },
            }),
        ];
        for d in [&asker_dir, &phone_dir] {
            let mut ps = PersistentAccessStore::open(d).unwrap();
            ps.set_root(owner_fingerprint(&sk.public_key())).unwrap();
            for o in &objects {
                ps.insert_signed(o).unwrap();
            }
            // Each device has heard its mesh just now and takes every
            // enrolled device, as a running daemon records.
            ps.update_local_settings(|l| l.explicit_only = Some(false)).unwrap();
            ps.record_heard(filament_peerloop::access_store::now_utc_secs()).unwrap();
        }
        Two { asker_dir, phone_dir, asker, phone, chip }
    }

    impl Two {
        /// The asker's daemon pushes; the phone's daemon takes the ask into
        /// its book. Returns the ask's id.
        fn deliver_ask(&self) -> Hash {
            let frames = link::due_frames(&self.asker_dir, &[(self.phone, "to-phone".into())]);
            let (_, frame) = frames.iter().find(|(_, f)| f["type"] == link::ASK).expect("the asker pushes its ask");
            let key = OverlayKey::in_dir(&self.phone_dir);
            let (_, outcome) = link::on_ask(
                &self.phone_dir,
                &self.phone,
                &self.asker,
                frame,
                &|m| key.sign(m).ok(),
                &|_| Some("Add a device".to_string()),
            );
            assert_eq!(outcome, "card", "the phone took the ask");
            let raw = hex::decode(frame["ask"].as_str().unwrap()).unwrap();
            Signed::decode(&raw).unwrap().hash()
        }

        /// The phone's answer, through its own book, then its reply frame to
        /// the asker.
        fn answer(&self, id: &Hash, frame: serde_json::Value, accepted: bool) {
            let now = filament_peerloop::access_store::now_utc_secs();
            assert!(book::update(&self.phone_dir, now, |b| b.answer(id, accepted, frame, now)).unwrap());
            for (_, f) in link::due_frames(&self.phone_dir, &[(self.asker, "to-asker".into())]) {
                if f["type"] == link::REPLY {
                    assert!(link::on_reply(&self.asker_dir, &self.asker, &self.phone, &f).is_some(), "the asker held the reply");
                }
            }
        }

        /// The chip key's approval of `object`: a WebAuthn assertion with
        /// presence and verification, as the phone's prompt makes.
        fn approve(&self, id: &Hash, object: &Object) -> serde_json::Value {
            let key = PublicKey { alg: Alg::P256, key: self.chip.1.to_vec() };
            let sb = crate::owner_proof::signing_bytes_for(object, &key);
            let a = crate::owner_proof::sign_webauthn_assertion(
                &self.chip.0,
                &self.chip.1,
                "tunlion.autumated.com",
                "https://tunlion.autumated.com",
                &tunlion_owner_proof::challenge(&sb),
                0x05,
                1,
            );
            let (signer, sig, _) = crate::owner_proof::verify_and_encode_assertion(&tunlion_owner_proof::OwnerVerifier::tunlion(), &sb, &a, 0).unwrap();
            link::approval_frame(id, &Approval::Object(Signed { object: object.clone(), signer, sig }))
        }

        fn decline(&self, id: &Hash) -> serde_json::Value {
            let key = OverlayKey::in_dir(&self.phone_dir);
            let d = Signed::sign(link::decline_object(id), PublicKey::ed25519(self.phone), |m| key.sign(m).unwrap().to_vec());
            link::decline_frame(id, &d, api::DeclineReason::Declined)
        }

        fn vet(&self, payload: &AskPayload) -> impl Fn(&Approval, &[AskReceiver]) -> Result<(), String> + '_ {
            let v = tunlion_owner_proof::OwnerVerifier::tunlion();
            let me = self.asker;
            let dir = self.asker_dir.clone();
            let payload = payload.clone();
            move |a: &Approval, rx: &[AskReceiver]| crate::owner_proof::phone_vet(&dir, Some(me), &v, &payload)(a, rx)
        }
    }

    fn new_device() -> Object {
        Object::Enrol { device: [77; 32], until: None, name: None }
    }

    /// The phone receives, the person accepts on it, and the asker gets the
    /// exact object, verified and claimed: it publishes into the store.
    #[test]
    fn an_accept_on_the_phone_publishes_the_object() {
        let t = two("accept");
        let core = Core(t.asker_dir.clone());
        let now = filament_peerloop::access_store::now_utc_secs();
        assert_eq!(core.receivers(now).iter().map(|r| r.device).collect::<Vec<_>>(), [t.phone], "the phone receives");
        let payload = AskPayload::Object(Box::new(new_device()));
        assert!(core.offered(&payload));
        let played = std::cell::Cell::new(false);
        let vet = t.vet(&payload);
        let got = unattended(
            &core,
            &t.asker_dir,
            &payload,
            |_| {
                if !played.replace(true) {
                    let id = t.deliver_ask();
                    t.answer(&id, t.approve(&id, &new_device()), true);
                }
            },
            &|| None,
            &|| false,
            &vet,
            &mut |_| {},
            None,
        )
        .expect("the run");
        let Unattended::Approved(Approval::Object(signed)) = got else { panic!("not approved") };
        assert_eq!(signed.object, new_device(), "the phone signed the exact object");
        let mut ps = PersistentAccessStore::open_with_verifier(&t.asker_dir, std::sync::Arc::new(tunlion_owner_proof::OwnerVerifier::tunlion())).unwrap();
        ps.insert_signed(&signed).expect("the store takes the phone's signature");
        let b = book::load(&t.asker_dir);
        assert_eq!(b.mine.len(), 1);
        assert_eq!(b.mine[0].state, book::MineState::Published, "claimed before it was published");
    }

    /// A decline on the phone is final: the run stops (exit 4), nothing is
    /// published, and the ask can no longer be claimed.
    #[test]
    fn a_decline_on_the_phone_is_final() {
        let t = two("decline");
        let core = Core(t.asker_dir.clone());
        let payload = AskPayload::Object(Box::new(new_device()));
        let played = std::cell::Cell::new(false);
        let vet = t.vet(&payload);
        let e = unattended(
            &core,
            &t.asker_dir,
            &payload,
            |_| {
                if !played.replace(true) {
                    let id = t.deliver_ask();
                    t.answer(&id, t.decline(&id), false);
                }
            },
            &|| None,
            &|| false,
            &vet,
            &mut |_| {},
            None,
        )
        .unwrap_err();
        assert_eq!(crate::exit_codes::classify(&e), ExitKind::Denied);
        assert!(e.to_string().starts_with("Declined on "), "{e}");
        let id = crate::phone_ask::ask_id_arg(&book::load(&t.asker_dir).mine[0].id).unwrap();
        assert!(core.published(&id).is_err(), "a declined ask is never claimed");
    }

    /// A withdraw closes the ask on both sides: the asker's book, and the
    /// phone's once the withdraw frame reaches it.
    #[test]
    fn a_withdraw_closes_the_ask_on_both_sides() {
        let t = two("withdraw");
        let core = Core(t.asker_dir.clone());
        let payload = AskPayload::Object(Box::new(new_device()));
        let delivered = std::cell::Cell::new(None);
        let vet = t.vet(&payload);
        let e = unattended(
            &core,
            &t.asker_dir,
            &payload,
            |_| {
                if delivered.get().is_none() {
                    delivered.set(Some(t.deliver_ask()));
                }
            },
            &|| delivered.get().map(|_| 130),
            &|| false,
            &vet,
            &mut |_| {},
            None,
        )
        .unwrap_err();
        assert_eq!(e.downcast_ref::<Stopped>(), Some(&Stopped(130)));
        let id = delivered.get().unwrap();
        assert_eq!(book::load(&t.asker_dir).mine[0].state, book::MineState::Withdrawn);
        let frames = link::due_frames(&t.asker_dir, &[(t.phone, "to-phone-w".into())]);
        let (_, w) = frames.iter().find(|(_, f)| f["type"] == link::WITHDRAW).expect("the withdraw is pushed");
        link::on_withdraw(&t.phone_dir, &t.asker, w);
        let pb = book::load(&t.phone_dir);
        assert_eq!(pb.to_me[0].state, book::ToMeState::Withdrawn, "the phone's card closed");
        assert!(core.published(&id).is_err(), "a withdrawn ask is never claimed");
    }
}
