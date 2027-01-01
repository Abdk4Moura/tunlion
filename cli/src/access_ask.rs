//! Asking a device's owner for shell access, from the side that was refused.
//!
//! A refused `exec` or `shell` used to queue an access request on the peer
//! silently, then print a different command (`tunlion grant ...`) than the
//! request flow the owner would see. Now nothing is asked unless the person
//! chooses to:
//!
//! - On a terminal, a refusal an approval could lift (serving off, no grant, a
//!   withdrawn grant) offers a short menu: ask for 1 hour, ask with no end, or
//!   a custom window. Choosing sends the ask (the retried open carries `ask`),
//!   then waits on one line for the owner's answer and connects once approved.
//! - `--request [--for <window>]` asks without the menu (scripts).
//! - Otherwise (a pipe, `--no-interactive`) it fails at once, exit 4, with the
//!   exact command that would ask.
//!
//! The owner's side is unchanged in kind: the request lands in `tunlion
//! requests`, nothing is granted until they approve, and an approval is
//! bounded unless they confirm "no end" themselves.

use std::future::Future;
use std::sync::Mutex;
use std::time::Duration;

use anyhow::Result;
use filament_peerloop::consent::{Ask, AskState};

use crate::ask_window::{FORMS, end_text, parse_window, short};
use crate::exit_codes::{ExitKind, err};
use crate::refusal::Code;
use crate::ui;

/// How long the asker waits for an answer before giving up (the request
/// itself stays pending on the peer for its own TTL).
const WAIT: Duration = Duration::from_secs(120);
/// How often the waiting asker retries.
const POLL: Duration = Duration::from_secs(3);

fn wait_window() -> Duration {
    std::env::var("TUNLION_ASK_WAIT_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|s| *s > 0)
        .map(Duration::from_secs)
        .unwrap_or(WAIT)
}

static PTY_ASK: Mutex<Option<Ask>> = Mutex::new(None);

/// The ask the next PTY open carries, if the person chose to ask.
pub(crate) fn pty_ask() -> Option<Ask> {
    PTY_ASK.lock().ok().and_then(|g| *g)
}

fn set_pty_ask(ask: Option<Ask>) {
    if let Ok(mut g) = PTY_ASK.lock() {
        *g = ask;
    }
}

/// A shell-class refusal an approval could lift, kept typed so the command
/// can offer to ask instead of only printing it.
#[derive(Debug)]
pub(crate) struct Refused {
    pub peer: String,
    /// The name the peer files this device under (for the grant line).
    pub me: String,
    /// `'peer' refused exec: <reason>`.
    pub head: String,
    /// The request the peer reports for this device, if any.
    pub request: Option<AskState>,
    /// The full explanation as before (head plus remedy).
    pub text: String,
    /// The access it wanted ended (at its own end or by its owner): `text`
    /// says so in the one ended sentence, and no "no shell access" block is
    /// added, which is for access there never was.
    pub ended: bool,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

impl std::error::Error for Refused {}

/// Is this refusal reason one an approval could lift? Pure.
pub(crate) fn is_askable(refused: &filament_peerloop::refusal::Refused) -> bool {
    refused.code.is_some_and(filament_peerloop::refusal::askable)
}

fn build(verb: &str, peer: &crate::device_names::DeviceAddr, reason: &str, code: Option<Code>, as_name: Option<String>, rule: Option<String>) -> anyhow::Error {
    // An access refusal names the rule that refused it, or none (`error.rule`).
    if matches!(code, Some(Code::NotGranted | Code::Revoked | Code::OwnerShell)) {
        crate::exit_codes::note_refusal_rule(rule);
    }
    let request = filament_peerloop::refusal::request_from_reason(reason);
    let reason = filament_peerloop::refusal::strip_request_suffix(reason).to_string();
    let text = crate::refusal::explain(verb, &peer, &reason, code, as_name.as_deref());
    match code {
        Some(c) if filament_peerloop::refusal::askable(c) => {
            let head = text.lines().next().unwrap_or_default().to_string();
            let me = as_name
                .or_else(|| crate::refusal::name_from_reason(&reason))
                .unwrap_or_else(crate::device_names::this_device_name);
            let ended = filament_peerloop::refusal::grant_ended_from_reason(&reason).is_some();
            Refused { peer: peer.address_form().to_string(), me, head, request, text, ended }.into()
        }
        _ => anyhow::anyhow!(text),
    }
}

/// The error for a refusal frame: [`Refused`] when an approval could lift it,
/// else the plain explanation, exactly as before.
pub(crate) fn refused_from_frame(verb: &str, peer: &crate::device_names::DeviceAddr, v: &serde_json::Value, reason_key: &str) -> anyhow::Error {
    let (code, as_name) = crate::refusal::from_frame(v, reason_key);
    let reason = v[reason_key].as_str().unwrap_or("closed").to_string();
    let reason = match filament_peerloop::refusal::request_from_frame(v) {
        // The frame field and the reason suffix say the same thing; keep one.
        Some(a) if filament_peerloop::refusal::request_from_reason(&reason).is_none() => {
            format!("{reason}{}", filament_peerloop::refusal::request_suffix(&a))
        }
        _ => reason,
    };
    build(verb, peer, &reason, code, as_name, v["rule"].as_str().map(str::to_string))
}

/// The error for a refusal the peer sent as a typed [`Refused`] (a warm PTY, a
/// close frame): its code and name are the frame's.
pub(crate) fn refused_from(verb: &str, peer: &crate::device_names::DeviceAddr, refused: &filament_peerloop::refusal::Refused) -> anyhow::Error {
    build(verb, peer, &refused.reason, refused.code, refused.as_name.clone(), refused.rule.clone())
}

/// What the refused command was, to print the command that asks.
pub(crate) struct AskCtx {
    pub peer: String,
    /// `exec` or `shell`.
    pub verb: &'static str,
    /// `--request` (with its `--for`): ask without the menu.
    pub request: Option<Ask>,
    /// A person is at a terminal to answer the menu.
    pub interactive: bool,
}

/// The command that asks `peer`'s owner for shell access, which `exec` rides
/// too: `tunlion shell <peer> --request`, with the name filled in, so it runs
/// as printed. The refused command is never repeated: a refusal written to
/// stderr must not contain the command's own words, or a script that reads
/// both streams for the command's output (`exec box -- echo DONE 2>&1 | grep
/// DONE`) sees them in the refusal and takes the command for having run (the
/// fleet gates did exactly that). It used to end in `-- <command>`, a
/// placeholder a shell cannot even parse. Pure.
pub(crate) fn ask_cmd(peer: &crate::device_names::DeviceAddr) -> String {
    format!("tunlion shell {} --request", crate::refusal::word(&peer.shown()))
}

/// The refusal text when nothing was asked: how to ask, and (because the
/// owner may be the same person) the direct grant, where one can count: for
/// a device of the same mesh. `verb` is the refused command.
pub(crate) fn not_asked_text(r: &Refused, verb: &str) -> String {
    if let Some(a) = r.request.as_ref().filter(|a| a.status == "pending") {
        return format!("{}\n  {}", r.head, queued_text(&crate::device_names::DeviceAddr::new(r.peer.as_str()), a.id));
    }
    if r.ended {
        return r.text.clone();
    }
    let f = crate::refusal::peer_facts(&r.peer);
    let grant = if f.in_mesh {
        format!("\n  Or its owner can grant it {}", crate::refusal::owner_grant_shell_text(&crate::device_names::DeviceAddr::new(r.peer.as_str()), &r.me, &f))
    } else {
        format!("\n  Or its owner runs on '{}': {}", r.peer, crate::refusal::grant_there_cmd(&r.me))
    };
    // A script's `exec` is asked for by the same exec with --request: that
    // one runs the command once approved. `shell --request` opens a terminal.
    let ask = if verb == "exec" {
        format!("run the same exec again with --request after the device name, or:\n    {}", ask_cmd(&crate::device_names::DeviceAddr::new(r.peer.as_str())))
    } else {
        format!("run:\n    {}", ask_cmd(&crate::device_names::DeviceAddr::new(r.peer.as_str())))
    };
    format!("{}\n  No shell access on '{peer}'. To ask its owner for it, {ask}{grant}", r.head, peer = crate::device_names::shown(&r.peer))
}

/// What the owner runs to answer request `id`. Pure.
pub(crate) fn queued_text(peer: &crate::device_names::DeviceAddr, id: u64) -> String {
    format!(
        "Request {id} is waiting on '{peer}'. On '{peer}':  tunlion requests approve {id}   (or run `tunlion requests`)",
        peer = peer.shown()
    )
}

/// The one waiting line. Pure.
pub(crate) fn waiting_line(peer: &crate::device_names::DeviceAddr, ask: Ask) -> String {
    format!("Asked {peer} for shell ({}) \u{b7} waiting\u{2026} ctrl-c to stop", short(ask), peer = peer.shown())
}

/// How a wait ended, as told to the person. Pure.
pub(crate) fn decided_text(peer: &crate::device_names::DeviceAddr, id: u64, status: &str) -> Option<String> {
    match status {
        "denied" => Some(format!("'{peer}' denied request {id}; nothing was granted.", peer = peer.shown())),
        // "approved" and "granted" (settled by a grant) mean the open is about
        // to work: keep retrying.
        "expired" => Some(format!("request {id} expired on '{peer}' before anyone answered it.", peer = peer.shown())),
        "withdrawn" => Some(format!(
            "request {id} was withdrawn on '{peer}': this device can no longer be let in there by an approval.",
            peer = peer.shown()
        )),
        _ => None,
    }
}

/// The menu: 1 hour, no end, custom. Letters h, n, c choose at once.
pub(crate) const MENU: [(&str, char); 3] = [("1 hour", 'h'), ("No end", 'n'), ("Custom\u{2026}", 'c')];

fn choose(peer: &crate::device_names::DeviceAddr) -> Result<Option<Ask>> {
    let labels: Vec<String> = MENU.iter().map(|(l, _)| l.to_string()).collect();
    let keys: Vec<char> = MENU.iter().map(|(_, k)| *k).collect();
    loop {
        // The question is the picker's own header: drawn, erased and kept off
        // a raw terminal by the one menu component.
        let title = format!("No shell on {peer}. Ask for:", peer = peer.shown());
        let picked = crate::codeentry::pick_opts(
            &title,
            &labels,
            crate::codeentry::PickOpts {
                collapse: Some(crate::codeentry::Collapse::Erase),
                item_keys: &keys,
                ..Default::default()
            },
        )?;
        match picked {
            crate::codeentry::Picked::Item(0) => return Ok(Some(Ask::For(3600))),
            crate::codeentry::Picked::Item(1) => return Ok(Some(Ask::NoEnd)),
            crate::codeentry::Picked::Item(_) => {
                if let Some(ask) = custom()? {
                    return Ok(Some(ask));
                }
                // esc: back to the menu.
            }
            _ => return Ok(None),
        }
    }
}

/// The custom line's preview for `input` at `now`: the exact end, or the
/// valid forms. Pure.
pub(crate) fn custom_preview(input: &str, now: u64) -> (Option<Ask>, String) {
    if input.trim().is_empty() {
        return (None, format!("e.g. {FORMS}"));
    }
    match parse_window(input, now, true) {
        Ok(Ask::NoEnd) => (Some(Ask::NoEnd), "\u{2192} no end (until they revoke it)".to_string()),
        Ok(Ask::For(s)) => (Some(Ask::For(s)), format!("\u{2192} until {}", end_text(now.saturating_add(s)))),
        Err(_) => (None, format!("use {FORMS}")),
    }
}

fn custom() -> Result<Option<Ask>> {
    use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
    let _guard = crate::codeentry::RawGuard::enable_inline()?;
    let mut input = String::new();
    let outcome = loop {
        let (_, preview) = custom_preview(&input, crate::capability::now_secs());
        crate::codeentry::write_frame(&format!(
            "\r\x1b[2K  > {input}  {}  {}",
            ui::paint(ui::Tone::Dim, &preview),
            ui::paint(ui::Tone::Dim, "(enter to ask, esc back)")
        ));
        let Event::Key(k) = crate::keys::read()? else { continue };
        if k.kind == KeyEventKind::Release {
            continue;
        }
        match k.code {
            KeyCode::Esc => break None,
            KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => break None,
            KeyCode::Enter => {
                // A form it does not understand keeps the prompt open, with
                // the valid forms shown in the preview.
                if let (Some(ask), _) = custom_preview(&input, crate::capability::now_secs()) {
                    break Some(ask);
                }
            }
            KeyCode::Backspace => {
                input.pop();
            }
            KeyCode::Char(c) if input.chars().count() < 40 => input.push(c),
            _ => {}
        }
    };
    crate::codeentry::write_frame("\r\x1b[2K");
    Ok(outcome)
}

enum Step<T> {
    Done(Result<T>),
    Refused(Box<Refused>),
}

fn step<T>(r: Result<T>) -> Step<T> {
    match r {
        Err(e) => match e.downcast::<Refused>() {
            Ok(r) => Step::Refused(Box::new(r)),
            Err(e) => Step::Done(Err(e)),
        },
        ok => Step::Done(ok),
    }
}

/// Run `attempt` (one open; `Some(ask)` carries an ask) with the ask flow
/// around it. Returns the attempt's own result once it opens.
pub(crate) async fn with_ask<T, F, Fut>(ctx: &AskCtx, mut attempt: F) -> Result<T>
where
    F: FnMut(Option<Ask>) -> Fut,
    Fut: Future<Output = Result<T>>,
{
    let run = |ask: Option<Ask>, attempt: &mut F| {
        if ctx.verb == "shell" {
            set_pty_ask(ask);
        }
        attempt(ask)
    };
    // The retries after asking run hushed: their connect lines ("waiting for
    // known device") would bury the one waiting line.
    let quiet = |fut: Fut| async move {
        let level = ui::hush();
        let r = fut.await;
        ui::restore_verbosity(level);
        r
    };
    let refused = match step(run(ctx.request, &mut attempt).await) {
        Step::Done(r) => return r,
        Step::Refused(r) => r,
    };
    let (ask, refused) = match ctx.request {
        Some(ask) => (ask, refused),
        None => {
            if !ctx.interactive {
                return Err(err(ExitKind::Denied, not_asked_text(&refused, ctx.verb)));
            }
            crate::render::line(&refused.head);
            let Some(ask) = choose(&crate::device_names::DeviceAddr::new(ctx.peer.as_str()))? else {
                return Err(err(ExitKind::Denied, "Cancelled; nothing was asked."));
            };
            match step(quiet(run(Some(ask), &mut attempt)).await) {
                Step::Done(r) => return r,
                Step::Refused(r) => (ask, r),
            }
        }
    };
    let Some(id) = refused.request.as_ref().filter(|a| a.status == "pending").map(|a| a.id) else {
        // The peer did not record it: an older build, or the device is barred.
        let peer = &refused.peer;
        let f = crate::refusal::peer_facts(peer);
        let then = if f.in_mesh {
            format!("Its owner can grant it: {}", crate::refusal::owner_grant_shell_text(&crate::device_names::DeviceAddr::new(peer.as_str()), &refused.me, &f))
        } else {
            format!("Its owner can run on '{peer}': {}", crate::refusal::grant_there_cmd(&refused.me), peer = crate::device_names::shown(&peer))
        };
        return Err(err(
            ExitKind::Denied,
            format!("{}\n  '{peer}' did not record an access request (it may run an older tunlion). {then}", refused.head, peer = crate::device_names::shown(&peer)),
        ));
    };
    // The address stays the device's key name; the sentences say its name.
    let addr = crate::device_names::DeviceAddr::new(ctx.peer.as_str());
    crate::render::indented_line(&queued_text(&addr, id));
    let deadline = tokio::time::Instant::now() + wait_window();
    let live = ui::caps().live;
    if !live {
        crate::render::indented_line(&waiting_line(&addr, ask));
    }
    loop {
        if live {
            ui::status(&format!("  {}", waiting_line(&addr, ask)));
        }
        if tokio::time::Instant::now() >= deadline {
            ui::clear_status();
            return Err(err(
                ExitKind::Denied,
                format!(
                    "'{peer}' has not answered request {id} in {}s. It stays waiting there for up to an hour; run this again once it is approved.",
                    wait_window().as_secs(),
                    peer = addr.shown()),
            ));
        }
        tokio::select! {
            _ = tokio::time::sleep(POLL) => {}
            _ = tokio::signal::ctrl_c() => {
                ui::clear_status();
                crate::render::access_stopped_waiting(id, &addr);
                return Err(crate::exit_codes::exit_with(crate::exit_codes::INTERRUPTED));
            }
        }
        ui::clear_status();
        match step(quiet(run(None, &mut attempt)).await) {
            Step::Done(r) => return r,
            Step::Refused(r) => {
                if let Some(a) = r.request.as_ref().filter(|a| a.id == id) {
                    if let Some(text) = decided_text(&addr, id, &a.status) {
                        return Err(err(ExitKind::Denied, text));
                    }
                }
                // Still pending (or approved and landing): keep waiting.
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_menu_is_three_lettered_choices() {
        let keys: Vec<char> = MENU.iter().map(|(_, k)| *k).collect();
        assert_eq!(keys, ['h', 'n', 'c']);
        assert_eq!(crate::codeentry::row_for_key(&keys, 'N'), Some(1));
        assert_eq!(crate::codeentry::row_for_key(&keys, 'x'), None);
        assert_eq!(crate::codeentry::keyed_label("1 hour", 'h', 7), "1 hour   h");
    }

    #[test]
    fn the_custom_line_echoes_the_exact_end_or_the_forms() {
        let now = 1_796_032_800; // Mon 30 Nov 10:00 UTC
        assert_eq!(custom_preview("3d", now), (Some(Ask::For(3 * 86400)), "\u{2192} until Thu 3 Dec 10:00 UTC".to_string()));
        assert_eq!(custom_preview("never", now).0, Some(Ask::NoEnd));
        let (a, p) = custom_preview("3x", now);
        assert!(a.is_none() && p.contains(FORMS), "{p}");
        assert!(custom_preview("", now).1.contains(FORMS));
    }

    #[test]
    fn messages_name_the_request_and_the_command_that_answers_it() {
        let q = queued_text(&crate::device_names::DeviceAddr::new("work-macbook-pro"), 3);
        assert!(q.contains("tunlion requests approve 3") && q.contains("tunlion requests"), "{q}");
        assert!(!q.contains("tunlion grant"), "{q}");
        assert_eq!(waiting_line(&crate::device_names::DeviceAddr::new("mac"), Ask::For(3600)), "Asked mac for shell (1h) \u{b7} waiting\u{2026} ctrl-c to stop");
        assert!(decided_text(&crate::device_names::DeviceAddr::new("mac"), 3, "denied").unwrap().contains("denied request 3"));
        assert!(decided_text(&crate::device_names::DeviceAddr::new("mac"), 3, "pending").is_none());
        assert!(decided_text(&crate::device_names::DeviceAddr::new("mac"), 3, "approved").is_none());
    }

    #[test]
    fn a_refusal_with_nothing_asked_prints_the_command_that_asks() {
        let _cfg = crate::tests::scratch_config_dir("a_refusal_with_nothing_asked_prints_the_");
        let e = refused_from("exec", &crate::device_names::DeviceAddr::new("mac"), &filament_peerloop::refusal::Refused::coded(filament_peerloop::refusal::SHELL_OFF_REASON, Code::ShellOff));
        let r = e.downcast::<Refused>().expect("serving off is askable");
        let t = not_asked_text(&r, "exec");
        assert!(t.contains("tunlion shell mac --request") && t.contains("same exec again with --request"), "{t}");
        assert!(!t.contains('<'), "nothing to fill in: {t}");
        // The refused command's own words never appear: a script reading both
        // streams for its output must not find them in the refusal.
        assert!(!t.contains("EXEC-MARK") && !t.contains("echo"), "{t}");
        // A queued one names the request instead.
        let reason = format!(
            "{}{}",
            filament_peerloop::refusal::SHELL_OFF_REASON,
            filament_peerloop::refusal::request_suffix(&AskState { id: 7, status: "pending".into() })
        );
        let r = refused_from("exec", &crate::device_names::DeviceAddr::new("mac"), &filament_peerloop::refusal::Refused::coded(reason, Code::ShellOff)).downcast::<Refused>().unwrap();
        assert_eq!(r.request.as_ref().map(|a| a.id), Some(7));
        let t = not_asked_text(&r, "shell");
        assert!(t.contains("tunlion requests approve 7") && !t.contains("--request"), "{t}");
        assert!(!r.head.contains("[request"), "the suffix is not shown: {}", r.head);
        // A ceiling cannot be approved away: a plain error, as before.
        let e = refused_from("exec", &crate::device_names::DeviceAddr::new("mac"), &filament_peerloop::refusal::Refused::coded(filament_peerloop::refusal::CEILING_REASON, Code::Ceiling));
        assert!(e.downcast_ref::<Refused>().is_none());
        assert_eq!(ask_cmd(&crate::device_names::DeviceAddr::new("mac")), "tunlion shell mac --request");
        assert_eq!(ask_cmd(&crate::device_names::DeviceAddr::new("my mac")), "tunlion shell 'my mac' --request");
    }

    /// Access its owner ended reads as ended, in the one sentence, and the
    /// askable refusal adds no "no shell access" block for access there never
    /// was (agent demo 2027-01-01, after End now). A refusal for access there
    /// never was names this device by the refusal's `as` (the owner's name
    /// for it), never this host's name.
    #[test]
    fn an_ended_grant_reads_as_ended_and_the_grant_names_the_owners_name() {
        let _cfg = crate::tests::scratch_config_dir("an_ended_grant_reads_as_ended_and_the_gr");
        let peer = crate::device_names::DeviceAddr::new("build-box");
        let mut w = filament_peerloop::refusal::Refused::coded(filament_peerloop::refusal::owner_grant_revoked_reason("shell"), Code::NotGranted);
        w.as_name = Some("agent".into());
        let r = refused_from("exec", &peer, &w).downcast::<Refused>().expect("an ended grant is askable again");
        let t = not_asked_text(&r, "exec");
        assert_eq!(t.lines().next().unwrap(), "'build-box' refused exec: your shell access on 'build-box' was ended by its owner");
        assert_eq!(t.lines().count(), 2, "{t}");
        assert!(!t.contains("No shell access") && !t.contains("not granted"), "{t}");
        assert_eq!(r.me, "agent");
        let f = crate::refusal::PeerFacts { in_mesh: true, key_groups: None };
        let grant = crate::refusal::owner_grant_shell_text(&peer, &r.me, &f);
        assert!(grant.ends_with("tunlion grant agent shell --on build-box"), "{grant}");
    }
}
