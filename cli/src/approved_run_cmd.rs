//! `tunlion exec <account>@<device> --request < script.sh`: ask the owner to
//! approve one run of one script, wait, and run it (docs/requests-contract.md,
//! run asks).
//!
//! The ask also goes to the owner's phone by the ask-my-phone path
//! (`phone_ask`), with no person at this terminal: what the phone signs is the
//! approval itself.
//!
//! Nothing here decides anything: the ask is a signed `Request`, the approval
//! is read by `tunlion_access::requests`, and the target alone decides whether
//! it starts (`filament_peerloop::approved_run`). Running the same command
//! again waits on the same ask.

use std::io::Read;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::Result;
use filament_peerloop::access_store::{hash_id, now_utc_secs, request_rows, PersistentAccessStore, RequestRow};
use filament_peerloop::owner_words::script_digest_words;
use filament_peerloop::request_words::run_words;
use tunlion_access::requests::{Asked, RequestState, SHELL_TTL};
use tunlion_objects::{AskPayload, DeviceKey, Grant, GrantVerb, Grantee, Hash, Object, Target, MAX_RUN_SCRIPT};
use tunlion_owner_proof::OwnerVerifier;

use crate::exit_codes::{err, ExitKind};
use crate::signed_requests::short_id;
use crate::ui;

/// How often the asker looks for the answer.
const POLL: Duration = Duration::from_secs(2);

/// How long the target is given to receive the approval the asker already
/// holds (both arrive by gossip, in no order).
const TARGET_LAG: Duration = Duration::from_secs(60);

/// The script on stdin, as it will be shown and run.
fn read_script(input: impl Read) -> Result<String> {
    let mut bytes = Vec::new();
    input.take(MAX_RUN_SCRIPT as u64 + 1).read_to_end(&mut bytes)?;
    String::from_utf8(bytes).ok().filter(|s| tunlion_objects::run_script_ok(s)).ok_or_else(|| {
        err(
            ExitKind::Usage,
            format!(
                "that script cannot be asked: it must be plain ASCII text (tabs and newlines, no carriage returns), not empty, at most {} KiB, so what the owner reads is what runs",
                MAX_RUN_SCRIPT / 1024
            ),
        )
    })
}

/// The `Request` for one run: it lives as long as a shell ask, and the
/// approval ends with it. Pure.
fn run_request(me: DeviceKey, target: DeviceKey, account: &str, script: &str, now: u64) -> Object {
    Object::Request {
        grant: Grant {
            accounts: None,
            intro: None,
            from: Grantee::Device(me),
            verb: GrantVerb::Run { account: account.into(), script: script.into() },
            target: Target::Device(target),
            until: Some(now.saturating_add(SHELL_TTL as u64)),
        },
        at: now,
        note: Some("ask:run".into()),
    }
}

/// This device's own earlier ask for the same run on the same device that can
/// still be answered or used. Pure.
fn same_ask<'a>(rows: &'a [RequestRow], target: DeviceKey, asked: &Asked, now: u64, used: impl Fn(&Hash) -> bool) -> Option<&'a RequestRow> {
    rows.iter().find(|r| {
        r.mine
            && r.target == target
            && r.held.verb == *asked
            && !used(&r.hash)
            && match r.state {
                RequestState::Pending => true,
                RequestState::Accepted { until, .. } => until > now as i64,
                _ => false,
            }
    })
}

/// The asks this device has already run, so the same command asks anew.
fn used_path(h: &Hash) -> PathBuf {
    crate::settings::config_dir().join("access").join("runs-asked").join(hash_id(h))
}

fn mark_used(h: &Hash) {
    let path = used_path(h);
    if let Some(dir) = path.parent() {
        // A mark that cannot be written only means the same ask is tried
        // again, which the target refuses.
        let _ = secret_write::create_private_dir_all(dir).and_then(|()| std::fs::write(&path, b""));
    }
}

fn row_here(me: &DeviceKey, h: &Hash) -> Option<RequestState> {
    let ps = PersistentAccessStore::open_shared(&crate::settings::config_dir()).ok()?;
    request_rows(ps.store(), me, ps.local_state(), now_utc_secs()).into_iter().find(|r| r.hash == *h).map(|r| r.state)
}

/// The approval of request `id`, as the phone is asked to sign it. Pure.
fn phone_payload(id: Hash, request: &Object) -> Option<AskPayload> {
    let Object::Request { grant, .. } = request else { return None };
    Some(AskPayload::Object(Box::new(crate::signed_requests::approval(id, grant, grant.until?))))
}

/// How the phone ask ended.
enum Phone {
    /// Approved: the signed approval is recorded here and goes out.
    Approved,
    /// The owner said no there.
    Declined(anyhow::Error),
    /// Not asked, no answer, or answered elsewhere: keep waiting.
    Wait,
}

/// Ask the owner's phone to sign `payload`, when one can receive it from this
/// device. Blocks until the phone answers, its ask ends, or the request is
/// answered elsewhere.
fn ask_phone(me: DeviceKey, id: Hash, payload: AskPayload) -> Result<Phone> {
    use crate::phone_ask::{self, Approval, Unattended};
    let dir = crate::settings::config_dir();
    let core = phone_ask::core(&dir);
    if phone_ask::offer(&*core, payload.clone(), true, phone_ask::served_marked(), now_utc_secs()).is_none() {
        return Ok(Phone::Wait);
    }
    let _signals = phone_ask::SignalGuard::install();
    let vet = crate::owner_proof::phone_vet(&dir, Some(me), &OwnerVerifier::tunlion(), &payload);
    let elsewhere = || row_here(&me, &id) != Some(RequestState::Pending);
    let stopped = || phone_ask::stop_code().or_else(|| elsewhere().then_some(0));
    let mut announce = |s: &crate::owner_ask_api::AskStarted| {
        let waiting = crate::owner_ask_api::AskEvent::Waiting { offline: Vec::new() };
        let line = crate::owner_ask_api::asker_line(&waiting, &s.receivers, s.number, s.expires_at, phone_ask::utc_offset_minutes(), false);
        ui::critical(&format!("  {}", line.main));
    };
    match phone_ask::unattended(&*core, &dir, &payload, std::thread::sleep, &stopped, &|| false, &vet, &mut announce, None) {
        Ok(Unattended::Approved(Approval::Object(signed))) => {
            let mut ps = crate::owner_proof::open_initialized_store(&dir, OwnerVerifier::tunlion())?;
            ps.insert_signed(&signed).map_err(|e| err(ExitKind::Denied, format!("{e}")))?;
            let _ = tunlion_client::tell_daemon_access_changed(&dir, tunlion_client::Confirm::Wait);
            Ok(Phone::Approved)
        }
        Ok(Unattended::Approved(_)) => Ok(Phone::Wait),
        Ok(Unattended::Next(e)) => {
            ui::critical(&format!("  {e}"));
            Ok(Phone::Wait)
        }
        Err(e) if e.downcast_ref::<phone_ask::Stopped>().is_some() => Ok(Phone::Wait),
        Err(e) if crate::exit_codes::classify(&e) == ExitKind::Denied => Ok(Phone::Declined(e)),
        Err(e) => Err(e),
    }
}

/// File the ask (or find it), and wait for the owner's answer. Returns the
/// approved request.
async fn approved(peer: &str, account: &str, script: &str) -> Result<Hash> {
    let me = crate::overlay::overlay_pubkey_bytes()?;
    let mut ps = crate::owner_proof::open_initialized_store(&crate::settings::config_dir(), OwnerVerifier::tunlion())?;
    let target = crate::access_target::resolve_device(peer, ps.store())?;
    let now = now_utc_secs();
    let asked = Asked::Run { digest: tunlion_objects::run_digest(account, script), root: account == "root" };
    let rows = request_rows(ps.store(), &me, ps.local_state(), now);
    let id = match same_ask(&rows, target, &asked, now, |h| used_path(h).exists()) {
        Some(r) => r.hash,
        None => crate::owner_sign::sign_as_device(&mut ps, run_request(me, target, account, script, now)).await?.hash(),
    };
    // Only a pending ask goes to the phone.
    let payload = ps.store().get(&id).and_then(|s| phone_payload(id, &s.object));
    drop(ps);
    let on = crate::access_target::petname_of(&target).unwrap_or_else(|| peer.to_string());
    ui::critical(&format!("waiting for approval: {}", run_words(&crate::display_name(), account, &on)));
    ui::critical(&format!("  {}", script_digest_words(script)));
    ui::critical(&format!("  the owner approves it with: tunlion requests approve {}", short_id(&id)));
    if let (Some(payload), Some(RequestState::Pending)) = (payload, row_here(&me, &id)) {
        match tokio::task::spawn_blocking(move || ask_phone(me, id, payload)).await?? {
            Phone::Approved => {}
            Phone::Declined(e) => {
                // Declined there is declined: withdraw the ask, so it is
                // neither approved later nor resumed.
                let mut ps = crate::owner_proof::open_initialized_store(&crate::settings::config_dir(), OwnerVerifier::tunlion())?;
                crate::owner_sign::sign_as_device(&mut ps, Object::Answer { request: id, scope: None }).await?;
                return Err(e);
            }
            Phone::Wait => {}
        }
        if let Some(code) = crate::phone_ask::stop_code() {
            return Err(crate::exit_codes::interrupted_exit(code));
        }
    }
    loop {
        match row_here(&me, &id) {
            Some(RequestState::Accepted { .. }) => return Ok(id),
            Some(RequestState::Pending) | None => {}
            Some(other) => {
                return Err(err(ExitKind::Denied, format!("the run was not approved: the ask was {}", other.word())));
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(POLL) => {}
            _ = tokio::signal::ctrl_c() => {
                ui::critical(&format!("still waiting; the same command resumes it, `tunlion requests deny {}` withdraws it", short_id(&id)));
                return Err(crate::exit_codes::exit_with(130));
            }
        }
    }
}

/// Ask for, wait for and run the script on stdin as `account` on `peer`.
pub(crate) async fn run(server: &str, peer: &str, relay: bool) -> Result<i32> {
    let account = crate::login_target::requested()
        .ok_or_else(|| err(ExitKind::Usage, "name the account the script runs as, in front of the device: account@device"))?;
    let script = read_script(std::io::stdin().lock())?;
    let id = approved(peer, &account, &script).await?;
    let opts = crate::exec_send::ExecOpts {
        argv: Vec::new(),
        tty: false,
        cwd: None,
        env: Vec::new(),
        ask: None,
        run: Some(hash_id(&id)),
    };
    let addr = crate::device_names::DeviceAddr::new(peer);
    let started = std::time::Instant::now();
    loop {
        match crate::exec_send::exec_cmd(server, &addr, relay, opts.clone()).await {
            Ok(code) => {
                mark_used(&id);
                return Ok(code);
            }
            Err(e) => {
                let said = e.to_string();
                if said.contains("already ran") {
                    mark_used(&id);
                } else if started.elapsed() < TARGET_LAG && (said.contains("not approved yet") || said.contains("no approved run")) {
                    tokio::time::sleep(POLL).await;
                    continue;
                }
                return Err(e);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_script_asked_is_the_bytes_on_stdin_or_nothing() {
        assert_eq!(read_script("id\n".as_bytes()).unwrap(), "id\n");
        let long = "x".repeat(MAX_RUN_SCRIPT + 1);
        for bad in [&b""[..], b"a\r\n", b"a\x1b[2K", b"\xff", long.as_bytes()] {
            assert!(read_script(bad).is_err());
        }
    }

    /// The phone signs the approval of this request, for exactly what was
    /// asked, and the card and the send path both take it.
    #[test]
    fn the_phone_is_asked_to_sign_the_approval_itself() {
        let request = run_request([1; 32], [2; 32], "root", "id\n", 100);
        let Object::Request { grant, .. } = &request else { unreachable!() };
        let payload = phone_payload([9; 32], &request).unwrap();
        let AskPayload::Object(o) = &payload else { unreachable!() };
        assert_eq!(**o, Object::Answer { request: [9; 32], scope: Some(grant.clone()) });
        assert!(filament_peerloop::owner_ask::payload_offered(&payload, &[1; 32]));
        assert!(!filament_peerloop::owner_ask::payload_offered(&payload, &[3; 32]), "only the asker's own run");
    }

    #[test]
    fn the_request_is_the_run_asked_and_ends_within_the_hour() {
        let Object::Request { grant, at, note } = run_request([1; 32], [2; 32], "root", "id\n", 100) else { unreachable!() };
        assert_eq!((at, grant.until, note.as_deref()), (100, Some(100 + SHELL_TTL as u64), Some("ask:run")));
        assert_eq!(grant.verb, GrantVerb::Run { account: "root".into(), script: "id\n".into() });
        assert_eq!((grant.from, grant.target), (Grantee::Device([1; 32]), Target::Device([2; 32])));
    }
}
