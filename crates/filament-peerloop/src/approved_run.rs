//! May an approved run start now? The one decision, on the device that would
//! run it (`proofs/access_model.py`, RUN-*).
//!
//! An open names the request and nothing else. The script and the account are
//! read from this device's own copy of the signed request, never from what the
//! asker sends. Whether an owner approved it is the request's state
//! (`tunlion_access::requests`); what this module adds are the facts only the
//! target has: the account's uid, what the machine lends, the asker's standing
//! here, and whether it ran already.

use std::io::Write;
use std::path::{Path, PathBuf};

use tunlion_access::requests::{run_rank, Asked, RequestState};
use tunlion_access::{Reason, Verb};
use tunlion_objects::{DeviceKey, GrantVerb, Hash, Object, Store};

use crate::access_gate::{decide_in, use_ask};
use crate::access_store::{device_id, effective_now, hash_id, now_utc_secs, request_rows, LocalState};
use crate::login_account::{self, Lend, Login, Refused};

/// One run that may start: the account it opens as and the script it runs.
#[derive(Clone, Debug)]
pub struct Approved {
    pub request: Hash,
    pub login: Login,
    pub script: String,
}

/// Whether the asker's standing here still allows its approved run, at
/// admission and at every recheck of the running session: the approval stands
/// in for a missing shell grant and for nothing else (RUN-LOCK, RUN-FREEZE,
/// RUN-NEVER). Pure over the shell decision's reason.
pub fn standing_allows(reason: Reason) -> bool {
    matches!(reason, Reason::Grant | Reason::Exception | Reason::NoGrant | Reason::OwnerShell)
}

/// What this machine says about the run.
pub struct Machine<'a> {
    /// This device's name, for the refusal.
    pub name: &'a str,
    pub lend: Lend<'a>,
    /// An account's uid; `None` when there is no such account.
    pub uid_of: &'a dyn Fn(&str) -> Option<u32>,
}

/// Whether `peer`, the device the link proved, may run `request` here now.
/// `Err` is the sentence it is refused with. Pure; [`claim`] makes it once.
pub fn admit(
    store: &Store,
    local: &LocalState,
    me: &DeviceKey,
    peer: &DeviceKey,
    request: &Hash,
    machine: &Machine,
    clock_now: u64,
) -> Result<Approved, String> {
    let none = || "no approved run by that id for this device".to_string();
    let row = request_rows(store, me, local, clock_now).into_iter().find(|r| r.hash == *request).ok_or_else(none)?;
    // RUN-DEVICE, RUN-ASKER.
    if row.target != *me || row.asker != *peer || !matches!(row.held.verb, Asked::Run { .. }) {
        return Err(none());
    }
    // RUN-OWNER, RUN-PRECEDENCE: an owner's approval, not withdrawn or declined.
    let until = match row.state {
        RequestState::Accepted { until, .. } => until,
        RequestState::Pending => return Err("this run is not approved yet".into()),
        other => return Err(format!("this run was {}", other.word())),
    };
    // RUN-EXPIRY. No clock slack: an approval ends when it says.
    let now = effective_now(clock_now, store, Some(me), local);
    if now >= until.max(0) as u64 {
        return Err("the approval for this run has ended".into());
    }
    let standing = decide_in(store, local, me, peer, &use_ask(Verb::Shell), clock_now);
    if !standing_allows(standing.reason) {
        return Err(standing.text("a run"));
    }
    let Some((account, script)) = &row.run else { return Err(none()) };
    // RUN-LENT.
    let lent = login_account::lent(&machine.lend);
    if !lent.iter().any(|a| a == account) {
        let refused = Refused::NotLent { account: account.clone(), lent };
        return Err(login_account::refusal_text(&refused, machine.name));
    }
    // RUN-RANK, by uid: another name for root is root.
    let uid = (machine.uid_of)(account).ok_or_else(|| format!("{} has no account {account}", machine.name))?;
    if row.approver_rank < run_rank(uid == 0) {
        return Err(format!("{account} is root here: approving it needs a passkey, Touch ID or the recovery phrase"));
    }
    let switch = machine.lend.daemon_is_root && account != machine.lend.daemon;
    Ok(Approved { request: *request, login: Login { account: account.clone(), switch }, script: script.clone() })
}

/// Where this device records the runs it started.
fn record_path(config_dir: &Path, request: &Hash) -> PathBuf {
    config_dir.join("access").join("runs").join(hash_id(request))
}

/// The record of one started run. Dropping it writes how the run ended.
#[derive(Debug)]
pub struct Record {
    path: PathBuf,
    /// The exit status; `None` when the session ended with none.
    pub status: Option<i32>,
}

impl Drop for Record {
    fn drop(&mut self) {
        let (path, status, at) = (std::mem::take(&mut self.path), self.status, now_utc_secs());
        match tokio::runtime::Handle::try_current() {
            Ok(rt) => drop(rt.spawn_blocking(move || write_end_blocking(&path, status, at))),
            Err(_) => write_end_blocking(&path, status, at),
        }
    }
}

fn write_end_blocking(path: &Path, status: Option<i32>, at: u64) {
    let line = serde_json::json!({ "ended": at, "status": status });
    // The run has happened either way; the record of its start stands.
    let _ = std::fs::OpenOptions::new()
        .append(true)
        .open(path)
        .and_then(|mut f| writeln!(f, "{line}").and_then(|()| f.sync_all()));
}

/// Take the one run an approval gives (RUN-ONCE), before anything is spawned:
/// the record is created exclusively and is on disk before this returns, so a
/// second open, a second process or a restart finds it. A failure to record
/// refuses the run.
pub fn claim_blocking(config_dir: &Path, run: &Approved, asker: &DeviceKey, now: u64) -> Result<Record, String> {
    let path = record_path(config_dir, &run.request);
    let dir = path.parent().ok_or("no directory for the run record")?;
    let failed = |e: std::io::Error| format!("the run could not be recorded, so it was not started: {e}");
    secret_write::create_private_dir_all(dir).map_err(failed)?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&path).map_err(|e| match e.kind() {
        std::io::ErrorKind::AlreadyExists => "this approved run already ran".to_string(),
        _ => failed(e),
    })?;
    let line = serde_json::json!({
        "started": now,
        "asker": device_id(asker),
        "account": run.login.account,
        "script_sha256": hex::encode(tunlion_objects::script_sha256(&run.script)),
    });
    writeln!(file, "{line}").and_then(|()| file.sync_all()).map_err(failed)?;
    #[cfg(unix)]
    std::fs::File::open(dir).and_then(|d| d.sync_all()).map_err(failed)?;
    Ok(Record { path, status: None })
}

/// The run in this device's signed history, under the asker's key.
pub fn history_line(run: &Approved) -> String {
    let digest = hex::encode(tunlion_objects::script_sha256(&run.script));
    format!("run {} as {}", &digest[..12], run.login.account)
}

#[cfg(test)]
#[path = "approved_run_tests.rs"]
mod tests;
