//! Inbound `sync-open` admission.
//!
//! This is the peer-loop half of `cli::sync_cmd::handle_sync_open`: destination
//! confinement, the transfer capability gate, and the shared-mux registration
//! order. The CLI keeps parking, the consent request and user-facing log lines;
//! this module also owns the admitted stream's record protocol and file-write
//! state machine through the `serving` submodule (present only when the
//! `mount-server` feature is on).
//!
//! Ordering is the security contract, preserved from the CLI handler:
//! transport, checked L2 sid, path bounds, authorization, capacity, collision,
//! ack. Bounds run before the gate so an out-of-root request never becomes a
//! capability question (and never raises a consent request), while the gate
//! always sees the real scope (`scoped_in_bounds = true`, the transfer
//! scoped-default rule). The caller owns the shared [`MuxMap`]; a private mux
//! would split the SID namespace and the close/ack/data path.
//!
//! The library reads no settings file, environment, device store or clock. The
//! caller resolves the drop directory once per open and passes it in, and the
//! host supplies the cap store, the mode, the clock and the effective gate.

use crate::conn::{dropped_no_transport, Conn};
use crate::l2::{self, Mux, MuxMap, PipeItem};
use filament_transfer::path_bounds::resolve_root;
use filament_transport::net::Transport;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::mpsc;

/// File chunk size used by the sync manifest and receiver.
pub const SYNC_CHUNK: u64 = 256 * 1024;

/// A manifest entry, shared by the sender and receiver protocol.
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq)]
pub struct Entry {
    pub p: String,
    pub size: u64,
    pub mtime: u64,
    pub full: String,
    pub chunks: Vec<String>,
}

/// One file the receiver needs from a manifest.
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq)]
pub struct Need {
    pub p: String,
    pub new: bool,
    pub chunks: Vec<u32>,
}

/// The receiver's chunk plan for one manifest.
#[derive(serde::Serialize, serde::Deserialize, Default, Debug, PartialEq)]
pub struct Plan {
    pub need: Vec<Need>,
    pub same: Vec<String>,
    pub extra: Vec<String>,
}

/// The receiver's maximum record payload. It bounds a serialized manifest as
/// well as every individual control/data record, preserving the CLI limit.
pub const MAX_SYNC_RECORD_BYTES: usize = 64 << 20;

fn hex(d: &[u8]) -> String {
    d.iter().map(|b| format!("{b:02x}")).collect()
}

/// Whole-file digest and per-chunk digests in one pass.
pub fn hash_file(path: &Path) -> std::io::Result<(String, Vec<String>)> {
    use sha2::Digest;
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut whole = sha2::Sha256::new();
    let mut chunks = Vec::new();
    let mut buf = vec![0u8; SYNC_CHUNK as usize];
    loop {
        let mut n = 0;
        while n < buf.len() {
            let k = f.read(&mut buf[n..])?;
            if k == 0 { break; }
            n += k;
        }
        if n == 0 { break; }
        whole.update(&buf[..n]);
        chunks.push(hex(&sha2::Sha256::digest(&buf[..n])));
        if n < buf.len() { break; }
    }
    Ok((hex(&whole.finalize()), chunks))
}

/// Walk `root` without following symlinks. Returns a sorted manifest and
/// skipped entries, shared by sender and receiver.
pub fn walk_manifest(root: &Path) -> anyhow::Result<(Vec<Entry>, Vec<(String, String)>)> {
    let mut out = Vec::new();
    let mut skipped = Vec::new();
    let mut stack = vec![PathBuf::new()];
    while let Some(rel) = stack.pop() {
        for e in std::fs::read_dir(root.join(&rel))? {
            let e = e?;
            let r = rel.join(e.file_name());
            let rs = r.components().map(|c| c.as_os_str().to_string_lossy()).collect::<Vec<_>>().join("/");
            let md = e.metadata()?;
            if md.file_type().is_symlink() {
                skipped.push((rs, "symlink".into()));
            } else if md.is_dir() {
                stack.push(r);
            } else if !md.is_file() {
                skipped.push((rs, "not a regular file".into()));
            } else if filament_transfer::path_bounds::safe_relpath(&rs).is_none()
                || !filament_transfer::path_bounds::path_within(root, &root.join(&r))
            {
                skipped.push((rs, "path escapes the directory".into()));
            } else {
                let (full, chunks) = hash_file(&e.path())?;
                let mtime = md.modified().ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs()).unwrap_or(0);
                out.push(Entry { p: rs, size: md.len(), mtime, full, chunks });
            }
        }
    }
    out.sort_by(|a, b| a.p.cmp(&b.p));
    skipped.sort();
    Ok((out, skipped))
}

/// Compute what `remote` lacks relative to `local`.
pub fn diff(local: &[Entry], remote: &[Entry]) -> Plan {
    let have: BTreeMap<&str, &Entry> = remote.iter().map(|e| (e.p.as_str(), e)).collect();
    let mut plan = Plan::default();
    for l in local {
        match have.get(l.p.as_str()) {
            Some(r) if r.full == l.full && r.size == l.size => plan.same.push(l.p.clone()),
            other => {
                let rc: &[String] = other.map(|r| r.chunks.as_slice()).unwrap_or(&[]);
                let chunks = l.chunks.iter().enumerate().filter(|(i, h)| rc.get(*i) != Some(h))
                    .map(|(i, _)| i as u32).collect();
                plan.need.push(Need { p: l.p.clone(), new: other.is_none(), chunks });
            }
        }
    }
    let want: BTreeSet<&str> = local.iter().map(|e| e.p.as_str()).collect();
    plan.extra = remote.iter().filter(|e| !want.contains(e.p.as_str())).map(|e| e.p.clone()).collect();
    plan
}

/// One inbound `sync-open` decision.
pub enum SyncAdmission {
    /// Admitted, registered on the caller's shared mux and acknowledged. The
    /// caller owns the returned stream receiver and starts the stateful server
    /// through the `serving` submodule (present only with `mount-server`).
    Accepted(SyncAccepted),
    /// Refused by the transfer gate. The caller may hold it for identity proof
    /// through its existing `park_on_deny`; if it does not, it records the
    /// consent request, logs, and sends [`SyncDenial::close_frame`].
    Denied(SyncDenial),
    /// Refused before or after authorization by a non-policy rule (path bounds,
    /// stream capacity, or sid collision). Final: send the exact close, do not
    /// park and do not raise a consent request.
    Refused(SyncRefusal),
    /// Nothing to send: the link has no transport, or the frame had no usable
    /// L2 sid. No close, no mux entry, no gate call.
    Ignored,
}

/// The admitted receive root, opened/pinned once at admission.
///
/// On Windows this owns the directory HANDLE every staging and finalization
/// operation is relative to, so a later root-path swap cannot redirect a write.
/// Unix keeps its canonical path and the existing openat2/renameat arms, which
/// already act on kernel-pinned parents.
pub struct RootPin {
    root: PathBuf,
    #[cfg(windows)]
    win: Option<crate::mount_proto::WinRoot>,
}

impl RootPin {
    /// Pin the canonical root. Fails closed if the root is a reparse point, has
    /// no stable identity, or changes between canonicalisation and pinning.
    ///
    /// Windows production admission does not use this path-rooted form
    /// (`from_win` after `WinRoot::open_relative`); the method stays available
    /// to non-Windows admission and to tests.
    #[cfg(any(not(windows), test))]
    pub fn open(root: &Path) -> std::io::Result<Self> {
        #[cfg(windows)]
        {
            Ok(Self {
                root: root.to_path_buf(),
                win: Some(crate::mount_proto::WinRoot::open(root)?),
            })
        }
        #[cfg(not(windows))]
        {
            Ok(Self {
                root: root.to_path_buf(),
            })
        }
    }

    /// Path-only pin for a dry run, which never writes.
    pub fn path_only(root: &Path) -> Self {
        #[cfg(windows)]
        {
            Self {
                root: root.to_path_buf(),
                win: None,
            }
        }
        #[cfg(not(windows))]
        {
            Self {
                root: root.to_path_buf(),
            }
        }
    }

    /// Wrap a root already pinned by the Windows relative walk.
    #[cfg(windows)]
    pub fn from_win(win: crate::mount_proto::WinRoot, root: PathBuf) -> Self {
        Self {
            root,
            win: Some(win),
        }
    }

    pub fn path(&self) -> &Path {
        &self.root
    }

    #[cfg(windows)]
    fn win(&self) -> std::io::Result<&crate::mount_proto::WinRoot> {
        self.win.as_ref().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "Windows sync receive requires a root pinned at admission",
            )
        })
    }
}

/// An admitted sync stream.
pub struct SyncAccepted {
    pub sid: u32,
    /// The acceptor's name for the peer at admission time, for the caller's
    /// success line. It is captured before `peer_authz` resolves identity,
    /// exactly as the CLI handler did.
    pub who: String,
    /// The canonical confined destination root (or the not-yet-created target
    /// of a dry run, which is why no files are written for one).
    pub root: PathBuf,
    /// The same root, pinned for the receive's whole lifetime.
    pub pin: RootPin,
    pub dry_run: bool,
    pub delete: bool,
    /// The live recheck for the serving task.
    pub recheck: SyncRecheck,
    pub rx: mpsc::Receiver<PipeItem>,
    /// The caller's shared mux the stream was registered on.
    pub mux: Arc<Mux>,
    /// The transport the ack was sent on; the caller serves and closes on the
    /// same link.
    pub transport: Arc<dyn Transport>,
}

/// A transfer-gate denial and the inputs the CLI hands to its parking rule.
pub struct SyncDenial {
    pub sid: u32,
    /// The gate's reason, without the wire prefix. The caller passes this to
    /// `park_on_deny` unchanged.
    pub reason: String,
    /// The transport captured before the gate, so the close rides the same link
    /// the admission examined.
    pub transport: Arc<dyn Transport>,
    /// The sid and reason the caller passes to `park_on_deny`. Present because
    /// admission has already rejected every frame that could not be re-driven.
    pub park: SyncPark,
}

/// The sid and reason a re-drive needs, unchanged from the CLI handler.
pub struct SyncPark {
    pub sid: u32,
    pub reason: String,
    /// The engine's reason, for `park_on_deny`.
    pub engine: Option<tunlion_access::Reason>,
}

impl SyncDenial {
    /// The exact `l2-close` the CLI sends after its parking attempt. Sync has
    /// always used the plain not-authorized frame (no refusal code/as fields),
    /// so the wire shape is pinned here rather than re-derived by the caller.
    pub fn close_frame(&self) -> Value {
        json!({
            "type": "l2-close",
            "sid": self.sid,
            "err": self.err(),
        })
    }

    /// The exact wire error for this denial.
    pub fn err(&self) -> String {
        format!("not authorized: {}", self.reason)
    }
}

/// The engine verb a sync open asks. Writing files into the drop directory is
/// "send files" (design: Grant may send files, open folders); a sync that may
/// also delete what is there acts on the folder, so it asks "open folders".
/// Pure.
pub fn sync_verb(delete: bool) -> tunlion_access::Verb {
    if delete {
        tunlion_access::Verb::Folders
    } else {
        tunlion_access::Verb::Files
    }
}

/// What a served sync asks again while it lives, at the shared recheck
/// cadence: the session cut (revocation, a forgotten device, an ended
/// invitation) and the engine's answer to the ask the sync was admitted on.
/// A revoke, a passed end or the never switch ends a running sync.
pub struct SyncRecheck {
    pub host: Arc<dyn crate::host::HostServices>,
    /// The authenticated key the engine admitted.
    pub device_pub: Option<[u8; 32]>,
    pub access: l2::StreamRecheck,
    pub tick: crate::liveness::RevokeRecheck,
}

impl SyncRecheck {
    /// The reason the sync ends now, or `None` while it may go on (including
    /// while the recheck interval runs).
    pub async fn ended(&mut self) -> Option<crate::liveness::SessionEnd> {
        if !self.tick.due() {
            return None;
        }
        // Lockdown ends a live sync too, even one that asked only "files".
        let lockdown = crate::access_gate::lockdown_refuses(Some(tunlion_access::Verb::Folders)).then(|| {
            let v = crate::access_gate::Verdict::refused(tunlion_access::Reason::Lockdown);
            crate::refusal::Refusal::from_verdict(v, self.access.what, None)
        });
        let withdrawn = match lockdown {
            Some(r) => Some(r),
            None => self.access.withdrawn_off_thread(self.host.clone(), self.device_pub).await,
        };
        crate::liveness::session_end(self.host.as_ref(), self.device_pub.as_ref(), withdrawn)
    }
}

/// A final, non-policy refusal with the exact frame the CLI sends.
pub struct SyncRefusal {
    pub sid: u32,
    /// The historical log/wire reason, verbatim ("remote dir is outside this
    /// device's drop directory", "too many streams", "sid in use").
    pub reason: String,
    pub close: Value,
    pub transport: Arc<dyn Transport>,
}

/// A running sync the live re-check ended: the typed cause its close carries.
#[derive(Debug)]
pub(crate) struct SyncCut(pub(crate) crate::refusal::Refused);

impl std::fmt::Display for SyncCut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0.reason)
    }
}

impl std::error::Error for SyncCut {}

impl SyncRefusal {
    fn new(sid: u32, reason: String, transport: Arc<dyn Transport>) -> Self {
        Self {
            sid,
            close: json!({ "type": "l2-close", "sid": sid, "err": reason.clone() }),
            reason,
            transport,
        }
    }
}

/// Admit one inbound `sync-open` and register an accepted stream on the
/// caller's shared mux.
///
/// `drop_dir` is already resolved by the caller (the receive command's drop
/// directory). Path bounds run before authorization; the transfer gate is the
/// same decision a `file-offer` from this peer gets; and the ack is sent only
/// after `register_stream` succeeds. Nothing is enqueued and nothing is parked
/// here: both are caller policy over the returned [`SyncDenial`].
pub async fn admit_sync_open(
    conn: &mut Conn,
    pid: &str,
    v: &Value,
    muxes: &mut MuxMap,
    drop_dir: &Path,
) -> SyncAdmission {
    // The live arm already drops a link with no transport, but a parked
    // re-drive must re-check it: the transport may have gone while it waited.
    let Some(t) = conn.transport_of(pid) else {
        dropped_no_transport(conn.log.as_ref(), pid, "sync-open");
        return SyncAdmission::Ignored;
    };
    // `wire_sid` rejects a missing or out-of-range sid instead of defaulting
    // to 0 / wrapping into a forged `is_l2_sid` value. Both return silently:
    // no close, no mux entry, no gate call.
    let Some(sid) = l2::wire_sid(v) else {
        return SyncAdmission::Ignored;
    };
    if !l2::is_l2_sid(sid) {
        return SyncAdmission::Ignored;
    }
    l2::note_inbound_sid(t.as_ref(), sid, "sync-open");

    // Bounds first, as before: an out-of-root request never widens to a
    // grant-only decision it would have failed anyway, and the gate sees the
    // real scope. A dry run must not create the destination.
    let dry_run = v["dry_run"].as_bool() == Some(true);
    let request = v["root"].as_str().unwrap_or("");
    #[cfg(windows)]
    let (root, pin) = {
        let outside = filament_transfer::path_bounds::outside_drop_dir;
        let rel = match windows_root_rel(drop_dir, request) {
            Some(rel) => rel,
            None => return SyncAdmission::Refused(SyncRefusal::new(sid, outside(), t)),
        };
        if dry_run {
            // Nothing is written; the ack names the requested path.
            let root = drop_dir.join(&rel);
            let pin = RootPin::path_only(&root);
            (root, pin)
        } else {
            // Walk/create the root relative to the drop directory HANDLE. No
            // path-based resolve_root/create_content_dirs runs on Windows, so
            // an ancestor junction cannot redirect the pin or create dirs
            // outside. Every component is refused if it is a reparse point.
            match crate::mount_proto::WinRoot::open_relative(drop_dir, &rel) {
                Ok((win, root)) => (root.clone(), RootPin::from_win(win, root)),
                Err(error) => {
                    // A junction/symlink anywhere on the requested root is an
                    // escape attempt; keep the historical outside-drop reason
                    // on the wire. Other failures (a file component, an
                    // unopenable directory) name their own cause.
                    let reason = if error.kind() == std::io::ErrorKind::PermissionDenied
                        && error
                            .to_string()
                            .contains("junction/symlink (reparse point)")
                    {
                        outside()
                    } else {
                        format!("cannot pin the receive root: {error}")
                    };
                    return SyncAdmission::Refused(SyncRefusal::new(sid, reason, t));
                }
            }
        }
    };
    #[cfg(not(windows))]
    let (root, pin) = {
        let root = match resolve_root(drop_dir, request, !dry_run) {
            Ok(root) => root,
            Err(reason) => return SyncAdmission::Refused(SyncRefusal::new(sid, reason, t)),
        };
        let pin = if dry_run {
            RootPin::path_only(&root)
        } else {
            match RootPin::open(&root) {
                Ok(pin) => pin,
                Err(error) => {
                    return SyncAdmission::Refused(SyncRefusal::new(
                        sid,
                        format!("cannot pin the receive root: {error}"),
                        t,
                    ))
                }
            }
        };
        (root, pin)
    };

    let who = conn
        .link_peer_name(pid)
        .unwrap_or_else(|| "<unverified>".into());

    // Writing files here is the engine's "files" verb, the same question a
    // `file-offer` asks; a sync that may delete asks "folders" (`sync_verb`).
    let delete = v["delete"].as_bool() == Some(true);
    let ask = crate::access_gate::use_ask(sync_verb(delete));
    let what = if delete { "folders" } else { "files" };
    // Lockdown refuses every folder sync, with or without delete: a sync is
    // not a file someone sends and this device accepts.
    let verdict = if crate::access_gate::lockdown_refuses(Some(tunlion_access::Verb::Folders)) {
        crate::access_gate::Verdict::refused(tunlion_access::Reason::Lockdown)
    } else {
        crate::access_gate::decide_link(conn, pid, &ask)
    };
    let engine = verdict.reason;
    let denied_reason = (!verdict.allowed)
        .then(|| crate::refusal::Refusal::from_verdict(verdict, what, None).reason);
    if let Some(reason) = denied_reason {
        return SyncAdmission::Denied(SyncDenial {
            sid,
            park: SyncPark {
                sid,
                reason: reason.clone(),
                engine: Some(engine),
            },
            reason,
            transport: t,
        });
    }

    // Get-or-create in the CALLER's map: sync shares the one SID namespace and
    // close/ack path with mount, forward, pty and exec.
    let mux = crate::l2::mux_for_link(muxes, pid, &t, conn.host.clone(), &conn.log).await;
    if mux.at_stream_cap().await {
        return SyncAdmission::Refused(SyncRefusal::new(sid, "too many streams".into(), t));
    }
    // Never displace another endpoint's live stream in the shared mux.
    let Some(rx) = mux.register_stream(sid).await else {
        return SyncAdmission::Refused(SyncRefusal::new(sid, "sid in use".into(), t));
    };

    // `dest` is the resolved absolute destination, so the sender can say
    // where its files went.
    let recheck = SyncRecheck {
        host: conn.host.clone(),
        device_pub: conn.authenticated_device_key(pid),
        access: l2::StreamRecheck { cache: conn.access_cache().clone(), ask, what },
        tick: crate::liveness::RevokeRecheck::new(conn.host.revoke_recheck_interval()),
    };
    let _ = t
        .send_control(&json!({
            "type": "sync-open-ack",
            "sid": sid,
            "dest": root.display().to_string(),
        }))
        .await;

    SyncAdmission::Accepted(SyncAccepted {
        sid,
        who,
        root,
        pin,
        dry_run,
        delete,
        recheck,
        rx,
        mux,
        transport: t,
    })
}

/// Resolve a sync root request to a relative path for the Windows HANDLE walk.
/// Only lexical work happens here; the walk itself is relative to the pinned
/// drop directory and refuses reparse points on every component.
#[cfg(windows)]
fn windows_root_rel(drop_dir: &Path, request: &str) -> Option<PathBuf> {
    use filament_transfer::path_bounds::{path_within, safe_relpath};

    let rel = match request.trim() {
        "" | "." => PathBuf::new(),
        r if Path::new(r).is_absolute() => {
            let inside = Path::new(r).strip_prefix(drop_dir).ok()?;
            if inside.as_os_str().is_empty() {
                PathBuf::new()
            } else {
                safe_relpath(&inside.to_string_lossy())?
            }
        }
        r => safe_relpath(r)?,
    };
    path_within(drop_dir, &drop_dir.join(&rel)).then_some(rel)
}

/// How long an owner waits for a cancelled served sync task to finish before
/// aborting it. Cancellation is only observed at a record boundary; a task
/// parked inside a transport write is released by the link close the caller
/// performs first, which lands well inside this bound (the drop grace is 2 s).
/// The bound is the backstop for any other stall, so the event loop that owns
/// the task can never wait on it forever.
pub const SYNC_JOIN_BOUND: std::time::Duration = std::time::Duration::from_secs(5);

/// The outcome of [`join_bounded`].
#[derive(Debug)]
pub enum BoundedJoin<T> {
    /// The task finished (or panicked or was cancelled) within the bound.
    Joined(Result<T, tokio::task::JoinError>),
    /// The bound expired. The task was aborted and its handle detached; an
    /// abort takes effect at the task's next await point.
    Aborted,
}

/// Join `handle` for at most `bound`. On expiry the task is aborted instead of
/// awaited, so a caller on an event loop never parks on a task that stopped
/// making progress. The handle is polled at least once, so a task that already
/// finished is joined even with a zero bound.
pub async fn join_bounded<T>(
    mut handle: tokio::task::JoinHandle<T>,
    bound: std::time::Duration,
) -> BoundedJoin<T> {
    match tokio::time::timeout(bound, &mut handle).await {
        Ok(result) => BoundedJoin::Joined(result),
        Err(_) => {
            handle.abort();
            BoundedJoin::Aborted
        }
    }
}

/// Stateful receiver for an admitted sync stream. This module owns record
/// framing, manifest validation, delta planning, bounded file writes, content
/// verification, deletion, cancellation and stream cleanup. The CLI owns the
/// user-facing outcome and the consent/parking policy.
///
/// This is inbound filesystem serving, so it is absent from reduced engine
/// profiles exactly like the mount server: it reuses the `mount_proto`
/// parent-relative confinement primitives (`safe_open_beneath`,
/// `safe_rename_beneath`, `safe_unlink_staged_beneath`), which are themselves
/// gated behind `mount-server`. Admission ([`admit_sync_open`]) and the wire
/// vocabulary stay common; a reduced build admits an open but has no stateful
/// receiver to start it, and its CLI refuses the `sync-open` by name.
#[cfg(feature = "mount-server")]
pub mod serving {
    use super::{Entry, MAX_SYNC_RECORD_BYTES, SYNC_CHUNK};
    use crate::l2::Mux;
    use anyhow::{Result, bail};
    use bytes::Bytes;
    use filament_transfer::path_bounds::{
        bound_parent, delete_within, manifest_paths_are_bounded, path_within, safe_relpath,
    };
    use filament_transport::net::Transport;
    use serde_json::{Value, json};
    use sha2::Digest;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::sync::{mpsc, watch};
    #[cfg(test)]
    use tokio::sync::Notify;
    use tokio::task::JoinHandle;

    /// Server configuration resolved by the caller from one admitted open.
    /// `root` must be the validated result of `path_bounds::resolve_root`; the
    /// library repeats per-file confinement checks before every write/delete.
    pub struct SyncServeConfig {
        pub transport: Arc<dyn Transport>,
        pub mux: Arc<Mux>,
        pub sid: u32,
        pub root: PathBuf,
        /// Opened at admission; Windows performs every create/open/rename
        /// relative to it and never reopens the root path.
        pub pin: super::RootPin,
        pub delete: bool,
        pub dry_run: bool,
        pub stream: mpsc::Receiver<Option<Bytes>>,
        /// Maximum individual length-prefixed record, including the manifest.
        pub max_record_bytes: usize,
        /// Asked before every top-level record: a sync whose access ended
        /// stops there and closes with the reason. `None` only in tests
        /// that exercise the protocol alone.
        pub recheck: Option<super::SyncRecheck>,
        #[cfg(test)]
        pub(crate) finalization_gate: Option<(Arc<Notify>, Arc<Notify>)>,
        #[cfg(test)]
        pub(crate) staging_gate: Option<(Arc<Notify>, Arc<Notify>)>,
    }

    /// Owns the exclusively created `.part` entry until it is atomically
    /// renamed into place. Every return, cancellation, and unwind after create
    /// attempts identity-checked cleanup; an existing name is never adopted.
    #[cfg(not(windows))]
    struct StagedPart {
        root: PathBuf,
        rel: PathBuf,
        file: Option<std::fs::File>,
        committed: bool,
    }

    #[cfg(not(windows))]
    impl StagedPart {
        fn new(root: &Path, rel: &Path, file: std::fs::File) -> Self {
            Self {
                root: root.to_path_buf(),
                rel: rel.to_path_buf(),
                file: Some(file),
                committed: false,
            }
        }

        fn file(&self) -> &std::fs::File {
            self.file.as_ref().expect("uncommitted staging file is present")
        }

        fn file_mut(&mut self) -> &mut std::fs::File {
            self.file.as_mut().expect("uncommitted staging file is present")
        }

        fn mark_committed(&mut self) {
            self.committed = true;
        }
    }

    #[cfg(not(windows))]
    impl Drop for StagedPart {
        fn drop(&mut self) {
            if self.committed {
                return;
            }
            if let Some(file) = self.file.as_ref() {
                // Drop is the all-path fallback. Cleanup errors are deliberately
                // fail-safe: never replace/delete an entry that no longer
                // matches our open file. Explicit transfer errors remain the
                // protocol's primary error.
                let _ = crate::mount_proto::safe_unlink_staged_beneath(
                    &self.root,
                    &self.rel,
                    file,
                );
            }
        }
    }

    /// Windows staging keeps the pinned parent HANDLE and the bare names. The
    /// commit renames the open file through that HANDLE; the root path is never
    /// reopened, and cleanup is by handle.
    #[cfg(windows)]
    struct StagedPart {
        parent: crate::mount_proto::PinnedParent,
        part_name: std::ffi::OsString,
        target_name: std::ffi::OsString,
        file: Option<std::fs::File>,
        committed: bool,
    }

    #[cfg(windows)]
    impl StagedPart {
        fn new(
            parent: crate::mount_proto::PinnedParent,
            part_name: std::ffi::OsString,
            target_name: std::ffi::OsString,
            file: std::fs::File,
        ) -> Self {
            Self {
                parent,
                part_name,
                target_name,
                file: Some(file),
                committed: false,
            }
        }

        fn file(&self) -> &std::fs::File {
            self.file.as_ref().expect("uncommitted staging file is present")
        }

        fn file_mut(&mut self) -> &mut std::fs::File {
            self.file.as_mut().expect("uncommitted staging file is present")
        }

        fn commit(&mut self, win: &crate::mount_proto::WinRoot) -> std::io::Result<()> {
            let file = self.file.as_ref().expect("uncommitted staging file is present");
            win.rename_staged(&self.parent, &self.part_name, &self.target_name, file)?;
            self.committed = true;
            Ok(())
        }
    }

    #[cfg(windows)]
    impl Drop for StagedPart {
        fn drop(&mut self) {
            if self.committed {
                return;
            }
            if let Some(file) = self.file.as_ref() {
                let _ = crate::mount_proto::safe_delete_open_file(file);
            }
        }
    }

    /// An owned serving task. The caller can cancel and join it; dropping the
    /// owner requests cancellation before detaching the join handle.
    pub struct SyncServeTask {
        cancel: watch::Sender<bool>,
        commit_state: Arc<std::sync::Mutex<bool>>,
        join: Option<JoinHandle<Result<(), String>>>,
    }

    impl SyncServeTask {
        /// Request cancellation. The server exits at its next record boundary,
        /// then closes and removes its mux stream before completing the handle.
        pub fn cancel(&self) {
            let mut cancelled = self.commit_state.lock().unwrap_or_else(|e| e.into_inner());
            *cancelled = true;
            drop(cancelled);
            self.cancel.send_replace(true);
        }

        /// Whether the serving future has completed. Callers can use this to
        /// reap completed tasks with [`Self::join`] without awaiting active ones.
        pub fn is_finished(&self) -> bool {
            self.join.as_ref().map_or(true, |join| join.is_finished())
        }

        /// Join and retrieve the protocol result. Errors are strings to keep
        /// the CLI's existing user-facing rendering policy outside the library.
        pub async fn join(
            mut self,
        ) -> std::result::Result<std::result::Result<(), String>, tokio::task::JoinError> {
            self.join.take().expect("sync task joined once").await
        }

        /// [`Self::join`] for at most `bound`; on expiry the task is aborted
        /// (see [`super::join_bounded`]). Callers on the event loop use this.
        pub async fn join_within(
            mut self,
            bound: Duration,
        ) -> super::BoundedJoin<std::result::Result<(), String>> {
            super::join_bounded(self.join.take().expect("sync task joined once"), bound).await
        }
    }

    impl Drop for SyncServeTask {
        fn drop(&mut self) {
            // A dropped owner must not silently leave a live receiver behind.
            self.cancel();
        }
    }

    /// Spawn one stateful sync receiver and return its cancellation/join owner.
    /// The task sends the same close on protocol failure as the CLI handler did
    /// and always removes the stream on success, refusal, or cancellation.
    pub fn spawn_sync_server(config: SyncServeConfig) -> SyncServeTask {
        let (cancel, cancel_rx) = watch::channel(false);
        let commit_state = Arc::new(std::sync::Mutex::new(false));
        let task_commit_state = commit_state.clone();
        let join = tokio::spawn(async move {
            let result = serve(config, cancel_rx, task_commit_state).await;
            result.map_err(|e| e.to_string())
        });
        SyncServeTask { cancel, commit_state, join: Some(join) }
    }

    #[derive(Default)]
    struct Records(Vec<u8>);

    impl Records {
        fn next(&mut self, max: usize) -> Result<Option<Vec<u8>>> {
            if self.0.len() < 4 { return Ok(None); }
            let n = u32::from_be_bytes([self.0[0], self.0[1], self.0[2], self.0[3]]) as usize;
            if n > max { bail!("sync record too large ({n} bytes)"); }
            if self.0.len() < 4 + n { return Ok(None); }
            let rec = self.0[4..4 + n].to_vec();
            self.0.drain(..4 + n);
            Ok(Some(rec))
        }
    }

    async fn next_rec(
        pipe: &mut mpsc::Receiver<Option<Bytes>>,
        recs: &mut Records,
        max: usize,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<Vec<u8>> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(300);
        loop {
            if let Some(record) = recs.next(max)? { return Ok(record); }
            tokio::select! {
                biased;
                changed = cancel.changed() => {
                    if changed.is_err() {
                        // Dropping the owner detaches; it is not a cancel request.
                        std::future::pending::<()>().await;
                    } else if *cancel.borrow() {
                        bail!("sync cancelled");
                    }
                }
                item = pipe.recv() => match item {
                    Some(Some(bytes)) => recs.0.extend_from_slice(&bytes),
                    _ => bail!("the peer closed the sync stream"),
                },
                _ = tokio::time::sleep_until(deadline) => bail!("timed out waiting for the peer"),
            }
        }
    }

    async fn next_json(
        pipe: &mut mpsc::Receiver<Option<Bytes>>,
        recs: &mut Records,
        max: usize,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<Value> {
        Ok(serde_json::from_slice(&next_rec(pipe, recs, max, cancel).await?)?)
    }

    async fn send_rec(t: &Arc<dyn Transport>, sid: u32, payload: &[u8]) -> Result<()> {
        let mut record = (payload.len() as u32).to_be_bytes().to_vec();
        record.extend_from_slice(payload);
        for chunk in record.chunks(t.max_payload().max(1)) {
            t.send_bulk_frame(sid, 0, chunk).await?;
        }
        Ok(())
    }

    async fn send_json(t: &Arc<dyn Transport>, sid: u32, value: &Value) -> Result<()> {
        send_rec(t, sid, &serde_json::to_vec(value)?).await
    }

    async fn serve(
        mut cfg: SyncServeConfig,
        mut cancel: watch::Receiver<bool>,
        commit_state: Arc<std::sync::Mutex<bool>>,
    ) -> Result<()> {
        let result = serve_protocol(&mut cfg, &mut cancel, &commit_state).await;
        if let Err(error) = &result {
            // A live cut carries its typed code; any other failure is words only.
            let close = match error.downcast_ref::<super::SyncCut>() {
                Some(cut) => cut.0.close_frame(cfg.sid),
                None => json!({ "type": "l2-close", "sid": cfg.sid, "err": error.to_string() }),
            };
            let _ = cfg.transport.send_control(&close).await;
        }
        cfg.mux.drop_stream(cfg.sid).await;
        result
    }

    async fn serve_protocol(
        cfg: &mut SyncServeConfig,
        cancel: &mut watch::Receiver<bool>,
        commit_state: &Arc<std::sync::Mutex<bool>>,
    ) -> Result<()> {
        let mut recs = Records::default();
        let max_record_bytes = cfg.max_record_bytes.min(MAX_SYNC_RECORD_BYTES);
        let mut manifest = next_json(&mut cfg.stream, &mut recs, max_record_bytes, cancel).await?;
        if manifest["type"].as_str() != Some("manifest") { bail!("expected a manifest"); }
        let files: Vec<Entry> = serde_json::from_value(manifest["files"].take())?;
        if !manifest_paths_are_bounded(files.iter().map(|entry| entry.p.as_str())) {
            bail!("manifest names an unsafe path");
        }
        let root = cfg.root.clone();
        let (have, _) = tokio::task::spawn_blocking(move || {
            if root.is_dir() {
                super::walk_manifest(&root)
            } else {
                Ok((Vec::new(), Vec::new()))
            }
        })
        .await??;
        let plan = super::diff(&files, &have);
        send_json(&cfg.transport, cfg.sid, &serde_json::to_value(&plan)?).await?;

        loop {
            let record = next_json(&mut cfg.stream, &mut recs, max_record_bytes, cancel).await?;
            let ended = match cfg.recheck.as_mut() {
                Some(r) => r.ended().await,
                None => None,
            };
            if let Some(end) = ended {
                return Err(super::SyncCut(end.refused()).into());
            }
            match record["type"].as_str() {
                Some("done") => return Ok(()),
                Some("file") if !cfg.dry_run => {
                    let path = record["p"].as_str().unwrap_or("").to_string();
                    let result = receive_file(
                        cfg, &record, &mut recs, cancel, max_record_bytes, commit_state,
                    ).await;
                    let cancelled = *cancel.borrow();
                    let ack = match &result {
                        Ok(()) => json!({ "type": "file-ack", "p": path, "ok": true }),
                        Err(error) => json!({ "type": "file-ack", "p": path, "ok": false, "err": error.to_string() }),
                    };
                    send_json(&cfg.transport, cfg.sid, &ack).await?;
                    // Cancellation is terminal. The peer may already have
                    // pipelined the rest of this file, but those records are
                    // payload, not top-level messages; reinterpreting them
                    // after an aborted receive would misreport the abort.
                    if cancelled { bail!("sync cancelled"); }
                }
                Some("delete") if cfg.delete && !cfg.dry_run => {
                    let mut gone = Vec::new();
                    for path in record["paths"].as_array().into_iter().flatten().filter_map(Value::as_str) {
                        let Some(rel) = safe_relpath(path) else { continue };
                        if delete_within(&cfg.root, &rel) { gone.push(path.to_string()); }
                    }
                    send_json(&cfg.transport, cfg.sid, &json!({ "type": "deleted", "paths": gone })).await?;
                }
                other => bail!("unexpected sync record {other:?}"),
            }
        }
    }

    async fn receive_file(
        cfg: &mut SyncServeConfig,
        record: &Value,
        recs: &mut Records,
        cancel: &mut watch::Receiver<bool>,
        max_record_bytes: usize,
        commit_state: &Arc<std::sync::Mutex<bool>>,
    ) -> Result<()> {
        receive_file_confined(cfg, record, recs, cancel, max_record_bytes, commit_state).await
    }

    async fn receive_file_confined(
        cfg: &mut SyncServeConfig,
        record: &Value,
        recs: &mut Records,
        cancel: &mut watch::Receiver<bool>,
        max_record_bytes: usize,
        commit_state: &Arc<std::sync::Mutex<bool>>,
    ) -> Result<()> {
        if *cancel.borrow() { bail!("sync cancelled"); }
        let rel = safe_relpath(record["p"].as_str().unwrap_or("")).ok_or_else(|| anyhow::anyhow!("unsafe path"))?;
        let size = record["size"].as_u64().unwrap_or(0);
        let full = record["full"].as_str().unwrap_or("").to_string();
        let target = cfg.root.join(&rel);
        if !path_within(&cfg.root, &target) { bail!("path escapes the remote dir"); }
        // Unix keeps its path_bounds + openat2/renameat arms. Windows pins the
        // admitted root at admission and walks/creates parents relative to it;
        // the staging parent HANDLE is retained through finalization and no
        // root/parent path is ever reopened.
        #[cfg(not(windows))]
        let mut part_rel = rel.clone();
        #[cfg(not(windows))]
        if let Some(parent) = target.parent() { bound_parent(&cfg.root, parent)?; }
        #[cfg(not(windows))]
        {
            let part_name = format!(
                "{}.part", rel.file_name().map(|n| n.to_string_lossy()).unwrap_or_default()
            );
            part_rel.set_file_name(part_name);
        }
        #[cfg(not(windows))]
        let source = match safe_open_existing_file(&cfg.root, &rel) {
            Ok(source) => match source.metadata() {
                Ok(metadata) if metadata.is_file() => Some(source),
                Ok(_) => {
                    discard_file_payload(cfg, recs, cancel, max_record_bytes).await?;
                    bail!("destination exists and is not a regular file");
                }
                Err(error) => {
                    discard_file_payload(cfg, recs, cancel, max_record_bytes).await?;
                    return Err(error.into());
                }
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                discard_file_payload(cfg, recs, cancel, max_record_bytes).await?;
                return Err(error.into());
            }
        };
        #[cfg(windows)]
        let (parent, part_name, target_name) = {
            let parent_rel = rel.parent().unwrap_or_else(|| Path::new(""));
            let target_name = rel
                .file_name()
                .ok_or_else(|| anyhow::anyhow!("unsafe path"))?
                .to_os_string();
            let mut part_name = target_name.clone();
            part_name.push(".part");
            let parent = match cfg.pin.win().and_then(|win| win.ensure_parent(parent_rel)) {
                Ok(parent) => parent,
                Err(error) => {
                    discard_file_payload(cfg, recs, cancel, max_record_bytes).await?;
                    return Err(error.into());
                }
            };
            (parent, part_name, target_name)
        };
        #[cfg(windows)]
        let source = match cfg
            .pin
            .win()
            .and_then(|win| win.open_existing(&parent, &target_name))
        {
            Ok(source) => match source.metadata() {
                Ok(metadata) if metadata.is_file() => Some(source),
                Ok(_) => {
                    discard_file_payload(cfg, recs, cancel, max_record_bytes).await?;
                    bail!("destination exists and is not a regular file");
                }
                Err(error) => {
                    discard_file_payload(cfg, recs, cancel, max_record_bytes).await?;
                    return Err(error.into());
                }
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                discard_file_payload(cfg, recs, cancel, max_record_bytes).await?;
                return Err(error.into());
            }
        };
        // Create the staging file atomically and exclusively. Never unlink an
        // existing name and reopen it: that can follow a planted/replaced
        // symlink. Existing stale `.part` files fail closed. CREATE_NEW / O_EXCL
        // also closes the check/open race without a preceding path lookup.
        #[cfg(not(windows))]
        let file = match safe_create_part(&cfg.root, &part_rel) {
            Ok(file) => file,
            Err(error) => {
                discard_file_payload(cfg, recs, cancel, max_record_bytes).await?;
                return Err(error.into());
            }
        };
        #[cfg(windows)]
        let file = match cfg
            .pin
            .win()
            .and_then(|win| win.create_staging(&parent, &part_name))
        {
            Ok(file) => file,
            Err(error) => {
                discard_file_payload(cfg, recs, cancel, max_record_bytes).await?;
                return Err(error.into());
            }
        };
        #[cfg(not(windows))]
        let mut staged = StagedPart::new(&cfg.root, &part_rel, file);
        #[cfg(windows)]
        let mut staged = StagedPart::new(parent, part_name, target_name, file);
        #[cfg(test)]
        if let Some((entered, release)) = &cfg.staging_gate {
            entered.notify_one();
            release.notified().await;
        }
        // Cancellation is a hard barrier: once the owner asks to stop, no
        // further payload is copied or written, and the guard above removes
        // the stage we created. Check here as well as at each record boundary
        // so a large prefetched file cannot defer the abort until finalization.
        if *cancel.borrow() { bail!("sync cancelled"); }
        if let Some(mut source) = source {
            use std::io::{Seek, SeekFrom};
            let copied = (|| -> std::io::Result<()> {
                staged.file_mut().set_len(0)?;
                std::io::copy(&mut source, staged.file_mut())?;
                staged.file_mut().seek(SeekFrom::Start(0))?;
                Ok(())
            })();
            if let Err(error) = copied {
                discard_file_payload(cfg, recs, cancel, max_record_bytes).await?;
                return Err(error.into());
            }
        }
        loop {
            if *cancel.borrow() { bail!("sync cancelled"); }
            let header = next_json(&mut cfg.stream, recs, max_record_bytes, cancel).await?;
            match header["type"].as_str() {
                Some("file-end") => break,
                Some("chunk") => {
                    let idx = header["idx"].as_u64().unwrap_or(u64::MAX);
                    let data = next_rec(&mut cfg.stream, recs, max_record_bytes, cancel).await?;
                    let pos = idx.checked_mul(SYNC_CHUNK).filter(|p| *p < size.max(1))
                        .ok_or_else(|| anyhow::anyhow!("chunk index out of range"))?;
                    if data.len() as u64 > SYNC_CHUNK || pos + data.len() as u64 > size { bail!("chunk overruns the file"); }
                    filament_transfer::pwrite_at(staged.file(), &data, pos)?;
                }
                other => bail!("unexpected record inside a file: {other:?}"),
            }
        }
        let (mut staged, digest) = tokio::task::spawn_blocking(move || {
            staged.file().set_len(size)?;
            staged.file().sync_all()?;
            let digest = hash_open_file(staged.file_mut());
            Ok::<_, std::io::Error>((staged, digest))
        }).await??;
        #[cfg(test)]
        if let Some((entered, release)) = &cfg.finalization_gate {
            entered.notify_one();
            release.notified().await;
        }
        if *cancel.borrow() {
            bail!("sync cancelled");
        }
        if digest.as_deref() != Some(full.as_str()) {
            bail!("content hash mismatch after transfer");
        }
        let cancelled = commit_state.lock().unwrap_or_else(|e| e.into_inner());
        if *cancelled {
            bail!("sync cancelled");
        }
        #[cfg(not(windows))]
        {
            crate::mount_proto::safe_rename_beneath(&cfg.root, &part_rel, &rel, staged.file())?;
            staged.mark_committed();
        }
        #[cfg(windows)]
        cfg.pin.win().and_then(|win| staged.commit(win))?;
        drop(cancelled);
        Ok(())
    }

    async fn discard_file_payload(
        cfg: &mut SyncServeConfig,
        recs: &mut Records,
        cancel: &mut watch::Receiver<bool>,
        max_record_bytes: usize,
    ) -> Result<()> {
        loop {
            let header = next_json(&mut cfg.stream, recs, max_record_bytes, cancel).await?;
            match header["type"].as_str() {
                Some("file-end") => return Ok(()),
                Some("chunk") => {
                    let _ = header["idx"].as_u64().ok_or_else(|| anyhow::anyhow!("invalid chunk index"))?;
                    let _ = next_rec(&mut cfg.stream, recs, max_record_bytes, cancel).await?;
                }
                other => bail!("unexpected record inside a file: {other:?}"),
            }
        }
    }

    #[cfg(not(windows))]
    fn safe_create_part(root: &Path, rel: &Path) -> std::io::Result<std::fs::File> {
        #[cfg(unix)]
        {
            crate::mount_proto::safe_open_beneath(
                root,
                rel,
                libc::O_CREAT | libc::O_EXCL | libc::O_RDWR,
                true,
                0o600,
            )
        }
        #[cfg(not(any(unix, windows)))]
        {
            std::fs::OpenOptions::new().read(true).write(true).create_new(true).open(root.join(rel))
        }
    }

    #[cfg(not(windows))]
    fn safe_open_existing_file(root: &Path, rel: &Path) -> std::io::Result<std::fs::File> {
        #[cfg(unix)]
        {
            crate::mount_proto::safe_open_beneath(root, rel, libc::O_RDONLY, true, 0)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let path = root.join(rel);
            std::fs::File::open(path)
        }
    }

    fn hash_open_file(file: &mut std::fs::File) -> Option<String> {
        use std::io::Read;
        use std::io::{Seek, SeekFrom};
        file.seek(SeekFrom::Start(0)).ok()?;
        let mut hash = sha2::Sha256::new();
        let mut buf = vec![0; 1 << 20];
        loop {
            match file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => hash.update(&buf[..n]),
                Err(_) => return None,
            }
        }
        Some(hash.finalize().iter().map(|b| format!("{b:02x}")).collect())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::host::{HostServices, NoHost};
        use crate::sync::RootPin;
        use filament_transport::net::Transport;
        use sha2::Digest;
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicU64, Ordering};

        const SID: u32 = crate::l2::L2_SID_BASE + 191;

        #[derive(Default)]
        struct CaptureTransport {
            controls: Mutex<Vec<Value>>,
            frames: Mutex<Vec<Vec<u8>>>,
        }

        #[async_trait::async_trait]
        impl Transport for CaptureTransport {
            async fn send_control(&self, value: &Value) -> anyhow::Result<()> {
                self.controls.lock().unwrap().push(value.clone());
                Ok(())
            }
            async fn send_frame(&self, _sid: u32, _offset: u64, bytes: &[u8]) -> anyhow::Result<()> {
                self.frames.lock().unwrap().push(bytes.to_vec());
                Ok(())
            }
            async fn flush(&self) -> anyhow::Result<()> { Ok(()) }
            fn max_payload(&self) -> usize { 64 * 1024 }
            fn is_alive(&self) -> bool { true }
            fn is_dead(&self) -> bool { false }
            // This end answers, so the peer's opens (L2_SID_BASE | n) are in the peer's half.
            fn sid_answerer(&self) -> bool {
                true
            }
            fn as_any(&self) -> &dyn std::any::Any { self }
        }

        struct TempRoot(PathBuf);
        impl TempRoot {
            fn new() -> Self {
                static NEXT: AtomicU64 = AtomicU64::new(0);
                let path = std::env::temp_dir().join(format!(
                    "filament-sync-serving-{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed),
                ));
                std::fs::create_dir(&path).unwrap();
                Self(path)
            }
        }
        impl Drop for TempRoot {
            fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
        }

        fn record(value: &Value, wire: &mut Vec<u8>) {
            let payload = serde_json::to_vec(value).unwrap();
            wire.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            wire.extend_from_slice(&payload);
        }

        fn record_bytes(payload: &[u8], wire: &mut Vec<u8>) {
            wire.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            wire.extend_from_slice(payload);
        }

        fn outgoing_json(t: &CaptureTransport) -> Vec<Value> {
            let bytes = t.frames.lock().unwrap().concat();
            let mut rest = bytes.as_slice();
            let mut values = Vec::new();
            while rest.len() >= 4 {
                let size = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
                if rest.len() < 4 + size { break; }
                if let Ok(value) = serde_json::from_slice(&rest[4..4 + size]) {
                    values.push(value);
                }
                rest = &rest[4 + size..];
            }
            values
        }

        async fn setup(root: &Path, wire: Vec<u8>) -> (SyncServeTask, Arc<Mux>, Arc<CaptureTransport>) {
            setup_with_finalization_gate(root, wire, None).await
        }

        async fn setup_with_finalization_gate(
            root: &Path,
            wire: Vec<u8>,
            finalization_gate: Option<(Arc<Notify>, Arc<Notify>)>,
        ) -> (SyncServeTask, Arc<Mux>, Arc<CaptureTransport>) {
            setup_with_gates(root, wire, finalization_gate, None).await
        }

        async fn setup_with_staging_gate(
            root: &Path,
            wire: Vec<u8>,
            staging_gate: Option<(Arc<Notify>, Arc<Notify>)>,
        ) -> (SyncServeTask, Arc<Mux>, Arc<CaptureTransport>) {
            setup_with_gates(root, wire, None, staging_gate).await
        }

        async fn setup_with_gates(
            root: &Path,
            wire: Vec<u8>,
            finalization_gate: Option<(Arc<Notify>, Arc<Notify>)>,
            staging_gate: Option<(Arc<Notify>, Arc<Notify>)>,
        ) -> (SyncServeTask, Arc<Mux>, Arc<CaptureTransport>) {
            let pin = RootPin::open(root).expect("pin the test receive root");
            setup_with_pin(root, pin, wire, finalization_gate, staging_gate).await
        }

        async fn setup_with_pin(
            root: &Path,
            pin: RootPin,
            wire: Vec<u8>,
            finalization_gate: Option<(Arc<Notify>, Arc<Notify>)>,
            staging_gate: Option<(Arc<Notify>, Arc<Notify>)>,
        ) -> (SyncServeTask, Arc<Mux>, Arc<CaptureTransport>) {
            setup_full(root, pin, wire, finalization_gate, staging_gate, None).await
        }

        async fn setup_full(
            root: &Path,
            pin: RootPin,
            wire: Vec<u8>,
            finalization_gate: Option<(Arc<Notify>, Arc<Notify>)>,
            staging_gate: Option<(Arc<Notify>, Arc<Notify>)>,
            recheck: Option<super::super::SyncRecheck>,
        ) -> (SyncServeTask, Arc<Mux>, Arc<CaptureTransport>) {
            let host: Arc<dyn HostServices> = Arc::new(NoHost);
            let transport = Arc::new(CaptureTransport::default());
            let mux = Mux::new(transport.clone(), host);
            let stream = mux.register_stream(SID).await.unwrap();
            if !wire.is_empty() {
                mux.on_frame(SID, Bytes::from(wire)).await;
            }
            let task = spawn_sync_server(SyncServeConfig {
                transport: transport.clone(),
                mux: mux.clone(),
                sid: SID,
                root: root.to_path_buf(),
                pin,
                delete: true,
                dry_run: false,
                stream,
                max_record_bytes: super::super::MAX_SYNC_RECORD_BYTES,
                recheck,
                #[cfg(test)]
                finalization_gate,
                #[cfg(test)]
                staging_gate,
            });
            (task, mux, transport)
        }

        const ME: [u8; 32] = [1; 32];
        const PEER: [u8; 32] = [2; 32];

        /// A sync from PEER into a root, whose files grant (and the verb the
        /// sync asks) is set up first and then changed by `withdraw` before the
        /// serving task reads its first file record. Returns the join result
        /// and whether the file landed.
        async fn sync_after(
            until: Option<u64>,
            withdraw: impl FnOnce(&crate::access_gate::test_store::TestMesh, tunlion_objects::Hash, &crate::mount_proto::tests::EngineHost),
        ) -> (Result<(), String>, bool, Vec<Value>) {
            let mesh = crate::access_gate::test_store::TestMesh::new(ME, &[PEER]);
            let grant = mesh.owner(tunlion_objects::Object::Grant(tunlion_objects::Grant { accounts: None,
                intro: None,
                from: tunlion_objects::Grantee::Device(PEER),
                verb: tunlion_objects::GrantVerb::Use(tunlion_objects::Verb::Files),
                target: tunlion_objects::Target::Device(ME),
                until,
            }));
            let host = Arc::new(crate::mount_proto::tests::EngineHost {
                dir: mesh.dir.clone(),
                me: ME,
                now: AtomicU64::new(crate::access_store::now_utc_secs()),
            });
            withdraw(&mesh, grant, &host);
            let recheck = super::super::SyncRecheck {
                host: host.clone(),
                device_pub: Some(PEER),
                access: crate::l2::StreamRecheck {
                    cache: crate::access_store::SharedAccessStore::new(),
                    ask: crate::access_gate::use_ask(super::super::sync_verb(false)),
                    what: "files",
                },
                tick: crate::liveness::RevokeRecheck::new(std::time::Duration::ZERO),
            };
            let root = TempRoot::new();
            let bytes = b"sync lands this file";
            let digest = sha2::Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect::<String>();
            let mut wire = Vec::new();
            record(&json!({"type":"manifest", "files":[{
                "p":"file.txt", "size":bytes.len(), "mtime":1, "full":digest, "chunks":[digest.clone()]
            }]}), &mut wire);
            record(&json!({"type":"file", "p":"file.txt", "size":bytes.len(), "full":digest}), &mut wire);
            record(&json!({"type":"chunk", "idx":0}), &mut wire);
            record_bytes(bytes, &mut wire);
            record(&json!({"type":"file-end"}), &mut wire);
            record(&json!({"type":"done"}), &mut wire);
            let pin = RootPin::open(&root.0).expect("pin the test receive root");
            let (task, _mux, transport) = setup_full(&root.0, pin, wire, None, None, Some(recheck)).await;
            let result = task.join().await.unwrap();
            let landed = root.0.join("file.txt").exists();
            let controls = transport.controls.lock().unwrap().clone();
            (result, landed, controls)
        }

        #[tokio::test]
        async fn a_sync_whose_grant_holds_lands() {
            let (result, landed, controls) = sync_after(None, |_, _, _| {}).await;
            assert_eq!(result, Ok(()));
            assert!(landed);
            assert!(controls.is_empty(), "{controls:?}");
        }

        /// The ended sync wrote nothing and closed with the engine's reason.
        fn assert_ended(result: Result<(), String>, landed: bool, controls: Vec<Value>) {
            let why = result.expect_err("the sync must end");
            assert!(why.contains("files refused"), "{why}");
            assert_closed(why, landed, controls);
        }

        /// The sync closed with `why`, wrote nothing, and sent exactly that close.
        fn assert_closed(why: String, landed: bool, controls: Vec<Value>) {
            assert!(!landed, "nothing lands after the access ended");
            // The close carries the words and the code of the cause: the other
            // side reads the cause from the code, never from the words.
            assert_eq!(controls.len(), 1, "{controls:?}");
            assert_eq!(controls[0]["type"], "l2-close");
            assert_eq!(controls[0]["sid"], SID);
            assert_eq!(controls[0]["err"], why);
            assert!(controls[0]["code"].as_str().and_then(crate::refusal::Code::from_wire).is_some(), "{controls:?}");
        }

        #[tokio::test]
        async fn a_revoke_ends_a_running_sync() {
            let (result, landed, controls) = sync_after(None, |mesh, grant, _| {
                mesh.owner(tunlion_objects::Object::Revoke { grant });
            })
            .await;
            // End now on a live grant: the close says its owner ended it.
            let why = result.clone().expect_err("the sync must end");
            assert_eq!(
                crate::refusal::grant_ended_from_reason(&why),
                Some(("files".to_string(), crate::access_gate::GrantEnded::ByOwner)),
                "{why}"
            );
            assert_closed(why, landed, controls);
        }

        #[tokio::test]
        async fn a_grant_that_ends_ends_a_running_sync() {
            let end = crate::access_store::now_utc_secs() + 600;
            let (result, landed, controls) = sync_after(Some(end), |_, _, host| {
                host.now.store(end + 1, Ordering::SeqCst);
            })
            .await;
            // The grant reached its own end: the close says it ended, and when.
            let why = result.clone().expect_err("the sync must end");
            assert_eq!(
                crate::refusal::grant_ended_from_reason(&why),
                Some(("files".to_string(), crate::access_gate::GrantEnded::At(end))),
                "{why}"
            );
            assert_closed(why, landed, controls);
        }

        #[tokio::test]
        async fn the_never_switch_ends_a_running_sync() {
            let (result, landed, controls) = sync_after(None, |mesh, _, _| {
                mesh.owner(tunlion_objects::Object::Never { who: tunlion_objects::Grantee::All, verb: tunlion_objects::Verb::Files, on: tunlion_objects::Target::Device(ME) });
            })
            .await;
            assert_ended(result, landed, controls);
        }

        #[test]
        fn a_sync_that_may_delete_asks_for_folders() {
            assert_eq!(super::super::sync_verb(false), tunlion_access::Verb::Files);
            assert_eq!(super::super::sync_verb(true), tunlion_access::Verb::Folders);
        }

        #[tokio::test]
        async fn success_writes_verified_file_and_cleans_shared_stream() {
            let root = TempRoot::new();
            let bytes = b"sync lands this file";
            let digest = sha2::Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect::<String>();
            let chunk_digest = digest.clone();
            let mut wire = Vec::new();
            record(&json!({"type":"manifest", "files":[{
                "p":"nested/file.txt", "size":bytes.len(), "mtime":1,
                "full":digest, "chunks":[chunk_digest]
            }]}), &mut wire);
            record(&json!({"type":"file", "p":"nested/file.txt", "size":bytes.len(), "full":digest}), &mut wire);
            record(&json!({"type":"chunk", "idx":0}), &mut wire);
            record_bytes(bytes, &mut wire);
            record(&json!({"type":"file-end"}), &mut wire);
            record(&json!({"type":"done"}), &mut wire);
            let (task, mux, transport) = setup(&root.0, wire).await;
            assert_eq!(task.join().await.unwrap().unwrap(), ());
            assert_eq!(std::fs::read(root.0.join("nested/file.txt")).unwrap(), bytes);
            assert_eq!(mux.live_streams().await, 0, "normal completion cleans the shared SID");
            let replies = outgoing_json(&transport);
            assert_eq!(replies[0]["need"].as_array().unwrap().len(), 1);
            assert_eq!(replies[0]["need"][0]["p"], "nested/file.txt");
            assert_eq!(replies[1], json!({"type":"file-ack", "p":"nested/file.txt", "ok":true}));
            assert!(transport.controls.lock().unwrap().is_empty());
        }

        #[tokio::test]
        async fn unsafe_manifest_is_refused_and_cleans_shared_stream() {
            let root = TempRoot::new();
            let mut wire = Vec::new();
            record(&json!({"type":"manifest", "files":[{
                "p":"../escape", "size":0, "mtime":0, "full":"", "chunks":[]
            }]}), &mut wire);
            let (task, mux, transport) = setup(&root.0, wire).await;
            let result = task.join().await.unwrap();
            assert_eq!(result.unwrap_err(), "manifest names an unsafe path");
            assert_eq!(
                transport.controls.lock().unwrap().as_slice(),
                &[json!({"type":"l2-close", "sid":SID, "err":"manifest names an unsafe path"})]
            );
            assert_eq!(mux.live_streams().await, 0, "refusal cleans the shared SID");
            assert!(std::fs::read_dir(&root.0).unwrap().next().is_none());
        }

        #[tokio::test]
        async fn hash_mismatch_preserves_existing_file_and_reports_negative_ack() {
            let root = TempRoot::new();
            std::fs::write(root.0.join("file.txt"), b"original").unwrap();
            let bytes = b"tampered";
            let wrong_digest = sha2::Sha256::digest(b"different").iter()
                .map(|b| format!("{b:02x}")).collect::<String>();
            let mut wire = Vec::new();
            record(&json!({"type":"manifest", "files":[]}), &mut wire);
            record(&json!({"type":"file", "p":"file.txt", "size":bytes.len(), "full":wrong_digest}), &mut wire);
            record(&json!({"type":"chunk", "idx":0}), &mut wire);
            record_bytes(bytes, &mut wire);
            record(&json!({"type":"file-end"}), &mut wire);
            record(&json!({"type":"done"}), &mut wire);
            let (task, mux, transport) = setup(&root.0, wire).await;
            assert!(task.join().await.unwrap().is_ok());
            assert_eq!(std::fs::read(root.0.join("file.txt")).unwrap(), b"original");
            assert!(!root.0.join("file.txt.part").exists());
            let replies = outgoing_json(&transport);
            assert_eq!(replies[1]["type"], "file-ack");
            assert_eq!(replies[1]["ok"], false);
            assert_eq!(replies[1]["err"], "content hash mismatch after transfer");
            assert_eq!(mux.live_streams().await, 0);
            assert!(transport.controls.lock().unwrap().is_empty());
        }

        #[cfg(windows)]
        fn junction(target: &Path, link: &Path) -> bool {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            std::process::Command::new("cmd")
                .creation_flags(CREATE_NO_WINDOW)
                .arg("/C")
                .arg("mklink")
                .arg("/J")
                .arg(link)
                .arg(target)
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        }

        /// Required adversarial coverage must not silently skip: a runner that
        /// cannot create junctions/symlinks fails here with the missing
        /// capability named.
        #[cfg(windows)]
        fn require_junction(target: &Path, link: &Path) {
            assert!(
                junction(target, link),
                "required Windows coverage: mklink /J (junction creation) is unavailable"
            );
        }

        #[cfg(windows)]
        fn require_symlink(target: &Path, link: &Path) {
            assert!(
                std::os::windows::fs::symlink_file(target, link).is_ok(),
                "required Windows coverage: file symlink creation is unavailable"
            );
        }

        #[cfg(windows)]
        fn receive_wire(rel: &str, bytes: &[u8]) -> Vec<u8> {
            let digest = sha2::Sha256::digest(bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            let mut wire = Vec::new();
            record(&json!({"type":"manifest", "files":[]}), &mut wire);
            record(
                &json!({"type":"file", "p":rel, "size":bytes.len(), "full":digest}),
                &mut wire,
            );
            record(&json!({"type":"chunk", "idx":0}), &mut wire);
            record_bytes(bytes, &mut wire);
            record(&json!({"type":"file-end"}), &mut wire);
            record(&json!({"type":"done"}), &mut wire);
            wire
        }

        #[cfg(windows)]
        async fn receive_one(
            root: &Path,
            rel: &str,
            bytes: &[u8],
        ) -> (SyncServeTask, Arc<Mux>, Arc<CaptureTransport>) {
            setup(root, receive_wire(rel, bytes)).await
        }

        #[cfg(windows)]
        fn root_with_sub() -> (TempRoot, PathBuf) {
            let real = TempRoot::new();
            let sub = real.0.join("sub");
            std::fs::create_dir(&sub).unwrap();
            (real, sub)
        }

        #[cfg(windows)]
        #[tokio::test]
        async fn windows_receive_commits_a_new_file_and_replaces_an_existing_one() {
            let root = TempRoot::new();
            let bytes = b"first payload";
            let (task, mux, transport) = receive_one(&root.0, "file.txt", bytes).await;
            assert!(task.join().await.unwrap().is_ok());
            let replies = outgoing_json(&transport);
            assert_eq!(replies[1]["ok"], true, "replies: {replies:?}");
            assert_eq!(std::fs::read(root.0.join("file.txt")).unwrap(), bytes);
            assert!(!root.0.join("file.txt.part").exists());
            assert_eq!(mux.live_streams().await, 0);

            std::fs::write(root.0.join("file.txt"), b"old content").unwrap();
            let replacement = b"second payload, longer";
            let (task, mux, transport) = receive_one(&root.0, "file.txt", replacement).await;
            assert!(task.join().await.unwrap().is_ok());
            let replies = outgoing_json(&transport);
            assert_eq!(replies[1]["ok"], true, "replies: {replies:?}");
            assert_eq!(
                std::fs::read(root.0.join("file.txt")).unwrap(),
                replacement
            );
            assert!(!root.0.join("file.txt.part").exists());
            assert_eq!(mux.live_streams().await, 0);
        }

        #[cfg(windows)]
        #[tokio::test]
        async fn windows_receive_without_a_pinned_root_fails_closed() {
            let root = TempRoot::new();
            let bytes = b"must not be written";
            let pin = RootPin::path_only(&root.0);
            let (task, mux, transport) = setup_with_pin(
                &root.0,
                pin,
                receive_wire("file.txt", bytes),
                None,
                None,
            )
            .await;
            assert!(task.join().await.unwrap().is_ok());
            let replies = outgoing_json(&transport);
            assert_eq!(replies[1]["ok"], false);
            assert!(
                replies[1]["err"]
                    .as_str()
                    .unwrap()
                    .contains("requires a root pinned at admission"),
                "replies: {replies:?}"
            );
            assert!(!root.0.join("file.txt").exists());
            assert!(!root.0.join("file.txt.part").exists());
            assert_eq!(mux.live_streams().await, 0);
        }

        #[cfg(windows)]
        #[tokio::test]
        async fn windows_stale_part_is_never_adopted_and_cleanup_is_identity_bound() {
            let root = TempRoot::new();
            std::fs::write(root.0.join("file.txt.part"), b"stale staging").unwrap();
            let bytes = b"new bytes";
            let (task, mux, transport) = receive_one(&root.0, "file.txt", bytes).await;
            assert!(task.join().await.unwrap().is_ok());
            assert_eq!(
                std::fs::read(root.0.join("file.txt.part")).unwrap(),
                b"stale staging",
                "an existing .part is refused, never truncated or adopted"
            );
            assert!(!root.0.join("file.txt").exists());
            let replies = outgoing_json(&transport);
            assert_eq!(replies[1]["ok"], false);
            assert!(replies[1]["err"].as_str().unwrap().contains("exists"));
            assert_eq!(mux.live_streams().await, 0);
        }

        #[cfg(windows)]
        #[tokio::test]
        async fn windows_receive_refuses_a_junction_parent_with_the_pinned_walk_error() {
            let root = TempRoot::new();
            let outside = TempRoot::new();
            require_junction(&outside.0, &root.0.join("nested"));
            let bytes = b"confined";
            let (task, mux, transport) =
                receive_one(&root.0, "nested/file.txt", bytes).await;
            assert!(task.join().await.unwrap().is_ok());
            let replies = outgoing_json(&transport);
            assert_eq!(replies[1]["ok"], false);
            assert_eq!(
                replies[1]["err"].as_str().unwrap(),
                "refusing Windows sync path: a parent is a junction/symlink (reparse point)",
                "the PINNED walk names the junction, not a path-bounds fallback"
            );
            assert!(
                std::fs::read_dir(&outside.0).unwrap().next().is_none(),
                "nothing was created through the junction"
            );
            assert!(!root.0.join("nested/file.txt").exists());
            assert_eq!(mux.live_streams().await, 0);
            let _ = std::fs::remove_dir_all(&root.0);
        }

        #[cfg(windows)]
        #[tokio::test]
        async fn windows_replaced_root_path_before_staging_writes_only_to_the_pinned_root() {
            let (real, sub) = root_with_sub();
            let pin = RootPin::open(&sub).expect("pin the admitted root");
            let outside = TempRoot::new();
            // The path the config carries is now a junction outside the real
            // admitted directory. Any implementation that reopens the root by
            // path would write here; the pinned handle must not.
            let replaced = real.0.join("replaced");
            require_junction(&outside.0, &replaced);
            let bytes = b"pinned before staging";
            let (task, mux, transport) = setup_with_pin(
                &replaced,
                pin,
                receive_wire("file.txt", bytes),
                None,
                None,
            )
            .await;
            assert!(task.join().await.unwrap().is_ok());
            let replies = outgoing_json(&transport);
            assert_eq!(replies[1]["ok"], true, "replies: {replies:?}");
            assert_eq!(std::fs::read(sub.join("file.txt")).unwrap(), bytes);
            assert!(
                std::fs::read_dir(&outside.0).unwrap().next().is_none(),
                "the replaced root path was never written through"
            );
            assert_eq!(mux.live_streams().await, 0);
        }

        #[cfg(windows)]
        #[tokio::test]
        async fn windows_replaced_root_path_during_finalization_writes_only_to_the_pinned_root() {
            let (real, sub) = root_with_sub();
            let pin = RootPin::open(&sub).expect("pin the admitted root");
            let outside = TempRoot::new();
            let replaced = real.0.join("replaced");
            require_junction(&outside.0, &replaced);
            let bytes = b"pinned through finalization";
            let entered = Arc::new(Notify::new());
            let release = Arc::new(Notify::new());
            let (task, mux, transport) = setup_with_pin(
                &replaced,
                pin,
                receive_wire("file.txt", bytes),
                Some((entered.clone(), release.clone())),
                None,
            )
            .await;
            entered.notified().await;
            // The stage exists and the finalization is paused. The config path
            // is still the outside junction; the commit must use the pinned
            // parent, not that path.
            release.notify_one();

            assert!(task.join().await.unwrap().is_ok());
            let replies = outgoing_json(&transport);
            assert_eq!(replies[1]["ok"], true, "replies: {replies:?}");
            assert_eq!(std::fs::read(sub.join("file.txt")).unwrap(), bytes);
            assert!(
                std::fs::read_dir(&outside.0).unwrap().next().is_none(),
                "finalization used the pinned root, not the replaced path"
            );
            assert_eq!(mux.live_streams().await, 0);
        }

        #[cfg(windows)]
        #[tokio::test]
        async fn windows_parent_rename_after_staging_is_blocked_by_the_pinned_handle() {
            let root = TempRoot::new();
            std::fs::create_dir(root.0.join("nested")).unwrap();
            let bytes = b"parent pinned";
            let entered = Arc::new(Notify::new());
            let release = Arc::new(Notify::new());
            let (task, mux, transport) = setup_with_finalization_gate(
                &root.0,
                receive_wire("nested/file.txt", bytes),
                Some((entered.clone(), release.clone())),
            )
            .await;
            entered.notified().await;
            let error = std::fs::rename(root.0.join("nested"), root.0.join("nested-moved"))
                .expect_err("the pinned parent handle must block a rename");
            assert!(
                error.raw_os_error().is_some(),
                "the OS refused the rename: {error}"
            );
            release.notify_one();

            assert!(task.join().await.unwrap().is_ok());
            let replies = outgoing_json(&transport);
            assert_eq!(replies[1]["ok"], true, "replies: {replies:?}");
            assert_eq!(std::fs::read(root.0.join("nested/file.txt")).unwrap(), bytes);
            assert!(!root.0.join("nested-moved").exists());
            assert_eq!(mux.live_streams().await, 0);
        }

        #[cfg(windows)]
        #[tokio::test]
        async fn windows_two_level_ancestor_rename_is_blocked_by_the_retained_chain() {
            let root = TempRoot::new();
            std::fs::create_dir_all(root.0.join("nested/deep")).unwrap();
            let bytes = b"ancestors pinned";
            let entered = Arc::new(Notify::new());
            let release = Arc::new(Notify::new());
            let (task, mux, transport) = setup_with_finalization_gate(
                &root.0,
                receive_wire("nested/deep/file.txt", bytes),
                Some((entered.clone(), release.clone())),
            )
            .await;
            entered.notified().await;
            // `nested` is two levels above the staging file; the retained chain
            // (root + nested + deep) must block renaming it.
            let error = std::fs::rename(root.0.join("nested"), root.0.join("nested-moved"))
                .expect_err("the retained ancestor HANDLE must block the rename");
            assert!(
                error.raw_os_error().is_some(),
                "the OS refused the ancestor rename: {error}"
            );
            release.notify_one();

            assert!(task.join().await.unwrap().is_ok());
            let replies = outgoing_json(&transport);
            assert_eq!(replies[1]["ok"], true, "replies: {replies:?}");
            assert_eq!(
                std::fs::read(root.0.join("nested/deep/file.txt")).unwrap(),
                bytes
            );
            assert!(!root.0.join("nested-moved").exists());
            assert_eq!(mux.live_streams().await, 0);
        }

        #[cfg(windows)]
        #[tokio::test]
        async fn windows_staging_name_replacement_is_blocked_until_commit() {
            let root = TempRoot::new();
            let bytes = b"stage pinned";
            let entered = Arc::new(Notify::new());
            let release = Arc::new(Notify::new());
            let (task, mux, transport) = setup_with_finalization_gate(
                &root.0,
                receive_wire("file.txt", bytes),
                Some((entered.clone(), release.clone())),
            )
            .await;
            entered.notified().await;
            let error = std::fs::rename(root.0.join("file.txt.part"), root.0.join("other.part"))
                .expect_err("the open staging handle must block a rename");
            assert!(
                error.raw_os_error().is_some(),
                "the OS refused the rename: {error}"
            );
            release.notify_one();

            assert!(task.join().await.unwrap().is_ok());
            let replies = outgoing_json(&transport);
            assert_eq!(replies[1]["ok"], true, "replies: {replies:?}");
            assert_eq!(std::fs::read(root.0.join("file.txt")).unwrap(), bytes);
            assert!(!root.0.join("other.part").exists());
            assert_eq!(mux.live_streams().await, 0);
        }

        #[cfg(windows)]
        #[tokio::test]
        async fn windows_staging_hardlink_or_rename_out_of_the_parent_is_not_an_escape() {
            let root = TempRoot::new();
            let outside = TempRoot::new();
            let bytes = b"staged content";
            let entered = Arc::new(Notify::new());
            let release = Arc::new(Notify::new());
            let (task, mux, transport) = setup_with_finalization_gate(
                &root.0,
                receive_wire("file.txt", bytes),
                Some((entered.clone(), release.clone())),
            )
            .await;
            entered.notified().await;
            // A rename out of the pinned parent must be refused; a hard link
            // is a second name for the SAME verified inode and cannot change
            // what finalization commits.
            let moved = std::fs::rename(
                root.0.join("file.txt.part"),
                outside.0.join("file.txt.part"),
            );
            assert!(moved.is_err(), "the pinned staging name cannot be moved out");
            let linked = std::fs::hard_link(
                root.0.join("file.txt.part"),
                outside.0.join("stolen.bin"),
            );
            release.notify_one();

            assert!(task.join().await.unwrap().is_ok());
            let replies = outgoing_json(&transport);
            assert_eq!(replies[1]["ok"], true, "replies: {replies:?}");
            assert_eq!(std::fs::read(root.0.join("file.txt")).unwrap(), bytes);
            if linked.is_ok() {
                assert_eq!(
                    std::fs::read(outside.0.join("stolen.bin")).unwrap(),
                    bytes,
                    "the extra name points at the same verified content, not an escape"
                );
            }
            assert_eq!(mux.live_streams().await, 0);
        }

        #[cfg(windows)]
        #[tokio::test]
        async fn windows_receive_refuses_a_destination_link_without_writing_through_it() {
            let root = TempRoot::new();
            let outside = TempRoot::new();
            let outside_file = outside.0.join("outside.txt");
            std::fs::write(&outside_file, b"outside remains").unwrap();
            require_symlink(&outside_file, &root.0.join("file.txt"));
            let bytes = b"new content";
            let (task, mux, transport) = receive_one(&root.0, "file.txt", bytes).await;
            assert!(task.join().await.unwrap().is_ok());
            assert_eq!(
                std::fs::read(&outside_file).unwrap(),
                b"outside remains",
                "the link target was never written through"
            );
            assert!(
                std::fs::symlink_metadata(root.0.join("file.txt"))
                    .unwrap()
                    .file_type()
                    .is_symlink(),
                "the refused receive left the destination link in place"
            );
            let replies = outgoing_json(&transport);
            assert_eq!(replies[1]["ok"], false);
            assert_eq!(mux.live_streams().await, 0);
        }

        #[cfg(unix)]
        #[tokio::test]
        async fn planted_part_symlink_is_not_removed_or_followed() {
            let root = TempRoot::new();
            let outside = TempRoot::new();
            let outside_file = outside.0.join("outside.bin");
            std::fs::write(&outside_file, b"outside must remain unchanged").unwrap();
            let part = root.0.join("file.txt.part");
            std::os::unix::fs::symlink(&outside_file, &part).unwrap();

            let bytes = b"payload";
            let digest = sha2::Sha256::digest(bytes).iter()
                .map(|b| format!("{b:02x}")).collect::<String>();
            let mut wire = Vec::new();
            record(&json!({"type":"manifest", "files":[]}), &mut wire);
            record(&json!({"type":"file", "p":"file.txt", "size":bytes.len(), "full":digest}), &mut wire);
            record(&json!({"type":"chunk", "idx":0}), &mut wire);
            record_bytes(bytes, &mut wire);
            record(&json!({"type":"file-end"}), &mut wire);
            record(&json!({"type":"done"}), &mut wire);

            let (task, mux, transport) = setup(&root.0, wire).await;
            assert!(task.join().await.unwrap().is_ok());
            assert_eq!(std::fs::read(&outside_file).unwrap(), b"outside must remain unchanged");
            assert!(std::fs::symlink_metadata(&part).unwrap().file_type().is_symlink());
            assert!(!root.0.join("file.txt").exists());
            let replies = outgoing_json(&transport);
            assert_eq!(replies[1]["type"], "file-ack");
            assert_eq!(replies[1]["ok"], false);
            assert_eq!(mux.live_streams().await, 0);
        }

        #[tokio::test]
        async fn cancellation_during_hash_finalization_preserves_target_and_withholds_success_ack() {
            let root = TempRoot::new();
            std::fs::write(root.0.join("file.txt"), b"initial").unwrap();
            let bytes = b"updated";
            let digest = sha2::Sha256::digest(bytes).iter()
                .map(|b| format!("{b:02x}")).collect::<String>();
            let mut wire = Vec::new();
            record(&json!({"type":"manifest", "files":[]}), &mut wire);
            record(&json!({"type":"file", "p":"file.txt", "size":bytes.len(), "full":digest}), &mut wire);
            record(&json!({"type":"chunk", "idx":0}), &mut wire);
            record_bytes(bytes, &mut wire);
            record(&json!({"type":"file-end"}), &mut wire);
            record(&json!({"type":"done"}), &mut wire);

            let entered = Arc::new(Notify::new());
            let release = Arc::new(Notify::new());
            let (task, mux, transport) = setup_with_finalization_gate(
                &root.0,
                wire,
                Some((entered.clone(), release.clone())),
            ).await;
            entered.notified().await;
            task.cancel();
            release.notify_one();

            assert_eq!(task.join().await.unwrap().unwrap_err(), "sync cancelled");
            assert_eq!(std::fs::read(root.0.join("file.txt")).unwrap(), b"initial");
            assert!(!root.0.join("file.txt.part").exists());
            let replies = outgoing_json(&transport);
            assert_eq!(replies[1]["type"], "file-ack");
            assert_eq!(replies[1]["ok"], false);
            assert_eq!(replies[1]["err"], "sync cancelled");
            assert_eq!(mux.live_streams().await, 0);
        }

        #[cfg(any(unix, windows))]
        #[tokio::test]
        async fn cancellation_after_stage_creation_cleans_stage_and_retry_succeeds() {
            let root = TempRoot::new();
            let bytes = b"retry after cancelled stage";
            let digest = sha2::Sha256::digest(bytes).iter()
                .map(|b| format!("{b:02x}")).collect::<String>();
            let mut first_wire = Vec::new();
            record(&json!({"type":"manifest", "files":[]}), &mut first_wire);
            record(&json!({"type":"file", "p":"retry.txt", "size":bytes.len(), "full":digest}), &mut first_wire);
            record(&json!({"type":"chunk", "idx":0}), &mut first_wire);
            record_bytes(bytes, &mut first_wire);
            record(&json!({"type":"file-end"}), &mut first_wire);
            record(&json!({"type":"done"}), &mut first_wire);

            let entered = Arc::new(Notify::new());
            let release = Arc::new(Notify::new());
            let (task, mux, transport) = setup_with_staging_gate(
                &root.0,
                first_wire,
                Some((entered.clone(), release.clone())),
            ).await;
            entered.notified().await;
            task.cancel();
            release.notify_one();
            // Mid-file cancellation is terminal: the per-file negative ack is
            // sent, then the serve loop aborts with the cancellation error
            // instead of reinterpreting the file's unread payload records as
            // top-level protocol messages.
            assert_eq!(task.join().await.unwrap().unwrap_err(), "sync cancelled");
            assert!(!root.0.join("retry.txt.part").exists());
            assert!(!root.0.join("retry.txt").exists());
            assert_eq!(mux.live_streams().await, 0);
            let first_ack = outgoing_json(&transport);
            assert_eq!(first_ack[1]["type"], "file-ack");
            assert_eq!(first_ack[1]["ok"], false);
            assert_eq!(first_ack[1]["err"], "sync cancelled");
            assert_eq!(first_ack.len(), 2, "cancellation must not acknowledge success");

            let mut retry_wire = Vec::new();
            record(&json!({"type":"manifest", "files":[]}), &mut retry_wire);
            record(&json!({"type":"file", "p":"retry.txt", "size":bytes.len(), "full":digest}), &mut retry_wire);
            record(&json!({"type":"chunk", "idx":0}), &mut retry_wire);
            record_bytes(bytes, &mut retry_wire);
            record(&json!({"type":"file-end"}), &mut retry_wire);
            record(&json!({"type":"done"}), &mut retry_wire);

            let (retry, retry_mux, retry_transport) = setup(&root.0, retry_wire).await;
            assert!(retry.join().await.unwrap().is_ok());
            assert_eq!(std::fs::read(root.0.join("retry.txt")).unwrap(), bytes);
            assert!(!root.0.join("retry.txt.part").exists());
            let retry_ack = outgoing_json(&retry_transport);
            assert_eq!(retry_ack[1], json!({"type":"file-ack", "p":"retry.txt", "ok":true}));
            assert_eq!(retry_mux.live_streams().await, 0);
        }

        #[cfg(unix)]
        #[tokio::test]
        async fn parent_swap_to_outside_symlink_is_refused_by_final_rename() {
            let root = TempRoot::new();
            let outside = TempRoot::new();
            let nested = root.0.join("nested");
            std::fs::create_dir(&nested).unwrap();
            let bytes = b"confined";
            let digest = sha2::Sha256::digest(bytes).iter()
                .map(|b| format!("{b:02x}")).collect::<String>();
            let mut wire = Vec::new();
            record(&json!({"type":"manifest", "files":[]}), &mut wire);
            record(&json!({"type":"file", "p":"nested/file.txt", "size":bytes.len(), "full":digest}), &mut wire);
            record(&json!({"type":"chunk", "idx":0}), &mut wire);
            record_bytes(bytes, &mut wire);
            record(&json!({"type":"file-end"}), &mut wire);
            record(&json!({"type":"done"}), &mut wire);

            let entered = Arc::new(Notify::new());
            let release = Arc::new(Notify::new());
            let (task, mux, transport) = setup_with_finalization_gate(
                &root.0,
                wire,
                Some((entered.clone(), release.clone())),
            ).await;
            entered.notified().await;
            let displaced = root.0.join("nested-displaced");
            std::fs::rename(&nested, &displaced).unwrap();
            std::os::unix::fs::symlink(&outside.0, &nested).unwrap();
            release.notify_one();

            assert!(task.join().await.unwrap().is_ok());
            assert!(std::fs::read_dir(&outside.0).unwrap().next().is_none());
            // The staging entry remains in the directory handle opened before
            // the swap; the final target name must not be committed there.
            assert!(displaced.join("file.txt.part").exists());
            assert!(!displaced.join("file.txt").exists());
            let replies = outgoing_json(&transport);
            assert_eq!(replies[1]["type"], "file-ack");
            assert_eq!(replies[1]["ok"], false);
            assert_eq!(mux.live_streams().await, 0);
        }

        #[cfg(unix)]
        #[test]
        fn safe_final_rename_replaces_final_symlink_without_following_it() {
            let root = TempRoot::new();
            let outside = TempRoot::new();
            let outside_file = outside.0.join("outside.txt");
            std::fs::write(&outside_file, b"outside remains").unwrap();
            std::fs::write(root.0.join("file.txt.part"), b"new content").unwrap();
            std::os::unix::fs::symlink(&outside_file, root.0.join("file.txt")).unwrap();
            let source = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(root.0.join("file.txt.part"))
                .unwrap();

            crate::mount_proto::safe_rename_beneath(
                &root.0,
                Path::new("file.txt.part"),
                Path::new("file.txt"),
                &source,
            ).unwrap();

            assert_eq!(std::fs::read(root.0.join("file.txt")).unwrap(), b"new content");
            assert_eq!(std::fs::read(outside_file).unwrap(), b"outside remains");
        }

        #[tokio::test]
        async fn cancellation_closes_and_cleans_an_idle_stream() {
            let root = TempRoot::new();
            let (task, mux, transport) = setup(&root.0, Vec::new()).await;
            task.cancel();
            let result = task.join().await.unwrap();
            assert_eq!(result.unwrap_err(), "sync cancelled");
            assert_eq!(
                transport.controls.lock().unwrap().as_slice(),
                &[json!({"type":"l2-close", "sid":SID, "err":"sync cancelled"})]
            );
            assert_eq!(mux.live_streams().await, 0, "cancel cleans the shared SID");
        }

        #[tokio::test]
        async fn dropping_owner_requests_cancellation_and_cleans_stream() {
            let root = TempRoot::new();
            let (task, mux, transport) = setup(&root.0, Vec::new()).await;
            drop(task);
            tokio::time::timeout(Duration::from_secs(1), async {
                while mux.live_streams().await != 0 {
                    tokio::task::yield_now().await;
                }
            }).await.expect("dropping the owner must not leave the receiver detached");
            assert_eq!(
                transport.controls.lock().unwrap().as_slice(),
                &[json!({"type":"l2-close", "sid":SID, "err":"sync cancelled"})]
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conn::{Link, Presence};
    use crate::host::{HostServices, NoHost, NoLog};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Mutex;
    use std::time::Duration;

    /// Sets its flag when dropped: proof that an aborted task's future was
    /// actually torn down rather than left parked.
    struct DropFlag(Arc<AtomicBool>);

    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn bounded_join_aborts_a_task_parked_forever() {
        let dropped = Arc::new(AtomicBool::new(false));
        let guard = DropFlag(dropped.clone());
        // A served sync task stuck on a write that never completes.
        let handle = tokio::spawn(async move {
            let _guard = guard;
            std::future::pending::<()>().await;
            Ok::<(), String>(())
        });
        let bound = Duration::from_millis(100);
        let started = filament_transport::clock::Instant::now();
        let outcome = join_bounded(handle, bound).await;
        let waited = started.elapsed();
        assert!(
            matches!(outcome, BoundedJoin::Aborted),
            "a parked task must be reported aborted, got {outcome:?}"
        );
        assert!(waited >= bound, "the join waited out its bound ({waited:?})");
        assert!(
            waited < Duration::from_secs(2),
            "the join returned within the bound, not when the task finished ({waited:?})"
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while !dropped.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the aborted task's future is dropped");
    }

    #[tokio::test]
    async fn bounded_join_returns_a_finished_task_result() {
        let handle = tokio::spawn(async { Err::<(), String>("refused".into()) });
        match join_bounded(handle, Duration::from_secs(5)).await {
            BoundedJoin::Joined(Ok(result)) => assert_eq!(result, Err("refused".to_string())),
            other => panic!("a finished task is joined with its result, got {other:?}"),
        }
    }

    const PID: &str = "sync-peer";
    const SID: u32 = l2::L2_SID_BASE + 7;
    const DEVICE: [u8; 32] = [7; 32];
    const USER: [u8; 32] = [3; 32];
    const OUTSIDE: &str = "remote dir is outside this device's drop directory";

    #[derive(Default)]
    struct CaptureTransport {
        controls: Mutex<Vec<Value>>,
    }

    #[async_trait::async_trait]
    impl Transport for CaptureTransport {
        async fn send_control(&self, msg: &Value) -> anyhow::Result<()> {
            self.controls.lock().unwrap().push(msg.clone());
            Ok(())
        }
        async fn send_frame(&self, _sid: u32, _offset: u64, _payload: &[u8]) -> anyhow::Result<()> {
            Ok(())
        }
        async fn flush(&self) -> anyhow::Result<()> {
            Ok(())
        }
        fn max_payload(&self) -> usize {
            64 * 1024
        }
        fn is_alive(&self) -> bool {
            true
        }
        fn is_dead(&self) -> bool {
            false
        }
        // This end answers, so the peer's opens (L2_SID_BASE | n) are in the peer's half.
        fn sid_answerer(&self) -> bool {
            true
        }
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
    }

    fn controls(t: &CaptureTransport) -> Vec<Value> {
        t.controls.lock().unwrap().clone()
    }

    /// What the access store on this test device holds for the peer.
    #[derive(Clone)]
    enum Verdict {
        /// A grant for files.
        Allow,
        /// A grant for folders (what a sync that may delete asks).
        AllowFolders,
        /// No grant at all.
        NoGrant,
    }

    /// This device: a real access store on disk with the peer `DEVICE`
    /// enrolled, and a files grant when the test asks for one. The decision is
    /// the access engine's, as in the daemon.
    struct TestHost {
        mesh: crate::access_gate::test_store::TestMesh,
        consent: Mutex<Vec<(String, String)>>,
        /// How many access decisions ran (each reads this device's key once).
        decisions: AtomicU64,
    }

    impl TestHost {
        fn new(_authoritative: bool, verdict: Verdict) -> Arc<Self> {
            let mesh = crate::access_gate::test_store::TestMesh::new([0x51; 32], &[DEVICE]);
            match verdict {
                Verdict::Allow => {
                    mesh.grant(DEVICE, tunlion_objects::Verb::Files);
                }
                Verdict::AllowFolders => {
                    mesh.grant(DEVICE, tunlion_objects::Verb::Folders);
                }
                Verdict::NoGrant => {}
            }
            Arc::new(Self { mesh, consent: Mutex::new(Vec::new()), decisions: AtomicU64::new(0) })
        }

        /// One entry per access decision that ran.
        fn gates(&self) -> Vec<()> {
            vec![(); self.decisions.load(Ordering::Relaxed) as usize]
        }

        fn consent(&self) -> Vec<(String, String)> {
            self.consent.lock().unwrap().clone()
        }
    }

    #[async_trait::async_trait]
    impl HostServices for TestHost {
        fn now_secs(&self) -> u64 {
            crate::access_store::now_utc_secs()
        }
        fn settings_get_str(&self, key: &str) -> Option<String> {
            NoHost.settings_get_str(key)
        }
        fn pairings(&self) -> Vec<crate::recv::store::Pairing> { NoHost.pairings() }
        fn is_self_uid(&self, a: &str, b: Option<&str>) -> bool {
            NoHost.is_self_uid(a, b)
        }
        fn rejoin_unwarned(&self) -> Duration {
            NoHost.rejoin_unwarned()
        }
        fn relay_banner(&self) -> String {
            NoHost.relay_banner()
        }
        fn relay_forbidden(&self) -> bool {
            NoHost.relay_forbidden()
        }
        fn channel_of(&self, secret: &str) -> String {
            NoHost.channel_of(secret)
        }
        fn fleet_rv_present(&self) -> bool {
            false
        }
        fn config_dir(&self) -> PathBuf {
            self.mesh.dir.clone()
        }
        fn device_pubkey_bytes(&self) -> Option<[u8; 32]> {
            self.decisions.fetch_add(1, Ordering::Relaxed);
            Some(self.mesh.me)
        }
        fn enqueue_request_if_requestable(&self, peer: &str, _device: [u8; 32], capability: &str) {
            self.consent
                .lock()
                .unwrap()
                .push((peer.to_string(), capability.to_string()));
        }
    }

    async fn connection(
        host: Arc<TestHost>,
        t: Arc<CaptureTransport>,
        trusted: bool,
        transport: bool,
        verified: Option<&str>,
    ) -> (Conn, tokio::net::TcpStream) {
        let (sio, far) = filament_signal::Client::loopback().await.unwrap();
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let link_transport: Option<Arc<dyn Transport>> =
            if transport { Some(t.clone()) } else { None };
        let mut conn = Conn::for_command(
            filament_transport::TransportContext::default(),
            "http://127.0.0.1:9",
            sio,
            tx,
            "me".into(),
            false,
            None,
            false,
            false,
            Arc::new(NoLog),
            host.clone(),
        );
        conn.links.insert(
            PID.into(),
            Link {
                peer: None,
                info: json!({"id": PID}),
                name: "untrusted display name".into(),
                uid: None,
                transport: link_transport,
                generation: 1,
                source: Default::default(),
                attempt: None,
                attempts: 0,
                trusted,
                expected_secret: None,
                lan_binding: None,
                // Avoid ambient device-record/consent I/O: the gate is keyed by
                // the resolved device key, not the display name.
                verified_name: verified.map(str::to_string),
                presence: Presence::Ready,
                direct: true,
                direct_route: "direct-quic".into(),
                established_at: None,
                peer_daemon: false,
                identity_device_pub: Some(DEVICE),
                announced_device_pub: None,
                transport_id: crate::conn::next_transport_id(),
                pair_proof_answered_epoch: None,
                identity_user_pub: Some(USER),
                identity_binding: filament_cap::capability::BindingStrength::Proven,
                identity_state: filament_cap::capability::IdentityState::Resolved,
                identity_cert_expires: Some(1000),
                identity_proven_fps: None,
                principal_kind: filament_cap::capability::PrincipalKind::OwnerDevice,
                host,
            },
        );
        (conn, far)
    }

    fn open(root: &str, sid: u32) -> Value {
        json!({"type": "sync-open", "sid": sid, "root": root})
    }

    struct Share(PathBuf);
    impl Share {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "tunlion-sync-recv-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Share {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn symlink(target: &Path, link: &Path) -> std::io::Result<()> {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target, link)
        }
        #[cfg(windows)]
        {
            if target.is_dir() {
                std::os::windows::fs::symlink_dir(target, link)
            } else {
                std::os::windows::fs::symlink_file(target, link)
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (target, link);
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "no symlink support on this platform",
            ))
        }
    }

    #[cfg(windows)]
    fn win_junction(target: &Path, link: &Path) {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let ok = std::process::Command::new("cmd")
            .creation_flags(CREATE_NO_WINDOW)
            .arg("/C")
            .arg("mklink")
            .arg("/J")
            .arg(link)
            .arg(target)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        assert!(
            ok,
            "required Windows coverage: mklink /J (junction creation) is unavailable"
        );
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_admission_refuses_an_ancestor_junction_root() {
        let share = Share::new();
        let outside = Share::new();
        win_junction(&outside.0, &share.0.join("anc"));
        let t = Arc::new(CaptureTransport::default());
        let host = TestHost::new(false, Verdict::Allow);
        let (mut conn, _far) = connection(host, t.clone(), true, true, Some("phone")).await;
        let mut muxes = MuxMap::new();
        let out = admit_sync_open(&mut conn, PID, &open("anc/sub", SID), &mut muxes, &share.0).await;
        let SyncAdmission::Refused(r) = out else {
            panic!("an ancestor junction must be refused, not admitted");
        };
        assert_eq!(
            r.reason, "remote dir is outside this device's drop directory",
            "a junction root keeps the historical outside-drop wire reason"
        );
        assert!(
            std::fs::read_dir(&outside.0).unwrap().next().is_none(),
            "nothing was created through the ancestor junction"
        );
        assert!(!share.0.join("anc/sub").exists());
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_admission_creates_a_missing_root_relative_to_the_drop_dir() {
        let share = Share::new();
        let t = Arc::new(CaptureTransport::default());
        let host = TestHost::new(false, Verdict::Allow);
        let (mut conn, _far) = connection(host, t.clone(), true, true, Some("phone")).await;
        let mut muxes = MuxMap::new();
        let out = admit_sync_open(&mut conn, PID, &open("new/deep", SID), &mut muxes, &share.0).await;
        let SyncAdmission::Accepted(a) = out else {
            panic!("a valid trusted open must be admitted");
        };
        assert!(share.0.join("new/deep").is_dir());
        assert_eq!(a.root, share.0.join("new/deep").canonicalize().unwrap());
    }

    #[tokio::test]
    async fn admitted_open_acks_the_canonical_root_on_the_shared_mux() {
        let share = Share::new();
        let t = Arc::new(CaptureTransport::default());
        let host = TestHost::new(false, Verdict::Allow);
        let (mut conn, _far) = connection(host.clone(), t.clone(), true, true, Some("phone")).await;
        let mut muxes = MuxMap::new();

        let out = admit_sync_open(&mut conn, PID, &open("inbox", SID), &mut muxes, &share.0).await;
        let SyncAdmission::Accepted(a) = out else {
            panic!("a valid trusted open must be admitted");
        };
        assert_eq!(a.sid, SID);
        assert_eq!(
            a.who, "phone",
            "the pre-resolution verified name is the success label"
        );
        assert_eq!(a.root, share.0.join("inbox").canonicalize().unwrap());
        assert!(!a.dry_run);
        assert!(!a.delete);
        assert_eq!(
            controls(&t),
            vec![json!({
                "type": "sync-open-ack",
                "sid": SID,
                "dest": a.root.display().to_string(),
            })]
        );
        let mux = muxes.get(PID).expect("the shared mux entry is created");
        assert!(
            Arc::ptr_eq(mux, &a.mux),
            "admission must reuse the caller's mux"
        );
        assert!(mux.live_sids().await.contains(&SID));
        assert_eq!(host.gates().len(), 1, "one access decision");
        mux.drop_stream(SID).await;
    }

    #[tokio::test]
    async fn a_refused_open_returns_the_engine_reason_and_the_park_inputs() {
        let share = Share::new();
        let t = Arc::new(CaptureTransport::default());
        let host = TestHost::new(false, Verdict::NoGrant);
        let (mut conn, _far) = connection(host.clone(), t.clone(), true, true, Some("phone")).await;
        let mut muxes = MuxMap::new();

        // This tests only the admission-to-caller park inputs; the caller
        // decides whether to park, or raise the request and send the close.
        let out = admit_sync_open(&mut conn, PID, &open("inbox", SID), &mut muxes, &share.0).await;
        let SyncAdmission::Denied(d) = out else {
            panic!("a refused open must reach the caller for parking");
        };
        assert_eq!(d.sid, SID);
        assert!(d.reason.contains("files refused: no grant allows it"), "{}", d.reason);
        assert_eq!(d.park.sid, SID);
        assert_eq!(d.park.reason, d.reason);
        assert_eq!(d.err(), format!("not authorized: {}", d.reason));
        assert!(controls(&t).is_empty(), "the caller sends the close");
        assert!(muxes.is_empty(), "a denied open registers nothing");
        assert!(
            host.consent().is_empty(),
            "consent stays the caller's decision, not admission's"
        );
        assert_eq!(host.gates().len(), 1);
    }

    /// The pair secret on a link is not authority: a trusted (pair-proven)
    /// link with no grant is refused, and an untrusted link whose identity is
    /// proven is admitted by its grant.
    #[tokio::test]
    async fn trust_on_the_link_is_not_authority_a_grant_is() {
        let share = Share::new();
        let refused = TestHost::new(false, Verdict::NoGrant);
        let t = Arc::new(CaptureTransport::default());
        let (mut conn, _far) = connection(refused.clone(), t.clone(), true, true, Some("phone")).await;
        let mut muxes = MuxMap::new();
        let out = admit_sync_open(&mut conn, PID, &open("inbox", SID), &mut muxes, &share.0).await;
        assert!(matches!(out, SyncAdmission::Denied(_)), "pair trust alone admits nothing");

        let granted = TestHost::new(false, Verdict::Allow);
        let t = Arc::new(CaptureTransport::default());
        let (mut conn, _far) = connection(granted.clone(), t.clone(), false, true, Some("phone")).await;
        let mut muxes = MuxMap::new();
        let out = admit_sync_open(&mut conn, PID, &open("inbox", SID), &mut muxes, &share.0).await;
        assert!(matches!(out, SyncAdmission::Accepted(_)), "a proven key with a grant is admitted");
    }

    #[tokio::test]
    async fn malformed_sid_and_missing_sid_are_ignored_without_gating() {
        let share = Share::new();
        let t = Arc::new(CaptureTransport::default());
        let host = TestHost::new(false, Verdict::Allow);
        let (mut conn, _far) = connection(host.clone(), t.clone(), true, true, None).await;
        let mut muxes = MuxMap::new();

        let frames = [
            json!({}),
            json!([]),
            json!({"type": "sync-open"}),
            json!({"type": "sync-open", "sid": 1}),
            json!({"type": "sync-open", "sid": u32::MAX as u64 + 1}),
            json!({"type": "sync-open", "sid": "7"}),
            json!({"type": "sync-open", "sid": null}),
        ];
        for frame in frames {
            let out = admit_sync_open(&mut conn, PID, &frame, &mut muxes, &share.0).await;
            assert!(
                matches!(out, SyncAdmission::Ignored),
                "malformed sid must be ignored: {frame}"
            );
        }
        assert!(controls(&t).is_empty(), "no close for an unaddressable sid");
        assert!(muxes.is_empty(), "no mux entry for an unaddressable sid");
        assert!(host.gates().is_empty(), "the gate must not run");
    }

    #[tokio::test]
    async fn missing_transport_is_ignored_before_any_gate() {
        let share = Share::new();
        let t = Arc::new(CaptureTransport::default());
        let host = TestHost::new(false, Verdict::Allow);
        let (mut conn, _far) = connection(host.clone(), t.clone(), true, false, None).await;
        let mut muxes = MuxMap::new();

        let out = admit_sync_open(&mut conn, PID, &open("inbox", SID), &mut muxes, &share.0).await;
        assert!(matches!(out, SyncAdmission::Ignored));
        assert!(controls(&t).is_empty());
        assert!(muxes.is_empty());
        assert!(host.gates().is_empty());
    }

    #[tokio::test]
    async fn traversal_and_absolute_roots_refuse_before_authorization() {
        let share = Share::new();
        let outside = Share::new();
        let outside_abs = outside.0.to_string_lossy().into_owned();
        let requests = [outside_abs.as_str(), "../escape", "..", "/"];
        for request in requests {
            let t = Arc::new(CaptureTransport::default());
            let host = TestHost::new(false, Verdict::Allow);
            let (mut conn, _far) = connection(host.clone(), t.clone(), true, true, None).await;
            let mut muxes = MuxMap::new();

            let out =
                admit_sync_open(&mut conn, PID, &open(request, SID), &mut muxes, &share.0).await;
            let SyncAdmission::Refused(r) = out else {
                panic!("root {request:?} must be refused by path bounds");
            };
            assert_eq!(r.sid, SID);
            assert_eq!(r.reason, OUTSIDE, "moved path_bounds supplies the reason");
            assert_eq!(
                r.close,
                json!({"type": "l2-close", "sid": SID, "err": OUTSIDE})
            );
            assert!(
                host.gates().is_empty(),
                "bounds must run before authorization for {request:?}"
            );
            assert!(muxes.is_empty());
            assert!(controls(&t).is_empty(), "the caller sends the refusal");
        }
    }

    #[tokio::test]
    async fn symlinked_root_escape_refuses_before_authorization() {
        let share = Share::new();
        let outside = Share::new();
        let link = share.0.join("escape");
        #[cfg(any(unix, windows))]
        symlink(&outside.0, &link).unwrap_or_else(|e| {
            panic!(
                "must create the directory-symlink escape fixture ({link:?} -> {:?}): {e}. \
                 On Windows enable Developer Mode or grant SeCreateSymbolicLinkPrivilege; \
                 supported CI targets must run this arm, not skip it.",
                outside.0
            )
        });
        #[cfg(not(any(unix, windows)))]
        {
            eprintln!("note: this platform has no directory symlinks; symlink escape arm skipped");
            return;
        }
        assert_eq!(
            link.canonicalize().unwrap(),
            outside.0.canonicalize().unwrap(),
            "the escape fixture must resolve to the outside directory"
        );
        let t = Arc::new(CaptureTransport::default());
        let host = TestHost::new(false, Verdict::Allow);
        let (mut conn, _far) = connection(host.clone(), t.clone(), true, true, None).await;
        let mut muxes = MuxMap::new();

        let out = admit_sync_open(&mut conn, PID, &open("escape", SID), &mut muxes, &share.0).await;
        let SyncAdmission::Refused(r) = out else {
            panic!("a symlinked root escape must be refused");
        };
        assert_eq!(r.reason, OUTSIDE);
        assert_eq!(
            r.close,
            json!({"type": "l2-close", "sid": SID, "err": OUTSIDE})
        );
        assert!(host.gates().is_empty());
        assert!(muxes.is_empty());
    }

    #[tokio::test]
    async fn capacity_and_collision_do_not_ack_or_replace() {
        let share = Share::new();

        // Capacity is checked before registration, so not even the stream that
        // was under the cap gets acked.
        let t = Arc::new(CaptureTransport::default());
        let host = TestHost::new(false, Verdict::Allow);
        let (mut conn, _far) = connection(host, t.clone(), true, true, None).await;
        let mux = Mux::new(t.clone(), conn.host.clone());
        for i in 0..l2::MAX_STREAMS_PER_LINK {
            assert!(mux
                .register_stream(l2::L2_SID_BASE + i as u32)
                .await
                .is_some());
        }
        let mut muxes = MuxMap::from([(PID.to_string(), mux.clone())]);
        let out = admit_sync_open(&mut conn, PID, &open("inbox", SID), &mut muxes, &share.0).await;
        let SyncAdmission::Refused(r) = out else {
            panic!("a full mux must refuse");
        };
        assert_eq!(r.reason, "too many streams");
        assert_eq!(
            r.close,
            json!({"type": "l2-close", "sid": SID, "err": "too many streams"})
        );
        assert!(controls(&t).is_empty(), "capacity must not ack");
        assert_eq!(mux.live_sids().await.len(), l2::MAX_STREAMS_PER_LINK);

        // A live sid is never displaced, and the existing stream keeps its pipe.
        let t = Arc::new(CaptureTransport::default());
        let host = TestHost::new(false, Verdict::Allow);
        let (mut conn, _far) = connection(host, t.clone(), true, true, None).await;
        let mux = Mux::new(t.clone(), conn.host.clone());
        let mut existing = mux.register_stream(SID).await.unwrap();
        let mut muxes = MuxMap::from([(PID.to_string(), mux.clone())]);
        let out = admit_sync_open(&mut conn, PID, &open("inbox", SID), &mut muxes, &share.0).await;
        let SyncAdmission::Refused(r) = out else {
            panic!("a colliding sid must refuse");
        };
        assert_eq!(r.reason, "sid in use");
        assert_eq!(
            r.close,
            json!({"type": "l2-close", "sid": SID, "err": "sid in use"})
        );
        assert!(controls(&t).is_empty(), "collision must not ack");
        assert_eq!(mux.live_sids().await, vec![SID]);
        assert!(
            matches!(
                existing.try_recv(),
                Err(tokio::sync::mpsc::error::TryRecvError::Empty)
            ),
            "the original stream's pipe must survive"
        );
        mux.drop_stream(SID).await;
    }

    /// A sync that may delete acts on the folder: a files grant alone does
    /// not admit it, and the refusal names the folders verb.
    #[tokio::test]
    async fn a_sync_that_may_delete_needs_more_than_a_files_grant() {
        let share = Share::new();
        let t = Arc::new(CaptureTransport::default());
        let host = TestHost::new(false, Verdict::Allow);
        let (mut conn, _far) = connection(host, t.clone(), true, true, None).await;
        let mut muxes = MuxMap::new();
        let frame = json!({ "type": "sync-open", "sid": SID, "root": ".", "delete": true });
        let out = admit_sync_open(&mut conn, PID, &frame, &mut muxes, &share.0).await;
        let SyncAdmission::Denied(d) = out else {
            panic!("a files grant must not admit a deleting sync");
        };
        assert!(d.reason.contains("folders refused"), "{}", d.reason);
        assert!(controls(&t).is_empty(), "the caller sends the refusal");
    }

    #[tokio::test]
    async fn dry_run_bounds_the_root_without_creating_it() {
        let share = Share::new();
        let t = Arc::new(CaptureTransport::default());
        let host = TestHost::new(false, Verdict::AllowFolders);
        let (mut conn, _far) = connection(host, t.clone(), true, true, None).await;
        let mut muxes = MuxMap::new();
        let frame = json!({
            "type": "sync-open",
            "sid": SID,
            "root": "later",
            "dry_run": true,
            "delete": true,
        });

        let out = admit_sync_open(&mut conn, PID, &frame, &mut muxes, &share.0).await;
        let SyncAdmission::Accepted(a) = out else {
            panic!("a dry run still admits the stream");
        };
        assert!(a.dry_run);
        assert!(a.delete);
        assert!(!share.0.join("later").exists(), "a dry run creates nothing");
        assert_eq!(a.root, share.0.join("later"));
        assert_eq!(
            controls(&t),
            vec![json!({
                "type": "sync-open-ack",
                "sid": SID,
                "dest": a.root.display().to_string(),
            })]
        );
        muxes.get(PID).unwrap().drop_stream(SID).await;
    }
}
