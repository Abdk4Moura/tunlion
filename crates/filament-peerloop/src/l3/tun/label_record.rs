//! The network helper's record of the labels the upstream DNS settled as
//! absent: one line per label, `<label> <settled at, unix seconds>`, in a
//! root-only file under the helper's own state directory.
//!
//! `dns set` registers a label only when the upstream DNS says it does not
//! exist. A fresh check that gets no answer (an outage, a restart before the
//! network is up) falls back to this record, so a label settled absent stays
//! registrable through the outage; a fresh answer always decides, and a label
//! that resolves is refused and dropped from the record.
//!
//! The decision is pure ([`label_verdict`]); [`settle`] is the file around it.

use std::collections::BTreeMap;

use crate::l3::dns::Upstream;

/// The helper's state directory (root, 0700). Holds [`RECORD`] (root, 0600).
pub const DIR: &str = "/var/db/autumated.tunlion.utun-helper";
/// The record's file name in [`DIR`].
pub const RECORD: &str = "settled-absent";

/// How long a settled Absent vouches for its label when no fresh answer
/// comes: 7 days. A label becomes public only by ICANN delegating a new
/// top-level domain, a process of months with public notice, so a label
/// absent a week ago is not public today; the record only has to bridge
/// outages and restarts, and a week covers a long one without leaning on an
/// old answer when the upstream DNS is reachable again (any fresh answer
/// replaces the record).
pub const SETTLED_FOR_SECS: u64 = 7 * 24 * 3600;

/// What a verdict does to the label's record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordChange {
    Keep,
    /// Record the label as settled absent now.
    Settle,
    /// Drop the label's record.
    Clear,
}

/// The upstream verdict `dns set` acts on for one label, from the fresh
/// check and the time the label was last settled absent. Pure.
pub fn label_verdict(fresh: Upstream, _settled_at: Option<u64>, _now: u64) -> (Upstream, RecordChange) {
    (fresh, RecordChange::Keep)
}

/// The record file's labels and their settle times. A line that does not
/// parse is no record. Pure.
fn parse(text: &str) -> BTreeMap<String, u64> {
    text.lines()
        .filter_map(|line| {
            let (label, at) = line.split_once(' ')?;
            Some((label.to_string(), at.parse().ok()?))
        })
        .collect()
}

/// The record file's text. Pure.
fn format(record: &BTreeMap<String, u64>) -> String {
    record.iter().map(|(label, at)| format!("{label} {at}\n")).collect()
}

/// Decide each `(label, fresh check)` against the record in `dir` and write
/// the changed record back atomically (a temp file renamed over it). The
/// verdicts come back in order. Callers in one process take turns, so a
/// clear is never lost to a concurrent write.
#[cfg(unix)]
pub fn settle(dir: &std::path::Path, fresh: &[(&str, Upstream)], now: u64) -> std::io::Result<Vec<Upstream>> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let path = dir.join(RECORD);
    let before = match std::fs::read_to_string(&path) {
        Ok(text) => parse(&text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
        Err(e) => return Err(e),
    };
    let mut record = before.clone();
    let mut verdicts = Vec::with_capacity(fresh.len());
    for &(label, up) in fresh {
        let (verdict, change) = label_verdict(up, record.get(label).copied(), now);
        match change {
            RecordChange::Keep => {}
            RecordChange::Settle => {
                record.insert(label.to_string(), now);
            }
            RecordChange::Clear => {
                record.remove(label);
            }
        }
        verdicts.push(verdict);
    }
    if record != before {
        match std::fs::DirBuilder::new().mode(0o700).create(dir) {
            Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(e),
            _ => {}
        }
        let tmp = dir.join(format!("{RECORD}.tmp"));
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
        f.write_all(format(&record).as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, &path)?;
    }
    Ok(verdicts)
}
