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
pub fn label_verdict(fresh: Upstream, settled_at: Option<u64>, now: u64) -> (Upstream, RecordChange) {
    match fresh {
        Upstream::Absent => (Upstream::Absent, RecordChange::Settle),
        Upstream::Resolves => (Upstream::Resolves, RecordChange::Clear),
        Upstream::Unknown => {
            let vouched = settled_at.and_then(|at| now.checked_sub(at)).is_some_and(|age| age < SETTLED_FOR_SECS);
            (if vouched { Upstream::Absent } else { Upstream::Unknown }, RecordChange::Keep)
        }
    }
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

/// Is a file or directory `owner`'s alone: its owner, and no access for
/// group or others (`want` is the whole mode)? Only such a record vouches:
/// anyone else who could write it could make a public label registrable.
/// Pure.
fn private_to(owner: u32, uid: u32, mode: u32, want: u32) -> bool {
    uid == owner && mode & 0o7777 == want
}

/// Decide each `(label, fresh check)` against the record in `dir` and write
/// the changed record back atomically (a temp file renamed over it). The
/// verdicts come back in order. Callers in one process take turns, so a
/// clear is never lost to a concurrent write. `owner`: the uid the record
/// and its directory must belong to (root in the helper); a record or
/// directory not private to it ([`private_to`]), or a symlink in place of
/// the record, is no record, and a directory not private to it is never
/// written.
#[cfg(unix)]
pub fn settle(dir: &std::path::Path, owner: u32, fresh: &[(&str, Upstream)], now: u64) -> std::io::Result<Vec<Upstream>> {
    use std::io::{Read, Write};
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
    static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let dir_ours = match std::fs::symlink_metadata(dir) {
        Ok(m) => m.is_dir() && private_to(owner, m.uid(), m.mode(), 0o700),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(e) => return Err(e),
    };
    let path = dir.join(RECORD);
    let opened = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(&path);
    let before = match opened {
        Ok(mut f) if dir_ours => {
            let m = f.metadata()?;
            let mut text = String::new();
            if m.is_file() && private_to(owner, m.uid(), m.mode(), 0o600) {
                f.read_to_string(&mut text)?;
            }
            parse(&text)
        }
        Ok(_) => BTreeMap::new(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ELOOP) => BTreeMap::new(),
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
    if dir_ours && record != before {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::l3::tun::utun_helper::{parse, validate, Host};

    const T0: u64 = 1_800_000_000;
    const HOUR: u64 = 3600;

    /// What the helper's `validate` says to `dns set <label>` on an opened
    /// connection with these upstream verdicts.
    fn register(line: &str, verdicts: &[Upstream]) -> Result<(), String> {
        let mut upstream = [Upstream::Unknown; 2];
        for (slot, v) in upstream.iter_mut().zip(verdicts) {
            *slot = *v;
        }
        let host = Host { addrs: &[], subnets: &[], routes: &[], own: &[], own_if: Some("utun4"), allow: &[], resolver_domains: &[], upstream };
        validate(&parse(line).expect("parses"), true, &host)
    }

    /// The record owner in tests: the uid running them (root in the helper).
    fn me() -> u32 {
        unsafe { libc::getuid() }
    }

    /// A state directory as the helper makes it: owner-only.
    fn state_dir() -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    /// A record as the helper writes it: owner-only.
    fn write_record(dir: &std::path::Path, text: &str) {
        use std::os::unix::fs::OpenOptionsExt;
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(dir.join(RECORD)).unwrap();
        f.write_all(text.as_bytes()).unwrap();
    }

    fn read_record(dir: &std::path::Path) -> String {
        std::fs::read_to_string(dir.join(RECORD)).unwrap_or_default()
    }

    /// A fresh answer decides and updates the record; no answer falls back to
    /// a record settled less than [`SETTLED_FOR_SECS`] ago.
    #[test]
    fn a_fresh_answer_decides_and_no_answer_falls_back_to_a_fresh_record() {
        use RecordChange::*;
        use Upstream::*;
        let young = Some(T0 - HOUR);
        let old = Some(T0 - SETTLED_FOR_SECS);
        assert_eq!(label_verdict(Absent, None, T0), (Absent, Settle));
        assert_eq!(label_verdict(Absent, old, T0), (Absent, Settle));
        assert_eq!(label_verdict(Resolves, young, T0), (Resolves, Clear));
        assert_eq!(label_verdict(Resolves, None, T0), (Resolves, Clear));
        assert_eq!(label_verdict(Unknown, young, T0), (Absent, Keep));
        assert_eq!(label_verdict(Unknown, Some(T0 - SETTLED_FOR_SECS + 1), T0), (Absent, Keep));
        assert_eq!(label_verdict(Unknown, old, T0), (Unknown, Keep));
        assert_eq!(label_verdict(Unknown, None, T0), (Unknown, Keep));
        assert_eq!(label_verdict(Unknown, Some(T0 + 1), T0), (Unknown, Keep), "a record from the future");
    }

    /// A label settled absent before a helper restart registers after it
    /// while the upstream DNS cannot be asked: the record comes from the
    /// file, not from the process that wrote it.
    #[test]
    fn a_restarted_helper_registers_a_recently_settled_label_during_an_outage() {
        let dir = state_dir();
        assert_eq!(settle(dir.path(), me(), &[("lion", Upstream::Absent)], T0).unwrap(), vec![Upstream::Absent]);
        let after_restart = settle(dir.path(), me(), &[("lion", Upstream::Unknown)], T0 + 5 * HOUR).unwrap();
        assert_eq!(register("dns set lion", &after_restart), Ok(()));
    }

    /// The record names the label it vouches for, and only within
    /// [`SETTLED_FOR_SECS`]; a record dated in the future (the clock went
    /// back) vouches for nothing.
    #[test]
    fn without_a_fresh_record_an_unchecked_label_is_refused() {
        let dir = state_dir();
        let none = settle(dir.path(), me(), &[("lion", Upstream::Unknown)], T0).unwrap();
        assert!(register("dns set lion", &none).unwrap_err().contains("could not check that lion"));
        write_record(dir.path(), &format!("lab {T0}\n"));
        let other = settle(dir.path(), me(), &[("lion", Upstream::Unknown)], T0 + HOUR).unwrap();
        assert!(register("dns set lion", &other).is_err(), "another label's record");
        write_record(dir.path(), &format!("lion {T0}\n"));
        let expired = settle(dir.path(), me(), &[("lion", Upstream::Unknown)], T0 + SETTLED_FOR_SECS).unwrap();
        assert!(register("dns set lion", &expired).is_err(), "expired record");
        let future = settle(dir.path(), me(), &[("lion", Upstream::Unknown)], T0 - HOUR).unwrap();
        assert!(register("dns set lion", &future).is_err(), "record from the future");
        let fresh = settle(dir.path(), me(), &[("lion", Upstream::Unknown)], T0 + SETTLED_FOR_SECS - 1).unwrap();
        assert_eq!(register("dns set lion", &fresh), Ok(()));
    }

    /// A label the upstream DNS resolves is refused whatever the record says,
    /// and its record is gone, so the next outage cannot vouch for it.
    #[test]
    fn a_resolving_label_is_refused_and_its_record_cleared() {
        let dir = state_dir();
        write_record(dir.path(), &format!("lab {T0}\nlion {T0}\n"));
        let resolves = settle(dir.path(), me(), &[("lion", Upstream::Resolves)], T0 + HOUR).unwrap();
        assert!(register("dns set lion", &resolves).unwrap_err().contains("lion is a public domain"));
        assert_eq!(read_record(dir.path()), format!("lab {T0}\n"), "only lion's record is cleared");
        let outage = settle(dir.path(), me(), &[("lion", Upstream::Unknown)], T0 + 2 * HOUR).unwrap();
        assert!(register("dns set lion", &outage).is_err());
    }

    /// Both labels of one request are decided and recorded independently; a
    /// fresh Absent refreshes the settle time.
    #[test]
    fn each_label_is_decided_and_recorded_on_its_own() {
        let dir = state_dir();
        write_record(dir.path(), &format!("lab {T0}\n"));
        let both = settle(dir.path(), me(), &[("lab", Upstream::Unknown), ("lion", Upstream::Absent)], T0 + HOUR).unwrap();
        assert_eq!(register("dns set lab lion", &both), Ok(()));
        assert_eq!(read_record(dir.path()), format!("lab {T0}\nlion {}\n", T0 + HOUR));
        settle(dir.path(), me(), &[("lab", Upstream::Absent)], T0 + 2 * HOUR).unwrap();
        assert_eq!(read_record(dir.path()), format!("lab {}\nlion {}\n", T0 + 2 * HOUR, T0 + HOUR));
    }

    /// A record anyone but its owner could have written vouches for
    /// nothing: it would let them make a public label registrable. Group or
    /// other access to the file or its directory, another owner, or a
    /// symlink in place of the file: the label is refused without a fresh
    /// answer, as if there were no record.
    #[test]
    fn a_record_not_private_to_its_owner_vouches_for_nothing() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &std::path::Path, m: u32| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        let outage = |dir: &std::path::Path, owner: u32| settle(dir, owner, &[("lion", Upstream::Unknown)], T0 + HOUR).unwrap();
        let dir = state_dir();
        let file = dir.path().join(RECORD);
        write_record(dir.path(), &format!("lion {T0}\n"));
        assert_eq!(register("dns set lion", &outage(dir.path(), me())), Ok(()), "the owner-only record vouches");
        mode(&file, 0o620);
        assert!(register("dns set lion", &outage(dir.path(), me())).is_err(), "a group-writable record");
        mode(&file, 0o600);
        assert!(register("dns set lion", &outage(dir.path(), me() + 1)).is_err(), "a record of another owner");
        mode(dir.path(), 0o770);
        assert!(register("dns set lion", &outage(dir.path(), me())).is_err(), "a record in a shared directory");
        let linked = state_dir();
        let elsewhere = state_dir();
        write_record(elsewhere.path(), &format!("lion {T0}\n"));
        std::os::unix::fs::symlink(elsewhere.path().join(RECORD), linked.path().join(RECORD)).unwrap();
        assert!(register("dns set lion", &outage(linked.path(), me())).is_err(), "a symlinked record");
    }

    /// The record is root's alone: directory 0700, file 0600.
    #[test]
    fn the_record_is_private_to_its_owner() {
        use std::os::unix::fs::PermissionsExt;
        let parent = tempfile::tempdir().unwrap();
        let dir = parent.path().join("state");
        settle(&dir, me(), &[("lion", Upstream::Absent)], T0).unwrap();
        assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(std::fs::metadata(dir.join(RECORD)).unwrap().permissions().mode() & 0o777, 0o600);
    }

    /// The helper's `dns set` takes its upstream verdicts only from
    /// [`settle`]: the one fresh check feeds it and nothing else reaches
    /// `Host::upstream`.
    #[test]
    fn the_helper_dns_path_goes_through_the_one_verdict() {
        let src = include_str!("utun_helper.rs");
        let shell = &src[..src.find("#[cfg(test)]\nmod tests").expect("tests module")];
        assert_eq!(shell.matches("public_domain_check(").count(), 1, "one fresh check");
        assert_eq!(shell.matches("label_record::settle(").count(), 1, "one verdict");
        let check = shell.find("public_domain_check(").unwrap();
        let verdict = shell.find("label_record::settle(").unwrap();
        assert!(check < verdict && !shell[check..verdict].contains("upstream"), "the check feeds the verdict directly");
        let this = include_str!("label_record.rs");
        let this = &this[..this.find("#[cfg(test)]\nmod tests").expect("tests module")];
        assert_eq!(this.matches("label_verdict(").count(), 2, "settle decides through label_verdict alone");
    }
}
