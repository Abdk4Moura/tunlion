//! The store is opened once while its files stand, and again when they move.

use filament_peerloop::access_store::{opens_in_process, PersistentAccessStore};

/// Reads of an unchanged store cost no open; a write (by anyone, this
/// process included) is seen by the next read, with nothing to call between.
#[test]
fn the_store_opens_once_and_again_only_after_a_write() {
    let _cfg = crate::tests::scratch_config_dir("access-book");
    let dir = crate::settings::config_dir();
    crate::listing_snapshot::tests::fixture(&dir);
    let start = opens_in_process();
    assert_eq!(super::read_active(|ps| ps.local_state().departed_at), Some(None));
    assert_eq!(super::read_active(|ps| ps.local_state().departed_at), Some(None));
    assert_eq!(opens_in_process() - start, 1, "two reads of one store open it once");

    let mut writer = PersistentAccessStore::open(&dir).unwrap();
    writer.update_local_settings(|l| l.departed_at = Some(77)).unwrap();
    drop(writer);
    assert_eq!(
        super::read_active(|ps| ps.local_state().departed_at),
        Some(Some(77)),
        "a read after a write sees the write"
    );
    let after = opens_in_process();
    assert_eq!(super::read_active(|ps| ps.local_state().departed_at), Some(Some(77)));
    assert_eq!(opens_in_process(), after, "and the next read is the one just opened");
}

/// A device with no store reads as none, and opens nothing.
#[test]
fn no_store_files_read_as_none_and_open_nothing() {
    let _cfg = crate::tests::scratch_config_dir("access-book-none");
    let start = opens_in_process();
    assert!(super::read(|_| ()).is_none());
    assert!(super::read_active(|_| ()).is_none());
    assert_eq!(opens_in_process(), start);
}

/// In the daemon the store a reader gets is its loop's facts
/// (`PersistentAccessStore::open_shared` answers from them), and the facts
/// take a write only after it is on the files: the write's own
/// `note_store_written` once it returns, or the next refresh. A read in that
/// moment got the facts as they were before the write, and the book held it
/// under the files' new stamp, so every later read answered from it for as
/// long as the files then stood still. A device whose removal arrived as a
/// cut notice while `status` was being read kept saying it was a member, its
/// own removal on disk and in the daemon's facts (fuzz seed 2014, netns/root).
#[test]
fn in_the_daemon_a_read_after_the_facts_take_a_write_sees_it() {
    use filament_peerloop::recv::store::loop_facts::LoopFacts;
    let _cfg = crate::tests::scratch_config_dir("access-book-daemon");
    let dir = crate::settings::config_dir();
    crate::listing_snapshot::tests::fixture(&dir);
    // The daemon's loop answers this directory's reads from its facts.
    let facts = LoopFacts::new();
    facts.serve_decisions(&dir);
    facts.refresh();
    assert_eq!(super::read_active(|ps| ps.local_state().departed_at), Some(None), "premise: the facts as the files hold them");

    // A write lands on the files; the facts do not hold it yet.
    let mut writer = PersistentAccessStore::open(&dir).unwrap();
    writer.update_local_settings(|l| l.departed_at = Some(77)).unwrap();
    drop(writer);
    assert_eq!(
        super::read_active(|ps| ps.local_state().departed_at),
        Some(None),
        "premise: a read before the facts take the write answers from the facts"
    );

    // The facts take it; the files stand as they are.
    facts.refresh();
    assert_eq!(
        super::read_active(|ps| ps.local_state().departed_at),
        Some(Some(77)),
        "a read after the daemon's facts took the write still answered from the facts before it"
    );
}
