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
