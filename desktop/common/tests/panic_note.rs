//! A panic in a window or popover process, on any thread, is noted for the
//! tray before the process ends (release builds abort on it): its message
//! and where it happened, in the state directory's window-panic.txt.
//!
//! One test in its own process: it installs the panic hook.

use tunlion_desktop_common as common;

#[test]
fn a_panic_on_any_thread_is_noted_for_the_tray() {
    let dir = std::env::temp_dir().join(format!("tl-panic-note-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // SAFETY: set before any other thread of this test reads the environment.
    unsafe { std::env::set_var("TUNLION_DESKTOP_STATE", &dir) };
    common::note_panics();
    // A worker thread's panic, as a read's would be.
    let r = std::thread::spawn(|| {
        let v: Vec<u8> = vec![];
        v[3]
    })
    .join();
    assert!(r.is_err());
    let noted = std::fs::read_to_string(dir.join(common::WINDOW_PANIC)).expect("the panic is noted");
    assert!(noted.contains("index out of bounds"), "{noted}");
    assert!(noted.contains("panic_note.rs:"), "where it happened: {noted}");
    let _ = std::fs::remove_dir_all(&dir);
}
