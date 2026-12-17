//! `source!` resolves its path against the file that calls it, as
//! `include_str!` does.

#[test]
fn source_is_read_next_to_the_calling_file() {
    let me = tunlion_source_scan::source!("macro_path.rs");
    assert!(me.contains("source_is_read_next_to_the_calling_file"));
    assert!(!me.contains('\r'));
}
