//! Test binaries are installed through `install_binary`.
//!
//! A copy written by the test process holds a write descriptor while sibling
//! test threads fork; each child inherits it until exec, and exec of the copy
//! then fails with `Text file busy`. `install_binary` stages the copy through
//! `cp` in a child process and renames it into place.

#[test]
fn only_install_binary_copies_a_test_binary() {
    let direct_copy = concat!("fs::", "copy(");
    let mut hits = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["cli/tests"]) {
        if rel == "cli/tests/cli_integration/install_binary.rs" {
            continue;
        }
        for (n, line) in text.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            if code.contains(direct_copy) {
                hits.push(format!("{rel}:{}: {}", n + 1, line.trim()));
            }
        }
    }
    assert!(
        hits.is_empty(),
        "a test copies its binary in-process; call install_binary:\n{}",
        hits.join("\n")
    );
}

#[test]
fn install_binary_never_opens_a_write_descriptor_in_the_test_process() {
    let helper = tunlion_source_scan::workspace_read("cli/tests/cli_integration/install_binary.rs");
    let unix_side = helper.split("#[cfg(not(unix))]").next().unwrap();
    for opened in [
        "File::create",
        "OpenOptions",
        "fs::write",
        concat!("fs::", "copy"),
    ] {
        assert!(
            !unix_side.contains(opened),
            "install_binary opens a write descriptor in the test process: {opened}"
        );
    }
    assert!(
        unix_side.contains("Command::new(\"cp\")"),
        "install_binary must copy through cp in a child process"
    );
}
