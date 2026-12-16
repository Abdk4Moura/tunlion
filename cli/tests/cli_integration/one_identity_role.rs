//! One place says what this device is to its mesh: `cli/src/identity_role.rs`.
//!
//! `id`, `status`, `doctor` and the first screen each decided "owner or joined
//! device" from the owner key and the certificate, each their own way, and
//! spelled the words themselves. One of those readers mints a certificate on
//! demand, so a fresh device read as "joined" (and `status` created its key).
//!
//! Rule: the role words ("joined-device", "joined device (") are spelled only in
//! `identity_role.rs`, and `dispatch.rs`/`status_cmd.rs`/`doctor.rs` do not read
//! the owner key to decide a role: they ask `Role::current()`.

use std::path::Path;

#[test]
fn only_identity_role_decides_and_spells_the_role() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut hits = Vec::new();
    for rel in ["dispatch.rs", "status_cmd.rs", "doctor.rs", "identity_flow.rs", "first_screen.rs"] {
        let text = std::fs::read_to_string(root.join(rel)).unwrap();
        let code = text.split("\n#[cfg(test)]\nmod tests").next().unwrap();
        for (n, line) in code.lines().enumerate() {
            let l = line.trim_start();
            if l.starts_with("//") {
                continue;
            }
            let words = l.contains("\"joined-device\"") || l.contains("joined device (");
            let reads_key = l.contains("owner_authority::owner_pub(");
            if words || reads_key {
                hits.push(format!("cli/src/{rel}:{}: {}", n + 1, l.trim()));
            }
        }
    }
    assert!(
        hits.is_empty(),
        "a second place decides or spells the device's role; ask identity_role::Role::current():\n{}",
        hits.join("\n")
    );
}
