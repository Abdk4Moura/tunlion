//! One builder for the ssh ProxyCommand option every internal call site uses.
//! A workspace scan so a new copy in any crate fails here.

#[test]
fn proxy_command_option_is_built_in_one_place() {
    let mut sites = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["cli/src", "crates/filament-peerloop/src"]) {
        let prod = tunlion_source_scan::production(&text);
        for (n, line) in prod.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            if code.contains(concat!("Proxy", "Command=")) {
                sites.push(format!("{rel}:{}", n + 1));
            }
        }
    }
    assert_eq!(sites.len(), 1, "only ssh_proxy_command builds the ProxyCommand option: {sites:?}");
    assert!(
        sites[0].starts_with("crates/filament-peerloop/src/l2/mod.rs:"),
        "the ProxyCommand option is built outside ssh_proxy_command: {sites:?}"
    );
    let l2 = tunlion_source_scan::production(&tunlion_source_scan::workspace_read(
        "crates/filament-peerloop/src/l2/mod.rs",
    ));
    let body = tunlion_source_scan::body_of(&l2, "pub fn ssh_proxy_command(", "}");
    assert!(body.contains(concat!(" nc {peer} {rport}")), "the one builder does not invoke nc:\n{body}");
}
