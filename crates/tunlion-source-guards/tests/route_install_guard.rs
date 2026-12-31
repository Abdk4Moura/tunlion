//! Only `derive` installs or moves a host route. A workspace scan, so it lives
//! with the other whole-tree guards and not in the peerloop crate's own tests
//! (a scan there makes every crate a peerloop CI-shard input).

/// Nothing but `derive` installs or moves a host route: every
/// production call of `route_host` in the crate is in this file, and the
/// route table's `insert_host` is reached only from `L3::route_host`.
#[test]
fn only_derive_installs_or_moves_a_host_route() {
    let files = tunlion_source_scan::workspace_sources(&["crates/filament-peerloop/src"]);
    let mut callers = Vec::new();
    let mut inserts = Vec::new();
    for (rel, text) in &files {
        let prod = tunlion_source_scan::production(text);
        for (n, line) in prod.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            if code.contains(concat!(".route_", "host(")) {
                callers.push(format!("{rel}:{}", n + 1));
            }
            if code.contains(concat!("insert_", "host(")) && !code.contains("fn insert_host") {
                inserts.push(format!("{rel}:{}", n + 1));
            }
            assert!(
                !code.contains(concat!(".add_", "peer(")),
                "{rel}:{}: add_peer installs a route as a side effect; attach the link and let derive route it",
                n + 1
            );
        }
    }
    assert!(
        callers.iter().all(|c| c.starts_with("crates/filament-peerloop/src/recv/l3_route.rs")
            || c.starts_with("crates/filament-peerloop/src/l3/mod.rs")),
        "route_host called outside derive: {callers:?}"
    );
    assert!(
        callers.iter().any(|c| c.starts_with("crates/filament-peerloop/src/recv/l3_route.rs")),
        "derive no longer routes: {callers:?}"
    );
    assert_eq!(inserts.len(), 1, "insert_host reached from more than L3::route_host: {inserts:?}");
    let l3 = tunlion_source_scan::production(&tunlion_source_scan::workspace_read(
        "crates/filament-peerloop/src/l3/mod.rs",
    ));
    let body = tunlion_source_scan::body_of(&l3, "pub async fn route_host(", "    }");
    assert!(body.contains(concat!("insert_", "host(")), "the one insert_host is not in L3::route_host");
    if let Err(why) = l3_callers_are_the_named_ones(&l3) {
        panic!("{why}");
    }
}

/// `l3/mod.rs` calls `route_host` (as `.route_host(`, `L3::route_host(` or `Self::route_host(`) from
/// exactly the functions named here, once each at most, and nowhere else:
/// - `add_peer`, the test fixture that attaches and routes one link;
/// - `attach_client`, the one exception to "only derive routes": a CONNECT-IP client's address is
///   assigned by the server, not derived from a key, so `derive` has nothing to plan it from
///   (docs/design/masque-connect-ip.md 17.4, approved by the coordinator);
/// - the `MeshTunnel::route_host` impl, which only hands `derive`'s call to `L3::route_host`.
/// Any other caller, or a second call in one of them, fails.
fn l3_callers_are_the_named_ones(l3: &str) -> Result<(), String> {
    let calls = [".route_host(", concat!("L3::route_", "host("), concat!("Self::route_", "host(")];
    let count = |text: &str| -> usize {
        text.lines().filter(|l| { let c = l.split("//").next().unwrap_or(""); calls.iter().any(|p| c.contains(p)) }).count()
    };
    let total = count(l3);
    let mut named = 0;
    for head in ["pub async fn add_peer(", "pub async fn attach_client(", "async fn route_host(&self, pid: &str, v6: IpAddr"] {
        if !l3.contains(head) {
            continue;
        }
        let n = count(tunlion_source_scan::body_of(l3, head, "    }"));
        if n > 1 {
            return Err(format!("`{head}` calls route_host {n} times"));
        }
        named += n;
    }
    if total != named {
        return Err(format!("L3 calls route_host from {} place(s) beyond the named functions", total - named));
    }
    Ok(())
}

#[test]
fn a_third_caller_in_l3_fails_the_guard() {
    let ok = "    pub async fn add_peer(\n        x\n    ) {\n        self.route_host(a).await;\n    }\n\n    pub async fn attach_client(\n    ) {\n        self.route_host(b).await;\n    }\n";
    assert!(l3_callers_are_the_named_ones(ok).is_ok());
    let other = format!("{ok}\n    pub async fn sneaky(&self) {{\n        self.route_host(c).await;\n    }}\n");
    assert!(l3_callers_are_the_named_ones(&other).is_err(), "a new caller must fail");
    let twice = ok.replace("self.route_host(b).await;", "self.route_host(b).await;\n        self.route_host(d).await;");
    assert!(l3_callers_are_the_named_ones(&twice).is_err(), "a second call in attach_client must fail");
}

/// The form the trait impl uses, `L3::route_host(self, ..)`, is counted too: a new caller written
/// that way, outside the named functions, fails.
#[test]
fn a_caller_written_as_l3_route_host_is_counted() {
    let ok = "    pub async fn add_peer(\n    ) {\n        self.route_host(a).await;\n    }\n\n    pub async fn attach_client(\n    ) {\n        self.route_host(b).await;\n    }\n\n    async fn route_host(&self, pid: &str, v6: IpAddr, v4: u8) {\n        L3::route_host(self, pid).await\n    }\n";
    assert!(l3_callers_are_the_named_ones(ok).is_ok());
    let sneaky = format!("{ok}\n    pub async fn other(&self) {{\n        L3::route_host(self, x).await;\n    }}\n");
    assert!(l3_callers_are_the_named_ones(&sneaky).is_err(), "L3::route_host( outside the named functions must fail");
    let selfy = format!("{ok}\n    pub async fn other(&self) {{\n        Self::route_host(self, x).await;\n    }}\n");
    assert!(l3_callers_are_the_named_ones(&selfy).is_err());
}
