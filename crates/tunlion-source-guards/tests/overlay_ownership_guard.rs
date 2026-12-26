//! Overlay health acts only on the device this daemon opened. Whether an
//! interface is that device is decided in one place, `observe::ours`, from the
//! kernel index read while the daemon held the descriptor; a name alone never
//! decides it (a foreign `tunlion0` has our name). Every repair that names the
//! device to the OS re-checks with the same decision right before it runs.

const OBSERVE: &str = "crates/filament-peerloop/src/l3/health/observe.rs";
const HEALTH: &str = "crates/filament-peerloop/src/l3/health/mod.rs";

#[test]
fn only_ours_compares_an_interface_name_with_the_device() {
    let text = tunlion_source_scan::production(&tunlion_source_scan::workspace_read(OBSERVE));
    let ours = tunlion_source_scan::body_of(&text, "pub(in crate::l3) fn ours(", "}");
    assert!(ours.contains("live == Some(index)"), "ours no longer decides by the opened index");
    let rest = text.replacen(ours, "", 1);
    for needle in ["== dev", "!= dev", "dev ==", "dev !="] {
        assert!(!rest.contains(needle), "{OBSERVE}: `{needle}` outside ours(): decide ownership through ours()");
    }
}

#[test]
fn every_repair_re_checks_ownership_before_it_names_the_device() {
    let text = tunlion_source_scan::production(&tunlion_source_scan::workspace_read(HEALTH));
    let imp = tunlion_source_scan::body_of(&text, "impl Backend for super::L3 {", "}");
    for head in ["async fn add_address(", "async fn add_route("] {
        let body = tunlion_source_scan::body_of(imp, head, "    }");
        assert!(body.contains("observe::still_ours("), "{HEALTH}: {head} adds without re-checking ownership");
    }
    let desired = tunlion_source_scan::body_of(imp, "fn desired(", "    }");
    assert!(desired.contains("self.endpoint.index()"), "{HEALTH}: desired() does not carry the opened index");
}
