//! Who holds a v4 overlay address is decided in one place,
//! `l3::v4_owner::decide`, and every consumer reads its answer: the route
//! table aliases a v4 address to its holder's v6 route, the gate accepts a v4
//! source only from its holder, and the names answer `A` only for an address
//! one key holds alone. A v4 address is 17 bits, so nothing may treat it as
//! a device's identity on its own.

const L3: &str = "crates/filament-peerloop/src/l3/mod.rs";
const OWNER: &str = "crates/filament-peerloop/src/l3/v4_owner.rs";
const GATE: &str = "crates/filament-peerloop/src/l3/gate.rs";
const NAMES: &str = "crates/filament-peerloop/src/l3/names_svc.rs";
const ADDR: &str = "cli/src/device_names.rs";
/// The one place outside the decider that derives a v4 address: this
/// device's own, which it always holds.
const OWN_V4: &str = "crates/tunlion-core/src/vpn.rs";

fn prod(rel: &str) -> String {
    tunlion_source_scan::production(&tunlion_source_scan::workspace_read(rel))
}

fn code_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines().map(|l| l.split("//").next().unwrap_or(""))
}

#[test]
fn only_decide_picks_a_holder_and_only_held_from_calls_it() {
    let owner = prod(OWNER);
    let decide = tunlion_source_scan::body_of(&owner, "pub fn decide(", "}");
    assert!(decide.contains("holder(&"), "decide no longer asks holder");
    let holder_calls = code_lines(&owner).filter(|l| l.contains("holder(&") && !l.contains("fn holder")).count();
    assert_eq!(holder_calls, 1, "{OWNER}: holder() called outside decide()");
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates/filament-peerloop/src", "cli/src", "crates/tunlion-core/src"]) {
        let text = tunlion_source_scan::production(&text);
        for (n, line) in code_lines(&text).enumerate() {
            if line.contains(concat!("v4_owner::", "decide(")) {
                assert_eq!(rel, L3, "{rel}:{}: a second caller of v4_owner::decide", n + 1);
            }
            if line.contains(concat!("addr_v4_from_", "pubkey(")) && rel != OWN_V4 {
                assert!(
                    rel == OWNER || !(rel.starts_with("crates/filament-peerloop/src/l3") || rel.starts_with("cli/src") || rel.starts_with("crates/tunlion-core")),
                    "{rel}:{}: a v4 address derived outside v4_owner; read its holder from Held",
                    n + 1
                );
            }
        }
    }
    let l3 = prod(L3);
    let held_from = tunlion_source_scan::body_of(&l3, "fn held_from(", "}");
    assert!(held_from.contains(concat!("v4_owner::", "decide(")), "held_from no longer decides");
    let decides = code_lines(&l3).filter(|l| l.contains(concat!("v4_owner::", "decide("))).count();
    assert_eq!(decides, 1, "{L3}: v4_owner::decide called outside held_from");
    // `tunlion addr` shows the v4 address the daemon's decision gives.
    let addr = prod(ADDR);
    let facts = tunlion_source_scan::body_of(&addr, "pub(crate) fn addr_facts(", "}");
    assert!(facts.contains("held.held_by("), "addr_facts no longer asks the holder");
}

#[test]
fn every_consumer_reads_the_holder_and_only_apply_v4_hands_it_out() {
    let l3 = prod(L3);
    let apply = tunlion_source_scan::body_of(&l3, "async fn apply_v4(", "}");
    for needle in ["routes.lock().await.set_v4(held.route_alias())", "names.set_v4(", "gate.set_v4("] {
        assert!(apply.contains(needle), "apply_v4 no longer hands the holder to `{needle}`");
    }
    let rest = l3.replacen(apply, "", 1);
    let calls = code_lines(&rest).filter(|l| l.contains(concat!(".set_", "v4(")) && !l.contains("fn set_v4")).count();
    assert_eq!(calls, 0, "{L3}: the holder is handed out outside apply_v4");
    // The route table: a v4 address is an alias of its holder's v6 route,
    // never a host route of its own.
    let route_host = tunlion_source_scan::body_of(&l3, "pub async fn route_host(", "    }");
    assert!(!route_host.contains("v4"), "route_host installs a v4 route; it must follow the holder alias");
    let host = tunlion_source_scan::body_of(&l3, "    fn host(&self, ip: &IpAddr)", "    }");
    assert!(host.contains("self.v4.get(a)"), "the host lookup no longer goes through the holder alias");
    let writes = code_lines(&l3).filter(|l| l.contains("self.v4 =")).count();
    assert_eq!(writes, 1, "{L3}: the v4 alias is written outside RouteTable::set_v4");
    // The gate: a v4 source through the holder only.
    let gate = prod(GATE);
    let sources = tunlion_source_scan::body_of(&gate, "fn sources(", "}");
    assert!(sources.contains("held.may_send_from("), "the gate's sources no longer ask the holder");
    assert!(gate.contains("let peer_addrs = sources(peer, &st.v4);"), "the inbound filter no longer uses sources()");
    assert!(!gate.contains("peer.addrs.clone()"), "{GATE}: a peer's raw addresses reach the filter");
    // The names: `A` only through a_records, applied to both the zone and dial.
    let names = prod(NAMES);
    let a = tunlion_source_scan::body_of(&names, "pub(crate) fn a_records(", "}");
    assert!(a.contains("held.answers_a("), "a_records no longer asks the holder");
    let uses = code_lines(&names).filter(|l| l.contains("a_records(") && !l.contains("fn a_records")).count();
    assert_eq!(uses, 2, "{NAMES}: a_records must guard both the zone and with_known");
    let answers = code_lines(&names).filter(|l| l.contains("answers_a(")).count();
    assert_eq!(answers, 1, "{NAMES}: answers_a asked outside a_records");
}
