//! Named services have one decider per fact, and these fail when a second
//! copy appears:
//!
//! - what a device serves: `tunlion_access::Engine::services` (read through
//!   `access_gate::services_in`). Nothing else picks a port out of the
//!   publishes: `Engine::published`/`service_on` read `services()`.
//! - which device or service a name means: `dns::Zone::lookup`. Nothing
//!   else matches a name against the services.
//! - where an implied-port connection goes: `service_door::route`. Nothing
//!   else makes a `Route::Forward`.
//! - the suggested name: `share_name::suggest`, with the one well-known
//!   port table.
//! - the only writer of a publish: `owner_proof::share_in_store` (and its
//!   stop, `unshare_in_store`). No other production code signs a
//!   `Object::Publish`.
//!
//! Clients (CLI output, desktop, Android) render what these decide.

use tunlion_source_scan::{production, workspace_read, workspace_sources};

fn production_sources() -> Vec<(String, String)> {
    workspace_sources(&["cli/src", "crates", "desktop"])
        .into_iter()
        .filter(|(rel, _)| {
            !rel.ends_with("tests.rs")
                && !rel.contains("/tests/")
                && !rel.contains("/sim/")
                && !rel.contains("/target")
                && !rel.starts_with("crates/tunlion-source-guards")
        })
        .map(|(rel, text)| (rel, production(&text)))
        .collect()
}

fn files_with(needle: &str) -> Vec<String> {
    production_sources().into_iter().filter(|(_, t)| t.contains(needle)).map(|(rel, _)| rel).collect()
}

#[test]
fn one_writer_signs_a_publish() {
    let makers: Vec<String> = production_sources()
        .into_iter()
        .filter(|(_, t)| t.contains("Object::Publish { service: name"))
        .map(|(rel, _)| rel)
        .collect();
    assert_eq!(makers, vec!["cli/src/owner_proof.rs".to_string()], "a second writer of a publish");
    let home = production(&workspace_read("cli/src/owner_proof.rs"));
    // The one signing, in share_in_store; which publishes are live it reads
    // from the engine (access_store::publish_rows), never the objects.
    assert_eq!(home.matches("Object::Publish {").count(), 1, "owner_proof.rs signs or reads a publish outside share_in_store");
}

#[test]
fn one_rule_says_what_a_device_serves() {
    let engine = production(&workspace_read("crates/tunlion-access/src/engine.rs"));
    assert!(engine.contains("fn live_services"), "Engine::live_services");
    // The engine reads publishes in exactly one place (live_services), plus
    // the revocation that names one.
    let reads = engine.matches("Object::Publish {").count();
    assert_eq!(reads, 2, "the engine reads publishes outside live_services: {reads}");
    // Everyone else asks services_in (or the engine), never the publishes.
    let pickers: Vec<String> = production_sources()
        .into_iter()
        .filter(|(rel, t)| {
            t.contains("Object::Publish { service, port")
                && rel != "crates/filament-peerloop/src/access_store.rs"
                && rel != "crates/tunlion-objects/src/object.rs"
                // The writer lists what it signed, to retract it.
                && rel != "cli/src/owner_proof.rs"
        })
        .map(|(rel, _)| rel)
        .collect();
    assert!(pickers.is_empty(), "a second reader picks a port out of the publishes: {pickers:?}");
}

#[test]
fn one_resolver_matches_a_name_to_a_service() {
    let makers = files_with("Lookup::Service(");
    // The resolver, and the two that act on its answer (the door, the proxy's
    // `service_target`): each calls `Zone::lookup` and matches its result.
    let allowed = ["crates/filament-peerloop/src/dns.rs", "crates/filament-peerloop/src/l3/service_door.rs", "cli/src/expose.rs"];
    let extra: Vec<&String> = makers.iter().filter(|m| !allowed.contains(&m.as_str())).collect();
    assert!(extra.is_empty(), "a name matched to a service outside the resolver: {extra:?}");
    let by_hand: Vec<String> = production_sources()
        .into_iter()
        .filter(|(rel, t)| t.contains(".services()") && t.contains("s.name ==") && !allowed.contains(&rel.as_str()))
        .map(|(rel, _)| rel)
        .collect();
    assert!(by_hand.is_empty(), "a service name matched by hand: {by_hand:?}");
}

#[test]
fn one_decision_routes_an_implied_port() {
    let makers = files_with("Route::Forward {");
    assert_eq!(makers, vec!["crates/filament-peerloop/src/l3/service_door.rs".to_string()]);
    // No second port map: 80/443 become the shared port only in implied_port.
    let mappers: Vec<String> = production_sources()
        .into_iter()
        .filter(|(rel, t)| {
            (t.contains("== 80 ||") || t.contains("== HTTP_PORT ||")) && rel != "crates/filament-peerloop/src/services_view.rs"
        })
        .map(|(rel, _)| rel)
        .collect();
    assert!(mappers.is_empty(), "a second implied-port decision: {mappers:?}");
}

#[test]
fn one_table_suggests_a_name() {
    let makers = files_with("\"jellyfin\")");
    assert_eq!(makers, vec!["crates/filament-peerloop/src/share_name.rs".to_string()], "a second well-known port table");
    let callers = files_with("share_name::suggest(");
    for c in &callers {
        assert!(
            c == "cli/src/expose.rs" || c.starts_with("desktop/"),
            "{c} suggests a name; the CLI's share flow is the one caller the clients run"
        );
    }
}

/// Every store-change path re-reads the access inputs through
/// `L3::refresh_access`; that is where live door connections are told to
/// re-decide and the names are rebuilt. A rebase once moved the signal into
/// a function only peer arrivals reach, and revokes stopped ending live
/// connections.
#[test]
fn a_store_change_tells_the_door_and_the_names() {
    let l3 = production(&workspace_read("crates/filament-peerloop/src/l3/mod.rs"));
    let refresh = l3.split("pub async fn refresh_access(&self)").nth(1).expect("L3::refresh_access").split("\n    }\n").next().unwrap();
    assert!(refresh.contains("self.access_inputs_changed().await"), "refresh_access no longer signals the door and the names");
    let signal = l3.split("async fn access_inputs_changed(&self)").nth(1).expect("access_inputs_changed").split("\n    }\n").next().unwrap();
    assert!(signal.contains("access_changed.send_modify") && signal.contains("services_changed()"));
    assert_eq!(l3.matches("access_changed.send_modify").count(), 1, "one place signals a change");
}

/// An outsider's view asks which service grants count once per view
/// (`service_grants`), never per publish: one engine per object made every
/// outsider gossip message quadratic in the store.
#[test]
fn an_outsiders_view_decides_grants_once() {
    let st = production(&workspace_read("crates/filament-peerloop/src/access_store.rs"));
    let body = st.split("fn publish_visible_to_outsider(").nth(1).expect("publish_visible_to_outsider").split("\n}\n").next().unwrap();
    assert!(!body.contains("grant_rows(") && !body.contains("Engine::new"), "a publish's visibility builds an engine");
}

/// The proxy applies the host's shadow rule to every name under none of our
/// domains, bare or dotted, before taking it for a service.
#[test]
fn the_proxy_shadow_checks_a_name_outside_our_domains() {
    let p = production(&workspace_read("cli/src/l2/proxy.rs"));
    let body = p.split("async fn mesh_target(").nth(1).expect("mesh_target").split("\n}\n").next().unwrap();
    assert!(body.contains("under_ours || resolves_only_to_us(&h)"), "a service name outside our domains skips the shadow rule");
}
