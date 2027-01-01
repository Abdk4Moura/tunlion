//! The macOS network helper and the Windows overlay service share one
//! protocol module, `crates/filament-peerloop/src/l3/tun/helper.rs`: the
//! request grammar ([`parse`]), the policy ([`validate`]), the staleness
//! notes and the one "refresh it" wording, and the install disclosure. Each
//! helper's own files hold only its platform's mechanics.

const HOME: &str = "crates/filament-peerloop/src/l3/tun/helper.rs";

fn production() -> Vec<(String, String)> {
    tunlion_source_scan::workspace_sources(&["cli/src", "crates"])
        .into_iter()
        .filter(|(rel, _)| !rel.contains("/tests/") && !rel.ends_with("tests.rs"))
        .map(|(rel, text)| (rel, tunlion_source_scan::production(&text)))
        .collect()
}

/// The grammar, the policy, the staleness note and the refresh wording are
/// defined once.
#[test]
fn one_protocol_one_policy_one_refresh_wording() {
    let needles = [
        "fn parse(line: &str) -> Result<Request",
        "fn validate(req: &Request",
        "refresh it: tunlion up --install",
        "fn protocol_note(",
        "routes only the overlay and private space",
    ];
    let stray: Vec<(String, &str)> = production()
        .into_iter()
        .flat_map(|(rel, text)| needles.iter().filter(|n| text.contains(**n)).map(move |n| (rel.clone(), *n)).collect::<Vec<_>>())
        .filter(|(rel, _)| rel != HOME)
        .collect();
    assert!(stray.is_empty(), "a second copy of the helpers' protocol or wording outside {HOME}: {stray:?}");
    let home = tunlion_source_scan::workspace_read(HOME);
    for n in needles {
        assert!(home.contains(n), "{HOME} lost `{n}`: this guard no longer proves anything");
    }
}

/// The Windows overlay service speaks the shared protocol, never the macOS
/// helper's module.
#[test]
fn the_overlay_service_uses_the_shared_module_only() {
    for (rel, text) in production() {
        if rel.contains("overlay_svc") || rel.ends_with("platform/overlay_service.rs") {
            assert!(!text.contains("utun_helper::"), "{rel} reaches into the macOS helper's module");
        }
    }
}
