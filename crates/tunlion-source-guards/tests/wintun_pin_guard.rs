//! The Windows payload is listed and pinned in one place:
//! `packaging/windows-payload.txt` (which files every Windows package ships,
//! the Wintun version, the archive's SHA-256 and the DLL's per architecture).
//! `scripts/fetch-wintun.ps1` is the one fetch (it reads its pins from the
//! manifest), the package checks read the manifest, and the overlay service
//! compiles it in. No other file, Rust included, may hold a pin or fetch
//! Wintun itself.

const HOME: &str = "packaging/windows-payload.txt";
const FETCH: &str = "scripts/fetch-wintun.ps1";

/// Every SHA-256 the manifest holds.
fn pins() -> Vec<String> {
    let home = tunlion_source_scan::workspace_read(HOME);
    let pins: Vec<String> = home
        .lines()
        .filter(|l| l.starts_with("wintun-zip-sha256 ") || l.starts_with("wintun-dll-sha256 "))
        .filter_map(|l| l.split_whitespace().last().map(str::to_string))
        .collect();
    assert!(pins.len() >= 2 && pins.iter().all(|p| p.len() == 64), "{HOME} pins the archive and the DLL: {pins:?}");
    pins
}

#[test]
fn only_the_payload_manifest_pins_wintun() {
    let pins = pins();
    let mut stray = Vec::new();
    for ext in ["yml", "ps1", "sh", "py", "iss", "rs", "txt", "json", "nsh", "toml"] {
        for (rel, path) in tunlion_source_scan::workspace_files_with(
            &[".github/workflows", "scripts", "desktop", "packaging", "crates", "cli/src"],
            ext,
        ) {
            if rel == HOME || rel.ends_with("tests/wintun_pin_guard.rs") {
                continue;
            }
            let text = tunlion_source_scan::read(path);
            if (rel != FETCH && text.contains("wintun.net/builds")) || pins.iter().any(|p| text.contains(p.as_str())) {
                stray.push(rel);
            }
        }
    }
    assert!(stray.is_empty(), "these pin or fetch wintun themselves, not through {HOME}: {stray:?}");
}

/// Everything that fetches, checks or installs the payload reads the
/// manifest.
#[test]
fn the_fetch_the_checks_and_the_service_read_the_manifest() {
    for rel in [FETCH, "scripts/check-windows-payload.ps1"] {
        let text = tunlion_source_scan::workspace_read(rel);
        assert!(text.contains("packaging\\windows-payload.txt"), "{rel} reads {HOME}");
    }
    let wintun = tunlion_source_scan::workspace_read("desktop/scripts/check-wintun.sh");
    assert!(wintun.contains("packaging/windows-payload.txt"), "check-wintun.sh reads {HOME}");
    let svc = tunlion_source_scan::workspace_read("crates/filament-peerloop/src/l3/tun/overlay_svc.rs");
    assert!(svc.contains("include_str!(\"../../../../../packaging/windows-payload.txt\")"), "the overlay service compiles in {HOME}");
    for wf in [".github/workflows/cli-release.yml", ".github/workflows/windows-installer.yml"] {
        let text = tunlion_source_scan::workspace_read(wf);
        assert!(text.contains("scripts/check-windows-payload.ps1"), "{wf} checks its stage against {HOME}");
    }
}

/// The desktop stage (both desktop-release.yml and desktop-weight.yml run it)
/// fetches the DLL for Windows, the NSIS config installs it, and the installed
/// payload is checked.
#[test]
fn the_desktop_installer_ships_the_one_wintun() {
    let stage = tunlion_source_scan::workspace_read("desktop/scripts/stage.sh");
    assert!(stage.contains("scripts/fetch-wintun.ps1"), "stage.sh fetches wintun through {FETCH}");
    let conf = tunlion_source_scan::workspace_read("desktop/src-tauri/tauri.windows.conf.json");
    assert!(conf.contains("\"binaries/wintun.dll\": \"wintun.dll\""), "{conf}");
    for wf in [".github/workflows/desktop-release.yml", ".github/workflows/desktop-weight.yml"] {
        let text = tunlion_source_scan::workspace_read(wf);
        assert!(text.contains("desktop/scripts/stage.sh"), "{wf} stages through stage.sh");
    }
    let sidecar = tunlion_source_scan::workspace_read("desktop/scripts/check-sidecar.sh");
    assert!(sidecar.contains("check-wintun.sh"), "the release checks the installed payload");
    let weight = tunlion_source_scan::workspace_read(".github/workflows/desktop-weight.yml");
    assert!(weight.contains("check-wintun.sh"), "desktop-weight checks the installed payload");
}
