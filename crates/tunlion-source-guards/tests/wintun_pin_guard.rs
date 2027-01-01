//! wintun.dll is fetched in one place: `scripts/fetch-wintun.ps1` holds the
//! pinned version, URL and SHA256, and every Windows package (the CLI zip, the
//! Inno installer, the desktop NSIS installer via `desktop/scripts/stage.sh`,
//! the L3 artifact, the CI worker, the acceptance script) calls it, so the pin
//! cannot drift between them.

const HOME: &str = "scripts/fetch-wintun.ps1";

#[test]
fn only_fetch_wintun_pins_wintun() {
    let home = tunlion_source_scan::workspace_read(HOME);
    let sha = home.split("$Sha256 = '").nth(1).and_then(|r| r.split('\'').next()).expect("fetch-wintun.ps1 pins a $Sha256");
    assert_eq!(sha.len(), 64, "{sha}");
    let mut stray = Vec::new();
    for ext in ["yml", "ps1", "sh", "py", "iss"] {
        for (rel, path) in tunlion_source_scan::workspace_files_with(&[".github/workflows", "scripts", "desktop/scripts", "packaging"], ext) {
            if rel == HOME {
                continue;
            }
            let text = tunlion_source_scan::read(path);
            if text.contains("wintun.net/builds") || text.contains(sha) {
                stray.push(rel);
            }
        }
    }
    assert!(stray.is_empty(), "these fetch or pin wintun themselves, not through {HOME}: {stray:?}");
}

/// The desktop stage (both desktop-release.yml and desktop-weight.yml run it)
/// fetches the DLL for Windows, the NSIS config installs it, and the installed
/// payload is checked.
#[test]
fn the_desktop_installer_ships_the_one_wintun() {
    let stage = tunlion_source_scan::workspace_read("desktop/scripts/stage.sh");
    assert!(stage.contains("scripts/fetch-wintun.ps1"), "stage.sh fetches wintun through {HOME}");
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
