//! "How do I get the kernel overlay and device names on this platform" has one
//! answer: `filament_peerloop::mesh::kernel_overlay_how`. Every hint (the
//! doctor's names row, the userspace note, the Wintun banner, the NRPT error,
//! the `--install --system` refusal) prints it; nobody spells a platform's
//! hint again. The Windows daemon has no system service (#177; the overlay
//! service is what `up --install` offers), so no production text may send a
//! Windows user to `tunlion up --install --system` as administrator.

const HOME: &str = "crates/filament-peerloop/src/mesh.rs";

fn production_lines() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["cli/src", "crates", "desktop"]) {
        if rel.contains("/tests/") || rel.ends_with("tests.rs") || rel.ends_with("_tests.rs") {
            continue;
        }
        for l in tunlion_source_scan::production(&text).lines() {
            if !l.trim_start().starts_with("//") {
                out.push((rel.clone(), l.to_string()));
            }
        }
    }
    out
}

/// The per-platform hint words live in `kernel_overlay_how` only.
#[test]
fn only_kernel_overlay_how_spells_a_platform_hint() {
    let words = ["in an Administrator terminal", "asks for sudo once", "Windows has no tunlion service", "one administrator approval"];
    let stray: Vec<_> = production_lines()
        .into_iter()
        .filter(|(rel, l)| rel != HOME && words.iter().any(|w| l.contains(w)))
        .collect();
    assert!(stray.is_empty(), "a second copy of the overlay hint: {stray:?}");
}

/// The old false Windows hint: a system service "as administrator" that
/// `up --install --system` refuses on Windows.
#[test]
fn no_text_sends_windows_to_the_refused_system_service() {
    let stray: Vec<_> = production_lines()
        .into_iter()
        .filter(|(_, l)| l.contains("--install --system") && l.to_ascii_lowercase().contains("administrator"))
        .collect();
    assert!(stray.is_empty(), "points Windows at the refused system service: {stray:?}");
}
