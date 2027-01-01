// Stamp the binary with commit + date for `tunlion --version`.
// CI can override via TUNLION_BUILD_SHA / TUNLION_BUILD_DATE.
use std::path::Path;
use std::process::Command;

/// Run a git command from the crate dir and return trimmed stdout on success.
fn git(args: &[&str]) -> Option<String> {
    Command::new("git")
        .args(args)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Emit a `rerun-if-changed` for a path if it actually exists. Cargo only
/// re-runs the build script when a WATCHED, EXISTING file changes, so we resolve
/// the real on-disk paths (which differ for plain clones, worktrees, and packed
/// refs) instead of hard-coding `../.git/...`.
fn watch_if_exists(path: &str) {
    if !path.is_empty() && Path::new(path).exists() {
        println!("cargo:rerun-if-changed={path}");
    }
}

// The Mach-O covered-bytes parser, shared with the runtime check in
// src/touchid.rs. In the build script only a macOS build reads it, so a Linux
// build script sees no use of it.
#[allow(dead_code)]
#[path = "src/touchid_digest.rs"]
mod touchid_digest;
// The same for the security key helper (ELF on Linux, Mach-O on macOS).
#[allow(dead_code)]
#[path = "src/fido_digest.rs"]
mod fido_digest;

#[path = "build_profile.rs"]
mod build_profile_path;

/// Profile name for `--version` and the capability harness. Path-derived first
/// (see build_profile.rs for the layouts), then cargo's coarse PROFILE
/// (`debug`/`release`), then "unknown".
fn build_profile() -> String {
    std::env::var_os("OUT_DIR")
        .and_then(|out| build_profile_path::profile_from_out_dir(Path::new(&out)))
        .or_else(|| std::env::var("PROFILE").ok())
        .unwrap_or_else(|| "unknown".into())
}

fn main() {
    // Windows: the loader resolves tunlion.exe's static imports from
    // System32 only, never from the folder it runs from. A per-user install
    // folder is writable by every program the user runs, and the same
    // binary runs elevated once to install the overlay service
    // (platform/overlay_service.rs): a planted DLL there must never load.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc")
    {
        println!("cargo:rustc-link-arg-bin=tunlion=/DEPENDENTLOADFLAG:0x800");
    }
    let sha = std::env::var("TUNLION_BUILD_SHA")
        .ok()
        .or_else(|| git(&["rev-parse", "--short", "HEAD"]));
    let date = std::env::var("TUNLION_BUILD_DATE").ok().or_else(|| {
        Command::new("date")
            .args(["-u", "+%Y-%m-%d"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
    });
    let profile = build_profile();
    println!("cargo:rustc-env=TUNLION_BUILD_PROFILE={profile}");
    println!(
        "cargo:rustc-env=TUNLION_BUILD_INFO={} ({} {} profile={})",
        env!("CARGO_PKG_VERSION"),
        sha.unwrap_or_else(|| "dev".into()),
        date.unwrap_or_else(|| "unstamped".into()),
        profile,
    );

    // Re-stamp whenever HEAD moves (new commit, checkout, branch switch), not
    // just when the env overrides change. We ask git for the real paths so this
    // works in plain checkouts, linked worktrees, and packed-ref repos alike.
    //
    //   * HEAD itself: changes on checkout / branch switch (per-worktree).
    //   * The ref HEAD points at (e.g. refs/heads/<branch>): changes on commit.
    //   * packed-refs: the fallback when the branch ref is packed (loose file
    //     absent), so a commit that updates a packed ref still re-triggers.
    if let Some(head) = git(&["rev-parse", "--git-path", "HEAD"]) {
        watch_if_exists(&head);
    }
    // The loose file backing the currently checked-out ref, if any.
    if let Some(symref) = git(&["symbolic-ref", "-q", "HEAD"])
        && let Some(ref_path) = git(&["rev-parse", "--git-path", &symref])
    {
        watch_if_exists(&ref_path);
    }
    // packed-refs lives in the common dir; covers the packed-ref case.
    if let Some(packed) = git(&["rev-parse", "--git-path", "packed-refs"]) {
        watch_if_exists(&packed);
    }

    println!("cargo:rerun-if-env-changed=TUNLION_BUILD_SHA");
    println!("cargo:rerun-if-env-changed=TUNLION_BUILD_DATE");

    // `l3`: one cfg gating the L3 overlay data plane, set on every platform that
    // has a TUN backend under src/tun/. Portable overlay code uses `#[cfg(l3)]`
    // instead of enumerating target_os everywhere; adding a backend (e.g. Windows
    // Wintun) is a one-line change here. Platform-SPECIFIC bits (Linux setcap) keep
    // their own `cfg(target_os = ...)`.
    println!("cargo:rustc-check-cfg=cfg(l3)");
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if matches!(os.as_str(), "linux" | "macos" | "windows" | "android") {
        println!("cargo:rustc-cfg=l3");
    }

    // The Touch ID helper this binary may run (src/touchid.rs): its digest is
    // pinned here from the helper built for the same release
    // (cli/macos/touchid/build.sh). A macOS build without it has no Touch ID.
    println!("cargo:rustc-check-cfg=cfg(touchid_ci)");
    println!("cargo:rerun-if-env-changed=TUNLION_TOUCHID_HELPER");
    if os == "macos"
        && let Ok(helper) = std::env::var("TUNLION_TOUCHID_HELPER")
    {
        println!("cargo:rerun-if-changed={helper}");
        let bytes = std::fs::read(&helper).unwrap_or_else(|e| panic!("TUNLION_TOUCHID_HELPER {helper}: {e}"));
        let covered = touchid_digest::covered_bytes(&bytes)
            .unwrap_or_else(|e| panic!("TUNLION_TOUCHID_HELPER {helper}: {e}"));
        use sha2::Digest as _;
        let mut h = sha2::Sha256::new();
        h.update(touchid_digest::DIGEST_DOMAIN);
        h.update(&covered);
        let hex: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
        println!("cargo:rustc-env=TUNLION_TOUCHID_DIGEST={hex}");
    }

    // The security key helper this binary may run (src/platform/fido.rs),
    // pinned the same way from the helper built for the same release
    // (cli/fido-helper). A Linux or macOS build without it has no security
    // key support: it never runs an unchecked helper.
    println!("cargo:rerun-if-env-changed=TUNLION_FIDO_HELPER");
    if matches!(os.as_str(), "linux" | "macos")
        && let Some(helper) = std::env::var("TUNLION_FIDO_HELPER").ok().map(|h| h.trim().to_string()).filter(|h| !h.is_empty())
    {
        println!("cargo:rerun-if-changed={helper}");
        let bytes = std::fs::read(&helper).unwrap_or_else(|e| panic!("TUNLION_FIDO_HELPER {helper}: {e}"));
        let covered = fido_digest::covered_bytes(&bytes).unwrap_or_else(|e| panic!("TUNLION_FIDO_HELPER {helper}: {e}"));
        use sha2::Digest as _;
        let mut h = sha2::Sha256::new();
        h.update(fido_digest::DIGEST_DOMAIN);
        h.update(&covered);
        let hex: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
        println!("cargo:rustc-env=TUNLION_FIDO_DIGEST={hex}");
    }
}
