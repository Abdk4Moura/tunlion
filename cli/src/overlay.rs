//! Host glue for `filament-overlay`.
//!
//! The addressing, the announce ceremony and the replay rule live in the crate,
//! which knows nothing about this machine. The key load/generate lives in the
//! library's explicit-path `OverlayKey`; what stays here is WHERE the key and
//! sequence files live and the sequence helper.

use anyhow::Result;

pub use filament_overlay::*;

pub(crate) fn key() -> filament_peerloop::recv::store::OverlayKey {
    filament_peerloop::recv::store::OverlayKey::new(key_path())
}

pub(crate) fn key_path() -> std::path::PathBuf {
    crate::platform::Paths::config_path(filament_peerloop::recv::store::OVERLAY_KEY_FILE)
}

fn seq_path() -> std::path::PathBuf {
    crate::platform::Paths::config_path("overlay.announce-seq")
}

/// This process's announce sequence, persisted beside the identity key.
///
/// See `filament_overlay::next_announce_seq_at` for WHY it is persisted: an
/// in-process counter restarts at zero and permanently locks this device out of
/// peers that still hold a higher last-seen. The first call for the process
/// opens the reservation (`filament_overlay::AnnounceSeq`: one load, one
/// store); every number after that comes from memory.
pub fn announce_seq() -> std::sync::Arc<filament_overlay::AnnounceSeq> {
    filament_overlay::announce_seq_for_path(&seq_path())
}

/// The next announce sequence number (see [`announce_seq`]).
pub fn next_announce_seq() -> u64 {
    announce_seq().next()
}

/// Load the overlay key, generating and persisting it (PKCS8, 0600) on first
/// use. The generation and the file format are the library's explicit-path
/// `OverlayKey`; this module only names the process path.
pub fn load_identity() -> Result<Identity> {
    filament_peerloop::recv::store::OverlayKey::new(key_path()).identity()
}

/// Convenience: load the overlay key and return just the 32-byte public key.
pub fn overlay_pubkey_bytes() -> Result<[u8; 32]> {
    Ok(load_identity()?.public_key_bytes())
}

/// This device's public key if it already has one; never makes one. What a
/// read (`status`, `devices`) asks: looking at a directory leaves it as found.
pub fn existing_pubkey_bytes() -> Option<[u8; 32]> {
    key_path().exists().then(|| overlay_pubkey_bytes().ok()).flatten()
}

/// Convenience: sign arbitrary bytes with this device's overlay private key.
pub fn overlay_sign_possession(msg: &[u8]) -> Result<[u8; 64]> {
    Ok(load_identity()?.sign(msg))
}

#[cfg(test)]
mod read_paths_never_mint_tests {
    /// The modules a look reads through (the device listing, the one name
    /// resolver, the roster, the access target, the expose picker) ask for
    /// this device's key with `existing_pubkey_bytes`, which never makes one.
    /// `overlay_pubkey_bytes` makes the key on first use, so a cancelled `add`
    /// or a `devices` on an empty directory left `overlay.ed25519` behind.
    #[test]
    fn the_read_modules_never_ask_for_a_key_that_mints() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut bad = Vec::new();
        for f in ["device_names.rs", "roster.rs", "listing_snapshot.rs", "device_view.rs", "expose.rs", "access_target.rs"] {
            let text = std::fs::read_to_string(src.join(f)).unwrap();
            let body = text.split("#[cfg(test)]").next().unwrap();
            for (i, line) in body.lines().enumerate() {
                if line.contains("overlay_pubkey_bytes(") && !line.trim_start().starts_with("//") {
                    bad.push(format!("{f}:{}", i + 1));
                }
            }
        }
        assert!(bad.is_empty(), "these reads can make the device key; use existing_pubkey_bytes: {bad:?}");
    }
}
