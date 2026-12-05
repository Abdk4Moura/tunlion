//! The WireGuard preshared key for the kernel L3 path, taken from the direct
//! QUIC link that carried the WireGuard key exchange.
//!
//!   psk     = TLS exporter(conn, "tunlion-wg-psk-v1", lo || hi, 32)
//!   link id = TLS exporter(conn, "tunlion-wg-link-id-v1", "", 16)
//!
//! `lo || hi` are the two raw WireGuard public keys in byte order, so both
//! ends pass the same context whichever of them is "ours". The link id names
//! the connection an offer was made on; it is a separate export, so it says
//! nothing about the key.
//!
//! Peer links negotiate only X25519MLKEM768 (see `handshake::provider`), so
//! the exporter, and with it the preshared key, rests on the hybrid exchange.
//! A key exported from one QUIC session is fixed for that session: it is
//! rotated by a new connection, not over time.
//!
//! [`WgPsk`] can only be built from a `quinn::Connection`. Configuring a
//! WireGuard peer takes one, so a link without a QUIC connection (a WebRTC
//! DataChannel, direct or relayed) has no way to reach that step.

use anyhow::{anyhow, Result};

// PROTOCOL LITERALS: frozen once shipped; both ends derive these exact bytes.
// `tunlion-wg-psk-v1` is the name reserved for this export by the channel key
// exchange (filament-pair `channel.rs`).
pub(crate) const WG_PSK_LABEL: &[u8] = b"tunlion-wg-psk-v1";
pub(crate) const WG_LINK_ID_LABEL: &[u8] = b"tunlion-wg-link-id-v1";

/// The exporter context: the two public keys, lower first.
pub fn psk_context(a: &[u8; 32], b: &[u8; 32]) -> [u8; 64] {
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    let mut ctx = [0u8; 64];
    ctx[..32].copy_from_slice(lo);
    ctx[32..].copy_from_slice(hi);
    ctx
}

/// A WireGuard preshared key exported from a direct QUIC connection.
pub struct WgPsk([u8; 32]);

impl WgPsk {
    /// Export the key for the WireGuard pair (`ours`, `theirs`) from `conn`.
    pub fn export(conn: &quinn::Connection, ours: &[u8; 32], theirs: &[u8; 32]) -> Result<Self> {
        let mut out = [0u8; 32];
        conn.export_keying_material(&mut out, WG_PSK_LABEL, &psk_context(ours, theirs))
            .map_err(|e| anyhow!("export the WireGuard preshared key: {e:?}"))?;
        Ok(Self(out))
    }

    /// The key bytes, for handing to `wg` on stdin.
    pub fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for WgPsk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WgPsk(..)")
    }
}

impl Drop for WgPsk {
    fn drop(&mut self) {
        self.0 = [0u8; 32];
        std::hint::black_box(&self.0);
    }
}

/// The id of the connection an offer names (see the module doc).
pub fn link_id(conn: &quinn::Connection) -> Result<[u8; 16]> {
    let mut out = [0u8; 16];
    conn.export_keying_material(&mut out, WG_LINK_ID_LABEL, b"")
        .map_err(|e| anyhow!("export the WireGuard link id: {e:?}"))?;
    Ok(out)
}

#[cfg(test)]
#[path = "wg_psk_tests.rs"]
mod tests;
