//! The transport ladder: an authenticated byte pipe to a peer behind NAT, that
//! fails over.
//!
//! `net` is signalling and WebRTC; `direct` is authenticated QUIC with the
//! fallback ladder. Both implement the `Transport` trait, which is the whole
//! interface the layers above need: send bytes, receive bytes, tell me the
//! channel binding, tell me the route.
//!
//! # What it does not know
//!
//! Nothing here knows how to draw on a terminal, where this machine keeps config
//! files, how the user configured membership, or how to enumerate local
//! interfaces. Every correctness read arrives through an explicit
//! [`TransportContext`] owned by the calling engine; `hooks` is limited to
//! process-wide diagnostics and descriptive probes with safe defaults.
//!
//! That separation is why this could become a crate at all, and it was done as
//! its own step, before the files moved: the transport is what tunlion's
//! reliability rests on, and a half-verified transport is worse than a coupled
//! one.

/// This process's instance nonce, generated once and fixed for the
/// process's life. Every transport handshake carries it, and admission
/// refuses any link whose far nonce equals it: a shared pair secret proves
/// "one of the two holders", never "the other holder", so without this a
/// device dialing its own listener authenticates perfectly as its own
/// peer. Two processes (even on one machine) generate different nonces;
/// the proven-device-key check covers that remaining same-device case.
pub fn instance_nonce() -> [u8; 32] {
    use std::sync::OnceLock;
    static NONCE: OnceLock<[u8; 32]> = OnceLock::new();
    *NONCE.get_or_init(|| {
        let mut seed = [0u8; 32];
        #[cfg(unix)]
        {
            use std::io::Read;
            if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
                let _ = f.read_exact(&mut seed);
            }
        }
        if seed.iter().all(|b| *b == 0) {
            // No OS randomness reachable: mix process facts (pid, start
            // time, a randomly-keyed hasher) -- uniqueness across
            // processes is all the equality check needs.
            use std::hash::{BuildHasher, Hasher};
            let mut x = std::process::id() as u64;
            x ^= std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0);
            for slot in seed.chunks_mut(8) {
                let mut h = std::collections::hash_map::RandomState::new().build_hasher();
                h.write_u64(x);
                x = h.finish();
                slot.copy_from_slice(&x.to_le_bytes()[..slot.len()]);
            }
        }
        seed
    })
}

pub mod clock;
pub mod direct;
pub mod control_limits;
mod context;
pub use context::TransportContext;
#[cfg(feature = "sim")]
pub use context::{HttpBackend, SignalingConnector};
pub mod hooks;
pub mod http;
pub mod lan;
pub mod net;
pub mod turn_bridge;
