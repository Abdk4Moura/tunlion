// Thin WASM shim — the real source now lives in the standalone `filament-pair`
// crate (crates/filament-pair). filament-pake is publish=false; used only for
// browser wasm builds. Re-exporting keeps the wasm-bindgen surface (mod wasm in
// filament-pair's lib.rs) and every public fn available under `filament_pake::*`.
//
// Browser/native agreement is pinned by known-answer vectors
// (crates/filament-pair/vectors/pair_session_v1.json), checked by the crate's
// tests and by the browser test against this module.
pub use filament_pair::*;

#[cfg(target_arch = "wasm32")]
mod link_liveness;
