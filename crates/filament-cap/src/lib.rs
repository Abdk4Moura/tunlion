//! filament-cap: the invitation (legacy auth key) layer and the identity
//! facts a link carries. The capability store, its signed operations and the
//! fleet grant sets were retired (docs/design-access.md section 17); access is
//! decided by `tunlion-access`.

pub mod capability;
pub mod ephemeral;
