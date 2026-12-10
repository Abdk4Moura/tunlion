//! The bytes of the security key helper (`tunlion-fido`) that its pinned
//! digest covers, and that digest.
//!
//! The PIN of the person's security key passes through the helper, so the
//! CLI runs only the helper its own release was built with, as it does for
//! the Touch ID helper (touchid_digest.rs). On macOS the helper is a Mach-O
//! that a re-signing may rewrite: the same covered bytes as the Touch ID
//! helper (the image up to its code signature). On Linux it is an ELF that
//! nothing rewrites: the whole file is covered.
//!
//! std only, plus SHA-256 from the caller: build.rs includes this file to
//! compute the pin.

/// Domain separation for the pinned SHA-256: never the Touch ID helper's.
pub const DIGEST_DOMAIN: &[u8] = b"tunlion/fido-helper/v1\0";

const ELF_MAGIC: &[u8; 4] = b"\x7fELF";

/// The covered bytes, or why the file is refused.
pub fn covered_bytes(file: &[u8]) -> Result<Vec<u8>, &'static str> {
    if file.starts_with(ELF_MAGIC) {
        return Ok(file.to_vec());
    }
    super::touchid_digest::covered_bytes(file)
}
