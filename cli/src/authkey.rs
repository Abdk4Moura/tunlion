//! Reading an auth key without putting it in argv.
//!
//! `tunlion add --for runner --out key` still works, and a file on disk is the
//! right answer when a secret manager mounts one. The friction is that a CI box
//! has to receive the file before it can join, so the one command people expect
//! (`tailscale up --authkey=...`) has no tunlion equivalent. Reading the same
//! material from an environment variable or a file (including stdin) gives that
//! command without making the key an argument: argv lands in `ps` output and in
//! shell history, and env vars do not.
//!
//! Precedence: an explicit `--auth-key-file` (or `-` for stdin) wins, then
//! `TUNLION_AUTH_KEY`. The value is trimmed and held in `Zeroizing` so it does
//! not linger in a freed buffer.

use anyhow::{bail, Context, Result};
use std::io::Read;
use std::path::Path;
use zeroize::Zeroizing;

/// The one environment variable a key (an auth key or an invitation) is read
/// from when no file is named.
pub(crate) const AUTH_KEY_ENV: &str = "TUNLION_AUTH_KEY";

/// The material, if any, from the explicit path (or stdin for `-`), else from
/// the environment. `Ok(None)` means "no key was offered", not an error.
pub(crate) fn from_env_or_file(explicit: Option<&Path>) -> Result<Option<Zeroizing<String>>> {
    if let Some(path) = explicit {
        let raw = if path == Path::new("-") {
            let mut s = String::new();
            std::io::stdin()
                .read_to_string(&mut s)
                .context("read the auth key from stdin")?;
            s
        } else {
            std::fs::read_to_string(path)
                .with_context(|| format!("read the auth key from {}", path.display()))?
        };
        return Ok(Some(clean(raw)?));
    }
    from_env_value(std::env::var(AUTH_KEY_ENV).ok())
}

/// The material in the environment variable's value, if any. Pure.
pub(crate) fn from_env_value(raw: Option<String>) -> Result<Option<Zeroizing<String>>> {
    match raw {
        Some(raw) if !raw.trim().is_empty() => Ok(Some(clean(raw)?)),
        _ => Ok(None),
    }
}

/// Trim, refuse empties, and hold the result in `Zeroizing`. Pure so the shape
/// is testable without touching the environment.
pub(crate) fn clean(raw: String) -> Result<Zeroizing<String>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("the auth key is empty");
    }
    Ok(Zeroizing::new(trimmed.to_string()))
}

#[cfg(test)]
mod tests {
    use super::clean;

    #[test]
    fn a_key_is_trimmed_and_zeroized_on_drop() {
        let key = clean("  filament-invite:v2:abc\n".to_string()).unwrap();
        assert_eq!(&*key, "filament-invite:v2:abc");
    }

    #[test]
    fn only_tunlion_auth_key_is_read_from_the_environment() {
        assert_eq!(super::AUTH_KEY_ENV, "TUNLION_AUTH_KEY");
        // The source names no other variable: older spellings are not read.
        let src = include_str!("authkey.rs");
        let code = &src[..src.find("#[cfg(test)]").unwrap()];
        for old in [concat!("TUNLION_", "AUTHKEY"), concat!("TUNLION_", "INVITE")] {
            assert!(!code.contains(old), "{old} is still read");
        }
        assert!(super::from_env_value(None).unwrap().is_none());
        assert!(super::from_env_value(Some("  ".into())).unwrap().is_none());
    }

    #[test]
    fn an_empty_key_is_refused_rather_than_sent_as_a_join() {
        let err = clean("   \n".to_string()).unwrap_err().to_string();
        assert!(err.contains("empty"), "{err}");
    }
}
