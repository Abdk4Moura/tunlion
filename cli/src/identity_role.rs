//! What this device is to its mesh: the owner (it holds the owner signing key),
//! a joined device (it holds a certificate its owner issued), or neither yet.
//! The one reader, and the one place the words are spelled. `id`, `status`,
//! `doctor` and the first screen used to read the owner key and the
//! certificate each their own way; one of them (`local_device_cert()`) mints a
//! self-signed certificate on demand, so it answered "joined" on a fresh
//! device and created `overlay.ed25519` just by being asked.
//!
//! This reader LOOKS: it reads the owner key's presence and the certificate
//! FILE, and never writes. A guard (`tests/cli_integration/one_identity_role.rs`)
//! fails when another file spells the role words.

use crate::identity::DeviceCert;

/// The role word `status --json` and `id --json` carry.
pub(crate) const OWNER: &str = "owner";
pub(crate) const JOINED: &str = "joined-device";

#[derive(Debug, Clone)]
pub(crate) enum Role {
    /// Holds the owner signing key: its public key.
    Owner([u8; 32]),
    /// Holds a certificate from an owner. `cert` is None when the file exists
    /// but cannot be read.
    Joined { cert: Option<DeviceCert> },
    /// Neither: no identity yet (or a key-joined device; the membership says).
    None,
}

impl Role {
    /// Read the role from this device's files. Never creates anything.
    pub(crate) fn current() -> Role {
        if let Some(pk) = filament_peerloop::owner_authority::owner_pub(&crate::settings::config_dir()) {
            return Role::Owner(pk);
        }
        let path = crate::local_device_cert_path();
        if !path.exists() {
            return Role::None;
        }
        let cert = std::fs::read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
            .and_then(|record| DeviceCert::from_json(&record["cert"]));
        Role::Joined { cert }
    }

    /// `"owner"`, `"joined-device"`, or None. The JSON word.
    pub(crate) fn word(&self) -> Option<&'static str> {
        match self {
            Role::Owner(_) => Some(OWNER),
            Role::Joined { .. } => Some(JOINED),
            Role::None => None,
        }
    }

    /// The owner fingerprint (8 hex): the device's own key for the owner, the
    /// issuer's for a joined device whose certificate reads.
    pub(crate) fn fingerprint(&self) -> Option<String> {
        match self {
            Role::Owner(pk) => Some(hex::encode(&pk[..4])),
            Role::Joined { cert: Some(c) } => Some(hex::encode(&c.user_pub[..4])),
            _ => None,
        }
    }

    /// The owner's public key: this device's own, or the issuer of its
    /// certificate. Reads files; never mints a self-certificate.
    pub(crate) fn owner_key(&self) -> Option<[u8; 32]> {
        match self {
            Role::Owner(pk) => Some(*pk),
            Role::Joined { cert: Some(c) } => Some(c.user_pub),
            _ => None,
        }
    }

    pub(crate) fn is_owner(&self) -> bool {
        matches!(self, Role::Owner(_))
    }

    pub(crate) fn is_joined(&self) -> bool {
        matches!(self, Role::Joined { .. })
    }

    /// What a joined device calls itself in prose.
    pub(crate) fn joined_name() -> &'static str {
        "joined device"
    }

    /// The one line `id` says about a joined device.
    pub(crate) fn joined_line() -> &'static str {
        "joined device (no owner signing key)"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_and_fingerprints_follow_the_role() {
        let owner = Role::Owner([0xab; 32]);
        assert_eq!(owner.word(), Some("owner"));
        assert_eq!(owner.fingerprint().as_deref(), Some("abababab"));
        assert!(owner.is_owner() && !owner.is_joined());
        let unreadable = Role::Joined { cert: None };
        assert_eq!(unreadable.word(), Some("joined-device"));
        assert_eq!(unreadable.fingerprint(), None);
        assert_eq!(Role::None.word(), None);
    }

    /// A fresh config dir is no role at all, and asking leaves it empty.
    #[test]
    fn a_fresh_device_is_no_role_and_asking_writes_nothing() {
        let cfg = crate::tests::scratch_config_dir("identity-role-fresh");
        assert!(matches!(Role::current(), Role::None));
        let written: Vec<_> = std::fs::read_dir(crate::settings::config_dir())
            .map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect())
            .unwrap_or_default();
        assert!(!written.iter().any(|f| f == "overlay.ed25519"), "{written:?}");
        drop(cfg);
    }
}
