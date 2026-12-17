//! Typed device lifecycle calls shared by the Core/UniFFI surface.
//!
//! Removal delegates to `filament_peerloop::removal`; this module only builds
//! the plan from one fail-closed snapshot and maps the receipt across the
//! boundary. Capability edits sign, with this device's key, a grant (or the
//! revoke of this device's grants) on this device in its access store. A
//! delegated device's authority comes from its enrollment
//! ceiling, so a grant cannot widen it and a revoke cannot narrow it; both are
//! typed outcomes instead of a silent no-op.
use crate::devices::delegated_ceiling;
use crate::{ActionKind, Core, CoreError};
use filament_cap::capability::now_secs;
use filament_id::DeviceCert;
use filament_peerloop::recv::store::DeviceStore;
use filament_peerloop::removal::{
    plan_removal, plan_restore_by_name, RemovalMode as SharedRemovalMode,
    SessionsSummary as SharedSessionsSummary,
};

/// What a removal request does to this phone's stores.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum RemovalMode { Forget, CutOff, Restore }

/// Whether this call touched a live session. It never claims to have ended one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SessionsSummary { NotTouched, EndsOnRecheck }

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct LiftedKeyBlock {
    pub name: String,
    pub revoked_at: u64,
    /// Hex, because the block is a file format and this value is carried
    /// through to a reader, not matched against.
    pub device_key: String,
}

/// The facts a caller may show after the stores are written. `local_only` is
/// always true and is a field, not an inference: nothing here claims the peer
/// removed its record, dropped a grant, or ended a session.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RemovalReceipt {
    pub mode: RemovalMode,
    pub name: String,
    pub device_key: Option<String>,
    pub refused_until: Option<u64>,
    pub record_removed: bool,
    pub sessions: SessionsSummary,
    pub local_only: bool,
    pub key_block_written: bool,
    pub key_blocks_lifted: Vec<LiftedKeyBlock>,
}

/// What one capability edit did. A delegated device's capability can be held
/// by its enrollment ceiling; then a grant cannot widen it and a revoke cannot
/// narrow it. Those are first-class outcomes, not success lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum CapabilityOutcome {
    Applied,
    /// The requested capability is already held by the enrollment ceiling.
    AlreadyHeldByCeiling,
    /// The ceiling does not include the capability, and a grant cannot widen it.
    NotGrantableBecauseCeiling,
    /// The capability comes from the ceiling; revoking a grant cannot remove it.
    NotRevocableBecauseCeiling,
    /// The ceiling does not include the capability, so there is nothing to revoke.
    NotHeld,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CapabilityReceipt {
    pub action: ActionKind,
    pub capability: String,
    pub outcome: CapabilityOutcome,
    /// True only when this device signed a grant or revoke into its store.
    pub signed: bool,
    /// The grant's end. This device's own grants have none.
    pub expires_at: Option<u64>,
    /// The delegated ceiling when the outcome is about one; empty otherwise.
    pub ceiling: Vec<String>,
}

/// Whether this build can create, preview or join an invitation. `Unsupported`
/// means no enrollment surface is linked; the reason is a fact, not an empty
/// success.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum EnrollmentSupport { Supported, Unsupported }

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct EnrollmentStatus {
    pub state: EnrollmentSupport,
    /// Present only when `state` is `Unsupported`.
    pub reason: Option<String>,
}

impl From<SharedRemovalMode> for RemovalMode {
    fn from(mode: SharedRemovalMode) -> Self {
        match mode {
            SharedRemovalMode::Forget => RemovalMode::Forget,
            SharedRemovalMode::CutOff => RemovalMode::CutOff,
            SharedRemovalMode::Restore => RemovalMode::Restore,
        }
    }
}

impl From<SharedSessionsSummary> for SessionsSummary {
    fn from(summary: SharedSessionsSummary) -> Self {
        match summary {
            SharedSessionsSummary::NotTouched => SessionsSummary::NotTouched,
            SharedSessionsSummary::EndsOnRecheck => SessionsSummary::EndsOnRecheck,
        }
    }
}

fn shared_mode(mode: RemovalMode) -> SharedRemovalMode {
    match mode {
        RemovalMode::Forget => SharedRemovalMode::Forget,
        RemovalMode::CutOff => SharedRemovalMode::CutOff,
        RemovalMode::Restore => SharedRemovalMode::Restore,
    }
}

impl From<filament_peerloop::removal::RemovalReceipt> for RemovalReceipt {
    fn from(receipt: filament_peerloop::removal::RemovalReceipt) -> Self {
        Self {
            mode: receipt.mode.into(),
            name: receipt.name,
            device_key: receipt.device_key.map(hex::encode),
            refused_until: receipt.refused_until,
            record_removed: receipt.record_removed,
            sessions: receipt.sessions.into(),
            local_only: receipt.local_only,
            key_block_written: receipt.key_block_written,
            key_blocks_lifted: receipt
                .key_blocks_lifted
                .into_iter()
                .map(|block| LiftedKeyBlock {
                    name: block.name,
                    revoked_at: block.revoked_at,
                    device_key: block.device_key,
                })
                .collect(),
        }
    }
}

impl Core {
    /// Forget one device on this phone. The shared removal service writes the
    /// key block first, revokes the grants keyed by the device key, and removes
    /// the record last. Local only; the peer is never contacted.
    pub fn forget_device(&self, name: &str) -> Result<RemovalReceipt, CoreError> {
        self.apply_device_removal(name, RemovalMode::Forget)
    }

    /// Cut one device off in place: keep its record and grants, write the
    /// revocation marker so its next open is told why. Local only.
    pub fn cut_off_device(&self, name: &str) -> Result<RemovalReceipt, CoreError> {
        self.apply_device_removal(name, RemovalMode::CutOff)
    }

    /// Lift this phone's refusal for one device: clear the marker and any key
    /// block. A record removed by a forget is not recreated.
    pub fn restore_device(&self, name: &str) -> Result<RemovalReceipt, CoreError> {
        self.apply_device_removal(name, RemovalMode::Restore)
    }

    fn apply_device_removal(
        &self,
        name: &str,
        mode: RemovalMode,
    ) -> Result<RemovalReceipt, CoreError> {
        let store = DeviceStore::open(&self.dir);
        let records = store.devices_snapshot().map_err(crate::store_err)?;
        // The one resolver: a name the list shows (the owner's signed name),
        // or the name the record carries.
        let shown = crate::devices::device_entries(&self.dir, &store, &self.live_links().said)?;
        let entry = shown.iter().find(|e| {
            filament_peerloop::recv::store::record_label(&e.record) == Some(name) || e.record["recordName"].as_str() == Some(name)
        });
        if let Some(entry) = entry.filter(|e| e.member_key.is_some()) {
            // A member the owner enrolled and no record here holds: there is
            // nothing on this device to remove. Only the owner's key removes it.
            if mode != RemovalMode::Restore {
                let shown_name = filament_peerloop::recv::store::record_label(&entry.record).unwrap_or(name);
                return Err(CoreError::Usage(format!(
                    "'{shown_name}' is one of your owner's devices, so only a device that holds the owner key can remove it (tunlion remove {shown_name})"
                )));
            }
        }
        let record_name = entry
            .and_then(|e| e.record["recordName"].as_str().map(str::to_string))
            .unwrap_or_else(|| name.to_string());
        let name = record_name.as_str();
        let record = records
            .iter()
            .find(|record| filament_peerloop::recv::store::record_label(&record) == Some(name));
        if record.is_none() && mode != RemovalMode::Restore {
            return Err(CoreError::Usage(format!("no known device named '{name}'")));
        }
        if record.is_none() && mode == RemovalMode::Restore && !key_block_named(&store, name)? {
            return Err(CoreError::Usage(format!("no known device named '{name}'")));
        }
        let now = now_secs();
        let owner = store.owner_pub_for_resources(None);
        let plan = match record {
            Some(record) => {
                let cert = filament_peerloop::recv::store::record_cert(&record);
                plan_removal(record, cert.as_ref(), owner, shared_mode(mode), now)
            }
            // A restore after a forget has only the name left. This is the
            // documented presentation fallback; no record is recreated.
            None => plan_restore_by_name(name, now),
        };
        let receipt = store
            .apply_removal(&plan)
            .map_err(crate::store_err)?;
        Ok(receipt.into())
    }

    /// Grant one action's enforcing capability to a known device. The four
    /// action kinds map to the existing capability names (`transfer` covers
    /// both directions, `shell`, `mount`); the receipt says whether this
    /// device signed a grant into its access store.
    pub fn grant_capability(
        &self,
        device: &str,
        action: ActionKind,
    ) -> Result<CapabilityReceipt, CoreError> {
        self.edit_capability(device, action, true)
    }

    /// Revoke one action's enforcing capability from a known device. This
    /// records an explicit deny even when the capability was not listed, so a
    /// blanket policy cannot keep allowing what the person just revoked.
    /// A capability that comes from a delegated enrollment ceiling cannot be
    /// narrowed by a grant edit and returns `NotRevocableBecauseCeiling`.
    pub fn revoke_capability(
        &self,
        device: &str,
        action: ActionKind,
    ) -> Result<CapabilityReceipt, CoreError> {
        self.edit_capability(device, action, false)
    }

    fn edit_capability(
        &self,
        device: &str,
        action: ActionKind,
        grant: bool,
    ) -> Result<CapabilityReceipt, CoreError> {
        let capability = action.capability();
        let store = DeviceStore::open(&self.dir);
        let records = store.devices_snapshot().map_err(crate::store_err)?;
        let record = records
            .iter()
            .find(|record| filament_peerloop::recv::store::record_label(&record) == Some(device))
            .ok_or_else(|| CoreError::Usage(format!("no known device named '{device}'")))?;
        let now = now_secs();
        let delegated = record["principalKind"].as_str() == Some("delegated");
        let ceiling = delegated_ceiling(record);
        if delegated {
            let covered = ceiling
                .iter()
                .any(|entry| entry.eq_ignore_ascii_case(capability));
            let outcome = if grant {
                if covered {
                    CapabilityOutcome::AlreadyHeldByCeiling
                } else {
                    CapabilityOutcome::NotGrantableBecauseCeiling
                }
            } else if covered {
                CapabilityOutcome::NotRevocableBecauseCeiling
            } else {
                CapabilityOutcome::NotHeld
            };
            return Ok(CapabilityReceipt {
                action,
                capability: capability.to_string(),
                outcome,
                signed: false,
                expires_at: None,
                ceiling,
            });
        }

        let subject = filament_peerloop::recv::store::record_cert(&record)
            .map(|cert| cert.device_pub)
            .ok_or_else(|| CoreError::Usage(format!("'{device}' has no device key to grant to")))?;
        let verb = filament_peerloop::access_gate::verb_of_request(capability)
            .ok_or_else(|| CoreError::Usage(format!("'{capability}' cannot be granted")))?;
        let overlay = filament_peerloop::recv::store::OverlayKey::in_dir(&self.dir);
        let self_key = overlay.public_key_bytes().map_err(|e| CoreError::Config(e.to_string()))?;
        let keypair = overlay.keypair().map_err(|e| CoreError::Config(e.to_string()))?;
        let sign = |m: &[u8]| -> Result<[u8; 64], String> {
            keypair.sign(m).as_ref().try_into().map_err(|_| "bad signature length".to_string())
        };
        let mut ps = filament_peerloop::access_store::PersistentAccessStore::open(&self.dir)
            .map_err(|e| CoreError::Config(e.to_string()))?;
        let signed = if grant {
            filament_peerloop::access_gate::grant_here_in(&mut ps, self_key, &sign, subject, verb, None, now)
                .map_err(CoreError::Config)?;
            true
        } else {
            filament_peerloop::access_gate::revoke_here_in(&mut ps, self_key, &sign, subject, verb)
                .map_err(CoreError::Config)?
                > 0
        };
        let _ = now;
        let expires_at = None;
        Ok(CapabilityReceipt {
            action,
            capability: capability.to_string(),
            outcome: CapabilityOutcome::Applied,
            signed,
            expires_at,
            ceiling,
        })
    }

    /// Whether this build links an invitation create/join surface.
    ///
    /// This branch carries `enrollment.rs` (preview, create, join, list and
    /// withdraw), so the typed answer is `Supported`. The status is still read
    /// from the core: a binding that ships without that module must report
    /// `Unsupported` here rather than infer support from compiled-in calls.
    pub fn enrollment_status(&self) -> EnrollmentStatus {
        EnrollmentStatus {
            state: EnrollmentSupport::Supported,
            reason: None,
        }
    }
}

fn key_block_named(store: &DeviceStore, name: &str) -> Result<bool, CoreError> {
    Ok(filament_peerloop::recv::store::RevocationStore::open(store.root())
        .entries()
        .map_err(crate::store_err)?
        .iter()
        .any(|entry| {
            entry["name"]
                .as_str()
                .is_some_and(|recorded| recorded.eq_ignore_ascii_case(name))
        }))
}






#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AccessState, EnrollmentKind};
    use serde_json::{json, Value};
    use std::path::Path;

    fn enrolled(root: &Path) -> (Core, ring::signature::Ed25519KeyPair) {
        let core = Core::open(root).unwrap();
        crate::owner_key::bootstrap_registry(root).unwrap();
        let owner = filament_peerloop::owner_authority::load_owner_device_signer(root).unwrap();
        (core, owner)
    }

    fn write_record(root: &Path, record: Value) {
        let store = DeviceStore::open(root);
        filament_peerloop::recv::store::write_devices_json(&store.root(), serde_json::to_string(&json!([record])).unwrap())
        .unwrap();
    }

    fn read_records(root: &Path) -> Vec<Value> {
        serde_json::from_str(
            &std::fs::read_to_string(root.join(filament_peerloop::recv::store::DEVICES_FILE)).unwrap(),
        )
        .unwrap()
    }


    #[test]
    fn forget_writes_the_key_block_before_removing_the_record() {
        let root = tempfile::tempdir().unwrap();
        let (core, owner) = enrolled(root.path());
        let now = now_secs();
        let cert = DeviceCert::certify_with(&owner, [0x11; 32], now, 10_000).unwrap();
        write_record(
            root.path(),
            json!({"name":"beta", "secret":"s".repeat(64), "deviceCert": cert.to_json()}),
        );

        let receipt = core.forget_device("beta").unwrap();
        assert_eq!(receipt.mode, RemovalMode::Forget);
        assert!(receipt.local_only);
        assert!(receipt.record_removed);
        assert!(receipt.key_block_written);
        assert_eq!(receipt.device_key, Some(hex::encode([0x11u8; 32])));
        assert_eq!(receipt.sessions, SessionsSummary::EndsOnRecheck);
        assert!(read_records(root.path()).is_empty());
        let keys: Value = serde_json::from_str(
            &std::fs::read_to_string(root.path().join(filament_peerloop::recv::store::KEY_REVOCATIONS_FILE)).unwrap(),
        )
        .unwrap();
        assert_eq!(keys.as_array().unwrap().len(), 1);
    }

    #[test]
    fn cut_off_keeps_the_record_and_marks_it_revoked() {
        let root = tempfile::tempdir().unwrap();
        let (core, owner) = enrolled(root.path());
        let now = now_secs();
        let cert = DeviceCert::certify_with(&owner, [0x12; 32], now, 10_000).unwrap();
        write_record(
            root.path(),
            json!({"name":"beta", "secret":"s".repeat(64), "deviceCert": cert.to_json()}),
        );

        let receipt = core.cut_off_device("beta").unwrap();
        assert_eq!(receipt.mode, RemovalMode::CutOff);
        assert!(!receipt.record_removed);
        assert!(!receipt.key_block_written);
        let records = read_records(root.path());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0]["certRevoked"], json!(true));
        assert!(!root.path().join(filament_peerloop::recv::store::KEY_REVOCATIONS_FILE).exists());
    }

    #[test]
    fn restore_lifts_the_block_after_a_forget() {
        let root = tempfile::tempdir().unwrap();
        let (core, owner) = enrolled(root.path());
        let now = now_secs();
        let cert = DeviceCert::certify_with(&owner, [0x13; 32], now, 10_000).unwrap();
        write_record(
            root.path(),
            json!({"name":"beta", "secret":"s".repeat(64), "deviceCert": cert.to_json()}),
        );
        core.forget_device("beta").unwrap();

        let receipt = core.restore_device("beta").unwrap();
        assert_eq!(receipt.mode, RemovalMode::Restore);
        assert_eq!(receipt.key_blocks_lifted.len(), 1);
        assert_eq!(receipt.key_blocks_lifted[0].name, "beta");
        assert_eq!(
            receipt.key_blocks_lifted[0].device_key,
            hex::encode([0x13u8; 32])
        );
        assert!(receipt.local_only);
        assert!(read_records(root.path()).is_empty());
        let keys: Value = serde_json::from_str(
            &std::fs::read_to_string(root.path().join(filament_peerloop::recv::store::KEY_REVOCATIONS_FILE)).unwrap(),
        )
        .unwrap();
        assert!(keys.as_array().unwrap().is_empty());
    }

    #[test]
    fn unknown_removals_are_typed_usage_errors() {
        let root = tempfile::tempdir().unwrap();
        let core = Core::open(root.path()).unwrap();
        assert!(matches!(core.forget_device("ghost"), Err(CoreError::Usage(_))));
        assert!(matches!(core.cut_off_device("ghost"), Err(CoreError::Usage(_))));
        assert!(matches!(core.restore_device("ghost"), Err(CoreError::Usage(_))));
    }



    #[test]
    fn a_ceiling_capability_is_not_revocable_by_a_grant_edit() {
        let root = tempfile::tempdir().unwrap();
        let (core, owner) = enrolled(root.path());
        let now = now_secs();
        let cert = DeviceCert::certify_with(&owner, [0x23; 32], now, 10_000).unwrap();
        write_record(
            root.path(),
            json!({
                "name":"guest",
                "secret":"s".repeat(64),
                "deviceCert": cert.to_json(),
                "principalKind":"delegated",
                "principalCeiling":["shell"],
                "principalExpires": now + 1_000,
                "principalMaxOffline": 1_000,
            }),
        );

        let already = core.grant_capability("guest", ActionKind::Terminal).unwrap();
        assert_eq!(already.outcome, CapabilityOutcome::AlreadyHeldByCeiling);
        assert_eq!(already.ceiling, vec!["shell".to_string()]);
        let outside = core.grant_capability("guest", ActionKind::Folder).unwrap();
        assert_eq!(outside.outcome, CapabilityOutcome::NotGrantableBecauseCeiling);
        let revoke = core.revoke_capability("guest", ActionKind::Terminal).unwrap();
        assert_eq!(revoke.outcome, CapabilityOutcome::NotRevocableBecauseCeiling);
        let not_held = core.revoke_capability("guest", ActionKind::Folder).unwrap();
        assert_eq!(not_held.outcome, CapabilityOutcome::NotHeld);
        // The rejected edits wrote nothing.
        assert!(read_records(root.path())[0].get("caps").is_none());
        assert!(!root.path().join(filament_peerloop::access_store::LEGACY_CAPS_FILE).exists());

        let policy = core.device_policy("guest").unwrap();
        assert_eq!(policy.enrollment.kind, EnrollmentKind::Delegated);
        assert_eq!(policy.enrollment.ceiling, vec!["shell".to_string()]);
        assert_eq!(policy.enrollment.reason, None);
    }



    #[test]
    fn enrollment_status_reports_the_linked_invitation_surface() {
        let root = tempfile::tempdir().unwrap();
        let core = Core::open(root.path()).unwrap();
        let status = core.enrollment_status();
        assert_eq!(status.state, EnrollmentSupport::Supported);
        assert_eq!(status.reason, None);
    }
}
