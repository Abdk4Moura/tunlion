//! The devices scan's store reads, off the loop.
//!
//! Every ~2 s (and at once on a `revocation-sync` request or an accepted
//! roster) the daemon loop asks the device store what changed: a new pairing
//! to subscribe to, a forget or revoke to apply to held links and secrets, an
//! invitation that ended. Each answer is a file read, and a pass that read
//! them inline held the loop for as long as a loaded disk took (O11,
//! `devices-scan/*` at 1000-2000 ms under a 250 ms store read). The reads run
//! here, as one StoreLane job; the loop applies the facts on the pass that
//! takes the result (`StoreDone::DevicesScanned`).
//!
//! Revocation is never served stale in a way that admits a revoked device:
//! - The StoreLane runs one job at a time, in order, and the loop applies
//!   results in that order, so no applied read is older than one applied
//!   before it. One scan is in flight at a time.
//! - The facts are read AFTER the request that asked for the sweep: a
//!   `revocation-sync` waiter is taken into the scan only when its read is
//!   queued, after the CLI wrote the store, and answered when that read is
//!   applied. A waiter that arrives while a scan is in flight waits for the
//!   next one.
//! - A link the read did not cover (it came up, or proved a key, after the
//!   read was queued) is not judged on missing facts: it is judged by a
//!   further sweep queued at once.
//! - Nothing here admits anything: the per-open gate still fails closed on
//!   the store as it reads it.

use super::*;

/// What the loop asks the scan to read, captured when the job is queued.
pub(super) struct ScanQuery {
    /// The store the last sweep acted on: a different one sweeps.
    pub prev_snap: Option<(String, String)>,
    /// A sweep was asked for (forget/revoke request, roster, expiry).
    pub forced: bool,
    /// The loop's held pairs, pruned here against the store as a copy.
    pub held: Vec<(String, String)>,
    /// Every key a held link proved or resolved.
    pub link_pubs: HashSet<[u8; 32]>,
    /// Every broker of a held meeting place or brokered link.
    pub broker_pubs: HashSet<[u8; 32]>,
    /// Keys whose invitation end is checked on every scan.
    pub access_pubs: HashSet<[u8; 32]>,
}

/// A sweep's facts: read only when the store changed or a sweep was asked.
pub(super) struct SweepFacts {
    /// The store as raw text; `None` when it could not be read cleanly.
    pub snap: Option<(String, String)>,
    /// `held` pruned to the store (renames applied) and the secrets dropped.
    pub pruned: Vec<(String, String)>,
    pub gone: HashSet<String>,
    /// The stored certificate of each held pair, by name.
    pub cert_for: HashMap<String, Option<identity::DeviceCert>>,
    /// Of `link_pubs` and `broker_pubs`: revoked, tombstoned, forget-listed.
    pub revoked: HashSet<[u8; 32]>,
    pub tombstoned: HashSet<[u8; 32]>,
    pub key_listed: HashSet<[u8; 32]>,
    /// Every key these facts answer for.
    pub covered: HashSet<[u8; 32]>,
}

/// What one scan read.
pub(super) struct ScanFacts {
    pub sweep: Option<SweepFacts>,
    /// The paired devices on disk (`devices_load`).
    pub paired: Vec<(String, String)>,
    /// The invitation of each of `access_pubs` that has one.
    pub access: HashMap<[u8; 32], crate::host::DelegatedAccess>,
    /// Bounded grants whose end passed since the last scan: (device name,
    /// capability, end).
    pub ended: Vec<(String, String, u64)>,
}

impl SweepFacts {
    /// Is this key revoked? `None` when the read did not cover it.
    pub fn revoked(&self, p: &[u8; 32]) -> Option<bool> {
        self.covered.contains(p).then(|| self.revoked.contains(p))
    }
    pub fn tombstoned(&self, p: &[u8; 32]) -> Option<bool> {
        self.covered.contains(p).then(|| self.tombstoned.contains(p))
    }
    pub fn key_listed(&self, p: &[u8; 32]) -> Option<bool> {
        self.covered.contains(p).then(|| self.key_listed.contains(p))
    }
}

/// Read the scan's facts. Blocking: runs on the StoreLane.
pub(super) fn read(
    q: ScanQuery,
    host: &dyn HostServices,
    identity: &dyn crate::recv::ports::RecvIdentity,
    reads: &dyn crate::recv::ports::RevocationReads,
) -> ScanFacts {
    let snap = reads.revocation_snapshot();
    let sweep = (q.forced || (snap.is_some() && snap != q.prev_snap)).then(|| {
        if snap.is_none() {
            return SweepFacts {
                snap: None,
                pruned: Vec::new(),
                gone: HashSet::new(),
                cert_for: HashMap::new(),
                revoked: HashSet::new(),
                tombstoned: HashSet::new(),
                key_listed: HashSet::new(),
                covered: HashSet::new(),
            };
        }
        let mut pruned = q.held.clone();
        let gone = reads.prune_to_store(&mut pruned);
        let covered: HashSet<[u8; 32]> = q.link_pubs.union(&q.broker_pubs).copied().collect();
        let mut revoked = HashSet::new();
        let mut tombstoned = HashSet::new();
        let mut key_listed = HashSet::new();
        for p in &covered {
            if identity.device_cert_revoked(p) {
                revoked.insert(*p);
            }
            if identity.device_tombstoned(p) {
                tombstoned.insert(*p);
            }
            if reads.key_listed(p) {
                key_listed.insert(*p);
            }
        }
        SweepFacts {
            snap: snap.clone(),
            pruned,
            gone,
            cert_for: HashMap::new(),
            revoked,
            tombstoned,
            key_listed,
            covered,
        }
    });
    let paired = host.devices_load();
    let mut sweep = sweep;
    if let Some(s) = sweep.as_mut().filter(|s| s.snap.is_some()) {
        s.cert_for = paired
            .iter()
            .filter(|(_, held)| !held.is_empty())
            .map(|(name, _)| (name.clone(), host.device_cert_for(name)))
            .collect();
    }
    let access = q
        .access_pubs
        .iter()
        .filter_map(|p| host.delegated_access_for(p).map(|a| (*p, a)))
        .collect();
    // Bounded grants that reached their end since the last scan, for the
    // log's "dovm shell ended" line (#881).
    let ended = host.grant_ends_passed(identity::now_secs());
    ScanFacts { sweep, paired, access, ended }
}
