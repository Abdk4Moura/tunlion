//! The single shell gate shared by pty-open, exec-open and ssh-sign.
//!
//! Moved out of `cli/src/shell_gate.rs` (issue #465 slice 3). Both paths resolve
//! the same inputs (link trust, device naming, legacy store checks, capability
//! inputs) and then the same verdict: the capability engine's
//! `granted.allowed()`, unconditionally -- no shadow / authoritative split, no
//! legacy fallback. Under the old split a revoked certificate was still allowed
//! whenever legacy checks passed, so exec could be MORE permissive than a shell;
//! the engine itself already denies revoked certs absolutely (both modes), the
//! split only hid it.
//!
//! WHAT IS INJECTED. The gate touches the machine only through `HostServices`:
//! the capability store and its clock, the device store's deny/grant reads and
//! its delegated-access record, the revocation decision, the enrolment ceiling,
//! and the one policy site (`cap_gate_effective`) that owns the mode, counters
//! and diagnostics. `filament-cap` supplies the pure evaluators over the store
//! slice the host hands back. There is no path from here into the CLI.
//!
//! WHAT MOVED WITH IT. `ShellPolicy` and `PeerAuthz` were CLI types whose only
//! non-CLI users are these inputs, so they moved too; the CLI re-exports both
//! under their old names. `exec_gate_decision` and `pty_gate_decision` remain
//! deliberately separate one-line entry points over one core: the cross-path
//! equivalence test calls both for every matrix cell, so any future per-path
//! divergence (the exact regression that motivated this module) turns red
//! instead of shipping silently.

use std::collections::HashSet;

use crate::conn::Conn;
use crate::host::{CapGate, HostServices};
use crate::identity::resolve_peer_identity;
use filament_cap::capability::{
    BindingStrength, CapOutcome, GateDecision, PrincipalKind, authorize_in, fleet_inputs_in,
};

/// Auto-shell policy for the `up`/`recv` acceptor: which proof-verified devices
/// may `tunlion shell --ssh` in WITHOUT a per-device `grant`. Trust (pair-proof) is
/// always enforced separately, this is purely the capability side.
#[derive(Clone, Debug)]
pub enum ShellPolicy {
    /// Default: only devices explicitly `grant`ed the `shell` cap.
    Granted,
    /// `up --shell`: any paired device. M-2: this INTENTIONALLY grants every
    /// proof-verified paired device, including ones introduced later via
    /// pair-intro. Use `Only`/`--shell-only` to scope it.
    All,
    /// `up --shell-only a,b`: only these petnames auto-shell; others need a grant.
    Only(HashSet<String>),
}

impl ShellPolicy {
    pub fn auto_allows(&self, name: &str) -> bool {
        match self {
            ShellPolicy::Granted => false,
            ShellPolicy::All => true,
            ShellPolicy::Only(set) => set.contains(name),
        }
    }

    /// #244: the posture this daemon is actually serving, for `cap-status`.
    ///
    /// Reported by the RUNNING daemon rather than derived from settings by the
    /// asking process. `up --shell` sets the policy from a launch flag that
    /// never touches the settings file, so a settings-derived answer would be
    /// true about the config and wrong about the daemon, which is precisely the
    /// gap that lets `revoke <device> shell` report success while the policy
    /// keeps handing out the shell.
    pub fn label(&self) -> &'static str {
        match self {
            ShellPolicy::Granted => "granted",
            ShellPolicy::All => "all",
            ShellPolicy::Only(_) => "only",
        }
    }

    /// The petnames this policy auto-shells regardless of any per-device grant.
    /// Empty for `Granted`; `Only`'s set; `All` answers for every peer, so the
    /// caller must read `label() == "all"` rather than look for a name here.
    pub fn auto_names(&self) -> Vec<String> {
        match self {
            ShellPolicy::Only(set) => {
                let mut v: Vec<String> = set.iter().cloned().collect();
                v.sort();
                v
            }
            _ => Vec::new(),
        }
    }

    /// Active policy implies the L2 tunnel acceptor is on (you can't ssh without it).
    pub fn enables_l2(&self) -> bool {
        !matches!(self, ShellPolicy::Granted)
    }
}

/// Everything the capability gate needs to know about a peer, resolved once.
///
/// This preamble was written FIVE times in the daemon, identically: lazy-resolve
/// the peer's identity from its stored certificate, then read binding, expiry,
/// revocation and the auth-key ceiling off the link. Five copies of the inputs
/// to an authorization decision. It moved here with the gate that consumes it.
pub struct PeerAuthz {
    pub idev: Option<[u8; 32]>,
    pub iusr: Option<[u8; 32]>,
    pub binding: BindingStrength,
    pub expires: Option<u64>,
    pub cert_revoked: bool,
    pub ak_caps: Option<Vec<String>>,
}

impl PeerAuthz {
    /// The gate's arguments in the order every call site uses them.
    ///
    /// Returned as one tuple because the alternative was five identical lines of
    /// destructuring at five call sites, which is the duplication this struct
    /// was extracted to remove, reintroduced one layer up.
    pub fn parts(
        &self,
    ) -> (
        Option<&[u8; 32]>,
        Option<&[u8; 32]>,
        BindingStrength,
        Option<u64>,
        bool,
        Option<&[String]>,
    ) {
        (
            self.idev.as_ref(),
            self.iusr.as_ref(),
            self.binding,
            self.expires,
            self.cert_revoked,
            self.ak_caps.as_deref(),
        )
    }
}

/// Resolve the gate's per-peer inputs from the live link and the host's stores.
pub fn peer_authz(conn: &mut Conn, pid: &str) -> PeerAuthz {
    if let Some(l) = conn.link_mut(pid) {
        resolve_peer_identity(l);
    }
    let host = conn.host.clone();
    let link = conn.link(pid);
    let idev = link.and_then(|l| l.identity_device_pub);
    let iusr = link.and_then(|l| l.identity_user_pub);
    let mut expires = link.and_then(|l| l.identity_cert_expires);
    let mut ak_caps = link
        .and_then(|l| l.principal_kind.auth_key_caps())
        .map(|c| c.to_vec());
    // A DELEGATED device's deadline and ceiling are read FRESH from its record
    // at every gate, never trusted from what the link cached when its identity
    // first resolved. The cached copy is how an invited guest kept access past
    // its invitation end: the link was resolved while the invitation was live,
    // nothing re-read it, and a later proof re-bound it from the presented
    // (renewed) certificate. The record is the owner's own statement, kept in
    // step by renewal, and it carries the invitation end.
    if let Some(access) = idev
        .as_ref()
        .and_then(|d| host.delegated_access_for(d))
    {
        expires = Some(access.deadline);
        if access.expired(host.now_secs()) {
            ak_caps = Some(Vec::new());
        } else if ak_caps.is_none() {
            // A delegated record never authorizes as an owner device, whatever
            // the link's principal says.
            ak_caps = Some(access.ceiling.clone());
        }
    }
    let access_cut = idev.is_some_and(|dk| conn.is_peer_cut(&dk));
    PeerAuthz {
        binding: link
            .map(crate::identity::gate_binding)
            .unwrap_or(BindingStrength::None),
        expires,
        cert_revoked: host.cert_revoked_for(idev.as_ref()) || access_cut,
        ak_caps,
        idev,
        iusr,
    }
}

/// Gathered gate inputs: link-derived + store-derived + policy, pre-decision.
/// Plain data (no Conn), so the matrix test can fabricate every cell.
pub struct ShellGateInputs {
    /// A verified pair-secret relationship, deliberately distinct from both
    /// a pending certificate identity and consented anonymous transfer.
    pub certless_pair: Option<CertlessPair>,
    pub trusted: bool,
    pub denied: bool,
    pub policy_allows: bool,
    pub store_allows: bool,
    pub outcome: CapOutcome,
    pub idev: Option<[u8; 32]>,
    pub iusr: Option<[u8; 32]>,
    pub binding: BindingStrength,
    pub expires: Option<u64>,
    pub ak_caps: Option<Vec<String>>,
    pub own_user: Option<[u8; 32]>,
    pub has_grant: bool,
    pub cert_revoked: bool,
    /// The gated action, threaded from gather through decide so no shell
    /// literal can drift between callers. All current callers pass CAP_SHELL.
    pub action: String,
    /// Whether the peer's persisted, owner-signed enrolment ceiling covers
    /// the gated action. Gathered fresh (never cached) via
    /// `ceiling_covers_action`, keyed by verified device identity. Feeds the
    /// engine's `ceiling_authorizes`, which decides only under authoritative
    /// mode (shadow must decide exactly as it did before this feature).
    pub ceiling_covers: bool,
    /// The link's identity fact at gate time. `ExplicitlyUnavailableAnonymous`
    /// denies every shell-class action; it is transfer-only by policy.
    pub identity_state: filament_cap::capability::IdentityState,
    /// The SCOPE-DEFAULT class for this open (transfer into the drop dir,
    /// forward to an exposed port). Distinct from the ceiling: this class has
    /// always auto-authorized same-owner Proven devices in BOTH modes.
    /// False for the shell-class paths, which are deliberate-tier.
    pub scoped_default: bool,
}

/// Evidence captured only after link authentication. The secret is private and
/// never formatted; every decision rechecks its exact current-store binding.
pub struct CertlessPair {
    name: String,
    secret: String,
}

impl CertlessPair {
    fn current(&self, host: &dyn HostServices) -> bool {
        !self.secret.is_empty()
            && !host.device_record_revoked(&self.name)
            && host.device_cert_for(&self.name).is_none()
            && host.principal_ceiling_for(&self.name).is_none()
            && host.devices_load().iter().any(|(name, secret)| {
                name == &self.name && secret == &self.secret
            })
    }

    fn from_link(conn: &Conn, pid: &str) -> Option<Self> {
        // Identity state is about a CERTIFICATE, not the pair. A certless pair
        // that answered `identity-unavailable` is honestly anonymous for
        // transfer, yet its exact stored secret still authenticates the shell
        // relationship; only an explicit grant may use it.
        Self::authenticated_binding(conn, pid)
    }

    fn authenticated_binding(conn: &Conn, pid: &str) -> Option<Self> {
        let link = conn.link(pid)?;
        if !link.trusted
            || link.identity_device_pub.is_some()
            || link.identity_user_pub.is_some()
            || !matches!(link.principal_kind, PrincipalKind::OwnerDevice)
        {
            return None;
        }
        let pair = Self {
            name: link.verified_name.clone()?,
            secret: link.device_secret()?.to_string(),
        };
        pair.current(conn.host.as_ref()).then_some(pair)
    }
}

/// The authenticated scope of one terminal, not a peer label supplied on wire.
/// Retained by the session so withdrawal rechecks never tear down unrelated
/// streams or replace the identity with a newly reused petname.
#[derive(Clone)]
pub struct TerminalSessionScope {
    name: Option<String>,
    device: Option<[u8; 32]>,
    user: Option<[u8; 32]>,
    binding: BindingStrength,
    expires: Option<u64>,
    key_caps: Option<Vec<String>>,
    trusted: bool,
    policy_allows: bool,
    sibling: bool,
    pair_binding: Option<String>,
    require_name_key: bool,
    identity_state: filament_cap::capability::IdentityState,
    /// When the terminal was admitted (host clock): an end before it cannot
    /// be why the terminal was withdrawn.
    admitted_at: u64,
}

fn terminal_pair_binding(sibling: bool, secret: Option<&str>) -> Option<String> {
    // A sibling's transport may have used the shared rendezvous secret. It
    // is not a device pair record and cannot be rechecked as one.
    if sibling {
        return None;
    }
    secret.map(str::to_owned)
}

impl TerminalSessionScope {
    pub fn capture(conn: &mut Conn, pid: &str, policy: &ShellPolicy) -> Self {
        let (name, inputs) = gather_shell_gate_inputs(conn, pid, policy, "shell");
        let require_name_key = name.as_deref().is_some_and(|name| conn.host.device_cert_for(name).is_some());
        let sibling = conn.link(pid).is_some_and(|l| l.is_sibling_link() && l.fleet_proven());
        let pair_binding = terminal_pair_binding(
            sibling,
            conn.link(pid).and_then(|l| l.device_secret()),
        );
        Self {
            name,
            device: inputs.idev,
            user: inputs.iusr,
            binding: inputs.binding,
            expires: inputs.expires,
            key_caps: inputs.ak_caps,
            trusted: inputs.trusted,
            policy_allows: inputs.policy_allows,
            sibling,
            pair_binding,
            require_name_key,
            identity_state: inputs.identity_state,
            admitted_at: conn.host.now_secs(),
        }
    }

    /// Why a withdrawn terminal closes: the owner's grant for shell held here
    /// reached its end ([`refusal::owner_grant_ended_reason`]), or else the
    /// revocation reason, as before.
    pub fn withdrawn_reason(&self, host: &dyn HostServices) -> String {
        if self.sibling {
            if let Some(at) = self.device.as_ref().and_then(|k| host.owner_grant_ended_at(k, "shell")) {
                return crate::refusal::owner_grant_ended_reason("shell", at);
            }
        }
        // A bounded grant held HERE (an approved ask, `grant --for`) that
        // reached its end while this terminal was open. It used to fall
        // through to the revoked reason, which the initiator read as a
        // revoked certificate (#881); an older end is not the cause.
        crate::refusal::withdrawn_reason_for(host, self.name.as_deref(), "shell", self.admitted_at)
    }

    /// Re-run the same admission gate over fresh receiver facts. This is scoped
    /// to the terminal's proven identity; fleet grants cannot authorize a paired
    /// browser, and local denial overrides every grant source.
    pub fn withdrawn(&self, host: &dyn HostServices) -> bool {
        // Browser pairwise sessions without a persisted identity retain their
        // existing lifetime policy. Do not invent a fleet identity for them.
        if self.name.is_none() && self.device.is_none() {
            return false;
        }
        if let Some(secret) = &self.pair_binding {
            if !host.devices_load().iter().any(|(name, held)| {
                Some(name) == self.name.as_ref() && held == secret
            }) {
                return true;
            }
        }
        if let (Some(name), Some(device)) = (&self.name, self.device.as_ref()) {
            let current = host.device_cert_for(name);
            if current.as_ref().is_some_and(|cert| cert.device_pub != *device)
                || (self.require_name_key && current.is_none()) {
                return true;
            }
        }
        let now = host.now_secs();
        let delegated = self.device.as_ref().and_then(|key| host.delegated_access_for(key));
        let expires = delegated.as_ref().map(|d| d.deadline).or(self.expires);
        let key_caps = delegated.as_ref().map(|d| {
            if d.expired(now) { Vec::new() } else { d.ceiling.clone() }
        }).or_else(|| self.key_caps.clone());
        let store = host.cap_store();
        let outcome = authorize_in(&store, "self", "shell", self.device.as_ref(), self.user.as_ref(), key_caps.as_deref(), now);
        let (own_user, has_grant) = fleet_inputs_in(&store, "self", "shell", self.device.as_ref(), self.user.as_ref(), key_caps.as_deref(), now);
        let denied = self.name.as_deref().is_some_and(|n| host.device_capability_denied(n, "shell"));
        let local_grant = self.name.as_deref().is_some_and(|n| host.device_allows(n, "shell"));
        let owner_grant = self.sibling && self.device.as_ref().is_some_and(|key| host.fleet_grant_applies(key, "shell"));
        // The same pair rule admission applied, so a recheck never withdraws a
        // terminal the gate admitted on a pair grant. `trusted && !sibling` is
        // the pair-proven link; a delegated ceiling disqualifies it.
        let pair = PairFacts::read(
            host,
            self.name.as_deref(),
            self.trusted && !self.sibling && key_caps.is_none(),
            "shell",
        );
        let (outcome, has_grant) = pair.apply(outcome, has_grant);
        let inputs = ShellGateInputs {
            certless_pair: if self.trusted && !self.sibling
                && self.device.is_none() && self.user.is_none() && self.key_caps.is_none()
            {
                self.name.as_ref().zip(self.pair_binding.as_ref()).map(|(name, secret)| CertlessPair {
                    name: name.clone(), secret: secret.clone(),
                })
            } else { None },
            trusted: self.trusted,
            denied,
            policy_allows: self.policy_allows,
            store_allows: local_grant || owner_grant,
            outcome,
            idev: self.device,
            iusr: self.user,
            binding: self.binding,
            expires,
            ak_caps: key_caps,
            own_user,
            has_grant: has_grant || (self.sibling && (local_grant || owner_grant)),
            cert_revoked: host.cert_revoked_for(self.device.as_ref()),
            action: "shell".into(),
            ceiling_covers: host.ceiling_covers_action(self.device.as_ref(), "shell"),
            identity_state: self.identity_state,
            scoped_default: false,
        };
        decide(&inputs, host).is_err()
    }
}

/// Gather from live state. Both call sites use this; nothing gate-relevant
/// is resolved anywhere else, so the three paths cannot drift in inputs.
pub fn gather_shell_gate_inputs(
    conn: &mut Conn,
    pid: &str,
    shell_policy: &ShellPolicy,
    action: &str,
) -> (Option<String>, ShellGateInputs) {
    // Eval item 4: a fleet sibling (met by fleet-hello, no pair secret) is
    // born `trusted: false` and stays so, so `grant <sibling> shell` on a
    // member recorded a grant the fold could never honour while the caps
    // view (which assumes an authenticated link) said EFFECTIVE yes. A
    // proven fleet link satisfies the record-grant term; the blanket
    // `--shell` policy still speaks for PAIRED devices only.
    let (pair_trusted, fleet_proven) = conn
        .link(pid)
        .map(|l| (l.trusted, l.fleet_proven()))
        .unwrap_or((false, false));
    let trusted = pair_trusted || fleet_proven;
    let dev = conn.link(pid).and_then(|l| l.verified_name.clone());
    let host = conn.host.clone();
    let (denied, policy_allows, store_allows) = match dev.as_deref() {
        Some(n) => (
            host.device_capability_denied(n, action),
            policy_trusted(pair_trusted, fleet_proven, n, host.as_ref())
                && shell_policy.auto_allows(n),
            host.device_allows(n, action),
        ),
        None => (false, false, false),
    };
    let az = peer_authz(conn, pid);
    let (idev, iusr, binding, expires, cert_revoked, ak_caps) = az.parts();
    let store = host.cap_store();
    let now = host.now_secs();
    let outcome = authorize_in(&store, "self", action, idev, iusr, ak_caps, now);
    let ceiling_covers = host.ceiling_covers_action(idev, action);
    let (own_user, has_grant) = fleet_inputs_in(&store, "self", action, idev, iusr, ak_caps, now);
    // FleetSibling: an owner-signed grant about this device counts as a grant
    // (the receiver's own record grant already does, via store_allows), and a
    // local deny was read above and outranks both.
    let sib = sibling_facts(conn, pid, action);
    let (_, has_grant) = sibling_gate_inputs(&sib, action, false, has_grant);
    let store_allows = store_allows || (sib.is_sibling && sib.owner_grant);
    // Pair: this device's own record grant counts as an explicit grant in
    // authoritative mode too (the legacy fold already reads it via
    // store_allows). The deny read above still outranks it at the gate.
    let (outcome, has_grant) = pair_facts(conn, pid, action, ak_caps).apply(outcome, has_grant);
    let inputs = ShellGateInputs {
        certless_pair: CertlessPair::from_link(conn, pid),
        trusted,
        denied,
        policy_allows,
        store_allows,
        outcome,
        idev: idev.copied(),
        iusr: iusr.copied(),
        binding,
        expires,
        ak_caps: ak_caps.map(|s| s.to_vec()),
        own_user,
        has_grant,
        cert_revoked,
        ceiling_covers,
        identity_state: conn.identity_state_of(pid),
        scoped_default: false,
        action: action.to_string(),
    };
    (dev, inputs)
}

/// May the `--shell`/`--shell-only` policy speak for this link's device?
///
/// The policy names PAIRED devices, and the reference is the direct dial: a
/// fresh CLI connection proves the pair secret, so the link is `trusted` and
/// the policy applies to the record that secret belongs to. The same device
/// reached over the daemon's warm link may instead be a fleet link, verified
/// by fleet-hello: its `verified_name` is the record its PROVEN certificate key
/// resolves to, but it is never pair-`trusted`. Reading pair trust alone made
/// `up --shell-only dovm` refuse dovm over the warm link while the direct dial
/// was admitted.
///
/// A proven fleet link counts here only when the record it resolves to is a
/// paired one (it holds a pair secret), which is exactly the record a direct
/// dial would have proven. A fleet sibling known only through fleet-hello has
/// no pair secret, so a direct dial could never earn the policy for it, and it
/// does not earn it here either.
pub fn policy_trusted(
    pair_trusted: bool,
    fleet_proven: bool,
    name: &str,
    host: &dyn HostServices,
) -> bool {
    pair_trusted
        || (fleet_proven
            && host
                .devices_load()
                .iter()
                .any(|(n, secret)| n == name && !secret.is_empty()))
}

/// What a gate needs to know about a fleet SIBLING on this link, for one action.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SiblingFacts {
    /// The link's principal is `FleetSibling`: a same-owner device admitted on
    /// its certificate over the fleet channel (or a one-shot on a meeting place
    /// it brokered), never paired here.
    pub is_sibling: bool,
    /// THIS machine's own record grants the proven sibling the action
    /// (`tunlion grant <sibling> <cap>` here). Keyed by the name resolved from
    /// the proven key, never a claimed one.
    pub local_grant: bool,
    /// An owner-signed grant set held here grants the sibling's proven device
    /// key the action (`tunlion grant <sibling> <cap> --on <this device>` on the
    /// owner), and this device's `fleet.owner_grants` lets it apply.
    pub owner_grant: bool,
    /// This machine's record DENIES the action to the sibling. Outranks both
    /// grant sources.
    pub denied: bool,
}

/// Read the sibling facts for `pid` and `action`. Anything that is not a fleet
/// sibling reads as all-false, so every gate it feeds is unchanged for it.
pub fn sibling_facts(conn: &Conn, pid: &str, action: &str) -> SiblingFacts {
    let Some(l) = conn.link(pid) else {
        return SiblingFacts::default();
    };
    // A paired link that also carries the fleet principal is NOT a sibling
    // (see `Link::is_sibling_link`): its pair secret governs it.
    if !l.is_sibling_link() || !l.fleet_proven() {
        return SiblingFacts {
            is_sibling: l.is_sibling_link(),
            ..SiblingFacts::default()
        };
    }
    let name = l.verified_name.as_deref();
    SiblingFacts {
        is_sibling: true,
        local_grant: name.is_some_and(|n| conn.host.device_record_grants(n, action)),
        owner_grant: l
            .identity_device_pub
            .as_ref()
            .is_some_and(|d| conn.host.fleet_grant_applies(d, action)),
        denied: name.is_some_and(|n| conn.host.device_capability_denied(n, action)),
    }
}

/// Apply the `FleetSibling` kind to a gate's `(scoped_in_bounds,
/// has_explicit_grant)`. See `filament_cap::fleet_grants::fleet_sibling_inputs`.
pub fn sibling_gate_inputs(
    f: &SiblingFacts,
    action: &str,
    scoped_in_bounds: bool,
    has_grant: bool,
) -> (bool, bool) {
    filament_cap::fleet_grants::fleet_sibling_inputs(
        f.is_sibling,
        action,
        scoped_in_bounds,
        has_grant,
        f.local_grant,
        f.owner_grant,
    )
}

/// What a gate needs to know about a PAIR peer's own record grant, for one
/// action. Pairwise-first: a grant this device gave its pair counts as an
/// explicit grant in authoritative mode too, not only in the legacy fold. The
/// rule is `filament_cap::capability::pair_grant_inputs`; this only reads it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PairFacts {
    /// The link proved the pair secret and carries no delegated ceiling.
    pub is_pair: bool,
    /// THIS machine's own record's STORED caps hold the action for the peer
    /// (`device_record_grants`): the pairing default `["transfer"]` and a v1
    /// record's implied `["transfer"]` count, `device_allows`' implied answer
    /// does not, and `caps: []` or a lapsed `capExpires` entry grants nothing.
    pub local_grant: bool,
    /// THIS machine's record DENIES the action to the peer. Outranks the grant.
    pub denied: bool,
}

impl PairFacts {
    /// Read the facts for the record `name` resolves to. `is_pair` is the
    /// caller's link fact; nothing is read for anything that is not a pair. A
    /// record revoked on disk is not a pair, even while the link's trust has
    /// not been swept yet.
    pub fn read(host: &dyn HostServices, name: Option<&str>, is_pair: bool, action: &str) -> Self {
        match name {
            Some(n) if is_pair && !host.device_record_revoked(n) => Self {
                is_pair,
                local_grant: host.device_record_grants(n, action),
                denied: host.device_capability_denied(n, action),
            },
            _ => Self::default(),
        }
    }

    /// Apply the pair rule to a gate's `(outcome, has_explicit_grant)`.
    pub fn apply(&self, outcome: CapOutcome, has_grant: bool) -> (CapOutcome, bool) {
        filament_cap::capability::pair_grant_inputs(
            self.is_pair,
            self.local_grant,
            self.denied,
            outcome,
            has_grant,
        )
    }
}

/// Read the pair facts for `pid` and `action`. A pair is a link that proved the
/// pair secret (`trusted`, which a fleet sibling never is) and that carries no
/// delegated ceiling, from its principal or from `ak_caps` as `peer_authz`
/// resolved it fresh: a delegated or invited peer's record caps ARE its ceiling.
pub fn pair_facts(conn: &Conn, pid: &str, action: &str, ak_caps: Option<&[String]>) -> PairFacts {
    let Some(l) = conn.link(pid) else {
        return PairFacts::default();
    };
    let is_pair = l.trusted && l.principal_kind.auth_key_caps().is_none() && ak_caps.is_none();
    PairFacts::read(conn.host.as_ref(), l.verified_name.as_deref(), is_pair, action)
}

/// Pure predicate behind `Link::fleet_proven`: a same-owner fleet device whose
/// identity is Proven and whose local name came from that proven key. The RULE
/// itself lives in `crate::host` (written once, shared with the peer loop);
/// this is the enum-shaped wrapper so the callers and tests here keep their
/// signatures.
pub fn fleet_link_proven(
    kind: &PrincipalKind,
    binding: BindingStrength,
    has_device_pub: bool,
    has_verified_name: bool,
) -> bool {
    crate::host::fleet_link_proven(
        matches!(kind, PrincipalKind::FleetSibling),
        binding == BindingStrength::Proven,
        has_device_pub,
        has_verified_name,
    )
}

/// Shared verdict core: legacy folds trust the same way for both paths, then
/// the capability verdict decides alone. Returns the engine's cap reason
/// when it names one; each call site applies its own fallback wording for
/// the reason-less case (pty and exec historically differ there, preserved).
fn decide(
    inputs: &ShellGateInputs,
    host: &dyn HostServices,
) -> Result<(), Option<String>> {
    decide_with_legacy(
        inputs,
        inputs.trusted && !inputs.denied && (inputs.policy_allows || inputs.store_allows),
        host,
    )
}

/// Verdict core with a caller-supplied legacy fold. exec/pty/ssh-sign use
/// the shell fold above; the forward path passes its own blanket fold
/// (blanket L2 mode admits trusted peers with no shell policy behind it,
/// which the shell fold cannot express -- dropping it would newly deny
/// default setups in shadow). Same engine, same inputs otherwise.
fn decide_with_legacy(
    inputs: &ShellGateInputs,
    legacy_ok: bool,
    host: &dyn HostServices,
) -> Result<(), Option<String>> {
    if let Some(pair) = &inputs.certless_pair {
        // Certificate-less pairs are authenticated by the exact stored secret,
        // not by an absent certificate key. Never send them to the certificate
        // evaluator as if unresolved identity were certificate authority.
        return if inputs.trusted && legacy_ok && !inputs.denied && !inputs.cert_revoked
            && inputs.idev.is_none() && inputs.iusr.is_none() && inputs.ak_caps.is_none()
            && pair.current(host)
        {
            Ok(())
        } else {
            Err(Some("pair access revoked or not granted".into()))
        };
    }
    require_shell_identity(inputs.identity_state, inputs.idev.as_ref())?;
    // Two auto-trust classes travel separately: `scoped_default` (mode
    // independent, pre-existing) and `ceiling_covers` (authoritative-only
    // for the decision; counted as would-allow in shadow so the ceiling
    // population is not mistaken for breakage).
    let granted = host.cap_gate_effective(CapGate {
        legacy_allowed: legacy_ok,
        outcome: &inputs.outcome,
        action: inputs.action.as_str(),
        resource: "self",
        device_pub: inputs.idev.as_ref(),
        user_pub: inputs.iusr.as_ref(),
        binding: inputs.binding,
        cert_expires: inputs.expires,
        auth_key_caps: inputs.ak_caps.as_deref(),
        own_user_pub: inputs.own_user.as_ref(),
        scoped_in_bounds: inputs.scoped_default,
        has_explicit_grant: inputs.has_grant,
        cert_revoked: inputs.cert_revoked,
        identity_state: inputs.identity_state,
        denied: inputs.denied,
        ceiling_authorizes: inputs.ceiling_covers,
    });
    match granted {
        GateDecision::Allow => Ok(()),
        GateDecision::Deny { cap_reason } => Err(cap_reason),
    }
}

/// Pair-secret trust does not settle the identity needed for certificate
/// revocation. Refuse before capability evaluation until that identity exists;
/// anonymous consent is transfer-only, never authority for a shell.
pub fn require_shell_identity(
    state: filament_cap::capability::IdentityState,
    device_pub: Option<&[u8; 32]>,
) -> Result<(), Option<String>> {
    if state != filament_cap::capability::IdentityState::Resolved || device_pub.is_none() {
        return Err(Some("identity-not-proven".to_string()));
    }
    Ok(())
}

/// Exec-open's entry point: delegates to the shared core (no local logic).
pub fn exec_gate_decision(
    inputs: &ShellGateInputs,
    host: &dyn HostServices,
) -> Result<(), Option<String>> {
    decide(inputs, host)
}

/// Pty-open's entry point: delegates to the shared core (no local logic).
pub fn pty_gate_decision(
    inputs: &ShellGateInputs,
    host: &dyn HostServices,
) -> Result<(), Option<String>> {
    decide(inputs, host)
}

#[cfg(test)]
mod terminal_lifecycle_tests {
    use super::*;
    use std::sync::Mutex;
    use std::time::Duration;

    #[derive(Default)]
    struct Facts {
        owner_grants: HashSet<[u8; 32]>,
        local_grants: HashSet<String>,
        denies: HashSet<String>,
        pairs: Vec<(String, String)>,
        keys: std::collections::HashMap<String, [u8; 32]>,
        revoked_records: HashSet<String>,
        delegated_records: HashSet<String>,
        record_grants: HashSet<String>,
    }
    #[derive(Default)]
    struct Host(Mutex<Facts>);
    impl HostServices for Host {
        fn settings_get_str(&self, _: &str) -> Option<String> { None }
        fn devices_load(&self) -> Vec<(String, String)> { self.0.lock().unwrap().pairs.clone() }
        fn is_self_uid(&self, _: &str, _: Option<&str>) -> bool { false }
        fn rejoin_unwarned(&self) -> Duration { Duration::from_secs(1) }
        fn relay_banner(&self) -> String { String::new() }
        fn relay_forbidden(&self) -> bool { false }
        fn channel_of(&self, _: &str) -> String { String::new() }
        fn roster_snapshot_json(&self) -> Option<String> { None }
        fn fleet_rv_present(&self) -> bool { false }
        fn device_cert_for(&self, name: &str) -> Option<filament_id::DeviceCert> {
            self.0.lock().unwrap().keys.get(name).map(|key| filament_id::DeviceCert {
                device_pub: *key, user_pub: [9; 32], expires: u64::MAX, issued: 1, sig: [0; 64],
            })
        }
        fn fleet_grant_applies(&self, key: &[u8; 32], _: &str) -> bool {
            self.0.lock().unwrap().owner_grants.contains(key)
        }
        fn device_allows(&self, name: &str, _: &str) -> bool {
            self.0.lock().unwrap().local_grants.contains(name)
        }
        fn device_capability_denied(&self, name: &str, _: &str) -> bool {
            self.0.lock().unwrap().denies.contains(name)
        }
        fn cap_gate_effective(&self, gate: CapGate<'_>) -> GateDecision {
            assert!(require_shell_identity(gate.identity_state, gate.device_pub).is_ok());
            if gate.legacy_allowed && !gate.denied && !gate.cert_revoked {
                GateDecision::Allow
            } else {
                GateDecision::Deny { cap_reason: Some("access revoked".into()) }
            }
        }
        fn device_record_revoked(&self, name: &str) -> bool {
            self.0.lock().unwrap().revoked_records.contains(name)
        }
        fn device_record_grants(&self, name: &str, _: &str) -> bool {
            self.0.lock().unwrap().record_grants.contains(name)
        }
        fn principal_ceiling_for(&self, name: &str) -> Option<Vec<String>> {
            self.0.lock().unwrap().delegated_records.contains(name).then(Vec::new)
        }
    }
    fn sibling(name: &str, key: u8) -> TerminalSessionScope {
        TerminalSessionScope {
            name: Some(name.into()), device: Some([key; 32]), user: Some([9; 32]),
            binding: BindingStrength::Proven, expires: Some(u64::MAX), key_caps: None,
            trusted: true, policy_allows: false, sibling: true, pair_binding: None, require_name_key: false,
            identity_state: filament_cap::capability::IdentityState::Resolved,
            admitted_at: 0,
        }
    }

    #[test]
    fn owner_withdrawal_only_ends_the_matching_terminal_scope() {
        let host = Host::default();
        let alice = sibling("alice", 1);
        let bob = sibling("bob", 2);
        host.0.lock().unwrap().owner_grants.extend([[1; 32], [2; 32]]);
        assert!(!alice.withdrawn(&host));
        assert!(!bob.withdrawn(&host));
        host.0.lock().unwrap().owner_grants.remove(&[1; 32]);
        assert!(alice.withdrawn(&host));
        assert!(!bob.withdrawn(&host));
        // A separate receiver-local grant survives owner withdrawal.
        host.0.lock().unwrap().local_grants.insert("alice".into());
        assert!(!alice.withdrawn(&host));
        host.0.lock().unwrap().denies.insert("alice".into());
        assert!(alice.withdrawn(&host));
        assert!(!bob.withdrawn(&host));
    }

    #[test]
    fn unresolved_shell_identity_is_refused_before_legacy_authorization() {
        use filament_cap::capability::IdentityState;
        let key = [1; 32];
        for state in [IdentityState::Pending, IdentityState::ExplicitlyUnavailableAnonymous] {
            for device_pub in [None, Some(&key)] {
                assert_eq!(
                    require_shell_identity(state, device_pub),
                    Err(Some("identity-not-proven".into()))
                );
            }
        }
        assert!(require_shell_identity(IdentityState::Resolved, None).is_err());
        assert!(require_shell_identity(IdentityState::Resolved, Some(&key)).is_ok());

        let host = Host::default();
        host.0.lock().unwrap().owner_grants.insert(key);
        host.0.lock().unwrap().local_grants.insert("alice".into());
        let mut scope = sibling("alice", 1);
        scope.trusted = true;
        scope.device = None;
        scope.identity_state = IdentityState::Pending;
        assert!(scope.withdrawn(&host), "unresolved identity must not retain shell access");
    }

    fn legacy_pair_scope() -> TerminalSessionScope {
        let mut scope = sibling("paired", 1);
        scope.sibling = false;
        scope.device = None;
        scope.user = None;
        scope.expires = None;
        scope.binding = BindingStrength::None;
        scope.identity_state = filament_cap::capability::IdentityState::Pending;
        scope.pair_binding = Some("authenticated-pair-secret".into());
        scope
    }

    #[test]
    fn certless_authenticated_pairs_keep_explicit_shell_access_not_fleet_authority() {
        let host = Host::default();
        host.0.lock().unwrap().pairs.push(("paired".into(), "authenticated-pair-secret".into()));
        let scope = legacy_pair_scope();
        assert!(scope.withdrawn(&host), "pair authentication alone is not shell permission");
        host.0.lock().unwrap().owner_grants.insert([1; 32]);
        assert!(scope.withdrawn(&host), "fleet grants cannot authorize a certless pair");
        host.0.lock().unwrap().local_grants.insert("paired".into());
        assert!(!scope.withdrawn(&host), "current authenticated pair plus local grant must work");
        let mut anonymous = scope.clone();
        anonymous.identity_state =
            filament_cap::capability::IdentityState::ExplicitlyUnavailableAnonymous;
        assert!(
            !anonymous.withdrawn(&host),
            "a certless pair stays shell-authorized by its exact secret when its identity is honestly anonymous"
        );
        host.0.lock().unwrap().denies.insert("paired".into());
        assert!(scope.withdrawn(&host), "local deny overrides pair permission");
    }

    #[test]
    fn certless_pair_access_ends_on_secret_replacement_or_forget() {
        let host = Host::default();
        host.0.lock().unwrap().pairs.push(("paired".into(), "authenticated-pair-secret".into()));
        host.0.lock().unwrap().local_grants.insert("paired".into());
        let mut scope = legacy_pair_scope();
        assert!(!scope.withdrawn(&host));
        scope.identity_state = filament_cap::capability::IdentityState::ExplicitlyUnavailableAnonymous;
        assert!(
            !scope.withdrawn(&host),
            "anonymous is an identity fact, not a revocation of an explicitly granted pair"
        );
        scope.identity_state = filament_cap::capability::IdentityState::Pending;
        scope.trusted = false;
        assert!(scope.withdrawn(&host), "a guessed secret is not an authenticated pair");
        scope.trusted = true;
        host.0.lock().unwrap().revoked_records.insert("paired".into());
        assert!(scope.withdrawn(&host));
        host.0.lock().unwrap().revoked_records.clear();
        host.0.lock().unwrap().delegated_records.insert("paired".into());
        assert!(scope.withdrawn(&host), "a missing delegated cert cannot become a legacy pair");
        host.0.lock().unwrap().delegated_records.clear();
        host.0.lock().unwrap().keys.insert("paired".into(), [3; 32]);
        assert!(scope.withdrawn(&host), "a certificate-bearing peer cannot bypass identity settlement");
        host.0.lock().unwrap().keys.clear();
        host.0.lock().unwrap().pairs[0].1 = "replacement-secret".into();
        assert!(scope.withdrawn(&host));
        host.0.lock().unwrap().pairs.clear();
        assert!(scope.withdrawn(&host));
    }

    #[test]
    fn fleet_rendezvous_is_not_rechecked_as_a_device_pair_record() {
        let host = Host::default();
        let mut scope = sibling("alice", 1);
        scope.pair_binding = terminal_pair_binding(true, Some("fleet-rendezvous"));
        assert!(scope.pair_binding.is_none());
        host.0.lock().unwrap().owner_grants.insert([1; 32]);
        assert!(host.devices_load().is_empty());
        assert!(!scope.withdrawn(&host), "a held owner grant must survive the recheck");
        host.0.lock().unwrap().owner_grants.remove(&[1; 32]);
        assert!(scope.withdrawn(&host), "withdrawal must still end the terminal");
        assert_eq!(terminal_pair_binding(false, Some("paired-device")), Some("paired-device".into()));
    }

    #[test]
    fn owner_grants_never_widen_pairwise_or_browser_sessions() {
        let host = Host::default();
        host.0.lock().unwrap().owner_grants.insert([1; 32]);
        let mut paired = sibling("paired", 1);
        paired.sibling = false;
        assert!(paired.withdrawn(&host));
        paired.name = None;
        paired.device = None;
        assert!(!paired.withdrawn(&host));
    }

    /// Pairwise-first: the pair facts read this device's own record grant for
    /// a pair only, and the mapping counts it unless a local deny outranks it.
    #[test]
    fn pair_facts_count_a_local_grant_for_a_pair_only() {
        let host = Host::default();
        host.0.lock().unwrap().record_grants.insert("paired".into());
        let denied = CapOutcome::Denied("not authorized".into());
        let pair = PairFacts::read(&host, Some("paired"), true, "shell");
        assert!(pair.is_pair && pair.local_grant && !pair.denied);
        assert_eq!(pair.apply(denied.clone(), false), (CapOutcome::Authorized, true));
        // Not a pair (a sibling, a delegated peer, an untrusted link), or no
        // record to read: nothing is read and nothing changes.
        for facts in [
            PairFacts::read(&host, Some("paired"), false, "shell"),
            PairFacts::read(&host, None, true, "shell"),
            PairFacts::read(&host, Some("stranger"), true, "shell"),
        ] {
            assert_eq!(facts.apply(denied.clone(), false), (denied.clone(), false));
        }
        // A record revoked on disk never counts, whatever the link still says.
        host.0.lock().unwrap().revoked_records.insert("paired".into());
        let revoked = PairFacts::read(&host, Some("paired"), true, "shell");
        assert_eq!(revoked, PairFacts::default());
        assert_eq!(revoked.apply(denied.clone(), false), (denied.clone(), false));
        host.0.lock().unwrap().revoked_records.clear();
        host.0.lock().unwrap().denies.insert("paired".into());
        let pair = PairFacts::read(&host, Some("paired"), true, "shell");
        assert!(pair.denied);
        assert_eq!(pair.apply(denied.clone(), false), (denied.clone(), false));
    }

    #[test]
    fn reused_petname_cannot_keep_a_retired_pair_session_alive() {
        let host = Host::default();
        let mut scope = sibling("laptop", 1);
        scope.sibling = false;
        scope.pair_binding = Some("old-binding".into());
        host.0.lock().unwrap().local_grants.insert("laptop".into());
        host.0.lock().unwrap().pairs.push(("laptop".into(), "old-binding".into()));
        assert!(!scope.withdrawn(&host));
        host.0.lock().unwrap().pairs[0].1 = "fresh-binding".into();
        assert!(scope.withdrawn(&host));
    }

    #[test]
    fn a_certless_replacement_record_cannot_inherit_a_fleet_terminal() {
        let host = Host::default();
        let mut scope = sibling("laptop", 1);
        scope.require_name_key = true;
        host.0.lock().unwrap().keys.insert("laptop".into(), [1; 32]);
        host.0.lock().unwrap().local_grants.insert("laptop".into());
        assert!(!scope.withdrawn(&host));
        host.0.lock().unwrap().keys.remove("laptop");
        assert!(scope.withdrawn(&host));
        host.0.lock().unwrap().keys.insert("laptop".into(), [2; 32]);
        assert!(scope.withdrawn(&host));
    }
}

/// Forward-open's entry point: same shared core, but the caller supplies
/// the legacy fold (see above) and overrides `ceiling_covers` with its
/// expose.json bound before calling. A forward --stdio to an exposed sshd
/// is shell-equivalent in reach.
pub fn forward_gate_decision(
    inputs: &ShellGateInputs,
    legacy_ok: bool,
    host: &dyn HostServices,
) -> Result<(), Option<String>> {
    decide_with_legacy(inputs, legacy_ok, host)
}

/// SSH-sign's entry point: the certificate signer asks the same gate before
/// signing (a cert is B's statement about A, so the shell grant gates it
/// like any shell-class open). A known revoked key is refused before the
/// identity-settlement check; this only changes the local reason, never grants
/// access, and cannot identify a peer whose link has no device key.
pub fn ssh_gate_decision(
    inputs: &ShellGateInputs,
    host: &dyn HostServices,
) -> Result<(), Option<String>> {
    if inputs.idev.is_some() && inputs.cert_revoked {
        return Err(Some("device revoked".into()));
    }
    decide(inputs, host)
}

/// A live `Conn` with one trusted pair link, over a host whose policy site
/// decides the way the real one does in authoritative mode for a peer under
/// another owner key: only an `Authorized` outcome carried with an explicit
/// grant is admitted, and a local deny or revocation refuses. The signed store
/// is empty, so the only grant source is THIS device's own record. Shared by the
/// pair-grant wiring tests here and in `recv::dispatch`.
#[cfg(test)]
pub(crate) mod pair_fixture {
    use super::*;
    use crate::conn::{Link, Presence};
    use crate::host::{NoHost, NoLog};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    pub(crate) const PID: &str = "pair-peer";
    pub(crate) const NAME: &str = "phone";

    #[derive(Default)]
    pub(crate) struct PairHost {
        /// The actions THIS device's record for `NAME` lists.
        pub(crate) grants: Mutex<HashSet<String>>,
        /// The actions THIS device's record for `NAME` denies.
        pub(crate) denies: Mutex<HashSet<String>>,
        /// `NAME`'s record is revoked on disk.
        pub(crate) revoked: AtomicBool,
    }

    impl PairHost {
        pub(crate) fn grant(&self, action: &str) {
            self.grants.lock().unwrap().insert(action.to_string());
        }
        pub(crate) fn ungrant(&self, action: &str) {
            self.grants.lock().unwrap().remove(action);
        }
    }

    impl HostServices for PairHost {
        fn settings_get_str(&self, key: &str) -> Option<String> { NoHost.settings_get_str(key) }
        fn devices_load(&self) -> Vec<(String, String)> { NoHost.devices_load() }
        fn is_self_uid(&self, a: &str, b: Option<&str>) -> bool { NoHost.is_self_uid(a, b) }
        fn rejoin_unwarned(&self) -> Duration { NoHost.rejoin_unwarned() }
        fn relay_banner(&self) -> String { NoHost.relay_banner() }
        fn relay_forbidden(&self) -> bool { NoHost.relay_forbidden() }
        fn channel_of(&self, secret: &str) -> String { NoHost.channel_of(secret) }
        fn roster_snapshot_json(&self) -> Option<String> { NoHost.roster_snapshot_json() }
        fn fleet_rv_present(&self) -> bool { false }
        fn now_secs(&self) -> u64 { 100 }
        fn cap_authoritative(&self) -> bool { true }
        fn device_record_grants(&self, name: &str, capability: &str) -> bool {
            name == NAME && self.grants.lock().unwrap().contains(capability)
        }
        fn device_allows(&self, name: &str, capability: &str) -> bool {
            self.device_record_grants(name, capability)
        }
        fn device_capability_denied(&self, name: &str, capability: &str) -> bool {
            name == NAME && self.denies.lock().unwrap().contains(capability)
        }
        fn device_record_revoked(&self, name: &str) -> bool {
            name == NAME && self.revoked.load(Ordering::Relaxed)
        }
        fn cap_gate_effective(&self, gate: CapGate<'_>) -> GateDecision {
            if gate.denied || gate.cert_revoked {
                return GateDecision::Deny { cap_reason: Some("denied".into()) };
            }
            if gate.has_explicit_grant && matches!(gate.outcome, CapOutcome::Authorized) {
                GateDecision::Allow
            } else {
                GateDecision::Deny { cap_reason: Some("not authorized".into()) }
            }
        }
    }

    /// The `Conn` and its loopback socket (keep the socket alive for the test).
    pub(crate) async fn pair_conn(host: Arc<PairHost>) -> (Conn, tokio::net::TcpStream) {
        let (sio, far) = filament_signal::Client::loopback().await.unwrap();
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let host: Arc<dyn HostServices> = host;
        let mut conn = Conn::for_command(
            filament_transport::TransportContext::default(),
            "http://127.0.0.1:9",
            sio,
            tx,
            "me".into(),
            false,
            None,
            false,
            false,
            Arc::new(NoLog),
            host.clone(),
        );
        conn.links.insert(
            PID.into(),
            Link {
                peer: None,
                info: serde_json::json!({"id": PID}),
                name: "untrusted display name".into(),
                uid: None,
                transport: None,
                workers: vec![],
                generation: 1,
                source: Default::default(),
                attempt: None,
                worker_sources: Default::default(),
                attempts: 0,
                // The pair secret was proven: a pair link, not a sibling.
                trusted: true,
                expected_secret: None,
                lan_binding: None,
                verified_name: Some(NAME.to_string()),
                presence: Presence::Ready,
                direct: true,
                direct_route: "direct-quic".into(),
                established_at: None,
                peer_daemon: false,
                identity_device_pub: Some([0x42; 32]),
                identity_user_pub: Some([0x33; 32]),
                identity_binding: BindingStrength::Proven,
                identity_state: filament_cap::capability::IdentityState::Resolved,
                identity_cert_expires: Some(u64::MAX),
                principal_kind: PrincipalKind::OwnerDevice,
                host,
            },
        );
        (conn, far)
    }
}

#[cfg(test)]
mod pair_wiring_tests {
    use super::pair_fixture::{NAME, PID, PairHost, pair_conn};
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::Ordering;

    fn gather_decides(conn: &mut Conn) -> Result<(), Option<String>> {
        let (_, inputs) = gather_shell_gate_inputs(conn, PID, &ShellPolicy::Granted, "shell");
        let host = conn.host.clone();
        exec_gate_decision(&inputs, host.as_ref())
    }

    #[tokio::test]
    async fn ssh_sign_reports_only_a_known_revoked_key_before_identity_settles() {
        use filament_cap::capability::IdentityState;
        let host = Arc::new(PairHost::default());
        let (mut conn, _far) = pair_conn(host.clone()).await;
        let (_, mut inputs) = gather_shell_gate_inputs(&mut conn, PID, &ShellPolicy::Granted, "shell");
        inputs.certless_pair = None;
        inputs.identity_state = IdentityState::Pending;
        inputs.idev = Some([7; 32]);
        inputs.cert_revoked = true;
        assert_eq!(ssh_gate_decision(&inputs, host.as_ref()), Err(Some("device revoked".into())));
        inputs.cert_revoked = false;
        assert_eq!(ssh_gate_decision(&inputs, host.as_ref()), Err(Some("identity-not-proven".into())));
        inputs.idev = None;
        inputs.cert_revoked = true;
        assert_eq!(ssh_gate_decision(&inputs, host.as_ref()), Err(Some("identity-not-proven".into())));
    }

    /// Pairwise-first, through the real `gather_shell_gate_inputs`: a shell
    /// grant this device gave its pair admits under authoritative with no
    /// owner-signed grant, and no grant, a local deny or a record revoked on disk
    /// refuses. Pins the `pair_facts(...).apply` line in the gather.
    #[tokio::test]
    async fn gather_counts_a_pair_record_grant_under_authoritative() {
        let host = Arc::new(PairHost::default());
        let (mut conn, _far) = pair_conn(host.clone()).await;
        assert!(gather_decides(&mut conn).is_err(), "no grant is still no shell");
        host.grant("shell");
        assert!(gather_decides(&mut conn).is_ok(), "a pair shell grant must admit");
        let (_, inputs) = gather_shell_gate_inputs(&mut conn, PID, &ShellPolicy::Granted, "shell");
        assert!(inputs.has_grant && matches!(inputs.outcome, CapOutcome::Authorized));
        host.revoked.store(true, Ordering::Relaxed);
        assert!(gather_decides(&mut conn).is_err(), "a record revoked on disk never counts");
        host.revoked.store(false, Ordering::Relaxed);
        host.denies.lock().unwrap().insert("shell".into());
        assert!(gather_decides(&mut conn).is_err(), "a local deny outranks the grant");
        host.denies.lock().unwrap().clear();
        host.ungrant("shell");
        assert!(gather_decides(&mut conn).is_err(), "withdrawing the grant refuses again");
        assert_eq!(NAME, conn.link(PID).unwrap().verified_name.as_deref().unwrap());
    }

    /// Pairwise-first, through the real terminal recheck: a terminal admitted
    /// on a pair shell grant is not withdrawn while the grant stands, and is
    /// withdrawn once it is removed. The capture runs the gather; the recheck
    /// recomputes its own inputs, so this pins the `pair.apply` line in
    /// `TerminalSessionScope::withdrawn`.
    #[tokio::test]
    async fn the_terminal_recheck_keeps_a_pair_granted_session_under_authoritative() {
        let host = Arc::new(PairHost::default());
        host.grant("shell");
        let (mut conn, _far) = pair_conn(host.clone()).await;
        let scope = TerminalSessionScope::capture(&mut conn, PID, &ShellPolicy::Granted);
        assert!(!scope.withdrawn(host.as_ref()), "a standing pair grant keeps the terminal");
        host.ungrant("shell");
        assert!(scope.withdrawn(host.as_ref()), "removing the grant ends the terminal");
        host.grant("shell");
        host.revoked.store(true, Ordering::Relaxed);
        assert!(scope.withdrawn(host.as_ref()), "a record revoked on disk ends it");
    }

    #[tokio::test]
    async fn peer_authz_marks_lazily_resolved_cut_peer_as_revoked() {
        let host = Arc::new(PairHost::default());
        let (mut conn, _far) = pair_conn(host.clone()).await;
        let cut_key = conn.link(PID).unwrap().identity_device_pub.unwrap();
        let cache = crate::access_store::SharedAccessStore::new();
        cache.set_cut_snapshot(crate::access_store::CutSnapshot::Active(
            std::iter::once(cut_key).collect(),
        ));
        conn.set_access_cache(cache);
        let authz = peer_authz(&mut conn, PID);
        assert!(authz.cert_revoked, "cut peer must report cert_revoked in peer_authz");
    }
}
