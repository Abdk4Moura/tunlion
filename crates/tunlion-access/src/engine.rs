//! The decision: held objects, local settings, the world and the time in; an
//! allow or a refusal with its reason out.
//!
//! This follows `Engine` in `proofs/access_model.py` step for step, so that a
//! reader can hold the two side by side. Where the model hard-codes a fact
//! (the cast, which devices hold owner keys, the listening ports, the interface
//! addresses) this takes it from [`World`].

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use crate::net::{min_route_rank, private_prefixes, special_prefixes, Prefix};
use crate::objects::*;
use crate::selector::{Facts, Membership, Selector, TagRecord, UntagRecord};

/// Why a decision came out the way it did. The names are the model's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Reason {
    /// Allowed by a live grant.
    Grant,
    /// Allowed: a listening port reached by a LAN-like peer (inside the mesh).
    Lan,
    /// Allowed by a live allowance (an `Exception` object).
    Exception,
    /// Refused: the target or the subject is frozen or removed.
    Freeze,
    /// Refused: what the allow rested on has ended.
    Cascade,
    /// Refused: an outsider with no introduction of the target's own.
    NoChain,
    /// Refused: a mesh device that has not heard from its mesh refuses outsiders.
    FailClosed,
    /// Refused: outsiders route nothing.
    Outsider,
    /// Refused: no live grant.
    NoGrant,
    /// Refused: not a published service, and not a LAN-reachable port.
    Expose,
    /// Refused: the target's never switch.
    Never,
    /// Refused: a shell to an owner device with no live grant.
    OwnerShell,
    /// Refused: the target is in lockdown (everything but files).
    Lockdown,
    /// Refused for now: the target could not decide, because another program
    /// on it holds its access store (it may be writing a change). Not an
    /// engine rule: the gate's answer while the store is busy. Asking again
    /// shortly is the remedy.
    Busy,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::Grant => "GRANT",
            Reason::Lan => "LAN",
            Reason::Exception => "EXCEPTION",
            Reason::Freeze => "FREEZE",
            Reason::Cascade => "CASCADE",
            Reason::NoChain => "NOCHAIN",
            Reason::FailClosed => "FAILCLOSED",
            Reason::Outsider => "OUTSIDER",
            Reason::NoGrant => "NO-GRANT",
            Reason::Expose => "EXPOSE",
            Reason::Never => "NEVER",
            Reason::OwnerShell => "OWNERSHELL",
            Reason::Lockdown => "LOCKDOWN",
            Reason::Busy => "BUSY",
        }
    }
}

/// A service a `connect` asks for: a published name, a bare port, or a port
/// on the device's loopback (a listener bound only to 127.0.0.0/8 or ::1).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Service {
    Named(Id),
    Port(u16),
    /// Rule 6 excludes localhost: never reached by the LAN rule, only as the
    /// service the device published on that port, by grant.
    Loopback(u16),
}

/// What is asked.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Ask {
    Use(Verb),
    Connect(Service),
    Route(IpAddr),
}

/// Which mesh two devices share.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Inside {
    Own,
    Linked,
}

/// What the owner's grants say about the accounts a device may use for a
/// shell (see [`Engine::shell_cover`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellCover {
    pub accounts: Vec<Option<Accounts>>,
    pub owner_device: bool,
}

/// One evaluation of the held objects at one time. Cheap to build for the
/// object counts a device holds; build a new one when anything changes.
pub struct Engine<'a> {
    now: Time,
    world: &'a World,
    local: &'a BTreeMap<Id, Local>,
    objs: Vec<Object>,
    /// The phrase: the genesis, never removed.
    r3: BTreeSet<Id>,
    r2_all: BTreeSet<Id>,
    r1_all: BTreeSet<Id>,
    /// Every admitted declaration of a credential (KEYDECL).
    decls: Vec<Decl>,
    /// REMOVED: for each removed key, the keep sets of its valid removals.
    removals: BTreeMap<Id, Vec<BTreeSet<Id>>>,
    /// Devices holding an owner key, by live deciding declarations.
    owner_devs: BTreeSet<Id>,
    /// The live keys with nothing cut (holders, as declared), and against
    /// the full cut.
    live_empty: BTreeSet<Id>,
    live_full: BTreeSet<Id>,
    /// The keys whose declarations stand: the live ones and the removed ones
    /// that would be live (they anchor only what their removals keep).
    anchor_full: BTreeSet<Id>,
    /// Rank-2 and rank-1 credentials live against the cuts of higher ranks.
    s2: BTreeSet<Id>,
    s1: BTreeSet<Id>,
    /// Credentials removed by a signer of a higher rank.
    gone: BTreeSet<Id>,
    frozen: BTreeSet<Id>,
    removed: BTreeSet<Id>,
    cut: BTreeSet<Id>,
    /// Cut for good: frozen with the phrase, or removed at rank 2 or 3.
    final_cut: BTreeSet<Id>,
    revoked: Vec<Grant>,
    revoked_allowances: Vec<Allowance>,
    /// The nevers a counting revoke names.
    revoked_nevers: Vec<Object>,
    mesh_until: Time,
    /// [`Engine::key_admissions`] of every auth-key record, by its index in
    /// `objs`, computed on first use. Each is a pass over every redemption
    /// with an enrolment lookup per recorder, and one decision asks for them
    /// many times over (`in_mesh`, `member_until` and `groups` each go
    /// through `key_join`): with a few hundred runner leases that made every
    /// decision cost a millisecond and a listing of every device minutes.
    /// Only filled after `new` returns, from state that no longer changes.
    admissions: std::sync::OnceLock<Vec<(usize, Option<Admissions>)>>,
    /// The devices owned keys admitted, each with the name its key's signer
    /// wrote and that key's ID ([`Engine::owned_key_admits`]).
    owned: std::sync::OnceLock<BTreeMap<Id, (Id, Id)>>,
    /// Every device's groups ([`crate::selector`]), computed on first use from
    /// the finished engine.
    membership: std::sync::OnceLock<Membership>,
    /// What each selector asked so far selects: a decision asks the same few
    /// selectors many times.
    selected: std::sync::Mutex<BTreeMap<SelectorKey, std::sync::Arc<BTreeSet<Id>>>>,
}

/// A selector as a memo key.
type SelectorKey = (u8, String);

fn selector_key(sel: Selector<'_>) -> SelectorKey {
    match sel {
        Selector::Device(d) => (0, d.to_string()),
        Selector::Group(g) => (1, g.to_string()),
        Selector::All => (2, String::new()),
        Selector::Default => (3, String::new()),
        Selector::Pattern(p) => (4, p.to_string()),
        Selector::Mesh(m) => (5, m.to_string()),
    }
}

/// One auth key's admissions: device, first redemption time, admitted by the
/// use count, and when its recorders stop standing behind it.
type Admissions = Vec<(Id, Time, bool, Time)>;

static NO_LOCAL: Local =
    Local { last_heard: 0, never: BTreeSet::new(), explicit_only: None, local_only: false, left: None, lockdown: false };

/// What decides a key (KEYDECL): its rank and holder, and the keys whose
/// agreeing declarations anchor it (`None`: the genesis or the phrase).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Decided {
    rank: u8,
    holder: Option<Id>,
    admitters: Option<BTreeSet<Id>>,
}

/// A declaration of a credential: its genesis, or one `CredAdd` of its key.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Decl {
    key: Id,
    rank: u8,
    holder: Option<Id>,
    /// `None`: the genesis (signed by nobody).
    signer: Option<Id>,
}

/// How a credential's declarations stand (see [`Engine::declaration_state`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeclState {
    /// They agree (whether it is live is [`Engine::cred_ok`]).
    Agreed,
    /// Its deciding declarations disagree, or its own disagree with every
    /// live key that added it: it counts for nothing.
    Disagree,
    /// A live key added it, but it has not declared itself yet.
    NeedsOwn,
}

/// ADD: whether a signer of rank `signer` may add a credential of rank
/// `declared`. The one rule for who adds a credential (section 4, "Adding and
/// removing"): a signer of at least its rank, so a passkey adds passkeys and
/// owner keys and an owner key adds owner keys only; rank 3 is the genesis
/// alone, never added. The engine admits declarations by it, the store takes
/// `CredAdd` objects by it, and the CLI refuses a signer by it, so a verifier
/// never accepts what the signer refuses (or the reverse).
pub fn may_add(signer: u8, declared: u8) -> bool {
    (1..=2).contains(&declared) && signer >= declared
}

fn cred(s: &Signer) -> Option<&Id> {
    match s {
        Signer::Credential(c) => Some(c),
        Signer::Device(_) => None,
    }
}

impl<'a> Engine<'a> {
    pub fn new(objects: &[Object], local: &'a BTreeMap<Id, Local>, world: &'a World, now: Time) -> Engine<'a> {
        let mut e = Engine {
            now,
            world,
            local,
            objs: Object::expand(objects),
            r3: BTreeSet::new(),
            r2_all: BTreeSet::new(),
            r1_all: BTreeSet::new(),
            decls: Vec::new(),
            removals: BTreeMap::new(),
            owner_devs: BTreeSet::new(),
            live_empty: BTreeSet::new(),
            live_full: BTreeSet::new(),
            anchor_full: BTreeSet::new(),
            s2: BTreeSet::new(),
            s1: BTreeSet::new(),
            gone: BTreeSet::new(),
            frozen: BTreeSet::new(),
            removed: BTreeSet::new(),
            cut: BTreeSet::new(),
            final_cut: BTreeSet::new(),
            revoked: Vec::new(),
            revoked_allowances: Vec::new(),
            revoked_nevers: Vec::new(),
            mesh_until: 0,
            admissions: std::sync::OnceLock::new(),
            owned: std::sync::OnceLock::new(),
            membership: std::sync::OnceLock::new(),
            selected: std::sync::Mutex::new(BTreeMap::new()),
        };
        e.ranks();
        e.live_empty = e.anchor_set(&BTreeSet::new());
        e.cuts();
        e.mesh_until = e
            .objs
            .iter()
            .filter_map(|o| match o {
                Object::Mesh { until, signer } if e.cred_ok(signer) => Some(*until),
                _ => None,
            })
            .max()
            .unwrap_or(0);
        let mut revoked = Vec::new();
        let mut revoked_allowances = Vec::new();
        let mut revoked_nevers = Vec::new();
        for o in &e.objs {
            match o {
                Object::Revoke { of: Revoked::Grant(g), signer } if e.revoke_ok(g, signer) => revoked.push(g.clone()),
                Object::Revoke { of: Revoked::Allowance(a), signer } if e.allowance_revoke_ok(a, signer) => {
                    revoked_allowances.push(a.clone())
                }
                // A never is owner proof's: only a live owner credential revokes it.
                Object::Revoke { of: Revoked::Never(n), signer } if e.cred_ok(signer) => revoked_nevers.push((**n).clone()),
                _ => {}
            }
        }
        e.revoked = revoked;
        e.revoked_allowances = revoked_allowances;
        e.revoked_nevers = revoked_nevers;
        // Nothing asked during construction is kept: the admissions are
        // computed from the finished engine.
        e.admissions = std::sync::OnceLock::new();
        e.owned = std::sync::OnceLock::new();
        e.membership = std::sync::OnceLock::new();
        e.selected = std::sync::Mutex::new(BTreeMap::new());
        e
    }

    fn local(&self, d: &str) -> &Local {
        self.local.get(d).unwrap_or(&NO_LOCAL)
    }

    // --- ranks: the phrase (3), passkeys (2), owner-device keys (1) ---

    /// A credential's rank and holder come from its DECLARATIONS (its genesis
    /// and each `CredAdd` of its key; the bridge sets the rank from the
    /// declared kind). A declaration is admitted only when its signer's rank
    /// may add the rank it declares ([`may_add`]); rank 3 is only the genesis.
    fn ranks(&mut self) {
        let mut decls: Vec<Decl> = Vec::new();
        for o in &self.objs {
            match o {
                Object::Genesis { cred: c, rank, held_on } => {
                    decls.push(Decl { key: c.clone(), rank: *rank, holder: held_on.clone(), signer: None })
                }
                Object::CredAdd { cred: c, rank, held_on, signer } => {
                    let Some(s) = cred(signer) else { continue };
                    decls.push(Decl { key: c.clone(), rank: *rank, holder: held_on.clone(), signer: Some(s.clone()) })
                }
                _ => {}
            }
        }
        let mut stat: BTreeMap<Id, u8> = BTreeMap::new();
        let mut admitted: Vec<Decl> = Vec::new();
        for d in decls.iter().filter(|d| d.signer.is_none()) {
            if d.rank == 3 {
                self.r3.insert(d.key.clone());
            }
            let r = stat.entry(d.key.clone()).or_default();
            *r = (*r).max(d.rank);
            admitted.push(d.clone());
        }
        let mut grew = true;
        while grew {
            grew = false;
            for d in &decls {
                let Some(s) = &d.signer else { continue };
                if self.r3.contains(&d.key) || admitted.contains(d) {
                    continue;
                }
                if may_add(stat.get(s).copied().unwrap_or(0), d.rank) {
                    let r = stat.entry(d.key.clone()).or_default();
                    *r = (*r).max(d.rank);
                    admitted.push(d.clone());
                    grew = true;
                }
            }
        }
        for d in &admitted {
            match d.rank {
                2 => self.r2_all.insert(d.key.clone()),
                1 => self.r1_all.insert(d.key.clone()),
                _ => false,
            };
        }
        self.decls = admitted;
        // Until the live rank-2 keys are known, only the phrase's removals
        // (of any key) and a rank-2 key's removals of keys that never ranked
        // 2 restrict what removed keys declared; a key of rank 1 only
        // declares nothing that decides a rank-2 key.
        self.removals = self.valid_removals(&self.r2_all);
    }

    /// Whether `sg` may remove credential `c`, given the live rank-2 keys
    /// `s2`: the phrase any key; a live rank-2 key a rank-1 key outside `s2`;
    /// never itself. The one rule for removals: it decides which keys are
    /// gone and which removals restrict what a removed key declared. Only the
    /// phrase removes a passkey for now; the passkey family changes this rule.
    fn may_remove(&self, c: &Id, sg: &Id, s2: &BTreeSet<Id>) -> bool {
        sg != c && (self.r3.contains(sg) || (self.r1_all.contains(c) && !s2.contains(c) && s2.contains(sg)))
    }

    /// REMOVED: for each removed key, the keep sets of its valid removals
    /// ([`Engine::may_remove`]). A removal by a passkey the phrase cut is not
    /// valid (RECOVER).
    fn valid_removals(&self, s2: &BTreeSet<Id>) -> BTreeMap<Id, Vec<BTreeSet<Id>>> {
        let mut out: BTreeMap<Id, Vec<BTreeSet<Id>>> = BTreeMap::new();
        for o in &self.objs {
            let Object::CredRm { cred: c, keep, signer } = o else { continue };
            let Some(sg) = cred(signer) else { continue };
            if self.may_remove(c, sg, s2) {
                out.entry(c.clone()).or_default().push(keep.clone());
            }
        }
        out
    }

    /// REMOVED: declaration `d` counts unless its signer was removed; then
    /// only when every valid removal of the signer keeps the declared key, so
    /// a second removal cannot add to what the first kept.
    fn removal_keeps(&self, d: &Decl) -> bool {
        let Some(sg) = &d.signer else { return true };
        if *sg == d.key {
            return true;
        }
        self.removals.get(sg).is_none_or(|keeps| keeps.iter().all(|k| k.contains(&d.key)))
    }

    /// KEYDECL: what decides key `c`, given the set `live` of live keys. The
    /// phrase's declarations (and the genesis) decide when there are any. Else
    /// the key's own declarations decide, but only where they agree in rank
    /// and holder with a declaration by a live key that added it (an
    /// admitter): its own declaration never moves it off the device, or
    /// changes the kind, its admitter named. Differing declarations in the
    /// deciding tier poison the key; a key no live admitter agrees with, or
    /// that never declared itself, does not count. No hash or arrival order
    /// decides. Monotone in `live`, so liveness is a least fixpoint.
    fn deciding(&self, c: &Id, live: &BTreeSet<Id>) -> Option<Decided> {
        let signer_live = |d: &Decl| match &d.signer {
            None => true,
            Some(s) => self.r3.contains(s) || s == c || live.contains(s),
        };
        let ds: Vec<&Decl> =
            self.decls.iter().filter(|d| d.key == *c && signer_live(d) && self.removal_keeps(d)).collect();
        let by_phrase = |d: &Decl| d.signer.as_ref().is_none_or(|s| self.r3.contains(s));
        let phrase: Vec<&Decl> = ds.iter().copied().filter(|d| by_phrase(d)).collect();
        let agree = |set: &[&Decl]| set.iter().all(|d| (d.rank, d.holder.as_ref()) == (set[0].rank, set[0].holder.as_ref()));
        if !phrase.is_empty() {
            return agree(phrase.as_slice()).then(|| Decided { rank: phrase[0].rank, holder: phrase[0].holder.clone(), admitters: None });
        }
        let own: Vec<&Decl> = ds.iter().copied().filter(|d| d.signer.as_ref() == Some(c)).collect();
        if own.is_empty() || !agree(own.as_slice()) {
            return None;
        }
        let (rank, holder) = (own[0].rank, own[0].holder.clone());
        let admitters: BTreeSet<Id> = ds
            .iter()
            .filter(|d| d.signer.as_ref() != Some(c) && (d.rank, d.holder.as_ref()) == (rank, holder.as_ref()))
            .filter_map(|d| d.signer.clone())
            .collect();
        (!admitters.is_empty()).then_some(Decided { rank, holder, admitters: Some(admitters) })
    }

    /// The keys whose declarations stand against the devices in `cut`: the
    /// least fixpoint. A key stands when its deciding declarations are
    /// anchored on the genesis or the phrase, or on an admitter that stands,
    /// and the device they hold it on is not cut. A removed key stands as the
    /// anchor of what its removals keep, and of nothing else (REMOVED, in
    /// [`Engine::deciding`]).
    /// Linear in keys times declarations per round, whatever the shape of who
    /// declared whom.
    fn anchor_set(&self, cut: &BTreeSet<Id>) -> BTreeSet<Id> {
        let mut live: BTreeSet<Id> = self.r3.clone();
        let keys: BTreeSet<&Id> = self.decls.iter().map(|d| &d.key).collect();
        let mut grew = true;
        while grew {
            grew = false;
            for c in &keys {
                if live.contains(*c) {
                    continue;
                }
                let Some(d) = self.deciding(c, &live) else { continue };
                if d.holder.as_ref().is_some_and(|h| cut.contains(h)) {
                    continue;
                }
                if d.admitters.as_ref().is_none_or(|a| a.iter().any(|x| live.contains(x))) {
                    live.insert((*c).clone());
                    grew = true;
                }
            }
        }
        live
    }

    /// The keys live against `cut` and the removed credentials in `gone`: the
    /// keys that stand ([`Engine::anchor_set`]), less the removed ones.
    fn live_set(&self, anchors: &BTreeSet<Id>, gone: &BTreeSet<Id>) -> BTreeSet<Id> {
        anchors.difference(gone).cloned().collect()
    }

    /// Whether `d` holds an owner key (explicit-only by default; a shell there
    /// with no grant is refused as `OwnerShell`).
    pub fn is_owner_device(&self, d: &str) -> bool {
        self.owner_devs.contains(d)
    }

    /// Whether a target covers an owner device under the grant matching rules.
    pub fn target_has_owner_device(&self, target: &Target) -> bool {
        self.owner_devs.iter().any(|d| self.to_matches(target, d, None))
    }

    /// The device `c`'s deciding declaration holds it on, if any.
    pub fn holder_of(&self, c: &str) -> Option<Id> {
        self.deciding(&c.to_string(), &self.live_empty).and_then(|d| d.holder)
    }

    /// Whether credential `c` is live, and the rank and holder its deciding
    /// declarations give it while no device is cut (`None`: none decide, or
    /// they disagree).
    pub fn credential(&self, c: &Id) -> (bool, Option<(u8, Option<Id>)>) {
        let declared = self.deciding(c, &self.live_empty).map(|d| (d.rank, d.holder));
        (self.cred_ok(&Signer::Credential(c.clone())), declared)
    }

    /// How `c`'s declarations stand, for display: agreed, disagreeing, or
    /// admitted by a live key but not yet declared by itself.
    pub fn declaration_state(&self, c: &Id) -> DeclState {
        let live = &self.anchor_full;
        let ds: Vec<&Decl> = self.decls.iter().filter(|d| d.key == *c && self.removal_keeps(d)).collect();
        let by_phrase: Vec<&Decl> =
            ds.iter().copied().filter(|d| d.signer.as_ref().is_none_or(|s| self.r3.contains(s))).collect();
        if let Some(first) = by_phrase.first() {
            let agree = by_phrase.iter().all(|d| (d.rank, &d.holder) == (first.rank, &first.holder));
            return if agree { DeclState::Agreed } else { DeclState::Disagree };
        }
        let admitted = ds.iter().any(|d| d.signer.as_ref().is_some_and(|s| s != c && live.contains(s)));
        let own = ds.iter().any(|d| d.signer.as_ref() == Some(c));
        match self.deciding(c, live) {
            _ if !admitted => DeclState::Agreed,
            None if !own => DeclState::NeedsOwn,
            None => DeclState::Disagree,
            Some(d) if !d.admitters.as_ref().is_none_or(|a| a.iter().any(|x| live.contains(x))) => DeclState::Disagree,
            Some(_) => DeclState::Agreed,
        }
    }

    /// The signer's rank now ([`Engine::rank_live`]): 3 the phrase, 2 a
    /// passkey or Touch ID, 1 the owner-device key; 0 for a device key or a
    /// dead credential. An answer to an exit ask counts only at 2 or more.
    pub fn signer_rank(&self, s: &Signer) -> u8 {
        self.rank_live(s)
    }

    /// The signer's rank now: its deciding declaration's; 0 when it is dead.
    fn rank_live(&self, s: &Signer) -> u8 {
        let Some(c) = cred(s) else { return 0 };
        if self.r3.contains(c) {
            return 3;
        }
        if !self.live_full.contains(c) {
            return 0;
        }
        self.deciding(c, &self.anchor_full).map_or(0, |d| d.rank)
    }

    /// Devices holding an owner key: holders named by live deciding
    /// declarations, anchored on the genesis or the phrase or on a live
    /// admitter. A dead key's own declaration makes no owner device.
    fn owner_devices(&self) -> BTreeSet<Id> {
        let keys: BTreeSet<&Id> = self.decls.iter().map(|d| &d.key).collect();
        keys.into_iter()
            .filter_map(|c| self.deciding(c, &self.anchor_full))
            .filter(|d| d.admitters.as_ref().is_none_or(|a| a.iter().any(|x| self.anchor_full.contains(x))))
            .filter_map(|d| d.holder)
            .collect()
    }

    // --- freezes and removals: rank 3, then 2, then 1; monotone, no timestamps ---

    fn signed_in(s: &Signer, set: &BTreeSet<Id>) -> bool {
        cred(s).is_some_and(|c| set.contains(c))
    }

    /// The freezes and the removed devices signed by credentials in `set`.
    fn cuts_by(&self, set: &BTreeSet<Id>) -> (Vec<&Freeze>, BTreeSet<Id>) {
        let mut freezes = Vec::new();
        let mut removed = BTreeSet::new();
        for o in &self.objs {
            match o {
                Object::Freeze(f) if Self::signed_in(&f.signer, set) => freezes.push(f),
                Object::Remove { device, signer } if Self::signed_in(signer, set) => {
                    removed.insert(device.clone());
                }
                _ => {}
            }
        }
        (freezes, removed)
    }

    /// The credentials in `among` that a `cred_rm` removes, by a signer that
    /// may remove them ([`Engine::may_remove`]) given the live rank-2 keys `s2`.
    fn removed_creds(&self, among: &BTreeSet<Id>, s2: &BTreeSet<Id>) -> BTreeSet<Id> {
        self.objs
            .iter()
            .filter_map(|o| match o {
                Object::CredRm { cred: c, signer, .. } => (among.contains(c)
                    && cred(signer).is_some_and(|sg| self.may_remove(c, sg, s2)))
                .then(|| c.clone()),
                _ => None,
            })
            .collect()
    }

    fn cuts(&mut self) {
        // rank 3: final; nothing lifts it
        let (f3, rem3) = self.cuts_by(&self.r3);
        let f3: BTreeSet<Id> = f3.into_iter().map(|f| f.device.clone()).collect();
        let cut3: BTreeSet<Id> = f3.union(&rem3).cloned().collect();
        // rank 2: only rank 3 removes a rank-2 key; a rank-2 key lapses when a
        // rank-3 cut removes it, the device holding it, or its adder
        let gone2 = self.removed_creds(&self.r2_all, &self.r2_all);
        let anchors3 = self.anchor_set(&cut3);
        let live3 = self.live_set(&anchors3, &gone2);
        let s2: BTreeSet<Id> = self
            .r2_all
            .iter()
            .filter(|c| live3.contains(*c) && self.deciding(c, &anchors3).is_some_and(|d| d.rank >= 2))
            .cloned()
            .collect();
        // REMOVED: now the live rank-2 keys are known, a live passkey's
        // removal of an owner-device key restricts what that key declared.
        self.removals = self.valid_removals(&s2);
        self.live_empty = self.anchor_set(&BTreeSet::new());
        let (f2, rem2) = self.cuts_by(&s2);
        // only rank 3 lifts a rank-2 freeze
        let f2: BTreeSet<Id> = f2
            .into_iter()
            .filter(|f| {
                !self.objs.iter().any(|o| {
                    matches!(o, Object::Unfreeze { freeze, signer } if freeze == *f && Self::signed_in(signer, &self.r3))
                })
            })
            .map(|f| f.device.clone())
            .collect();
        let cut32: BTreeSet<Id> = cut3.iter().chain(&f2).chain(&rem2).cloned().collect();
        // rank 1: against the rank-3 and rank-2 cuts; removed by rank 2 or 3
        let anchors32 = self.anchor_set(&cut32);
        let live32 = self.live_set(&anchors32, &gone2);
        let s1a: BTreeSet<Id> = self
            .r1_all
            .difference(&s2)
            .filter(|c| live32.contains(*c) && self.deciding(c, &anchors32).is_some_and(|d| d.rank >= 1))
            .cloned()
            .collect();
        let above1: BTreeSet<Id> = self.r3.union(&s2).cloned().collect();
        let gone1 = self.removed_creds(&s1a, &s2);
        let s1: BTreeSet<Id> = s1a.difference(&gone1).cloned().collect();
        let unfreezers: BTreeSet<Id> = above1.union(&s1).cloned().collect();
        let unfrozen = |f: &Freeze| {
            self.objs.iter().any(|o| match o {
                Object::Unfreeze { freeze, signer } => {
                    freeze == f
                        && cred(signer).and_then(|c| self.holder_of(c)).as_ref() != Some(&f.device)
                        && Self::signed_in(signer, &unfreezers)
                }
                _ => false,
            })
        };
        let (f1, rem1) = self.cuts_by(&s1);
        let f1: BTreeSet<Id> = f1.into_iter().filter(|f| !unfrozen(f)).map(|f| f.device.clone()).collect();
        let frozen: BTreeSet<Id> = f3.iter().chain(&f2).chain(&f1).cloned().collect();
        let removed: BTreeSet<Id> = rem3.iter().chain(&rem2).chain(&rem1).cloned().collect();
        self.cut = frozen.union(&removed).cloned().collect();
        self.final_cut = f3.iter().chain(&rem3).chain(&rem2).cloned().collect();
        self.frozen = frozen;
        self.removed = removed;
        self.gone = gone2.union(&gone1).cloned().collect();
        self.s2 = s2;
        self.s1 = s1;
        self.anchor_full = self.anchor_set(&self.cut);
        self.live_full = self.live_set(&self.anchor_full, &self.gone);
        self.owner_devs = self.owner_devices();
    }

    /// Does owner proof by this signer count for anything beyond freezes and
    /// removals?
    pub fn cred_ok(&self, s: &Signer) -> bool {
        let Some(c) = cred(s) else { return false };
        if self.r3.contains(c) {
            return true;
        }
        (self.s2.contains(c) || self.s1.contains(c)) && self.live_full.contains(c)
    }

    pub fn device_ok(&self, d: &str) -> bool {
        !self.cut.contains(d)
    }

    pub fn is_frozen(&self, d: &str) -> bool {
        self.frozen.contains(d)
    }

    /// Removed: a `Remove` of `d` counts, at any rank. A removal is never
    /// lifted (no unfreeze names it).
    pub fn is_removed(&self, d: &str) -> bool {
        self.removed.contains(d)
    }

    /// Cut for good: frozen with the phrase (nothing lifts that), or removed
    /// at rank 2 or 3. A device frozen with a passkey is not: the phrase lifts
    /// that freeze.
    pub fn is_cut_final(&self, d: &str) -> bool {
        self.final_cut.contains(d)
    }

    /// An allowance is revoked by the device it opens or any live owner
    /// credential.
    fn allowance_revoke_ok(&self, a: &Allowance, sg: &Signer) -> bool {
        match sg {
            Signer::Device(d) => self.device_ok(d) && *d == a.device,
            Signer::Credential(_) => self.cred_ok(sg),
        }
    }

    /// Does a revoke of `g` signed by `sg` count? The one rule every reader
    /// of revokes asks.
    pub fn revoke_counts(&self, g: &Grant, sg: &Signer) -> bool {
        self.revoke_ok(g, sg)
    }

    fn revoke_ok(&self, g: &Grant, sg: &Signer) -> bool {
        if let Signer::Device(d) = sg {
            if !self.device_ok(d) {
                return false;
            }
        }
        let target_dev = match &g.target {
            Target::Device(d) | Target::Service(d, _) => Some(d),
            _ => None,
        };
        *sg == g.signer || matches!((sg, target_dev), (Signer::Device(a), Some(b)) if a == b) || self.cred_ok(sg)
    }

    // --- membership ---

    pub fn mesh_until(&self) -> Time {
        self.mesh_until
    }

    fn enrolments(&self, d: &str) -> Vec<Time> {
        self.objs
            .iter()
            .filter_map(|o| match o {
                Object::Enrol { device, until, signer } if device == d && self.cred_ok(signer) => Some(*until),
                _ => None,
            })
            .collect()
    }

    /// Whether `d` is one of the owner's devices by its enrolment (an `Enrol`
    /// with owner proof, or an owned key's admission) within the mesh's time,
    /// whether or not a cut holds it now: a frozen device is still the
    /// owner's, only frozen. Access is never read from this; a listing is.
    pub fn owner_device_even_if_cut(&self, d: &str) -> bool {
        let mut e = self.enrolments(d);
        if self.owned_key_admits().contains_key(d) {
            e.push(FOREVER);
        }
        e.into_iter().max().is_some_and(|e| e.min(self.mesh_until) > self.now)
    }

    /// When `d`'s `Enrol`, signed with owner proof, ends; 0 if it has none or
    /// is cut. The only enrolment that lets a device WITNESS a redemption: a
    /// device an owned key admitted is an owner device everywhere else, but
    /// witnesses nothing until an owner device has signed its `Enrol`. That
    /// breaks the cycle key -> witness -> key.
    pub fn direct_enrolled_until(&self, d: &str) -> Time {
        if !self.device_ok(d) {
            return 0;
        }
        self.enrolments(d).into_iter().max().map_or(0, |e| e.min(self.mesh_until))
    }

    /// When `d`'s enrolment with owner proof, or by an owned key, ends; 0 if it
    /// has none or is cut.
    pub fn owner_enrolled_until(&self, d: &str) -> Time {
        if !self.device_ok(d) {
            return 0;
        }
        let mut e = self.enrolments(d);
        if self.owned_key_admits().contains_key(d) {
            e.push(FOREVER);
        }
        e.into_iter().max().map_or(0, |e| e.min(self.mesh_until))
    }

    /// The device each owned key admitted, with the name its signer wrote
    /// (OWNEDKEY): one device per key, the earliest valid redemption (by first
    /// sight here, then recorder time, then device), proved by the key's
    /// secret, witnessed by a directly enrolled device, strictly before the
    /// key's expiry and before it was revoked. A key revoked before any
    /// redemption admits nobody; a device cut afterwards stays cut and does
    /// not free the key's one use.
    pub fn owned_key_admits(&self) -> &BTreeMap<Id, (Id, Id)> {
        self.owned.get_or_init(|| {
            let mut out = BTreeMap::new();
            for k in &self.objs {
                let Object::OwnedKey { key_id, name, expires, public, signer } = k else { continue };
                if !self.cred_ok(signer) {
                    continue;
                }
                let revoked_at = self.key_revoked_at(key_id);
                let first = self
                    .objs
                    .iter()
                    .filter_map(|r| match r {
                        Object::Redeem { key_id: rkid, device, at, signed_by, recorder, .. }
                            if rkid == key_id
                                && signed_by.as_ref() == Some(public)
                                && self.direct_enrolled_until(recorder) > self.now
                                && *at < *expires
                                && *at < revoked_at =>
                        {
                            let sight = self.world.first_sight.get(&(key_id.clone(), device.clone())).copied().unwrap_or(Time::MAX);
                            Some((sight, *at, device.clone()))
                        }
                        _ => None,
                    })
                    .min();
                if let Some((_, _, device)) = first {
                    out.insert(device, (name.clone(), key_id.clone()));
                }
            }
            out
        })
    }

    /// The name the owner signed in the owned key that admitted `d`, if one did
    /// and `d` is not cut.
    pub fn owned_name(&self, d: &str) -> Option<&Id> {
        self.device_ok(d).then(|| self.owned_key_admits().get(d).map(|(n, _)| n)).flatten()
    }

    /// The device an owned key admitted, if any (cut or not: the key's one use
    /// is spent either way).
    pub fn owned_key_device(&self, key_id: &str) -> Option<&Id> {
        self.owned_key_admits().iter().find(|(_, (_, k))| k == key_id).map(|(d, _)| d)
    }

    /// Enrolled with owner proof (not by key), live, not cut.
    pub fn owner_enrolled(&self, d: &str) -> bool {
        self.owner_enrolled_until(d) > self.now
    }

    /// The admissions of one auth-key record: each device with a valid,
    /// recorded redemption, its first redemption time, and whether the key's
    /// use count admits it. Use counts are settled by when THIS device first
    /// held each redemption (`World::first_sight`; none recorded reads as
    /// latest, so a missing sight displaces nobody), then by recorder time: a device is admitted when fewer than
    /// `uses` devices came strictly earlier (ties both in). So a redemption
    /// held later never displaces a device already admitted here
    /// (FIRST-SIGHT). The last field is when the admission's recorders stop
    /// standing behind it: the earliest end of an owner enrolment among the
    /// device's counted redemptions. `None` when the record's signer is not a
    /// live credential.
    fn key_admissions(&self, key: &Object) -> Option<Admissions> {
        let Object::AuthKey { key_id, uses, expires, public, signer, .. } = key else { return None };
        if !self.cred_ok(signer) {
            return None;
        }
        let revoked_at = self.key_revoked_at(key_id);
        let mut firsts: BTreeMap<&Id, (Time, Time)> = BTreeMap::new();
        for r in &self.objs {
            let Object::Redeem { key_id: rkid, device, at, signed_by, recorder, .. } = r else { continue };
            if rkid != key_id || signed_by.as_ref() != Some(public) || self.direct_enrolled_until(recorder) <= self.now {
                continue;
            }
            if *at >= *expires || *at >= revoked_at {
                continue;
            }
            let rec_end = self.direct_enrolled_until(recorder);
            let e = firsts.entry(device).or_insert((*at, rec_end));
            *e = (e.0.min(*at), e.1.min(rec_end));
        }
        Some(
            firsts
                .iter()
                .map(|(dev, (mine, rec_end))| {
                    let order = |d: &str, t: Time| {
                        (self.world.first_sight.get(&(key_id.clone(), d.to_string())).copied().unwrap_or(Time::MAX), t)
                    };
                    let me = order(dev.as_str(), *mine);
                    let admitted = match uses {
                        Some(uses) => {
                            firsts.iter().filter(|(d, (t, _))| order(d.as_str(), *t) < me).count() < *uses as usize
                        }
                        None => true,
                    };
                    ((*dev).clone(), *mine, admitted, *rec_end)
                })
                .collect(),
        )
    }

    /// Every auth-key record's [`Engine::key_admissions`], with its index in
    /// `objs`, in `objs` order. Computed once per engine.
    fn all_key_admissions(&self) -> &[(usize, Option<Admissions>)] {
        self.admissions.get_or_init(|| {
            self.objs
                .iter()
                .enumerate()
                .filter(|(_, o)| matches!(o, Object::AuthKey { .. }))
                .map(|(i, o)| (i, self.key_admissions(o)))
                .collect()
        })
    }

    /// When an auth key was revoked by a live credential (`FOREVER` if not).
    pub fn key_revoked_at(&self, key_id: &str) -> Time {
        self.objs
            .iter()
            .filter_map(|x| match x {
                Object::KeyRevoke { key_id: kid, at, signer } if kid == key_id && self.cred_ok(signer) => Some(*at),
                _ => None,
            })
            .min()
            .unwrap_or(FOREVER)
    }

    /// The valid, recorded redemptions of one auth key: each device, its first
    /// redemption time, and whether the use count admits it. `None` when no
    /// record for `key_id` signed by a live credential is held.
    pub fn key_redemptions(&self, key_id: &str) -> Option<Vec<(Id, Time, bool)>> {
        let mut out: Option<Vec<(Id, Time, bool)>> = None;
        for (i, adm) in self.all_key_admissions() {
            if !matches!(&self.objs[*i], Object::AuthKey { key_id: kid, .. } if kid == key_id) {
                continue;
            }
            let Some(adm) = adm else { continue };
            let v = out.get_or_insert_with(Vec::new);
            for (d, t, ok, _) in adm {
                match v.iter_mut().find(|(x, _, _)| x == d) {
                    Some(e) => e.2 |= *ok,
                    None => v.push((d.clone(), *t, *ok)),
                }
            }
        }
        out
    }

    /// The devices one auth key admitted, with their first redemption time.
    pub fn key_admitted(&self, key_id: &str) -> Option<Vec<(Id, Time)>> {
        self.key_redemptions(key_id)
            .map(|v| v.into_iter().filter(|(_, _, ok)| *ok).map(|(d, t, _)| (d, t)).collect())
    }

    /// Until when `d`'s admission by an auth key lasts, if a key admitted it.
    /// Which groups it is in is [`Engine::groups`] (its key's groups, as the
    /// group records leave them).
    pub fn key_until(&self, d: &str) -> Option<Time> {
        self.key_join(d).map(|(until, _)| until)
    }

    /// (until, groups) for a device admitted by an auth key. Private: the
    /// key's groups are an input of [`crate::selector`], never a membership
    /// another module reads.
    fn key_join(&self, d: &str) -> Option<(Time, BTreeSet<Id>)> {
        let mut best = None;
        for (i, adm) in self.all_key_admissions() {
            let Object::AuthKey { groups, ephemeral, .. } = &self.objs[*i] else { continue };
            let Some(adm) = adm else { continue };
            let Some(&(_, mine, admitted, rec_end)) = adm.iter().find(|(dev, _, _, _)| dev.as_str() == d) else {
                continue;
            };
            if !admitted {
                continue;
            }
            // A redemption counts while its recorder stays owner-enrolled, so
            // the admission lasts no longer than the first of the device's
            // recorders does.
            let mut until = rec_end;
            if *ephemeral {
                // ends on `tunlion down`, or when a member's departure record
                // counts in this view (DEPARTURE).
                if let Some(left) = self.departure_end(d, mine) {
                    until = until.min(left);
                }
                // The device's own record of its departure: in its own view
                // the membership ends then, and for good. Its clock is not
                // the recorder's, so it is not compared with the redemption.
                if let Some(left) = self.local(d).left {
                    until = until.min(left);
                }
            }
            best = Some((until, groups.iter().cloned().collect()));
        }
        best
    }

    /// When the members' departure records end `d`'s ephemeral membership in
    /// this view, or `None`. A record is a member's claim about another
    /// device, so it is advisory: it never counts in `d`'s own view
    /// (NO-SELF-EVICT), nor where this device heard `d` at or after the
    /// record's time, and it takes effect only once this device has itself
    /// gone the whole departure window without hearing `d` (by its own
    /// evidence: never heard is silent since 0), and never before its own
    /// time. As an end, `max(at, seen + window)`: at `now` that is a lapse
    /// exactly when `seen < at <= now` and `now - seen >= window`, and it
    /// stays monotone in time.
    fn departure_end(&self, d: &str, first: Time) -> Option<Time> {
        if self.world.me.as_deref() == Some(d) {
            return None;
        }
        // Never heard here: silent since 0, by this device's own evidence.
        let seen = self.world.seen.get(d).copied().unwrap_or(0);
        self.objs
            .iter()
            .filter_map(|x| match x {
                Object::Left { device, at, signer }
                    if device == d && *at >= first && seen < *at && self.owner_enrolled(signer) =>
                {
                    Some((*at).max(seen.saturating_add(self.world.departure_window)))
                }
                _ => None,
            })
            .min()
    }

    pub fn member_until(&self, d: &str) -> Time {
        if !self.device_ok(d) {
            return 0;
        }
        let mut e = self.enrolments(d);
        if self.owned_key_admits().contains_key(d) {
            e.push(FOREVER);
        }
        if let Some((until, _)) = self.key_join(d) {
            e.push(until);
        }
        match e.into_iter().max() {
            Some(m) => m.min(self.mesh_until),
            None => 0,
        }
    }

    /// "Everyone" for the LAN and own-mesh rules: the devices enrolled with
    /// owner proof. The `Grantee::All` grantee covers every live member
    /// (owner-enrolled or key-joined); see `grantee_matches`.
    pub fn everyone(&self, d: &str) -> bool {
        self.owner_enrolled(d)
    }

    /// The groups `d` is in now ([`Membership::groups_of`]).
    pub fn groups(&self, d: &str) -> BTreeSet<Id> {
        self.membership().groups_of(d)
    }

    /// Every device's groups, from the group records held now.
    pub fn membership(&self) -> &Membership {
        self.membership.get_or_init(|| Membership::new(self.membership_facts()))
    }

    /// The devices `sel` selects now: [`Membership::members`], remembered for
    /// this engine.
    pub fn members(&self, sel: Selector<'_>) -> std::sync::Arc<BTreeSet<Id>> {
        let key = selector_key(sel);
        if let Some(hit) = self.selected.lock().unwrap_or_else(|e| e.into_inner()).get(&key) {
            return hit.clone();
        }
        let got = std::sync::Arc::new(self.membership().members(sel));
        self.selected.lock().unwrap_or_else(|e| e.into_inner()).insert(key, got.clone());
        got
    }

    /// What membership rests on: the group records that count (signed by a
    /// live credential, naming a group of devices), the live members, the
    /// groups their keys gave key-joined members, the owner-given names, the
    /// own mesh's owner-enrolled devices and the linked meshes' members.
    fn membership_facts(&self) -> Facts {
        let mut seen: BTreeSet<Id> = self.owned_key_admits().keys().cloned().collect();
        let (mut tags, mut untags) = (Vec::new(), Vec::new());
        let mut linked: BTreeMap<Id, BTreeSet<Id>> = BTreeMap::new();
        for o in &self.objs {
            match o {
                Object::Enrol { device, .. } | Object::Redeem { device, .. } => {
                    seen.insert(device.clone());
                }
                Object::Tag { device, group, nonce, signer } => {
                    seen.insert(device.clone());
                    if self.cred_ok(signer) && self.world.device_groups.contains(group) {
                        tags.push(TagRecord { device: device.clone(), group: group.clone(), nonce: nonce.clone() });
                    }
                }
                Object::Untag { device, group, of, signer } => {
                    if self.cred_ok(signer) {
                        untags.push(UntagRecord { device: device.clone(), group: group.clone(), of: of.clone() });
                    }
                }
                Object::LinkMember { device, mesh } => {
                    linked.entry(mesh.clone()).or_default().insert(device.clone());
                }
                _ => {}
            }
        }
        let live: BTreeSet<Id> = seen.iter().filter(|d| self.member_until(d) > self.now).cloned().collect();
        let key_groups = live.iter().filter_map(|d| self.key_join(d).map(|(_, g)| (d.clone(), g))).collect();
        let owner_enrolled = seen.iter().filter(|d| self.owner_enrolled(d)).cloned().collect();
        Facts {
            tags,
            untags,
            key_groups,
            live,
            names: self.world.names.clone(),
            group_names: self.world.group_names.clone(),
            own_mesh: self.world.own_mesh.clone(),
            owner_enrolled,
            linked,
        }
    }

    pub fn in_mesh(&self, d: &str) -> bool {
        self.member_until(d) > self.now
    }

    fn link_member<'b>(&'b self, s: &'b str) -> impl Iterator<Item = &'b Id> + 'b {
        self.objs.iter().filter_map(move |o| match o {
            Object::LinkMember { device, mesh } if device == s => Some(mesh),
            _ => None,
        })
    }

    fn shares_mesh(&self, t: &str, s: &str) -> Option<Inside> {
        if self.in_mesh(t) && self.in_mesh(s) {
            return Some(Inside::Own);
        }
        let linked = self.link_member(s).any(|m| {
            self.objs.iter().any(|o| matches!(o, Object::LinkEnrol { device, mesh } if device == t && mesh == m))
        });
        linked.then_some(Inside::Linked)
    }

    /// Until when `t` holds a live introduction of `s` (its own pair, or a
    /// linked mesh); 0 when none.
    pub fn intro_until(&self, t: &str, s: &str) -> Time {
        let mut best = 0;
        for o in &self.objs {
            let Object::Pair(Pair { target, subject, until, signer, .. }) = o else { continue };
            let Signer::Device(sd) = signer else { continue };
            if subject != s || !self.device_ok(sd) {
                continue;
            }
            if target == t && sd == t {
                best = best.max(*until);
            }
        }
        best.max(self.link_until(s))
    }

    // --- grants ---

    fn grantee_matches(&self, frm: &Grantee, s: &str) -> bool {
        self.members(frm.selector()).contains(s)
    }

    /// How long `s` keeps matching the grantee `frm`: a selector of members
    /// (`All`, a group, `@default`, a pattern) while `s` is a live member of
    /// the mesh (owner-enrolled or key-joined), the own mesh while `s`'s
    /// enrolment with owner proof does; a device and a linked mesh do not end.
    fn grantee_until(&self, frm: &Grantee, s: &str) -> Time {
        match frm {
            Grantee::All | Grantee::Group(_) | Grantee::Default | Grantee::Pattern(_) => self.member_until(s),
            Grantee::Mesh(m) if *m == self.world.own_mesh => self.owner_enrolled_until(s),
            _ => FOREVER,
        }
    }

    fn to_matches(&self, tgt: &Target, t: &str, svc: Option<&str>) -> bool {
        match svc {
            None => tgt.selector().is_some_and(|sel| self.members(sel).contains(t)),
            Some(svc) => match tgt {
                Target::Service(d, x) => d == t && x == svc,
                Target::Device(d) => d == t,
                Target::ServiceGroup(g) => self.objs.iter().any(|o| {
                    matches!(o, Object::SvcTag { device, service, group, signer }
                        if device == t && service == svc && group == g && self.cred_ok(signer))
                }),
                _ => false,
            },
        }
    }

    fn signer_may(&self, sg: &Signer, t: &str) -> bool {
        if matches!(sg, Signer::Device(d) if d == t) {
            return true;
        }
        self.cred_ok(sg) && !self.local(t).local_only
    }

    /// Never routed: our own interface addresses, the overlay (v4 and v6),
    /// loopback, link-local, multicast, broadcast and our subnets' broadcasts.
    pub fn unroutable(&self, t: &str, addr: IpAddr) -> bool {
        let ifs = self.world.interfaces.get(t);
        if ifs.is_some_and(|i| i.addrs.contains(&addr)) {
            return true;
        }
        if self.world.overlays.iter().chain(special_prefixes().iter()).any(|p| p.contains(addr)) {
            return true;
        }
        ifs.is_some_and(|i| i.subnets.iter().any(|n| n.broadcast() == Some(addr)))
    }

    /// What an exit grant on the router `t` does not carry: the private
    /// ranges (`net::private_prefixes`: RFC 1918, ULA, link-local) and the
    /// networks `t` is on. An exit is for the internet; the router's own LAN
    /// is reached only through a grant that names it (a subnet route), as the
    /// client's own carve-out (`PRIVATE_V4`) already keeps it. Decided here,
    /// at the router, because the client's carve-out is only its own choice.
    fn exit_excludes(&self, t: &str, a: IpAddr) -> bool {
        private_prefixes().iter().any(|p| p.contains(a))
            || self.world.interfaces.get(t).is_some_and(|i| i.subnets.iter().any(|n| n.contains(a)))
    }

    fn verb_matches(&self, gverb: &GrantVerb, ask: &Ask, t: &str) -> bool {
        match (gverb, ask) {
            (GrantVerb::Use(g), Ask::Use(v)) => g == v,
            (GrantVerb::Connect, Ask::Connect(_)) => true,
            (GrantVerb::Route(p), Ask::Route(a)) => {
                !self.unroutable(t, *a) && p.contains(*a) && !(p.is_exit() && self.exit_excludes(t, *a))
            }
            _ => false,
        }
    }

    /// How long `s` stays introduced to `t` through a mesh link (0: not linked).
    fn link_until(&self, s: &str) -> Time {
        let mut best = 0;
        for m in self.link_member(s) {
            let links = self.objs.iter().filter_map(|o| match o {
                Object::Link { mesh, until, signer } if mesh == m && self.cred_ok(signer) => Some(*until),
                _ => None,
            });
            if let Some(l) = links.max() {
                best = best.max(l.min(self.mesh_until));
            }
        }
        best
    }

    /// How long the pair `p` introduces `s` to `t`: a held pair, signed by
    /// `t`, of `s`. 0 for anything else, so a grant made under it rests on
    /// nothing.
    fn pair_until(&self, p: Option<&Pair>, t: &str, s: &str) -> Time {
        let Some(p) = p else { return 0 };
        let by_t = matches!(&p.signer, Signer::Device(d) if d == t);
        if p.target != t || p.subject != s || !by_t || !self.device_ok(t) {
            return 0;
        }
        if !self.objs.iter().any(|o| matches!(o, Object::Pair(h) if h == p)) {
            return 0;
        }
        p.until
    }

    /// A grant naming an introduction counts only if that pair is held and
    /// signed by the device it names as target; one naming anything else is
    /// not a grant this device holds (the store drops it the same way).
    fn intro_held(&self, g: &Grant) -> bool {
        let Some(p) = &g.intro else { return true };
        matches!(&p.signer, Signer::Device(d) if *d == p.target)
            && self.objs.iter().any(|o| matches!(o, Object::Pair(h) if h == p))
    }

    fn grant_end(&self, g: &Grant, t: &str, s: &str) -> Time {
        self.grant_end_for(g, t, Some(s))
    }

    /// When grant `g` on `t` ends for subject `s`, as every decision caps it
    /// ([`Engine::grant_end_for`]: its own end, the subject's membership, the
    /// introduction it rests on, the mesh). For a caller that must say an
    /// end truthfully before it signs one (Extend).
    pub fn effective_grant_end(&self, g: &Grant, t: &str, s: &str) -> Time {
        self.grant_end(g, t, s)
    }

    /// When grant `g` on `t` ends: its own end, capped by how long the
    /// subject `s` stays inside, by the introduction it was made under and,
    /// for a grant `t` did not sign, by the mesh. With no subject (a router
    /// asking what it serves) only the caps that do not depend on one apply.
    fn grant_end_for(&self, g: &Grant, t: &str, s: Option<&str>) -> Time {
        let intro = g.intro.as_ref();
        let mut end = g.until;
        if let Some(s) = s {
            let base = match self.shares_mesh(t, s) {
                Some(Inside::Own) => self.member_until(s),
                Some(Inside::Linked) => FOREVER,
                None => self.link_until(s).max(self.pair_until(intro, t, s)),
            };
            end = end.min(base);
        }
        if let Some(p) = intro {
            // it ends with the introduction it was made under
            end = end.min(self.pair_until(intro, t, s.unwrap_or(p.subject.as_str())));
        }
        if !matches!(&g.signer, Signer::Device(d) if d == t) {
            end = end.min(self.mesh_until);
        }
        end
    }

    /// A connect to a port on `t`'s loopback (rule 6 keeps localhost out of
    /// LAN-like reach): allowed when `t` published a service on that port and
    /// `s` holds a connect grant to it, or when `s` may open a shell on `t` (a
    /// shell already reaches every localhost port, so that adds no reach).
    /// Returns the decision and the ask it rests on.
    fn lo_decide(&self, t: &str, s: &str, port: u16) -> ((bool, Reason), Ask) {
        let svc = self.service_on(t, port);
        if matches!(svc, Service::Named(_)) {
            let a = Ask::Connect(svc.clone());
            let r = self.by_grant(t, s, &a);
            if r.0 {
                return (r, a);
            }
        }
        let shell = Ask::Use(Verb::Shell);
        let r = self.decide(t, s, &shell);
        // Allowed by shell; or the shell it rested on ended (say so, not
        // "not shared").
        if r.0 || r.1 == Reason::Cascade {
            return (r, shell);
        }
        match svc {
            Service::Named(_) => {
                let a = Ask::Connect(svc);
                (self.by_grant(t, s, &a), a)
            }
            // Nothing published on that port: the shell it reached it through
            // reached its own end. The refusal is that end (ENDED names when),
            // never "not shared", which says there never was any reach.
            _ if matches!(r.1, Reason::NoGrant | Reason::OwnerShell) && self.lapsed_end(t, s, &shell).is_some() => {
                (r, shell)
            }
            _ => ((false, Reason::Expose), Ask::Connect(Service::Loopback(port))),
        }
    }

    /// The latest own end among the unrevoked grants matching `ask` (as asked,
    /// not its basis) whose end has passed. Pure over the store.
    fn lapsed_end(&self, t: &str, s: &str, ask: &Ask) -> Option<Time> {
        self.matching(t, s, ask)
            .filter(|g| !self.is_revoked(g) && g.until <= self.now)
            .map(|g| g.until)
            .max()
    }

    /// The ask a decision rests on: a loopback connect rests on the published
    /// service's grant or on shell; every other ask on itself.
    pub fn basis(&self, t: &str, s: &str, ask: &Ask) -> Ask {
        match ask {
            Ask::Connect(Service::Loopback(p)) => self.lo_decide(t, s, *p).1,
            other => other.clone(),
        }
    }

    fn matching<'b>(&'b self, t: &'b str, s: &'b str, ask: &'b Ask) -> impl Iterator<Item = &'b Grant> + 'b {
        let svc = match ask {
            Ask::Connect(Service::Named(n)) => Some(n.as_str()),
            _ => None,
        };
        // The same conjunction in any order; `intro_held` scans every object
        // for the pairing, so it is asked last, of the few grants that name
        // this ask, `s` and `t` (asked first, it made a decision cost a scan
        // of the store per grant held: seconds for a listing of a thousand
        // paired devices).
        self.objs.iter().filter_map(move |o| match o {
            Object::Grant(g)
                if self.verb_matches(&g.verb, ask, t)
                    && self.grantee_matches(&g.from, s)
                    && self.to_matches(&g.target, t, svc)
                    && self.signer_may(&g.signer, t)
                    && self.intro_held(g) =>
            {
                Some(g)
            }
            _ => None,
        })
    }

    /// What the owner's say is on the account `s` may log in as on `t`: the
    /// accounts of every live shell grant that covers `s` (`None` = the
    /// default account only), and whether `s` is one of the owner's own devices
    /// (the only kind a wildcard counts for). Empty when no grant carries the
    /// shell (an owner allowance, say): the default account only.
    pub fn shell_cover(&self, t: &str, s: &str) -> ShellCover {
        let ask = Ask::Use(Verb::Shell);
        ShellCover {
            accounts: self
                .matching(t, s, &ask)
                .filter(|g| !self.is_revoked(g) && self.grant_end(g, t, s) > self.now)
                .map(|g| g.accounts.clone())
                .collect(),
            owner_device: self.owner_enrolled(s),
        }
    }

    /// Whether a counting revoke names the never `n` (an [`Object::Never`]).
    pub fn is_never_revoked(&self, n: &Object) -> bool {
        self.revoked_nevers.contains(n)
    }

    /// Whether a counting revoke names `g`.
    pub fn is_revoked(&self, g: &Grant) -> bool {
        self.revoked.contains(g)
    }

    fn by_grant(&self, t: &str, s: &str, ask: &Ask) -> (bool, Reason) {
        if self.matching(t, s, ask).any(|g| !self.is_revoked(g) && self.grant_end(g, t, s) > self.now) {
            return (true, Reason::Grant);
        }
        for g in self.matching(t, s, ask) {
            if !self.is_revoked(g) && g.until > self.now && self.grant_end(g, t, s) <= self.now {
                return (false, Reason::Cascade);
            }
        }
        (false, Reason::NoGrant)
    }

    /// The live allowances that open `verb` on `t` to `s`: a standing or
    /// timed rank-2 owner action naming exactly that subject, an
    /// owner-enrolled member of `t`'s own mesh. It ends when revoked, or when
    /// a rank-3 cut ends the key that signed it; a frozen subject is refused
    /// before it is asked.
    fn allowances<'b>(&'b self, t: &'b str, s: &'b str, verb: Verb) -> impl Iterator<Item = &'b Allowance> + 'b {
        let open = !self.local(t).local_only
            && matches!(self.shares_mesh(t, s), Some(Inside::Own))
            && self.owner_enrolled(s);
        self.objs.iter().filter_map(move |o| match o {
            Object::Exception(a)
                if open
                    && a.device == t
                    && a.subject == s
                    && a.verb == verb
                    && a.until > self.now
                    && self.cred_ok(&a.signer)
                    && self.rank_live(&a.signer) >= 2
                    && !self.revoked_allowances.contains(a) =>
            {
                Some(a)
            }
            _ => None,
        })
    }

    fn exception(&self, t: &str, s: &str, verb: Verb) -> bool {
        self.allowances(t, s, verb).next().is_some()
    }

    /// Whether the allowance `a` opens what it names now: the same rule a
    /// decision asks ([`Engine::decide`] lets it past a never).
    pub fn allowance_live(&self, a: &Allowance) -> bool {
        self.allowances(&a.device, &a.subject, a.verb).any(|x| x == a)
    }

    fn never(&self, t: &str, s: &str, verb: Verb) -> bool {
        self.local(t).never.contains(&verb) || self.never_rules(t, s, verb).next().is_some()
    }

    /// Whether a never's `who` covers `s`. A never is the safe direction: on
    /// `@all` it covers every principal any grant could admit (paired
    /// outsiders and linked meshes' members too), where a grant's `@all` is
    /// the live members of the mesh.
    fn never_covers(&self, who: &Grantee, s: &str) -> bool {
        matches!(who, Grantee::All) || self.grantee_matches(who, s)
    }

    /// The signed nevers that refuse `verb` on `t` to `s` now: signed by a
    /// live credential, `s` covered by their `who` and `t` selected by their
    /// `on`.
    pub fn never_rules<'b>(&'b self, t: &'b str, s: &'b str, verb: Verb) -> impl Iterator<Item = &'b Object> + 'b {
        self.objs.iter().filter(move |o| {
            matches!(o, Object::Never { who, verb: v, on, signer }
                if *v == verb && self.cred_ok(signer) && self.never_covers(who, s) && self.to_matches(on, t, None))
                && !self.revoked_nevers.contains(o)
        })
    }

    fn heard_recently(&self, t: &str) -> bool {
        if !self.in_mesh(t) {
            return true; // one-shot or mesh-less devices are exempt
        }
        self.now - self.local(t).last_heard <= self.world.window
    }

    pub fn explicit_only(&self, t: &str) -> bool {
        self.local(t).explicit_only.unwrap_or_else(|| self.owner_devs.contains(t))
    }

    /// The port of `t`'s published service `name`, if `t` published it.
    fn published(&self, t: &str, name: &str) -> Option<u16> {
        self.objs.iter().find_map(|o| match o {
            Object::Publish { device, service, port, signer: Signer::Device(sd) }
                if device == t && service == name && sd == t =>
            {
                Some(*port)
            }
            _ => None,
        })
    }

    /// The service `t` published on `port`, as the filter asks about it: a
    /// published name, else the bare port.
    pub fn service_on(&self, t: &str, port: u16) -> Service {
        self.objs
            .iter()
            .find_map(|o| match o {
                Object::Publish { device, service, port: p, signer: Signer::Device(sd) }
                    if device == t && *p == port && sd == t =>
                {
                    Some(Service::Named(service.clone()))
                }
                _ => None,
            })
            .unwrap_or(Service::Port(port))
    }

    /// Whether `t` is in lockdown, by its own local setting.
    pub fn locked_down(&self, t: &str) -> bool {
        self.local(t).lockdown
    }

    /// May `s` do `ask` on `t`?
    pub fn decide(&self, t: &str, s: &str, ask: &Ask) -> (bool, Reason) {
        if !self.device_ok(t) || !self.device_ok(s) {
            return (false, Reason::Freeze);
        }
        // Lockdown is the target's own state and wins over every grant,
        // allowance and rule: only files pass. It is never asked of `s`, so
        // the locked device's own outbound use is unaffected.
        if self.locked_down(t) && *ask != Ask::Use(Verb::Files) {
            return (false, Reason::Lockdown);
        }
        let inside = self.shares_mesh(t, s);
        if inside.is_none() {
            let iu = self.intro_until(t, s);
            if iu <= self.now {
                let ended = iu > 0 || self.member_until(s) > 0;
                return (false, if ended { Reason::Cascade } else { Reason::NoChain });
            }
            if !self.heard_recently(t) {
                return (false, Reason::FailClosed);
            }
            if matches!(ask, Ask::Route(_)) {
                return (false, Reason::Outsider);
            }
        }
        match ask {
            Ask::Route(_) => self.by_grant(t, s, ask),
            Ask::Connect(Service::Loopback(p)) => self.lo_decide(t, s, *p).0,
            Ask::Connect(svc) => {
                let port = match svc {
                    Service::Named(n) => self.published(t, n),
                    Service::Port(p) | Service::Loopback(p) => Some(*p),
                };
                let published = matches!(svc, Service::Named(_)) && port.is_some();
                let listening = port.is_some_and(|p| {
                    self.world.listening.get(t).is_some_and(|l| l.has(p))
                });
                let lan_peer = match inside {
                    Some(Inside::Own) => self.everyone(s),
                    Some(Inside::Linked) => true,
                    None => false,
                };
                if lan_peer && listening && !self.explicit_only(t) {
                    return (true, Reason::Lan);
                }
                if !published {
                    return (false, Reason::Expose);
                }
                self.by_grant(t, s, ask)
            }
            Ask::Use(verb) => {
                if self.exception(t, s, *verb) {
                    return (true, Reason::Exception);
                }
                if self.never(t, s, *verb) {
                    return (false, Reason::Never);
                }
                // An owner device opens a shell by grant like any device; with
                // no grant its refusal says it is an owner device.
                let d = self.by_grant(t, s, ask);
                if d == (false, Reason::NoGrant) && *verb == Verb::Shell && self.owner_devs.contains(t) {
                    return (false, Reason::OwnerShell);
                }
                d
            }
        }
    }

    /// When the allow [`decide`] gives for `ask` ends. For an allow by grant:
    /// the latest end among the live, unrevoked grants that allow it, with
    /// their cascade applied. For an allow by an allowance: the latest live
    /// allowance's end (`FOREVER` for a standing one). Either way no later than `t` and `s` stay members of
    /// one mesh (or `t`'s introduction of `s` lasts). `None` for a refusal and for an allow that rests on
    /// neither (the LAN rule). For a caller that hands out something
    /// time-bound (an ssh certificate) and must not let it outlive the allow.
    /// `FOREVER` when nothing ends it.
    ///
    /// [`decide`]: Engine::decide
    pub fn grant_until(&self, t: &str, s: &str, ask: &Ask) -> Option<Time> {
        let decision = self.decide(t, s, ask);
        let ask = &self.basis(t, s, ask);
        let end = match decision {
            (true, Reason::Grant) => self
                .matching(t, s, ask)
                .filter(|g| !self.is_revoked(g))
                .map(|g| self.grant_end(g, t, s).min(self.grantee_until(&g.from, s)))
                .filter(|end| *end > self.now)
                .max(),
            (true, Reason::Exception) => {
                let Ask::Use(verb) = ask else { return None };
                self.allowances(t, s, *verb).map(|a| a.until).max()
            }
            _ => None,
        }?;
        Some(end.min(self.inside_until(t, s)))
    }

    /// When the access [`decide`] refuses for want of a grant ended: the
    /// latest own end among the unrevoked grants that match the ask and whose
    /// end has passed. `None` when `decide` allows, refuses for any other
    /// reason, or no such grant exists. A reason-level answer for the person
    /// refused ("it ended", not "there never was any"); it changes no
    /// decision.
    ///
    /// [`decide`]: Engine::decide
    pub fn ended_at(&self, t: &str, s: &str, ask: &Ask) -> Option<Time> {
        // An owner device with no shell grant is refused as `OwnerShell`: for
        // want of a grant, so a grant it held can have ended.
        if !matches!(self.decide(t, s, ask), (false, Reason::NoGrant | Reason::OwnerShell)) {
            return None;
        }
        self.lapsed_end(t, s, &self.basis(t, s, ask))
    }

    /// When the access [`decide`] refuses for want of a grant that its owner
    /// ended: an unrevoked-but-for-a-counting-revoke grant matching the ask
    /// whose own end is still ahead. It would allow now but for the revoke,
    /// so the refusal says the access was ended, not that there never was
    /// any ("End now" on a live grant). `false` when `decide` allows, refuses
    /// for any other reason, or no such grant exists. Changes no decision.
    ///
    /// [`decide`]: Engine::decide
    pub fn ended_by_revoke(&self, t: &str, s: &str, ask: &Ask) -> bool {
        if !matches!(self.decide(t, s, ask), (false, Reason::NoGrant | Reason::OwnerShell)) {
            return false;
        }
        let basis = self.basis(t, s, ask);
        let ended = self.matching(t, s, &basis).any(|g| self.is_revoked(g) && self.grant_end(g, t, s) > self.now);
        ended
    }

    /// Does a live grant relate `a` and `b`: one the engine counts for access
    /// (a grant or an accepted request's answer whose signer may grant on
    /// its target, `signer_may`: a live owner credential, `CredRm` and rank
    /// cuts included, or the target's own key deciding about itself;
    /// unrevoked; its own end, with every cap, still ahead; its
    /// introduction held) that names one of them as the grantee and the
    /// other as the target, by device or by a group it is in. `everyone`,
    /// `@default` and patterns relate nobody by name. THE answer gossip
    /// reads to show two join-key members of different groups to each other
    /// (`access_store::key_record_visible`); it changes no decision.
    pub fn grant_relates(&self, a: &str, b: &str) -> bool {
        if a == b {
            return false;
        }
        self.objs.iter().any(|o| match o {
            Object::Grant(g) => [(a, b), (b, a)].into_iter().any(|(s, t)| {
                self.names_by_name(g, s, t)
                    && self.signer_may(&g.signer, t)
                    && !self.is_revoked(g)
                    && self.grant_end(g, t, s) > self.now
                    && self.intro_held(g)
            }),
            _ => false,
        })
    }

    /// Does `g` name `s` as its grantee and `t` as its target BY NAME: a
    /// device, or a group the device is in? `everyone`, `@default` and
    /// patterns name nobody. The one reading [`Engine::grant_relates`] and
    /// [`Engine::route_relates`] share.
    fn names_by_name(&self, g: &Grant, s: &str, t: &str) -> bool {
        let from = matches!(g.from, Grantee::Device(_) | Grantee::Group(_)) && self.grantee_matches(&g.from, s);
        let to = match &g.target {
            Target::Device(x) | Target::Service(x, _) => x == t,
            Target::Group(_) => self.to_matches(&g.target, t, None),
            _ => false,
        };
        from && to
    }

    /// How long `t` and `s` stay as they are to each other: both members of
    /// the mesh, a linked mesh (no end), or `t`'s own introduction of `s`.
    fn inside_until(&self, t: &str, s: &str) -> Time {
        match self.shares_mesh(t, s) {
            Some(Inside::Own) => self.member_until(t).min(self.member_until(s)),
            Some(Inside::Linked) => FOREVER,
            None => self.intro_until(t, s),
        }
    }

    /// The one rule for a route grant on the router `t` (the model's
    /// `live_route_rank`; ROUTEPREFIX, SERVE): an OWNER-signed, unrevoked
    /// route grant naming `t`, its introduction held, whose end
    /// (`grant_end_for`) is still ahead. With a subject `s` it must
    /// also name `s` and its end is capped by how long `s` stays inside;
    /// without one (the router asking what it serves) only the caps that do
    /// not depend on a subject apply: its own end, its introduction's and
    /// the mesh's. Returns the prefix and the signer's live rank.
    ///
    /// A grant `t` signed with its own device key never counts here: `t` is
    /// the device whose claim ("I can reach this prefix") is unprovable from
    /// its key, so its own signature over that claim proves nothing to `s`.
    /// Its filter still honours that consent per packet (`Ask::Route`).
    fn live_route_grant(&self, o: &Object, t: &str, s: Option<&str>) -> Option<(Prefix, u8)> {
        let Object::Grant(g) = o else { return None };
        let GrantVerb::Route(p) = &g.verb else { return None };
        if !matches!(g.signer, Signer::Credential(_))
            || s.is_some_and(|s| !self.grantee_matches(&g.from, s))
            || !self.to_matches(&g.target, t, None)
            || !self.signer_may(&g.signer, t)
            || !self.intro_held(g)
            || self.is_revoked(g)
            || self.grant_end_for(g, t, s) <= self.now
        {
            return None;
        }
        let rank = self.rank_live(&g.signer);
        (rank > 0).then_some((*p, rank))
    }

    /// THE live owner route grants on the router `t` from `s`, each with its
    /// grant, prefix and signer's live rank ([`Engine::live_route_grant`]),
    /// under the one precondition: both devices in good standing and sharing
    /// a mesh (outsiders route nothing). [`Engine::route_prefix_rank`] and
    /// [`Engine::route_relates`] read it and nothing else.
    fn live_route_grants_between<'b>(&'b self, t: &'b str, s: &'b str) -> impl Iterator<Item = (&'b Grant, Prefix, u8)> + 'b {
        let ok = self.device_ok(t) && self.device_ok(s) && self.shares_mesh(t, s).is_some();
        self.objs.iter().filter(move |_| ok).filter_map(move |o| {
            let (p, rank) = self.live_route_grant(o, t, Some(s))?;
            let Object::Grant(g) = o else { return None };
            Some((g, p, rank))
        })
    }

    /// The highest rank of the OWNER credentials that sign a live route grant
    /// on `t` from `s` containing the whole of `prefix`; 0 when there is none
    /// or the two share no mesh (outsiders route nothing). Asked by `s`
    /// before it installs a route `t` advertised; the rank lets the receiver
    /// ask more of an exit route (`net::min_route_rank`). `prefix.addr` must
    /// be its network address. Not lockdown: only `t` knows its own lockdown,
    /// and its filter refuses every routed packet while it lasts (`decide` on
    /// `Ask::Route`).
    pub fn route_prefix_rank(&self, t: &str, s: &str, prefix: Prefix) -> u8 {
        // An exit grant carries the internet and nothing behind the router
        // (`exit_excludes`), so it installs the exit alone: a subnet inside
        // it needs a grant that names that subnet.
        self.live_route_grants_between(t, s)
            .filter(|(_, p, _)| p.len <= prefix.len && p.contains(prefix.addr) && (!p.is_exit() || prefix.is_exit()))
            .map(|(_, _, rank)| rank)
            .max()
            .unwrap_or(0)
    }

    /// The prefixes live owner-signed route grants name `t` the router for,
    /// to anyone: what `t` may serve. Counted by the same rule as
    /// [`Engine::route_prefix_rank`], so a grant that ended with its
    /// introduction or the mesh is not served; who may use each prefix is
    /// still asked per packet (`Ask::Route`). Each once, in store order.
    pub fn route_prefixes_on(&self, t: &str) -> Vec<Prefix> {
        if !self.device_ok(t) {
            return Vec::new();
        }
        let mut out: Vec<Prefix> = Vec::new();
        for (p, _) in self.objs.iter().filter_map(|o| self.live_route_grant(o, t, None)) {
            if !out.contains(&p) {
                out.push(p);
            }
        }
        out
    }

    /// Does a live owner-signed route grant pair `a` and `b`, either one the
    /// router: a grant from [`Engine::live_route_grants_between`] that names
    /// both BY NAME ([`Engine::names_by_name`]: `everyone`, `@default` and
    /// patterns relate nobody) and is signed at the rank its prefix needs to
    /// install (`net::min_route_rank`). The owner's word that the two carry
    /// each other's packets: the overlay admits the pair whatever admitted
    /// each to the mesh (a key-joined router included).
    pub fn route_relates(&self, a: &str, b: &str) -> bool {
        a != b
            && [(a, b), (b, a)].into_iter().any(|(t, s)| {
                self.live_route_grants_between(t, s)
                    .any(|(g, p, rank)| rank >= min_route_rank(&p) && self.names_by_name(g, s, t))
            })
    }

    /// The filter's question for a new packet to one of `t`'s own addresses.
    pub fn port_allowed(&self, t: &str, s: &str, port: u16) -> (bool, Reason) {
        self.decide(t, s, &Ask::Connect(self.service_on(t, port)))
    }

    /// [`port_allowed`] for a packet to one of `t`'s own addresses. A port on
    /// localhost (`t`'s loopback, or a port its overlay address relays there:
    /// [`crate::filter::Own::localhost`]) is asked as [`Service::Loopback`],
    /// which the LAN rule never covers.
    ///
    /// [`port_allowed`]: Engine::port_allowed
    pub fn port_allowed_on(&self, t: &str, s: &str, port: u16, localhost: bool) -> (bool, Reason) {
        if localhost {
            return self.decide(t, s, &Ask::Connect(Service::Loopback(port)));
        }
        self.port_allowed(t, s, port)
    }
}

/// Loopback in either family, including a v4-mapped IPv6 loopback.
pub fn is_loopback(a: std::net::IpAddr) -> bool {
    match a {
        std::net::IpAddr::V4(v4) => v4.is_loopback(),
        std::net::IpAddr::V6(v6) => v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback()),
    }
}
