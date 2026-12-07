//! The decision: held objects, local settings, the world and the time in; an
//! allow or a refusal with its reason out.
//!
//! This follows `Engine` in `proofs/access_model.py` step for step, so that a
//! reader can hold the two side by side. Where the model hard-codes a fact
//! (the cast, which devices hold owner keys, the listening ports, the interface
//! addresses) this takes it from [`World`].

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use crate::net::{special_prefixes, Prefix};
use crate::objects::*;

/// Why a decision came out the way it did. The names are the model's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Reason {
    /// Allowed by a live grant.
    Grant,
    /// Allowed: a listening port reached by a LAN-like peer (inside the mesh).
    Lan,
    /// Allowed by a live passkey exception.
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
    /// Refused: owner devices are closed to shell.
    OwnerShell,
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

/// One evaluation of the held objects at one time. Cheap to build for the
/// object counts a device holds; build a new one when anything changes.
pub struct Engine<'a> {
    now: Time,
    world: &'a World,
    local: &'a BTreeMap<Id, Local>,
    objs: Vec<Object>,
    r2: BTreeSet<Id>,
    r2_ever: BTreeSet<Id>,
    /// Every declaration of each credential key.
    decl: BTreeMap<Id, Vec<Decl>>,
    /// Rank-2 keys retired because their declarations disagree.
    retired2: BTreeSet<Id>,
    /// Owner-device keys a rank-2 key removed: they admit nothing.
    removed1: BTreeSet<Id>,
    /// The live rank-1 keys against `cut`.
    live: BTreeSet<Id>,
    owner_devices: BTreeSet<Id>,
    r1_all: BTreeSet<Id>,
    s1: BTreeSet<Id>,
    f2: BTreeSet<Id>,
    rem2: BTreeSet<Id>,
    frozen: BTreeSet<Id>,
    removed: BTreeSet<Id>,
    cut: BTreeSet<Id>,
    revoked: Vec<Grant>,
    mesh_until: Time,
}

static NO_LOCAL: Local =
    Local { last_heard: 0, never: BTreeSet::new(), explicit_only: None, admin_shell_open: false, local_only: false, left: None };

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

/// A credential's kind (rank, phrase) and holder, as its deciding
/// declarations give them.
pub type Declared = ((u8, bool), Option<Id>);

/// One declaration of a credential key: its kind (rank, phrase), its holder,
/// and who signed it (`None`: genesis).
struct Decl {
    kind: (u8, bool),
    holder: Option<Id>,
    signer: Option<Id>,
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
            r2: BTreeSet::new(),
            r2_ever: BTreeSet::new(),
            decl: BTreeMap::new(),
            retired2: BTreeSet::new(),
            removed1: BTreeSet::new(),
            live: BTreeSet::new(),
            owner_devices: BTreeSet::new(),
            r1_all: BTreeSet::new(),
            s1: BTreeSet::new(),
            f2: BTreeSet::new(),
            rem2: BTreeSet::new(),
            frozen: BTreeSet::new(),
            removed: BTreeSet::new(),
            cut: BTreeSet::new(),
            revoked: Vec::new(),
            mesh_until: 0,
        };
        e.rank2();
        e.cuts();
        e.owner_devices = e.find_owner_devices();
        e.mesh_until = e
            .objs
            .iter()
            .filter_map(|o| match o {
                Object::Mesh { until, signer } if e.cred_ok(signer) => Some(*until),
                _ => None,
            })
            .max()
            .unwrap_or(0);
        let revoked: Vec<Grant> = e
            .objs
            .iter()
            .filter_map(|o| match o {
                Object::Revoke { grant, signer } if e.revoke_ok(grant, signer) => Some(grant.clone()),
                _ => None,
            })
            .collect();
        e.revoked = revoked;
        e
    }

    fn local(&self, d: &str) -> &Local {
        self.local.get(d).unwrap_or(&NO_LOCAL)
    }

    // --- credentials: declarations, rank 2, rank 1 (KEYDECL) ---

    fn declarations(&mut self) {
        let mut decl: BTreeMap<Id, Vec<Decl>> = BTreeMap::new();
        for o in &self.objs {
            match o {
                Object::Genesis { cred, rank, phrase, held_on } => decl.entry(cred.clone()).or_default().push(Decl {
                    kind: (*rank, *phrase),
                    holder: held_on.clone(),
                    signer: None,
                }),
                Object::CredAdd { cred: c, rank, phrase, held_on, signer: Signer::Credential(s) } => {
                    decl.entry(c.clone()).or_default().push(Decl {
                        kind: (*rank, *phrase),
                        holder: held_on.clone(),
                        signer: Some(s.clone()),
                    })
                }
                _ => {}
            }
        }
        self.decl = decl;
    }

    fn rank2(&mut self) {
        self.declarations();
        let mut r2: BTreeSet<Id> = BTreeSet::new();
        for o in &self.objs {
            if let Object::Genesis { cred, rank: 2, .. } = o {
                r2.insert(cred.clone());
            }
        }
        let mut grew = true;
        while grew {
            grew = false;
            for o in &self.objs {
                if let Object::CredAdd { cred: c, rank: 2, signer, .. } = o {
                    if !r2.contains(c) && cred(signer).is_some_and(|s| r2.contains(s)) {
                        r2.insert(c.clone());
                        grew = true;
                    }
                }
            }
        }
        let removed: BTreeSet<Id> = self
            .objs
            .iter()
            .filter_map(|o| match o {
                Object::CredRm { cred: c, signer } => {
                    let s = cred(signer);
                    (r2.contains(c) && s != Some(c) && s.is_some_and(|s| r2.contains(s))).then(|| c.clone())
                }
                _ => None,
            })
            .collect();
        // A rank-2 key's declarations by another rank-2 key that is not
        // removed must agree in kind and holder with each other and with its
        // genesis; if they do not, it is retired like a removal, so the phrase
        // and last-credential rules below still hold. Its own declarations, a
        // second genesis of its own and lower-rank declarations count for
        // nothing here: retiring it takes another live rank-2 key, which could
        // remove it anyway.
        let mut gone = removed.clone();
        let mut phrases: BTreeSet<Id> = BTreeSet::new();
        let mut retired: BTreeSet<Id> = BTreeSet::new();
        for c in &r2 {
            let ds = self.decl.get(c).map_or(&[][..], |v| v.as_slice());
            let other: BTreeSet<(&(u8, bool), &Option<Id>)> = ds
                .iter()
                .filter(|d| d.signer.as_ref().is_some_and(|s| s != c && r2.contains(s) && !removed.contains(s)))
                .map(|d| (&d.kind, &d.holder))
                .collect();
            let all: BTreeSet<(&(u8, bool), &Option<Id>)> =
                ds.iter().filter(|d| d.signer.is_none()).map(|d| (&d.kind, &d.holder)).chain(other.iter().copied()).collect();
            if !other.is_empty() && all.len() > 1 {
                gone.insert(c.clone());
                retired.insert(c.clone());
            }
            // the phrase: what genesis or a rank-2 key (removed or not, as the
            // store admitted it) declared the phrase, never the key itself
            if ds.iter().any(|d| d.kind.1 && d.signer.as_ref().is_none_or(|s| s != c && r2.contains(s))) {
                phrases.insert(c.clone());
            }
        }
        self.retired2 = retired;
        let passkeys_left = r2.iter().any(|c| !gone.contains(c) && !phrases.contains(c));
        if !passkeys_left {
            // the phrase stays until a passkey exists
            gone.retain(|c| !phrases.contains(c));
        }
        let left: BTreeSet<Id> = r2.difference(&gone).cloned().collect();
        // never remove the last rank-2 credential
        self.r2 = if left.is_empty() { r2.clone() } else { left };
        // rank-2 freezes and removals never lapse
        self.r2_ever = r2;

        let mut r1: BTreeSet<Id> = BTreeSet::new();
        for o in &self.objs {
            if let Object::Genesis { cred: c, rank: 1, .. } = o {
                r1.insert(c.clone());
            }
        }
        let mut grew = true;
        while grew {
            grew = false;
            for o in &self.objs {
                if let Object::CredAdd { cred: c, rank: 1, signer, .. } = o {
                    let Some(s) = cred(signer) else { continue };
                    if !r1.contains(c) && !self.r2.contains(c) && s != c && (self.r2.contains(s) || r1.contains(s)) {
                        r1.insert(c.clone());
                        grew = true;
                    }
                }
            }
        }
        // A removed owner-device key admits nothing (rank 2 removes rank 1).
        self.removed1 = self
            .objs
            .iter()
            .filter_map(|o| match o {
                Object::CredRm { cred: c, signer } => {
                    let s = cred(signer);
                    // stands once a rank-2 key made it, even if that key is
                    // removed later (rank-2 removals never lapse)
                    (r1.contains(c) && s != Some(c) && s.is_some_and(|s| self.r2_ever.contains(s))).then(|| c.clone())
                }
                _ => None,
            })
            .collect();
        self.r1_all = r1;
    }

    /// Whether `c` has a declaration by the highest authority: genesis or a
    /// live rank-2 key (tier 1).
    fn tier1(&self, c: &Id) -> bool {
        self.decl.get(c).into_iter().flatten().any(|d| d.signer.as_ref().is_none_or(|s| self.r2.contains(s)))
    }

    /// The (kind, holder) `c`'s deciding declarations give it: tier 1 if it
    /// has any, else its own. `None` when none decide or they disagree.
    /// Other keys' declarations never decide; they only admit `c`, and only
    /// where they agree with this.
    fn decided(&self, c: &Id) -> Option<Declared> {
        let ds: &[Decl] = self.decl.get(c).map_or(&[], |v| v.as_slice());
        let pick: Vec<&Decl> = if self.tier1(c) {
            ds.iter().filter(|d| d.signer.as_ref().is_none_or(|s| self.r2.contains(s))).collect()
        } else {
            ds.iter().filter(|d| d.kind.0 == 1 && d.signer.as_ref() == Some(c)).collect()
        };
        let first = pick.first()?;
        pick.iter().all(|d| d.kind == first.kind && d.holder == first.holder).then(|| (first.kind, first.holder.clone()))
    }

    /// A declaration by another key in `live` (or by rank 2) admits `c` with
    /// exactly the (kind, holder) `kh`.
    fn admits(&self, c: &Id, kh: &Declared, live: &BTreeSet<Id>) -> bool {
        self.decl.get(c).into_iter().flatten().any(|d| {
            d.kind.0 == 1
                && (d.kind, &d.holder) == (kh.0, &kh.1)
                && d.signer.as_ref().is_some_and(|s| s != c && (live.contains(s) || self.r2.contains(s)))
        })
    }

    /// The live rank-1 keys against `cut`: a least fixpoint (monotone, one
    /// pass per key added). A key is live when its deciding declarations
    /// agree and name it a device key on a device not cut, and it is decided
    /// at tier 1 or admitted by a live key whose declaration agrees.
    fn live_set(&self, cut: &BTreeSet<Id>) -> BTreeSet<Id> {
        let mut live = BTreeSet::new();
        let mut grew = true;
        while grew {
            grew = false;
            for c in &self.r1_all {
                if live.contains(c) || self.removed1.contains(c) {
                    continue;
                }
                let Some(kh) = self.decided(c) else { continue };
                let Some(h) = &kh.1 else { continue };
                if kh.0.0 != 1 || cut.contains(h) {
                    continue;
                }
                if self.tier1(c) || self.admits(c, &kh, &live) {
                    live.insert(c.clone());
                    grew = true;
                }
            }
        }
        live
    }

    /// Where `c`, a rank-1 key, is held as its deciding declarations say.
    fn held_on(&self, c: &Id) -> Option<Id> {
        if !self.r1_all.contains(c) {
            return None;
        }
        self.decided(c).and_then(|(_, h)| h)
    }

    /// The holders named by live deciding declarations: decided at tier 1,
    /// or admitted by a live key (a key's own device being cut does not
    /// unmake it an owner device).
    fn find_owner_devices(&self) -> BTreeSet<Id> {
        let mut out = BTreeSet::new();
        for c in &self.r1_all {
            if let Some(kh @ ((1, _), Some(_))) = self.decided(c) {
                if self.tier1(c) || self.admits(c, &kh, &self.live) {
                    out.insert(kh.1.expect("matched Some"));
                }
            }
        }
        out
    }

    /// Devices holding a live owner key: closed to shell and explicit-only by
    /// default.
    pub fn owner_devices(&self) -> &BTreeSet<Id> {
        &self.owner_devices
    }

    /// Whether credential `c` counts for anything beyond freezes and
    /// removals, and the kind (rank, phrase) and holder its deciding
    /// declarations give it (`None`: none decide, or they disagree).
    /// How `c`'s declarations stand, for display: agreed, disagreeing, or
    /// admitted by a live key but not yet declared by itself.
    pub fn declaration_state(&self, c: &Id) -> DeclState {
        if self.retired2.contains(c) {
            return DeclState::Disagree;
        }
        if !self.r1_all.contains(c) || self.tier1(c) {
            return if self.r1_all.contains(c) && self.decided(c).is_none() { DeclState::Disagree } else { DeclState::Agreed };
        }
        let ds: &[Decl] = self.decl.get(c).map_or(&[], |v| v.as_slice());
        let admitted = ds.iter().any(|d| {
            d.kind.0 == 1 && d.signer.as_ref().is_some_and(|s| s != c && (self.live.contains(s) || self.r2.contains(s)))
        });
        let own = ds.iter().any(|d| d.signer.as_ref() == Some(c));
        match self.decided(c) {
            _ if !admitted => DeclState::Agreed,
            None if !own => DeclState::NeedsOwn,
            None => DeclState::Disagree,
            Some(kh) if !self.admits(c, &kh, &self.live) => DeclState::Disagree,
            Some(_) => DeclState::Agreed,
        }
    }

    pub fn credential(&self, c: &Id) -> (bool, Option<Declared>) {
        let declared = if self.r2_ever.contains(c) {
            let ds: Vec<&Decl> = self
                .decl
                .get(c)
                .into_iter()
                .flatten()
                .filter(|d| d.signer.as_ref().is_none_or(|s| s != c && self.r2.contains(s)))
                .collect();
            ds.first()
                .filter(|f| ds.iter().all(|d| d.kind == f.kind && d.holder == f.holder))
                .map(|f| (f.kind, f.holder.clone()))
        } else if self.r1_all.contains(c) {
            self.decided(c)
        } else {
            None
        };
        (self.cred_ok(&Signer::Credential(c.clone())), declared)
    }

    fn rank(&self, s: &Signer) -> u8 {
        match cred(s) {
            Some(c) if self.r2.contains(c) => 2,
            Some(c) if self.r1_all.contains(c) => 1,
            _ => 0,
        }
    }

    // --- freezes and removals: rank 2 first, monotone, no timestamps ---

    fn cuts(&mut self) {
        let in_r2ever = |s: &Signer| cred(s).is_some_and(|c| self.r2_ever.contains(c));
        let mut rem2 = BTreeSet::new();
        let mut f2 = BTreeSet::new();
        for o in &self.objs {
            match o {
                Object::Remove { device, signer } if in_r2ever(signer) => {
                    rem2.insert(device.clone());
                }
                Object::Freeze(f) if in_r2ever(&f.signer) => {
                    f2.insert(f.device.clone());
                }
                _ => {}
            }
        }
        let cut2: BTreeSet<Id> = f2.union(&rem2).cloned().collect();
        let s1a: BTreeSet<Id> = self.live_set(&cut2);
        // Only rank 2 removes credentials. A rank-2 removal already keeps the
        // key out of the live set (`removed1`), so for a real removal this is
        // empty; it stays as the rule's statement.
        let gone1: BTreeSet<Id> = self
            .objs
            .iter()
            .filter_map(|o| match o {
                Object::CredRm { cred: c, signer } => {
                    let s = cred(signer);
                    (s1a.contains(c) && s != Some(c) && s.is_some_and(|s| self.r2_ever.contains(s))).then(|| c.clone())
                }
                _ => None,
            })
            .collect();
        let s1: BTreeSet<Id> = s1a.difference(&gone1).cloned().collect();
        let in_s1 = |s: &Signer| cred(s).is_some_and(|c| s1.contains(c));
        let unfrozen = |f: &Freeze| {
            self.objs.iter().any(|o| match o {
                Object::Unfreeze { freeze, signer } => {
                    freeze == f
                        && cred(signer).and_then(|c| self.held_on(c)).as_ref() != Some(&f.device)
                        && (cred(signer).is_some_and(|c| self.r2.contains(c)) || in_s1(signer))
                }
                _ => false,
            })
        };
        let mut f1 = BTreeSet::new();
        let mut rem1 = BTreeSet::new();
        for o in &self.objs {
            match o {
                Object::Freeze(f) if in_s1(&f.signer) && !unfrozen(f) => {
                    f1.insert(f.device.clone());
                }
                Object::Remove { device, signer } if in_s1(signer) => {
                    rem1.insert(device.clone());
                }
                _ => {}
            }
        }
        self.frozen = f2.union(&f1).cloned().collect();
        self.removed = rem2.union(&rem1).cloned().collect();
        self.cut = self.frozen.union(&self.removed).cloned().collect();
        self.live = self.live_set(&self.cut);
        self.f2 = f2;
        self.rem2 = rem2;
        self.s1 = s1;
    }

    /// Does owner proof by this signer count for anything beyond freezes and
    /// removals?
    pub fn cred_ok(&self, s: &Signer) -> bool {
        let Some(c) = cred(s) else { return false };
        if self.r2.contains(c) {
            return true;
        }
        self.s1.contains(c) && self.live.contains(c)
    }

    pub fn device_ok(&self, d: &str) -> bool {
        !self.cut.contains(d)
    }

    pub fn is_frozen(&self, d: &str) -> bool {
        self.frozen.contains(d)
    }

    /// Cut by a rank-2 freeze or removal.
    pub fn is_cut_at_rank2(&self, d: &str) -> bool {
        self.f2.contains(d) || self.rem2.contains(d)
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

    /// When `d`'s enrolment with owner proof (not by key) ends; 0 if it has
    /// none or is cut.
    pub fn owner_enrolled_until(&self, d: &str) -> Time {
        if !self.device_ok(d) {
            return 0;
        }
        self.enrolments(d).into_iter().max().map_or(0, |e| e.min(self.mesh_until))
    }

    /// Enrolled with owner proof (not by key), live, not cut.
    pub fn owner_enrolled(&self, d: &str) -> bool {
        self.owner_enrolled_until(d) > self.now
    }

    /// The admissions of one auth-key record: each device with a valid,
    /// recorded redemption, its first redemption time, and whether the key's
    /// use count admits it. Use counts are settled by recorder time: a device
    /// is admitted when fewer than `uses` devices redeemed strictly earlier
    /// (ties both in). The last field is when the admission's recorders stop
    /// standing behind it: the earliest end of an owner enrolment among the
    /// device's counted redemptions. `None` when the record's signer is not a
    /// live credential.
    fn key_admissions<'b>(&'b self, key: &'b Object) -> Option<Vec<(&'b Id, Time, bool, Time)>> {
        let Object::AuthKey { key_id, uses, expires, public, signer, .. } = key else { return None };
        if !self.cred_ok(signer) {
            return None;
        }
        let revoked_at = self.key_revoked_at(key_id);
        let mut firsts: BTreeMap<&Id, (Time, Time)> = BTreeMap::new();
        for r in &self.objs {
            let Object::Redeem { key_id: rkid, device, at, signed_by, recorder, .. } = r else { continue };
            if rkid != key_id || signed_by.as_ref() != Some(public) || !self.owner_enrolled(recorder) {
                continue;
            }
            if *at >= *expires || *at >= revoked_at {
                continue;
            }
            let rec_end = self.owner_enrolled_until(recorder);
            let e = firsts.entry(device).or_insert((*at, rec_end));
            *e = (e.0.min(*at), e.1.min(rec_end));
        }
        Some(
            firsts
                .iter()
                .map(|(dev, (mine, rec_end))| {
                    let admitted = match uses {
                        Some(uses) => firsts.values().filter(|(t, _)| t < mine).count() < *uses as usize,
                        None => true,
                    };
                    (*dev, *mine, admitted, *rec_end)
                })
                .collect(),
        )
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
        for k in &self.objs {
            if !matches!(k, Object::AuthKey { key_id: kid, .. } if kid == key_id) {
                continue;
            }
            let Some(adm) = self.key_admissions(k) else { continue };
            let v = out.get_or_insert_with(Vec::new);
            for (d, t, ok, _) in adm {
                match v.iter_mut().find(|(x, _, _)| x == d) {
                    Some(e) => e.2 |= ok,
                    None => v.push((d.clone(), t, ok)),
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

    /// (until, groups) for a device admitted by an auth key.
    pub fn key_join(&self, d: &str) -> Option<(Time, BTreeSet<Id>)> {
        let mut best = None;
        for k in &self.objs {
            let Object::AuthKey { groups, ephemeral, .. } = k else { continue };
            let Some(adm) = self.key_admissions(k) else { continue };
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
                // ends on `tunlion down`, or after 30 minutes unheard by any
                // owner-enrolled member, which signs the departure
                if let Some(left) = self
                    .objs
                    .iter()
                    .filter_map(|x| match x {
                        Object::Left { device, at, signer } if device == d && *at >= mine && self.owner_enrolled(signer) => Some(*at),
                        _ => None,
                    })
                    .min()
                {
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

    pub fn member_until(&self, d: &str) -> Time {
        if !self.device_ok(d) {
            return 0;
        }
        let mut e = self.enrolments(d);
        if let Some((until, _)) = self.key_join(d) {
            e.push(until);
        }
        match e.into_iter().max() {
            Some(m) => m.min(self.mesh_until),
            None => 0,
        }
    }

    /// "Everyone": the devices enrolled with owner proof.
    pub fn everyone(&self, d: &str) -> bool {
        self.owner_enrolled(d)
    }

    pub fn groups(&self, d: &str) -> BTreeSet<Id> {
        let mut g: BTreeSet<Id> = self
            .objs
            .iter()
            .filter_map(|o| match o {
                Object::Tag { device, group, signer }
                    if device == d && self.cred_ok(signer) && self.world.device_groups.contains(group) =>
                {
                    Some(group.clone())
                }
                _ => None,
            })
            .collect();
        if let Some((_, groups)) = self.key_join(d) {
            if self.member_until(d) > self.now {
                g.extend(groups);
            }
        }
        g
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

    fn from_matches(&self, frm: &Grantee, s: &str) -> bool {
        match frm {
            Grantee::Device(d) => d == s,
            Grantee::Group(g) => self.groups(s).contains(g),
            Grantee::All => self.everyone(s),
            Grantee::Mesh(m) if *m == self.world.own_mesh => self.everyone(s),
            Grantee::Mesh(m) => self.link_member(s).any(|x| x == m),
        }
    }

    /// How long `s` keeps matching the grantee `frm`: Everyone lasts while
    /// `s`'s enrolment with owner proof does, a group joined by an auth key
    /// while that admission does; a device, a tag and a linked mesh do not end.
    fn grantee_until(&self, frm: &Grantee, s: &str) -> Time {
        match frm {
            Grantee::All => self.owner_enrolled_until(s),
            Grantee::Mesh(m) if *m == self.world.own_mesh => self.owner_enrolled_until(s),
            Grantee::Group(g) => {
                let tagged = self.objs.iter().any(|o| {
                    matches!(o, Object::Tag { device, group, signer }
                        if device == s && group == g && self.cred_ok(signer) && self.world.device_groups.contains(group))
                });
                if tagged { FOREVER } else { self.member_until(s) }
            }
            _ => FOREVER,
        }
    }

    fn to_matches(&self, tgt: &Target, t: &str, svc: Option<&str>) -> bool {
        match svc {
            None => match tgt {
                Target::Device(d) => d == t,
                Target::All => true,
                Target::Group(g) => self.groups(t).contains(g),
                _ => false,
            },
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

    fn verb_matches(&self, gverb: &GrantVerb, ask: &Ask, t: &str) -> bool {
        match (gverb, ask) {
            (GrantVerb::Use(g), Ask::Use(v)) => g == v,
            (GrantVerb::Connect, Ask::Connect(_)) => true,
            (GrantVerb::Route(p), Ask::Route(a)) => !self.unroutable(t, *a) && p.contains(*a),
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
        let intro = g.intro.as_ref();
        let base = match self.shares_mesh(t, s) {
            Some(Inside::Own) => self.member_until(s),
            Some(Inside::Linked) => FOREVER,
            None => self.link_until(s).max(self.pair_until(intro, t, s)),
        };
        let mut end = g.until.min(base);
        if intro.is_some() {
            // it ends with the introduction it was made under
            end = end.min(self.pair_until(intro, t, s));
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
            _ => ((false, Reason::Expose), Ask::Connect(Service::Loopback(port))),
        }
    }

    /// The ask a decision rests on: a loopback connect rests on the published
    /// service's grant or on shell; every other ask on itself.
    fn basis(&self, t: &str, s: &str, ask: &Ask) -> Ask {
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
        self.objs.iter().filter_map(move |o| match o {
            Object::Grant(g)
                if self.intro_held(g)
                    && self.verb_matches(&g.verb, ask, t)
                    && self.from_matches(&g.from, s)
                    && self.to_matches(&g.target, t, svc)
                    && self.signer_may(&g.signer, t) =>
            {
                Some(g)
            }
            _ => None,
        })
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

    fn exception(&self, t: &str, s: &str, verb: Verb) -> bool {
        if self.local(t).local_only {
            return false;
        }
        self.objs.iter().any(|o| {
            matches!(o, Object::Exception { device, subject, verb: v, until, signer }
                if device == t && subject == s && *v == verb && *until > self.now
                    && self.cred_ok(signer) && self.rank(signer) == 2)
        })
    }

    fn never(&self, t: &str, verb: Verb) -> bool {
        self.local(t).never.contains(&verb)
            || self.objs.iter().any(|o| {
                matches!(o, Object::Never { device, verb: v, signer } if device == t && *v == verb && self.cred_ok(signer))
            })
    }

    fn heard_recently(&self, t: &str) -> bool {
        if !self.in_mesh(t) {
            return true; // one-shot or mesh-less devices are exempt
        }
        self.now - self.local(t).last_heard <= self.world.window
    }

    pub fn explicit_only(&self, t: &str) -> bool {
        self.local(t).explicit_only.unwrap_or_else(|| self.owner_devices.contains(t))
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

    /// May `s` do `ask` on `t`?
    pub fn decide(&self, t: &str, s: &str, ask: &Ask) -> (bool, Reason) {
        if !self.device_ok(t) || !self.device_ok(s) {
            return (false, Reason::Freeze);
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
                if inside.is_some() && self.exception(t, s, *verb) {
                    return (true, Reason::Exception);
                }
                if self.never(t, *verb) {
                    return (false, Reason::Never);
                }
                if *verb == Verb::Shell && self.owner_devices.contains(t) && !self.local(t).admin_shell_open {
                    return (false, Reason::OwnerShell);
                }
                self.by_grant(t, s, ask)
            }
        }
    }

    /// When the allow [`decide`] gives for `ask` ends. For an allow by grant:
    /// the latest end among the live, unrevoked grants that allow it, with
    /// their cascade applied. For an allow by exception: the latest live
    /// exception's end. Either way no later than `t` and `s` stay members of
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
                self.objs
                    .iter()
                    .filter_map(|o| match o {
                        Object::Exception { device, subject, verb: v, until, signer }
                            if device == t
                                && subject == s
                                && v == verb
                                && *until > self.now
                                && self.cred_ok(signer)
                                && self.rank(signer) == 2 =>
                        {
                            Some(*until)
                        }
                        _ => None,
                    })
                    .max()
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
        if self.decide(t, s, ask) != (false, Reason::NoGrant) {
            return None;
        }
        let ask = &self.basis(t, s, ask);
        self.matching(t, s, ask)
            .filter(|g| !self.is_revoked(g) && g.until <= self.now)
            .map(|g| g.until)
            .max()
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

    /// May `s` route the whole of `prefix` through `t`? Asked by `s` before it
    /// installs a route `t` advertised: a live, unrevoked route grant on `t`
    /// from `s` must contain the prefix, and the two must share a mesh
    /// (outsiders route nothing). `prefix.addr` must be its network address.
    /// Which destinations a packet may reach is still the filter's per-packet
    /// question on `t`.
    pub fn route_prefix_allowed(&self, t: &str, s: &str, prefix: Prefix) -> bool {
        if !self.device_ok(t) || !self.device_ok(s) || self.shares_mesh(t, s).is_none() {
            return false;
        }
        self.objs.iter().any(|o| match o {
            Object::Grant(g) => {
                matches!(&g.verb, GrantVerb::Route(p) if p.len <= prefix.len && p.contains(prefix.addr))
                    && self.from_matches(&g.from, s)
                    && self.to_matches(&g.target, t, None)
                    && self.signer_may(&g.signer, t)
                    && self.intro_held(g)
                    && !self.is_revoked(g)
                    && self.grant_end(g, t, s) > self.now
            }
            _ => false,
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
