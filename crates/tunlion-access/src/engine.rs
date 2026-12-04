//! The decision: held objects, local settings, the world and the time in; an
//! allow or a refusal with its reason out.
//!
//! This follows `Engine` in `proofs/access_model.py` step for step, so that a
//! reader can hold the two side by side. Where the model hard-codes a fact
//! (the cast, which devices hold owner keys, the listening ports, the interface
//! addresses) this takes it from [`World`].

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use crate::net::special_prefixes;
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

/// A service a `connect` asks for: a published name, or a bare port.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Service {
    Named(Id),
    Port(u16),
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
    /// Rank-1 credential -> its adder (`None`: genesis).
    adder: BTreeMap<Id, Option<Id>>,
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
    Local { last_heard: 0, never: BTreeSet::new(), explicit_only: None, admin_shell_open: false, local_only: false };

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
            adder: BTreeMap::new(),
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
        // only rank 2 (a passkey or the phrase) signs a Mesh object, so an
        // owner-device key that outlives a temporary mesh cannot revive it
        e.mesh_until = e
            .objs
            .iter()
            .filter_map(|o| match o {
                Object::Mesh { until, signer } if e.cred_ok(signer) && e.rank(signer) == 2 => Some(*until),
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

    fn held_on(&self, c: &str) -> Option<&Id> {
        self.world.held_on.get(c)
    }

    // --- rank 2: passkeys and the phrase ---

    fn rank2(&mut self) {
        let mut r2: BTreeSet<Id> = BTreeSet::new();
        let mut phrases: BTreeSet<Id> = BTreeSet::new();
        for o in &self.objs {
            match o {
                Object::Genesis { cred, rank, phrase } => {
                    if *rank == 2 {
                        r2.insert(cred.clone());
                    }
                    if *phrase {
                        phrases.insert(cred.clone());
                    }
                }
                Object::CredAdd { cred, phrase: true, .. } => {
                    phrases.insert(cred.clone());
                }
                _ => {}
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
        let mut gone: BTreeSet<Id> = self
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
                self.adder.insert(c.clone(), None);
            }
        }
        let mut grew = true;
        while grew {
            grew = false;
            for o in &self.objs {
                if let Object::CredAdd { cred: c, rank: 1, signer, .. } = o {
                    let Some(s) = cred(signer) else { continue };
                    if !r1.contains(c) && !self.r2.contains(c) && (self.r2.contains(s) || r1.contains(s)) {
                        r1.insert(c.clone());
                        self.adder.insert(c.clone(), Some(s.clone()));
                        grew = true;
                    }
                }
            }
        }
        self.r1_all = r1;
    }

    /// Rank-1 credential `c` is live against `cut`: its device is not cut and
    /// its adder (and the adder's device) is live, back to rank 2.
    fn r1_live(&self, c: &Id, cut: &BTreeSet<Id>) -> bool {
        let mut seen: Vec<&Id> = Vec::new();
        let mut c = c;
        loop {
            if !self.r1_all.contains(c) || seen.contains(&c) {
                return false;
            }
            if self.held_on(c).is_some_and(|d| cut.contains(d)) {
                return false;
            }
            match self.adder.get(c) {
                Some(None) => return true,
                Some(Some(a)) if self.r2.contains(a) => return true,
                Some(Some(a)) => {
                    seen.push(c);
                    c = a;
                }
                None => return false,
            }
        }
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
        let s1a: BTreeSet<Id> = self.r1_all.iter().filter(|c| self.r1_live(c, &cut2)).cloned().collect();
        // only rank 2 removes credentials
        let gone1: BTreeSet<Id> = self
            .objs
            .iter()
            .filter_map(|o| match o {
                Object::CredRm { cred: c, signer } => {
                    let s = cred(signer);
                    (s1a.contains(c) && s != Some(c) && s.is_some_and(|s| self.r2.contains(s))).then(|| c.clone())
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
                        && cred(signer).and_then(|c| self.held_on(c)) != Some(&f.device)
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
        self.s1.contains(c) && self.r1_live(c, &self.cut)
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

    /// Owner-proof objects (enrolments, tags, links, grants) end with the mesh.
    pub fn mesh_live(&self) -> bool {
        self.mesh_until > self.now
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

    /// Enrolled with owner proof (not by key), live, not cut.
    pub fn owner_enrolled(&self, d: &str) -> bool {
        if !self.device_ok(d) {
            return false;
        }
        match self.enrolments(d).into_iter().max() {
            Some(e) => e.min(self.mesh_until) > self.now,
            None => false,
        }
    }

    /// The admissions of one auth-key record: each device with a valid,
    /// recorded redemption, its first redemption time, and whether the key's
    /// use count admits it. Use counts are settled by recorder time: a device
    /// is admitted when fewer than `uses` devices redeemed strictly earlier
    /// (ties both in). `None` when the record's signer is not a live credential.
    fn key_admissions<'b>(&'b self, key: &'b Object) -> Option<Vec<(&'b Id, Time, bool)>> {
        let Object::AuthKey { key_id, uses, expires, public, signer, .. } = key else { return None };
        if !self.cred_ok(signer) {
            return None;
        }
        let revoked_at = self.key_revoked_at(key_id);
        let mut firsts: BTreeMap<&Id, Time> = BTreeMap::new();
        for r in &self.objs {
            let Object::Redeem { key_id: rkid, device, at, signed_by, recorder, .. } = r else { continue };
            if rkid != key_id || signed_by.as_ref() != Some(public) || !self.owner_enrolled(recorder) {
                continue;
            }
            if *at >= *expires || *at >= revoked_at {
                continue;
            }
            let e = firsts.entry(device).or_insert(*at);
            *e = (*e).min(*at);
        }
        Some(
            firsts
                .iter()
                .map(|(dev, mine)| {
                    let admitted = match uses {
                        Some(uses) => firsts.values().filter(|t| *t < mine).count() < *uses as usize,
                        None => true,
                    };
                    (*dev, *mine, admitted)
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
            for (d, t, ok) in adm {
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
            let Some(&(_, mine, admitted)) = adm.iter().find(|(dev, _, _)| dev.as_str() == d) else { continue };
            if !admitted {
                continue;
            }
            let mut until = FOREVER;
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
                    until = left;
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
        let live = self.mesh_live();
        let mut g: BTreeSet<Id> = self
            .objs
            .iter()
            .filter_map(|o| match o {
                Object::Tag { device, group, signer }
                    if live && device == d && self.cred_ok(signer) && self.world.device_groups.contains(group) =>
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

    /// When our link to mesh `m` ends: its live owner-proof `Link`, capped at
    /// our own mesh (a link is owner proof, so it ends with the mesh).
    fn link_until(&self, m: &str) -> Time {
        self.objs
            .iter()
            .filter_map(|o| match o {
                Object::Link { mesh, until, signer } if mesh == m && self.cred_ok(signer) => Some(*until),
                _ => None,
            })
            .max()
            .map_or(0, |l| l.min(self.mesh_until))
    }

    /// The live linked meshes that `s` is a member of.
    fn live_links<'b>(&'b self, s: &'b str) -> impl Iterator<Item = &'b Id> + 'b {
        self.link_member(s).filter(move |m| self.link_until(m) > self.now)
    }

    /// When the linked mesh `t` and `s` share ends (0: they share none).
    fn shared_link_until(&self, t: &str, s: &str) -> Time {
        self.live_links(s)
            .filter(|m| {
                self.objs.iter().any(|o| matches!(o, Object::LinkEnrol { device, mesh } if device == t && mesh == *m))
            })
            .map(|m| self.link_until(m))
            .max()
            .unwrap_or(0)
    }

    fn shares_mesh(&self, t: &str, s: &str) -> Option<Inside> {
        if self.in_mesh(t) && self.in_mesh(s) {
            return Some(Inside::Own);
        }
        (self.shared_link_until(t, s) > self.now).then_some(Inside::Linked)
    }

    fn intro_until(&self, t: &str, s: &str) -> Time {
        let mut best = 0;
        for o in &self.objs {
            let Object::Pair { target, subject, until, signer, .. } = o else { continue };
            let Signer::Device(sd) = signer else { continue };
            if subject != s || !self.device_ok(sd) {
                continue;
            }
            if target == t && sd == t {
                best = best.max(*until);
            }
        }
        for m in self.link_member(s) {
            best = best.max(self.link_until(m));
        }
        best
    }

    // --- grants ---

    fn from_matches(&self, frm: &Grantee, s: &str) -> bool {
        match frm {
            Grantee::Device(d) => d == s,
            Grantee::Group(g) => self.groups(s).contains(g),
            Grantee::All => self.everyone(s),
            Grantee::Mesh(m) if *m == self.world.own_mesh => self.everyone(s),
            Grantee::Mesh(m) => self.live_links(s).any(|x| x == m),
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
                Target::ServiceGroup(g) => self.mesh_live() && self.objs.iter().any(|o| {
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
        // owner proof decides only for a device of its mesh: a device in no
        // mesh (a borrowed box, a one-shot guest) holds no owner key to verify
        self.cred_ok(sg) && self.in_mesh(t) && !self.local(t).local_only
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

    fn grant_end(&self, g: &Grant, t: &str, s: &str) -> Time {
        let base = match self.shares_mesh(t, s) {
            Some(Inside::Own) => self.member_until(s),
            Some(Inside::Linked) => self.shared_link_until(t, s),
            None => self.intro_until(t, s),
        };
        let mut end = g.until.min(base);
        if !matches!(&g.signer, Signer::Device(d) if d == t) {
            end = end.min(self.mesh_until);
        }
        end
    }

    fn matching<'b>(&'b self, t: &'b str, s: &'b str, ask: &'b Ask) -> impl Iterator<Item = &'b Grant> + 'b {
        let svc = match ask {
            Ask::Connect(Service::Named(n)) => Some(n.as_str()),
            _ => None,
        };
        self.objs.iter().filter_map(move |o| match o {
            Object::Grant(g)
                if self.verb_matches(&g.verb, ask, t)
                    && self.from_matches(&g.from, s)
                    && self.to_matches(&g.target, t, svc)
                    && self.signer_may(&g.signer, t) =>
            {
                Some(g)
            }
            _ => None,
        })
    }

    fn is_revoked(&self, g: &Grant) -> bool {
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
        self.local(t).explicit_only.unwrap_or_else(|| self.world.owner_devices.contains(t))
    }

    /// The latest publish of `service` by `t` itself: the greatest `at`; on
    /// a tie the earliest end, then the least name, so the answer never
    /// depends on the order objects arrived.
    fn last_publish(&self, t: &str, svc: &str) -> Option<(&Id, u16, Time)> {
        self.objs
            .iter()
            .filter_map(|o| match o {
                Object::Publish { device, service, name, port, until, at, signer: Signer::Device(sd) }
                    if device == t && service == svc && sd == t =>
                {
                    Some((*at, *until, name, *port))
                }
                _ => None,
            })
            .min_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)).then(a.2.cmp(b.2)))
            .map(|(_, until, name, port)| (name, port, until))
    }

    /// The port of `t`'s service `svc` (its id), while its latest publish is live.
    fn published(&self, t: &str, svc: &str) -> Option<u16> {
        self.last_publish(t, svc).filter(|(_, _, until)| *until > self.now).map(|(_, port, _)| port)
    }

    /// `t`'s live services: id, name and port, by id.
    pub fn services(&self, t: &str) -> Vec<(Id, Id, u16)> {
        let ids: BTreeSet<&Id> = self
            .objs
            .iter()
            .filter_map(|o| match o {
                Object::Publish { device, service, .. } if device == t => Some(service),
                _ => None,
            })
            .collect();
        ids.into_iter()
            .filter_map(|id| {
                let (name, port, until) = self.last_publish(t, id)?;
                (until > self.now).then(|| (id.clone(), name.clone(), port))
            })
            .collect()
    }

    /// What the filter asks for a packet to `port`: every live service on
    /// that port (any of them may allow), else the bare port.
    pub fn service_on(&self, t: &str, port: u16) -> Vec<Service> {
        let svcs: Vec<Service> = self
            .services(t)
            .into_iter()
            .filter(|(_, _, p)| *p == port)
            .map(|(id, _, _)| Service::Named(id))
            .collect();
        if svcs.is_empty() {
            vec![Service::Port(port)]
        } else {
            svcs
        }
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
            Ask::Connect(svc) => {
                let port = match svc {
                    Service::Named(n) => self.published(t, n),
                    Service::Port(p) => Some(*p),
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
                if *verb == Verb::Shell && self.world.owner_devices.contains(t) && !self.local(t).admin_shell_open {
                    return (false, Reason::OwnerShell);
                }
                self.by_grant(t, s, ask)
            }
        }
    }

    /// The filter's question for a new packet to one of `t`'s own addresses:
    /// allowed when any live service on that port allows (each grant still
    /// decides only for its own service); else the first refusal.
    pub fn port_allowed(&self, t: &str, s: &str, port: u16) -> (bool, Reason) {
        let mut first = None;
        for svc in self.service_on(t, port) {
            let d = self.decide(t, s, &Ask::Connect(svc));
            if d.0 {
                return d;
            }
            first.get_or_insert(d);
        }
        first.expect("service_on is never empty")
    }

    /// What a pair of `t`'s for `s` can carry: every live, unrevoked grant
    /// this engine would match for `s` on `t` (its from, target and signer,
    /// for any verb and any live service of `t`), whoever signed it. Some may
    /// already apply through a shared mesh or an older pair; the new pair can
    /// outlive those, so a redemption screen shows them all.
    pub fn pair_grants(&self, t: &str, s: &str) -> Vec<Grant> {
        let svcs: Vec<Id> = self.services(t).into_iter().map(|(id, _, _)| id).collect();
        self.objs
            .iter()
            .filter_map(|o| match o {
                Object::Grant(g)
                    if self.from_matches(&g.from, s)
                        && self.signer_may(&g.signer, t)
                        && (self.to_matches(&g.target, t, None)
                            || svcs.iter().any(|x| self.to_matches(&g.target, t, Some(x.as_str()))))
                        && g.until > self.now
                        && !self.is_revoked(g) =>
                {
                    Some(g.clone())
                }
                _ => None,
            })
            .collect()
    }

    /// The time this engine decides at.
    pub fn now(&self) -> Time {
        self.now
    }
}
