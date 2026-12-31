//! The signed objects the engine decides from (design section 14), the local
//! settings of a device, and the facts about the world the engine is asked
//! about.
//!
//! Every object here has ALREADY been verified by the caller: its signature
//! checked against the key it names, a batch's digest against the bytes its
//! confirmation screen signed. The engine never sees an unverified object, so
//! signatures appear only as the identity of the signer.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use crate::net::Prefix;

/// A device or credential name. Opaque to the engine.
pub type Id = String;

/// Time in the caller's unit. The engine only compares and subtracts it.
pub type Time = i64;

/// "Until revoked".
pub const FOREVER: Time = Time::MAX;

/// Who signed an object: a device with its own device key, or a credential
/// (passkey, the recovery phrase, an owner-device key).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Signer {
    Device(Id),
    Credential(Id),
}

impl Signer {
    pub fn device(d: &str) -> Signer {
        Signer::Device(d.to_string())
    }
    pub fn credential(c: &str) -> Signer {
        Signer::Credential(c.to_string())
    }
}

/// A device-layer verb that a never switch or an exception can name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Verb {
    Files,
    Folders,
    Shell,
}

/// What a grant allows. A route grant carries its prefix.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum GrantVerb {
    Use(Verb),
    Connect,
    Route(Prefix),
}

/// Who a grant is from.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Grantee {
    Device(Id),
    Group(Id),
    /// Every live member of the mesh: devices enrolled with owner proof and
    /// devices joined with a join key.
    All,
    /// A mesh by id: our own (its owner-enrolled devices, like "Everyone" for
    /// the LAN rule) or a linked one.
    Mesh(Id),
    /// `@default`: live members in no named group.
    Default,
    /// A name pattern over group and device names (`web-*`).
    Pattern(String),
}

/// What a grant is on.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Target {
    Device(Id),
    All,
    Group(Id),
    Service(Id, Id),
    ServiceGroup(Id),
    /// `@default`: live members in no named group.
    Default,
    /// A name pattern over group and device names (`web-*`).
    Pattern(String),
}

/// The local accounts a shell grant covers (the owner's say on which account a
/// grantee may log in as). Mirrors the signed object's.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Accounts {
    Named(Vec<String>),
    /// Any lent account but root.
    Any,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Grant {
    pub from: Grantee,
    pub verb: GrantVerb,
    pub target: Target,
    pub until: Time,
    /// The introduction this grant was made under. A grant belongs to it: it
    /// ends with it, and a later introduction of the same subject never
    /// revives it. An outsider's grant that names none rests on nothing.
    pub intro: Option<Pair>,
    /// A shell grant's accounts; `None` = the device's default account only.
    pub accounts: Option<Accounts>,
    pub signer: Signer,
}

/// An introduction, device layer: `target` paired `subject`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Pair {
    pub target: Id,
    pub subject: Id,
    pub until: Time,
    pub introduced_by: Option<Id>,
    pub signer: Signer,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Freeze {
    pub device: Id,
    pub signer: Signer,
}

/// An allowance: opens `verb` on `device` to `subject`, made with owner proof
/// of rank 2 or more. `until` is `FOREVER` for a standing one.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Allowance {
    pub device: Id,
    pub subject: Id,
    pub verb: Verb,
    pub until: Time,
    pub signer: Signer,
}

/// What a revoke names.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Revoked {
    Grant(Grant),
    Allowance(Allowance),
    /// A never (an [`Object::Never`]): revoked only with owner proof.
    Never(Box<Object>),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Object {
    /// The first credential of an identity (the recovery phrase); signed by
    /// nobody. `rank` is the declared kind's: 3 for the phrase, 2 for a
    /// passkey (Touch ID, a Secure Enclave key), 1 for an owner-device key
    /// held in a file (the primary-device key among them, as requests.rs
    /// has it). `held_on`: the device this declaration says holds the key.
    Genesis { cred: Id, rank: u8, held_on: Option<Id> },
    /// A declaration of a credential (KEYDECL): by the phrase, by the key
    /// itself, or by another key; see the engine for which decides.
    CredAdd { cred: Id, rank: u8, held_on: Option<Id>, signer: Signer },
    /// Removes `cred`. `keep`: keys `cred` added that keep counting; nothing
    /// else `cred` declared counts (see the engine for which removals count).
    CredRm { cred: Id, keep: BTreeSet<Id>, signer: Signer },
    Mesh { until: Time, signer: Signer },
    Enrol { device: Id, until: Time, signer: Signer },
    /// Makes `key` a client of the mesh (a CONNECT-IP client), not a device: it is a subject for
    /// connect and route asks that name it and nothing else (see `Engine::client_until`).
    ClientEnrol { key: Id, until: Time, signer: Signer },
    Remove { device: Id, signer: Signer },
    Freeze(Freeze),
    /// Names the freeze it undoes.
    Unfreeze { freeze: Freeze, signer: Signer },
    /// `device` put in `group` by the record with this `nonce`
    /// ([`crate::selector`] decides).
    Tag { device: Id, group: Id, nonce: Id, signer: Signer },
    /// Ends `device`'s membership of `group` that the tag with nonce `of`
    /// gave, or (`None`) that its join key gave.
    Untag { device: Id, group: Id, of: Option<Id>, signer: Signer },
    SvcTag { device: Id, service: Id, group: Id, signer: Signer },
    /// A link to another mesh, made with owner proof.
    Link { mesh: Id, until: Time, signer: Signer },
    /// `device` is a member of the linked mesh `mesh` (verified against that
    /// mesh's owner).
    LinkMember { device: Id, mesh: Id },
    /// Our `device` is itself enrolled in the linked mesh `mesh`.
    LinkEnrol { device: Id, mesh: Id },
    Pair(Pair),
    Publish { device: Id, service: Id, port: u16, signer: Signer },
    Grant(Grant),
    /// Names the grant or the allowance it revokes.
    Revoke { of: Revoked, signer: Signer },
    /// `who` never `verb` `on`: wins over every grant.
    Never { who: Grantee, verb: Verb, on: Target, signer: Signer },
    Exception(Allowance),
    AuthKey {
        key_id: Id,
        groups: Vec<Id>,
        uses: Option<u32>,
        expires: Time,
        ephemeral: bool,
        /// The public key derived from the key's secret.
        public: Id,
        signer: Signer,
    },
    /// A key that admits ONE device as an owner device under `name`: the owner
    /// chose that, and the name, when it signed the key. Membership is derived
    /// from this object and a redemption proof, with no owner online.
    OwnedKey { key_id: Id, name: Id, expires: Time, public: Id, signer: Signer },
    /// A redemption. `signed_by` is the public key the joiner's signature
    /// verified against, `None` when it verified against nothing.
    Redeem { key_id: Id, device: Id, nonce: u64, at: Time, signed_by: Option<Id>, recorder: Id },
    KeyRevoke { key_id: Id, at: Time, signer: Signer },
    /// An ephemeral device's departure, signed by the member that saw it go.
    /// It counts only for a device that has not heard `device` since `at`
    /// (DEPARTURE); `World::seen` is that evidence, never `Local`.
    Left { device: Id, at: Time, signer: Id },
    /// Items signed together with one confirmation; they count whole or not at
    /// all, and never carry credential changes.
    Batch { items: Vec<Object>, signer: Signer },
}

impl Object {
    /// The same object signed by `s` (a batch's items take the batch signer).
    pub fn signed_by(&self, s: &Signer) -> Object {
        let s = s.clone();
        let mut o = self.clone();
        match &mut o {
            Object::CredAdd { signer, .. }
            | Object::CredRm { signer, .. }
            | Object::Mesh { signer, .. }
            | Object::Enrol { signer, .. }
            | Object::ClientEnrol { signer, .. }
            | Object::Remove { signer, .. }
            | Object::Unfreeze { signer, .. }
            | Object::Tag { signer, .. }
            | Object::Untag { signer, .. }
            | Object::SvcTag { signer, .. }
            | Object::Link { signer, .. }
            | Object::Publish { signer, .. }
            | Object::Revoke { signer, .. }
            | Object::Never { signer, .. }
            | Object::AuthKey { signer, .. }
            | Object::OwnedKey { signer, .. }
            | Object::KeyRevoke { signer, .. }
            | Object::Batch { signer, .. } => *signer = s,
            Object::Freeze(f) => f.signer = s,
            Object::Pair(p) => p.signer = s,
            Object::Grant(g) => g.signer = s,
            Object::Exception(a) => a.signer = s,
            Object::Genesis { .. } | Object::LinkMember { .. } | Object::LinkEnrol { .. } => {}
            Object::Left { signer, .. } => {
                if let Signer::Device(d) = s {
                    *signer = d;
                }
            }
            Object::Redeem { .. } => {}
        }
        o
    }

    fn is_credential_change(&self) -> bool {
        matches!(self, Object::CredAdd { .. } | Object::CredRm { .. })
    }

    /// A batch replaced by its items, signed by the batch signer; a batch that
    /// carries a credential change counts for nothing.
    pub fn expand(objects: &[Object]) -> Vec<Object> {
        let mut out = Vec::with_capacity(objects.len());
        for o in objects {
            match o {
                Object::Batch { items, signer } => {
                    if items.iter().any(Object::is_credential_change) {
                        continue;
                    }
                    out.extend(items.iter().map(|i| i.signed_by(signer)));
                }
                _ => out.push(o.clone()),
            }
        }
        out
    }
}

/// A device's own settings. Nothing received over the network changes them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Local {
    /// When this device last heard from its mesh (fail-closed window).
    pub last_heard: Time,
    /// The device's own never switches.
    pub never: BTreeSet<Verb>,
    /// "Only what I explicitly expose". `None` takes the default: on for owner
    /// devices, off otherwise.
    pub explicit_only: Option<bool>,
    /// "Only accept decisions made on this device".
    pub local_only: bool,
    /// When this device left its mesh (`tunlion down` on a device that joined
    /// with an ephemeral auth key). Its own engine ends its key membership
    /// then, without waiting for a member's signed record of the departure.
    pub left: Option<Time>,
    /// Lockdown: this device's own setting (`tunlion set lockdown`). While on,
    /// it refuses every inbound ask but files: shell, folders, every connect
    /// and every route. Local only: no object sets or clears it.
    pub lockdown: bool,
}

/// Which ports are listening on a device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ports {
    /// Unknown here: the host's network stack answers for itself.
    Any,
    Only(BTreeSet<u16>),
}

impl Ports {
    pub fn has(&self, port: u16) -> bool {
        match self {
            Ports::Any => true,
            Ports::Only(s) => s.contains(&port),
        }
    }
}

/// A device's interface addresses (enumerated live in the product: overlay,
/// loopback, bridges, LAN, public) and the subnets they sit on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Interfaces {
    pub addrs: Vec<IpAddr>,
    pub subnets: Vec<Prefix>,
}

/// Facts the engine is asked about that are not signed objects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct World {
    /// Our own mesh's id (`Grantee::Mesh` of it covers the owner-enrolled
    /// devices, as the LAN rule does).
    pub own_mesh: Id,
    /// Groups whose members are devices (a service group never matches a device).
    pub device_groups: BTreeSet<Id>,
    /// The owner-given name of each device that has one: what a pattern
    /// matches besides group names. Signed by the owner, never a device's own
    /// claim.
    pub names: BTreeMap<Id, String>,
    /// Each group's settled name (one record nothing replaces): what a
    /// pattern matches. A group whose name is in dispute has none here.
    pub group_names: BTreeMap<Id, String>,
    /// Listening ports per device; a device not listed listens on nothing.
    pub listening: BTreeMap<Id, Ports>,
    /// Interface addresses per device, for "never routed to our own addresses".
    pub interfaces: BTreeMap<Id, Interfaces>,
    /// The overlay ranges, IPv4 and IPv6. Never routed.
    pub overlays: Vec<Prefix>,
    /// When THIS device last heard from each peer, by device ID. A departure
    /// record counts only for a member this device has not heard since
    /// (DEPARTURE); it is never the peer's own view, which `Local` holds.
    pub seen: BTreeMap<Id, Time>,
    /// The device whose view this is, when it is one device's view. No
    /// member's departure record ends its membership in its own view
    /// (NO-SELF-EVICT): only its own departure, its key's end or an owner cut
    /// does.
    pub me: Option<Id>,
    /// How long THIS device must itself have gone without hearing a device
    /// before a member's departure record about it counts here (DEPARTURE).
    pub departure_window: Time,
    /// When THIS device first held a redemption, by (key ID, device ID): use
    /// counts are settled in that order (FIRST-SIGHT). None recorded reads as
    /// latest: a missing sight never displaces a device admitted here.
    pub first_sight: BTreeMap<(Id, Id), Time>,
    /// How long a mesh device may go without hearing from its mesh before it
    /// refuses outsiders.
    pub window: Time,
}
