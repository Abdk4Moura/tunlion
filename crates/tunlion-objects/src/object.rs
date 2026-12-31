//! The objects of docs/design-access.md section 14, and their bodies in CBOR.
//!
//! Field names and meanings follow `proofs/access_model.py`. Devices are named
//! by their Ed25519 device key, objects by their hash, meshes by their owner's
//! fingerprint; group and service names are text. Time is UTC seconds; an
//! absent `until` means "until revoked". The signer is not part of the body:
//! where the model names a device that is also the signer (the target of a
//! `pair`, the device of a `publish` or a history entry, the asker of a
//! request, the recorder of a redemption) the envelope's signer is that device.

use std::net::IpAddr;

use crate::cbor::Value;
use crate::{PublicKey, Refusal};

pub type DeviceKey = [u8; 32];
pub type Hash = [u8; 32];
pub type KeyId = [u8; 8];
/// A group's id: chosen at random by the record that makes the group, and
/// what every membership and rule names. The name is a label on it.
pub type GroupId = [u8; 16];

/// What an [`Object::Untag`] ends: one `Tag` (by its nonce), or the
/// membership the device's join key gives it in that group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Ends {
    Tag([u8; 16]),
    Key,
}
pub type Time = u64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CredKind {
    Passkey,
    /// The recovery phrase's key.
    Phrase,
    /// An owner-device key, held on one device.
    Device,
}

impl CredKind {
    /// The rank is the kind's (section 4): the recovery phrase is rank 3,
    /// passkeys (the primary-device key among them) rank 2, owner-device keys
    /// rank 1.
    pub fn rank(self) -> u8 {
        match self {
            CredKind::Phrase => 3,
            CredKind::Passkey => 2,
            CredKind::Device => 1,
        }
    }
    fn name(self) -> &'static str {
        match self {
            CredKind::Passkey => "passkey",
            CredKind::Phrase => "phrase",
            CredKind::Device => "device",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Credential {
    pub kind: CredKind,
    pub key: PublicKey,
    pub label: String,
    /// The device holding the key: always present for an owner-device key,
    /// optional for a passkey (the device whose secure hardware holds it, as
    /// for a primary-device key), never for the phrase. It decides liveness
    /// only (a cut of that device ends the key), never rank.
    pub held_on: Option<DeviceKey>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Verb {
    Files,
    Folders,
    Shell,
}

impl Verb {
    fn name(self) -> &'static str {
        match self {
            Verb::Files => "files",
            Verb::Folders => "folders",
            Verb::Shell => "shell",
        }
    }
    fn parse(s: &str) -> Option<Verb> {
        [Verb::Files, Verb::Folders, Verb::Shell].into_iter().find(|v| v.name() == s)
    }
}

/// A CIDR prefix with no host bits set (one prefix, one encoding).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Prefix {
    addr: IpAddr,
    len: u8,
}

impl Prefix {
    pub fn new(addr: IpAddr, len: u8) -> Option<Prefix> {
        let (bits, width) = match addr {
            IpAddr::V4(a) => (u32::from(a) as u128, 32),
            IpAddr::V6(a) => (u128::from(a), 128),
        };
        if len > width {
            return None;
        }
        // The host mask has `width - len` low bits set. A v6 /0 needs all 128,
        // which `1 << 128` cannot express: it overflows (a panic in debug, a
        // masked shift accepting host bits in release).
        let host = 1u128.checked_shl((width - len) as u32).map_or(u128::MAX, |b| b - 1);
        (bits & host == 0).then_some(Prefix { addr, len })
    }
    pub fn addr(&self) -> IpAddr {
        self.addr
    }
    pub fn len(&self) -> u8 {
        self.len
    }
    /// Whether this is a zero-length (/0) prefix.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// The SHA-256 of a run ask's script: what the card shows and the record names.
pub fn script_sha256(script: &str) -> Hash {
    use sha2::{Digest, Sha256};
    Sha256::digest(script.as_bytes()).into()
}

/// One digest of the account and the script together (an account name holds no
/// NUL, so the two cannot run into each other): equal asks, equal digests.
pub fn run_digest(account: &str, script: &str) -> Hash {
    use sha2::{Digest, Sha256};
    Sha256::new().chain_update(account.as_bytes()).chain_update([0]).chain_update(script.as_bytes()).finalize().into()
}

/// What a grant allows. A route grant carries its prefix.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum GrantVerb {
    Use(Verb),
    Connect,
    Route(Prefix),
    /// Run exactly `script` as `account`, once. Only a request and its answer
    /// carry it: it is never a standing grant.
    Run { account: String, script: String },
}

/// The longest script a run ask carries, in bytes.
pub const MAX_RUN_SCRIPT: usize = 16 * 1024;

/// May `script` be asked to run? What an approval card shows must be what
/// runs, so only printable ASCII, spaces, tabs and newlines: no control byte
/// that redraws a terminal, no invisible, reordering or look-alike character.
pub fn run_script_ok(script: &str) -> bool {
    !script.trim().is_empty()
        && script.len() <= MAX_RUN_SCRIPT
        && script.bytes().all(|b| matches!(b, b'\n' | b'\t' | 0x20..=0x7e))
}

/// Who a rule is about (a grant's `from`, a never's `who`): a selector,
/// stored as its kind and its name or pattern, never as a device list.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Grantee {
    Device(DeviceKey),
    Group(GroupId),
    /// Everyone (`@all`, `*`): every live member of the mesh (devices
    /// enrolled with owner proof and devices joined with a join key).
    All,
    /// A mesh by its owner's fingerprint.
    Mesh(Hash),
    /// `@default`: the live members in no named group. Computed when asked,
    /// never stored as members.
    Default,
    /// Every device whose name, or one of whose groups' names, matches the
    /// pattern (`web-*`), recomputed when asked.
    Pattern(String),
}

/// What a rule is on: a selector of devices, or a service.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Target {
    Device(DeviceKey),
    All,
    Group(GroupId),
    Service(DeviceKey, String),
    ServiceGroup(GroupId),
    /// `@default`, as [`Grantee::Default`].
    Default,
    /// A name pattern, as [`Grantee::Pattern`].
    Pattern(String),
}

/// Is `p` a pattern a rule may store: 1 to 64 characters of letters, digits,
/// `-`, `_`, `.` and at least one `*` (which matches any run of characters).
pub fn pattern_ok(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 64
        && p.contains('*')
        && p.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'*'))
}


/// The local accounts a shell grant lets its grantee log in as, beside the
/// device's lend set (the machine's own say; the owner's say is this). A grant
/// that names none is for the device's default account only.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Accounts {
    /// Exactly these accounts: sorted, no duplicates, never empty.
    Named(Vec<String>),
    /// Any lent account but root. Root is only ever allowed by name.
    Any,
}

/// May `s` name a local account? What a login name looks like on the machines
/// tunlion runs on, and never anything an option parser or a path could read as
/// more: no leading `-`, no `/`, no `:`, no space, no control byte.
pub fn account_name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with('-')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'$'))
}

impl Accounts {
    /// The named accounts, sorted and without repeats; `None` when there is no
    /// name or one is not a possible account name.
    pub fn named<I: IntoIterator<Item = S>, S: Into<String>>(names: I) -> Option<Accounts> {
        let mut v: Vec<String> = names.into_iter().map(Into::into).collect();
        v.sort();
        v.dedup();
        (!v.is_empty() && v.iter().all(|n| account_name_ok(n))).then_some(Accounts::Named(v))
    }
    /// Does this grant cover `account`? A wildcard never covers root.
    pub fn covers(&self, account: &str) -> bool {
        match self {
            Accounts::Named(v) => v.iter().any(|n| n == account),
            Accounts::Any => account != "root",
        }
    }
}

/// A grant's terms: the body of a `Grant`, a request's proposal, an answer's
/// shown scope.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Grant {
    pub from: Grantee,
    pub verb: GrantVerb,
    pub target: Target,
    pub until: Option<Time>,
    /// The hash of the `Pair` this grant was made under. It belongs to that
    /// introduction: it ends with it, and a later pair never revives it.
    /// A `Grant` object and an answer's scope (the grant it makes) carry it;
    /// a request's proposal never does.
    pub intro: Option<Hash>,
    /// For a shell grant: the accounts it covers (`None` = the device's
    /// default account only). Never on another verb.
    pub accounts: Option<Accounts>,
}

/// What an [`Object::OwnerAsk`] asks a receiver to sign: never display text,
/// only the thing the receiver's own code turns into a card and signs.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum AskPayload {
    /// The exact owner-proof object the asker will publish. Any kind an owner
    /// credential signs (`Owner` or `Either`); never an ask, a genesis or a
    /// device-signed kind.
    Object(Box<Object>),
    /// Turning lockdown off on `device`, for the single-use `challenge` that
    /// device issued: the receiver builds the exact lockdown-off message from
    /// these two fields itself.
    LockdownOff { challenge: [u8; 32], device: DeviceKey },
}

/// One item of a batch: an owner-proof object and the device that queued it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BatchItem {
    pub queued_by: DeviceKey,
    pub object: Object,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Object {
    /// The first credential, signed by itself; its fingerprint is the mesh ID.
    Genesis { cred: Credential },
    Mesh { window: Time, until: Option<Time> },
    /// The mesh's name for its own devices (`<device>.<name>`). Local: never
    /// published, never authority. The newest `at` holds.
    MeshName { name: String, at: Time },
    CredAdd { cred: Credential },
    /// Removes credential `key`. `keep` names keys `key` added that keep
    /// counting; nothing else `key` declared counts. On the wire `keep` is
    /// absent when empty (so a removal keeping nothing encodes as before),
    /// else distinct keys in canonical order, never `key`, at most
    /// [`MAX_KEEP`].
    CredRm { key: PublicKey, keep: Vec<PublicKey> },
    /// Makes `device` one of the owner's devices. `name` is the name the owner
    /// gave it when approving it: the one name every device shows for it, read
    /// from this signed object and never from what the device says of itself.
    /// On the wire `name` is absent when `None`.
    Enrol { device: DeviceKey, until: Option<Time>, name: Option<String> },
    /// The owner renames `device`. The newest `at` holds over the name its
    /// `Enrol` gave (ties by hash); a signer dates it past every rename of the
    /// device it holds, so a tie is only between renames neither signer had
    /// heard of.
    Rename { device: DeviceKey, name: String, at: Time },
    Remove { device: DeviceKey },
    Freeze { device: DeviceKey },
    /// Names the freeze it undoes by hash.
    Unfreeze { freeze: Hash },
    /// Makes the group `group` (a random id) and names it.
    GroupMake { group: GroupId, name: String },
    /// Renames `group`. `prev` names every record it replaces (sorted, never
    /// empty): the current name is the one record nothing replaces, and two
    /// such records are a dispute a later rename settles. No clock decides.
    GroupRename { group: GroupId, prev: Vec<Hash>, name: String },
    /// Puts `device` in `group`; `nonce` makes each such record its own, so
    /// an [`Object::Untag`] ends exactly it. A device is in a group while a
    /// `Tag` of it there stands (or its join key put it there) that no
    /// `Untag` ends: a set, no clock. A move between groups is one `Batch` of
    /// an `Untag` and a `Tag`, so no view holds it in both or neither.
    Tag { device: DeviceKey, group: GroupId, nonce: [u8; 16] },
    /// Ends `device`'s membership of `group` that `of` names.
    Untag { device: DeviceKey, group: GroupId, of: Ends },
    SvcTag { device: DeviceKey, service: String, group: GroupId },
    /// A link to another mesh, by its owner fingerprint.
    Link { mesh: Hash, petname: String, until: Option<Time> },
    /// An introduction, device layer: the signer paired `subject`.
    Pair { subject: DeviceKey, until: Option<Time>, introduced_by: Option<DeviceKey> },
    /// The signer publishes a service.
    Publish { service: String, port: u16 },
    Grant(Grant),
    /// Names the grant, or the allowance (an `Exception`), it revokes by hash.
    Revoke { grant: Hash },
    /// `who` never `verb` `on`: wins over every grant. Selectors on both
    /// sides, stored as structure.
    Never { who: Grantee, verb: Verb, on: Target },
    /// An allowance: opens `verb` on `device` to `subject` (section 10).
    /// `until: None` stands until it is revoked.
    Exception { device: DeviceKey, subject: DeviceKey, verb: Verb, until: Option<Time> },
    AuthKey {
        key_id: KeyId,
        /// The Ed25519 public key derived from the key's secret ([`crate::authkey_seed`]).
        public: [u8; 32],
        /// Sorted, no duplicates.
        groups: Vec<GroupId>,
        /// `None` is reusable.
        uses: Option<u64>,
        expires: Time,
        ephemeral: bool,
    },
    /// A key that admits ONE device as an owner device under `name`. The owner
    /// signs it when the key is made, so the choice (own devices, not a group)
    /// and the name are bound then; redeeming it needs no owner online.
    OwnedKey {
        key_id: KeyId,
        /// The Ed25519 public key derived from the key's secret.
        public: [u8; 32],
        /// The name the device is given.
        name: String,
        expires: Time,
    },
    /// A redemption, recorded (signed) by the admitting member. `proof` is the
    /// joiner's Ed25519 signature over [`crate::redeem_bytes`] with the key
    /// derived from the secret.
    Redeem { key_id: KeyId, device: DeviceKey, nonce: u64, at: Time, proof: [u8; 64] },
    KeyRevoke { key_id: KeyId, at: Time },
    /// An ephemeral device's departure, signed by the member that saw it go.
    Left { device: DeviceKey, at: Time },
    /// Items signed together by one confirmation; never credentials. Each
    /// item names the device that queued it, so the confirming screen renders
    /// exactly what is signed (section 4: "each item shows the device that
    /// queued it").
    Batch { items: Vec<BatchItem> },
    /// A proposed grant, signed by the asker.
    Request { grant: Grant, at: Time, note: Option<String> },
    /// The answer to a request: the shown scope it grants, or `None` to decline.
    Answer { request: Hash, scope: Option<Grant> },
    /// One entry of the signer's history: `prev` is the previous entry's hash
    /// (zero for `seq` 0).
    History { seq: u64, at: Time, subject: DeviceKey, verb: String, outcome: String, prev: Hash },
    /// The signer, one of the owner's devices, asks the owner's phone to sign
    /// `ask` with its owner key ("Ask my phone"). Signed by the asker's device
    /// key; it grants nothing and counts for nothing in any decision. `at` is
    /// the asker's clock when it asked; `nonce` makes every ask a new object.
    /// The receiver declines with its device key's `Answer { request: this
    /// ask's hash, scope: None }`; an approval is the signed `ask` itself.
    OwnerAsk { at: Time, nonce: [u8; 16], ask: AskPayload },
}

macro_rules! kinds {
    ($($k:ident $name:literal $class:ident),* $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum Kind { $($k),* }
        impl Kind {
            pub const ALL: &'static [Kind] = &[$(Kind::$k),*];
            pub fn name(self) -> &'static str { match self { $(Kind::$k => $name),* } }
            /// Who may sign this kind (the verify path's second step).
            pub fn signed_by(self) -> SignedBy { match self { $(Kind::$k => SignedBy::$class),* } }
            pub fn parse(s: &str) -> Option<Kind> { Kind::ALL.iter().copied().find(|k| k.name() == s) }
        }
    };
}

kinds! {
    Genesis "genesis" Itself,
    Mesh "mesh" Owner,
    MeshName "meshname" Owner,
    CredAdd "cred_add" Owner,
    CredRm "cred_rm" Owner,
    Enrol "enrol" Owner,
    Rename "rename" Owner,
    Remove "remove" Owner,
    Freeze "freeze" Owner,
    Unfreeze "unfreeze" Owner,
    GroupMake "groupmake" Owner,
    GroupRename "grouprename" Owner,
    Tag "tag" Owner,
    Untag "untag" Owner,
    SvcTag "svctag" Owner,
    Link "link" Owner,
    Pair "pair" Device,
    Publish "publish" Device,
    Grant "grant" Either,
    Revoke "revoke" Either,
    Never "never" Owner,
    Exception "exception" Owner,
    AuthKey "authkey" Owner,
    OwnedKey "ownedkey" Owner,
    Redeem "redeem" Device,
    KeyRevoke "keyrevoke" Owner,
    Left "left" Device,
    Batch "batch" Owner,
    Request "request" Device,
    Answer "answer" Either,
    History "history" Device,
    OwnerAsk "owner_ask" Device,
}

/// The signer class of a kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignedBy {
    /// Genesis: the credential it names, matching the store's owner fingerprint.
    Itself,
    /// Owner proof: a credential the store holds.
    Owner,
    /// A device key.
    Device,
    /// A device key or a credential (grant and revoke: the target or owner proof;
    /// answer: the target or a passkey on its behalf).
    Either,
}

impl Object {
    pub fn kind(&self) -> Kind {
        match self {
            Object::Genesis { .. } => Kind::Genesis,
            Object::Mesh { .. } => Kind::Mesh,
            Object::MeshName { .. } => Kind::MeshName,
            Object::CredAdd { .. } => Kind::CredAdd,
            Object::CredRm { .. } => Kind::CredRm,
            Object::Enrol { .. } => Kind::Enrol,
            Object::Rename { .. } => Kind::Rename,
            Object::Remove { .. } => Kind::Remove,
            Object::Freeze { .. } => Kind::Freeze,
            Object::Unfreeze { .. } => Kind::Unfreeze,
            Object::GroupMake { .. } => Kind::GroupMake,
            Object::GroupRename { .. } => Kind::GroupRename,
            Object::Tag { .. } => Kind::Tag,
            Object::Untag { .. } => Kind::Untag,
            Object::SvcTag { .. } => Kind::SvcTag,
            Object::Link { .. } => Kind::Link,
            Object::Pair { .. } => Kind::Pair,
            Object::Publish { .. } => Kind::Publish,
            Object::Grant(_) => Kind::Grant,
            Object::Revoke { .. } => Kind::Revoke,
            Object::Never { .. } => Kind::Never,
            Object::Exception { .. } => Kind::Exception,
            Object::AuthKey { .. } => Kind::AuthKey,
            Object::OwnedKey { .. } => Kind::OwnedKey,
            Object::Redeem { .. } => Kind::Redeem,
            Object::KeyRevoke { .. } => Kind::KeyRevoke,
            Object::Left { .. } => Kind::Left,
            Object::Batch { .. } => Kind::Batch,
            Object::Request { .. } => Kind::Request,
            Object::Answer { .. } => Kind::Answer,
            Object::History { .. } => Kind::History,
            Object::OwnerAsk { .. } => Kind::OwnerAsk,
        }
    }

    /// The body map.
    pub fn body(&self) -> Value {
        let mut m = Map::default();
        match self {
            Object::Genesis { cred } | Object::CredAdd { cred } => m.put("cred", cred_value(cred)),
            Object::Mesh { window, until } => m.put("window", uint(*window)).opt("until", until.map(uint)),
            Object::MeshName { name, at } => m.put("name", text(name)).put("at", uint(*at)),
            Object::CredRm { key, keep } => m.put("key", key.value()).opt("keep", keep_value(keep)),
            Object::Enrol { device, until, name } => {
                m.put("device", bytes(device)).opt("until", until.map(uint)).opt("name", name.as_deref().map(text))
            }
            Object::Rename { device, name, at } => m.put("device", bytes(device)).put("name", text(name)).put("at", uint(*at)),
            Object::Remove { device } | Object::Freeze { device } => m.put("device", bytes(device)),
            Object::Unfreeze { freeze } => m.put("freeze", bytes(freeze)),
            Object::GroupMake { group, name } => m.put("group", bytes(group)).put("name", text(name)),
            Object::GroupRename { group, prev, name } => m
                .put("group", bytes(group))
                .put("prev", Value::Array(prev.iter().map(|h| bytes(h)).collect()))
                .put("name", text(name)),
            Object::Tag { device, group, nonce } => {
                m.put("device", bytes(device)).put("group", bytes(group)).put("nonce", bytes(nonce))
            }
            Object::Untag { device, group, of } => m.put("device", bytes(device)).put("group", bytes(group)).put(
                "of",
                match of {
                    Ends::Tag(n) => Value::Array(vec![text("tag"), bytes(n)]),
                    Ends::Key => Value::Array(vec![text("key")]),
                },
            ),
            Object::SvcTag { device, service, group } => {
                m.put("device", bytes(device)).put("service", text(service)).put("group", bytes(group))
            }
            Object::Link { mesh, petname, until } => {
                m.put("mesh", bytes(mesh)).put("petname", text(petname)).opt("until", until.map(uint))
            }
            Object::Pair { subject, until, introduced_by } => m
                .put("subject", bytes(subject))
                .opt("until", until.map(uint))
                .opt("introduced_by", introduced_by.as_ref().map(|d| bytes(d))),
            Object::Publish { service, port } => m.put("service", text(service)).put("port", uint(*port as u64)),
            Object::Grant(g) => return grant_value(g),
            Object::Revoke { grant } => m.put("grant", bytes(grant)),
            Object::Never { who, verb, on } => {
                m.put("who", grantee_value(who)).put("verb", text(verb.name())).put("on", target_value(on))
            }
            Object::Exception { device, subject, verb, until } => m
                .put("device", bytes(device))
                .put("subject", bytes(subject))
                .put("verb", text(verb.name()))
                .opt("until", until.map(uint)),
            Object::AuthKey { key_id, public, groups, uses, expires, ephemeral } => m
                .put("key_id", bytes(key_id))
                .put("public", bytes(public))
                .put("groups", Value::Array(groups.iter().map(|g| bytes(g)).collect()))
                .opt("uses", uses.map(uint))
                .put("expires", uint(*expires))
                .put("ephemeral", Value::Bool(*ephemeral)),
            Object::OwnedKey { key_id, public, name, expires } => m
                .put("key_id", bytes(key_id))
                .put("public", bytes(public))
                .put("name", text(name))
                .put("expires", uint(*expires)),
            Object::Redeem { key_id, device, nonce, at, proof } => m
                .put("key_id", bytes(key_id))
                .put("device", bytes(device))
                .put("nonce", uint(*nonce))
                .put("at", uint(*at))
                .put("proof", bytes(proof)),
            Object::KeyRevoke { key_id, at } => m.put("key_id", bytes(key_id)).put("at", uint(*at)),
            Object::Left { device, at } => m.put("device", bytes(device)).put("at", uint(*at)),
            Object::Batch { items } => m.put(
                "items",
                Value::Array(
                    items
                        .iter()
                        .map(|i| Value::Array(vec![text(i.object.kind().name()), bytes(&i.queued_by), i.object.body()]))
                        .collect(),
                ),
            ),
            Object::Request { grant, at, note } => {
                m.put("grant", terms_value(grant)).put("at", uint(*at)).opt("note", note.as_deref().map(text))
            }
            Object::Answer { request, scope } => {
                m.put("request", bytes(request)).opt("scope", scope.as_ref().map(grant_value))
            }
            Object::History { seq, at, subject, verb, outcome, prev } => m
                .put("seq", uint(*seq))
                .put("at", uint(*at))
                .put("subject", bytes(subject))
                .put("verb", text(verb))
                .put("outcome", text(outcome))
                .put("prev", bytes(prev)),
            Object::OwnerAsk { at, nonce, ask } => {
                m.put("at", uint(*at)).put("nonce", bytes(nonce));
                match ask {
                    AskPayload::Object(o) => m.put("object", Value::Array(vec![text(o.kind().name()), o.body()])),
                    AskPayload::LockdownOff { challenge, device } => {
                        let mut l = Map::default();
                        l.put("challenge", bytes(challenge)).put("device", bytes(device));
                        m.put("lockdown_off", Value::Map(l.0))
                    }
                }
            }
        };
        Value::Map(m.0)
    }

    /// Parse a body of `kind`. Unknown and missing fields are malformed.
    pub fn from_body(kind: Kind, v: &Value) -> Result<Object, Refusal> {
        if kind == Kind::Grant {
            // A grant's body is the grant map itself.
            let g = grant_with(v, true)?;
            if matches!(g.verb, GrantVerb::Run { .. }) {
                return Err(Refusal::Malformed);
            }
            return Ok(Object::Grant(g));
        }
        let mut f = Fields::new(v)?;
        let o = match kind {
            Kind::Genesis => Object::Genesis { cred: credential(f.req("cred")?)? },
            Kind::CredAdd => Object::CredAdd { cred: credential(f.req("cred")?)? },
            Kind::Mesh => Object::Mesh { window: get_uint(f.req("window")?)?, until: f.opt("until", get_uint)? },
            Kind::MeshName => Object::MeshName { name: get_text(f.req("name")?)?, at: get_uint(f.req("at")?)? },
            Kind::CredRm => {
                let key = PublicKey::from_value(f.req("key")?)?;
                let keep = f.opt("keep", keep_list)?.unwrap_or_default();
                if keep.contains(&key) {
                    return Err(Refusal::Malformed);
                }
                Object::CredRm { key, keep }
            }
            Kind::Enrol => Object::Enrol {
                device: arr(f.req("device")?)?,
                until: f.opt("until", get_uint)?,
                name: f.opt("name", get_text)?,
            },
            Kind::Rename => Object::Rename {
                device: arr(f.req("device")?)?,
                name: get_text(f.req("name")?)?,
                at: get_uint(f.req("at")?)?,
            },
            Kind::Remove => Object::Remove { device: arr(f.req("device")?)? },
            Kind::Freeze => Object::Freeze { device: arr(f.req("device")?)? },
            Kind::Unfreeze => Object::Unfreeze { freeze: arr(f.req("freeze")?)? },
            Kind::GroupMake => Object::GroupMake { group: arr(f.req("group")?)?, name: get_text(f.req("name")?)? },
            Kind::GroupRename => Object::GroupRename {
                group: arr(f.req("group")?)?,
                prev: hashes(f.req("prev")?)?,
                name: get_text(f.req("name")?)?,
            },
            Kind::Tag => Object::Tag {
                device: arr(f.req("device")?)?,
                group: arr(f.req("group")?)?,
                nonce: arr(f.req("nonce")?)?,
            },
            Kind::Untag => Object::Untag {
                device: arr(f.req("device")?)?,
                group: arr(f.req("group")?)?,
                of: match f.req("of")? {
                    Value::Array(xs) => match xs.as_slice() {
                        [Value::Text(t), n] if t == "tag" => Ends::Tag(arr(n)?),
                        [Value::Text(t)] if t == "key" => Ends::Key,
                        _ => return Err(Refusal::Malformed),
                    },
                    _ => return Err(Refusal::Malformed),
                },
            },
            Kind::SvcTag => Object::SvcTag {
                device: arr(f.req("device")?)?,
                service: get_text(f.req("service")?)?,
                group: arr(f.req("group")?)?,
            },
            Kind::Link => Object::Link {
                mesh: arr(f.req("mesh")?)?,
                petname: get_text(f.req("petname")?)?,
                until: f.opt("until", get_uint)?,
            },
            Kind::Pair => Object::Pair {
                subject: arr(f.req("subject")?)?,
                until: f.opt("until", get_uint)?,
                introduced_by: f.opt("introduced_by", arr)?,
            },
            Kind::Publish => Object::Publish {
                service: get_text(f.req("service")?)?,
                port: u16::try_from(get_uint(f.req("port")?)?)
                    .ok()
                    .filter(|p| *p != 0)
                    .ok_or(Refusal::Malformed)?,
            },
            Kind::Grant => unreachable!("parsed above"),
            Kind::Revoke => Object::Revoke { grant: arr(f.req("grant")?)? },
            Kind::Never => {
                let o = Object::Never {
                    who: grantee_of(f.req("who")?)?,
                    verb: verb(f.req("verb")?)?,
                    on: target_of(f.req("on")?)?,
                };
                // A never is about devices: never a service or a service group.
                if matches!(&o, Object::Never { on: Target::Service(..) | Target::ServiceGroup(_), .. }) {
                    return Err(Refusal::Malformed);
                }
                o
            }
            Kind::Exception => Object::Exception {
                device: arr(f.req("device")?)?,
                subject: arr(f.req("subject")?)?,
                verb: verb(f.req("verb")?)?,
                until: f.opt("until", get_uint)?,
            },
            Kind::AuthKey => Object::AuthKey {
                key_id: arr(f.req("key_id")?)?,
                public: arr(f.req("public")?)?,
                groups: groups(f.req("groups")?)?,
                uses: f.opt("uses", get_uint)?,
                expires: get_uint(f.req("expires")?)?,
                ephemeral: match f.req("ephemeral")? {
                    Value::Bool(b) => *b,
                    _ => return Err(Refusal::Malformed),
                },
            },
            Kind::OwnedKey => Object::OwnedKey {
                key_id: arr(f.req("key_id")?)?,
                public: arr(f.req("public")?)?,
                name: get_text(f.req("name")?)?,
                expires: get_uint(f.req("expires")?)?,
            },
            Kind::Redeem => Object::Redeem {
                key_id: arr(f.req("key_id")?)?,
                device: arr(f.req("device")?)?,
                nonce: get_uint(f.req("nonce")?)?,
                at: get_uint(f.req("at")?)?,
                proof: arr(f.req("proof")?)?,
            },
            Kind::KeyRevoke => Object::KeyRevoke { key_id: arr(f.req("key_id")?)?, at: get_uint(f.req("at")?)? },
            Kind::Left => Object::Left { device: arr(f.req("device")?)?, at: get_uint(f.req("at")?)? },
            Kind::Batch => Object::Batch { items: batch_items(f.req("items")?)? },
            Kind::Request => Object::Request {
                grant: run_names_devices(grant(f.req("grant")?)?)?,
                at: get_uint(f.req("at")?)?,
                note: f.opt("note", get_text)?,
            },
            Kind::Answer => Object::Answer {
                request: arr(f.req("request")?)?,
                scope: f.opt("scope", |v| grant_with(v, true))?,
            },
            Kind::History => Object::History {
                seq: get_uint(f.req("seq")?)?,
                at: get_uint(f.req("at")?)?,
                subject: arr(f.req("subject")?)?,
                verb: get_text(f.req("verb")?)?,
                outcome: get_text(f.req("outcome")?)?,
                prev: arr(f.req("prev")?)?,
            },
            Kind::OwnerAsk => {
                let at = get_uint(f.req("at")?)?;
                let nonce = arr(f.req("nonce")?)?;
                let ask = match (f.opt("object", asked_object)?, f.opt("lockdown_off", lockdown_off)?) {
                    (Some(o), None) => AskPayload::Object(Box::new(o)),
                    (None, Some(l)) => l,
                    _ => return Err(Refusal::Malformed),
                };
                Object::OwnerAsk { at, nonce, ask }
            }
        };
        f.done()?;
        Ok(o)
    }
}

// --- building values -----------------------------------------------------------

#[derive(Default)]
struct Map(Vec<(String, Value)>);

impl Map {
    fn put(&mut self, k: &str, v: Value) -> &mut Map {
        self.0.push((k.to_string(), v));
        self
    }
    fn opt(&mut self, k: &str, v: Option<Value>) -> &mut Map {
        if let Some(v) = v {
            self.put(k, v);
        }
        self
    }
}

fn uint(n: u64) -> Value {
    Value::Uint(n)
}
fn bytes(b: &[u8]) -> Value {
    Value::Bytes(b.to_vec())
}
fn text(s: &str) -> Value {
    Value::Text(s.to_string())
}

fn cred_value(c: &Credential) -> Value {
    let mut m = Map::default();
    m.put("kind", text(c.kind.name()))
        .put("key", c.key.value())
        .put("label", text(&c.label))
        .opt("held_on", c.held_on.as_ref().map(|d| bytes(d)));
    Value::Map(m.0)
}

/// A request's proposal: the terms, never an `intro`.
fn terms_value(g: &Grant) -> Value {
    grant_value(&Grant { intro: None, ..g.clone() })
}

fn grantee_value(g: &Grantee) -> Value {
    Value::Array(match g {
        Grantee::Device(d) => vec![text("device"), bytes(d)],
        Grantee::Group(n) => vec![text("group"), bytes(n)],
        Grantee::All => vec![text("all")],
        Grantee::Mesh(fp) => vec![text("mesh"), bytes(fp)],
        Grantee::Default => vec![text("default")],
        Grantee::Pattern(p) => vec![text("pattern"), text(p)],
    })
}

fn target_value(t: &Target) -> Value {
    Value::Array(match t {
        Target::Device(d) => vec![text("device"), bytes(d)],
        Target::All => vec![text("all")],
        Target::Group(n) => vec![text("group"), bytes(n)],
        Target::Service(d, s) => vec![text("service"), bytes(d), text(s)],
        Target::ServiceGroup(n) => vec![text("svcgroup"), bytes(n)],
        Target::Default => vec![text("default")],
        Target::Pattern(p) => vec![text("pattern"), text(p)],
    })
}

fn grant_value(g: &Grant) -> Value {
    let verb = match &g.verb {
        GrantVerb::Use(v) => vec![text(v.name())],
        GrantVerb::Connect => vec![text("connect")],
        GrantVerb::Run { account, script } => vec![text("run"), text(account), text(script)],
        GrantVerb::Route(p) => {
            let addr = match p.addr {
                IpAddr::V4(a) => a.octets().to_vec(),
                IpAddr::V6(a) => a.octets().to_vec(),
            };
            vec![text("route"), Value::Bytes(addr), uint(p.len as u64)]
        }
    };
    let mut m = Map::default();
    m.put("from", grantee_value(&g.from))
        .put("verb", Value::Array(verb))
        .put("target", target_value(&g.target))
        .opt("until", g.until.map(uint))
        .opt("intro", g.intro.as_ref().map(|h| bytes(h)))
        .opt("as", g.accounts.as_ref().map(accounts_value));
    Value::Map(m.0)
}

fn accounts_value(a: &Accounts) -> Value {
    match a {
        Accounts::Any => Value::Array(vec![text("*")]),
        Accounts::Named(v) => Value::Array(v.iter().map(|n| text(n)).collect()),
    }
}

fn get_accounts(v: &Value) -> Result<Accounts, Refusal> {
    let Value::Array(xs) = v else { return Err(Refusal::Malformed) };
    let names: Vec<String> = xs.iter().map(get_text).collect::<Result<_, _>>()?;
    if names.as_slice() == ["*"] {
        return Ok(Accounts::Any);
    }
    if !names.windows(2).all(|w| w[0] < w[1]) {
        return Err(Refusal::NonCanonical);
    }
    Accounts::named(names).ok_or(Refusal::Malformed)
}

// --- reading values ------------------------------------------------------------

/// A map's fields, consumed by name; leftovers are unknown fields.
struct Fields<'a> {
    entries: &'a [(String, Value)],
    used: usize,
}

impl<'a> Fields<'a> {
    fn new(v: &'a Value) -> Result<Fields<'a>, Refusal> {
        match v {
            Value::Map(entries) => Ok(Fields { entries, used: 0 }),
            _ => Err(Refusal::Malformed),
        }
    }
    fn get(&mut self, k: &str) -> Option<&'a Value> {
        let v = self.entries.iter().find(|(e, _)| e == k).map(|(_, v)| v);
        self.used += v.is_some() as usize;
        v
    }
    fn req(&mut self, k: &str) -> Result<&'a Value, Refusal> {
        self.get(k).ok_or(Refusal::Malformed)
    }
    fn opt<T>(&mut self, k: &str, parse: impl Fn(&Value) -> Result<T, Refusal>) -> Result<Option<T>, Refusal> {
        self.get(k).map(parse).transpose()
    }
    fn done(self) -> Result<(), Refusal> {
        (self.used == self.entries.len()).then_some(()).ok_or(Refusal::Malformed)
    }
}

fn get_uint(v: &Value) -> Result<u64, Refusal> {
    match v {
        Value::Uint(n) => Ok(*n),
        _ => Err(Refusal::Malformed),
    }
}

fn get_text(v: &Value) -> Result<String, Refusal> {
    match v {
        Value::Text(s) => Ok(s.clone()),
        _ => Err(Refusal::Malformed),
    }
}

fn arr<const N: usize>(v: &Value) -> Result<[u8; N], Refusal> {
    match v {
        Value::Bytes(b) => b.as_slice().try_into().map_err(|_| Refusal::Malformed),
        _ => Err(Refusal::Malformed),
    }
}

fn verb(v: &Value) -> Result<Verb, Refusal> {
    match v {
        Value::Text(s) => Verb::parse(s).ok_or(Refusal::Malformed),
        _ => Err(Refusal::Malformed),
    }
}

fn credential(v: &Value) -> Result<Credential, Refusal> {
    let mut f = Fields::new(v)?;
    let kind = match get_text(f.req("kind")?)?.as_str() {
        "passkey" => CredKind::Passkey,
        "phrase" => CredKind::Phrase,
        "device" => CredKind::Device,
        _ => return Err(Refusal::Malformed),
    };
    let c = Credential {
        kind,
        key: PublicKey::from_value(f.req("key")?)?,
        label: get_text(f.req("label")?)?,
        held_on: f.opt("held_on", arr)?,
    };
    f.done()?;
    let held_ok = match kind {
        CredKind::Device => c.held_on.is_some(),
        CredKind::Phrase => c.held_on.is_none(),
        CredKind::Passkey => true,
    };
    if !held_ok {
        return Err(Refusal::Malformed);
    }
    Ok(c)
}

/// The most keys one removal keeps.
pub const MAX_KEEP: usize = 256;

/// A removal's `keep`, canonical: absent when empty, else sorted by encoding
/// with duplicates dropped.
fn keep_value(keep: &[PublicKey]) -> Option<Value> {
    let mut vs: Vec<(Vec<u8>, Value)> = keep.iter().map(|k| (crate::cbor::encode(&k.value()), k.value())).collect();
    vs.sort_by(|a, b| a.0.cmp(&b.0));
    vs.dedup_by(|a, b| a.0 == b.0);
    (!vs.is_empty()).then(|| Value::Array(vs.into_iter().map(|(_, v)| v).collect()))
}

/// A removal's `keep` as sent: non-empty, at most [`MAX_KEEP`], distinct
/// keys in canonical order.
fn keep_list(v: &Value) -> Result<Vec<PublicKey>, Refusal> {
    let Value::Array(xs) = v else { return Err(Refusal::Malformed) };
    if xs.len() > MAX_KEEP {
        return Err(Refusal::Malformed);
    }
    if xs.is_empty() {
        return Err(Refusal::NonCanonical);
    }
    let enc: Vec<Vec<u8>> = xs.iter().map(crate::cbor::encode).collect();
    if enc.windows(2).any(|w| w[0] >= w[1]) {
        return Err(Refusal::NonCanonical);
    }
    xs.iter().map(PublicKey::from_value).collect()
}

/// A set of group names: sorted by encoded bytes (the CBOR order), no duplicates.
/// Hashes: sorted, distinct, never empty.
fn hashes(v: &Value) -> Result<Vec<Hash>, Refusal> {
    let Value::Array(xs) = v else { return Err(Refusal::Malformed) };
    let hs = xs.iter().map(arr).collect::<Result<Vec<Hash>, _>>()?;
    if hs.is_empty() {
        return Err(Refusal::Malformed);
    }
    if hs.windows(2).any(|w| w[0] >= w[1]) {
        return Err(Refusal::NonCanonical);
    }
    Ok(hs)
}

fn groups(v: &Value) -> Result<Vec<GroupId>, Refusal> {
    let Value::Array(xs) = v else { return Err(Refusal::Malformed) };
    let gs = xs.iter().map(arr).collect::<Result<Vec<GroupId>, _>>()?;
    let enc: Vec<Vec<u8>> = xs.iter().map(crate::cbor::encode).collect();
    if enc.windows(2).any(|w| w[0] >= w[1]) {
        return Err(Refusal::NonCanonical);
    }
    Ok(gs)
}

/// A request's proposal: terms only, never an `intro`.
fn grant(v: &Value) -> Result<Grant, Refusal> {
    grant_with(v, false)
}

/// A run ask is by one device, on one device, with an end.
fn run_names_devices(g: Grant) -> Result<Grant, Refusal> {
    let run = matches!(g.verb, GrantVerb::Run { .. });
    let named = matches!((&g.from, &g.target, g.until), (Grantee::Device(_), Target::Device(_), Some(_)));
    (!run || named).then_some(g).ok_or(Refusal::Malformed)
}

/// A selector's `[kind, name]`. A pattern that is not one ([`pattern_ok`]) is
/// malformed.
fn grantee_of(v: &Value) -> Result<Grantee, Refusal> {
    let Value::Array(xs) = v else { return Err(Refusal::Malformed) };
    Ok(match xs.as_slice() {
        [Value::Text(t)] if t == "all" => Grantee::All,
        [Value::Text(t)] if t == "default" => Grantee::Default,
        [Value::Text(t), x] if t == "device" => Grantee::Device(arr(x)?),
        [Value::Text(t), x] if t == "mesh" => Grantee::Mesh(arr(x)?),
        [Value::Text(t), x] if t == "group" => Grantee::Group(arr(x)?),
        [Value::Text(t), Value::Text(p)] if t == "pattern" && pattern_ok(p) => Grantee::Pattern(p.clone()),
        _ => return Err(Refusal::Malformed),
    })
}

fn target_of(v: &Value) -> Result<Target, Refusal> {
    let Value::Array(xs) = v else { return Err(Refusal::Malformed) };
    Ok(match xs.as_slice() {
        [Value::Text(t)] if t == "all" => Target::All,
        [Value::Text(t)] if t == "default" => Target::Default,
        [Value::Text(t), x] if t == "device" => Target::Device(arr(x)?),
        [Value::Text(t), x] if t == "group" => Target::Group(arr(x)?),
        [Value::Text(t), x] if t == "svcgroup" => Target::ServiceGroup(arr(x)?),
        [Value::Text(t), x, Value::Text(s)] if t == "service" => Target::Service(arr(x)?, s.clone()),
        [Value::Text(t), Value::Text(p)] if t == "pattern" && pattern_ok(p) => Target::Pattern(p.clone()),
        _ => return Err(Refusal::Malformed),
    })
}

fn grant_with(v: &Value, with_intro: bool) -> Result<Grant, Refusal> {
    let mut f = Fields::new(v)?;
    let from = grantee_of(f.req("from")?)?;
    let verb = match f.req("verb")? {
        Value::Array(xs) => match xs.as_slice() {
            [Value::Text(t)] if t == "connect" => GrantVerb::Connect,
            [Value::Text(t)] => GrantVerb::Use(Verb::parse(t).ok_or(Refusal::Malformed)?),
            [Value::Text(t), Value::Bytes(a), Value::Uint(len)] if t == "route" => {
                let addr = match a.len() {
                    4 => IpAddr::from(<[u8; 4]>::try_from(a.as_slice()).unwrap()),
                    16 => IpAddr::from(<[u8; 16]>::try_from(a.as_slice()).unwrap()),
                    _ => return Err(Refusal::Malformed),
                };
                let len = u8::try_from(*len).map_err(|_| Refusal::Malformed)?;
                GrantVerb::Route(Prefix::new(addr, len).ok_or(Refusal::Malformed)?)
            }
            [Value::Text(t), Value::Text(account), Value::Text(script)]
                if t == "run" && account_name_ok(account) && run_script_ok(script) =>
            {
                GrantVerb::Run { account: account.clone(), script: script.clone() }
            }
            _ => return Err(Refusal::Malformed),
        },
        _ => return Err(Refusal::Malformed),
    };
    let target = target_of(f.req("target")?)?;
    let until = f.opt("until", get_uint)?;
    let intro = if with_intro { f.opt("intro", arr)? } else { None };
    let accounts = f.opt("as", get_accounts)?;
    if accounts.is_some() && verb != GrantVerb::Use(Verb::Shell) {
        return Err(Refusal::Malformed);
    }
    let g = Grant { from, verb, target, until, intro, accounts };
    f.done()?;
    Ok(g)
}

/// Batch items: `[kind, queued_by, body]` triples of owner-proof kinds. A credential change
/// in a batch is refused by name (A11); a nested batch is malformed.
fn batch_items(v: &Value) -> Result<Vec<BatchItem>, Refusal> {
    let Value::Array(xs) = v else { return Err(Refusal::Malformed) };
    if xs.is_empty() {
        return Err(Refusal::Malformed);
    }
    xs.iter()
        .map(|x| {
            let Value::Array(pair) = x else { return Err(Refusal::Malformed) };
            let [Value::Text(k), queued_by, body] = pair.as_slice() else { return Err(Refusal::Malformed) };
            let kind = Kind::parse(k).ok_or(Refusal::Malformed)?;
            if matches!(kind, Kind::Genesis | Kind::CredAdd | Kind::CredRm) {
                return Err(Refusal::BatchCredential);
            }
            if kind == Kind::Batch || !matches!(kind.signed_by(), SignedBy::Owner | SignedBy::Either) {
                return Err(Refusal::Malformed);
            }
            Ok(BatchItem { queued_by: arr(queued_by)?, object: Object::from_body(kind, body)? })
        })
        .collect()
}

/// An ask's object: `[kind, body]` of a kind an owner credential signs. An
/// ask inside an ask, a genesis, or a device-signed kind is malformed, so an
/// ask nests at most a batch's depth.
fn asked_object(v: &Value) -> Result<Object, Refusal> {
    let Value::Array(pair) = v else { return Err(Refusal::Malformed) };
    let [Value::Text(k), body] = pair.as_slice() else { return Err(Refusal::Malformed) };
    let kind = Kind::parse(k).ok_or(Refusal::Malformed)?;
    if !matches!(kind.signed_by(), SignedBy::Owner | SignedBy::Either) {
        return Err(Refusal::Malformed);
    }
    Object::from_body(kind, body)
}

fn lockdown_off(v: &Value) -> Result<AskPayload, Refusal> {
    let mut f = Fields::new(v)?;
    let l = AskPayload::LockdownOff { challenge: arr(f.req("challenge")?)?, device: arr(f.req("device")?)? };
    f.done()?;
    Ok(l)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    /// Rules are stored as structure: each selector kind round-trips through
    /// its body as its kind and its name or pattern, and nothing else.
    #[test]
    fn rules_store_selectors_as_structure() {
        let whos = [
            Grantee::Device([3; 32]),
            Grantee::Group([7; 16]),
            Grantee::All,
            Grantee::Default,
            Grantee::Pattern("web-*".into()),
            Grantee::Mesh([4; 32]),
        ];
        let ons = [
            Target::Device([5; 32]),
            Target::Group([7; 16]),
            Target::All,
            Target::Default,
            Target::Pattern("*-db".into()),
        ];
        for who in &whos {
            for on in &ons {
                let n = Object::Never { who: who.clone(), verb: Verb::Shell, on: on.clone() };
                assert_eq!(Object::from_body(Kind::Never, &n.body()), Ok(n.clone()), "{n:?}");
                let g = Object::Grant(Grant {
                    from: who.clone(),
                    verb: GrantVerb::Use(Verb::Files),
                    target: on.clone(),
                    until: None,
                    intro: None,
                    accounts: None,
                });
                assert_eq!(Object::from_body(Kind::Grant, &g.body()), Ok(g.clone()), "{g:?}");
            }
        }
        // The stored body of a pattern is the pattern, never what it matched.
        let n = Object::Never { who: Grantee::Pattern("web-*".into()), verb: Verb::Shell, on: Target::Default };
        let Value::Map(m) = n.body() else { panic!() };
        let keys: Vec<&str> = m.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, ["who", "verb", "on"]);
        assert_eq!(m[0].1, Value::Array(vec![text("pattern"), text("web-*")]));
        assert_eq!(m[2].1, Value::Array(vec![text("default")]));
    }

    #[test]
    fn a_never_on_a_service_and_a_bad_pattern_are_malformed() {
        let n = Object::Never { who: Grantee::All, verb: Verb::Shell, on: Target::ServiceGroup([8; 16]) };
        assert_eq!(Object::from_body(Kind::Never, &n.body()), Err(Refusal::Malformed));
        for bad in ["", "web", "web-*/x", "a b*", &"x*".repeat(40)] {
            let n = Object::Never { who: Grantee::Pattern(bad.into()), verb: Verb::Shell, on: Target::All };
            assert_eq!(Object::from_body(Kind::Never, &n.body()), Err(Refusal::Malformed), "{bad:?}");
        }
    }

    #[test]
    fn group_records_name_what_they_change_not_when() {
        for o in [
            Object::GroupMake { group: [7; 16], name: "servers".into() },
            Object::GroupRename { group: [7; 16], prev: vec![[1; 32], [2; 32]], name: "hosts".into() },
            Object::Tag { device: [1; 32], group: [7; 16], nonce: [3; 16] },
            Object::Untag { device: [1; 32], group: [7; 16], of: Ends::Tag([3; 16]) },
            Object::Untag { device: [1; 32], group: [7; 16], of: Ends::Key },
        ] {
            assert_eq!(Object::from_body(o.kind(), &o.body()), Ok(o.clone()));
        }
        for k in ["groupmake", "grouprename", "untag"] {
            assert_eq!(Kind::parse(k).map(Kind::signed_by), Some(SignedBy::Owner), "{k}");
        }
        // A rename names what it replaces: never nothing, never out of order.
        let empty = Object::GroupRename { group: [7; 16], prev: vec![], name: "x".into() };
        assert_eq!(Object::from_body(Kind::GroupRename, &empty.body()), Err(Refusal::Malformed));
        let unsorted = Object::GroupRename { group: [7; 16], prev: vec![[2; 32], [1; 32]], name: "x".into() };
        assert_eq!(Object::from_body(Kind::GroupRename, &unsorted.body()), Err(Refusal::NonCanonical));
    }


    #[test]
    fn prefixes_refuse_host_bits_at_every_length() {
        for len in 0..=32u8 {
            assert!(Prefix::new(Ipv4Addr::UNSPECIFIED.into(), len).is_some(), "v4 /{len}");
            let host = Ipv4Addr::from(u32::MAX);
            assert_eq!(Prefix::new(host.into(), len).is_some(), len == 32, "v4 host bits /{len}");
        }
        for len in 0..=128u8 {
            assert!(Prefix::new(Ipv6Addr::UNSPECIFIED.into(), len).is_some(), "v6 /{len}");
            let low = Ipv6Addr::from(1u128);
            assert_eq!(Prefix::new(low.into(), len).is_some(), len == 128, "v6 ::1/{len}");
        }
        assert!(Prefix::new(Ipv4Addr::UNSPECIFIED.into(), 33).is_none());
        assert!(Prefix::new(Ipv6Addr::UNSPECIFIED.into(), 129).is_none());
    }

    fn shell_grant(accounts: Option<Accounts>) -> Object {
        Object::Grant(Grant {
            from: Grantee::Device([1; 32]),
            verb: GrantVerb::Use(Verb::Shell),
            target: Target::Device([2; 32]),
            until: None,
            intro: None,
            accounts,
        })
    }

    #[test]
    fn a_grants_accounts_round_trip_and_never_widen_to_root() {
        for a in [None, Some(Accounts::Any), Accounts::named(["builder", "root"])] {
            let o = shell_grant(a);
            assert_eq!(Object::from_body(Kind::Grant, &o.body()), Ok(o));
        }
        assert!(Accounts::Any.covers("builder"));
        assert!(!Accounts::Any.covers("root"), "a wildcard never covers root");
        assert!(Accounts::named(["root"]).unwrap().covers("root"), "root by name");
        assert!(!Accounts::named(["builder"]).unwrap().covers("root"));
    }

    #[test]
    fn an_account_name_that_an_option_parser_or_a_path_could_read_is_refused() {
        for bad in ["", "-u", "--help", "a/b", "../x", "a:b", "a b", "a\nb", "x\0y", &"x".repeat(65)] {
            assert!(!account_name_ok(bad), "{bad:?}");
            assert!(Accounts::named([bad]).is_none(), "{bad:?}");
        }
        for ok in ["builder", "root", "svc_1", "a.b-c", "user$"] {
            assert!(account_name_ok(ok), "{ok}");
        }
    }

    #[test]
    fn a_script_shows_as_it_runs_or_is_not_asked() {
        for ok in ["id", "#!/bin/sh\nset -e\n\tapt-get install -y jq\n"] {
            assert!(run_script_ok(ok), "{ok:?}");
        }
        let long = "x".repeat(MAX_RUN_SCRIPT + 1);
        for bad in ["", "  \n", "a\rb", "a\x1b[2Kb", "a\0b", "echo \u{202e}", "rm\u{200b}", "c\u{430}t", long.as_str()] {
            assert!(!run_script_ok(bad), "{bad:?}");
        }
    }

    #[test]
    fn a_run_is_asked_and_answered_but_never_granted() {
        let run = |from, until| Grant {
            accounts: None,
            intro: None,
            from,
            verb: GrantVerb::Run { account: "root".into(), script: "id\n".into() },
            target: Target::Device([2; 32]),
            until,
        };
        let device = run(Grantee::Device([1; 32]), Some(9));
        for o in [
            Object::Request { grant: device.clone(), at: 1, note: None },
            Object::Answer { request: [3; 32], scope: Some(device.clone()) },
        ] {
            assert_eq!(Object::from_body(o.kind(), &o.body()), Ok(o));
        }
        let standing = Object::Grant(device);
        assert!(Object::from_body(Kind::Grant, &standing.body()).is_err(), "no standing run grant");
        for open in [run(Grantee::All, Some(9)), run(Grantee::Device([1; 32]), None)] {
            let o = Object::Request { grant: open, at: 1, note: None };
            assert!(Object::from_body(Kind::Request, &o.body()).is_err(), "a run ask names both devices and an end");
        }
    }

    #[test]
    fn only_a_shell_grant_names_accounts_and_the_names_are_canonical() {
        let mut files = shell_grant(Accounts::named(["builder"]));
        if let Object::Grant(g) = &mut files {
            g.verb = GrantVerb::Use(Verb::Files);
        }
        assert!(Object::from_body(Kind::Grant, &files.body()).is_err(), "accounts ride the shell verb only");
        // Unsorted or repeated names are not canonical.
        let body = shell_grant(Accounts::named(["a", "b"])).body();
        let Value::Map(mut m) = body else { panic!() };
        for (k, v) in m.iter_mut() {
            if k == "as" {
                *v = Value::Array(vec![text("b"), text("a")]);
            }
        }
        assert!(Object::from_body(Kind::Grant, &Value::Map(m)).is_err());
    }
}
