//! What an owner's removal offers and signs, decided once, for every client.
//!
//! The terminal's screen, the app's and the desktop's all render THIS plan:
//! which items the removed device added with its owner keys, which of them can
//! be kept (re-signed in the same confirmation), which are kept by default,
//! and what the one confirmation signs. No client keeps a rule of its own.

use std::collections::{BTreeMap, BTreeSet};

use tunlion_objects::{CredKind, DeviceKey, Grant, GrantVerb, Grantee, Kind, Object, PublicKey, Store, Target};

use crate::access_store::{
    added_by_device, device_id, effective_now, hash_id, now_utc_secs, AddedItem, GrantRow, PersistentAccessStore,
};
use crate::authkey_access::{parse_key_id, AuthKeySummary};

/// Whether keeping an item is offered as the default: only a freeze or a
/// removal (design section 4), and never one of the confirming device or of
/// a device holding a live owner credential (that would redo a thief's spite
/// freeze of your own devices). Pure.
pub fn default_keep(o: &Object, protected: &BTreeSet<DeviceKey>) -> bool {
    match o {
        Object::Freeze { device } | Object::Remove { device } => !protected.contains(device),
        _ => false,
    }
}

/// Whether an item can be re-signed on the removal screen. Credentials are
/// never batched (added again on their own), and a join key's secret was on
/// the removed device, so it is made again rather than kept. Pure.
pub fn keepable(o: &Object) -> bool {
    tunlion_owner_proof::batch::batchable(o.kind()).is_ok() && !matches!(o.kind(), Kind::Batch | Kind::AuthKey | Kind::OwnedKey)
}

/// Whether an item was already undone, so removal never offers it: a freeze
/// an unfreeze names, a grant a revoke names, or a revoke or an unfreeze
/// whose object the store does not hold. Pure.
pub fn undone(store: &Store, it: &AddedItem) -> bool {
    let names_it = |want: Kind| {
        store.iter().any(|(_, s)| {
            let hit = |o: &Object| match (o, want) {
                (Object::Unfreeze { freeze }, Kind::Unfreeze) => *freeze == it.name,
                (Object::Revoke { grant }, Kind::Revoke) => *grant == it.name,
                _ => false,
            };
            match &s.object {
                Object::Batch { items } => items.iter().any(|i| hit(&i.object)),
                o => hit(o),
            }
        })
    };
    match &it.object {
        Object::Freeze { .. } => names_it(Kind::Unfreeze),
        Object::Grant(_) => names_it(Kind::Revoke),
        Object::Revoke { grant: h } | Object::Unfreeze { freeze: h } => store.named(h).is_none(),
        _ => false,
    }
}

/// The keep decision for each item. With a person at the prompt the default
/// is [`default_keep`] (the person then answers for each item); without
/// one, only what `keep` names is kept. `keep` names items by a prefix of
/// their name. Pure.
pub fn plan_keep(
    items: &[AddedItem],
    keep: &[String],
    protected: &BTreeSet<DeviceKey>,
    prompted: bool,
) -> Vec<bool> {
    let named = |list: &[String], it: &AddedItem| {
        let n = hash_id(&it.name);
        list.iter().any(|p| !p.trim().is_empty() && n.starts_with(&p.trim().to_ascii_lowercase()))
    };
    items
        .iter()
        .map(|it| {
            keepable(&it.object) && (named(keep, it) || (prompted && default_keep(&it.object, protected)))
        })
        .collect()
}

/// Whether re-signing `objects` needs rank-2 owner proof: a kept freeze or
/// removal is re-signed at rank 2 or more, so it does not lapse with a
/// rank-1 key (design section 4). `objects[0]` is the removal itself. Pure.
pub fn needs_rank2(objects: &[Object]) -> bool {
    objects.iter().skip(1).any(|o| matches!(o, Object::Freeze { .. } | Object::Remove { .. } | Object::CredRm { .. }))
}

/// This device and every device holding a live owner credential.
pub fn protected_devices(ps: &PersistentAccessStore, me: &DeviceKey) -> BTreeSet<DeviceKey> {
    let clock = now_utc_secs();
    let now = effective_now(clock, ps.store(), Some(me), ps.local_state());
    let b = ps.bridge(Some(me), BTreeMap::new(), BTreeMap::new(), Vec::new(), clock);
    let e = b.engine(now);
    let mut out: BTreeSet<DeviceKey> = ps
        .store()
        .iter()
        .filter_map(|(_, s)| match &s.object {
            // the holder its deciding declarations name, while it is live
            Object::Genesis { cred } | Object::CredAdd { cred } => cred.held_on.filter(|d| {
                let (live, declared) = e.credential(&crate::access_store::cred_id(&cred.key));
                live && declared.and_then(|(_, h)| h) == Some(device_id(d))
            }),
            _ => None,
        })
        .collect();
    out.insert(*me);
    out
}


/// The owner credentials that are held ON `device` and still live: what a
/// removal of the device retires with it. A device that is reset keeps its
/// credential listed live in the mesh log for ever, its key destroyed, unless
/// the removal that follows says so. Pure over the store.
pub fn retired_credentials(ps: &PersistentAccessStore, me: &DeviceKey, device: &DeviceKey) -> Vec<PublicKey> {
    let clock = now_utc_secs();
    let now = effective_now(clock, ps.store(), Some(me), ps.local_state());
    let b = ps.bridge(Some(me), BTreeMap::new(), BTreeMap::new(), Vec::new(), clock);
    let e = b.engine(now);
    let mut out: Vec<PublicKey> = Vec::new();
    for (_, s) in ps.store().iter() {
        let (Object::Genesis { cred } | Object::CredAdd { cred }) = &s.object else { continue };
        if cred.kind == CredKind::Phrase || cred.held_on != Some(*device) || out.contains(&cred.key) {
            continue;
        }
        let (live, declared) = e.credential(&crate::access_store::cred_id(&cred.key));
        if live && declared.and_then(|(_, h)| h) == Some(device_id(device)) {
            out.push(cred.key.clone());
        }
    }
    out
}

/// The `Rename` the owner signs: `want` cleaned to a label, made distinct from
/// every other device's name. None when no usable name is left. Pure over `taken`.
pub fn rename_object(
    taken: &BTreeMap<[u8; 32], String>,
    device: [u8; 32],
    want: &str,
    at: u64,
) -> Option<Object> {
    let name = crate::access_store::unique_device_name(taken, &device, &crate::device_name::label(want)?);
    Some(Object::Rename { device, name, at })
}

/// One item of a removal screen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanItem {
    pub item: AddedItem,
    /// It can be re-signed with the removal ([`keepable`]); otherwise it is
    /// removed with the device and `why_not` says what happens instead.
    pub keepable: bool,
    /// Whether the screen pre-ticks it.
    pub keep: bool,
    pub why_not: Option<String>,
}

/// The items `device` added that a removal still has to decide, each with its
/// default. `keep` names items by a hash prefix (a run with no person);
/// `prompted` is a person at the prompt (the defaults then apply). Pure over
/// the store.
pub fn removal_items(
    ps: &PersistentAccessStore,
    me: &DeviceKey,
    device: &DeviceKey,
    keep: &[String],
    prompted: bool,
) -> Vec<PlanItem> {
    let items: Vec<AddedItem> =
        added_by_device(ps.store(), device).into_iter().filter(|it| !undone(ps.store(), it)).collect();
    let protected = protected_devices(ps, me);
    let keeps = plan_keep(&items, keep, &protected, prompted);
    items
        .into_iter()
        .zip(keeps)
        .map(|(item, keep)| {
            let keepable = keepable(&item.object);
            let why_not = (!keepable).then(|| match &item.object {
                Object::CredAdd { cred } => {
                    let resting = ps.store().iter().filter(|(_, x)| x.signer == cred.key).count();
                    format!("a credential, added again on its own; {resting} object(s) signed with it stop counting")
                }
                Object::AuthKey { .. } | Object::OwnedKey { .. } => "a join key, made again rather than kept".to_string(),
                _ => "cannot be re-signed here".to_string(),
            });
            PlanItem { item, keepable, keep, why_not }
        })
        .collect()
}

/// What the one confirmation signs: the removal, the retirement of every
/// owner credential held on the device (`retired`, from
/// [`retired_credentials`]), then each kept item once. Pure.
pub fn removal_objects(device: DeviceKey, retired: &[PublicKey], items: &[PlanItem], keeps: &[bool]) -> Vec<Object> {
    let mut objects = vec![Object::Remove { device }];
    objects.extend(retired.iter().map(|key| Object::CredRm { key: key.clone(), keep: Vec::new() }));
    for (it, k) in items.iter().zip(keeps) {
        if *k && !objects.contains(&it.item.object) {
            objects.push(it.item.object.clone());
        }
    }
    objects
}

/// The device the owner already gave exactly this name, when a joining device
/// proposes it: the one the owner is asked whether the newcomer replaces. The
/// match is the signed name, byte for byte; a name is not an identity, so the
/// code never infers "same device" from a similar name or a stripped suffix,
/// and the owner decides. The joining key itself is no rival. Pure.
pub fn same_name_member(proposed: &str, joining: &DeviceKey, given: &[(DeviceKey, String)]) -> Option<(DeviceKey, String)> {
    given.iter().find(|(k, n)| n == proposed && k != joining).cloned()
}

/// What the owner signs when the answer is "this replaces the old one": the
/// old key's removal, then the newcomer's enrolment under the name, one batch,
/// one confirmation. Pure.
pub fn replace_objects(old: DeviceKey, new: DeviceKey, name: &str) -> Vec<Object> {
    vec![Object::Remove { device: old }, Object::Enrol { device: new, until: None, name: Some(name.to_string()) }]
}

/// The one verb a `never` names: `files`, `folders` or `shell`. Pure.
pub fn use_verb(s: &str) -> Option<tunlion_objects::Verb> {
    use tunlion_objects::Verb;
    match s.trim().to_ascii_lowercase().as_str() {
        "files" => Some(Verb::Files),
        "folders" => Some(Verb::Folders),
        "shell" => Some(Verb::Shell),
        _ => None,
    }
}

/// The grant an owner signs: the ONE place its fields are put together, for
/// the terminal and the phone. `intro` is a pairing the grantee rests on, for
/// a grantee that is no member (the terminal attaches it). Pure.
pub fn grant_object(
    from: Grantee,
    verb: GrantVerb,
    target: Target,
    until: Option<u64>,
    intro: Option<tunlion_objects::Hash>,
    accounts: Option<tunlion_objects::Accounts>,
) -> Grant {
    Grant { accounts, intro, from, verb, target, until }
}

/// The accounts a shell grant names, from how the owner spells them:
/// `*` (any lent account but root, for the owner's own devices only) or
/// account names separated by commas (root only ever by name). Pure.
pub fn parse_accounts(spec: &str) -> Result<tunlion_objects::Accounts, String> {
    let spec = spec.trim();
    if spec == "*" {
        return Ok(tunlion_objects::Accounts::Any);
    }
    let names: Vec<&str> = spec.split(',').map(str::trim).collect();
    if let Some(bad) = names.iter().find(|n| !tunlion_objects::account_name_ok(n)) {
        return Err(format!("'{bad}' is not a possible account name; name accounts as builder,root or * for any account but root"));
    }
    tunlion_objects::Accounts::named(names).ok_or_else(|| "name at least one account".to_string())
}

/// Why a grant to a shell on accounts is refused before it is signed: a
/// wildcard is only for the owner's own devices (`owner_device`: the grantee
/// is one), and only a shell names accounts. Pure.
pub fn accounts_refusal(verb: &GrantVerb, accounts: &tunlion_objects::Accounts, owner_device: bool) -> Option<String> {
    if *verb != GrantVerb::Use(tunlion_objects::Verb::Shell) {
        return Some("only a shell grant names accounts".into());
    }
    (matches!(accounts, tunlion_objects::Accounts::Any) && !owner_device)
        .then(|| "a wildcard account is only for your own devices; name the accounts for anyone else".into())
}

/// Why a grant from `from` on `target` is refused without an intro: a device
/// it names that is not one of the mesh's devices. `members` are the mesh's
/// devices (this one included). `name` words a device for the person. Pure.
pub fn grant_refusal(
    members: &BTreeSet<DeviceKey>,
    from: &Grantee,
    target: &Target,
    name: &dyn Fn(&DeviceKey) -> String,
) -> Option<String> {
    let named = match from {
        Grantee::Device(d) => Some(d),
        _ => None,
    }
    .into_iter()
    .chain(match target {
        Target::Device(d) | Target::Service(d, _) => Some(d),
        _ => None,
    });
    named.into_iter().find(|d| !members.contains(*d)).map(|d| {
        format!("{} is not one of your devices; add it from a device that holds its pairing", name(d))
    })
}

/// The open join keys whose record a credential held on `dev` signed. Pure.
pub fn keys_created_on<'a>(keys: &'a [AuthKeySummary], dev: &DeviceKey) -> Vec<&'a AuthKeySummary> {
    let id = device_id(dev);
    keys.iter().filter(|k| k.created_on.as_deref() == Some(id.as_str()) && !k.revoked && !k.expired).collect()
}

/// What the one confirmation of a freeze signs: the freeze, then (when the
/// person keeps the default) a revoke of each join key created on the device.
/// Returns the objects and the key ids they revoke. Pure.
pub fn freeze_objects(device: DeviceKey, keys: &[&AuthKeySummary], revoke: bool, at: u64) -> (Vec<Object>, Vec<String>) {
    let mut objects = vec![Object::Freeze { device }];
    let mut revoked = Vec::new();
    if revoke {
        for k in keys {
            if let Some(kid) = parse_key_id(&k.key_id) {
                objects.push(Object::KeyRevoke { key_id: kid, at });
                revoked.push(k.key_id.clone());
            }
        }
    }
    (objects, revoked)
}

/// One grant as a list shows it, for every client: the id `revoke` takes, one
/// sentence, who and what and which verb as separate words, its end, and
/// whether it counts. Built by [`grant_view`] from the rows `grants` lists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantView {
    /// The grant's name (64 hex), what a revoke is given.
    pub id: String,
    pub sentence: String,
    pub grantee: String,
    pub target: String,
    /// The target device's key (64 hex) when the grant is on one device.
    pub target_key: Option<String>,
    /// `files`, `folders`, `shell`, `connect` or `route:<cidr>`.
    pub verb: String,
    /// Its own end in Unix seconds; none: until revoked.
    pub until: Option<u64>,
    /// `counts`, `revoked`, `ended`, `device cut` or `signer cut`.
    pub state: &'static str,
    pub counts: bool,
    pub signed_by_this_device: bool,
}

/// Why a grant row is or is not in force. Pure.
pub fn grant_state(r: &GrantRow) -> &'static str {
    if !r.signer_live {
        "signer cut"
    } else if r.subject_cut {
        "device cut"
    } else if r.revoked {
        "revoked"
    } else if r.ended {
        "ended"
    } else {
        "counts"
    }
}

/// The one builder of a grant list row. Pure apart from `names`.
pub fn grant_view(
    r: &GrantRow,
    me: &DeviceKey,
    names: &crate::owner_words::Names,
    now: u64,
    tz: &chrono::FixedOffset,
) -> GrantView {
    GrantView {
        id: hash_id(&r.name),
        sentence: crate::owner_words::sentence(&Object::Grant(r.grant.clone()), names, now, tz),
        grantee: crate::owner_words::grantee_words(&r.grant.from, names),
        target: crate::owner_words::target_words(&r.grant.target, names),
        target_key: match &r.grant.target {
            Target::Device(k) | Target::Service(k, _) => Some(hex::encode(k)),
            _ => None,
        },
        verb: crate::owner_words::grant_verb_name(&r.grant.verb),
        until: r.grant.until,
        state: grant_state(r),
        counts: r.counts(),
        signed_by_this_device: r.signer.device_key().as_ref() == Some(me),
    }
}

/// The grant a person named by the start of its name (at least 6 hex
/// characters, as `grants` lists it). Pure.
pub fn find_grant<'a>(rows: &'a [GrantRow], input: &str) -> Result<&'a GrantRow, String> {
    let t = input.trim().to_ascii_lowercase();
    if t.len() < 6 || !t.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("name the grant by its name from `tunlion grants` (at least 6 hex characters)".into());
    }
    let hits: Vec<&GrantRow> = rows.iter().filter(|r| hash_id(&r.name).starts_with(&t)).collect();
    match hits.as_slice() {
        [one] => Ok(one),
        [] => Err(format!("no grant {t} here (see `tunlion grants`)")),
        _ => Err(format!("{t} matches {} grants; give more of the name", hits.len())),
    }
}

/// Why a revoke must not be signed. A grant a counting revoke already names is
/// done: a second would change nothing and leave a redundant record. Pure.
pub fn revoke_refusal(r: &GrantRow) -> Option<String> {
    r.revoked.then(|| format!("grant {} is already revoked; nothing was signed", &hash_id(&r.name)[..12]))
}

#[cfg(test)]
mod tests {
    fn key(b: u8) -> DeviceKey {
        [b; 32]
    }

    /// A joining device that proposes a name the owner already gave is the
    /// case the owner is asked about: the match is EXACT (a name is not an
    /// identity, so `pixel-6a-915b` never matches `pixel-6a`), and the key
    /// the owner already enrolled is not a rival of itself.
    #[test]
    fn a_proposed_name_equal_to_a_given_name_names_the_device_it_would_replace() {
        let given = vec![(key(1), "pixel-6a".to_string()), (key(2), "laptop".to_string())];
        assert_eq!(same_name_member("pixel-6a", &key(9), &given), Some((key(1), "pixel-6a".to_string())));
        assert_eq!(same_name_member("pixel-6a-915b", &key(9), &given), None);
        assert_eq!(same_name_member("Pixel-6a", &key(9), &given), None);
        assert_eq!(same_name_member("pixel-6a", &key(1), &given), None, "the same key is no rival");
    }

    /// Approving a replacement signs one Remove for the old key and the Enrol
    /// for the new one, in that order, as one batch the owner confirms once.
    #[test]
    fn a_replacement_is_one_batch_of_a_remove_then_an_enrol() {
        let objs = replace_objects(key(1), key(9), "pixel-6a");
        assert_eq!(
            objs,
            vec![
                Object::Remove { device: key(1) },
                Object::Enrol { device: key(9), until: None, name: Some("pixel-6a".to_string()) }
            ]
        );
        assert!(objs.iter().all(|o| tunlion_owner_proof::batch::batchable(o.kind()).is_ok()));
    }

    use super::*;
    use tunlion_objects::{Credential, CredKind, Grant, GrantVerb, Grantee, PublicKey, Target, Verb};

    fn item(n: u8, object: Object) -> AddedItem {
        AddedItem { name: [n; 32], object, signer: PublicKey::ed25519([9; 32]) }
    }

    #[test]
    fn only_freezes_and_removals_of_other_devices_keep_by_default_and_only_with_a_person() {
        let me = [7; 32];
        let x1 = item(1, Object::Enrol { device: [1; 32], until: None, name: None });
        let fr = item(2, Object::Freeze { device: [2; 32] });
        let gr = item(3, Object::Grant(Grant { accounts: None,
            intro: None,
            from: Grantee::Group("laptops".into()),
            verb: GrantVerb::Use(Verb::Shell),
            target: Target::Group("servers".into()),
            until: None,
        }));
        let cred = item(4, Object::CredAdd {
            cred: Credential { kind: CredKind::Device, key: PublicKey::ed25519([4; 32]), label: "x".into(), held_on: None },
        });
        let spite = item(5, Object::Remove { device: me });
        let kr = item(6, Object::KeyRevoke { key_id: [6; 8], at: 1 });
        let ak = item(8, Object::AuthKey {
            key_id: [8; 8], public: [8; 32], groups: vec!["ci".into()], uses: None, expires: 9, ephemeral: false,
        });
        let items = vec![x1, fr, gr, cred, spite, kr, ak];
        let protected: BTreeSet<DeviceKey> = [me].into();
        // a person at the prompt: only the freeze of another device is pre-ticked
        assert_eq!(plan_keep(&items, &[], &protected, true), vec![false, true, false, false, false, false, false]);
        // no person: nothing is kept unless named
        assert_eq!(plan_keep(&items, &[], &protected, false), vec![false; 7]);
        // named: the rule is kept; a credential or a join key never
        let keep = vec![hex::encode([3u8; 4]), hex::encode([4u8; 4]), hex::encode([8u8; 4])];
        assert_eq!(plan_keep(&items, &keep, &protected, false), vec![false, false, true, false, false, false, false]);
    }

    #[test]
    fn a_kept_freeze_or_removal_needs_rank2() {
        let rm = Object::Remove { device: [1; 32] };
        assert!(!needs_rank2(std::slice::from_ref(&rm)));
        assert!(!needs_rank2(&[rm.clone(), Object::Enrol { device: [2; 32], until: None, name: None }]));
        assert!(needs_rank2(&[rm.clone(), Object::Freeze { device: [2; 32] }]));
        assert!(needs_rank2(&[rm, Object::Remove { device: [3; 32] }]));
    }


    #[test]
    fn what_the_confirmation_signs_is_the_removal_then_each_kept_item_once() {
        let it = |n: u8, o: Object| PlanItem { item: AddedItem { name: [n; 32], object: o, signer: PublicKey::ed25519([9; 32]) }, keepable: true, keep: false, why_not: None };
        let fr = Object::Freeze { device: [2; 32] };
        let items = vec![it(1, fr.clone()), it(2, fr.clone()), it(3, Object::Remove { device: [3; 32] })];
        let got = removal_objects([1; 32], &[], &items, &[true, true, false]);
        assert_eq!(got, vec![Object::Remove { device: [1; 32] }, fr]);
    }
}
