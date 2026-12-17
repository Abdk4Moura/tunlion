//! Which owner actions apply to a device, decided once for every client.
//!
//! The terminal's `freeze`, `unfreeze`, `rename` and `remove`, the core's
//! owner-action screens and the app's buttons all ask this one rule, which
//! reads the device's standing from [`standing_of`] and nothing else. A client
//! shows exactly [`applicable`] and a verb outside it is refused with its
//! reason before anything is asked or signed.

use tunlion_objects::DeviceKey;

use crate::access_store::{
    owner_enrolled_devices, owner_given_names, standing_of, PersistentAccessStore, Standing,
};

/// The owner actions on one device, in the order a page lists them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerVerb {
    Rename,
    Freeze,
    Unfreeze,
    Remove,
}

pub const OWNER_VERBS: [OwnerVerb; 4] = [OwnerVerb::Rename, OwnerVerb::Freeze, OwnerVerb::Unfreeze, OwnerVerb::Remove];

/// Why `verb` does not apply to a device in `standing`, or none when it does.
/// `nameable`: the device list can show the name a rename signs (the owner
/// enrolled the device, or already named it). `shown` is how the device is
/// called in the sentence. Pure.
pub fn refusal(verb: OwnerVerb, standing: Standing, nameable: bool, final_cut: bool, shown: &str) -> Option<String> {
    match verb {
        OwnerVerb::Rename => {
            (!nameable).then(|| format!("{shown} is not one of your devices, so it cannot be renamed from here"))
        }
        OwnerVerb::Freeze => match standing {
            Standing::Frozen => Some(format!("{shown} is already frozen")),
            Standing::Removed => Some(format!("{shown} is removed; there is nothing left to freeze")),
            _ => None,
        },
        OwnerVerb::Unfreeze => match standing {
            Standing::Frozen if final_cut => {
                Some(format!("{shown} was frozen with the recovery phrase (nothing lifts that): add it back as a new device"))
            }
            Standing::Frozen => None,
            Standing::Removed => Some(format!("{shown} was removed: add it back as a new device")),
            _ => Some(format!("{shown} is not frozen")),
        },
        OwnerVerb::Remove => (standing == Standing::Removed).then(|| format!("{shown} is already removed")),
    }
}

/// [`refusal`] for `device` in `ps`: its standing and nameability are read
/// here, from the signed objects, and nowhere else.
pub fn refusal_in(
    ps: &PersistentAccessStore,
    me: &DeviceKey,
    device: &DeviceKey,
    verb: OwnerVerb,
    shown: &str,
    now: u64,
) -> Option<String> {
    let standing = standing_of(ps.store(), Some(me), ps.local_state(), device, now);
    let nameable = verb != OwnerVerb::Rename
        || owner_given_names(ps.store(), Some(me), ps.local_state(), now).contains_key(device)
        || owner_enrolled_devices(ps.store(), Some(me), ps.local_state(), now).contains(device);
    // A freeze made with the recovery phrase is final: nothing lifts it.
    let final_cut = verb == OwnerVerb::Unfreeze && {
        let clock = now;
        let at = crate::access_store::effective_now(clock, ps.store(), Some(me), ps.local_state());
        let bridge = ps.bridge(Some(me), Default::default(), Default::default(), Vec::new(), clock);
        bridge.engine(at).is_cut_final(&crate::access_store::device_id(device))
    };
    refusal(verb, standing, nameable, final_cut, shown)
}

/// The owner actions that apply to `device`, in the order a page lists them.
pub fn applicable(ps: &PersistentAccessStore, me: &DeviceKey, device: &DeviceKey, now: u64) -> Vec<OwnerVerb> {
    if device == me {
        return Vec::new();
    }
    OWNER_VERBS.into_iter().filter(|v| refusal_in(ps, me, device, *v, "", now).is_none()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_standing_offers_what_can_still_be_done() {
        let offered = |s, n| OWNER_VERBS.into_iter().filter(|v| refusal(*v, s, n, false, "x").is_none()).collect::<Vec<_>>();
        use OwnerVerb::*;
        assert_eq!(offered(Standing::InMesh, true), vec![Rename, Freeze, Remove]);
        assert_eq!(offered(Standing::Outside, false), vec![Freeze, Remove]);
        assert_eq!(offered(Standing::Frozen, false), vec![Unfreeze, Remove]);
        assert_eq!(offered(Standing::Removed, true), vec![Rename]);
    }
}
