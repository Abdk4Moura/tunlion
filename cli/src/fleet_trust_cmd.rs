//! `tunlion grant <subject> <cap> --on <device>` and its `revoke` twin.
//!
//! The owner device authors a grant ABOUT another of its devices. It is kept
//! here as plain local state; the daemon signs the current set about each
//! target with the owner key and delivers it over the link to that target only
//! (`Conn::roster_maintenance`). The target judges it with
//! `filament_cap::fleet_grants::judge_grant_set` and keeps it outside its
//! capability store.
//!
//! Scope, deliberately narrow: subject and target must both be devices this
//! owner certified (fleet devices), and the capability one of the plain
//! per-device ones. A route, a tag or a user-wide grant is not something one
//! device can be told about another.

use crate::exit_codes::{ExitKind, err};
use anyhow::Result;

const DISTRIBUTABLE: &[&str] = &["transfer", "shell", "mount"];

fn fleet_device_pub(name: &str, owner: &[u8; 32]) -> Result<[u8; 32]> {
    let Some(cert) = crate::device_view::device_cert_for(name) else {
        return Err(err(
            ExitKind::UnknownDevice,
            format!("no device of yours named '{name}' (it must be one you added with `tunlion add`)"),
        ));
    };
    if cert.user_pub != *owner {
        return Err(err(
            ExitKind::Usage,
            format!("'{name}' is not certified by your owner key, so it is not one of your devices"),
        ));
    }
    Ok(cert.device_pub)
}

fn operands(subject: &str, cap: &str, target: &str) -> Result<([u8; 32], [u8; 32], String)> {
    let Some(owner) = crate::load_owner_key() else {
        crate::bail_usage!(
            "`--on` is for the owner device (the one you ran `tunlion init` on): only the owner key can grant on another device"
        );
    };
    let cap = cap.trim().to_ascii_lowercase();
    if !DISTRIBUTABLE.contains(&cap.as_str()) {
        crate::bail_usage!(
            "`--on` grants one of: {}. '{cap}' is not something one device can be told about another",
            DISTRIBUTABLE.join(", ")
        );
    }
    let owner_pub = owner.public_key_bytes();
    let subject_pub = fleet_device_pub(subject, &owner_pub)?;
    let target_pub = fleet_device_pub(target, &owner_pub)?;
    if subject_pub == target_pub {
        crate::bail_usage!("'{subject}' and '{target}' are the same device");
    }
    Ok((subject_pub, target_pub, cap))
}

/// The end in force for an owner-authored grant: None when there is none,
/// Some(None) when it has no end, Some(Some(t)) when it ends at t. Pure.
pub(crate) fn authored_end(authored: &[serde_json::Value], target_pub: &[u8; 32], subject_pub: &[u8; 32], cap: &str) -> Option<Option<u64>> {
    let (t, s) = (hex::encode(target_pub), hex::encode(subject_pub));
    authored
        .iter()
        .find(|g| g["target_pub"].as_str() == Some(t.as_str()) && g["subject_pub"].as_str() == Some(s.as_str()) && g["cap"].as_str() == Some(cap))
        .map(|g| g["expires"].as_u64().filter(|e| *e != 0))
}

/// `grant <subject> <cap> --on <target> [--for ...]`. The access is to
/// `target`, not to this device, so "ends follows consent" applies: the owner
/// may shorten a grant it made there, but a later end (or none, which is what
/// a plain `grant --on` means) over a grant that has an end is the target's to
/// give, and is refused with nothing changed.
pub(crate) fn grant_on(subject: &str, cap: &str, target: &str, end: Option<crate::grant_end::End>) -> Result<()> {
    use crate::grant_end::{change, verdict, End, Verdict};
    let (subject_pub, target_pub, cap) = operands(subject, cap, target)?;
    let store = crate::devices_store::store();
    let end = end.unwrap_or(End::Never);
    if let Some(current) = authored_end(&store.fleet_grants_authored(), &target_pub, &subject_pub, &cap) {
        if verdict(false, change(current, end)) == Verdict::Ask {
            let now_ends = current
                .map(|t| format!("still ends {}", filament_peerloop::consent::format_approval_expiry(t)))
                .unwrap_or_default();
            return Err(err(
                ExitKind::Usage,
                format!(
                    "needs consent: a later end for '{subject}' on '{target}' is '{target}''s to give, not this device's. \
                     Nothing was changed; the grant {now_ends}. An earlier end applies from here"
                ),
            ));
        }
    }
    store.fleet_grant_add(&target_pub, &subject_pub, &cap, end.at().unwrap_or(0))?;
    let weight = if cap == "shell" {
        " OWNER-EQUIVALENT on that device: they can act as you there."
    } else {
        ""
    };
    let until = match end {
        End::At(t) => [" until", &filament_peerloop::consent::format_approval_expiry(t)].join(" "),
        End::Never => String::new(),
    };
    crate::outln!("granted '{cap}' to '{subject}' on '{target}'{until}.{weight}");
    crate::ui::say(&format!(
        "  signed with your owner key and delivered to '{target}' while this device's `tunlion up` is linked to it; a deny recorded on '{target}' still wins"
    ));
    // This device cannot know the target's own fleet.owner_grants, so say what
    // it takes there rather than claim the grant is in force.
    crate::ui::say(&format!("  {}", takes_effect_note(&cap, target)));
    Ok(())
}

/// The one line `grant --on` prints about the target's `fleet.owner_grants`.
pub(crate) fn takes_effect_note(cap: &str, target: &str) -> String {
    if cap == "shell" {
        format!(
            "takes effect only if '{target}' allows owner shell grants: on '{target}', `tunlion set fleet.owner_grants all` (default: files)"
        )
    } else {
        format!(
            "takes effect only if '{target}' allows owner {cap} grants (its default, fleet.owner_grants=files, does; off refuses them)"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::takes_effect_note;

    /// `--on` follows consent: only an earlier end (or the same one) is the
    /// owner's to write; a later end or no end over a bounded grant is not.
    #[test]
    fn an_owner_grant_on_another_device_only_shortens_by_itself() {
        use crate::grant_end::{change, verdict, End, Verdict};
        let (t, s) = ([1u8; 32], [2u8; 32]);
        let authored = vec![
            serde_json::json!({"target_pub": hex::encode(t), "subject_pub": hex::encode(s), "cap": "shell", "expires": 1000}),
            serde_json::json!({"target_pub": hex::encode(t), "subject_pub": hex::encode(s), "cap": "mount", "expires": 0}),
        ];
        let shell = super::authored_end(&authored, &t, &s, "shell");
        assert_eq!(shell, Some(Some(1000)));
        assert_eq!(super::authored_end(&authored, &t, &s, "mount"), Some(None), "0 is no end");
        assert_eq!(super::authored_end(&authored, &s, &t, "shell"), None, "no grant the other way");
        let v = |c: Option<Option<u64>>, e| verdict(false, change(c.unwrap(), e));
        assert_eq!(v(shell, End::At(500)), Verdict::Apply, "earlier");
        assert_eq!(v(shell, End::At(1000)), Verdict::Apply, "same");
        assert_eq!(v(shell, End::At(2000)), Verdict::Ask, "later");
        assert_eq!(v(shell, End::Never), Verdict::Ask, "never, and a plain grant --on");
        assert_eq!(v(Some(None), End::At(10)), Verdict::Apply, "an end on an unbounded grant narrows");
        assert_eq!(v(Some(None), End::Never), Verdict::Apply);
    }

    #[test]
    fn grant_on_says_the_target_decides_without_claiming_it_applies() {
        let shell = takes_effect_note("shell", "charlie");
        assert!(shell.contains("takes effect only if 'charlie' allows"));
        assert!(shell.contains("fleet.owner_grants all"));
        for cap in ["transfer", "mount"] {
            let n = takes_effect_note(cap, "charlie");
            assert!(n.contains(&format!("allows owner {cap} grants")), "{n}");
            assert!(n.contains("fleet.owner_grants=files"));
        }
        for n in [shell, takes_effect_note("mount", "x")] {
            assert!(!n.contains('\u{2014}') && !n.contains('\u{2013}'), "no dashes: {n}");
        }
    }
}

pub(crate) fn revoke_on(subject: &str, cap: &str, target: &str) -> Result<()> {
    let (subject_pub, target_pub, cap) = operands(subject, cap, target)?;
    let removed = crate::devices_store::store().fleet_grant_remove(&target_pub, &subject_pub, &cap)?;
    if !removed {
        return Err(err(
            ExitKind::Usage,
            format!("'{subject}' holds no '{cap}' grant on '{target}' from this device"),
        ));
    }
    crate::outln!("revoked '{cap}' from '{subject}' on '{target}'.");
    crate::ui::say(&format!(
        "  '{target}' drops it on the next delivery from this device's `tunlion up`; if they cannot reach each other, it lapses when the last delivered set expires (at most {} minutes)",
        crate::roster::roster_ttl_secs().div_ceil(60)
    ));
    Ok(())
}
