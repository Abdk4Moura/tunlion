//! Join key, my device (option B), the CLI's half: `tunlion requests` lists
//! the asks of devices that joined with a join key and asked to be one of the
//! owner's devices, and `requests approve|deny <id>` answers them.
//!
//! The approval is the owner-signed `Enrol` of exactly the asking device,
//! made with the usual owner proof after the person said yes at a terminal.
//! The decline is this device's signed answer. Nothing is ever approved
//! without a person: there is no default yes and no queued approval.
//! The rules live in `filament_peerloop::join_mine`.

use anyhow::Result;
use filament_peerloop::access_store::{device_id, now_utc_secs, PersistentAccessStore};
use filament_peerloop::join_mine::{self, words, OpenAsk};
use filament_peerloop::owner_ask::{bridged, engine_of};
use tunlion_objects::{DeviceKey, Hash};
use tunlion_owner_proof::OwnerVerifier;

use crate::exit_codes::{err, ExitKind};
use crate::ui;

/// The id `tunlion requests` shows for an ask: its hash's first 12 hex.
pub(crate) fn short_id(ask: &Hash) -> String {
    hex::encode(ask)[..12].to_string()
}

/// How this device names `dev` on an owner screen: its own name for it, in
/// quotes, else `a device`. The short key is always shown beside it.
fn name_of(dev: &DeviceKey) -> String {
    crate::access_target::petname_of(dev)
        .map(|n| format!("\"{}\"", crate::access_target::shown(&n)))
        .unwrap_or_else(|| "a device".into())
}

/// A join ask's lines as the owner reads it, cleaned for the terminal.
fn shown_ask(a: &OpenAsk) -> OpenAsk {
    OpenAsk { groups: a.groups.iter().map(|g| crate::access_target::shown(g)).collect(), ..a.clone() }
}

/// The lines `tunlion requests` adds: the join asks waiting for this owner
/// device's answer, and this device's own ask when it made one. Empty when
/// there is nothing. Read from the access store; no daemon needed.
pub(crate) fn list_lines() -> Vec<String> {
    let config_dir = crate::settings::config_dir();
    let Ok(me) = crate::overlay::overlay_pubkey_bytes() else { return Vec::new() };
    if !PersistentAccessStore::has_files(&config_dir) {
        return Vec::new();
    }
    let Ok(ps) = PersistentAccessStore::open(&config_dir) else { return Vec::new() };
    let (b, now) = bridged(ps.store(), Some(&me), ps.local_state(), now_utc_secs());
    let engine = engine_of(&b, now);
    let mut out = Vec::new();
    if engine.owner_enrolled(&device_id(&me)) {
        for a in join_mine::open_asks(ps.store(), &engine, now) {
            let a = shown_ask(&a);
            out.push(format!("  {}  {}", short_id(&a.ask), words::title(&name_of(&a.device))));
            for line in words::detail(&a) {
                out.push(format!("      {line}"));
            }
            out.push(format!("      {}", ui::paint(ui::Tone::Dim, &words::caution(&a))));
            out.push(format!(
                "      approve:  tunlion requests approve {}    decline:  tunlion requests deny {}",
                short_id(&a.ask),
                short_id(&a.ask)
            ));
        }
    }
    drop(engine);
    if let Some((filed, st)) = join_mine::mine(&config_dir, now_utc_secs()) {
        out.push(format!("  {}", words::joiner_line(&filed, st)));
    }
    out
}

/// The join ask `id` names here, if any: a full hash, or a unique prefix of
/// at least 8 hex of an open one. A request number (`7`) is never one.
pub(crate) fn resolve(id: &str) -> Option<Hash> {
    let config_dir = crate::settings::config_dir();
    let me = crate::overlay::overlay_pubkey_bytes().ok()?;
    if !PersistentAccessStore::has_files(&config_dir) {
        return None;
    }
    let ps = PersistentAccessStore::open(&config_dir).ok()?;
    let (b, now) = bridged(ps.store(), Some(&me), ps.local_state(), now_utc_secs());
    join_mine::resolve(ps.store(), &engine_of(&b, now), id, now)
}

/// Check the ask is open and this device may answer it; returns the device
/// and the exact object the approval signs, with the ask as shown.
fn open_for_answer(ps: &PersistentAccessStore, me: &DeviceKey, ask: &Hash) -> Result<(DeviceKey, tunlion_objects::Object, Option<OpenAsk>)> {
    let (b, now) = bridged(ps.store(), Some(me), ps.local_state(), now_utc_secs());
    let engine = engine_of(&b, now);
    if !engine.owner_enrolled(&device_id(me)) {
        return Err(err(ExitKind::Denied, "only one of the owner's devices answers this request"));
    }
    let (dev, object) =
        join_mine::approval(ps.store(), &engine, ask, now).map_err(|e| err(ExitKind::Denied, format!("{e:#}")))?;
    let shown = join_mine::open_asks(ps.store(), &engine, now).into_iter().find(|a| a.ask == *ask).map(|a| shown_ask(&a));
    Ok((dev, object, shown))
}

/// `tunlion requests approve <id>` for a join ask: the screen, then the
/// person types the number the joining device shows (the phone's matching
/// rule; Enter cancels, a wrong number declines), then the owner proof signs
/// exactly the asked `Enrol`. The ask is checked against the store read
/// again after the number and again after the owner proof returns, before
/// anything is recorded.
pub(crate) async fn approve(ask: Hash) -> Result<()> {
    let config_dir = crate::settings::config_dir();
    let me = crate::overlay::overlay_pubkey_bytes()?;
    let mut ps = crate::owner_proof::open_initialized_store(&config_dir, OwnerVerifier::tunlion())?;
    let (dev, object, shown) = open_for_answer(&ps, &me, &ask)?;
    if !crate::policy::interactive_allowed() {
        return Err(err(
            ExitKind::Usage,
            format!(
                "Making a device one of yours needs a person to compare its key and number. Run it in a terminal:  tunlion requests approve {}",
                short_id(&ask)
            ),
        ));
    }
    let name = name_of(&dev);
    ui::say(&words::title(&name));
    if let Some(a) = &shown {
        for line in words::detail(a) {
            ui::say(&format!("  {line}"));
        }
        ui::say(&format!("  {}", words::caution(a)));
    }
    let typed = crate::prompt_line(&format!("  {} Type it, or press Enter to cancel: ", words::NUMBER_QUESTION))?;
    let Some(picked) = parse_number(&typed) else {
        return Err(err(ExitKind::Denied, "Nothing was signed. It stays temporary."));
    };
    // The ask may have closed while the person read the screen (a decline on
    // the phone): read the store again.
    ps.reload_incremental()?;
    let (dev_now, object_now, _) = open_for_answer(&ps, &me, &ask)?;
    if dev_now != dev || object_now != object {
        return Err(err(ExitKind::Denied, "The request changed. Nothing was signed."));
    }
    if !join_mine::number_matches(&ask, picked) {
        join_mine::decline(&config_dir, &ask, now_utc_secs()).map_err(|e| err(ExitKind::Denied, format!("{e:#}")))?;
        return Err(err(ExitKind::Denied, words::WRONG_NUMBER));
    }
    let auth = crate::cli_def::OwnerAuthArgs::default();
    let recheck = |ps: &PersistentAccessStore| -> Result<()> {
        match open_for_answer(ps, &me, &ask) {
            Ok((d, o, _)) if d == dev && o == object => Ok(()),
            Ok(_) => Err(err(ExitKind::Denied, "The request changed. Nothing was published.")),
            Err(e) => Err(err(ExitKind::Denied, format!("{e:#} Nothing was published."))),
        }
    };
    crate::owner_sign::sign_now_checked(&mut ps, std::slice::from_ref(&object), me, &auth, true, recheck).await?;
    ui::say(&format!(
        "{} {} ({}) is one of your devices now",
        ui::paint(ui::Tone::Ok, "ok"),
        name,
        join_mine::short(&dev)
    ));
    Ok(())
}

/// A typed number, 10 to 99; `None` for an empty or other answer. Pure.
pub(crate) fn parse_number(typed: &str) -> Option<u8> {
    typed.trim().parse::<u8>().ok().filter(|n| (10..=99).contains(n))
}

/// `tunlion requests deny <id>` for a join ask: this device's signed decline.
pub(crate) fn deny(ask: Hash) -> Result<()> {
    let config_dir = crate::settings::config_dir();
    let dev = join_mine::decline(&config_dir, &ask, now_utc_secs()).map_err(|e| err(ExitKind::Denied, format!("{e:#}")))?;
    ui::say(&format!(
        "{} declined. {} ({}) stays temporary.",
        ui::paint(ui::Tone::Ok, "ok"),
        name_of(&dev),
        join_mine::short(&dev)
    ));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_short_id_is_twelve_hex() {
        let h: Hash = [0xab; 32];
        assert_eq!(short_id(&h), "abababababab");
    }

    #[test]
    fn only_a_two_digit_number_is_an_answer() {
        assert_eq!(parse_number(" 42\n"), Some(42));
        for no in ["", "y", "yes", "9", "100", "4 2", "-42"] {
            assert_eq!(parse_number(no), None, "{no:?}");
        }
    }
}
