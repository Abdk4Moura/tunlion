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
        .map(|n| format!("\"{}\"", crate::access_target::prompt_name(&n)))
        .unwrap_or_else(|| "a device".into())
}

/// The title every surface shows for a join ask, and the Touch ID prompt: the
/// name this device has for it between quotes, else "the new device". Never
/// key digits; the key the device shows is in the detail line. The name is
/// cleaned of quotes and invisible characters so it cannot add words.
pub(crate) fn prompt_title(dev: &DeviceKey) -> String {
    title_from(dev, crate::access_target::petname_of(dev).as_deref())
}

/// [`prompt_title`] from the name already looked up. Pure. A name the
/// prompt cleaning changed (a '?' where a look-alike or invisible
/// character was) shows the short key beside it, so the person can
/// recognise the actual device behind the cleaned spelling.
pub(crate) fn title_from(dev: &DeviceKey, name: Option<&str>) -> String {
    match name.map(crate::access_target::prompt_name).filter(|n| !n.is_empty()) {
        Some(n) => {
            let changed = name.is_some_and(|orig| orig != n);
            if changed {
                format!("Make \"{n}\" ({}) one of your devices", join_mine::short(dev))
            } else {
                format!("Make \"{n}\" one of your devices")
            }
        }
        None => "Make the new device one of your devices".to_string(),
    }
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
            out.push(format!("  {}  {}", short_id(&a.ask), prompt_title(&a.device)));
            for line in words::detail(&a, &name_of(&a.device)) {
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

/// The join asks as `requests --json` carries them: no number, which the
/// person reads on the joining device and types.
pub(crate) fn rows() -> Vec<crate::api_types::JoinAskRow> {
    let config_dir = crate::settings::config_dir();
    let Ok(me) = crate::overlay::overlay_pubkey_bytes() else { return Vec::new() };
    if !PersistentAccessStore::has_files(&config_dir) {
        return Vec::new();
    }
    let Ok(ps) = PersistentAccessStore::open(&config_dir) else { return Vec::new() };
    let (b, now) = bridged(ps.store(), Some(&me), ps.local_state(), now_utc_secs());
    let engine = engine_of(&b, now);
    if !engine.owner_enrolled(&device_id(&me)) {
        return Vec::new();
    }
    join_mine::open_asks(ps.store(), &engine, now)
        .iter()
        .map(|a| {
            let a = shown_ask(a);
            row_of(&a, crate::access_target::petname_of(&a.device).as_deref())
        })
        .collect()
}

/// One ask as a `--json` row. Pure but for the petname lookup.
fn row_of(a: &OpenAsk, name: Option<&str>) -> crate::api_types::JoinAskRow {
    crate::api_types::JoinAskRow {
        id: short_id(&a.ask),
        device: name.map(crate::access_target::prompt_name),
        key: join_mine::short(&a.device),
        title: title_from(&a.device, name),
        detail: words::detail(
            a,
            &name.map(|n| format!("\"{}\"", crate::access_target::prompt_name(n))).unwrap_or_else(|| "a device".into()),
        ),
        expires_at: a.expires_at,
    }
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
    ui::say(&prompt_title(&dev));
    if let Some(a) = &shown {
        for line in words::detail(a, &name) {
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

/// A join ask is answered (approved or declined) only from the owner's own
/// session: a served shell with a pty could otherwise type the number and
/// reach the owner-device file key's prompt. Run before either answer. Pure
/// in `marked`.
pub(crate) fn served_gate(marked: bool) -> Result<()> {
    crate::lockdown_off::served_refusal(marked, SERVED_REFUSAL)
}

/// [`served_gate`] for this process.
pub(crate) fn refuse_served() -> Result<()> {
    served_gate(crate::lockdown_off::served_marked())
}

/// What a served session may not do: make a device one of the owner's.
const SERVED_REFUSAL: &str = "refused: a device is made one of yours only from the owner's own session, not from a served one";

/// `requests approve <id> --json`: the window's path, with no terminal. One
/// line on stdin, `<id> <number>`: the ask's id as the person was shown it and
/// the number the joining device shows. Then the same as at a terminal: a
/// wrong number declines, the ask is read again after the number and again
/// after the owner proof, and the owner proof runs in the order of every
/// other owner action with no terminal (the phone first, then Touch ID or
/// Windows Hello, whose prompt names the device). Never the recovery phrase.
pub(crate) async fn approve_json(ask: Hash) -> Result<()> {
    refuse_served()?;
    let config_dir = crate::settings::config_dir();
    let me = crate::overlay::overlay_pubkey_bytes()?;
    let mut ps = crate::owner_proof::open_initialized_store(&config_dir, OwnerVerifier::tunlion())?;
    let (dev, object, _) = open_for_answer(&ps, &me, &ask)?;
    let mut line = String::new();
    std::io::BufRead::read_line(&mut std::io::stdin().lock(), &mut line)?;
    let Some(picked) = parse_answer(&line, &ask) else {
        return Err(err(ExitKind::Usage, "give the ask's id and the number it shows on one line: <id> <number>. Nothing was signed."));
    };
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
    crate::ui::json_out(&serde_json::json!({
        "ok": true,
        "action": "join-approve",
        "id": short_id(&ask),
        "device": crate::access_target::petname_of(&dev).map(|n| crate::access_target::prompt_name(&n)),
        "key": join_mine::short(&dev),
    }));
    Ok(())
}

/// The stdin line `<id> <number>`: the id must be the ask being answered
/// (its 12 hex, or the full hash) and the number two digits. Pure.
pub(crate) fn parse_answer(line: &str, ask: &Hash) -> Option<u8> {
    let mut it = line.split_whitespace();
    let (id, number) = (it.next()?, it.next()?);
    if it.next().is_some() {
        return None;
    }
    let full = hex::encode(ask);
    if id.len() < 12 || !full.starts_with(&id.to_ascii_lowercase()) {
        return None;
    }
    parse_number(number)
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
    fn the_stdin_line_names_the_ask_and_gives_a_number() {
        let ask: Hash = [0xab; 32];
        assert_eq!(parse_answer("abababababab 42\n", &ask), Some(42));
        assert_eq!(parse_answer(&format!("{} 17", hex::encode(ask)), &ask), Some(17));
        for no in ["", "abababababab", "abababababab 9", "cdcdcdcdcdcd 42", "abab 42", "abababababab 42 7", "42"] {
            assert_eq!(parse_answer(no, &ask), None, "{no:?}");
        }
    }

    #[test]
    fn a_served_session_answers_no_join_ask_either_way() {
        // Approve and decline both go through the one gate the dispatcher runs
        // first; a marked process is refused, an unmarked one is not.
        let e = served_gate(true).unwrap_err();
        assert_eq!(crate::exit_codes::classify(&e), ExitKind::Denied);
        assert!(e.to_string().contains("served one"));
        assert!(served_gate(false).is_ok());
    }

    #[test]
    fn a_hostile_name_cannot_add_words_to_the_prompt() {
        let dev: DeviceKey = [9; 32];
        let t = |name: &str| {
            let n = crate::access_target::prompt_name(name);
            format!("{n}")
        };
        // Quotes, zero-width and byte-order characters are the visible mark.
        assert_eq!(t("work-mac\" (key 1a2b3c4d), re-adding \"work-mac"), "work-mac? (key 1a2b3c4d), re-adding ?work-mac");
        assert_eq!(t("wor\u{200b}k\u{feff}-mac\u{2060}"), "wor?k?-mac?");
        assert_eq!(t("a\u{201c}b\u{201d}"), "a?b?");
        // The title names it in words; a name the cleaning changed also
        // shows the short key beside it. The name cannot add words.
        let title = title_from(&dev, None);
        assert_eq!(title, "Make the new device one of your devices");
        let named = title_from(&dev, Some("work-mac\" (key 1a2b3c4d), re-adding \"work-mac"));
        assert_eq!(named.matches('"').count(), 2, "only the label's own quotes: {named}");
        assert!(named.starts_with("Make \"work-mac? ") && named.contains(&format!("({})", join_mine::short(&dev))) && named.ends_with(") one of your devices"), "{named}");
        let plain = title_from(&dev, Some("work-mac"));
        assert_eq!(plain, "Make \"work-mac\" one of your devices", "unchanged names show no key: {plain}");
        let k = join_mine::short(&dev);
        assert!(!title.contains(&k[..4]), "{title}");
        // The detail names it in words, then the key the device shows.
        let a = OpenAsk { ask: [0xab; 32], device: dev, groups: vec!["ci".into()], made_at: 100, expires_at: 3700, number: 42 };
        let detail = row_of(&a, None).detail;
        assert!(detail[0].starts_with("A device joined with a join key for ci") && detail[0].ends_with(&format!("It shows the key {k}.")), "{detail:?}");
        assert!(row_of(&a, Some("lab")).detail[0].starts_with("\"lab\" joined"), "{detail:?}");
    }

    #[test]
    fn a_json_row_never_carries_the_number() {
        let a = OpenAsk { ask: [0xab; 32], device: [7; 32], groups: vec!["ci".into()], made_at: 100, expires_at: 3700, number: 42 };
        let row = row_of(&a, None);
        assert_eq!(row.id, "abababababab");
        let text = serde_json::to_string(&row).unwrap();
        assert!(!text.contains("42"), "{text}");
        assert_eq!(row.title, "Make the new device one of your devices");
    }

    #[test]
    fn only_a_two_digit_number_is_an_answer() {
        assert_eq!(parse_number(" 42\n"), Some(42));
        for no in ["", "y", "yes", "9", "100", "4 2", "-42"] {
            assert_eq!(parse_number(no), None, "{no:?}");
        }
    }
}
