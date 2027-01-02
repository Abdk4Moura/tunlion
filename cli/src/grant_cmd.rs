//! `tunlion grant`, `tunlion grants`, `tunlion revoke` and `tunlion never`
//! (docs/design/access.md sections 2, 3 and 5).
//!
//! A grant on this device, a revoke of a grant on it or signed by it, and
//! this device's own never switch are device layer: this device signs them,
//! or sets them locally. Anything on another device, a group or everything
//! needs owner proof (see [`crate::owner_sign`]). A remote never can only be
//! switched on; only the device itself switches its never off.

use std::collections::BTreeMap;

use anyhow::Result;
use filament_peerloop::access_store::{GrantRow, PersistentAccessStore, device_id, grant_rows, hash_id, now_utc_secs};
use serde_json::{Value, json};
use tunlion_objects::{DeviceKey, Grant, GrantVerb, Grantee, Hash, Object, Target, Verb};
use tunlion_owner_proof::OwnerVerifier;

use crate::access_target::{is_device_layer, label, parse_grantee, parse_target, resolve_device};
use crate::cli_def::OwnerAuthArgs;
use crate::exit_codes::{ExitKind, err};
use crate::owner_proof::{confirm_yes_no, describe_object, open_initialized_store, parse_grant_verb, parse_use_verb};
use crate::owner_sign::{self, Mode};
use crate::{bail_usage, ui};

/// When a grant ends: `never`/`revoked` (no end), a duration (`7d`, `2h`) or
/// a date (`2026-12-31`, `"2026-12-31 18:00"`, UTC). Pure.
pub(crate) fn grant_until(raw: Option<&str>, now: u64) -> Result<Option<u64>> {
    let Some(raw) = raw else { return Ok(None) };
    let t = raw.trim().to_ascii_lowercase();
    if t == "never" || t == "revoked" {
        return Ok(None);
    }
    // An absolute time in Unix seconds (scripts).
    if !t.is_empty() && t.chars().all(|c| c.is_ascii_digit()) {
        return match t.parse::<u64>() {
            Ok(end) if end > now => Ok(Some(end)),
            _ => bail_usage!("--until {raw}: that time has already passed"),
        };
    }
    if let Some(secs) = crate::ask_window::duration_secs(&t) {
        return Ok(Some(now.saturating_add(secs)));
    }
    match crate::ask_window::parse_until(&t, now) {
        Some(end) if end > now => Ok(Some(end)),
        Some(_) => bail_usage!("--until {raw}: that time has already passed"),
        None => bail_usage!("--until {raw}: use never, a duration such as 7d or 2h, or a date such as 2026-12-31 (UTC)"),
    }
}

fn verb_text(v: &GrantVerb) -> String {
    match v {
        GrantVerb::Use(v) => filament_peerloop::owner_words::verb_action(v).into(),
        GrantVerb::Connect => "connect".into(),
        GrantVerb::Route(p) => format!("route {}/{}", p.addr(), p.len()),
    }
}

/// The refusal for switching another device's never off: only that device
/// can, named there by its key name (a known gap: its own name there is not
/// known here). Pure.
pub(crate) fn never_off_elsewhere(label: &str, dev: &DeviceKey, verb: &str) -> String {
    format!(
        "only {label} itself switches its never off: run `tunlion never {} {verb} --off` there",
        filament_peerloop::device_ref::DeviceRef::for_key(dev, None).key_name
    )
}

/// How a refusal says to bring a device into the mesh: the one way in, which
/// is the same for every device (`add --for device` there, `join` on it). Pure.
pub(crate) fn enrol_hint(name: Option<&str>) -> String {
    match name {
        Some(n) => format!("`tunlion add --for device`, then `tunlion join <code>` on {}", crate::refusal::word(n)),
        None => "`tunlion add --for device`, then `tunlion join <code>` on the device with the full key above".to_string(),
    }
}

use filament_peerloop::owner_words::grant_verb_name as grant_verb_word;

fn grantee_text(g: &Grantee) -> String {
    match g {
        Grantee::Device(d) => label(d),
        Grantee::Group(n) => format!("group {}", crate::access_target::group_label(n)),
        Grantee::All => "everyone".into(),
        Grantee::Mesh(m) if crate::access_target::own_mesh().as_ref() == Some(m) => filament_peerloop::owner_words::OWN_DEVICES.into(),
        Grantee::Mesh(m) => format!("mesh {}", &hash_id(m)[..12]),
        Grantee::Default => "@default".into(),
        Grantee::Pattern(p) => p.clone(),
    }
}

fn target_text(t: &Target) -> String {
    match t {
        Target::Device(d) => label(d),
        Target::All => "all devices".into(),
        Target::Group(n) => format!("group {}", crate::access_target::group_label(n)),
        Target::Service(d, s) => format!("{}/{s}", label(d)),
        Target::ServiceGroup(n) => format!("services in {}", crate::access_target::group_label(n)),
        Target::Default => "@default".into(),
        Target::Pattern(p) => p.clone(),
    }
}

fn until_text(u: Option<u64>) -> String {
    match u {
        Some(t) => format!("until {}", crate::ask_window::end_text(t)),
        None => "until revoked".into(),
    }
}

/// "from laptops may open a shell on servers until revoked".
pub(crate) fn grant_text(g: &Grant) -> String {
    crate::access_target::shown(&format!("{} {}", grant_lead(g), until_text(g.until)))
}

/// A grant's words up to its end: "from laptops may open a shell on servers".
fn grant_lead(g: &Grant) -> String {
    format!(
        "from {} may {} on {}{}",
        grantee_text(&g.from),
        verb_text(&g.verb),
        target_text(&g.target),
        filament_peerloop::owner_words::accounts_words(&g.accounts)
    )
}

/// The one device and verb a grant lets in on THIS device, when it names
/// exactly that: only then is there one end the engine holds it to.
fn one_device_here(g: &Grant, me: &DeviceKey) -> Option<(DeviceKey, Verb)> {
    match (&g.from, &g.verb, &g.target) {
        (Grantee::Device(d), GrantVerb::Use(v), Target::Device(t)) if t == me => Some((*d, *v)),
        _ => None,
    }
}

/// What a signed grant's confirmation says. A grant to one device on this
/// device leads with the end that applies
/// ([`filament_peerloop::consent::access_end_words`]: a grant never outlasts
/// the device's own access here); any other rule is said as written
/// ([`grant_text`]). `held`: the engine's answer for that device now. Pure.
pub(crate) fn granted_text(g: &Grant, me: &DeviceKey, held: Option<Option<u64>>) -> String {
    match one_device_here(g, me) {
        // Only the words from the store are capped and cleaned: the end
        // sentence is this program's own, and a cap must never cut it.
        Some(_) => format!(
            "{} {}",
            crate::access_target::shown(&grant_lead(g)),
            filament_peerloop::consent::access_end_words(g.until, held).trim_end_matches('.')
        ),
        None => grant_text(g),
    }
}

/// [`granted_text`] for a grant just written to `ps`.
fn granted_text_in(ps: &PersistentAccessStore, g: &Grant, me: &DeviceKey) -> String {
    let held = one_device_here(g, me).and_then(|(d, v)| {
        filament_peerloop::access_gate::held_until_in(ps, *me, d, filament_peerloop::access_store::convert_verb(v), now_utc_secs())
    });
    granted_text(g, me, held)
}

/// `--on builder,root@device`: the accounts before the first `@`, the target
/// after it. No `@` names no accounts (the device's default account), and
/// neither does a leading one: `@all` and `@default` are targets, and
/// `root@@all` is root on every device. An account name has no `@`. Pure.
fn split_on(on: Option<&str>) -> (Option<&str>, Option<&str>) {
    match on.and_then(|o| o.split_once('@')).filter(|(accounts, _)| !accounts.is_empty()) {
        Some((accounts, target)) => (Some(accounts), Some(target)),
        None => (None, on),
    }
}

/// What a shell grant on this device prints when it is an owner device.
pub(crate) const PRIMARY_SHELL_LINE: &str =
    "This is your primary device. A shell here can act as you, e.g. approve devices.";

/// The one line a shell grant on an owner device prints after "ok grant":
/// who may now open a shell there, in names, never keys. `None` for any other
/// grant. Pure but for the names this device gave.
pub(crate) fn owner_shell_warning(
    g: &Grant,
    me: &DeviceKey,
    covers_owner: impl Fn(&Target) -> bool,
) -> Option<String> {
    if !matches!(&g.verb, GrantVerb::Use(Verb::Shell)) || !covers_owner(&g.target) {
        return None;
    }
    let named = |d: &DeviceKey, none: &str| crate::access_target::petname_of(d).unwrap_or_else(|| none.to_string());
    let who = match &g.from {
        Grantee::Device(d) => named(d, "that device"),
        Grantee::Group(n) => format!("every device in group {}", crate::access_target::group_label(n)),
        Grantee::All => "every device".into(),
        Grantee::Mesh(m) if crate::access_target::own_mesh().as_ref() == Some(m) => "every one of your own devices".into(),
        Grantee::Mesh(_) => "every device in that mesh".into(),
        Grantee::Default => "every device in no group".into(),
        Grantee::Pattern(p) => format!("every device matching {p}"),
    };
    let (on, account) = match &g.target {
        // On this device, who may, then the owner's words on what a shell
        // on the primary device means.
        Target::Device(t) if t == me => {
            let line = crate::access_target::shown(&format!("{who} may open a shell on this device as you."));
            return Some(format!("{line}\n  {PRIMARY_SHELL_LINE}"));
        }
        Target::Device(t) => (named(t, "that primary device"), "its user"),
        Target::All => ("primary devices".to_string(), "their users"),
        Target::Group(n) => (format!("primary devices in group {}", crate::access_target::group_label(n)), "their users"),
        Target::Default => ("primary devices in no group".to_string(), "their users"),
        Target::Pattern(p) => (format!("primary devices matching {p}"), "their users"),
        _ => return None,
    };
    // "may" carries the conditionality: another rule (a freeze, a never switch,
    // an ended grant) can still refuse. Short for the common shapes; a long
    // group name plus a long petname can still reach the 120-character display
    // bound, which cuts the tail.
    Some(crate::access_target::shown(&format!("{who} may open a shell on {on} as {account}.")))
}

/// Is `d` one of the owner's own devices, as the engine sees it now?
fn owner_enrolled_here(ps: &PersistentAccessStore, me: &DeviceKey, d: &DeviceKey) -> bool {
    let now = now_utc_secs();
    let b = ps.bridge(Some(me), BTreeMap::new(), BTreeMap::new(), Vec::new(), now);
    b.engine(now).owner_enrolled(&device_id(d))
}

/// Whether the grant target covers an owner device, as the engine sees it now.
fn covers_owner_device(ps: &PersistentAccessStore, me: &DeviceKey, target: &Target) -> bool {
    let target = match target {
        Target::Service(..) | Target::ServiceGroup(_) => return false,
        t => filament_peerloop::access_store::convert_target(t),
    };
    let now = now_utc_secs();
    let b = ps.bridge(Some(me), BTreeMap::new(), BTreeMap::new(), Vec::new(), now);
    let e = b.engine(now);
    e.target_has_owner_device(&target)
}

fn say_warning(warning: Option<String>, json_out: bool) {
    if let (Some(w), false) = (warning, json_out) {
        ui::say(&format!("  {}", ui::paint(ui::Tone::Warn, &w)));
    }
}

fn self_dev() -> Result<DeviceKey> {
    crate::overlay::overlay_pubkey_bytes()
}

/// The words a rule command was given, before anything reads them as a
/// selector: `who verb` plus any `more` a shell made of an unquoted `*`
/// (on either side). Returns (who, verb), or the refusal that says to quote
/// it. Pure but for `is_file` and `known`.
pub(crate) fn rule_words(
    who: String,
    verb: String,
    more: Vec<String>,
    on: Option<&str>,
    is_file: impl Fn(&str) -> bool,
    known: impl Fn(&str) -> bool,
) -> Result<(String, String)> {
    if more.is_empty() {
        return Ok((who, verb));
    }
    // `--on *`: the first file went to --on, the rest arrived after the verb.
    if let Some(o) = on {
        let side: Vec<String> = std::iter::once(o.to_string()).chain(more.iter().cloned()).collect();
        if let Some(why) = crate::access_target::star_refusal(&side, &is_file, &known) {
            bail_usage!("{why}");
        }
    }
    let mut words = vec![who, verb];
    words.extend(more);
    let verb = words.pop().unwrap_or_default();
    if let Some(why) = crate::access_target::star_refusal(&words, &is_file, &known) {
        bail_usage!("{why}");
    }
    bail_usage!("a rule takes one <who> and one <verb>; got {} words before {verb}: quote a pattern such as 'web-*'", words.len())
}

/// Is `w` a device or a group this store knows (so not a shell's file name)?
pub(crate) fn known_word(store: &tunlion_objects::Store, w: &str) -> bool {
    let words = crate::access_target::Words::of(store);
    words.device_groups.contains_key(w) || words.service_groups.contains_key(w) || resolve_device(w, store).is_ok()
}

/// `tunlion grant <who> <verb> [--on <what>] [--until <when>] [--preview]`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn grant_cmd(
    from: String,
    verb: String,
    more: Vec<String>,
    on: Option<String>,
    until: Option<String>,
    preview: bool,
    auth: OwnerAuthArgs,
    json_out: bool,
    yes: bool,
) -> Result<()> {
    // What can be checked without any state is checked first: a bad verb or
    // end is a usage error (exit 2) on any device. Only words a shell made of
    // an unquoted `*` need the store to tell apart, so they wait for it.
    let now = now_utc_secs();
    // The asked length, as typed, for a route asked of the owner.
    let until_raw = until.clone();
    let checked = match more.is_empty() {
        true => Some((parse_grant_verb(&verb)?, grant_until(until.as_deref(), now)?)),
        false => None,
    };
    let config_dir = crate::settings::config_dir();
    let me = self_dev()?;
    let mut ps = open_initialized_store(&config_dir, OwnerVerifier::tunlion())?;
    crate::access_target::set_group_labels(ps.store());
    let (from, verb) = rule_words(from, verb, more, on.as_deref(), crate::access_target::file_here, |w| known_word(ps.store(), w))?;
    let (verb, until) = match checked {
        Some(c) => c,
        None => (parse_grant_verb(&verb)?, grant_until(until.as_deref(), now)?),
    };
    let (accounts_spec, on_target) = split_on(on.as_deref());
    let words = crate::access_target::Words::of(ps.store());
    let from_g = crate::access_target::parse_who(&from, ps.store(), &words)?;
    let accounts = match accounts_spec {
        None => None,
        Some(spec) => {
            let accounts = match filament_peerloop::owner_plan::parse_accounts(spec) {
                Ok(a) => a,
                Err(e) => bail_usage!("{e}"),
            };
            let owner_device = match &from_g {
                Grantee::Device(d) => owner_enrolled_here(&ps, &me, d),
                Grantee::All => true,
                _ => false,
            };
            if let Some(why) = filament_peerloop::owner_plan::accounts_refusal(&verb, &accounts, owner_device) {
                bail_usage!("{why}");
            }
            Some(accounts)
        }
    };
    let mut grant = filament_peerloop::owner_plan::grant_object(
        from_g,
        verb,
        crate::access_target::parse_on(on_target, me, ps.store(), &words)?,
        until,
        None,
        accounts,
    );
    if matches!(grant.verb, GrantVerb::Route(_)) && !matches!(grant.target, Target::Device(_)) {
        bail_usage!("a route grant is on one device (the router): --on <device>");
    }
    if let Some(why) = crate::access_target::kind_refusal(&grant.verb, &grant.target) {
        bail_usage!("{why}");
    }
    // A group this rule names for the first time is made with it.
    let mut objects = words.makes.take();
    objects.push(Object::Grant(grant.clone()));
    // A device has one exit node: an exit grant replaces the one it holds,
    // revoked in the same owner proof, never added beside it.
    let replaced: Vec<GrantRow> =
        filament_peerloop::owner_plan::exit_grants_replaced(&grant_rows(ps.store(), Some(&me), ps.local_state(), now), &grant).into_iter().cloned().collect();
    objects.extend(replaced.iter().map(|r| Object::Revoke { grant: r.name }));
    if preview {
        return crate::rules_cmd::print_preview(&ps, &me, &objects, &crate::rules_cmd::grant_sentence(&grant), json_out);
    }
    // A route for this device on another router, asked where no owner key
    // is held: the owner is asked instead (a signed request), never a dead end.
    if let (GrantVerb::Route(p), Grantee::Device(who), Target::Device(router)) = (&grant.verb, &grant.from, &grant.target) {
        let path = route_ask_path(*who == me && *router != me, owner_proof_here(&config_dir, &ps), crate::policy::interactive_allowed() && !json_out, yes);
        if path != AskPath::NotAsked {
            let (p, router) = (*p, *router);
            drop(ps);
            return ask_owner_for_route(path, router, p, until_raw.as_deref(), json_out).await;
        }
    }
    let device_layer = is_device_layer(&grant.target, &me);
    let queued_enrols = queued_enrolments(&config_dir)?;
    attach_intro(&mut grant, ps.store(), ps.local_state(), me, device_layer, &queued_enrols, now)?;
    let text = grant_text(&grant);
    let warning = owner_shell_warning(&grant, &me, |t| covers_owner_device(&ps, &me, t));
    let object = Object::Grant(grant.clone());
    if filament_peerloop::owner_plan::signs_as_device(&grant, device_layer, objects.len()) {
        let signed = owner_sign::sign_as_device(&mut ps, object).await?;
        report_signed("grant", &granted_text_in(&ps, &grant, &me), signed.hash(), "this device", json_out)?;
        say_warning(warning, json_out);
        return Ok(());
    }
    if let Some(signed) = through_the_ceremony(
        &mut ps,
        objects,
        me,
        &auth,
        json_out,
        yes,
        "grant",
        &text,
        {
            let mut say = grant_screen(&grant, &text, device_layer);
            say.extend(replaced.iter().map(|r| {
                format!("  This replaces its exit node now: {} (revoked with this grant).", grant_text(&r.grant))
            }));
            if let (GrantVerb::Route(p), Target::Device(router)) = (&grant.verb, &grant.target) {
                let facts = router_facts(router, &me).await;
                say.extend(route_notes(&format!("{}/{}", p.addr(), p.len()), &label(router), facts.as_ref()));
            }
            say
        },
        "  Sign it now?",
    )
    .await?
    {
        report_signed("grant", &granted_text_in(&ps, &grant, &me), signed.hash(), "owner proof", json_out)?;
        say_warning(warning, json_out);
    }
    Ok(())
}

/// What the owner reads before signing a grant with owner proof. An exit
/// route says plainly what it does (all traffic, not one network) and that
/// it takes a passkey, Touch ID or the phrase; the question then defaults to
/// no ([`through_the_ceremony`]), so it is confirmed only by an explicit yes.
fn grant_screen(grant: &Grant, text: &str, device_layer: bool) -> Vec<String> {
    let mut say = vec![format!("Grant {text}?")];
    if filament_peerloop::owner_plan::needs_rank2_signer(&[Object::Grant(grant.clone())]) {
        say.push("  This is an EXIT route: ALL internet traffic of the devices it names goes out through the router, not one network.".into());
        say.push("  It needs a passkey, Touch ID or the recovery phrase; the owner key in a file cannot sign it.".into());
    } else if matches!(grant.verb, GrantVerb::Route(_)) && device_layer {
        say.push("  A route grant needs owner proof even on the router: the devices that use the route trust only an owner signature.".into());
    } else {
        say.push("  This is not this device's own access, so it needs owner proof.".into());
    }
    say
}

/// What `grant <this device> route:<cidr> --on <router>` does on a device
/// that holds no owner key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AskPath {
    /// Not that case: the grant goes on as typed.
    NotAsked,
    /// File the ask (`--yes`).
    File,
    /// A person at the terminal: offer to ask the owner.
    Offer,
    /// No one to ask: refuse (exit 4) with how to ask.
    Refuse,
}

/// Whether this device can give owner proof now: an owner key held here
/// (the device key or Touch ID), or a phone that can receive the ask.
fn owner_proof_here(dir: &std::path::Path, ps: &PersistentAccessStore) -> bool {
    filament_peerloop::owner_authority::owner_authority_in(dir, Some(ps)).holds_authority_here() || crate::phone_ask::phone_can_receive(dir)
}

/// [`owner_proof_here`] for this config dir, read now; false without a store.
pub(crate) fn owner_proof_here_now() -> bool {
    let dir = crate::settings::config_dir();
    // A look writes nothing: no store, nothing opened (a fresh directory
    // stays empty).
    PersistentAccessStore::has_files(&dir) && PersistentAccessStore::open_shared(&dir).is_ok_and(|ps| owner_proof_here(&dir, &ps))
}

/// [`AskPath`] for a grant: `route_for_me` (a route grant for this device on
/// another device), `owner_here` (this device can give owner proof: a key here or a phone),
/// `person` (a terminal, no `--json`), `yes`. Pure.
pub(crate) fn route_ask_path(route_for_me: bool, owner_here: bool, person: bool, yes: bool) -> AskPath {
    match (route_for_me && !owner_here, yes, person) {
        (false, _, _) => AskPath::NotAsked,
        (true, true, _) => AskPath::File,
        (true, false, true) => AskPath::Offer,
        (true, false, false) => AskPath::Refuse,
    }
}

/// The refusal without a person or `--yes`: what this device cannot do, and
/// the two ways to ask. Pure.
pub(crate) fn route_ask_refusal(command: &str) -> String {
    format!(
        "this device cannot give owner proof (no owner key here, no phone to ask), so it cannot sign a route grant; ask the owner instead: run `{command}` at a terminal, or add --yes to file the ask (it waits in `tunlion requests` on the owner's devices)"
    )
}

/// Ask the owner for a route through `router` (a signed request,
/// `signed_requests::file_route_ask`), or say how. `until` is the asked
/// length when it is one (`7d`), else the request's default.
pub(crate) async fn ask_owner_for_route(path: AskPath, router: DeviceKey, prefix: tunlion_objects::Prefix, until: Option<&str>, json_out: bool) -> Result<()> {
    let cidr = format!("{}/{}", prefix.addr(), prefix.len());
    let router_name = label(&router);
    // The ask in the words `tunlion requests` shows it with.
    let words = filament_peerloop::access_gate::parse_prefix(&cidr)
        .map(|p| crate::signed_requests::ask_words(&crate::display_name(), &router_name, &tunlion_access::requests::Asked::Route(p)))
        .unwrap_or_default();
    match path {
        AskPath::NotAsked => return Ok(()),
        AskPath::Refuse => {
            let command = format!("tunlion grant {} route:{cidr} --on {router_name}", crate::display_name());
            return Err(err(ExitKind::Denied, route_ask_refusal(&command)));
        }
        AskPath::Offer => {
            ui::say("  This device cannot give owner proof (no owner key here, no phone to ask), so it cannot sign this grant.");
            if !confirm_yes_no(&format!("  Ask the owner: {words}? [Y/n]: "), true)? {
                return Err(crate::cancelled());
            }
        }
        AskPath::File => {}
    }
    let wants = until.filter(|u| crate::api_types::valid_length(u));
    let id = crate::signed_requests::short_id(&crate::signed_requests::file_route_ask(router, prefix, wants).await?);
    if json_out {
        ui::json_out(&json!({ "ok": true, "verb": "grant", "asked": true, "request": id, "sentence": words }));
    } else {
        ui::say(&format!("{} asked the owner: {words} (request {id})", ui::glyph_ok()));
        ui::say("  It waits in `tunlion requests` on the owner's devices; the route starts once it is approved.");
    }
    Ok(())
}

/// Whether the `exit-node` value names a router this device holds no
/// counting exit grant through (`rows`: the grants here). `granted`,
/// `none` and empty name none. Pure.
pub(crate) fn exit_node_ungranted(value: &str, rows: &[GrantRow], me: &DeviceKey, router: &DeviceKey) -> bool {
    let v = value.trim();
    if v.is_empty() || v.eq_ignore_ascii_case("none") || v.eq_ignore_ascii_case("granted") {
        return false;
    }
    !rows.iter().any(|r| {
        r.counts()
            && r.grant.from == Grantee::Device(*me)
            && r.grant.target == Target::Device(*router)
            && matches!(&r.grant.verb, GrantVerb::Route(p) if p.is_exit())
    })
}

/// `set exit-node <router>` with no exit grant through it: the same ask as
/// `grant <this device> route:0.0.0.0/0 --on <router>` where no owner key is
/// held (offered at a terminal, filed with --yes); with the owner key here,
/// the grant to sign. The setting is stored either way: it takes effect
/// once the grant counts.
pub(crate) async fn exit_node_ask(value: &str, yes: bool, json_out: bool) -> Result<()> {
    let config_dir = crate::settings::config_dir();
    if !PersistentAccessStore::has_files(&config_dir) {
        return Ok(());
    }
    let (Ok(me), Ok(ps)) = (self_dev(), PersistentAccessStore::open_shared(&config_dir)) else { return Ok(()) };
    let Ok(router) = resolve_device(value.trim(), ps.store()) else { return Ok(()) };
    if router == me || !exit_node_ungranted(value, &grant_rows(ps.store(), Some(&me), ps.local_state(), now_utc_secs()), &me, &router) {
        return Ok(());
    }
    let owner_here = owner_proof_here(&config_dir, &ps);
    drop(ps);
    let command = format!("tunlion grant {} route:0.0.0.0/0 --on {}", crate::display_name(), label(&router));
    let path = route_ask_path(true, owner_here, crate::policy::interactive_allowed() && !json_out, yes);
    match path {
        AskPath::NotAsked => {
            ui::say(&format!("  No exit grant names {} for this device yet: {command}", label(&router)));
            Ok(())
        }
        AskPath::Refuse => {
            ui::say(&format!("  No exit grant names {} for this device yet. {}", label(&router), crate::grant_pick::capitalized(&route_ask_refusal(&command))));
            Ok(())
        }
        _ => {
            let GrantVerb::Route(exit) = parse_grant_verb("route:0.0.0.0/0")? else { return Ok(()) };
            match ask_owner_for_route(path, router, exit, None, json_out).await {
                // Declined: the setting stays as set, nothing is asked.
                Err(e) if e.to_string() == "cancelled" => {
                    ui::say("  Not asked. The setting is kept; it takes effect once an exit grant through it counts.");
                    Ok(())
                }
                r => r,
            }
        }
    }
}


/// What a router says about itself, as this device knows it: the networks
/// it is on and whether it can forward. This device's own now; another's
/// from its last verified announce (`devices --json`); `None` unknown.
async fn router_facts(router: &DeviceKey, me: &DeviceKey) -> Option<(Vec<(String, String, bool)>, bool)> {
    let l3 = crate::l3_state::current().await;
    if router == me {
        let here = crate::grant_pick::here_router(&l3);
        return Some((here.networks, here.forwards));
    }
    let key = hex::encode(router);
    let claim = l3["routes"].as_array()?.iter().find(|c| c["key"].as_str() == Some(key.as_str()))?;
    Some((crate::grant_pick::networks_of(&claim["networks"]), claim["forwards"].as_bool() == Some(true)))
}

/// The lines a route grant's review adds about its router: unknown facts,
/// a router that cannot forward, and a network it is not on (with the
/// networks it is on). An exit route needs only the forwarding. Pure.
pub(crate) fn route_notes(cidr: &str, router: &str, facts: Option<&(Vec<(String, String, bool)>, bool)>) -> Vec<String> {
    let Some((networks, forwards)) = facts else {
        return vec![format!("  What {router} is on is not known here (it has not linked with this device): check it can reach {cidr}.")];
    };
    let mut out = Vec::new();
    if !forwards {
        out.push(format!("  {router} cannot forward for peers (that needs Linux with the kernel TUN), so this route carries nothing there."));
    }
    let exit = filament_peerloop::access_gate::is_exit_cidr(cidr);
    let on = filament_peerloop::access_gate::parse_prefix(cidr).is_some_and(|p| {
        let nets: Vec<_> = networks.iter().filter_map(|(c, _, _)| filament_peerloop::access_gate::parse_prefix(c)).collect();
        filament_peerloop::mesh::route::on_network(&p, &nets)
    });
    if !exit && !on {
        let list: Vec<String> =
            networks.iter().map(|(c, i, _)| if i.is_empty() { c.clone() } else { format!("{c} ({i})") }).collect();
        out.push(if list.is_empty() {
            format!("  {router} is not on {cidr}, and on no network it could share.")
        } else {
            format!("  {router} is not on {cidr}. It is on {}.", list.join(", "))
        });
    }
    out
}

/// The devices whose enrolment waits in `pending` (a grant queued with it
/// rests on it once confirmed).
fn queued_enrolments(config_dir: &std::path::Path) -> Result<Vec<DeviceKey>> {
    let mut out = Vec::new();
    for e in crate::owner_proof::load_pending_entries(config_dir)? {
        if let Ok(item) = crate::owner_proof::decode_pending_entry(&e) {
            if let Object::Enrol { device, .. } = item.object {
                out.push(device);
            }
        }
    }
    Ok(out)
}

/// What a grant to one device rests on (design section 2: a grant ends with
/// the introduction or enrolment it rests on). A member of the mesh, or a
/// device whose enrolment is queued with it, needs nothing more. Anyone else
/// is reached only through a pairing, and only the target device holds it:
/// - on this device, the grant is made under this device's live pairing of
///   it and ends no later than that pairing;
/// - with owner proof on another device, nothing here can name that device's
///   pairing, so it is refused with what works.
///
/// A grant to a group, everyone or a mesh needs no introduction. Pure over its
/// inputs.
pub(crate) fn attach_intro(
    grant: &mut Grant,
    store: &tunlion_objects::Store,
    local: &filament_peerloop::access_store::LocalState,
    me: DeviceKey,
    device_layer: bool,
    queued_enrols: &[DeviceKey],
    now: u64,
) -> Result<()> {
    let Grantee::Device(subject) = grant.from else { return Ok(()) };
    let pair = match rests_on(store, local, me, subject, queued_enrols, now) {
        RestsOn::Member => return Ok(()),
        RestsOn::Pair(pair, until) => Some((pair, until)),
        RestsOn::Nothing => None,
    };
    let who = format!("{} ({})", label(&subject), device_id(&subject));
    let enrol = enrol_hint(crate::access_target::petname_of(&subject).as_deref());
    if !device_layer {
        // Named by its key name there: the name this device gave it means
        // nothing on the device that paired it, and its store knows the key.
        // `enrol` here takes the name this device gave it.
        return Err(err(
            ExitKind::Denied,
            format!(
                "{who} is not a member of your mesh, so a grant to it rests on a pairing, and only the device it pairs with holds that: run `tunlion grant {} {}` on that device, or enrol it first ({enrol})",
                filament_peerloop::device_ref::DeviceRef::for_key(&subject, None).key_name,
                grant_verb_word(&grant.verb),
            ),
        ));
    }
    let Some((pair, pair_until)) = pair else {
        return Err(err(
            ExitKind::Denied,
            format!(
                "{who} is neither a member of your mesh nor paired with this device, so a grant to it would allow nothing: pair it first (`tunlion add`), or enrol it ({enrol})"
            ),
        ));
    };
    grant.intro = Some(pair);
    grant.until = match (grant.until, pair_until) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    Ok(())
}

/// What a new grant to `subject` on this device rests on ([`attach_intro`]):
/// its membership of the mesh (or an enrolment queued with it), this device's
/// live pairing of it (its hash and end), or nothing. Pure over its inputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RestsOn {
    Member,
    Pair(Hash, Option<u64>),
    Nothing,
}

/// [`RestsOn`] for `subject`, as [`attach_intro`] and [`access_here`] both
/// read it. Pure over its inputs.
pub(crate) fn rests_on(
    store: &tunlion_objects::Store,
    local: &filament_peerloop::access_store::LocalState,
    me: DeviceKey,
    subject: DeviceKey,
    queued_enrols: &[DeviceKey],
    now: u64,
) -> RestsOn {
    if queued_enrols.contains(&subject) || filament_peerloop::access_store::member_keys(store, Some(&me), local, now).contains(&subject) {
        return RestsOn::Member;
    }
    match filament_peerloop::access_gate::live_pair_of(store, local, me, subject, now) {
        Some((pair, until)) => RestsOn::Pair(pair, until),
        None => RestsOn::Nothing,
    }
}

/// How long Extend moves an end: the app window's "Extend 1 hour".
pub(crate) const EXTEND_SECS: u64 = 3600;

/// What a grant is in one device's access here: whose access it is, what it
/// rests on, how it is ended, how it is granted again, and where Extend moves
/// its end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AccessHere {
    /// The device whose own access on this device the grant is.
    pub(crate) device: DeviceKey,
    /// What it lets that device do here (files, a shell, connect to a
    /// service here; never a route, which is the owner's).
    pub(crate) verb: GrantVerb,
    /// Made under a code pairing (an introduction), else a grant that rests on
    /// membership of the mesh.
    pub(crate) by_pairing: bool,
    /// `revoke` signs its end as this device; false: it takes owner proof.
    pub(crate) ends_here: bool,
    /// The end "Extend 1 hour" gives it, as the engine would apply it (the
    /// pairing it rests on, the device's membership and the mesh cap a
    /// grant's end); None when that end would not move (no end, or it
    /// already ends with what it rests on).
    pub(crate) extends_to: Option<u64>,
}

/// The one device a grant is to, when it is on this device or one of its
/// services: that device's own files, folders, shell or connect here. A route
/// through this device is not: routes are the owner's, ended with `tunlion
/// revoke` and owner proof, and this device cannot sign one back (Undo).
fn own_grant_here(g: &Grant, me: &DeviceKey) -> Option<DeviceKey> {
    match (&g.from, &g.verb, &g.target) {
        (_, GrantVerb::Route(_), _) => None,
        (Grantee::Device(d), _, Target::Device(t) | Target::Service(t, _)) if t == me => Some(*d),
        _ => None,
    }
}

/// THE decision of what gives a device its own access on this device and how
/// that access is ended and extended: the app window offers End now and Extend
/// from it (`grants --json` carries it on each row), and it is built from the
/// same rules the commands those buttons run apply: `revoke`
/// ([`revoke_is_device_layer`]), `grant` ([`rests_on`], the cap
/// [`attach_intro`] sets) and the engine's own cap on a grant's end
/// (`access_store::effective_grant_end`). Every grant that counts, to one
/// device, on this device or one of its services, is that device's own:
/// a code pairing's grants, a grant this device signed, one signed with owner
/// proof, a connect to a service here. A route through here is the owner's
/// (owner proof ends it and only owner proof signs it again): None. A grant to a
/// group, everyone or a mesh (how a join-key member is let in) is not one
/// device's own, and ending it is not this device's call for one device:
/// None. Pure over its inputs.
pub(crate) fn access_here(
    row: &GrantRow,
    store: &tunlion_objects::Store,
    local: &filament_peerloop::access_store::LocalState,
    me: &DeviceKey,
    queued_enrols: &[DeviceKey],
    now: u64,
) -> Option<AccessHere> {
    if !row.counts() {
        return None;
    }
    let device = own_grant_here(&row.grant, me)?;
    let extends_to = extended(row, store, local, me, device, queued_enrols, now, EXTEND_SECS).map(|(_, to)| to);
    Some(AccessHere {
        device,
        verb: row.grant.verb.clone(),
        by_pairing: row.grant.intro.is_some(),
        ends_here: revoke_is_device_layer(row, me),
        extends_to,
    })
}

/// The end that applies to `row` now (the engine's, not the one it names).
fn current_end(row: &GrantRow, store: &tunlion_objects::Store, local: &filament_peerloop::access_store::LocalState, me: &DeviceKey, now: u64) -> Option<Option<u64>> {
    filament_peerloop::access_store::effective_grant_end(store, me, local, now, &row.grant, &row.signer)
}

/// The grant Extend signs for `row` (`device`'s own grant here) to move its
/// end `by` seconds, and the end the engine will hold it to: made here,
/// resting on what `grant` would rest it on, asked `by` past the end that
/// applies now, capped as `grant` caps it. None when that end would not move
/// (no end, or it already ends with the pairing or enrolment it rests on).
#[allow(clippy::too_many_arguments)]
fn extended(
    row: &GrantRow,
    store: &tunlion_objects::Store,
    local: &filament_peerloop::access_store::LocalState,
    me: &DeviceKey,
    device: DeviceKey,
    queued_enrols: &[DeviceKey],
    now: u64,
    by: u64,
) -> Option<(Grant, u64)> {
    let current = current_end(row, store, local, me, now)??;
    let mut next = row.grant.clone();
    let asked = current.max(now).saturating_add(by);
    (next.intro, next.until) = match rests_on(store, local, *me, device, queued_enrols, now) {
        RestsOn::Member => (None, Some(asked)),
        RestsOn::Pair(pair, end) => (Some(pair), Some(end.map_or(asked, |e| asked.min(e)))),
        RestsOn::Nothing => return None,
    };
    let to = filament_peerloop::access_store::effective_grant_end(store, me, local, now, &next, &tunlion_objects::PublicKey::ed25519(*me))??;
    next.until = Some(to);
    (to > current).then_some((next, to))
}

/// The same grant again for `grants restore`: its terms, resting on what
/// `grant` would rest it on now. None when it would be the very grant that
/// was revoked (a revoke is final: the same terms signed by the same device
/// are the same object), when it has ended, or when nothing holds it up.
fn restored(
    row: &GrantRow,
    store: &tunlion_objects::Store,
    local: &filament_peerloop::access_store::LocalState,
    me: &DeviceKey,
    device: DeviceKey,
    queued_enrols: &[DeviceKey],
    now: u64,
) -> Option<Grant> {
    if row.grant.until.is_some_and(|u| u <= now) {
        return None;
    }
    let mut next = row.grant.clone();
    next.intro = match rests_on(store, local, *me, device, queued_enrols, now) {
        RestsOn::Member => None,
        RestsOn::Pair(pair, _) => Some(pair),
        RestsOn::Nothing => return None,
    };
    (tunlion_objects::Signed::item_name(&Object::Grant(next.clone()), &tunlion_objects::PublicKey::ed25519(*me)) != row.name).then_some(next)
}

/// Was grant `name` ended only by this device (as `grants end` revokes),
/// never by owner proof? A grant the owner ended is not this device's to
/// bring back. Only revokes that count are asked
/// (`access_store::counting_revokers`, the engine's rule). Pure.
fn ended_here_only(store: &tunlion_objects::Store, local: &filament_peerloop::access_store::LocalState, me: &DeviceKey, now: u64, name: &Hash) -> bool {
    let here = tunlion_objects::PublicKey::ed25519(*me);
    let counting = filament_peerloop::access_store::counting_revokers(store, Some(me), local, now, name);
    !counting.is_empty() && counting.iter().all(|k| *k == here)
}

/// The words for what a set of grants lets a device do here, each once:
/// "files, folders, shell, services".
fn access_words<'a>(verbs: impl IntoIterator<Item = &'a GrantVerb>) -> String {
    let verbs: Vec<&GrantVerb> = verbs.into_iter().collect();
    [
        (GrantVerb::Use(Verb::Files), "files"),
        (GrantVerb::Use(Verb::Folders), "folders"),
        (GrantVerb::Use(Verb::Shell), "shell"),
        (GrantVerb::Connect, "services"),
    ]
    .into_iter()
    .filter(|(v, _)| verbs.contains(&v))
    .map(|(_, w)| w)
    .collect::<Vec<_>>()
    .join(", ")
}

/// What `grants end`, `grants extend` and `grants restore` sign, decided
/// from the one decision ([`access_here`]) over the grants held here. The
/// words of a refusal name the device by `name`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AccessChange {
    /// Revoke these grants (its own grants here); `undo`: `grants restore`
    /// can bring every one back.
    End { grants: Vec<(Hash, GrantVerb)>, undo: bool },
    /// Sign each new grant and revoke the old one: (old, new, its end).
    Extend { grants: Vec<(Hash, Grant, u64)> },
    /// Sign these grants again.
    Restore { grants: Vec<Grant> },
}

/// The grants that are `device`'s own access here, with the decision for each.
fn own_rows<'a>(
    rows: &'a [GrantRow],
    store: &tunlion_objects::Store,
    local: &filament_peerloop::access_store::LocalState,
    me: &DeviceKey,
    device: &DeviceKey,
    queued: &[DeviceKey],
    now: u64,
) -> Vec<(&'a GrantRow, AccessHere)> {
    rows.iter().filter_map(|r| Some((r, access_here(r, store, local, me, queued, now)?))).filter(|(_, a)| a.device == *device).collect()
}

/// `grants end`: every grant that is `device`'s own access here. Pure.
pub(crate) fn end_change(
    rows: &[GrantRow],
    store: &tunlion_objects::Store,
    local: &filament_peerloop::access_store::LocalState,
    me: &DeviceKey,
    device: &DeviceKey,
    name: &str,
    queued: &[DeviceKey],
    now: u64,
) -> std::result::Result<AccessChange, String> {
    let own = own_rows(rows, store, local, me, device, queued, now);
    if own.is_empty() {
        return Err(format!("nothing {name} holds here is its own to end; `tunlion rules` lists the rules that reach it"));
    }
    if let Some((r, _)) = own.iter().find(|(_, a)| !a.ends_here) {
        return Err(format!("ending {name}'s grant {} takes owner proof: `tunlion revoke {}`", owner_sign::short(&r.name), hash_id(&r.name)));
    }
    let undo = own.iter().all(|(r, _)| restored(r, store, local, me, *device, queued, now).is_some());
    Ok(AccessChange::End { grants: own.iter().map(|(r, a)| (r.name, a.verb.clone())).collect(), undo })
}

/// `grants extend`: each of `device`'s own grants here (for `cap` when
/// given) whose end can move `by`, to the end the engine will hold it to.
/// Pure.
#[allow(clippy::too_many_arguments)]
pub(crate) fn extend_change(
    rows: &[GrantRow],
    store: &tunlion_objects::Store,
    local: &filament_peerloop::access_store::LocalState,
    me: &DeviceKey,
    device: &DeviceKey,
    name: &str,
    cap: Option<Verb>,
    by: u64,
    queued: &[DeviceKey],
    now: u64,
) -> std::result::Result<AccessChange, String> {
    let own: Vec<(&GrantRow, AccessHere)> =
        own_rows(rows, store, local, me, device, queued, now).into_iter().filter(|(_, a)| cap.is_none_or(|c| a.verb == GrantVerb::Use(c))).collect();
    let with_end: Vec<&(&GrantRow, AccessHere)> = own.iter().filter(|(r, _)| matches!(current_end(r, store, local, me, now), Some(Some(_)))).collect();
    if with_end.is_empty() {
        return Err(format!("{name} holds nothing here with an end to move"));
    }
    let grants: Vec<(Hash, Grant, u64)> =
        with_end.iter().filter_map(|(r, _)| extended(r, store, local, me, *device, queued, now, by).map(|(g, to)| (r.name, g, to))).collect();
    if grants.is_empty() {
        return Err(format!("{name}'s access here already ends with the code pairing or enrolment it rests on, and cannot be extended past it"));
    }
    Ok(AccessChange::Extend { grants })
}

/// `grants restore`: the grants `names` that `grants end` ended for
/// `device`, each granted again with its terms, or a refusal when any
/// cannot come back (nothing is signed then). Pure.
#[allow(clippy::too_many_arguments)]
pub(crate) fn restore_change(
    rows: &[GrantRow],
    store: &tunlion_objects::Store,
    local: &filament_peerloop::access_store::LocalState,
    me: &DeviceKey,
    device: &DeviceKey,
    name: &str,
    names: &[String],
    queued: &[DeviceKey],
    now: u64,
) -> std::result::Result<AccessChange, String> {
    let mut grants = vec![];
    for n in names {
        let row = find_grant(rows, n).map_err(|e| e.to_string())?;
        if !row.revoked || own_grant_here(&row.grant, me) != Some(*device) || !ended_here_only(store, local, me, now, &row.name) {
            return Err(format!("{} is not a grant of {name}'s that `grants end` ended here", owner_sign::short(&row.name)));
        }
        match restored(row, store, local, me, *device, queued, now) {
            Some(g) => grants.push(g),
            None => return Err(format!("{name}'s {} cannot be brought back as it was; grant it again with `tunlion grant`", access_words([&row.grant.verb]))),
        }
    }
    Ok(AccessChange::Restore { grants })
}

/// The rule `name` (a grant's name or its first characters, as `tunlion
/// rules` gives it) as it is listed now: itself while it counts; once revoked
/// or ended, the one grant that replaced it (the same who, verb, on and
/// accounts, counting now), as `grants extend-rule` replaces a rule. Err: it
/// is gone, or more than one rule could be it. Pure.
pub(crate) fn current_rule<'a>(rows: &'a [GrantRow], name: &str) -> std::result::Result<&'a GrantRow, String> {
    let was = find_grant(rows, name).map_err(|e| e.to_string())?;
    if was.counts() {
        return Ok(was);
    }
    let g = &was.grant;
    let same: Vec<&GrantRow> =
        rows.iter().filter(|r| r.counts() && r.grant.from == g.from && r.grant.verb == g.verb && r.grant.target == g.target && r.grant.accounts == g.accounts).collect();
    match same.as_slice() {
        [one] => Ok(one),
        _ => Err(format!("the rule {} is no longer listed; `tunlion rules` lists the rules as they are", owner_sign::short(&was.name))),
    }
}

/// `grants extend-rule`: the rule `row` again, ending `by` later than it
/// does now (a grant to a device this one paired, no later than the pairing,
/// as `grant` caps it). Err when it has no end, or its end would not move.
/// Pure over its inputs.
pub(crate) fn extended_rule(
    row: &GrantRow,
    store: &tunlion_objects::Store,
    local: &filament_peerloop::access_store::LocalState,
    me: DeviceKey,
    device_layer: bool,
    queued: &[DeviceKey],
    by: u64,
    now: u64,
) -> Result<Grant> {
    let Some(until) = row.grant.until else {
        return Err(err(ExitKind::Denied, format!("{} has no end to move", grant_text(&row.grant))));
    };
    let mut next = row.grant.clone();
    next.intro = None;
    next.until = Some(until.max(now).saturating_add(by));
    attach_intro(&mut next, store, local, me, device_layer, queued, now)?;
    if next.until <= Some(until) {
        return Err(err(ExitKind::Denied, format!("{} already ends with the pairing it rests on, and cannot be extended past it", grant_text(&row.grant))));
    }
    Ok(next)
}

/// `tunlion grants end-rule|extend-rule RULE`: one rule, by the name `tunlion
/// rules` gives it, acted on as it is listed now, as one change.
pub(crate) async fn rule_cmd(action: crate::cli_def::GrantsAction, json_out: bool, yes: bool) -> Result<()> {
    use crate::cli_def::GrantsAction;
    let config_dir = crate::settings::config_dir();
    let me = self_dev()?;
    let mut ps = open_initialized_store(&config_dir, OwnerVerifier::tunlion())?;
    crate::access_target::set_group_labels(ps.store());
    let now = now_utc_secs();
    let rows = grant_rows(ps.store(), Some(&me), ps.local_state(), now);
    match action {
        GrantsAction::EndRule { rule, auth } => {
            // A grant by the name it is listed by now; a never or an
            // allowance (no replacement) by its own name, as `revoke` takes it.
            let name = match find_grant(&rows, &rule) {
                Ok(_) => hash_id(&current_rule(&rows, &rule).map_err(|m| err(ExitKind::Denied, m))?.name),
                Err(_) => rule,
            };
            drop(ps);
            revoke_cmd(name, auth, json_out, yes).await
        }
        GrantsAction::ExtendRule { rule, by, auth } => {
            let row = current_rule(&rows, &rule).map_err(|m| err(ExitKind::Denied, m))?.clone();
            let Some(by) = crate::ask_window::duration_secs(&by.trim().to_ascii_lowercase()).filter(|s| *s > 0) else {
                bail_usage!("--by {by}: a length such as 1h or 30m");
            };
            if let Some(msg) = revoke_refusal(&row) {
                return Err(err(ExitKind::Denied, msg));
            }
            let device_layer = is_device_layer(&row.grant.target, &me) && revoke_is_device_layer(&row, &me);
            let queued = queued_enrolments(&config_dir)?;
            let next = extended_rule(&row, ps.store(), ps.local_state(), me, device_layer, &queued, by, now)?;
            let until = next.until.unwrap_or(now);
            let text = grant_text(&next);
            let objects = vec![Object::Grant(next.clone()), Object::Revoke { grant: row.name }];
            let out = |hash: Hash, by_whom: &str| {
                json!({
                    "ok": true, "action": "extend-rule", "rule": hash_id(&hash), "replaces": hash_id(&row.name), "until": until, "signed_by": by_whom,
                    "summary": text, "message": format!("Extended: {text}."),
                })
            };
            if device_layer && !matches!(next.verb, GrantVerb::Route(_)) {
                let signed = owner_sign::sign_all_as_device(&mut ps, objects).await?;
                let v = out(signed[0].hash(), "this device");
                if json_out { ui::json_out(&v) } else { ui::say(v["message"].as_str().unwrap_or_default()) }
                return Ok(());
            }
            let say = vec![format!("Extend: {text}, replacing {}?", grant_text(&row.grant))];
            if let Some(signed) = through_the_ceremony(&mut ps, objects, me, &auth, json_out, yes, "extend-rule", &text, say, "  Sign it now?").await? {
                let v = out(signed.hash(), "owner proof");
                if json_out { ui::json_out(&v) } else { ui::say(v["message"].as_str().unwrap_or_default()) }
            }
            Ok(())
        }
        _ => unreachable!("rule_cmd takes end-rule and extend-rule"),
    }
}

/// `tunlion grants end|extend|restore DEVICE`: one device's own access here,
/// as one change, with its result in words and (with --json) as data.
pub(crate) async fn access_cmd(action: crate::cli_def::GrantsAction, json_out: bool) -> Result<()> {
    use crate::cli_def::GrantsAction;
    let config_dir = crate::settings::config_dir();
    let me = self_dev()?;
    let mut ps = open_initialized_store(&config_dir, OwnerVerifier::tunlion())?;
    crate::access_target::set_group_labels(ps.store());
    let now = now_utc_secs();
    // A read that fails is an error, never "nothing queued".
    let queued = queued_enrolments(&config_dir)?;
    let input = match &action {
        GrantsAction::End { device } | GrantsAction::Extend { device, .. } | GrantsAction::Restore { device, .. } => device.clone(),
        GrantsAction::EndRule { .. } | GrantsAction::ExtendRule { .. } => unreachable!("rule_cmd runs the rule actions"),
    };
    let device = resolve_device(&input, ps.store())?;
    let name = label(&device);
    let rows = grant_rows(ps.store(), Some(&me), ps.local_state(), now);
    let denied = |m: String| err(ExitKind::Denied, m);
    let change = match &action {
        GrantsAction::End { .. } => end_change(&rows, ps.store(), ps.local_state(), &me, &device, &name, &queued, now),
        GrantsAction::Extend { cap, by, .. } => {
            let cap = match cap.as_deref() {
                None => None,
                Some(c) => Some(match filament_peerloop::access_gate::verb_of_request(c) {
                    Some(tunlion_access::Verb::Files) => Verb::Files,
                    Some(tunlion_access::Verb::Folders) => Verb::Folders,
                    Some(tunlion_access::Verb::Shell) => Verb::Shell,
                    None => bail_usage!("--cap {c}: files, folders or shell"),
                }),
            };
            let Some(by) = crate::ask_window::duration_secs(&by.trim().to_ascii_lowercase()).filter(|s| *s > 0) else {
                bail_usage!("--by {by}: a length such as 1h or 30m");
            };
            extend_change(&rows, ps.store(), ps.local_state(), &me, &device, &name, cap, by, &queued, now)
        }
        GrantsAction::Restore { grants, .. } => restore_change(&rows, ps.store(), ps.local_state(), &me, &device, &name, grants, &queued, now),
        GrantsAction::EndRule { .. } | GrantsAction::ExtendRule { .. } => unreachable!("rule_cmd runs the rule actions"),
    }
    .map_err(denied)?;
    let key = hex::encode(device);
    let (objects, out) = match change {
        AccessChange::End { grants, undo } => {
            let what = access_words(grants.iter().map(|(_, v)| v));
            let objects: Vec<Object> = grants.iter().map(|(h, _)| Object::Revoke { grant: *h }).collect();
            let out = json!({
                "ok": true, "action": "end", "device": name, "key": key,
                "ended": grants.iter().map(|(h, v)| json!({"grant": hash_id(h), "verb": grant_verb_word(v)})).collect::<Vec<_>>(),
                "undo": undo,
                "message": format!("Ended {name}'s access here ({what})."),
            });
            (objects, out)
        }
        AccessChange::Extend { grants } => {
            let until = grants.iter().map(|(_, _, t)| *t).min().unwrap_or(now);
            let mut objects = vec![];
            for (old, g, _) in &grants {
                objects.push(Object::Grant(g.clone()));
                objects.push(Object::Revoke { grant: *old });
            }
            let out = json!({
                "ok": true, "action": "extend", "device": name, "key": key,
                "extended": grants.iter().map(|(old, g, t)| json!({
                    "grant": hash_id(&tunlion_objects::Signed::item_name(&Object::Grant(g.clone()), &tunlion_objects::PublicKey::ed25519(me))),
                    "replaces": hash_id(old), "verb": grant_verb_word(&g.verb), "until": t,
                })).collect::<Vec<_>>(),
                "until": until,
                "message": format!("Extended {name}'s access to {}.", crate::ask_window::end_text(until)),
            });
            (objects, out)
        }
        AccessChange::Restore { grants } => {
            let what = access_words(grants.iter().map(|g| &g.verb));
            let out = json!({
                "ok": true, "action": "restore", "device": name, "key": key,
                "restored": grants.iter().map(|g| json!({"verb": grant_verb_word(&g.verb), "until": g.until})).collect::<Vec<_>>(),
                "message": format!("{name}'s access here is back as it was ({what})."),
            });
            (grants.into_iter().map(Object::Grant).collect(), out)
        }
    };
    owner_sign::sign_all_as_device(&mut ps, objects).await?;
    if json_out {
        ui::json_out(&out);
    } else {
        ui::say(out["message"].as_str().unwrap_or_default());
    }
    Ok(())
}

/// Where "Extend 1 hour" takes an end `requests --json` lists as ending
/// soon: the earliest [`access_here`] `extends_to` among the grants that
/// are that device's own access here for the capability that ends (or for
/// each of its capabilities, when all its access ends together). None when
/// none can be moved, when the row names no key, or when there is no access
/// store to read.
pub(crate) fn extends_to_of(rows: &[GrantRow], store: &tunlion_objects::Store, local: &filament_peerloop::access_store::LocalState, me: &DeviceKey, queued: &[DeviceKey], e: &crate::api_types::EndingSoon, now: u64) -> Option<u64> {
    let key: DeviceKey = hex::decode(e.key.as_deref()?).ok()?.try_into().ok()?;
    let caps: Vec<&str> = e.cap.as_deref().map(|c| vec![c]).unwrap_or_else(|| e.caps.iter().map(String::as_str).collect());
    let verbs: Vec<_> = caps.iter().filter_map(|c| filament_peerloop::access_gate::verb_of_request(c)).collect();
    rows.iter()
        .filter_map(|r| access_here(r, store, local, me, queued, now))
        .filter(|a| a.device == key && matches!(a.verb, GrantVerb::Use(v) if verbs.contains(&filament_peerloop::access_store::convert_verb(v))))
        .filter_map(|a| a.extends_to)
        .min()
}

/// [`extends_to_of`] for every row of `ending`, from one read of the store.
pub(crate) fn fill_extends_to(ending: &mut [crate::api_types::EndingSoon], now: u64) {
    if ending.is_empty() {
        return;
    }
    let config_dir = crate::settings::config_dir();
    let (Ok(me), Ok(ps)) = (self_dev(), open_initialized_store(&config_dir, OwnerVerifier::tunlion())) else { return };
    // A read that fails promises nothing: no end is offered to move.
    let Ok(queued) = queued_enrolments(&config_dir) else { return };
    let rows = grant_rows(ps.store(), Some(&me), ps.local_state(), now);
    for e in ending.iter_mut() {
        e.extends_to = extends_to_of(&rows, ps.store(), ps.local_state(), &me, &queued, e, now);
    }
}

/// The owner-proof path every fleet-layer grant, revoke and never takes: ONE
/// consent (the screen's question), then the ceremony signs, queues or prints
/// the challenge. `Ok(None)`: the challenge was printed and nothing signed.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn through_the_ceremony(
    ps: &mut filament_peerloop::access_store::PersistentAccessStore,
    objects: Vec<Object>,
    me: DeviceKey,
    auth: &OwnerAuthArgs,
    json_out: bool,
    yes: bool,
    action: &str,
    text: &str,
    say: Vec<String>,
    question: &str,
) -> Result<Option<tunlion_objects::Signed>> {
    use crate::owner_ceremony::{Ceremony, Entry, Outcome, Screen};
    // An exit route grant is signed at rank 2 or more only, and its question
    // defaults to no: Enter alone does not route a device's traffic away.
    let rank2 = filament_peerloop::owner_plan::needs_rank2_signer(&objects);
    let c = Ceremony::begin_owner_unlock(json_out, yes, auth)?.reaching(&crate::settings::config_dir(), ps, &me, &objects);
    let here = c.confirms_here();
    c.ask(&Screen { entries: say.into_iter().map(Entry::Say).collect(), question: question.into(), default_yes: !rank2 })?;
    match c.finish(ps, &objects, me, auth, json_out, !rank2).await? {
        Outcome::Challenged => Ok(None),
        Outcome::Queued { added, count, review } => {
            report_queued(action, text, added, count, review, here, json_out)?;
            unreachable!("a queued report always returns the queued exit")
        }
        Outcome::Signed(signed) => Ok(Some(signed)),
    }
}

fn report_signed(action: &str, text: &str, hash: Hash, by: &str, json_out: bool) -> Result<()> {
    if json_out {
        ui::json_out(&json!({ "ok": true, "action": action, "summary": text, "hash": hash_id(&hash), "signed_by": by }));
    } else {
        ui::say(&format!("{} {action}: {text} ({}, signed by {by})", ui::paint(ui::Tone::Ok, "ok"), owner_sign::short(&hash)));
    }
    Ok(())
}

fn report_queued(action: &str, text: &str, added: usize, count: usize, review: bool, here: bool, json_out: bool) -> Result<()> {
    if json_out {
        ui::json_out(&queued_json(action, text, added, count, review, here));
    } else {
        ui::say(&format!("{} {action}: {text}", ui::paint(ui::Tone::Ok, "ok")));
        ui::say(&format!("  {}", owner_sign::queued_text(added, count)));
        if here {
            ui::say(&format!("  Confirm it here, where the owner key is:  tunlion {}", crate::owner_ceremony::CONFIRM_HERE_ARGV.join(" ")));
        }
    }
    Err(owner_sign::queued_exit())
}

/// A queued change's `--json` answer. `here` ([`crate::owner_ceremony::confirm_here`]):
/// this device confirms it, at its terminal, with `confirm_here`'s argv;
/// absent, the owner's primary device does. Pure.
fn queued_json(action: &str, text: &str, added: usize, count: usize, review: bool, here: bool) -> Value {
    let mut v = json!({
        "ok": false, "error": owner_sign::queued_error(), "action": action, "summary": text, "queued": true,
        "added": added, "pending": count, "needs_review": review,
    });
    if here {
        v["confirm_here"] = json!(crate::owner_ceremony::CONFIRM_HERE_ARGV);
    }
    v
}

use filament_peerloop::owner_plan::grant_state as row_state;

fn row_json(r: &GrantRow, me: &DeviceKey, access: Option<AccessHere>) -> Value {
    json!({
        "name": hash_id(&r.name),
        "summary": grant_text(&r.grant),
        // Its own end, Unix seconds; null when it has none (until revoked).
        // The app window's Undo re-grants exactly this end.
        "until": r.grant.until,
        "state": row_state(r),
        "counts": r.counts(),
        "signed_by_this_device": r.signer.device_key().as_ref() == Some(me),
        "signer": filament_peerloop::access_store::cred_id(&r.signer),
        "verb": grant_verb_word(&r.grant.verb),
        // When it ends as the engine applies it (its own end, capped by what
        // it rests on), Unix seconds; null when nothing ends it.
        "ends_at": r.ends_at,
        // The device (key, hex) whose own grant here this is, whatever its
        // state: a window says "ended" from it, not from a memory of its own.
        "of_device": own_grant_here(&r.grant, me).map(hex::encode),
        // [`access_here`]: the device (its key, hex) whose own access here
        // this grant is, what it rests on, how it is ended and the end
        // Extend gives it; null when it is no one device's own access here.
        "access": access.map(|a| json!({
            "device": hex::encode(a.device),
            "by": if a.by_pairing { "pairing" } else { "grant" },
            "ends_by": if a.ends_here { "this device" } else { "owner proof" },
            "extends_to": a.extends_to,
        })),
    })
}

/// The one line under the grants list, with the command that does it: C4's
/// shape (offer the action, or print a command that works as printed). The
/// placeholder is the one value a footer cannot know, the row's name.
pub(crate) const GRANTS_FOOTER: &str =
    "  To revoke one:  tunlion revoke <name from the first column>";

/// The one line that says rows are hidden, with the command that shows them.
/// None when nothing is hidden.
pub(crate) fn hidden_grants_line(hidden: usize) -> Option<String> {
    match hidden {
        0 => None,
        1 => Some("  1 grant is hidden:  tunlion grants -v".into()),
        n => Some(format!("  {n} grants are hidden:  tunlion grants -v")),
    }
}

/// The rows the default view shows: the ones that count now. Ended, revoked
/// and cut rows are behind the existing verbose path, and JSON always has
/// every row. Pure.
pub(crate) fn visible_grants(rows: &[GrantRow], show_all: bool) -> Vec<&GrantRow> {
    rows.iter().filter(|r| show_all || r.counts()).collect()
}

/// `tunlion grants`: the grants that count now, by the name the revoke
/// command takes; `-v` shows every row. The JSON output always has every row.
pub(crate) fn grants_cmd(json_out: bool) -> Result<()> {
    let config_dir = crate::settings::config_dir();
    let me = self_dev()?;
    let ps = open_initialized_store(&config_dir, OwnerVerifier::tunlion())?;
    crate::access_target::set_group_labels(ps.store());
    let rows: Vec<GrantRow> = grant_rows(ps.store(), Some(&me), ps.local_state(), now_utc_secs());
    if json_out {
        let queued = queued_enrolments(&config_dir)?;
        let now = now_utc_secs();
        let access = |r: &GrantRow| access_here(r, ps.store(), ps.local_state(), &me, &queued, now);
        ui::json_out(&json!({ "ok": true, "grants": rows.iter().map(|r| row_json(r, &me, access(r))).collect::<Vec<_>>() }));
        return Ok(());
    }
    let show_all = ui::enabled(ui::Level::Debug);
    let shown = visible_grants(&rows, show_all);
    if shown.is_empty() {
        ui::say(if rows.is_empty() { "No grants." } else { "No grants that count." });
        if !show_all && !rows.is_empty() {
            if let Some(line) = hidden_grants_line(rows.len()) {
                ui::say(&line);
            }
        }
        return Ok(());
    }
    let hidden = rows.len() - shown.len();
    for r in shown {
        ui::say(&format!("{}  {:<10} {}", owner_sign::short(&r.name), row_state(r), grant_text(&r.grant)));
    }
    if let Some(line) = hidden_grants_line(hidden) {
        ui::say(&line);
    }
    ui::say(GRANTS_FOOTER);
    Ok(())
}

/// Find a grant by its name or a unique prefix (at least 6 characters). Pure.
pub(crate) fn find_grant<'a>(rows: &'a [GrantRow], input: &str) -> Result<&'a GrantRow> {
    filament_peerloop::owner_plan::find_grant(rows, input).map_err(|m| err(ExitKind::Usage, m))
}

pub(crate) use filament_peerloop::owner_plan::revoke_refusal;

/// Whether this device may sign the revoke itself: the grant is on this
/// device (or one of its services), or this device signed it. Pure.
pub(crate) fn revoke_is_device_layer(r: &GrantRow, me: &DeviceKey) -> bool {
    is_device_layer(&r.grant.target, me) || r.signer.device_key().as_ref() == Some(me)
}

/// `tunlion revoke <grant>`.
pub(crate) async fn revoke_cmd(grant: String, auth: OwnerAuthArgs, json_out: bool, yes: bool) -> Result<()> {
    let config_dir = crate::settings::config_dir();
    let me = self_dev()?;
    let mut ps = open_initialized_store(&config_dir, OwnerVerifier::tunlion())?;
    crate::access_target::set_group_labels(ps.store());
    let rows = grant_rows(ps.store(), Some(&me), ps.local_state(), now_utc_secs());
    let row = match find_grant(&rows, &grant) {
        Ok(r) => r.clone(),
        // Not a grant: a never or an allowance.
        Err(e) => match crate::rules_cmd::find_never(&ps, &me, &grant)?.or(crate::rules_cmd::find_allowance(&ps, &me, &grant)?) {
            Some((name, text)) => {
                let object = Object::Revoke { grant: name };
                if let Some(signed) = through_the_ceremony(
                    &mut ps,
                    vec![object],
                    me,
                    &auth,
                    json_out,
                    yes,
                    "revoke",
                    &text,
                    vec![format!("Revoke: {text}?")],
                    "  Sign the revoke with owner proof?",
                )
                .await?
                {
                    report_signed("revoke", &text, signed.hash(), "owner proof", json_out)?;
                }
                return Ok(());
            }
            None => return Err(e),
        },
    };
    if let Some(msg) = revoke_refusal(&row) {
        return Err(err(ExitKind::Denied, msg));
    }
    let text = grant_text(&row.grant);
    let object = Object::Revoke { grant: row.name };
    if revoke_is_device_layer(&row, &me) {
        let signed = owner_sign::sign_as_device(&mut ps, object).await?;
        return report_signed("revoke", &text, signed.hash(), "this device", json_out);
    }
    if let Some(signed) = through_the_ceremony(
        &mut ps,
        vec![object],
        me,
        &auth,
        json_out,
        yes,
        "revoke",
        &text,
        vec![format!("Revoke: {text}?")],
        "  Sign the revoke with owner proof?",
    )
    .await?
    {
        report_signed("revoke", &text, signed.hash(), "owner proof", json_out)?;
    }
    Ok(())
}

fn verb_name(v: Verb) -> &'static str {
    match v {
        Verb::Files => "files",
        Verb::Folders => "folders",
        Verb::Shell => "shell",
    }
}

/// `tunlion never <who> <verb> [--on <what>] [--off] [--preview]`. `never
/// @all <verb>` on this device is its own local switch (`--off` turns it
/// off); every other never is signed with owner proof and ended by `revoke`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn never_cmd(
    who: String,
    verb: String,
    more: Vec<String>,
    on: Option<String>,
    off: bool,
    preview: bool,
    auth: OwnerAuthArgs,
    json_out: bool,
    yes: bool,
) -> Result<()> {
    // A bad verb is a usage error (exit 2) on any device, before any state.
    if more.is_empty() {
        parse_use_verb(&verb)?;
    }
    let config_dir = crate::settings::config_dir();
    let me = self_dev()?;
    let mut ps = open_initialized_store(&config_dir, OwnerVerifier::tunlion())?;
    let (who, verb) = rule_words(who, verb, more, on.as_deref(), crate::access_target::file_here, |w| known_word(ps.store(), w))?;
    let v = parse_use_verb(&verb)?;
    let name = verb_name(v);
    crate::access_target::set_group_labels(ps.store());
    let words = crate::access_target::Words::of(ps.store());
    let who = crate::access_target::parse_who(&who, ps.store(), &words)?;
    let on = crate::access_target::parse_on(on.as_deref(), me, ps.store(), &words)?;
    let mut objects = words.makes.take();
    if let Some(why) = crate::access_target::never_on_refusal(&on) {
        bail_usage!("{why}");
    }
    let object = Object::Never { who: who.clone(), verb: v, on: on.clone() };
    let text = crate::rules_cmd::rule_sentence(crate::rules_cmd::Kind::Never, &who, name, &on);
    objects.push(object);
    if preview {
        return crate::rules_cmd::print_preview(&ps, &me, &objects, &text, json_out);
    }
    if on == Target::Device(me) && who == Grantee::All {
        ps.update_local_settings(|ls| {
            if off {
                ls.never.remove(name);
            } else {
                ls.never.insert(name.to_string());
            }
        })?;
        let _ = crate::ctl::try_access_sync().await;
        if json_out {
            ui::json_out(&json!({ "ok": true, "action": "never", "device": device_id(&me), "verb": name, "on": !off, "local": true }));
        } else if off {
            ui::say(&format!("{} {name} on this device follows its rules again", ui::paint(ui::Tone::Ok, "ok")));
        } else {
            ui::say(&format!("{} never {name} on this device: no rule allows it until you switch it off here", ui::paint(ui::Tone::Ok, "ok")));
        }
        return Ok(());
    }
    if off {
        if let Target::Device(dev) = &on {
            if *dev != me && who == Grantee::All {
                return Err(err(ExitKind::Denied, never_off_elsewhere(&label(dev), dev, name)));
            }
        }
        bail_usage!("--off switches this device's own never (`tunlion never @all {name} --off` here); a signed never ends when you revoke it by the name `tunlion rules` shows");
    }
    if let Some(signed) = through_the_ceremony(
        &mut ps,
        objects,
        me,
        &auth,
        json_out,
        yes,
        "never",
        &text,
        vec![format!("Sign: {text}?"), "  A never wins over every grant. It ends only with `tunlion revoke`, with owner proof.".into()],
        "  Sign it with owner proof?",
    )
    .await?
    {
        report_signed("never", &describe_object(&signed.object), signed.hash(), "owner proof", json_out)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    /// The computed sets keep their `@`: `--on @all` and `--on @default`
    /// name no accounts, and accounts go before the first `@`.
    #[test]
    fn on_splits_accounts_at_the_first_at_and_keeps_the_computed_sets() {
        use super::split_on;
        assert_eq!(split_on(None), (None, None));
        assert_eq!(split_on(Some("dovm")), (None, Some("dovm")));
        assert_eq!(split_on(Some("@all")), (None, Some("@all")));
        assert_eq!(split_on(Some("@default")), (None, Some("@default")));
        assert_eq!(split_on(Some("builder,root@dovm")), (Some("builder,root"), Some("dovm")));
        assert_eq!(split_on(Some("root@@all")), (Some("root"), Some("@all")));
        assert_eq!(split_on(Some("*@@default")), (Some("*"), Some("@default")));
    }

    /// A bad verb or end is a usage error (exit 2) on any device, before any
    /// state: a fresh config directory with no identity and no access store
    /// still says "unknown verb", never "run setup first".
    #[tokio::test]
    async fn a_bad_verb_is_a_usage_error_before_any_state() {
        let _cfg = crate::tests::scratch_config_dir("grant-verb-first");
        let auth = crate::cli_def::OwnerAuthArgs::default();
        let e = grant_cmd("g22peer".into(), "nosuchcap".into(), vec![], None, None, false, auth.clone(), true, true)
            .await
            .unwrap_err();
        assert_eq!(crate::exit_codes::classify(&e), crate::exit_codes::ExitKind::Usage, "{e}");
        assert!(e.to_string().contains("unknown verb 'nosuchcap'"), "{e}");
        let e = grant_cmd("g22peer".into(), "shell".into(), vec![], None, Some("soon".into()), false, auth.clone(), true, true)
            .await
            .unwrap_err();
        assert_eq!(crate::exit_codes::classify(&e), crate::exit_codes::ExitKind::Usage, "{e}");
        let e = never_cmd("g22peer".into(), "nosuchcap".into(), vec![], None, false, false, auth, true, true).await.unwrap_err();
        assert_eq!(crate::exit_codes::classify(&e), crate::exit_codes::ExitKind::Usage, "{e}");
        assert!(e.to_string().contains("unknown verb"), "{e}");
    }

    use super::*;
    use tunlion_objects::PublicKey;

    /// A grant to one device here leads with the end the engine holds it to
    /// (the device's own access here), then the grant's own; any other rule
    /// is said as written.
    #[test]
    fn a_grant_to_one_device_here_leads_with_the_end_that_applies() {
        let _cfg = crate::tests::scratch_config_dir("a_grant_to_one_device_here_leads_with_the_end_that_applies");
        let (me, dvps) = ([1u8; 32], [2u8; 32]);
        let g = Grant {
            accounts: None,
            intro: None,
            from: Grantee::Device(dvps),
            verb: GrantVerb::Use(Verb::Shell),
            target: Target::Device(me),
            until: None,
        };
        let standing = 1_798_819_320; // 2027-01-01 16:02 UTC
        let t = granted_text(&g, &me, Some(Some(standing)));
        assert!(t.ends_with("until 2027-01-01 16:02 UTC, when its own access here ends. Your grant itself has no end"), "{t}");
        assert!(!t.contains("until revoked"), "{t}");
        assert!(granted_text(&g, &me, Some(None)).ends_with("until you revoke it (NO END)"));
        let timed = Grant { until: Some(standing - 3600), ..g.clone() };
        assert!(granted_text(&timed, &me, Some(Some(standing - 3600))).ends_with("until 2027-01-01 15:02 UTC"));
        let other = Grant { target: Target::Device([3u8; 32]), ..g.clone() };
        assert_eq!(granted_text(&other, &me, Some(Some(standing))), grant_text(&other), "a rule elsewhere is said as written");
    }

    #[test]
    fn grants_json_names_each_grants_own_end() {
        let _cfg = crate::tests::scratch_config_dir("grants_json_names_each_grants_own_end");
        let me = [1u8; 32];
        let mut r = row(Target::Device(me), PublicKey::ed25519(me));
        assert_eq!(row_json(&r, &me, None)["until"], Value::Null, "no end: null, never absent");
        r.grant.until = Some(1_796_398_200);
        let v = row_json(&r, &me, None);
        assert_eq!(v["until"], 1_796_398_200u64);
        assert_eq!(v["signed_by_this_device"], true);
    }

    /// The observed bug: revoking an already revoked grant was accepted and
    /// signed a second, redundant revoke. It must refuse in prose, before any
    /// signing, and name the grant without naming a key.
    #[test]
    fn a_second_revoke_is_refused_in_prose() {
        let me = [1u8; 32];
        let mut r = row(Target::Device(me), PublicKey::ed25519(me));
        assert_eq!(revoke_refusal(&r), None, "a grant that counts may be revoked");
        r.revoked = true;
        let msg = revoke_refusal(&r).expect("an already revoked grant is refused");
        assert!(msg.contains("already revoked"), "{msg}");
        assert!(msg.contains(&owner_sign::short(&r.name)), "names the grant, not a key: {msg}");
        assert!(!msg.contains('`') && !msg.contains("tunlion "), "prose only: {msg}");
    }

    /// The footer offers the action with a ready-to-run command and a
    /// placeholder only where the name cannot be known (C4); no secret.
    #[test]
    fn the_grants_footer_names_the_command() {
        assert!(GRANTS_FOOTER.contains("tunlion revoke"), "{}", GRANTS_FOOTER);
        assert!(GRANTS_FOOTER.contains("<name from the first column>"), "{}", GRANTS_FOOTER);
        assert!(!GRANTS_FOOTER.contains("tlk_"), "no join key in a printed command");
        assert!(!GRANTS_FOOTER.to_ascii_lowercase().contains("phrase"), "no phrase");
    }

    #[test]
    fn the_hidden_rows_line_names_the_command() {
        assert!(hidden_grants_line(0).is_none());
        let one = hidden_grants_line(1).expect("one hidden row is named");
        assert!(one.contains("1 grant is hidden") && one.contains("tunlion grants -v"), "{one}");
        let many = hidden_grants_line(3).expect("several hidden rows are named");
        assert!(many.contains("3 grants are hidden") && many.contains("tunlion grants -v"), "{many}");
        for line in [&one, &many] {
            assert!(!line.contains("tlk_"), "no join key in a printed command");
            assert!(!line.to_ascii_lowercase().contains("phrase"), "no phrase");
        }
    }

    /// The doctor style: the default view is the rows that count now; ended,
    /// revoked and cut rows are behind the verbose view (JSON keeps all).
    #[test]
    fn the_default_grants_view_shows_only_rows_that_count() {
        let me = [1u8; 32];
        let counts = row(Target::Device(me), PublicKey::ed25519(me));
        let mut ended = row(Target::Device(me), PublicKey::ed25519(me));
        ended.ended = true;
        let mut revoked = row(Target::Device(me), PublicKey::ed25519(me));
        revoked.revoked = true;
        let mut cut = row(Target::Device(me), PublicKey::ed25519(me));
        cut.subject_cut = true;
        let rows = vec![counts, ended, revoked, cut];
        let shown = visible_grants(&rows, false);
        assert_eq!(shown.len(), 1, "one row counts");
        assert!(shown[0].counts());
        assert_eq!(visible_grants(&rows, true).len(), 4, "-v shows every row");
    }

    /// A route grant for this device on another router, where no owner key
    /// is held, asks the owner: filed with --yes, offered at a terminal,
    /// refused (exit 4, with how) otherwise. Anything else is the grant as
    /// typed.
    #[test]
    fn a_route_for_this_device_without_an_owner_key_asks_the_owner() {
        for person in [false, true] {
            for yes in [false, true] {
                assert_eq!(route_ask_path(false, false, person, yes), AskPath::NotAsked, "not a route for me");
                assert_eq!(route_ask_path(true, true, person, yes), AskPath::NotAsked, "the owner key is here");
            }
        }
        assert_eq!(route_ask_path(true, false, false, true), AskPath::File);
        assert_eq!(route_ask_path(true, false, true, true), AskPath::File);
        assert_eq!(route_ask_path(true, false, true, false), AskPath::Offer);
        assert_eq!(route_ask_path(true, false, false, false), AskPath::Refuse);
        let why = route_ask_refusal("tunlion grant phone route:0.0.0.0/0 --on studio");
        assert!(why.contains("--yes") && why.contains("tunlion requests") && !why.contains('\u{2014}'), "{why}");
    }

    /// `set exit-node <router>` asks only for a router this device holds
    /// no counting exit grant through.
    #[test]
    fn an_exit_node_setting_asks_only_without_its_grant() {
        let (me, studio, nas) = ([1u8; 32], [3u8; 32], [4u8; 32]);
        let mut held = row(Target::Device(studio), PublicKey::ed25519([9u8; 32]));
        held.grant.from = Grantee::Device(me);
        held.grant.verb = parse_grant_verb("route:0.0.0.0/0").unwrap();
        let rows = vec![held.clone()];
        assert!(!exit_node_ungranted("studio", &rows, &me, &studio), "held");
        assert!(exit_node_ungranted("nas", &rows, &me, &nas), "not held");
        for v in ["none", "granted", " ", "NONE"] {
            assert!(!exit_node_ungranted(v, &rows, &me, &nas), "{v} names no router");
        }
        let mut revoked = held.clone();
        revoked.revoked = true;
        assert!(exit_node_ungranted("studio", &[revoked], &me, &studio), "a revoked grant is no grant");
        let mut lan = held;
        lan.grant.verb = parse_grant_verb("route:192.168.1.0/24").unwrap();
        assert!(exit_node_ungranted("studio", &[lan], &me, &studio), "a network grant is not an exit grant");
    }

    #[test]
    fn the_review_says_when_the_router_is_not_on_the_network() {
        let facts = (vec![("192.168.1.0/24".to_string(), "eth0".to_string(), false), ("10.0.0.0/16".to_string(), String::new(), false)], true);
        assert!(route_notes("192.168.1.0/24", "studio", Some(&facts)).is_empty(), "on it");
        assert!(route_notes("192.168.1.128/25", "studio", Some(&facts)).is_empty(), "inside it");
        assert_eq!(
            route_notes("172.16.0.0/12", "studio", Some(&facts)),
            vec!["  studio is not on 172.16.0.0/12. It is on 192.168.1.0/24 (eth0), 10.0.0.0/16."]
        );
        assert!(route_notes("0.0.0.0/0", "studio", Some(&facts)).is_empty(), "an exit route needs no network");
        let cannot = (facts.0.clone(), false);
        assert_eq!(route_notes("0.0.0.0/0", "mac", Some(&cannot)).len(), 1);
        assert!(route_notes("0.0.0.0/0", "mac", Some(&cannot))[0].contains("cannot forward"));
        assert_eq!(route_notes("10.1.0.0/16", "vps", Some(&(vec![], true))), vec!["  vps is not on 10.1.0.0/16, and on no network it could share."]);
        assert!(route_notes("10.1.0.0/16", "nas", None)[0].contains("not known here"));
        for l in route_notes("172.16.0.0/12", "studio", Some(&facts)) {
            assert!(!l.contains('\u{2014}'));
        }
    }

    /// One exit node per device: a new exit grant replaces every other
    /// counting exit grant for that device, and nothing else.
    #[test]
    fn an_exit_grant_replaces_the_devices_exit_grant() {
        let me = [1u8; 32];
        let phone = [2u8; 32];
        let (studio, nas) = ([3u8; 32], [4u8; 32]);
        let route = |cidr: &str, who: [u8; 32], on: [u8; 32]| -> GrantRow {
            let mut r = row(Target::Device(on), PublicKey::ed25519(me));
            r.grant.from = Grantee::Device(who);
            r.grant.verb = parse_grant_verb(&format!("route:{cidr}")).unwrap();
            r
        };
        let old = route("0.0.0.0/0", phone, studio);
        let v6 = route("::/0", phone, studio);
        let lan = route("192.168.1.0/24", phone, studio);
        let other = route("0.0.0.0/0", [9u8; 32], studio);
        let mut gone = route("0.0.0.0/0", phone, nas);
        gone.revoked = true;
        let rows = vec![old, v6, lan, other, gone];
        let new = route("0.0.0.0/0", phone, nas).grant;
        let replaced: Vec<String> = filament_peerloop::owner_plan::exit_grants_replaced(&rows, &new).iter().map(|r| format!("{:?}", r.grant.verb)).collect();
        assert_eq!(replaced.len(), 2, "the phone's two exit grants via studio: {replaced:?}");
        assert!(filament_peerloop::owner_plan::exit_grants_replaced(&rows, &rows[2].grant).is_empty(), "a network grant replaces nothing");
        assert!(filament_peerloop::owner_plan::exit_grants_replaced(&rows, &rows[0].grant).iter().all(|r| r.grant.target != rows[0].grant.target || r.grant.verb != rows[0].grant.verb), "the same grant again is not replaced by itself");
    }

    fn row(target: Target, signer: PublicKey) -> GrantRow {
        GrantRow {
            name: [0xab; 32],
            grant: Grant { accounts: None, intro: None, from: Grantee::All, verb: GrantVerb::Use(Verb::Files), target, until: None },
            signer,
            signer_live: true,
            revoked: false,
            ends_at: None,
            ended: false,
            subject_cut: false,
        }
    }

    /// The remedy a refusal prints (`refusal::grant_shell_cmd`), run as
    /// printed: parsed by the CLI, planned against the store, signed the way
    /// the command signs it, and then the engine allows the shell. A device
    /// outside the mesh gets an introduction from this device's pairing, or is
    /// refused when it has none; with owner proof on another device it is
    /// refused.
    #[test]
    fn the_printed_shell_remedy_works_end_to_end() {
        use filament_peerloop::access_store::{PersistentAccessStore, decide};
        // Its own config dir: this process's identity and name are read
        // there, never from the machine running the test.
        let _cfg = crate::tests::scratch_config_dir("printed-shell-remedy");
        use ring::signature::{Ed25519KeyPair, KeyPair};
        use tunlion_objects::{CredKind, Credential, PublicKey, Signed};
        use tunlion_owner_proof::phrase::RecoveryPhrase;

        let key = |seed: u8| {
            let kp = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
            let pk: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
            (kp, pk)
        };
        let dir = std::env::temp_dir().join(format!("tl-grant-remedy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let phrase = RecoveryPhrase::generate().unwrap();
        let sk = phrase.signing_key();
        let ppk = sk.public_key();
        let by_phrase = |o: Object| Signed::sign(o, ppk.clone(), |m| sk.sign(m).to_vec());
        let (me_kp, me) = key(1);
        let by_me = |o: Object| Signed::sign(o, PublicKey::ed25519(me), |m| me_kp.sign(m).as_ref().to_vec());
        let (_, member) = key(2);
        let (_, paired) = key(3);
        let (_, stranger) = key(4);
        let mut ps = PersistentAccessStore::open(&dir).unwrap();
        ps.set_root(tunlion_objects::owner_fingerprint(&ppk)).unwrap();
        for o in [
            Object::Genesis { cred: Credential { kind: CredKind::Phrase, key: ppk.clone(), label: "p".into(), held_on: None } },
            Object::Mesh { window: 86_400, until: None },
            Object::Enrol { device: me, until: None, name: None },
            Object::Enrol { device: member, until: None, name: None },
        ] {
            ps.insert_signed(&by_phrase(o)).unwrap();
        }
        ps.insert_signed(&by_me(Object::Pair { subject: paired, until: None, introduced_by: None })).unwrap();
        let now = 1_800_000_000;
        // Heard from the mesh just now, so outsiders are not paused (rule 7).
        ps.record_heard(now).unwrap();
        let shell = tunlion_access::Ask::Use(tunlion_access::Verb::Shell);
        let allowed = |ps: &PersistentAccessStore, s: &DeviceKey| decide(ps.store(), &me, ps.local_state(), s, &shell, now).0;

        // Run each printed remedy on this device (the target): device layer.
        for subject in [member, paired] {
            assert!(!allowed(&ps, &subject), "refused before the remedy");
            let line = crate::refusal::grant_shell_cmd(&device_id(&subject), &device_id(&me));
            let argv: Vec<&str> = line.split_whitespace().collect();
            let Some(crate::Cmd::Grant { from, verb, on, until, .. }) =
                <crate::Cli as clap::Parser>::try_parse_from(&argv).expect("the remedy parses").cmd
            else {
                panic!("not a grant: {line}")
            };
            let mut g = Grant { accounts: None,
                intro: None,
                from: parse_grantee(from.as_deref().unwrap(), ps.store()).unwrap(),
                verb: parse_grant_verb(verb.as_deref().unwrap()).unwrap(),
                target: parse_target(on.as_deref(), me, ps.store()).unwrap(),
                until: grant_until(until.as_deref(), now).unwrap(),
            };
            assert!(is_device_layer(&g.target, &me));
            attach_intro(&mut g, ps.store(), ps.local_state(), me, true, &[], now).unwrap();
            assert_eq!(g.intro.is_some(), subject == paired, "only the outsider rests on the pairing");
            ps.insert_signed(&by_me(Object::Grant(g))).unwrap();
            assert!(allowed(&ps, &subject), "the remedy, run as printed, allows the shell");
        }

        // Neither a member nor paired: refused, nothing signed.
        let mut g = Grant { accounts: None,
            intro: None,
            from: Grantee::Device(stranger),
            verb: GrantVerb::Use(Verb::Shell),
            target: Target::Device(me),
            until: None,
        };
        let e = attach_intro(&mut g, ps.store(), ps.local_state(), me, true, &[], now).unwrap_err();
        assert!(e.to_string().contains("pair it first"), "{e}");
        // With owner proof on another device, an outsider is refused even when
        // paired here; a queued enrolment makes it a member.
        let mut g = Grant { from: Grantee::Device(paired), target: Target::Device(member), ..g };
        assert!(attach_intro(&mut g, ps.store(), ps.local_state(), me, false, &[], now).is_err());
        assert!(attach_intro(&mut g, ps.store(), ps.local_state(), me, false, &[paired], now).is_ok());

        // A runner that joined with a join key in group `ci`, through the
        // real redemption. The hint names it by the group the key-member
        // lookup reports; the command, parsed by the real CLI, grants shell
        // on EVERY device in that group, so a second runner on the same key
        // gets it too (the breadth the hint states), and a device outside
        // `ci` does not.
        use filament_peerloop::authkey_access::{
            AdmitterState, AuthKeyToken, check_challenge, device_proof_bytes, key_members, make_hello_msg, make_proof_msg,
        };
        let root = tunlion_objects::owner_fingerprint(&ppk);
        let tok = AuthKeyToken::generate(&root).unwrap();
        ps.insert_signed(&by_phrase(Object::GroupMake { group: tunlion_objects::test_group("ci"), name: "ci".into() })).unwrap();
        crate::access_target::set_group_labels(ps.store());
        ps.insert_signed(&by_phrase(Object::AuthKey {
            key_id: tok.key_id,
            public: tok.public_key().unwrap(),
            groups: vec![tunlion_objects::test_group("ci")],
            uses: None,
            expires: now + 86_400,
            ephemeral: true,
            own: false,
            name: None,
        }))
        .unwrap();
        let mut admitter = AdmitterState::default();
        let mut join = |ps: &mut PersistentAccessStore, seed: u8, pid: &str| {
            let (kp, dev) = key(seed);
            let ch = admitter.handle_hello(ps, &me, pid, &make_hello_msg(&tok, &dev).unwrap(), now);
            let (r, nonce, at) = check_challenge(&tok, &ch).expect("a challenge");
            let proof = tok.sign_redemption(&dev, nonce, at).unwrap();
            let dsig = kp.sign(&device_proof_bytes(&r, &tok.key_id, &dev, nonce, at));
            let ack = admitter.handle_proof(
                ps,
                &me,
                pid,
                &make_proof_msg(&tok.key_id, nonce, at, &proof, dsig.as_ref()),
                |m| me_kp.sign(m).as_ref().to_vec(),
                now,
            );
            assert_eq!(ack["type"], filament_peerloop::authkey_access::AUTHKEY_ACK_TYPE, "{ack}");
            dev
        };
        let runner = join(&mut ps, 5, "p5");
        let runner2 = join(&mut ps, 6, "p6");
        let m = key_members(ps.store(), Some(&me), ps.local_state(), now)
            .into_iter()
            .find(|m| m.device == runner)
            .expect("the runner is a key member");
        let runner_name = filament_peerloop::device_ref::DeviceRef::for_key(&runner, None).key_name;
        let facts = crate::refusal::PeerFacts { in_mesh: true, key_groups: Some(m.groups.clone()) };
        let text = crate::refusal::owner_grant_shell_text(&crate::device_names::DeviceAddr::new(runner_name.as_str()), &crate::display_name(), &facts);
        let printed = &text[text.find("tunlion grant ").expect("a grant command")..];
        let printed = printed.split("  (").next().unwrap();
        // The printed subject is this device's own name. Resolved as printed,
        // it is THIS process's device key; the store above was built for the
        // test's `me`, so the engine half of the check stands `me` in for it.
        let mut argv: Vec<String> = printed.split_whitespace().map(str::to_string).collect();
        if let Ok(mine) = crate::overlay::overlay_pubkey_bytes() {
            assert_eq!(
                parse_grantee(&argv[2], ps.store()).expect("the printed subject resolves"),
                Grantee::Device(mine),
                "the printed subject names this device"
            );
        }
        argv[2] = device_id(&me);
        let Some(crate::Cmd::Grant { from, verb, on, until, .. }) =
            <crate::Cli as clap::Parser>::try_parse_from(&argv).expect("the group remedy parses").cmd
        else {
            panic!("not a grant: {printed}")
        };
        let mut g = Grant { accounts: None,
            intro: None,
            from: parse_grantee(from.as_deref().unwrap(), ps.store()).unwrap(),
            verb: parse_grant_verb(verb.as_deref().unwrap()).unwrap(),
            target: parse_target(on.as_deref(), me, ps.store()).expect("the printed target names something here"),
            until: grant_until(until.as_deref(), now).unwrap(),
        };
        assert!(!is_device_layer(&g.target, &me), "a group grant needs owner proof");
        attach_intro(&mut g, ps.store(), ps.local_state(), me, false, &[], now).unwrap();
        let shell_on = |ps: &PersistentAccessStore, t: &DeviceKey| decide(ps.store(), t, ps.local_state(), &me, &shell, now).0;
        assert!(!shell_on(&ps, &runner) && !shell_on(&ps, &runner2), "refused before the remedy");
        let target = g.target.clone();
        ps.insert_signed(&by_phrase(Object::Grant(g))).unwrap();
        assert!(shell_on(&ps, &runner), "the group remedy, run as printed, allows the shell on the runner");
        assert!(shell_on(&ps, &runner2), "and on every runner of that key, as the hint says");
        assert!(!shell_on(&ps, &member), "and on no device outside the group");
        // The words, after the engine has had its say.
        assert_eq!(target, Target::Group(tunlion_objects::test_group("ci")));
        // The enrol a refusal prints for a device outside the mesh. Named:
        // the command parses and resolves as typed, with no prompt. Unnamed
        // (this test's store has no record for it): words that point at the
        // full key the refusal shows first, which resolves as printed.
        let mut g = Grant { accounts: None,
            intro: None,
            from: Grantee::Device(paired),
            verb: GrantVerb::Use(Verb::Shell),
            target: Target::Device(member),
            until: None,
        };
        let e = attach_intro(&mut g, ps.store(), ps.local_state(), me, false, &[], now).unwrap_err().to_string();
        assert!(e.contains("`tunlion add --for device`, then `tunlion join <code>` on the device with the full key above"), "{e}");
        let shown = &e[e.find('(').unwrap() + 1..e.find(')').unwrap()];
        assert_eq!(crate::access_target::resolve_device_as(shown, ps.store(), false).unwrap(), paired, "{e}");
        let named = enrol_hint(Some("old-laptop"));
        assert_eq!(named, "`tunlion add --for device`, then `tunlion join <code>` on old-laptop");
        // The one way in parses as typed: the first command of the hint.
        let first = named.split('`').nth(1).unwrap();
        let argv: Vec<&str> = first.split_whitespace().collect();
        assert!(<crate::Cli as clap::Parser>::try_parse_from(&argv).is_ok(), "{first}");
        assert!(text.contains("with owner proof, on any of its devices") && text.contains("every device in group ci"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A shell grant on an owner device prints one line naming who may now
    /// open a shell there; any other grant prints none.
    #[test]
    fn a_shell_grant_on_an_owner_device_warns_once() {
        let _cfg = crate::tests::scratch_config_dir("a_shell_grant_on_an_owner_device_warns_o");
        crate::access_target::put_group_label(tunlion_objects::test_group("ci"), "ci");
        let me = [1; 32];
        let other = [2; 32];
        let g = |from, verb, target| Grant { accounts: None, intro: None, from, verb, target, until: None };
        let shell = GrantVerb::Use(Verb::Shell);
        assert_eq!(
            owner_shell_warning(&g(Grantee::Device(other), shell.clone(), Target::Device(me)), &me, |_| true).as_deref(),
            Some(format!("that device may open a shell on this device as you.\n  {PRIMARY_SHELL_LINE}").as_str())
        );
        assert_eq!(
            owner_shell_warning(&g(Grantee::Group(tunlion_objects::test_group("ci")), shell.clone(), Target::Device(me)), &me, |_| true).as_deref(),
            Some(format!("every device in group ci may open a shell on this device as you.\n  {PRIMARY_SHELL_LINE}").as_str())
        );
        assert_eq!(
            owner_shell_warning(&g(Grantee::All, shell.clone(), Target::Device(me)), &me, |_| true).as_deref(),
            Some(format!("every device may open a shell on this device as you.\n  {PRIMARY_SHELL_LINE}").as_str()),
            "a shell grant here for every device at once warns once"
        );
        assert_eq!(owner_shell_warning(&g(Grantee::Device(other), shell.clone(), Target::Device(me)), &me, |_| false), None);
        assert_eq!(
            owner_shell_warning(&g(Grantee::Device(other), GrantVerb::Use(Verb::Files), Target::Device(me)), &me, |_| true),
            None
        );
        assert_eq!(
            owner_shell_warning(&g(Grantee::Device(other), shell.clone(), Target::All), &me, |_| true).as_deref(),
            Some("that device may open a shell on primary devices as their users.")
        );
        assert_eq!(
            owner_shell_warning(&g(Grantee::Device(other), shell.clone(), Target::Group(tunlion_objects::test_group("ci"))), &me, |_| true).as_deref(),
            Some("that device may open a shell on primary devices in group ci as their users.")
        );
        assert_eq!(owner_shell_warning(&g(Grantee::Device(other), shell, Target::All), &me, |_| false), None);
    }

    #[test]
    fn until_takes_never_durations_and_dates() {
        let now = 1_800_000_000;
        assert_eq!(grant_until(None, now).unwrap(), None);
        assert_eq!(grant_until(Some("never"), now).unwrap(), None);
        assert_eq!(grant_until(Some("7d"), now).unwrap(), Some(now + 7 * 86_400));
        assert_eq!(grant_until(Some("2027-03-15"), now).unwrap(), Some(1_805_068_800));
        assert!(grant_until(Some("2020-01-01"), now).is_err());
        assert!(grant_until(Some("soon"), now).is_err());
        assert_eq!(grant_until(Some("1800000600"), now).unwrap(), Some(1_800_000_600));
        assert!(grant_until(Some("1700000000"), now).is_err());
    }

    #[test]
    fn a_revoke_is_device_layer_only_for_this_devices_grants() {
        let me = [1; 32];
        let other = [2; 32];
        let cred = PublicKey::ed25519([7; 32]);
        assert!(revoke_is_device_layer(&row(Target::Device(me), cred.clone()), &me));
        assert!(revoke_is_device_layer(&row(Target::Device(other), PublicKey::ed25519(me)), &me));
        assert!(!revoke_is_device_layer(&row(Target::Device(other), cred.clone()), &me));
        assert!(!revoke_is_device_layer(&row(Target::All, cred), &me));
    }

    /// [`access_here`] for each kind of access a device holds here: a code
    /// pairing's grant (ended here, not extendable past the pairing), a
    /// shorter grant under a pairing (extendable up to the pairing's end), a
    /// member's own grant (extendable by an hour), one signed with owner
    /// proof (ended here, no end to move), and a rule for everyone (how a
    /// join-key member is let in: no one device's own, so nothing). End now's
    /// `revoke` of the code pairing's grant really ends that access.
    #[test]
    fn access_here_decides_each_kind_of_access() {
        use filament_peerloop::access_store::{PersistentAccessStore, decide};
        use ring::signature::{Ed25519KeyPair, KeyPair};
        use tunlion_objects::{CredKind, Credential, Signed};
        use tunlion_owner_proof::phrase::RecoveryPhrase;
        let _cfg = crate::tests::scratch_config_dir("access-here-kinds");
        let key = |seed: u8| {
            let kp = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
            let pk: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
            (kp, pk)
        };
        let dir = std::env::temp_dir().join(format!("tl-access-here-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let phrase = RecoveryPhrase::generate().unwrap();
        let sk = phrase.signing_key();
        let ppk = sk.public_key();
        let by_phrase = |o: Object| Signed::sign(o, ppk.clone(), |m| sk.sign(m).to_vec());
        let (me_kp, me) = key(1);
        let by_me = |o: Object| Signed::sign(o, PublicKey::ed25519(me), |m| me_kp.sign(m).as_ref().to_vec());
        let sign = |m: &[u8]| -> std::result::Result<[u8; 64], String> { Ok(me_kp.sign(m).as_ref().try_into().unwrap()) };
        let ((_, member), (_, owned), (_, coded), (_, short), (_, temp)) = (key(2), key(3), key(4), key(5), key(6));
        let now = 1_800_000_000;
        let day = now + 86_400;
        let mut ps = PersistentAccessStore::open(&dir).unwrap();
        ps.set_root(tunlion_objects::owner_fingerprint(&ppk)).unwrap();
        let everyone = by_phrase(Object::Grant(Grant { accounts: None, intro: None, from: Grantee::All, verb: GrantVerb::Use(Verb::Folders), target: Target::Device(me), until: None }));
        let owner_grant = by_phrase(Object::Grant(Grant { accounts: None, intro: None, from: Grantee::Device(owned), verb: GrantVerb::Use(Verb::Shell), target: Target::Device(me), until: None }));
        let member_grant = by_me(Object::Grant(Grant { accounts: None, intro: None, from: Grantee::Device(member), verb: GrantVerb::Use(Verb::Files), target: Target::Device(me), until: Some(now + 600) }));
        // A shell as alice, and a connect to a service here: granted again
        // with the same `--on`.
        let alice = tunlion_objects::Accounts::named(vec!["alice"]).unwrap();
        let alice_shell_accounts = Some(alice.clone());
        let alice_shell = by_me(Object::Grant(Grant { accounts: Some(alice), intro: None, from: Grantee::Device(member), verb: GrantVerb::Use(Verb::Shell), target: Target::Device(me), until: Some(now + 600) }));
        let web = by_me(Object::Grant(Grant { accounts: None, intro: None, from: Grantee::Device(member), verb: GrantVerb::Connect, target: Target::Service(me, "web".into()), until: None }));
        // An owner's route through this device for the member: not End now's.
        let route = by_phrase(Object::Grant(Grant { accounts: None, intro: None, from: Grantee::Device(member), verb: GrantVerb::Route(tunlion_objects::Prefix::new("10.0.0.0".parse().unwrap(), 8).unwrap()), target: Target::Device(me), until: None }));
        // A temporary member, enrolled for 20 minutes: its grants end with
        // that, whatever they name.
        let temp_files = by_me(Object::Grant(Grant { accounts: None, intro: None, from: Grantee::Device(temp), verb: GrantVerb::Use(Verb::Files), target: Target::Device(me), until: Some(now + 600) }));
        let temp_shell = by_me(Object::Grant(Grant { accounts: None, intro: None, from: Grantee::Device(temp), verb: GrantVerb::Use(Verb::Shell), target: Target::Device(me), until: Some(now + 1200) }));
        for o in [
            by_phrase(Object::Genesis { cred: Credential { kind: CredKind::Phrase, key: ppk.clone(), label: "p".into(), held_on: None } }),
            by_phrase(Object::Mesh { window: 86_400, until: None }),
            by_phrase(Object::Enrol { device: me, until: None, name: None }),
            by_phrase(Object::Enrol { device: member, until: None, name: None }),
            by_phrase(Object::Enrol { device: owned, until: None, name: None }),
            by_phrase(Object::Enrol { device: temp, until: Some(now + 1200), name: None }),
            alice_shell.clone(),
            web.clone(),
            route.clone(),
            temp_files.clone(),
            temp_shell.clone(),
            everyone.clone(),
            owner_grant.clone(),
            member_grant.clone(),
        ] {
            ps.insert_signed(&o).unwrap();
        }
        ps.record_heard(now).unwrap();
        // A person connected with a code for a day: their grant ends with it.
        let (_, coded_grants) = filament_peerloop::access_gate::introduce_in(&mut ps, me, &sign, coded, day, &[tunlion_access::Verb::Files]).unwrap();
        // A person paired for a day whose grant ends in ten minutes.
        filament_peerloop::access_gate::introduce_in(&mut ps, me, &sign, short, day, &[]).unwrap();
        filament_peerloop::access_gate::grant_here_in(&mut ps, me, &sign, short, tunlion_access::Verb::Files, Some(now + 600), now).unwrap();
        let rows = grant_rows(ps.store(), Some(&me), ps.local_state(), now);
        let of = |name: Hash| access_here(rows.iter().find(|r| r.name == name).unwrap(), ps.store(), ps.local_state(), &me, &[], now);
        let of_device = |d: DeviceKey| rows.iter().filter_map(|r| access_here(r, ps.store(), ps.local_state(), &me, &[], now)).filter(|a| a.device == d).collect::<Vec<_>>();

        assert_eq!(
            of(coded_grants[0].1),
            Some(AccessHere { device: coded, verb: GrantVerb::Use(Verb::Files), by_pairing: true, ends_here: true, extends_to: None }),
            "a code pairing's grant ends here and cannot outlast the pairing"
        );
        assert_eq!(
            of_device(short),
            vec![AccessHere { device: short, verb: GrantVerb::Use(Verb::Files), by_pairing: true, ends_here: true, extends_to: Some(now + 600 + EXTEND_SECS) }],
            "a shorter grant under a pairing extends by the hour, inside the pairing"
        );
        assert_eq!(of(member_grant.hash()), Some(AccessHere { device: member, verb: GrantVerb::Use(Verb::Files), by_pairing: false, ends_here: true, extends_to: Some(now + 600 + EXTEND_SECS) }));
        assert_eq!(of(owner_grant.hash()), Some(AccessHere { device: owned, verb: GrantVerb::Use(Verb::Shell), by_pairing: false, ends_here: true, extends_to: None }), "owner proof's grant on this device ends here; no end to move");
        assert_eq!(of(everyone.hash()), None, "a rule for everyone is no one device's own access");
        // Extend signs the same grant, accounts and all, to a later end.
        let shell_row = rows.iter().find(|r| r.name == alice_shell.hash()).unwrap();
        let (next, to) = extended(shell_row, ps.store(), ps.local_state(), &me, member, &[], now, EXTEND_SECS).unwrap();
        assert_eq!((next.accounts, next.target, to), (alice_shell_accounts, Target::Device(me), now + 600 + EXTEND_SECS), "Extend keeps the accounts");
        let svc = of(web.hash()).expect("a connect to a service here is the device's own grant, and End now ends it");
        assert_eq!((svc.verb, svc.extends_to), (GrantVerb::Connect, None));
        assert!(rows.iter().any(|r| r.name == route.hash() && r.counts()), "the route grant is held and counts");
        assert_eq!(of(route.hash()), None, "a route is the owner's: End now leaves it, as Undo could not sign it back");
        assert_eq!(of(temp_files.hash()).and_then(|a| a.extends_to), Some(now + 1200), "Extend says the end the enrolment allows, not an hour");
        assert_eq!(of(temp_shell.hash()).and_then(|a| a.extends_to), None, "it already ends with the enrolment: nothing to extend");
        // What Extend signs for it, the engine holds to that same end.
        let mut next = temp_files.object.clone();
        if let Object::Grant(g) = &mut next {
            g.until = Some(now + 1200);
        }
        ps.insert_signed(&by_me(next)).unwrap();
        ps.insert_signed(&by_me(Object::Revoke { grant: temp_files.hash() })).unwrap();
        assert_eq!(filament_peerloop::access_gate::held_until_in(&ps, me, temp, tunlion_access::Verb::Files, now), Some(Some(now + 1200)));

        // `requests --json` Ending soon carries the same decision.
        let ending = |key: &DeviceKey, cap: &str| crate::api_types::EndingSoon {
            cap: Some(cap.into()), caps: vec![cap.into()], ends: now + 600, name: "x".into(), key: Some(hex::encode(key)), extends_to: None,
        };
        let ext = |e: &crate::api_types::EndingSoon| extends_to_of(&rows, ps.store(), ps.local_state(), &me, &[], e, now);
        assert_eq!(ext(&ending(&coded, "transfer")), None, "Ending soon offers no Extend for a code pairing's end");
        assert_eq!(ext(&ending(&short, "transfer")), Some(now + 600 + EXTEND_SECS));
        assert_eq!(ext(&ending(&short, "shell")), None, "another capability's grant is not this end's");
        assert_eq!(ext(&crate::api_types::EndingSoon { key: None, ..ending(&short, "transfer") }), None, "no key, no guess by name");

        // The grant 'Extend 1 hour' asks for, under the same pairing cap:
        // it reaches exactly `extends_to`, never past the pairing.
        let mut g = Grant { accounts: None, intro: None, from: Grantee::Device(short), verb: GrantVerb::Use(Verb::Files), target: Target::Device(me), until: Some(day + 3600) };
        attach_intro(&mut g, ps.store(), ps.local_state(), me, true, &[], now).unwrap();
        assert_eq!(g.until, Some(day), "grant caps at the pairing's end, which access_here reads");

        // End now: `revoke` of the code pairing's grant, signed here, ends
        // that person's access.
        let files = tunlion_access::Ask::Use(tunlion_access::Verb::Files);
        assert!(decide(ps.store(), &me, ps.local_state(), &coded, &files, now).0, "the code pairing lets them send files");
        let row = rows.iter().find(|r| r.name == coded_grants[0].1).unwrap();
        assert!(revoke_is_device_layer(row, &me));
        ps.insert_signed(&by_me(Object::Revoke { grant: row.name })).unwrap();
        assert!(!decide(ps.store(), &me, ps.local_state(), &coded, &files, now).0, "End now ended it");
        let rows = grant_rows(ps.store(), Some(&me), ps.local_state(), now);
        assert!(rows.iter().filter_map(|r| access_here(r, ps.store(), ps.local_state(), &me, &[], now)).all(|a| a.device != coded), "nothing left to end");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `grants end`, `grants extend` and `grants restore` decide from
    /// [`access_here`] and sign one change: End ends a code pairing's access
    /// (and says Undo cannot bring a grant this device signed back, as a
    /// revoke is final), Extend refuses past the pairing and moves a member's
    /// end to exactly what the engine holds, Restore brings back an owner's
    /// grant and refuses one it cannot, and a refused change writes nothing.
    #[test]
    fn end_extend_and_restore_are_one_change_each() {
        use filament_peerloop::access_store::{PersistentAccessStore, decide};
        use ring::signature::{Ed25519KeyPair, KeyPair};
        use tunlion_objects::{CredKind, Credential, Signed};
        use tunlion_owner_proof::phrase::RecoveryPhrase;
        let _cfg = crate::tests::scratch_config_dir("access-change");
        let key = |seed: u8| {
            let kp = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
            let pk: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
            (kp, pk)
        };
        let dir = std::env::temp_dir().join(format!("tl-access-change-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let phrase = RecoveryPhrase::generate().unwrap();
        let sk = phrase.signing_key();
        let ppk = sk.public_key();
        let by_phrase = |o: Object| Signed::sign(o, ppk.clone(), |m| sk.sign(m).to_vec());
        let (me_kp, me) = key(1);
        let by_me = |o: Object| Signed::sign(o, PublicKey::ed25519(me), |m| me_kp.sign(m).as_ref().to_vec());
        let sign = |m: &[u8]| -> std::result::Result<[u8; 64], String> { Ok(me_kp.sign(m).as_ref().try_into().unwrap()) };
        let ((_, member), (_, coded)) = (key(2), key(4));
        let now = 1_800_000_000;
        let mut ps = PersistentAccessStore::open(&dir).unwrap();
        ps.set_root(tunlion_objects::owner_fingerprint(&ppk)).unwrap();
        let mine = by_me(Object::Grant(Grant { accounts: None, intro: None, from: Grantee::Device(member), verb: GrantVerb::Use(Verb::Files), target: Target::Device(me), until: Some(now + 600) }));
        let owners = by_phrase(Object::Grant(Grant { accounts: None, intro: None, from: Grantee::Device(member), verb: GrantVerb::Use(Verb::Folders), target: Target::Device(me), until: None }));
        for o in [
            by_phrase(Object::Genesis { cred: Credential { kind: CredKind::Phrase, key: ppk.clone(), label: "p".into(), held_on: None } }),
            by_phrase(Object::Mesh { window: 86_400, until: None }),
            by_phrase(Object::Enrol { device: me, until: None, name: None }),
            by_phrase(Object::Enrol { device: member, until: None, name: None }),
            mine.clone(),
            owners.clone(),
        ] {
            ps.insert_signed(&o).unwrap();
        }
        ps.record_heard(now).unwrap();
        let (_, coded_grants) = filament_peerloop::access_gate::introduce_in(&mut ps, me, &sign, coded, now + 86_400, &[tunlion_access::Verb::Files]).unwrap();
        let rows = |ps: &PersistentAccessStore| grant_rows(ps.store(), Some(&me), ps.local_state(), now);
        let apply = |ps: &mut PersistentAccessStore, change: AccessChange| {
            let objects: Vec<Object> = match change {
                AccessChange::End { grants, .. } => grants.iter().map(|(h, _)| Object::Revoke { grant: *h }).collect(),
                AccessChange::Extend { grants } => grants.iter().flat_map(|(old, g, _)| [Object::Grant(g.clone()), Object::Revoke { grant: *old }]).collect(),
                AccessChange::Restore { grants } => grants.into_iter().map(Object::Grant).collect(),
            };
            ps.insert_all_or_none(&objects.into_iter().map(by_me).collect::<Vec<_>>()).unwrap();
        };
        let files = tunlion_access::Ask::Use(tunlion_access::Verb::Files);
        let folders = tunlion_access::Ask::Use(tunlion_access::Verb::Folders);

        // The code pairing: Extend refuses (it ends with its code), End ends
        // it, and says Undo cannot bring this device's own grant back.
        let r = rows(&ps);
        let e = extend_change(&r, ps.store(), ps.local_state(), &me, &coded, "device-557a", None, 3600, &[], now).unwrap_err();
        assert!(e.contains("device-557a") && e.contains("code pairing"), "{e}");
        let end = end_change(&r, ps.store(), ps.local_state(), &me, &coded, "device-557a", &[], now).unwrap();
        assert_eq!(end, AccessChange::End { grants: vec![(coded_grants[0].1, GrantVerb::Use(Verb::Files))], undo: false });
        apply(&mut ps, end);
        assert!(!decide(ps.store(), &me, ps.local_state(), &coded, &files, now).0, "End ended the code pairing's access");
        let e = end_change(&rows(&ps), ps.store(), ps.local_state(), &me, &coded, "device-557a", &[], now).unwrap_err();
        assert!(e.starts_with("nothing device-557a holds here"), "{e}");
        let e = restore_change(&rows(&ps), ps.store(), ps.local_state(), &me, &coded, "device-557a", &[hash_id(&coded_grants[0].1)], &[], now).unwrap_err();
        assert!(e.contains("cannot be brought back"), "{e}");

        // The member: Extend moves only the grant with an end, by exactly
        // `by`, revoking the old one in the same change.
        let r = rows(&ps);
        let AccessChange::Extend { grants } = extend_change(&r, ps.store(), ps.local_state(), &me, &member, "laptop", None, 1800, &[], now).unwrap() else { panic!() };
        assert_eq!(grants.iter().map(|(old, g, t)| (*old, g.verb.clone(), *t)).collect::<Vec<_>>(), [(mine.hash(), GrantVerb::Use(Verb::Files), now + 600 + 1800)]);
        apply(&mut ps, AccessChange::Extend { grants });
        assert_eq!(filament_peerloop::access_gate::held_until_in(&ps, me, member, tunlion_access::Verb::Files, now), Some(Some(now + 2400)), "one grant, the new end");
        let e = extend_change(&rows(&ps), ps.store(), ps.local_state(), &me, &member, "laptop", Some(Verb::Folders), 3600, &[], now).unwrap_err();
        assert!(e.contains("nothing here with an end"), "{e}");

        // End then Restore: the owner's grant comes back, signed here.
        let r = rows(&ps);
        let AccessChange::End { grants, undo } = end_change(&r, ps.store(), ps.local_state(), &me, &member, "laptop", &[], now).unwrap() else { panic!() };
        assert!(!undo, "this device's own grant cannot come back unchanged");
        assert_eq!(grants.len(), 2);
        apply(&mut ps, AccessChange::End { grants, undo });
        assert!(!decide(ps.store(), &me, ps.local_state(), &member, &folders, now).0);
        let back = restore_change(&rows(&ps), ps.store(), ps.local_state(), &me, &member, "laptop", &[hash_id(&owners.hash())], &[], now).unwrap();
        apply(&mut ps, back);
        assert!(decide(ps.store(), &me, ps.local_state(), &member, &folders, now).0, "Restore brought the owner's grant back");

        // A grant the owner ended with proof is not this device's to bring
        // back, even when it is that device's own grant here.
        let by_owner = by_phrase(Object::Grant(Grant { accounts: None, intro: None, from: Grantee::Device(member), verb: GrantVerb::Use(Verb::Shell), target: Target::Device(me), until: None }));
        ps.insert_signed(&by_owner).unwrap();
        ps.insert_signed(&by_phrase(Object::Revoke { grant: by_owner.hash() })).unwrap();
        let e = restore_change(&rows(&ps), ps.store(), ps.local_state(), &me, &member, "laptop", &[hash_id(&by_owner.hash())], &[], now).unwrap_err();
        assert!(e.contains("that `grants end` ended here"), "{e}");

        // One change: a refused object writes nothing, not the others.
        let before = ps.store().iter().count();
        let good = by_me(Object::Revoke { grant: [7; 32] });
        let bad = Signed::sign(Object::Revoke { grant: [8; 32] }, PublicKey::ed25519([9; 32]), |_| vec![0; 64]);
        assert!(ps.insert_all_or_none(&[good, bad]).is_err());
        assert_eq!(ps.store().iter().count(), before, "half a change was written");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `grants extend-rule` and `grants end-rule` act on a rule by its name as
    /// it is listed now. The owner's rehearsal pressed End now on a rule that
    /// Extend had just replaced and revoked the replaced rule's id, so the new
    /// one kept counting: the name now follows the replacement, Extend signs
    /// the later rule and revokes the old as one change, and a rule that is
    /// gone is refused.
    #[test]
    fn a_rule_is_extended_and_ended_as_it_is_listed_now() {
        use filament_peerloop::access_store::{PersistentAccessStore, decide};
        use ring::signature::{Ed25519KeyPair, KeyPair};
        use tunlion_objects::{CredKind, Credential, Signed};
        use tunlion_owner_proof::phrase::RecoveryPhrase;
        let _cfg = crate::tests::scratch_config_dir("rule-change");
        let key = |seed: u8| {
            let kp = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
            let pk: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
            (kp, pk)
        };
        let dir = std::env::temp_dir().join(format!("tl-rule-change-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let phrase = RecoveryPhrase::generate().unwrap();
        let sk = phrase.signing_key();
        let ppk = sk.public_key();
        let by_phrase = |o: Object| Signed::sign(o, ppk.clone(), |m| sk.sign(m).to_vec());
        let (me_kp, me) = key(1);
        let by_me = |o: Object| Signed::sign(o, PublicKey::ed25519(me), |m| me_kp.sign(m).as_ref().to_vec());
        let (_, member) = key(2);
        let now = 1_800_000_000;
        let mut ps = PersistentAccessStore::open(&dir).unwrap();
        ps.set_root(tunlion_objects::owner_fingerprint(&ppk)).unwrap();
        let shell = by_me(Object::Grant(Grant { accounts: None, intro: None, from: Grantee::Device(member), verb: GrantVerb::Use(Verb::Shell), target: Target::Device(me), until: Some(now + 7200) }));
        for o in [
            by_phrase(Object::Genesis { cred: Credential { kind: CredKind::Phrase, key: ppk.clone(), label: "p".into(), held_on: None } }),
            by_phrase(Object::Mesh { window: 86_400, until: None }),
            by_phrase(Object::Enrol { device: me, until: None, name: None }),
            by_phrase(Object::Enrol { device: member, until: None, name: None }),
            shell.clone(),
        ] {
            ps.insert_signed(&o).unwrap();
        }
        ps.record_heard(now).unwrap();
        let ask = tunlion_access::Ask::Use(tunlion_access::Verb::Shell);
        let old = hash_id(&shell.hash());

        // Extend: the later rule signed and the old revoked, one change.
        let rows = grant_rows(ps.store(), Some(&me), ps.local_state(), now);
        let row = current_rule(&rows, &old).unwrap().clone();
        let next = extended_rule(&row, ps.store(), ps.local_state(), me, true, &[], 3600, now).unwrap();
        assert_eq!(next.until, Some(now + 7200 + 3600));
        let signed = ps.insert_all_or_none(&[by_me(Object::Grant(next)), by_me(Object::Revoke { grant: row.name })]).unwrap();
        assert_eq!(signed.len(), 2, "both halves of the change");
        let new = hash_id(&signed[0]);

        // End now on the name the page drew before Extend: the CLI ends the
        // rule that replaced it, and the shell ends.
        let rows = grant_rows(ps.store(), Some(&me), ps.local_state(), now);
        assert_eq!(hash_id(&current_rule(&rows, &old).unwrap().name), new, "the replaced name follows its replacement");
        ps.insert_signed(&by_me(Object::Revoke { grant: current_rule(&rows, &old).unwrap().name })).unwrap();
        assert!(!decide(ps.store(), &me, ps.local_state(), &member, &ask, now).0, "End now ended the extended rule");

        // Gone: nothing replaced it; refused, never a revoke of a dead id.
        let rows = grant_rows(ps.store(), Some(&me), ps.local_state(), now);
        let e = current_rule(&rows, &old).unwrap_err();
        assert!(e.contains("no longer listed"), "{e}");
        // No end: nothing to move.
        let open = Grant { until: None, ..row.grant.clone() };
        let open_row = GrantRow { grant: open, ..row.clone() };
        assert!(extended_rule(&open_row, ps.store(), ps.local_state(), me, true, &[], 3600, now).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The queued answer says where it is confirmed: here (with the argv the
    /// window runs in a terminal) only when the ceremony said so.
    #[test]
    fn a_queued_answer_names_where_it_is_confirmed() {
        let here = queued_json("revoke", "s", 1, 1, false, true);
        assert_eq!(here["queued"], true);
        assert_eq!(here["confirm_here"], json!(["pending", "confirm"]));
        assert!(queued_json("revoke", "s", 1, 1, false, false).get("confirm_here").is_none());
    }

    #[test]
    fn grants_are_found_by_a_unique_prefix_only() {
        let mut a = row(Target::All, PublicKey::ed25519([7; 32]));
        a.name = [0xab; 32];
        let mut b = a.clone();
        b.name = [0xab; 32];
        b.name[3] = 0;
        let rows = vec![a, b];
        assert!(find_grant(&rows, "ababab").is_err(), "ambiguous");
        assert_eq!(find_grant(&rows, "abababab").unwrap().name, [0xab; 32]);
        assert!(find_grant(&rows, "abab").is_err(), "too short");
        assert!(find_grant(&rows, "cdcdcd").is_err(), "unknown");
    }
}
