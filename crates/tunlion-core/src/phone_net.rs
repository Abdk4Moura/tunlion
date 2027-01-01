//! The phone's network and request screens: asks waiting for the owner, the
//! networks this phone can use, and a router's page. The request model, the
//! words and the lengths are the command line's (`tunlion requests`); an
//! approval is the owner's `Answer`, signed by this phone's chip key.

use std::path::Path;

use filament_peerloop::access_gate;
use filament_peerloop::access_store::{
    grant_rows, hash_id, listed_requests, now_utc_secs, parse_device_id, request_rows, PersistentAccessStore, RequestRow,
};
use filament_peerloop::mesh::route::{connected_prefixes, decide_route, RouteFacts, RouteRefusal};
use filament_peerloop::owner_words::{grantee_words, offset_minutes, sentence, Names};
use filament_peerloop::request_words::{ask_words, exit_consequence, route_request, OWNER_APPROVES_ONLY, OWNER_DECLINES_ONLY};
use tunlion_access::requests::{ApproveWith, Asked, RequestState};
use tunlion_objects::{DeviceKey, Grant, GrantVerb, Grantee, Object, Prefix, PublicKey, Signed, Target};

use crate::owner_key::{self, OwnerPrompt, OwnerSigner};
use crate::{api_types as api, Core, CoreError, OwnerKeyState};

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PhoneRequestKind {
    /// The use of a router's network.
    Network,
    /// The use of a device as the exit node: all internet traffic.
    Exit,
    /// Files, folders or a shell.
    Access,
}

/// The two answers to one question, worded and ordered here.
#[derive(Debug, Clone, Default, PartialEq, Eq, uniffi::Record)]
pub struct PhoneButtons {
    pub yes: String,
    pub no: String,
    /// The highlighted default.
    pub yes_highlighted: bool,
}

/// All internet traffic is never the highlighted answer: the default keeps it off.
pub(crate) fn buttons(exit: bool) -> PhoneButtons {
    PhoneButtons {
        yes: "Confirm with fingerprint".into(),
        no: if exit { "No, keep off" } else { "Cancel" }.into(),
        yes_highlighted: !exit,
    }
}

/// The answers to a request: a plain no is a decline.
fn request_buttons(exit: bool) -> PhoneButtons {
    let b = buttons(exit);
    if exit {
        PhoneButtons { yes: "Allow with fingerprint".into(), ..b }
    } else {
        PhoneButtons { no: "Decline".into(), ..b }
    }
}

/// One length an approval may sign, with the sentence it signs.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PhoneLength {
    pub value: String,
    pub label: String,
    /// What the fingerprint signs.
    pub sentence: String,
}

/// One signed request waiting for the owner.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PhoneRequest {
    /// The request's hash: for calls only.
    pub id: String,
    pub kind: PhoneRequestKind,
    pub title: String,
    pub asker: String,
    /// `your device`, `person` or `guest`.
    pub asker_kind: String,
    pub buttons: PhoneButtons,
    /// The exit warning; none otherwise.
    pub warning: Option<String>,
    pub lengths: Vec<PhoneLength>,
    /// The one-touch length; none when the person must pick (more than 30 days was asked).
    pub default_length: Option<String>,
    pub can_approve: bool,
    pub can_decline: bool,
    /// Why this phone cannot answer, when it cannot.
    pub cannot_line: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PhoneNetworkState {
    /// Granted and installed here now.
    InUse,
    /// Granted, not carrying now.
    Granted,
    /// Asked; the owner has not answered.
    Asked,
    NotGranted,
    /// Granted, and this phone will not install it: `refusal` says why.
    Refused,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PhoneNetwork {
    pub refusal: Option<String>,
    pub router_key: String,
    pub router: String,
    pub cidr: String,
    pub state: PhoneNetworkState,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PhoneRouterUser {
    pub who: String,
    /// What a revoke names.
    pub grant_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PhoneRouterNetwork {
    pub cidr: String,
    pub users: Vec<PhoneRouterUser>,
}

/// One thing a grant on this router may give, worded here.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PhoneGrantChoice {
    /// What the grant's `verb` takes.
    pub verb: String,
    pub label: String,
    pub buttons: PhoneButtons,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PhoneRouterPage {
    pub choices: Vec<PhoneGrantChoice>,
    pub key: String,
    pub name: String,
    pub forwards: bool,
    pub networks: Vec<PhoneRouterNetwork>,
    pub exit_users: Vec<PhoneRouterUser>,
}

/// What one linked device's signed announce says, as the running engine holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Claim {
    pub(crate) key: DeviceKey,
    pub(crate) forwards: bool,
    /// (prefix, interface, exit): `exit` is the core's rule as the daemon's
    /// reply carries it (`access_gate::is_exit_cidr`).
    pub(crate) networks: Vec<(String, String, bool)>,
    pub(crate) installed: Vec<String>,
}

fn prefix(cidr: &str) -> Option<Prefix> {
    let (address, len) = cidr.trim().split_once('/')?;
    Prefix::new(address.parse().ok()?, len.parse().ok()?)
}

/// The engine's `L3State` reply as the claims it lists. Pure.
pub(crate) fn claims_from_reply(line: &str) -> Vec<Claim> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else { return Vec::new() };
    let texts = |v: &serde_json::Value| -> Vec<String> {
        v.as_array().into_iter().flatten().filter_map(|x| x.as_str().map(str::to_string)).collect()
    };
    v["l3"]["routes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|c| {
            Some(Claim {
                key: parse_device_id(c["key"].as_str()?)?,
                forwards: c["forwards"].as_bool() == Some(true),
                networks: c["networks"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|n| {
                        Some((n["cidr"].as_str()?.to_string(), n["iface"].as_str().unwrap_or("").to_string(), n["exit"].as_bool() == Some(true)))
                    })
                    .collect(),
                installed: texts(&c["installed"]),
            })
        })
        .collect()
}

pub(crate) const NEEDS_KEY: &str = "This phone holds no owner key. Set one up in Settings, or answer on a computer.";

/// This phone's store, device key and the time, for one read.
struct Here {
    ps: PersistentAccessStore,
    me: DeviceKey,
    now: u64,
}

fn here(dir: &Path) -> Result<Here, CoreError> {
    let me = owner_key::self_device_key(dir).ok_or_else(|| CoreError::Identity("this phone has no device key yet".into()))?;
    let mut ps = owner_key::open_rooted_store(dir)?
        .ok_or_else(|| CoreError::Refused("this phone is not one of your devices yet".into()))?;
    ps.reload_incremental().map_err(|e| CoreError::Engine(e.to_string()))?;
    Ok(Here { ps, me, now: now_utc_secs() })
}

impl Here {
    fn name<'a>(&'a self, dir: &'a Path) -> impl Fn(&DeviceKey) -> String + 'a {
        crate::access_rules::namer(dir, &self.ps, &self.me, self.now)
    }

    fn rows(&self) -> Vec<RequestRow> {
        request_rows(self.ps.store(), &self.me, self.ps.local_state(), self.now)
    }

    /// The waiting asks this phone may answer: `tunlion requests`' list, less its own.
    fn waiting(&self) -> Vec<RequestRow> {
        listed_requests(self.rows(), self.now)
            .into_iter()
            .filter(|r| r.state == RequestState::Pending && !r.mine)
            .collect()
    }

    fn grant_of(&self, r: &RequestRow) -> Option<Grant> {
        match self.ps.store().get(&r.hash).map(|s| &s.object) {
            Some(Object::Request { grant, .. }) => Some(grant.clone()),
            _ => None,
        }
    }
}

/// The local midnight after `now`, for the `today` length.
fn midnight(now: u64, utc_offset_minutes: i32) -> u64 {
    let offset = i64::from(utc_offset_minutes) * 60;
    let local = now as i64 + offset;
    ((local.div_euclid(86400) + 1) * 86400 - offset).max(0) as u64
}

fn end_of(length: &str, now: u64, utc_offset_minutes: i32) -> Option<u64> {
    if length == "today" {
        return Some(midnight(now, utc_offset_minutes));
    }
    api::length_secs(length).map(|s| now.saturating_add(s))
}

/// What signing `grant` to `until` says, devices under the names the screens use.
fn signed_sentence(name: &dyn Fn(&DeviceKey) -> String, grant: &Grant, until: u64, now: u64, utc_offset_minutes: i32) -> String {
    let object = Object::Grant(Grant { until: Some(until), ..grant.clone() });
    let names = Names::for_objects([&object], |d| Some(name(d)));
    sentence(&object, &names, now, &offset_minutes(utc_offset_minutes))
}

/// Whether this phone's chip key is a live owner key.
fn chip_ready(dir: &Path) -> Result<bool, CoreError> {
    Ok(owner_key::status(dir)?.state == OwnerKeyState::Ready)
}

/// Why this phone may not sign an answer the core says takes `with`
/// (`RequestRow::approve_with` or `decline_with`), or `None` when it may: its
/// own key always, owner proof when the chip key (rank 2, so an exit too) is
/// `ready`, and nothing when the core gives no way.
fn sign_refusal(with: Option<ApproveWith>, approve: bool, ready: bool) -> Option<&'static str> {
    match with {
        Some(ApproveWith::DeviceKey) => None,
        Some(ApproveWith::OwnerProof { .. }) => (!ready).then_some(NEEDS_KEY),
        None => Some(if approve { OWNER_APPROVES_ONLY } else { OWNER_DECLINES_ONLY }),
    }
}

pub(crate) fn requests(dir: &Path, utc_offset_minutes: i32) -> Result<Vec<PhoneRequest>, CoreError> {
    let here = here(dir)?;
    let ready = chip_ready(dir)?;
    let name = here.name(dir);
    let cards = here
        .waiting()
        .into_iter()
        .filter_map(|r| {
            let grant = here.grant_of(&r)?;
            let (asker, target) = (name(&r.asker), name(&r.target));
            let kind = match r.held.verb {
                Asked::Route(_) if r.held.verb.is_exit() => PhoneRequestKind::Exit,
                Asked::Route(_) => PhoneRequestKind::Network,
                Asked::Use(_) => PhoneRequestKind::Access,
            };
            let lengths = api::card_lengths(r.wants.as_deref())
                .into_iter()
                .filter_map(|(value, label)| {
                    let until = end_of(&value, here.now, utc_offset_minutes)?;
                    let sentence = signed_sentence(&name, &grant, until, here.now, utc_offset_minutes);
                    Some(PhoneLength { value, label, sentence })
                })
                .collect();
            let refused = sign_refusal(r.approve_with, true, ready);
            Some(PhoneRequest {
                id: hash_id(&r.hash),
                kind,
                title: ask_words(&asker, &target, &r.held.verb),
                buttons: request_buttons(kind == PhoneRequestKind::Exit),
                warning: (kind == PhoneRequestKind::Exit)
                    .then(|| exit_line(&asker, &target)),
                asker,
                asker_kind: r.asker_kind.word().replace('_', " "),
                lengths,
                default_length: api::accept_window(r.wants.as_deref()),
                can_approve: refused.is_none(),
                can_decline: sign_refusal(r.decline_with, false, ready).is_none(),
                cannot_line: refused.map(str::to_string),
            })
        })
        .collect();
    Ok(cards)
}

/// What an exit does, the desktop card's first sentence.
pub(crate) fn exit_line(asker: &str, router: &str) -> String {
    let words = exit_consequence(asker, router);
    format!("A{}.", &words[1..])
}

/// Sign with this phone's device key, as a waiting line or its own access is.
fn sign_as_device(dir: &Path, me: DeviceKey, object: Object) -> Result<Signed, CoreError> {
    let key = crate::host::existing_device_key(&dir.join(filament_peerloop::recv::store::OVERLAY_KEY_FILE))
        .ok_or_else(|| CoreError::Identity("this phone has no device key yet".into()))?;
    let signed = Signed::sign(object, PublicKey::ed25519(me), |m| key.sign(m).map(|s| s.to_vec()).unwrap_or_default());
    if signed.sig.is_empty() {
        return Err(CoreError::Identity("this phone's device key did not sign".into()));
    }
    Ok(signed)
}

fn record(dir: &Path, signed: &Signed) -> Result<(), CoreError> {
    let mut here = here(dir)?;
    here.ps.insert_signed(signed).map_err(|e| CoreError::Refused(format!("it was not recorded: {e}")))?;
    let _ = tunlion_client::tell_daemon_access_changed(dir, tunlion_client::Confirm::Wait);
    Ok(())
}

pub(crate) fn answer_request(
    dir: &Path,
    utc_offset_minutes: i32,
    id: &str,
    approve: bool,
    length: Option<&str>,
    signer: &dyn OwnerSigner,
) -> Result<String, CoreError> {
    let here = here(dir)?;
    let row = here
        .waiting()
        .into_iter()
        .find(|r| hash_id(&r.hash) == id)
        .ok_or_else(|| CoreError::Refused("that request is no longer waiting".into()))?;
    let name = here.name(dir);
    let words = ask_words(&name(&row.asker), &name(&row.target), &row.held.verb);
    let (scope, title, end) = if approve {
        let grant = here.grant_of(&row).ok_or_else(|| CoreError::Refused("that request is no longer held here".into()))?;
        let offered = api::card_lengths(row.wants.as_deref());
        let pick = match length {
            Some(l) => offered.iter().any(|(v, _)| v == l).then(|| l.to_string()),
            None => api::accept_window(row.wants.as_deref()),
        }
        .ok_or_else(|| CoreError::Usage("pick one of the lengths the card offers".into()))?;
        let until = end_of(&pick, here.now, utc_offset_minutes)
            .ok_or_else(|| CoreError::Usage(format!("'{pick}' is not a length")))?;
        let title = signed_sentence(&name, &grant, until, here.now, utc_offset_minutes);
        let end = filament_peerloop::owner_words::until_words(Some(until), here.now, &offset_minutes(utc_offset_minutes));
        (Some(Grant { until: Some(until), ..grant }), title, Some(end))
    } else {
        (None, format!("Decline: {words}"), None)
    };
    let answer = Object::Answer { request: row.hash, scope };
    let with = if approve { row.approve_with } else { row.decline_with };
    // Refused before anything is signed, whichever key would have.
    if let Some(why) = sign_refusal(with, approve, chip_ready(dir)?) {
        return Err(CoreError::Refused(why.into()));
    }
    let signed = if with == Some(ApproveWith::DeviceKey) {
        sign_as_device(dir, here.me, answer)?
    } else {
        let prompt = OwnerPrompt { title, detail: String::new(), subtitle: String::new() };
        owner_key::sign_owner_object(dir, answer, signer, prompt)?
    };
    record(dir, &signed)?;
    Ok(match end {
        Some(end) => format!("approved: {words}, {end}"),
        None => format!("declined: {words}"),
    })
}

pub(crate) fn ask_network(dir: &Path, router_key: &str, cidr: &str) -> Result<String, CoreError> {
    let router = parse_device_id(router_key).ok_or_else(|| CoreError::Usage("the device key must be 64 hex characters".into()))?;
    let prefix = prefix(cidr).ok_or_else(|| CoreError::Usage(format!("'{cidr}' is not a network")))?;
    let here = here(dir)?;
    let words = {
        let name = here.name(dir);
        format!("asked to use {}'s network {}", name(&router), cidr.trim())
    };
    if !asked(&here.rows(), &router, cidr) {
        let object = route_request(here.me, router, prefix, "1h", 3600, here.now);
        record(dir, &sign_as_device(dir, here.me, object)?)?;
    }
    Ok(words)
}

/// Whether this phone's own ask for `cidr` on `router` still waits.
fn asked(rows: &[RequestRow], router: &DeviceKey, cidr: &str) -> bool {
    let want = access_gate::parse_prefix(cidr);
    rows.iter().any(|r| {
        r.mine
            && r.state == RequestState::Pending
            && r.target == *router
            && matches!(r.held.verb, Asked::Route(p) if Some(p) == want)
    })
}

/// What this phone's route decision (`decide_route`, over the networks it is
/// `connected` to) says of each network its routers offer.
pub(crate) fn networks(dir: &Path, claims: &[Claim], connected: &[tunlion_access::Prefix]) -> Result<Vec<PhoneNetwork>, CoreError> {
    let here = here(dir)?;
    let rows = here.rows();
    let name = here.name(dir);
    let mut out = Vec::new();
    for c in claims.iter().filter(|c| c.key != here.me) {
        for offer in api::route_offers(&c.networks, c.forwards).into_iter().filter(|o| !o.exit) {
            let cidr = offer.cidr;
            let router = name(&c.key);
            let installed = c.installed.iter().any(|i| access_gate::parse_prefix(i) == access_gate::parse_prefix(&cidr));
            let rank = access_gate::route_rank_in(here.ps.store(), here.ps.local_state(), &here.me, &c.key, &cidr, here.now);
            let (state, refusal) = match decide_route(&cidr, &RouteFacts { rank, connected, kernel_routes: true }) {
                _ if installed => (PhoneNetworkState::InUse, None),
                Ok(_) => (PhoneNetworkState::Granted, None),
                Err(RouteRefusal::NotGranted) if asked(&rows, &c.key, &cidr) => (PhoneNetworkState::Asked, None),
                Err(RouteRefusal::NotGranted) => (PhoneNetworkState::NotGranted, None),
                Err(why) => (PhoneNetworkState::Refused, Some(why.words(&cidr, &router))),
            };
            out.push(PhoneNetwork { router_key: hex::encode(c.key), router, cidr, state, refusal });
        }
    }
    out.sort_by(|a, b| (&a.router, &a.cidr).cmp(&(&b.router, &b.cidr)));
    Ok(out)
}

pub(crate) fn router_page(dir: &Path, router_key: &str, claims: &[Claim]) -> Result<PhoneRouterPage, CoreError> {
    let router = parse_device_id(router_key).ok_or_else(|| CoreError::Usage("the device key must be 64 hex characters".into()))?;
    let here = here(dir)?;
    let name = here.name(dir);
    let claim = claims.iter().find(|c| c.key == router);
    let offers = claim.map(|c| api::route_offers(&c.networks, c.forwards)).unwrap_or_default();
    let mut networks: Vec<PhoneRouterNetwork> = offers
        .iter()
        .filter(|o| !o.exit)
        .map(|o| PhoneRouterNetwork { cidr: o.cidr.clone(), users: Vec::new() })
        .collect();
    let mut exit_users: Vec<PhoneRouterUser> = Vec::new();
    for r in grant_rows(here.ps.store(), Some(&here.me), here.ps.local_state(), here.now) {
        let GrantVerb::Route(p) = &r.grant.verb else { continue };
        if !r.counts() || r.grant.target != Target::Device(router) {
            continue;
        }
        let who = match &r.grant.from {
            Grantee::Device(d) => name(d),
            other => {
                let object = Object::Grant(r.grant.clone());
                grantee_words(other, &Names::for_objects([&object], |d| Some(name(d))))
            }
        };
        let user = PhoneRouterUser { who, grant_id: hash_id(&r.name) };
        if p.is_exit() {
            exit_users.push(user);
            continue;
        }
        let cidr = format!("{}/{}", p.addr(), p.len());
        match networks.iter_mut().find(|n| n.cidr == cidr) {
            Some(n) => n.users.push(user),
            None => networks.push(PhoneRouterNetwork { cidr, users: vec![user] }),
        }
    }
    let router_name = name(&router);
    let choices = offers
        .iter()
        .map(|o| PhoneGrantChoice {
            verb: format!("route:{}", o.cidr),
            label: api::route_offer_words(&router_name, o),
            buttons: buttons(o.exit),
        })
        .collect();
    Ok(PhoneRouterPage {
        choices,
        key: router_key.to_string(),
        name: name(&router),
        forwards: claim.is_some_and(|c| c.forwards),
        networks,
        exit_users,
    })
}

impl Core {
    /// The routers' facts as the running engine holds them; none while it is off.
    fn claims(&self) -> Vec<Claim> {
        self.engine_line(filament_peerloop::control::ReqKind::L3State).map(|l| claims_from_reply(&l)).unwrap_or_default()
    }

    pub fn phone_requests(&self, utc_offset_minutes: i32) -> Result<Vec<PhoneRequest>, CoreError> {
        requests(self.config_dir(), utc_offset_minutes)
    }

    pub fn phone_answer_request(
        &self,
        utc_offset_minutes: i32,
        id: &str,
        approve: bool,
        length: Option<&str>,
        signer: &dyn OwnerSigner,
    ) -> Result<String, CoreError> {
        answer_request(self.config_dir(), utc_offset_minutes, id, approve, length, signer)
    }

    pub fn phone_ask_network(&self, router_key: &str, cidr: &str) -> Result<String, CoreError> {
        ask_network(self.config_dir(), router_key, cidr)
    }

    pub fn phone_networks(&self) -> Result<Vec<PhoneNetwork>, CoreError> {
        networks(self.config_dir(), &self.claims(), &connected_prefixes())
    }

    pub fn phone_router_page(&self, router_key: &str) -> Result<PhoneRouterPage, CoreError> {
        router_page(self.config_dir(), router_key, &self.claims())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::owner_key::tests::{joined_phone, words, SoftChip};
    use crate::{OwnerActionKind, OwnerActionRequest};
    use filament_peerloop::recv::store::OverlayKey;
    use tunlion_owner_proof::phrase::RecoveryPhrase;

    struct Mesh {
        dir: tempfile::TempDir,
        me: DeviceKey,
        chip: SoftChip,
        /// `studio`, a router.
        studio: DeviceKey,
        /// `laptop`, whose device key signs its asks.
        laptop: DeviceKey,
        laptop_key: OverlayKey,
        _keys: tempfile::TempDir,
    }

    fn mesh(with_chip: bool) -> Mesh {
        let phrase = RecoveryPhrase::generate().unwrap();
        let (dir, me) = joined_phone(&phrase);
        let chip = SoftChip::new(7);
        if with_chip {
            owner_key::enrol(dir.path(), &chip.public(), &words(&phrase), &chip).unwrap();
        }
        let keys = tempfile::tempdir().unwrap();
        let laptop_key = OverlayKey::in_dir(keys.path());
        let laptop = laptop_key.public_key_bytes().unwrap();
        let studio = [0x21; 32];
        let sk = phrase.signing_key();
        let pk = sk.public_key();
        let by_owner = |o: Object| Signed::sign(o, pk.clone(), |m| sk.sign(m).to_vec());
        let mut ps = PersistentAccessStore::open(dir.path()).unwrap();
        for o in [
            Object::Enrol { device: studio, until: None, name: Some("studio".into()) },
            Object::Enrol { device: laptop, until: None, name: Some("laptop".into()) },
        ] {
            ps.insert_signed(&by_owner(o)).unwrap();
        }
        Mesh { dir, me, chip, studio, laptop, laptop_key, _keys: keys }
    }

    impl Mesh {
        fn d(&self) -> &Path {
            self.dir.path()
        }

        /// The laptop asks to use studio's network `cidr` for `wants`.
        fn laptop_asks(&self, cidr: &str, wants: &str) {
            let secs = api::length_secs(wants).unwrap();
            let o = route_request(self.laptop, self.studio, prefix(cidr).unwrap(), wants, secs, now_utc_secs());
            let signed = Signed::sign(o, PublicKey::ed25519(self.laptop), |m| self.laptop_key.sign(m).unwrap().to_vec());
            PersistentAccessStore::open(self.d()).unwrap().insert_signed(&signed).unwrap();
        }

        fn claim(&self, installed: &[&str]) -> Vec<Claim> {
            vec![Claim {
                key: self.studio,
                forwards: true,
                networks: vec![("192.168.1.0/24".into(), "eth0".into(), false), ("10.40.0.0/16".into(), String::new(), false)],
                installed: installed.iter().map(|s| s.to_string()).collect(),
            }]
        }

        fn state(&self, claims: &[Claim], cidr: &str) -> PhoneNetworkState {
            networks(self.d(), claims, &[]).unwrap().into_iter().find(|n| n.cidr == cidr).unwrap().state
        }

        fn grant(&self, grantee: DeviceKey, cidr: &str) -> OwnerActionRequest {
            OwnerActionRequest {
                kind: OwnerActionKind::Grant,
                device_key: hex::encode(self.studio),
                new_name: None,
                grant: None,
                verb: Some(format!("route:{cidr}")),
                grantee_key: Some(hex::encode(grantee)),
                until: None,
            }
        }

        fn sign(&self, req: &OwnerActionRequest) {
            crate::owner_action::answer(self.d(), 0, req, &[], true, &self.chip).unwrap();
        }
    }

    #[test]
    fn the_engines_reply_lists_each_routers_facts() {
        let line = serde_json::json!({"ok": true, "l3": {"routes": [
            {"key": hex::encode([0x21; 32]), "advertised": ["10.0.0.0/8"], "installed": ["10.0.0.0/8"],
             "forwards": true, "networks": [{"cidr": "10.0.0.0/8", "iface": "eth0"}]},
            {"key": "short"}]}})
        .to_string();
        assert_eq!(
            claims_from_reply(&line),
            vec![Claim { key: [0x21; 32], forwards: true, networks: vec![("10.0.0.0/8".into(), "eth0".into(), false)], installed: vec!["10.0.0.0/8".into()] }]
        );
        assert!(claims_from_reply("not json").is_empty());
    }

    #[test]
    fn a_route_ask_is_a_card_with_what_the_fingerprint_signs() {
        let m = mesh(true);
        m.laptop_asks("192.168.1.0/24", "3d");
        let cards = requests(m.d(), 0).unwrap();
        assert_eq!(cards.len(), 1, "{cards:?}");
        let c = &cards[0];
        assert_eq!(c.title, "laptop asks to use studio's network 192.168.1.0/24");
        assert_eq!((c.kind, c.asker.as_str(), c.asker_kind.as_str()), (PhoneRequestKind::Network, "laptop", "your device"));
        assert_eq!(c.default_length.as_deref(), Some("3d"));
        assert_eq!(c.lengths.iter().map(|l| l.value.as_str()).collect::<Vec<_>>(), ["3d", "1h", "today", "7d", "30d"]);
        let signs = &c.lengths[0].sentence;
        assert!(signs.starts_with("Let laptop route 192.168.1.0/24 through studio, for 3 days, until "), "{signs}");
        assert_eq!(c.warning, None);
        assert!(c.can_approve && c.can_decline && c.cannot_line.is_none());
    }

    #[test]
    fn an_exit_ask_warns_and_a_phone_with_no_chip_key_cannot_answer_it() {
        let m = mesh(false);
        m.laptop_asks("0.0.0.0/0", "1h");
        let c = requests(m.d(), 0).unwrap().remove(0);
        assert_eq!(c.kind, PhoneRequestKind::Exit);
        assert_eq!(c.title, "laptop asks to use studio as exit node");
        assert_eq!(c.warning.as_deref(), Some("All of laptop's internet traffic would go out through studio."));
        assert!(!c.can_approve && !c.can_decline);
        assert_eq!(c.cannot_line.as_deref(), Some(NEEDS_KEY));
    }

    #[test]
    fn approving_signs_with_the_chip_key_and_the_request_is_accepted() {
        let m = mesh(true);
        m.laptop_asks("0.0.0.0/0", "1h");
        let c = requests(m.d(), 0).unwrap().remove(0);
        let prompts = m.chip.prompts.lock().unwrap().len();
        let line = answer_request(m.d(), 0, &c.id, true, None, &m.chip).unwrap();
        assert!(line.starts_with("approved: laptop asks to use studio as exit node, ") && line.contains("until "), "{line}");
        assert_eq!(m.chip.prompts.lock().unwrap().len(), prompts + 1, "one prompt");
        assert!(m.chip.prompts.lock().unwrap().last().unwrap().title.starts_with("Let laptop route 0.0.0.0/0 through studio"));
        assert!(requests(m.d(), 0).unwrap().is_empty());
        let ps = PersistentAccessStore::open(m.d()).unwrap();
        let rows = request_rows(ps.store(), &m.me, ps.local_state(), now_utc_secs());
        assert!(matches!(rows[0].state, RequestState::Accepted { .. }), "{:?}", rows[0].state);
    }

    #[test]
    fn declining_closes_the_ask_and_a_length_off_the_card_signs_nothing() {
        let m = mesh(true);
        m.laptop_asks("192.168.1.0/24", "1h");
        let id = requests(m.d(), 0).unwrap().remove(0).id;
        let prompts = m.chip.prompts.lock().unwrap().len();
        assert!(answer_request(m.d(), 0, &id, true, Some("2h"), &m.chip).is_err());
        assert_eq!(m.chip.prompts.lock().unwrap().len(), prompts, "nothing signed");
        let line = answer_request(m.d(), 0, &id, false, None, &m.chip).unwrap();
        assert_eq!(line, "declined: laptop asks to use studio's network 192.168.1.0/24");
        assert!(requests(m.d(), 0).unwrap().is_empty());
    }

    #[test]
    fn a_network_goes_from_not_granted_to_asked_to_granted_to_in_use() {
        let m = mesh(true);
        let claims = m.claim(&[]);
        assert_eq!(m.state(&claims, "10.40.0.0/16"), PhoneNetworkState::NotGranted);
        // The phone's device key signs its own ask.
        let key = OverlayKey::in_dir(m.d());
        assert_eq!(key.public_key_bytes().unwrap(), m.me);
        ask_network(m.d(), &hex::encode(m.studio), "10.40.0.0/16").unwrap();
        assert_eq!(m.state(&claims, "10.40.0.0/16"), PhoneNetworkState::Asked);
        ask_network(m.d(), &hex::encode(m.studio), "10.40.0.0/16").unwrap();
        let ps = PersistentAccessStore::open(m.d()).unwrap();
        assert_eq!(request_rows(ps.store(), &m.me, ps.local_state(), now_utc_secs()).len(), 1, "asked once");
        assert!(requests(m.d(), 0).unwrap().is_empty(), "its own ask is no card here");

        m.sign(&m.grant(m.me, "192.168.1.0/24"));
        assert_eq!(m.state(&claims, "192.168.1.0/24"), PhoneNetworkState::Granted);
        assert_eq!(m.state(&m.claim(&["192.168.1.0/24"]), "192.168.1.0/24"), PhoneNetworkState::InUse);
        assert_eq!(networks(m.d(), &claims, &[]).unwrap()[0].router, "studio");
    }

    #[test]
    fn a_granted_network_this_phone_is_already_on_says_why_it_is_not_installed() {
        let m = mesh(true);
        m.sign(&m.grant(m.me, "192.168.1.0/24"));
        let on = [access_gate::parse_prefix("192.168.1.0/24").unwrap()];
        let n = networks(m.d(), &m.claim(&[]), &on).unwrap().into_iter().find(|n| n.cidr == "192.168.1.0/24").unwrap();
        assert_eq!(n.state, PhoneNetworkState::Refused);
        assert!(n.refusal.as_deref().unwrap().contains("a network this device is on"), "{:?}", n.refusal);
    }

    #[test]
    fn an_answer_the_core_gives_no_way_is_refused_for_that_reason_and_never_signed() {
        use tunlion_access::requests::decline_with;
        assert_eq!(sign_refusal(None, true, true), Some(OWNER_APPROVES_ONLY));
        assert_eq!(sign_refusal(None, false, false), Some(OWNER_DECLINES_ONLY));
        assert_eq!(sign_refusal(decline_with(false, true), false, false), Some(NEEDS_KEY));
        // An ask about this phone is declined with its own key.
        assert_eq!(sign_refusal(decline_with(true, false), false, false), None);
    }

    #[test]
    fn a_router_page_lists_who_uses_each_network_and_the_exit() {
        let m = mesh(true);
        m.sign(&m.grant(m.laptop, "192.168.1.0/24"));
        m.sign(&m.grant(m.laptop, "0.0.0.0/0"));
        let page = router_page(m.d(), &hex::encode(m.studio), &m.claim(&[])).unwrap();
        assert_eq!((page.name.as_str(), page.forwards), ("studio", true));
        let who = |u: &[PhoneRouterUser]| u.iter().map(|u| u.who.clone()).collect::<Vec<_>>();
        assert_eq!(page.networks.len(), 2);
        assert_eq!(who(&page.networks.iter().find(|n| n.cidr == "192.168.1.0/24").unwrap().users), ["laptop"]);
        assert!(page.networks.iter().find(|n| n.cidr == "10.40.0.0/16").unwrap().users.is_empty());
        assert_eq!(who(&page.exit_users), ["laptop"]);
    }

    #[test]
    fn an_exit_grant_warns_defaults_to_no_and_replaces_the_devices_exit_node() {
        let m = mesh(true);
        let screen = crate::owner_action::begin(m.d(), 0, &m.grant(m.laptop, "0.0.0.0/0")).unwrap();
        assert!(!screen.default_yes);
        assert!(screen.lines.contains(&"All of laptop's internet traffic would go out through studio.".to_string()), "{:?}", screen.lines);
        m.sign(&m.grant(m.laptop, "0.0.0.0/0"));
        // The same router as `::/0` is another exit grant: the first goes.
        let screen = crate::owner_action::begin(m.d(), 0, &m.grant(m.laptop, "::/0")).unwrap();
        assert!(screen.lines.iter().any(|l| l.starts_with("This replaces its exit node now: ")), "{:?}", screen.lines);
        m.sign(&m.grant(m.laptop, "::/0"));
        assert_eq!(router_page(m.d(), &hex::encode(m.studio), &[]).unwrap().exit_users.len(), 1);
    }

    #[test]
    fn default_routes_are_the_exit_choice_never_a_network_to_use() {
        let m = mesh(true);
        let mut claims = m.claim(&[]);
        claims[0].networks.extend([("0.0.0.0/0".into(), String::new(), true), ("::/0".into(), String::new(), true)]);
        assert!(networks(m.d(), &claims, &[]).unwrap().iter().all(|n| !n.cidr.ends_with("/0")));
        let page = router_page(m.d(), &hex::encode(m.studio), &claims).unwrap();
        assert_eq!(page.networks.len(), 2);
        let choices: Vec<_> = page.choices.iter().map(|c| c.label.as_str()).collect();
        assert_eq!(
            choices,
            ["Use studio's network 192.168.1.0/24 (eth0)", "Use studio's network 10.40.0.0/16", "Use studio as exit node"]
        );
        for c in &page.choices {
            let mut req = m.grant(m.laptop, "192.168.1.0/24");
            req.verb = Some(c.verb.clone());
            assert!(crate::owner_action::begin(m.d(), 0, &req).is_ok(), "{}", c.verb);
        }
    }

    #[test]
    fn an_exit_nodes_highlighted_answer_is_no_on_a_card_and_on_a_grant() {
        let m = mesh(true);
        m.laptop_asks("0.0.0.0/0", "1h");
        let card = requests(m.d(), 0).unwrap().remove(0);
        let keep_off = PhoneButtons { yes: "Allow with fingerprint".into(), no: "No, keep off".into(), yes_highlighted: false };
        assert_eq!(card.buttons, keep_off);
        let page = router_page(m.d(), &hex::encode(m.studio), &m.claim(&[])).unwrap();
        for c in &page.choices {
            let want = if c.verb == "route:0.0.0.0/0" {
                PhoneButtons { yes: "Confirm with fingerprint".into(), ..keep_off.clone() }
            } else {
                PhoneButtons { yes: "Confirm with fingerprint".into(), no: "Cancel".into(), yes_highlighted: true }
            };
            assert_eq!(c.buttons, want, "{}", c.verb);
        }
        assert_eq!(buttons(false).no, "Cancel");
    }
}
