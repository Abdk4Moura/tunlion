//! The one listing of named services every client renders: `tunlion status`,
//! `tunlion expose --list`, the desktop's device page, the Android device
//! page. Each row says what the core decides, in the same words everywhere:
//! the name the service answers to (`dns::Zone`), its device and port (the
//! live publishes, `Engine::services`), who may use it (the grants on it),
//! and whether this device may. Pure over its inputs.

use std::collections::BTreeMap;

use serde::Serialize;
use tunlion_access::{Ask, Service};
use tunlion_objects::{DeviceKey, GrantVerb, Grantee, Kind, Object, Store, Target};

use crate::access_store::{self, LocalState};
use crate::dns::{Entry, Svc, Zone};

/// One named service.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ServiceRow {
    /// The name it answers to: bare when that means it alone, else
    /// `<service>.<device>`. Open it as `http://<name>`.
    pub name: String,
    /// The name it was shared under.
    pub service: String,
    pub device: String,
    /// The device's key, hex.
    pub device_key: String,
    pub port: u16,
    /// Shared by this device.
    pub mine: bool,
    /// Who may use it, in words (for this device's own services).
    pub who: Vec<String>,
    /// Whether this device may use it.
    pub usable: bool,
    /// The row in words after its name, the same on every client
    /// ([`said`]).
    pub said: String,
}

/// A row's words after its name: where it is and who may use it. Pure.
pub fn said(mine: bool, device: &str, port: u16, who: &[String], usable: bool) -> String {
    if mine {
        format!("port {port}, for {}", if who.is_empty() { "nobody yet".to_string() } else { who.join(", ") })
    } else if usable {
        format!("on {device}, port {port}")
    } else {
        format!("on {device}, not shared with this device")
    }
}

/// The words for who may use a service: every member, or each device by
/// `names` (its key's first 8 hex characters when unnamed). Pure.
pub const EVERY_MEMBER: &str = "all your devices";

/// Every named service in `store` that `names` can name (the devices this
/// one knows, by key, with the name it gives each; this device included),
/// as the zone answers them. Pure.
pub fn rows(store: &Store, local: &LocalState, me: &DeviceKey, names: &BTreeMap<DeviceKey, String>, clock_now: u64) -> Vec<ServiceRow> {
    let zone = zone(store, local, me, names, clock_now);
    let by_v6: BTreeMap<std::net::Ipv6Addr, DeviceKey> =
        names.keys().chain(std::iter::once(me)).map(|k| (zone_id(k), *k)).collect();
    let may = |dev: &DeviceKey, port: u16| -> bool {
        if dev == me {
            return true;
        }
        let Some(now) = crate::access_gate::engine_now(clock_now, store, Some(me), local) else { return false };
        let b = access_store::bridge_store(store, Some(me), local, BTreeMap::new(), BTreeMap::new(), Vec::new(), now);
        b.engine(now)
            .decide(&access_store::device_id(dev), &access_store::device_id(me), &Ask::Connect(Service::Loopback(port)))
            .0
    };
    let mut out: Vec<ServiceRow> = zone
        .service_names()
        .into_iter()
        .filter_map(|(name, e, s)| {
            let dev = *by_v6.get(&s.device)?;
            let mine = dev == *me;
            let device = if mine { names.get(me).cloned().unwrap_or_else(|| "this device".into()) } else { e.name.clone() };
            let who = if mine { audience(store, me, &s.name, names) } else { Vec::new() };
            let usable = may(&dev, s.port);
            Some(ServiceRow {
                said: said(mine, &device, s.port, &who, usable),
                name,
                service: s.name.clone(),
                device,
                device_key: hex::encode(dev),
                port: s.port,
                mine,
                who,
                usable,
            })
        })
        .collect();
    out.sort_by(|a, b| (!a.mine, &a.device, &a.name).cmp(&(!b.mine, &b.device, &b.name)));
    out
}

/// The ports a service name with no port arrives on: plain HTTP and TLS.
pub const HTTP_PORT: u16 = 80;
pub const TLS_PORT: u16 = 443;

/// THE service-port decision: the port a connection to a service name
/// reaches. The ports a name with no port implies (80, 443) reach the shared
/// port; any other port is asked as it is. The front door and the proxy both
/// ask this. Pure.
pub fn implied_port(asked: u16, svc: &Svc) -> u16 {
    if asked == HTTP_PORT || asked == TLS_PORT {
        svc.port
    } else {
        asked
    }
}

/// The names zone a process without the daemon's resolves by: the devices
/// `names` gives (this one included) and the live services in `store`, under
/// the mesh label. The same `Zone` rule and the same services the daemon
/// serves; its entries carry an identity (`zone_id`), not the overlay address,
/// so a caller compares against `Zone::own`, never a derived address.
pub fn zone(store: &Store, local: &LocalState, me: &DeviceKey, names: &BTreeMap<DeviceKey, String>, clock_now: u64) -> Zone {
    let services = crate::access_gate::services_in(store, local, me, clock_now);
    let own_name = names.get(me).cloned().unwrap_or_default();
    let entries: Vec<Entry> = names
        .iter()
        .filter(|(k, _)| *k != me)
        .map(|(k, n)| Entry { name: n.clone(), v6: zone_id(k), v4: None })
        .collect();
    let label = access_store::mesh_label_of(store);
    Zone::new(label.as_deref(), entries, &Default::default())
        .with_local_name(access_store::current_mesh_name(store, clock_now).as_deref())
        .with_own(Some(Entry { name: own_name, v6: zone_id(me), v4: None }))
        .with_services(services.iter().map(|(d, n, p)| Svc { name: n.clone(), device: zone_id(d), port: *p }))
}

/// A device's identity in a zone built here: its key's first 16 bytes. The
/// zone keys devices and services by an address; these rows name no
/// address, so any one-to-one map of keys serves, and this one needs no
/// overlay library (the reduced sectors build this module too).
fn zone_id(key: &DeviceKey) -> std::net::Ipv6Addr {
    let mut o = [0u8; 16];
    o.copy_from_slice(&key[..16]);
    std::net::Ipv6Addr::from(o)
}

/// Who holds a live connect grant on this device's service `name`, in words.
fn audience(store: &Store, me: &DeviceKey, name: &str, names: &BTreeMap<DeviceKey, String>) -> Vec<String> {
    let revoked: std::collections::BTreeSet<_> = store
        .of_kind(Kind::Revoke)
        .filter_map(|(_, s)| match &s.object {
            Object::Revoke { grant } => Some(*grant),
            _ => None,
        })
        .collect();
    let mut who: Vec<String> = store
        .of_kind(Kind::Grant)
        .filter(|(h, _)| !revoked.contains(*h))
        .filter_map(|(_, s)| match &s.object {
            Object::Grant(g) if g.verb == GrantVerb::Connect && g.target == Target::Service(*me, name.to_string()) => Some(match &g.from {
                Grantee::All => EVERY_MEMBER.to_string(),
                Grantee::Device(d) => names.get(d).cloned().unwrap_or_else(|| hex::encode(&d[..4])),
                _ => "a group".to_string(),
            }),
            _ => None,
        })
        .collect();
    who.sort();
    who.dedup();
    who
}
