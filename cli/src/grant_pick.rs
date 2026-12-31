//! `tunlion grant` at a terminal with its words missing: pick who, then what
//! they may do, and go on to the same grant as the typed command
//! (`grant_cmd`, its review and its owner-proof ceremony, unchanged).
//!
//! What is offered: the plain verbs on the target (this device unless `--on`
//! names one), and for each device that can forward for peers (Linux with the
//! kernel TUN), "Use <router>'s network <cidr> (<iface>)" per network it is
//! on and "Use <router> as exit node". Those are the facts each device's
//! signed announce carries, as the daemon verified them (`devices --json`
//! rows' `networks` and `forwards`), and this device's own. A reported
//! network is not authority: the grant is. The router serves what a grant
//! names it for (`mesh::route::served_prefixes`), and the receiving device
//! judges the route (`mesh::route::decide_route`: owner signature, rank 2
//! for an exit route, no overlap with its own network).
//!
//! Only with a person at the terminal; a pipe, `--json` or opting out of
//! prompts gets the usage error a missing word always gave.

use anyhow::Result;
use serde_json::Value;

use crate::codeentry;

/// A device as a possible router: the networks it is on, and whether it
/// can forward for peers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Router {
    pub name: String,
    /// This device: the grant's target is the default one, so no `--on`.
    pub here: bool,
    /// (prefix, interface, exit) per network: `exit` is the core's rule
    /// (`access_gate::is_exit_cidr`), as the JSON carries it.
    pub networks: Vec<(String, String, bool)>,
    pub forwards: bool,
}

/// One row of the "what" list and the grant words it stands for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Choice {
    pub label: String,
    pub verb: String,
    pub on: Option<String>,
}

pub(crate) fn capitalized(s: &str) -> String {
    let mut c = s.chars();
    c.next().map(|f| f.to_uppercase().chain(c).collect()).unwrap_or_default()
}

/// The names `devices --json` rows go by, in their order, each once. Pure.
pub(crate) fn who_names(rows: &[Value]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for n in rows.iter().filter_map(|r| r.get("name").and_then(Value::as_str)) {
        if !n.is_empty() && !out.iter().any(|o| o == n) {
            out.push(n.to_string());
        }
    }
    out
}

/// A row's or the l3 report's `networks` ([{cidr, iface, exit}]). Pure.
pub(crate) fn networks_of(v: &Value) -> Vec<(String, String, bool)> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|n| {
            Some((n["cidr"].as_str()?.to_string(), n["iface"].as_str().unwrap_or("").to_string(), n["exit"].as_bool() == Some(true)))
        })
        .collect()
}

/// The possible routers: this device first, then every other row that said
/// what networks it is on. Pure.
pub(crate) fn routers(rows: &[Value], here: Router) -> Vec<Router> {
    let mut out = vec![here];
    for r in rows {
        let Some(name) = r.get("name").and_then(Value::as_str) else { continue };
        if out.iter().any(|o| o.name == name) {
            continue;
        }
        let networks = networks_of(&r["networks"]);
        let forwards = r["forwards"].as_bool().unwrap_or(false);
        if forwards || !networks.is_empty() {
            out.push(Router { name: name.to_string(), here: false, networks, forwards });
        }
    }
    out
}

/// What `who` may be granted: the plain verbs on `on` (this device when
/// none), then for each router that can forward a row per network it is on
/// and one to use it as the exit node. A device that cannot forward is no
/// router (a grant naming it would carry nothing), and `who` is not its own
/// router. With `on`, only that router's rows are offered, since a route
/// grant is on its router. The exit row grants `0.0.0.0/0`. Pure.
pub(crate) fn choices(who: &str, on: Option<&str>, routers: &[Router]) -> Vec<Choice> {
    use filament_peerloop::owner_words::verb_words;
    use tunlion_objects::Verb;
    let place = on.unwrap_or("this device");
    let mut out: Vec<Choice> = [(Verb::Shell, "shell"), (Verb::Files, "files"), (Verb::Folders, "folders")]
        .into_iter()
        .map(|(v, word)| Choice {
            label: format!("{} {place}", capitalized(&verb_words(&v))),
            verb: word.to_string(),
            on: on.map(str::to_string),
        })
        .collect();
    for r in routers.iter().filter(|r| r.name != who) {
        let target = match on {
            Some(o) if o == r.name => Some(o.to_string()),
            Some(_) => continue,
            None if r.here => None,
            None => Some(r.name.clone()),
        };
        for o in crate::api_types::route_offers(&r.networks, r.forwards) {
            out.push(Choice { label: crate::api_types::route_offer_words(&r.name, &o), verb: format!("route:{}", o.cidr), on: target.clone() });
        }
    }
    out
}

/// This device as a router: the networks it is on now, and whether it can
/// forward (Linux, with the kernel TUN the daemon reports).
pub(crate) fn here_router(l3: &Value) -> Router {
    Router {
        name: crate::display_name(),
        here: true,
        networks: tunlion_lan::iface::lan_networks(&filament_transport::lan::interfaces())
            .into_iter()
            .map(|(cidr, iface)| {
                let exit = filament_peerloop::access_gate::is_exit_cidr(&cidr);
                (cidr, iface, exit)
            })
            .collect(),
        // Not reported (no daemon) reads as the userspace overlay: no.
        forwards: filament_peerloop::mesh::route::can_forward(l3["mode"].as_str() != Some("kernel")),
    }
}

/// Ask for what is missing. `Ok(None)`: the person backed out.
pub(crate) async fn pick(from: Option<String>, on: Option<String>) -> Result<Option<(String, String, Option<String>)>> {
    let listing = crate::listing_snapshot::Listing::new();
    let mut rows = crate::dispatch::devices_json_rows_in(&listing).await;
    let l3 = crate::l3_state::current().await;
    crate::dispatch::devices_view::attach_routes(&mut rows, &l3);
    let who = match from {
        Some(w) => w,
        None => {
            let names = who_names(&rows);
            if names.is_empty() {
                crate::bail_usage!("there is no device to grant anything to yet: start with `tunlion add`");
            }
            match codeentry::pick("WHO IS IT FOR", &names)? {
                Some(i) => names[i].clone(),
                None => return Ok(None),
            }
        }
    };
    let list = choices(&who, on.as_deref(), &routers(&rows, here_router(&l3)));
    let labels: Vec<String> = list.iter().map(|c| c.label.clone()).collect();
    let header = format!("WHAT {} MAY DO", who.to_uppercase());
    Ok(codeentry::pick(&header, &labels)?.map(|i| (who, list[i].verb.clone(), list[i].on.clone())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn studio() -> Router {
        Router {
            name: "studio".into(),
            here: false,
            networks: vec![("192.168.1.0/24".into(), "eth0".into(), false), ("10.0.0.0/16".into(), "wlan0".into(), false)],
            forwards: true,
        }
    }

    fn verbs(list: &[Choice]) -> Vec<(&str, &str, Option<&str>)> {
        list.iter().map(|c| (c.label.as_str(), c.verb.as_str(), c.on.as_deref())).collect()
    }

    #[test]
    fn each_router_offers_its_networks_and_one_exit_row() {
        let list = choices("phone", None, &[studio()]);
        assert_eq!(
            verbs(&list),
            vec![
                ("Open a shell on this device", "shell", None),
                ("Send files to this device", "files", None),
                ("Open folders on this device", "folders", None),
                ("Use studio's network 192.168.1.0/24 (eth0)", "route:192.168.1.0/24", Some("studio")),
                ("Use studio's network 10.0.0.0/16 (wlan0)", "route:10.0.0.0/16", Some("studio")),
                ("Use studio as exit node", "route:0.0.0.0/0", Some("studio")),
            ]
        );
        // Every row is a grant the typed command takes.
        for c in &list {
            assert!(crate::owner_proof::parse_grant_verb(&c.verb).is_ok(), "{}", c.verb);
        }
    }

    #[test]
    fn a_device_that_cannot_forward_is_no_router() {
        let mac = Router { name: "mac".into(), here: false, networks: vec![("192.168.1.0/24".into(), "en0".into(), false)], forwards: false };
        let list = choices("phone", None, &[mac]);
        assert!(list.iter().all(|c| !c.verb.starts_with("route:")), "{:?}", verbs(&list));
        // Forwarding but on no network: only the exit node.
        let vps = Router { name: "vps".into(), here: false, networks: vec![], forwards: true };
        let list = choices("phone", None, &[vps]);
        let routes: Vec<&str> = list.iter().filter(|c| c.verb.starts_with("route:")).map(|c| c.verb.as_str()).collect();
        assert_eq!(routes, vec!["route:0.0.0.0/0"]);
    }

    #[test]
    fn this_device_as_router_takes_no_on_and_a_router_is_not_its_own_route() {
        let here = Router { name: "studio".into(), here: true, networks: vec![("10.9.0.0/16".into(), "eth0".into(), false)], forwards: true };
        let list = choices("phone", None, &[here.clone()]);
        assert!(list.iter().filter(|c| c.verb.starts_with("route:")).all(|c| c.on.is_none()), "{:?}", verbs(&list));
        let own = choices("studio", None, &[here]);
        assert!(own.iter().all(|c| !c.verb.starts_with("route:")), "{:?}", verbs(&own));
    }

    #[test]
    fn on_keeps_only_that_routers_rows_and_names_the_place() {
        let nas = Router { name: "nas".into(), here: false, networks: vec![("10.0.0.0/24".into(), "eth0".into(), false)], forwards: true };
        let list = choices("phone", Some("nas"), &[studio(), nas]);
        assert_eq!(list[0].label, "Open a shell on nas");
        assert_eq!(list[0].on.as_deref(), Some("nas"));
        let routes: Vec<&str> = list.iter().filter(|c| c.verb.starts_with("route:")).map(|c| c.label.as_str()).collect();
        assert_eq!(routes, vec!["Use nas's network 10.0.0.0/24 (eth0)", "Use nas as exit node"]);
    }

    #[test]
    fn routers_come_from_the_rows_facts_and_this_device() {
        let rows = vec![
            json!({"name": "phone"}),
            json!({"name": "studio", "forwards": true, "networks": [{"cidr": "192.168.1.0/24", "iface": "eth0"}]}),
            json!({"name": "mac", "forwards": false, "networks": [{"cidr": "192.168.1.0/24", "iface": "en0"}]}),
            json!({"name": "studio"}),
        ];
        assert_eq!(who_names(&rows), vec!["phone", "studio", "mac"]);
        let here = Router { name: "desk".into(), here: true, networks: vec![], forwards: false };
        let got = routers(&rows, here.clone());
        assert_eq!(
            got,
            vec![
                here,
                Router { name: "studio".into(), here: false, networks: vec![("192.168.1.0/24".into(), "eth0".into(), false)], forwards: true },
                Router { name: "mac".into(), here: false, networks: vec![("192.168.1.0/24".into(), "en0".into(), false)], forwards: false },
            ]
        );
    }
}
