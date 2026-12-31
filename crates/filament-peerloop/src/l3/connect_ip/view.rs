//! What an enrolled client may reach through this device: the one function that decides it.

use tunlion_access::{Engine, Prefix};

/// The prefixes `router` serves that `client` holds a route grant for, in the engine's order. The
/// engine decides each one (`route_prefix_allowed`; an exit's rank is `route_prefix_rank`, which
/// the receiver checks): this function only asks. A client the engine does not know, a cut or
/// frozen one, or one outside the mesh gets nothing.
pub fn reachable(engine: &Engine<'_>, router: &str, client: &str) -> Vec<Prefix> {
    engine
        .route_prefixes_on(router)
        .into_iter()
        .filter(|p| engine.route_prefix_allowed(router, client, *p))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use tunlion_access::{Grant, GrantVerb, Grantee, Object, Signer, Target, World, FOREVER};

    /// Phrase `p` (rank 3) owns router `r` and enrols client `c`. `routes` are granted to the client
    /// by the phrase; `r` serves them (the grants name `r` as target).
    fn objects(routes: &[&str]) -> Vec<Object> {
        let p = Signer::Credential("p".into());
        let mut o = vec![
            Object::Genesis { cred: "p".into(), rank: 3, held_on: None },
            Object::Mesh { until: FOREVER, signer: p.clone() },
            Object::Enrol { device: "r".into(), until: FOREVER, signer: p.clone() },
            Object::ClientEnrol { key: "c".into(), until: FOREVER, signer: p.clone() },
        ];
        for r in routes {
            o.push(Object::Grant(Grant {
                from: Grantee::Device("c".into()),
                verb: GrantVerb::Route(r.parse().unwrap()),
                target: Target::Device("r".into()),
                until: FOREVER,
                intro: None,
                accounts: None,
                signer: p.clone(),
            }));
        }
        o
    }

    fn asked(objs: &[Object], client: &str) -> Vec<String> {
        let (local, world) = (BTreeMap::new(), World {
            own_mesh: "m".into(),
            device_groups: Default::default(),
            names: Default::default(),
            group_names: Default::default(),
            listening: Default::default(),
            interfaces: Default::default(),
            overlays: Vec::new(),
            seen: Default::default(),
            me: None,
            departure_window: 0,
            first_sight: Default::default(),
            window: 0,
        });
        let e = Engine::new(objs, &local, &world, 5);
        reachable(&e, "r", client).iter().map(|p| p.to_string()).collect()
    }

    /// The client reaches what a grant names and nothing else; a client nobody enrolled reaches nothing.
    #[test]
    fn a_client_reaches_its_granted_prefixes_and_an_unenrolled_key_none() {
        let objs = objects(&["192.168.1.0/24", "10.9.0.0/16"]);
        let mut got = asked(&objs, "c");
        got.sort();
        assert_eq!(got, ["10.9.0.0/16", "192.168.1.0/24"]);
        assert!(asked(&objs, "stranger").is_empty());
        assert!(asked(&objects(&[]), "c").is_empty(), "no grant, no route");
    }
}
