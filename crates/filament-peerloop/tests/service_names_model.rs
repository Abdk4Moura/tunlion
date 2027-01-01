//! Model test for service names: random runs of publish, rename and stop on
//! a few devices with clashing names, applied as signed-object shapes to the
//! engine (`Engine::services`) and read back through the one name rule
//! (`dns::Zone::lookup`), checked against a reference model written
//! independently of both.
//!
//! The model: a device serves a name when its latest action on that port
//! published it. A bare name means the one device that has it (nothing when
//! two do); where no device has it, the one service that has it, and
//! nothing when two do. `<service>.<device>` means that device's service
//! when one device has that name.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv6Addr;

use filament_peerloop::dns::{Entry, Lookup, Svc, Zone};
use tunlion_access::{Engine, Local, Object, Revoked, Signer, World, FOREVER};

/// d0 to d2 are the owner's own devices; x3 is a device that is not (a
/// paired outsider): it publishes too, and may only ever be reached
/// qualified, never by a bare name.
const DEVICES: [&str; 4] = ["d0", "d1", "d2", "x3"];
const OWNERS: usize = 3;
/// Device names drawn so that they clash with each other and with services.
const DEVICE_NAMES: [&str; 3] = ["nas", "pop", "web"];
const SERVICE_NAMES: [&str; 3] = ["web", "jellyfin", "grafana"];
const PORTS: [u16; 2] = [80, 8096];

struct Rng(u64);
impl Rng {
    fn next(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        ((self.0 >> 33) as usize) % n
    }
}

fn v6(i: usize) -> Ipv6Addr {
    Ipv6Addr::new(0xfdf1, 0x1af7, 0xc30d, 1, 0, 0, 0, i as u16 + 1)
}

fn world() -> World {
    World {
        own_mesh: "M".into(),
        device_groups: Default::default(),
        names: Default::default(),
        group_names: Default::default(),
        listening: Default::default(),
        interfaces: Default::default(),
        overlays: vec![],
        seen: Default::default(),
        me: None,
        departure_window: 3,
        first_sight: Default::default(),
        window: 24,
    }
}

#[test]
fn names_follow_publish_rename_and_stop() {
    for seed in 0..400u64 {
        let mut rng = Rng(seed);
        let names: Vec<&str> = DEVICES.iter().map(|_| DEVICE_NAMES[rng.next(3)]).collect();
        let mut objs = vec![
            Object::Genesis { cred: "phrase".into(), rank: 3, held_on: None },
            Object::Mesh { until: FOREVER, signer: Signer::credential("phrase") },
        ];
        for d in &DEVICES[..OWNERS] {
            objs.push(Object::Enrol { device: (*d).into(), until: FOREVER, signer: Signer::credential("phrase") });
        }
        // The model: per device, per port, the name served.
        let mut model: BTreeMap<(usize, u16), &str> = BTreeMap::new();
        // The live publish per (device, port), so a rename or stop revokes it
        // as `share_in_store` does.
        let mut live: BTreeMap<(usize, u16), Object> = BTreeMap::new();
        // Each share is stamped with its time, as `share_in_store` does, so a
        // service shared again after a stop is a new object.
        let mut at: i64 = 0;
        for _ in 0..8 {
            let d = rng.next(DEVICES.len());
            let port = PORTS[rng.next(2)];
            let dev = DEVICES[d];
            if let Some(old) = live.remove(&(d, port)) {
                objs.push(Object::Revoke { of: Revoked::Publish(Box::new(old)), signer: Signer::Device(dev.into()) });
                model.remove(&(d, port));
            }
            if rng.next(4) == 0 {
                continue; // stop sharing
            }
            let name = SERVICE_NAMES[rng.next(3)];
            // One port per name on a device: the share flow renames the
            // other port's share away first (refuses a duplicate name).
            if model.iter().any(|((md, _), n)| *md == d && *n == name) {
                continue;
            }
            at += 1;
            let p = Object::Publish { device: dev.into(), service: name.into(), port, at, signer: Signer::Device(dev.into()) };
            objs.push(p.clone());
            live.insert((d, port), p);
            model.insert((d, port), name);
        }
        let local: BTreeMap<String, Local> = DEVICES.iter().map(|d| (d.to_string(), Local::default())).collect();
        let w = world();
        let e = Engine::new(&objs, &local, &w, 5);
        let got: BTreeSet<(String, String, u16)> = e.services().iter().cloned().collect();
        for (d, _, _) in &got {
            assert_eq!(e.owner_enrolled(d), d != "x3", "seed {seed}: who is the owner's");
        }
        let want: BTreeSet<(String, String, u16)> =
            model.iter().map(|((d, p), n)| (DEVICES[*d].to_string(), n.to_string(), *p)).collect();
        assert_eq!(got, want, "seed {seed}: the engine serves what the model says");

        let zone = Zone::new(
            Some("m"),
            (0..DEVICES.len()).map(|i| Entry { name: names[i].into(), v6: v6(i), v4: None }),
            &BTreeSet::new(),
        )
        .with_services(got.iter().map(|(d, n, p)| Svc {
            name: n.clone(),
            device: v6(DEVICES.iter().position(|x| x == d).unwrap()),
            port: *p,
            bare: e.owner_enrolled(d),
        }));

        // Bare names.
        for q in SERVICE_NAMES.iter().chain(DEVICE_NAMES.iter()) {
            let devices: Vec<usize> = (0..DEVICES.len()).filter(|i| names[*i] == *q).collect();
            // Only the owner's devices' services are bare names.
            let svcs: Vec<(usize, u16)> = model.iter().filter(|((d, _), n)| *n == q && *d < OWNERS).map(|(k, _)| *k).collect();
            // A device name is the device's; services decide a bare name
            // only where no device has it.
            let expect = match (devices.as_slice(), svcs.as_slice()) {
                ([d], _) => format!("device {d}"),
                ([_, _, ..], _) => "ambiguous".to_string(),
                ([], []) => "unknown".to_string(),
                ([], [(d, p)]) => format!("service {d}:{p}"),
                ([], _) => "ambiguous".to_string(),
            };
            assert_eq!(render(&zone.lookup(q)), expect, "seed {seed}: bare {q}, names {names:?}, model {model:?}");
        }
        // Qualified names.
        for s in SERVICE_NAMES {
            for dn in DEVICE_NAMES {
                let q = format!("{s}.{dn}.m");
                let devices: Vec<usize> = (0..DEVICES.len()).filter(|i| names[*i] == dn).collect();
                let expect = match devices.as_slice() {
                    [] => "unknown".to_string(),
                    [d] => match model.iter().find(|((md, _), n)| md == d && **n == s) {
                        Some(((d, p), _)) => format!("service {d}:{p}"),
                        None => "unknown".to_string(),
                    },
                    _ => "ambiguous".to_string(),
                };
                assert_eq!(render(&zone.lookup(&q)), expect, "seed {seed}: {q}, names {names:?}, model {model:?}");
            }
        }
    }
}

fn render(l: &Lookup<'_>) -> String {
    let idx = |a: Ipv6Addr| (0..DEVICES.len()).find(|i| v6(*i) == a).unwrap();
    match l {
        Lookup::Found(e) => format!("device {}", idx(e.v6)),
        Lookup::Service(e, s) => format!("service {}:{}", idx(e.v6), s.port),
        Lookup::Ambiguous => "ambiguous".into(),
        Lookup::Unknown => "unknown".into(),
        other => format!("{other:?}"),
    }
}
