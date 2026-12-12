//! The device listing reads its stores once and says the same as before.

use super::*;
use ring::signature::KeyPair;
use serde_json::json;
use tunlion_objects::{
    CredKind, Credential, Grant, GrantVerb, Grantee, Object, PublicKey, Signed, Target, Verb as ObjVerb,
};
use tunlion_owner_proof::phrase::RecoveryPhrase;

const DEVICES: usize = 24;

/// A config dir with an owner-enrolled device holding an access store: a
/// pairing and a grant per device (some with an end), two runners joined
/// through an ephemeral auth key, some history, and a record per device.
fn fixture(dir: &std::path::Path) {
    use filament_peerloop::access_store::PersistentAccessStore;
    let me_kp = filament_peerloop::recv::store::OverlayKey::new(crate::overlay::key_path()).keypair().unwrap();
    let me: [u8; 32] = me_kp.public_key().as_ref().try_into().unwrap();
    let by_me = |o: Object| Signed::sign(o, PublicKey::ed25519(me), |m| me_kp.sign(m).as_ref().to_vec());
    let phrase = RecoveryPhrase::generate().unwrap();
    let sk = phrase.signing_key();
    let ppk = sk.public_key();
    let root = tunlion_objects::owner_fingerprint(&ppk);
    let by_phrase = |o: Object| Signed::sign(o, ppk.clone(), |m| sk.sign(m).to_vec());
    let now = crate::identity::now_secs();
    let mut ps = PersistentAccessStore::open(dir).unwrap();
    ps.set_root(root).unwrap();
    for o in [
        Object::Genesis { cred: Credential { kind: CredKind::Phrase, key: ppk.clone(), label: "p".into(), held_on: None } },
        Object::Mesh { window: 86_400, until: None },
        Object::Enrol { device: me, until: None },
    ] {
        ps.insert_signed(&by_phrase(o)).unwrap();
    }
    let mut records = Vec::new();
    for i in 0..DEVICES {
        let device = [i as u8 + 1; 32];
        let pair = by_me(Object::Pair { subject: device, until: None, introduced_by: None });
        let intro = Some(pair.hash());
        ps.insert_signed(&pair).unwrap();
        let verbs: &[ObjVerb] = match i % 3 {
            0 => &[ObjVerb::Shell],
            1 => &[ObjVerb::Files, ObjVerb::Shell],
            _ => &[],
        };
        for v in verbs {
            let until = (i % 2 == 0).then_some(now + 3600 + i as u64);
            let g = Grant { from: Grantee::Device(device), verb: GrantVerb::Use(*v), target: Target::Device(me), until, intro };
            ps.insert_signed(&by_me(Object::Grant(g))).unwrap();
        }
        ps.append_history(&me, now - 100 + i as u64, device, "shell", "allowed", |m| me_kp.sign(m).as_ref().to_vec())
            .unwrap();
        records.push(json!({
            "addedAt": now - 1000, "caps": ["transfer"], "deniedCaps": [], "capExpires": {}, "capSources": {},
            "deviceCert": {
                "devicePub": hex::encode(device), "userPub": hex::encode([0xee; 32]),
                "issued": now - 1000, "expires": now + 86_400, "sig": hex::encode([0u8; 64]),
            },
            "lastSeen": now - 5000, "name": format!("dev-{i:02}"),
            "overlayV6": format!("fd00::{:x}", i + 1), "secret": format!("{i:032x}"), "v": 2,
        }));
    }
    let tok = filament_peerloop::authkey_access::AuthKeyToken::generate(&root).unwrap();
    ps.insert_signed(&by_phrase(Object::AuthKey {
        key_id: tok.key_id,
        public: tok.public_key().unwrap(),
        groups: vec!["ci".into()],
        uses: None,
        expires: now + 86_400,
        ephemeral: true,
    }))
    .unwrap();
    for n in 0..2u64 {
        let runner = [0xa0 + n as u8; 32];
        let at = now - 60;
        let proof = tok.sign_redemption(&runner, n, at).unwrap();
        ps.insert_signed(&by_me(Object::Redeem { key_id: tok.key_id, device: runner, nonce: n, at, proof })).unwrap();
    }
    // Heard from the mesh just now, so outsiders are not paused.
    ps.record_heard(now).unwrap();
    ps.mark_setup_complete_and_activate(&me).unwrap();
    std::fs::write(crate::devices_store::devices_path(), serde_json::to_string_pretty(&records).unwrap()).unwrap();
}

/// Inside a scope the listing reads `devices.json` and the access store
/// once: its rows are the rows read with no scope, and they stay the same
/// with both stores gone, so no row went back to disk. (Before, each answer
/// opened and verified the whole store again: 120 opens for 13 devices,
/// 24 s; a minute and more on a small VPS.)
#[test]
fn a_listing_reads_the_stores_once_and_says_the_same() {
    let _cfg = crate::tests::scratch_config_dir("listing-snapshot");
    let dir = crate::settings::config_dir();
    fixture(&dir);
    let all = crate::devices_store::devices_load();
    let plain = crate::dispatch::devices_json_rows_from(&all, None);
    assert_eq!(plain.len(), DEVICES + 2, "every record and both runners: {plain:#?}");
    assert!(plain.iter().any(|r| r["caps"] == json!(["transfer", "shell"])), "{plain:#?}");
    assert!(plain.iter().any(|r| r["capEnds"]["shell"].is_u64()), "{plain:#?}");
    let (first, second) = Listing::new().run(|| {
        let first = crate::dispatch::devices_json_rows_from(&all, None);
        std::fs::remove_dir_all(dir.join("access")).unwrap();
        std::fs::remove_file(crate::devices_store::devices_path()).unwrap();
        (first, crate::dispatch::devices_json_rows_from(&all, None))
    });
    assert_eq!(first, plain, "the snapshot answers as the stores do");
    assert_eq!(second, plain, "no row read a store again inside the scope");
    // Outside the scope every reader goes to disk again.
    assert!(crate::dispatch::devices_json_rows_from(&all, None).is_empty());
}

/// The published model is the only presence oracle now: a device the
/// model puts `up` (on-link) renders online with the lan route, a
/// device the model puts `down` renders offline even with a fresh
/// model last-seen, and a device absent from the model renders
/// unknown — the deleted stamp/ping presence rule cannot promote it.
#[test]
fn model_state_drives_online_and_route_without_presence() {
    let _cfg = crate::tests::scratch_config_dir("listing-model");
    let dir = crate::settings::config_dir();
    fixture(&dir);
    let all = crate::devices_store::devices_load();
    let now = crate::identity::now_secs();
    let key = [1u8; 32];
    let model_with = |link: tunlion_view::LinkInput, last_seen: Option<u64>| {
        tunlion_view::project(
            &tunlion_view::CoreSnapshot {
                devices: vec![tunlion_view::DeviceInput {
                    device_ref: tunlion_view::DeviceRefInput {
                        key,
                        short_key: "key 0101 0101".into(),
                        key_name: filament_peerloop::petname::key_name(&key),
                        display: tunlion_view::DisplayName::verified("dev-00"),
                    },
                    link,
                    route: tunlion_view::RouteFacts {
                        relayed: false,
                        on_link: true,
                        interface: None,
                        readable: true,
                    },
                    last_seen,
                    owner_enrolled: false,
                    lockdown: false,
                }],
                asks: vec![],
                outcomes: vec![],
            },
            now,
        )
    };

    let up = model_with(tunlion_view::LinkInput::Up { rtt_ms: 9 }, None);
    let rows = crate::dispatch::devices_json_rows_from(&all, Some(&up));
    let dev0 = rows.iter().find(|r| r["name"] == json!("dev-00")).expect("dev-00 row");
    assert_eq!(dev0["online"], json!(true), "{rows:#?}");
    assert_eq!(dev0["route"], json!("lan"), "{rows:#?}");
    let dev1 = rows.iter().find(|r| r["name"] == json!("dev-01")).expect("dev-01 row");
    assert_eq!(dev1["online"], Value::Null, "absent from the model is unknown, not offline: {rows:#?}");

    let entries = crate::device_view::device_entries(Some(&up));
    let e0 = entries.iter().find(|e| e.name == "dev-00").expect("dev-00 entry");
    assert_eq!(e0.online, Some(true));
    assert_eq!(e0.route.as_deref(), Some("lan"));
    let e1 = entries.iter().find(|e| e.name == "dev-01").expect("dev-01 entry");
    assert_eq!(e1.online, None);

    let down = model_with(tunlion_view::LinkInput::Down, Some(now));
    let rows = crate::dispatch::devices_json_rows_from(&all, Some(&down));
    let dev0 = rows.iter().find(|r| r["name"] == json!("dev-00")).expect("dev-00 row");
    assert_eq!(dev0["online"], json!(false), "history never promotes: {rows:#?}");
    assert_eq!(dev0["status"], json!("offline"));
}
