//! End-to-end CLI status and identity checks against fixtures shaped like the
//! owner's real devices: Mac (owner-device key + device-cert.json), dovm
//! (joined device cert, no owner key), and a fresh Pixel (blank).

use std::process::Command;

use filament_id::{now_secs, DeviceCert};
use filament_peerloop::access_store::PersistentAccessStore;
use filament_peerloop::owner_authority::load_owner_device_signer;
use filament_peerloop::recv::store::DeviceStore;
use ring::signature::KeyPair;
use tunlion_core::owner_key::bootstrap_registry_with_phrase;
use tunlion_owner_proof::phrase::RecoveryPhrase;
use tunlion_objects::{CredKind, Credential, Object, Signed};

fn run_cli(cfg: &std::path::Path, args: &[&str]) -> (Option<i32>, serde_json::Value) {
    let out = Command::new(env!("CARGO_BIN_EXE_tunlion"))
        .env("TUNLION_CONFIG_DIR", cfg)
        .env("HOME", cfg)
        .env("TUNLION_NONINTERACTIVE", "1")
        .args(args)
        .output()
        .expect("run tunlion");
    let v = serde_json::from_slice(&out.stdout).unwrap_or(serde_json::Value::Null);
    (out.status.code(), v)
}

#[test]
fn status_and_id_against_mac_dovm_and_fresh_pixel_fixtures() {
    let root = std::env::temp_dir().join(format!("tunlion-real-fixtures-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let mac = root.join("mac");
    let dovm = root.join("dovm");
    let pixel = root.join("pixel");
    std::fs::create_dir_all(&mac).unwrap();
    std::fs::create_dir_all(&dovm).unwrap();
    std::fs::create_dir_all(&pixel).unwrap();

    // Fresh Pixel: id --json exits 9 (no identity); status --json exits 11.
    let (id_code, _) = run_cli(&pixel, &["id", "--json"]);
    assert_eq!(id_code, Some(9));
    let (code, st_pixel) = run_cli(&pixel, &["status", "--json"]);
    assert_eq!(code, Some(11));
    assert_eq!(st_pixel["health"], "not_running");

    // Mac: owner-device key in registry + identity/device-cert.json only.
    let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    bootstrap_registry_with_phrase(&mac, phrase).unwrap();
    let mac_dev = DeviceStore::open(&mac).overlay_key().public_key_bytes().unwrap();
    let owner_kp = load_owner_device_signer(&mac).unwrap();
    let owner_pub: [u8; 32] = owner_kp.public_key().as_ref().try_into().unwrap();
    let now = now_secs();
    let mac_cert = DeviceCert::certify_with(&owner_kp, mac_dev, now, 86_400 * 30).unwrap();
    std::fs::create_dir_all(mac.join("identity")).unwrap();
    std::fs::write(
        mac.join("identity").join("device-cert.json"),
        serde_json::to_vec_pretty(&serde_json::json!({ "name": "mac", "cert": mac_cert.to_json() })).unwrap(),
    )
    .unwrap();

    let (code, st_mac) = run_cli(&mac, &["status", "--json"]);
    assert_eq!(code, Some(11));
    assert_eq!(st_mac["role"], "owner");
    assert_eq!(st_mac["identity"], hex::encode(&owner_pub[..4]));
    let (id_code, id_mac) = run_cli(&mac, &["id", "--json"]);
    assert_eq!(id_code, Some(0));
    assert_eq!(id_mac["role"], "owner");
    assert_eq!(id_mac["holdsOwnerSigningKey"], true);

    // dovm: joined device cert + rooted store without owner-device key.
    let dovm_dev = DeviceStore::open(&dovm).overlay_key().public_key_bytes().unwrap();
    let dovm_cert = DeviceCert::certify_with(&owner_kp, dovm_dev, now, 86_400 * 30).unwrap();
    std::fs::create_dir_all(dovm.join("identity")).unwrap();
    std::fs::write(
        dovm.join("identity").join("device-cert.json"),
        serde_json::to_vec_pretty(&serde_json::json!({ "name": "dovm", "cert": dovm_cert.to_json() })).unwrap(),
    )
    .unwrap();
    let phrase_obj = RecoveryPhrase::parse(phrase).unwrap();
    let phrase_signer = phrase_obj.signing_key();
    let phrase_pk = phrase_signer.public_key();
    let mut ps = PersistentAccessStore::open(&dovm).unwrap();
    ps.set_root_cas(tunlion_objects::owner_fingerprint(&phrase_pk)).unwrap();
    let genesis = Signed::sign(
        Object::Genesis {
            cred: Credential {
                kind: CredKind::Phrase,
                key: phrase_pk.clone(),
                label: "recovery-phrase".into(),
                held_on: None,
            },
        },
        phrase_pk.clone(),
        |m| phrase_signer.sign(m).as_ref().to_vec(),
    );
    let mesh = Signed::sign(
        Object::Mesh { window: 86_400, until: None },
        phrase_pk.clone(),
        |m| phrase_signer.sign(m).as_ref().to_vec(),
    );
    let enrol_dovm = Signed::sign(
        Object::Enrol { device: dovm_dev, until: None, name: None },
        phrase_pk.clone(),
        |m| phrase_signer.sign(m).as_ref().to_vec(),
    );
    let frames: Vec<Vec<u8>> = [genesis, mesh, enrol_dovm].iter().map(|s| s.encode()).collect();
    ps.insert_many_raw(&frames).unwrap();
    ps.mark_setup_complete_and_activate(&dovm_dev).unwrap();

    let (code, st_dovm) = run_cli(&dovm, &["status", "--json"]);
    assert_eq!(code, Some(11));
    assert_eq!(st_dovm["role"], "joined-device");
    assert_eq!(st_dovm["identity"], hex::encode(&owner_pub[..4]));
    let (id_code, id_dovm) = run_cli(&dovm, &["id", "--json"]);
    assert_eq!(id_code, Some(0));
    assert_eq!(id_dovm["role"], "joined-device");
    assert_eq!(id_dovm["holdsOwnerSigningKey"], false);

    let _ = std::fs::remove_dir_all(&root);
}
