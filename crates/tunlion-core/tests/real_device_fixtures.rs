//! Real-state device fixtures shaped like the owner's devices:
//! - Mac: rooted registry with an `owner-device.pkcs8` key and Touch ID passkey
//!   `held_on` it, and `identity/` holding only `device-cert.json`.
//! - dovm: device key with a legacy cert and grants issued to the Mac.
//! - Fresh Pixel: blank config dir ready for bootstrap.

use std::path::Path;

use filament_id::{now_secs, DeviceCert};
use filament_peerloop::access_store::{
    bridge_store, device_id, now_utc_secs, PersistentAccessStore,
};
use filament_peerloop::owner_authority::{
    load_owner_device_signer, owner_authority, root_fingerprint, OwnerAuthority,
};
use filament_peerloop::recv::store::{DeviceStore, OverlayKey};
use p256::ecdsa::SigningKey;
use ring::signature::{Ed25519KeyPair, KeyPair};
use tunlion_access::{Ask, Reason, Verb};
use tunlion_core::owner_key::bootstrap_registry_with_phrase;
use tunlion_core::Core;
use tunlion_owner_proof::phrase::RecoveryPhrase;
use tunlion_objects::{
    Alg, CredKind, Credential, DeviceKey, Grant, GrantVerb, Grantee, Object, PublicKey, Signed,
    Target,
};

fn build_mac_fixture(dir: &Path) -> (DeviceKey, Ed25519KeyPair, PublicKey, RecoveryPhrase, [u8; 32]) {
    let phrase_str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let phrase = RecoveryPhrase::parse(phrase_str).unwrap();
    let phrase_signer = phrase.signing_key();
    let phrase_pk = phrase_signer.public_key();
    let root_fp = bootstrap_registry_with_phrase(dir, phrase_str).expect("bootstrap mac registry");
    let mac_dev = DeviceStore::open(dir)
        .overlay_key()
        .public_key_bytes()
        .expect("mac device key");
    let owner_kp = load_owner_device_signer(dir).expect("mac owner-device signer");

    // Add a Touch ID Passkey credential held_on the Mac (signed by the Genesis phrase key).
    let sk = SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
    let pk_sec1 = sk.verifying_key().to_encoded_point(true);
    let pk_bytes = pk_sec1.as_bytes().to_vec();
    std::fs::write(dir.join("access").join("touchid-key.bin"), b"sealed-touchid-fixture").unwrap();
    std::fs::write(dir.join("access").join("touchid-key.pub"), hex::encode(&pk_bytes)).unwrap();
    let passkey = Credential {
        kind: CredKind::Passkey,
        key: PublicKey { alg: Alg::P256, key: pk_bytes },
        label: "Touch ID".into(),
        held_on: Some(mac_dev),
    };
    let signed_passkey = Signed::sign(
        Object::CredAdd { cred: passkey },
        phrase_pk.clone(),
        |m| phrase_signer.sign(m).to_vec(),
    );
    let mut ps = PersistentAccessStore::open(dir).unwrap();
    ps.insert_signed(&signed_passkey).unwrap();

    // `identity/` holds only `device-cert.json` (no legacy user-key).
    let now = now_secs();
    let cert = DeviceCert::certify_with(&owner_kp, mac_dev, now, 86_400 * 30).unwrap();
    let id_dir = dir.join("identity");
    std::fs::create_dir_all(&id_dir).unwrap();
    let record = serde_json::json!({ "name": "mac", "cert": cert.to_json() });
    std::fs::write(id_dir.join("device-cert.json"), serde_json::to_vec_pretty(&record).unwrap()).unwrap();

    (mac_dev, owner_kp, phrase_pk, phrase, root_fp)
}

fn build_dovm_fixture(
    dir: &Path,
    mac_dev: DeviceKey,
    owner_kp: &Ed25519KeyPair,
    phrase_pk: &PublicKey,
    phrase: &RecoveryPhrase,
) -> DeviceKey {
    let dovm_dev = DeviceStore::open(dir)
        .overlay_key()
        .public_key_bytes()
        .expect("dovm device key");
    let phrase_signer = phrase.signing_key();
    let now = now_secs();
    let cert = DeviceCert::certify_with(owner_kp, dovm_dev, now, 86_400 * 30).unwrap();
    let id_dir = dir.join("identity");
    std::fs::create_dir_all(&id_dir).unwrap();
    let record = serde_json::json!({ "name": "dovm", "cert": cert.to_json() });
    std::fs::write(id_dir.join("device-cert.json"), serde_json::to_vec_pretty(&record).unwrap()).unwrap();

    // Rooted mesh store on dovm with Enrol for dovm/mac and a Grant issued to the Mac.
    let mut ps = PersistentAccessStore::open(dir).unwrap();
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
        |m| phrase_signer.sign(m).to_vec(),
    );
    ps.set_root_cas(tunlion_objects::owner_fingerprint(phrase_pk)).unwrap();
    let mesh = Signed::sign(
        Object::Mesh { window: 86_400, until: None },
        phrase_pk.clone(),
        |m| phrase_signer.sign(m).to_vec(),
    );
    let enrol_dovm = Signed::sign(
        Object::Enrol { device: dovm_dev, until: None, name: None },
        phrase_pk.clone(),
        |m| phrase_signer.sign(m).to_vec(),
    );
    let enrol_mac = Signed::sign(
        Object::Enrol { device: mac_dev, until: None, name: None },
        phrase_pk.clone(),
        |m| phrase_signer.sign(m).to_vec(),
    );
    let grant = Signed::sign(
        Object::Grant(Grant { accounts: None,
            from: Grantee::Device(mac_dev),
            verb: GrantVerb::Use(tunlion_objects::Verb::Shell),
            target: Target::Device(dovm_dev),
            until: None,
            intro: None,
        }),
        phrase_pk.clone(),
        |m| phrase_signer.sign(m).to_vec(),
    );
    let frames: Vec<Vec<u8>> = [genesis, mesh, enrol_dovm, enrol_mac, grant]
        .iter()
        .map(|s| s.encode())
        .collect();
    ps.insert_many_raw(&frames).unwrap();
    ps.mark_setup_complete_and_activate(&dovm_dev).unwrap();
    dovm_dev
}

#[test]
fn real_device_fixtures_authority_enrolment_and_access() {
    let root = tempfile::tempdir().unwrap();
    let mac_dir = root.path().join("mac");
    let dovm_dir = root.path().join("dovm");
    let pixel_dir = root.path().join("pixel");
    std::fs::create_dir_all(&mac_dir).unwrap();
    std::fs::create_dir_all(&dovm_dir).unwrap();
    std::fs::create_dir_all(&pixel_dir).unwrap();

    // 1. Fresh Pixel: blank state -> Bootstrap.
    assert_eq!(owner_authority(&pixel_dir), OwnerAuthority::Bootstrap);
    assert!(owner_authority(&pixel_dir).can_enrol_own_device());
    assert_eq!(root_fingerprint(&pixel_dir), None);

    // 2. Mac: OwnerDevice authority, `identity/` holds only `device-cert.json`.
    let (mac_dev, owner_kp, phrase_pk, phrase, mac_fp) = build_mac_fixture(&mac_dir);
    assert_eq!(owner_authority(&mac_dir), OwnerAuthority::OwnerDevice);
    assert_eq!(root_fingerprint(&mac_dir), Some(mac_fp));
    assert!(mac_dir.join("identity").join("device-cert.json").is_file());
    assert!(!mac_dir.join("identity").join("user-key").exists());

    // 3. dovm: joined device with legacy cert and Grant issued to Mac -> OwnerAuthority::None.
    let dovm_dev = build_dovm_fixture(&dovm_dir, mac_dev, &owner_kp, &phrase_pk, &phrase);
    assert_eq!(owner_authority(&dovm_dir), OwnerAuthority::None);
    assert!(!owner_authority(&dovm_dir).can_enrol_own_device());
    assert!(load_owner_device_signer(&dovm_dir).is_err());

    // Access decision on dovm via the single BridgeOutput::engine evaluator:
    let ps = PersistentAccessStore::open(&dovm_dir).unwrap();
    let clock = now_utc_secs();
    let b = bridge_store(
        ps.store(),
        Some(&dovm_dev),
        ps.local_state(),
        Default::default(),
        Default::default(),
        Vec::new(),
        clock,
    );
    let eng = b.engine(clock);
    assert_eq!(
        eng.decide(&device_id(&dovm_dev), &device_id(&mac_dev), &Ask::Use(Verb::Shell)),
        (true, Reason::Grant)
    );
    let stranger = OverlayKey::new(root.path().join("stranger.ed25519"))
        .public_key_bytes()
        .unwrap();
    assert_eq!(
        eng.decide(&device_id(&dovm_dev), &device_id(&stranger), &Ask::Use(Verb::Shell)),
        (false, Reason::NoChain)
    );

    // 4. Fresh Pixel Core opens cleanly over the blank fixture.
    let _pixel_core = Core::open(pixel_dir.display().to_string()).expect("fresh pixel core");
}
