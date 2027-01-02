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
pub(crate) fn fixture(dir: &std::path::Path) {
    fixture_with(dir, |_, _| {});
}

/// [`fixture`], with `extra` run on the store, given a signer for the owner's
/// phrase, before it is activated.
pub(crate) fn fixture_with(
    dir: &std::path::Path,
    extra: impl FnOnce(&mut filament_peerloop::access_store::PersistentAccessStore, &dyn Fn(Object) -> Signed),
) {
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
        Object::Enrol { device: me, until: None, name: None },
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
            let g = Grant { accounts: None, from: Grantee::Device(device), verb: GrantVerb::Use(*v), target: Target::Device(me), until, intro };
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
        groups: vec![tunlion_objects::test_group("ci")],
        uses: None,
        expires: now + 86_400,
        ephemeral: true,
        own: false,
        name: None,
    }))
    .unwrap();
    for n in 0..2u64 {
        let runner = [0xa0 + n as u8; 32];
        let at = now - 60;
        let proof = tok.sign_redemption(&runner, n, at).unwrap();
        ps.insert_signed(&by_me(Object::Redeem { key_id: tok.key_id, device: runner, nonce: n, at, proof })).unwrap();
    }
    extra(&mut ps, &by_phrase);
    // Heard from the mesh just now, so outsiders are not paused.
    ps.record_heard(now).unwrap();
    ps.mark_setup_complete_and_activate(&me).unwrap();
    filament_peerloop::recv::store::write_devices_json(&dir, serde_json::to_string_pretty(&records).unwrap())
    .unwrap();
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
    let plain = crate::dispatch::devices_json_rows_from(None);
    assert_eq!(plain.len(), DEVICES + 2, "every record and both runners: {plain:#?}");
    assert!(plain.iter().any(|r| r["caps"] == json!(["transfer", "shell"])), "{plain:#?}");
    assert!(plain.iter().any(|r| r["capEnds"]["shell"].is_u64()), "{plain:#?}");
    let (first, second) = Listing::new().run(|| {
        let first = crate::dispatch::devices_json_rows_from(None);
        std::fs::remove_dir_all(dir.join("access")).unwrap();
        std::fs::remove_file(dir.join(filament_peerloop::recv::store::DEVICES_FILE)).unwrap();
        (first, crate::dispatch::devices_json_rows_from(None))
    });
    assert_eq!(first, plain, "the snapshot answers as the stores do");
    assert_eq!(second, plain, "no row read a store again inside the scope");
    // Outside the scope every reader goes to disk again.
    assert!(crate::dispatch::devices_json_rows_from(None).is_empty());
}

/// A verb that names one device reads the access store ONCE, however many
/// answers it asks of it on the way (the device's name, its standing, the
/// names the owner gave, the members through a key). Before, each answer
/// opened the store itself and verified every signature in its log again:
/// 22 opens and about a second of a plain `exec dev -- true` on a real
/// mesh, none of it on the network.
#[test]
fn a_command_that_names_a_device_opens_the_access_store_once() {
    use filament_peerloop::access_store::opens_in_process;
    let _cfg = crate::tests::scratch_config_dir("one-store-read");
    let dir = crate::settings::config_dir();
    fixture(&dir);
    let before = opens_in_process();
    let cmd = crate::cli_def::Cmd::Exec {
        peer: Some("dev-03".into()),
        shell: false,
        tty: false,
        cwd: None,
        env: vec![],
        request: false,
        for_: None,
        argv: vec!["true".into()],
    };
    let cmd = crate::device_names::canonicalize_cmd_with(cmd, None).unwrap();
    assert!(matches!(&cmd, crate::cli_def::Cmd::Exec { .. }));
    let _ = crate::device_names::named_standing_refusal("dev-03");
    let _ = crate::device_names::given_names_here();
    let _ = crate::device_names::known_devices();
    let opened = opens_in_process() - before;
    assert!(opened <= 1, "the command opened the access store {opened} times; it reads it once");
}

/// With the daemon's answers (its `list-warm` reply's `view`), a command that
/// names a device reads no access store at all: the answers are the ones the
/// store gives, and this process neither opens the log nor asks the access
/// book for it (a cached ask would hide an open, so the asks are counted).
#[test]
fn a_command_the_daemon_answered_reads_no_access_store() {
    use filament_peerloop::access_store::opens_in_process;
    let _cfg = crate::tests::scratch_config_dir("daemon-view");
    let dir = crate::settings::config_dir();
    fixture(&dir);
    let exec = || crate::cli_def::Cmd::Exec {
        peer: Some("dev-03".into()),
        shell: false,
        tty: false,
        cwd: None,
        env: vec![],
        request: false,
        for_: None,
        argv: vec!["true".into()],
    };
    let peer_of = |cmd: crate::cli_def::Cmd| match cmd {
        crate::cli_def::Cmd::Exec { peer, .. } => peer,
        _ => None,
    };
    let wire = crate::daemon_view::View::compute().expect("the daemon has answers").to_json();
    let resolved = peer_of(crate::device_names::canonicalize_cmd_with(exec(), None).unwrap());
    let known = crate::device_names::known_devices();
    let refusal = crate::device_names::named_standing_refusal("dev-03");
    let own = crate::device_names::own_standing_here();
    let ceiling = crate::identity_state::principal_ceiling_for(&crate::device_names::DeviceAddr::new("dev-03"));
    let given = crate::device_names::given_names_here();
    // The store stays on disk: a reader that went around the answers would
    // find it, and the count below would see the ask.
    crate::daemon_view::install_for_test(crate::daemon_view::View::from_json(&wire).expect("the answers read"));
    let before = opens_in_process();
    let asked = crate::access_book::reads_in_thread();
    assert_eq!(peer_of(crate::device_names::canonicalize_cmd_with(exec(), None).unwrap()), resolved);
    crate::identity_state::require_known_device(resolved.as_deref().unwrap()).unwrap();
    assert_eq!(crate::device_names::known_devices(), known);
    assert_eq!(crate::device_names::named_standing_refusal("dev-03"), refusal);
    assert_eq!(crate::device_names::own_standing_here(), own);
    assert_eq!(crate::identity_state::principal_ceiling_for(&crate::device_names::DeviceAddr::new("dev-03")), ceiling);
    assert_eq!(crate::device_names::given_names_here(), given);
    // The labels a command resolves members by (`known_labelled`).
    let _ = crate::dispatch::devices_view::member_labels_here(None);
    assert_eq!(opens_in_process() - before, 0, "a command the daemon answered opened the access store");
    assert_eq!(crate::access_book::reads_in_thread() - asked, 0, "a command the daemon answered asked for the access store");
}

/// The daemon's answers are computed once per change of the store's
/// decisions: the History record each served command appends is not one, so
/// the next command's answers are the ones already computed. They were
/// computed again for every command (each appended a record), a full engine
/// build per question on the daemon of every warm exec.
#[test]
fn an_audit_record_does_not_make_the_daemon_compute_its_answers_again() {
    let _cfg = crate::tests::scratch_config_dir("daemon-view-audit");
    let dir = crate::settings::config_dir();
    fixture(&dir);
    let first = crate::daemon_view::View::compute().expect("answers");
    let computed = crate::daemon_view::views_computed_in_thread();
    let me = crate::overlay::existing_pubkey_bytes().unwrap();
    let mut ps = filament_peerloop::access_store::PersistentAccessStore::open(&dir).unwrap();
    let device = filament_peerloop::recv::store::DeviceStore::open(&dir);
    ps.append_history(&me, crate::identity::now_secs(), [7u8; 32], "shell", "allowed", |m| {
        device.overlay_key().sign(m).unwrap().to_vec()
    })
    .unwrap()
    .expect("a history record was appended");
    let again = crate::daemon_view::View::compute().expect("answers");
    assert_eq!(again, first, "the answers are the same");
    assert_eq!(crate::daemon_view::views_computed_in_thread() - computed, 0, "an audit record made the daemon compute its answers again");
}

/// With nothing it is drawn from changed and no standing due to end, the
/// daemon's answers are not computed again as time passes. They were judged
/// again every 5 s, a full computation (tens of ms) in front of whichever
/// command came next.
#[test]
fn the_daemons_answers_are_not_computed_again_while_nothing_changes() {
    let _cfg = crate::tests::scratch_config_dir("daemon-view-time");
    let dir = crate::settings::config_dir();
    fixture(&dir);
    let t = crate::identity::now_secs();
    let first = crate::daemon_view::View::compute_at(t).expect("answers");
    let computed = crate::daemon_view::views_computed_in_thread();
    let later = crate::daemon_view::View::compute_at(t + 600).expect("answers");
    assert_eq!(later, first, "the answers are the same");
    assert_eq!(crate::daemon_view::views_computed_in_thread() - computed, 0, "the answers were computed again with nothing changed");
}

/// The daemon's answers (its `list-warm` reply's `view`) are one translation
/// of the store for the engine, however many questions they answer. Each
/// question translated it again (nine per computation): with a fleet-sized
/// log that was 50-75 ms on a CI runner, in front of the warm `exec` whose
/// name lookup asked for them, every time a liveness stamp or a device
/// record moved and they were computed again.
#[test]
fn the_daemons_answers_translate_the_store_once() {
    let _cfg = crate::tests::scratch_config_dir("daemon-view-one-bridge");
    let dir = crate::settings::config_dir();
    fixture(&dir);
    let before = filament_peerloop::access_store::bridges_in_process();
    let first = crate::daemon_view::View::compute().expect("answers");
    let translated = filament_peerloop::access_store::bridges_in_process() - before;
    assert_eq!(translated, 1, "the daemon's answers translated the store {translated} times");
    // A liveness stamp moved (soft state the answers are drawn from): they
    // are computed again, still over one translation, and say the same.
    let mut ps = filament_peerloop::access_store::PersistentAccessStore::open(&dir).unwrap();
    let now = crate::identity::now_secs();
    let seen = std::collections::BTreeMap::from([([0x33u8; 32], now + 100)]);
    ps.record_seen(None, &seen, now + 100).unwrap();
    let computed = crate::daemon_view::views_computed_in_thread();
    let before = filament_peerloop::access_store::bridges_in_process();
    let again = crate::daemon_view::View::compute().expect("answers");
    assert_eq!(crate::daemon_view::views_computed_in_thread() - computed, 1, "a moved stamp computes the answers again");
    let translated = filament_peerloop::access_store::bridges_in_process() - before;
    assert_eq!(translated, 1, "the daemon's answers translated the store {translated} times");
    assert_eq!(again, first, "the answers are the same");
}

/// In the daemon, its answers (the `list-warm` view a warm exec's name lookup
/// waits for) are drawn from the store it decides over and never wait on
/// the access store's lock. A read from the disk waited for any writer
/// holding it: a gossip apply holds it through the log append and its
/// fsyncs, 140-180 ms on a CI runner, in front of the warm exec.
#[test]
fn the_daemons_answers_never_wait_behind_a_writer_holding_the_store_lock() {
    let _cfg = crate::tests::scratch_config_dir("daemon-view-no-lock");
    let dir = crate::settings::config_dir();
    fixture(&dir);
    let facts = filament_peerloop::recv::store::loop_facts::LoopFacts::new();
    facts.serve_decisions(&dir);
    facts.refresh();
    assert!(crate::daemon_view::View::compute().is_some(), "the daemon has answers");
    // A write lands (a served command's history record, as each warm exec
    // appends and gossip carries), and the writer still holds the lock.
    let me = crate::overlay::existing_pubkey_bytes().unwrap();
    let mut ps = filament_peerloop::access_store::PersistentAccessStore::open(&dir).unwrap();
    let device = filament_peerloop::recv::store::DeviceStore::open(&dir);
    ps.append_history(&me, crate::identity::now_secs(), [7u8; 32], "shell", "allowed", |m| {
        device.overlay_key().sign(m).unwrap().to_vec()
    })
    .unwrap();
    let lock_path = dir.join("access").join("access.lock");
    let (held_tx, held_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    // The writer holds the lock until the answers are computed.
    let writer = std::thread::spawn(move || {
        let _lock = filament_peerloop::access_store::AccessLock::acquire(&lock_path).expect("the lock");
        held_tx.send(()).unwrap();
        let _ = release_rx.recv();
    });
    held_rx.recv().unwrap();
    let started = std::time::Instant::now();
    let view = crate::daemon_view::View::compute();
    let waited = started.elapsed();
    release_tx.send(()).unwrap();
    writer.join().unwrap();
    assert!(view.is_some(), "the daemon has answers");
    assert!(waited < std::time::Duration::from_secs(1), "the daemon's answers waited {waited:?} behind a writer holding the store's lock");
}

/// A name a removed device held is free for a new device; a frozen device's is
/// not. The names the CLI shows and resolves still include the removed one's
/// (a verb naming it says why it is out).
#[test]
fn a_removed_devices_name_is_free_for_a_new_device_and_a_frozen_ones_is_not() {
    let _cfg = crate::tests::scratch_config_dir("taken-names");
    let dir = crate::settings::config_dir();
    let (gone, cold) = ([0x50u8; 32], [0x51u8; 32]);
    fixture_with(&dir, |ps, by_phrase| {
        for o in [
            Object::Enrol { device: gone, until: None, name: Some("ghost".into()) },
            Object::Enrol { device: cold, until: None, name: Some("icebox".into()) },
            Object::Remove { device: gone },
            Object::Freeze { device: cold },
        ] {
            ps.insert_signed(&by_phrase(o)).unwrap();
        }
    });
    let given = crate::device_names::given_names_here();
    assert_eq!(given.get(&gone).map(String::as_str), Some("ghost"), "a removed key keeps its name for display");
    let taken = crate::device_names::taken_names_here();
    assert!(!taken.contains_key(&gone), "a removed key releases its name: {taken:?}");
    assert_eq!(taken.get(&cold).map(String::as_str), Some("icebox"), "a frozen device keeps its name taken");
    // So a new device may take the released name, and not the frozen one's.
    let mut among: std::collections::BTreeMap<[u8; 32], String> = taken.into_iter().collect();
    let obj = crate::device_names::enrol_named_among(&mut among, [0x60; 32], None, "ghost");
    assert!(matches!(&obj, Object::Enrol { name: Some(n), .. } if n == "ghost"), "{obj:?}");
    let obj = crate::device_names::enrol_named_among(&mut among, [0x61; 32], None, "icebox");
    assert!(matches!(&obj, Object::Enrol { name: Some(n), .. } if n != "icebox"), "{obj:?}");
}

/// "Is this one of my owner's own devices" is a membership question, and the
/// access store answers it: a device the owner enrolled is one with no
/// certificate and no pairing record at all, and a device only paired with
/// is not one whatever certificate its record carries.
#[test]
fn an_owners_own_device_is_the_one_the_store_enrolled_not_the_one_a_certificate_names() {
    let _cfg = crate::tests::scratch_config_dir("owner-device-by-store");
    let dir = crate::settings::config_dir();
    let mine = [0x60u8; 32];
    fixture_with(&dir, |ps, by_phrase| {
        ps.insert_signed(&by_phrase(Object::Enrol { device: mine, until: None, name: Some("desk".into()) })).unwrap();
    });
    assert!(crate::device_names::owner_device_named("desk"), "enrolled by the owner, no certificate or record here");
    assert!(!crate::device_names::owner_device_named("dev-01"), "paired only: not one of the owner's devices");
    assert!(!crate::device_names::owner_device_named("nobody"), "unknown");
}

/// One listing translates the store for the engine ONCE: names, standings,
/// memberships and caps of every row come from that one bridge. Each row
/// used to bridge it again (several times: its name, its standing, its
/// caps), with every redeem's proof checked per bridge: `devices --json`
/// cost dovm's daemon 4 s of a core under a 15 s poller (2026-12-19).
#[test]
fn a_device_listing_bridges_the_store_once() {
    use filament_peerloop::access_store::bridges_in_process;
    let _cfg = crate::tests::scratch_config_dir("listing-one-bridge");
    let dir = crate::settings::config_dir();
    fixture(&dir);
    let before = bridges_in_process();
    let rows = Listing::new().run(|| crate::dispatch::devices_json_rows_from(None));
    let bridged = bridges_in_process() - before;
    assert_eq!(rows.len(), DEVICES + 2);
    assert_eq!(bridged, 1, "one listing of {} devices bridged the store {bridged} times", rows.len());
}

