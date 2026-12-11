//! Access-lock-hold witness (batch 2, class A snapshot seam).
//!
//! The production access decision (`access_gate::decide_in_at`) runs here on
//! supplied `DecisionSnapshot`s: a pre-published grant snapshot keeps
//! deciding while a writer is busy, because readers take the last published
//! snapshot and never wait for the next one. No lock file, disk, or daemon
//! is involved; virtual ticks stand in for loop iterations, and every
//! assertion prints the scenario seed on failure.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use filament_peerloop::access_gate::{decide_in_at, use_ask, OwnAddrs};
use filament_peerloop::access_store::{DecisionSnapshot, LocalState};
use tunlion_objects::{
    Credential, CredKind, DeviceKey, Grant, GrantVerb, Grantee, Object, Signed, Store, Target,
    Verb as ObjVerb,
};
use tunlion_owner_proof::{phrase::RecoveryPhrase, OwnerVerifier};
use tunlion_simulator::{Phase, Schedule};

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// One mesh store: owner genesis, mesh window, me and peer enrolled, peer
/// granted Shell on me. Returns the store plus the keys.
fn mesh_store() -> (Store, DeviceKey, DeviceKey, RecoveryPhrase) {
    let me: DeviceKey = [1u8; 32];
    let peer: DeviceKey = [2u8; 32];
    let phrase = RecoveryPhrase::generate().expect("phrase");
    let root = tunlion_objects::owner_fingerprint(&phrase.signing_key().public_key());
    let mut store = Store::new(root);
    let sign = |store: &mut Store, o: Object| {
        let sk = phrase.signing_key();
        let raw = Signed::sign(o, sk.public_key(), |b| sk.sign(b).to_vec()).encode();
        store.insert(&raw, &OwnerVerifier::tunlion()).expect("insert object");
    };
    sign(
        &mut store,
        Object::Genesis {
            cred: Credential {
                kind: CredKind::Phrase,
                key: phrase.signing_key().public_key(),
                label: "paper".into(),
                held_on: None,
            },
        },
    );
    sign(&mut store, Object::Mesh { window: 24 * 3600, until: None });
    sign(&mut store, Object::Enrol { device: me, until: None });
    sign(&mut store, Object::Enrol { device: peer, until: None });
    sign(
        &mut store,
        Object::Grant(Grant {
            intro: None,
            from: Grantee::Device(peer),
            verb: GrantVerb::Use(ObjVerb::Shell),
            target: Target::Device(me),
            until: None,
        }),
    );
    (store, me, peer, phrase)
}

fn snapshot(revision: u64, store: Store, now: u64) -> DecisionSnapshot {
    DecisionSnapshot {
        revision,
        store,
        local: LocalState { last_heard: now, ..LocalState::default() },
        log_ino: None,
        log_offset: 0,
        log_gen: 0,
    }
}

enum Event {
    Tick,
    PublishCut,
}

/// A writer holds the store for 40 virtual seconds (the gate's hold). The
/// last published snapshot (revision 1, grant live) keeps deciding every
/// tick; the cut publishes only at t=40s, after which the same peer is
/// refused. Every tick executes at its scheduled virtual time: nothing
/// waits on the writer.
#[test]
fn a_busy_writer_never_stalls_decisions_from_the_last_snapshot() {
    let seed = 1211;
    let base = unix_now();
    let (store1, me, peer, phrase) = mesh_store();

    // Revision 2: the same store plus a freeze (cut) of the peer, built the
    // same signed way; published only when the busy writer finishes.
    let mut store2 = store1.clone();
    {
        let sk = phrase.signing_key();
        let raw = Signed::sign(
            Object::Freeze { device: peer },
            sk.public_key(),
            |b| sk.sign(b).to_vec(),
        )
        .encode();
        store2.insert(&raw, &OwnerVerifier::tunlion()).expect("insert freeze");
    }
    let snap1 = snapshot(1, store1, base);
    let snap2 = snapshot(2, store2, base);

    let mut current = &snap1;
    let mut q = Schedule::new(seed, 45_000);
    q.push(0, Phase::Dispatch, Event::Tick);
    q.push(40_000, Phase::External, Event::PublishCut);
    let mut decisions: Vec<(u64, bool)> = Vec::new();
    let mut ticks_run = 0u64;
    while let Some((now, event)) = q.step() {
        match event {
            Event::PublishCut => current = &snap2,
            Event::Tick => {
                ticks_run += 1;
                let v = decide_in_at(
                    &current.store,
                    &current.local,
                    &me,
                    &peer,
                    &use_ask(tunlion_access::Verb::Shell),
                    base + now / 1000,
                    &OwnAddrs::default(),
                );
                decisions.push((now, v.allowed));
                if now < 45_000 {
                    q.push(now + 1000, Phase::Dispatch, Event::Tick);
                }
            }
        }
    }

    assert_eq!(ticks_run, 46, "seed {seed}: every virtual tick ran on time");
    assert_eq!(decisions.len(), 46, "seed {seed}");
    for (at, allowed) in &decisions {
        assert_eq!(
            *allowed,
            *at < 40_000,
            "seed {seed}: at {at}ms the pre-publish grant decides until the cut publishes at 40s"
        );
    }
    // A stranger with no grant is refused from the same snapshot throughout.
    let stranger: DeviceKey = [3u8; 32];
    let v = decide_in_at(
        &snap1.store,
        &snap1.local,
        &me,
        &stranger,
        &use_ask(tunlion_access::Verb::Shell),
        base,
        &OwnAddrs::default(),
    );
    assert!(!v.allowed, "seed {seed}: stranger refused on the grant snapshot");
}

/// Mutant replay of the pre-snapshot mechanism, modeled explicitly: the
/// decision itself takes the store lock on the loop thread, so while the
/// writer holds it the decision cannot execute. Requests enqueued at 1s
/// ticks execute only at unlock (40s); the first waits 39 virtual seconds,
/// past any exec budget, which is the gate's historical rc=6 shape. This
/// models the old path; it is not production code.
#[test]
fn historical_blocking_model_replays_the_stall() {
    let seed = 1211;
    let mut q = Schedule::new(seed, 45_000);
    enum Event {
        Request,
        Unlock,
    }
    q.push(0, Phase::Dispatch, Event::Request);
    q.push(40_000, Phase::External, Event::Unlock);
    let mut pending: Vec<u64> = Vec::new();
    let mut first_latency_ms = None;
    while let Some((now, event)) = q.step() {
        match event {
            Event::Request => {
                pending.push(now);
                if now < 45_000 {
                    q.push(now + 1000, Phase::Dispatch, Event::Request);
                }
            }
            Event::Unlock => {
                if let Some(first) = pending.first() {
                    first_latency_ms = Some(now - first);
                }
                pending.clear();
            }
        }
    }
    assert_eq!(
        first_latency_ms,
        Some(40_000),
        "seed {seed}: the blocking model stalls the first decision until unlock"
    );
    assert!(
        Duration::from_millis(first_latency_ms.unwrap_or_default()) > Duration::from_secs(10),
        "seed {seed}: past the exec budget, the historical rc=6 shape"
    );
}
