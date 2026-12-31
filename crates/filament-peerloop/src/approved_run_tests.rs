use super::*;
use crate::access_store::tests::{gen_ed25519, request_mesh, sign_ed, sign_phrase, TempDir};
use crate::access_store::{now_utc_secs, PersistentAccessStore};
use ring::signature::Ed25519KeyPair;
use tunlion_objects::{CredKind, Credential, Grant, Grantee, PublicKey, Target};

struct World {
    dir: TempDir,
    ps: PersistentAccessStore,
    asker_kp: Ed25519KeyPair,
    asker: DeviceKey,
    target_kp: Ed25519KeyPair,
    target: DeviceKey,
    phrase: tunlion_owner_proof::phrase::RecoveryPhrase,
    /// The rank-1 owner key, as held in a file.
    owner_key: Ed25519KeyPair,
    at: u64,
}

fn world(name: &str) -> World {
    let dir = TempDir::new(name);
    let (asker_kp, asker) = gen_ed25519();
    let (target_kp, target) = gen_ed25519();
    let (owner_key, owner_pk) = gen_ed25519();
    let (mut ps, phrase) = request_mesh(&dir, &[asker, target]);
    ps.insert_signed(&sign_phrase(
        &phrase,
        Object::CredAdd {
            cred: Credential {
                kind: CredKind::Device,
                key: PublicKey::ed25519(owner_pk),
                label: "file".into(),
                held_on: Some(asker),
            },
        },
    ))
    .unwrap();
    World { dir, ps, asker_kp, asker, target_kp, target, phrase, owner_key, at: now_utc_secs() }
}

impl World {
    fn grant(&self, account: &str) -> Grant {
        Grant {
            accounts: None,
            intro: None,
            from: Grantee::Device(self.asker),
            verb: GrantVerb::Run { account: account.into(), script: "id\n".into() },
            target: Target::Device(self.target),
            until: Some(self.at + 3600),
        }
    }
    fn ask(&mut self, account: &str) -> Hash {
        let req = Object::Request { grant: self.grant(account), at: self.at, note: Some("ask:run".into()) };
        let req = sign_ed(&self.asker_kp, req);
        self.ps.insert_signed(&req).unwrap();
        req.hash()
    }
    fn approval(&self, request: Hash, account: &str) -> Object {
        Object::Answer { request, scope: Some(self.grant(account)) }
    }
    fn phrase_approves(&mut self, request: Hash, account: &str) {
        let a = sign_phrase(&self.phrase, self.approval(request, account));
        self.ps.insert_signed(&a).unwrap();
    }
    fn file_key_approves(&mut self, request: Hash, account: &str) {
        let a = sign_ed(&self.owner_key, self.approval(request, account));
        self.ps.insert_signed(&a).unwrap();
    }
    /// What the target says to `peer` on a root daemon lending `lent`.
    fn says(&self, peer: DeviceKey, request: Hash, lent: &[&str], now: u64) -> Result<Approved, String> {
        let lent: Vec<String> = lent.iter().map(|s| s.to_string()).collect();
        let uid = |a: &str| match a {
            "root" | "toor" => Some(0),
            "deploy" => Some(1000),
            _ => None,
        };
        let machine = Machine {
            name: "server",
            lend: Lend { daemon: "root", daemon_is_root: true, accounts: &lent },
            uid_of: &uid,
        };
        admit(self.ps.store(), self.ps.local_state(), &self.target, &peer, &request, &machine, now)
    }
    fn runs(&self, request: Hash) -> Result<Approved, String> {
        self.says(self.asker, request, &["deploy", "root", "toor", "ghost"], self.at + 1)
    }
}

fn refused(r: Result<Approved, String>, why: &str) {
    match r {
        Ok(run) => panic!("it may run: {run:?}"),
        Err(e) => assert!(e.contains(why), "{e:?} does not say {why:?}"),
    }
}

#[test]
fn an_approved_run_is_the_asked_script_and_account_for_its_asker() {
    let mut w = world("run-approved");
    let id = w.ask("deploy");
    refused(w.runs(id), "not approved yet");
    w.phrase_approves(id, "deploy");
    let run = w.runs(id).unwrap();
    assert_eq!((run.script.as_str(), run.login.account.as_str(), run.login.switch), ("id\n", "deploy", true));
    // RUN-ASKER: another peer, the target itself included, gets nothing.
    let (_, other) = gen_ed25519();
    for peer in [other, w.target] {
        refused(w.says(peer, id, &["deploy"], w.at + 1), "no approved run");
    }
    refused(w.says(w.asker, [9; 32], &["deploy"], w.at + 1), "no approved run");
    refused(w.says(w.asker, id, &["deploy"], w.at + 3600), "ended");
    refused(w.says(w.asker, id, &["builder"], w.at + 1), "does not lend deploy");
}

#[test]
fn no_device_key_approves_and_uid_0_needs_rank_2() {
    let mut w = world("run-rank");
    let id = w.ask("deploy");
    let own = sign_ed(&w.target_kp, w.approval(id, "deploy"));
    w.ps.insert_signed(&own).unwrap();
    refused(w.runs(id), "not approved yet");
    w.file_key_approves(id, "deploy");
    w.runs(id).expect("the file key approves an account that is not root");

    // Root by name never counts at rank 1; root under another name is caught
    // by its uid.
    let mut w = world("run-root");
    let root = w.ask("root");
    w.file_key_approves(root, "root");
    refused(w.runs(root), "not approved yet");
    w.phrase_approves(root, "root");
    w.runs(root).expect("the phrase approves root");
    let mut w = world("run-toor");
    let toor = w.ask("toor");
    w.file_key_approves(toor, "toor");
    refused(w.runs(toor), "is root here");

    let ghost = w.ask("ghost");
    w.phrase_approves(ghost, "ghost");
    refused(w.runs(ghost), "no account ghost");
}

#[test]
fn a_decline_a_withdraw_a_freeze_and_a_never_stop_an_approved_run() {
    let approved = |name: &str| {
        let mut w = world(name);
        let id = w.ask("deploy");
        w.phrase_approves(id, "deploy");
        (w, id)
    };
    for (name, by_asker) in [("run-declined", false), ("run-withdrawn", true)] {
        let (mut w, id) = approved(name);
        let kp = if by_asker { &w.asker_kp } else { &w.target_kp };
        let no = sign_ed(kp, Object::Answer { request: id, scope: None });
        w.ps.insert_signed(&no).unwrap();
        refused(w.runs(id), if by_asker { "withdrawn" } else { "declined" });
    }
    let (mut w, id) = approved("run-frozen");
    w.ps.insert_signed(&sign_phrase(&w.phrase, Object::Freeze { device: w.asker })).unwrap();
    assert!(w.runs(id).is_err(), "a frozen asker");
    let (mut w, id) = approved("run-never");
    let never = Object::Never {
        who: Grantee::Device(w.asker),
        verb: tunlion_objects::Verb::Shell,
        on: Target::Device(w.target),
    };
    w.ps.insert_signed(&sign_phrase(&w.phrase, never)).unwrap();
    assert!(w.runs(id).is_err(), "a never switch");
}

#[test]
fn an_approval_is_claimed_once_and_the_record_says_how_it_ended() {
    let mut w = world("run-once");
    let id = w.ask("deploy");
    w.phrase_approves(id, "deploy");
    let run = w.runs(id).unwrap();
    let dir = w.dir.0.clone();
    let mut record = claim_blocking(&dir, &run, &w.asker, w.at).unwrap();
    assert!(claim_blocking(&dir, &run, &w.asker, w.at).unwrap_err().contains("already ran"));
    record.status = Some(3);
    drop(record);
    let record = std::fs::read_to_string(record_path(&dir, &id)).unwrap();
    assert!(record.contains("\"account\":\"deploy\"") && record.contains("\"status\":3"), "{record}");
    // Nowhere to record it: refused.
    let blocked = dir.join("blocked");
    std::fs::write(&blocked, b"x").unwrap();
    assert!(claim_blocking(&blocked, &run, &w.asker, w.at).unwrap_err().contains("not started"));
}
