//! The serving device's access facts, kept the way the product keeps them: a signed object store
//! the owner's phrase signs into, read by the product's `Gate`. The bench asks the gate; it holds no
//! rule of its own. Each control command is one signed object:
//!
//!   client add      ClientEnrol            client del     Remove
//!   grant ... route Grant(Route)           grant ... port Publish (by this device) + Grant(Connect)
//!   revoke ...      Revoke (of the grant it made)
//!
//! `lie` is the one thing here that is not a fact of the store: a range advertised with no grant, to
//! prove the gate does not trust the advertisement. It is added after the engine's answer.

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Context, Result};
use filament_peerloop::access_store::LocalState;
use filament_peerloop::l3::connect_ip::{capsule, view};
use filament_peerloop::l3::gate::{Gate, HostAccess};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use tunlion_access::Prefix;
use tunlion_objects::{
    owner_fingerprint, CredKind, Credential, Grant, GrantVerb, Grantee, Object, PublicKey, Signed, Store, Target,
};
use tunlion_owner_proof::phrase::RecoveryPhrase;
use tunlion_owner_proof::OwnerVerifier;

use crate::echo::Key;

struct Facts {
    phrase: RecoveryPhrase,
    store: Store,
    /// The grant each `grant` command made, by client and what it granted, so `revoke` can name it.
    made: HashMap<(Key, String), [u8; 32]>,
    lies: HashMap<Key, BTreeSet<Prefix>>,
}

pub struct Fixture {
    pub gate: Arc<Gate>,
    pub own: IpAddr,
    device: Ed25519KeyPair,
    key: Key,
    facts: Mutex<Facts>,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(1, |d| d.as_secs())
}

impl Fixture {
    /// A mesh owned by a fresh phrase, with this device enrolled in it.
    pub fn new() -> Result<Fixture> {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).map_err(|_| anyhow!("device key"))?;
        let device = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_| anyhow!("device key"))?;
        let key: Key = device.public_key().as_ref().try_into().map_err(|_| anyhow!("key length"))?;
        let own = IpAddr::V6(filament_overlay::addr_from_pubkey(&key));
        let phrase = RecoveryPhrase::generate().map_err(|_| anyhow!("recovery phrase"))?;
        let root = owner_fingerprint(&phrase.signing_key().public_key());
        let f = Fixture {
            gate: Arc::new(Gate::new(vec![own])),
            own,
            device,
            key,
            facts: Mutex::new(Facts { phrase, store: Store::new(root), made: HashMap::new(), lies: HashMap::new() }),
        };
        {
            let mut facts = f.facts.lock().unwrap();
            let cred = Credential { kind: CredKind::Phrase, key: facts.phrase.signing_key().public_key(), label: "bench".into(), held_on: None };
            owner(&mut facts, Object::Genesis { cred })?;
            owner(&mut facts, Object::Mesh { window: 3600, until: None })?;
            owner(&mut facts, Object::Enrol { device: key, until: None, name: Some("server".into()) })?;
        }
        f.refresh()?;
        Ok(f)
    }

    /// Hand the gate the store as it is now. Every change ends here.
    fn refresh(&self) -> Result<()> {
        let facts = self.facts.lock().unwrap();
        let t = now();
        let host = HostAccess {
            self_key: Some(self.key),
            store: Some(Arc::new(facts.store.clone())),
            local: LocalState { last_heard: t, ..Default::default() },
            now_utc: t,
        };
        self.gate.refresh(host, (vec![self.own], Vec::new()), &[self.own]);
        Ok(())
    }

    pub fn client_add(&self, key: Key) -> Result<()> {
        let name: String = key[..4].iter().map(|b| format!("{b:02x}")).collect();
        owner(&mut self.facts.lock().unwrap(), Object::ClientEnrol { key, until: None, name })?;
        self.refresh()
    }

    pub fn client_del(&self, key: Key) -> Result<()> {
        owner(&mut self.facts.lock().unwrap(), Object::Remove { device: key })?;
        self.refresh()
    }

    /// `route <cidr>`, `port <n>` or `lie <cidr>`; `grant` is false for a revoke.
    pub fn change(&self, key: Key, what: &str, val: &str, grant: bool) -> Result<()> {
        if self.gate.client_reach(&key).is_none() {
            return Err(anyhow!("not enrolled"));
        }
        let mut facts = self.facts.lock().unwrap();
        let id = (key, format!("{what} {val}"));
        match (what, grant) {
            ("lie", _) => {
                let p: Prefix = val.parse().map_err(|_| anyhow!("cidr"))?;
                let set = facts.lies.entry(key).or_default();
                if grant {
                    set.insert(p);
                } else {
                    set.remove(&p);
                }
                return Ok(());
            }
            (_, false) => {
                let hash = facts.made.remove(&id).context("no such grant")?;
                owner(&mut facts, Object::Revoke { grant: hash })?;
            }
            ("route", true) => {
                let p: Prefix = val.parse().map_err(|_| anyhow!("cidr"))?;
                let prefix = tunlion_objects::Prefix::new(p.addr, p.len).context("a network address")?;
                let h = owner(&mut facts, grant_of(key, GrantVerb::Route(prefix), Target::Device(self.key)))?;
                facts.made.insert(id, h);
            }
            ("port", true) => {
                let port: u16 = val.parse()?;
                let service = format!("port-{port}");
                // A port is reached as a service this device published.
                let signed = Signed::sign(Object::Publish { service: service.clone(), port }, PublicKey::ed25519(self.key), |m| {
                    self.device.sign(m).as_ref().to_vec()
                });
                facts.store.insert(&signed.encode(), &OwnerVerifier::tunlion()).map_err(|e| anyhow!("publish: {e:?}"))?;
                let h = owner(&mut facts, grant_of(key, GrantVerb::Connect, Target::Service(self.key, service)))?;
                facts.made.insert(id, h);
            }
            _ => return Err(anyhow!("route or port")),
        }
        drop(facts);
        self.refresh()
    }

    /// What ROUTE_ADVERTISEMENT carries for `key`: the engine's answer, then the bench's lies. None
    /// when the key is not an enrolled client of this mesh.
    pub fn advert(&self, key: &Key) -> Option<Vec<u8>> {
        let mut prefixes = self.gate.client_reach(key)?;
        if let Some(lies) = self.facts.lock().unwrap().lies.get(key) {
            prefixes.extend(lies.iter().copied());
        }
        Some(capsule::route_advertisement(&view::ranges(self.own, &prefixes)))
    }
}

fn grant_of(client: Key, verb: GrantVerb, target: Target) -> Object {
    Object::Grant(Grant { from: Grantee::Device(client), verb, target, until: None, intro: None, accounts: None })
}

/// Sign `obj` with the owner's phrase and put it in the store; its hash.
fn owner(facts: &mut Facts, obj: Object) -> Result<[u8; 32]> {
    let sk = facts.phrase.signing_key();
    let signed = Signed::sign(obj, sk.public_key(), |m| sk.sign(m).to_vec());
    facts.store.insert(&signed.encode(), &OwnerVerifier::tunlion()).map_err(|e| anyhow!("the store refused it: {e:?}"))?;
    Ok(signed.hash())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunlion_access::packet::build;

    const K: Key = [7; 32];

    fn assigned() -> IpAddr {
        IpAddr::V6(filament_overlay::addr_from_pubkey(&K))
    }

    fn up(f: &Fixture) {
        f.gate.peer_up("c", "c", vec![assigned()], Some(K));
    }

    /// The bench's decisions are the gate's: an enrolled client with no grant reaches this device and
    /// nothing else, a route grant opens its prefix, a port grant its port, a revoke closes it again.
    #[test]
    fn the_gate_decides_what_an_enrolled_client_reaches() {
        let f = Fixture::new().unwrap();
        assert!(f.advert(&K).is_none(), "an unenrolled key has no session");
        f.client_add(K).unwrap();
        up(&f);
        let ping = |dst: &str| f.gate.inbound("c", &build::echo(assigned(), dst.parse().unwrap(), 1, true));
        let syn = |port: u16| f.gate.inbound("c", &build::tcp(assigned(), 4000, f.own, port));
        assert!(ping(&f.own.to_string()), "this device answers a ping with no grant");
        assert!(!ping("2001:db8:9::5"), "a route needs its grant");
        assert!(!syn(22), "a port needs its grant");
        f.change(K, "route", "2001:db8:9::/64", true).unwrap();
        f.change(K, "port", "22", true).unwrap();
        assert!(ping("2001:db8:9::5") && syn(22));
        assert!(!ping("2001:db8:a::5") && !syn(23), "nothing else opened");
        f.change(K, "route", "2001:db8:9::/64", false).unwrap();
        f.change(K, "port", "22", false).unwrap();
        assert!(!ping("2001:db8:9::5") && !syn(22), "a revoke closes it");
        f.client_del(K).unwrap();
        assert!(f.advert(&K).is_none(), "a removed client has no advertisement");
        // The session follows the change, ends and takes the link away; the gate then knows no such
        // peer. Until it does, an attached peer's ping to this device's own address passes the filter
        // with no grant (measured here, reported in docs/design/masque-connect-ip.md 17.3).
        f.gate.peer_gone("c");
        assert!(!ping(&f.own.to_string()), "and reaches nothing");
    }

    /// A lie is advertised but never opens the gate: the filter does not trust the advertisement.
    #[test]
    fn an_advertised_range_with_no_grant_is_still_refused() {
        let f = Fixture::new().unwrap();
        f.client_add(K).unwrap();
        up(&f);
        let before = f.advert(&K).unwrap();
        f.change(K, "lie", "2001:db8:7::/64", true).unwrap();
        assert_ne!(f.advert(&K).unwrap(), before, "the lie is advertised");
        assert!(!f.gate.inbound("c", &build::echo(assigned(), "2001:db8:7::5".parse().unwrap(), 1, true)));
    }

    /// Per-packet cost of the product's gate on the datagram path. Run with
    /// `cargo test --release per_packet_cost -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn per_packet_cost() {
        const N: u32 = 2_000_000;
        let f = Fixture::new().unwrap();
        f.client_add(K).unwrap();
        f.change(K, "port", "9", true).unwrap();
        up(&f);
        let mut p = build::udp(assigned(), 40000, f.own, 9, &[0u8; 952]);
        p.truncate(1000);
        let t = std::time::Instant::now();
        let pass = (0..N).filter(|_| f.gate.inbound("c", std::hint::black_box(&p))).count();
        println!("pass={pass} Gate::inbound {:.0} ns/pkt", t.elapsed().as_nanos() as f64 / f64::from(N));
    }
}
