//! The WireGuard key exchange for the kernel L3 path: who offers, when an
//! offer or an answer is installed, and when to offer again.
//!
//! Proven in `proofs/wg_psk_model.py` (P1-P4, with mutants). The rules:
//!
//! - One initiator per pair: the end whose overlay address is lower. Both ends
//!   decide from the same two addresses ([`initiator`]).
//! - The initiator offers on its current direct QUIC connection, naming it by
//!   its link id, while it has not installed that connection's key or an
//!   offer is unanswered (re-offered every reconcile tick).
//! - The responder installs only an offer that names ITS current connection
//!   and is newer than the last one it installed, then answers on it.
//! - The initiator installs the key of the offer an answer names (the
//!   connection the offer was made on, kept here), only if newer.
//!
//! Functional core: no I/O. `C` is the connection handle the key is exported
//! from (a `quinn::Connection` in the daemon).

use std::collections::HashMap;
use std::net::IpAddr;

/// Offers kept per peer while unanswered. Older ones are dropped: their
/// answers can no longer be installed, which P4 allows (a newer one is out).
const MAX_OFFERS: usize = 8;

/// Does this end initiate the exchange with `peer`? Exactly one of the two
/// ends answers yes for the same pair of addresses.
pub fn initiator(ours: IpAddr, peer: IpAddr) -> bool {
    ours < peer
}

pub type LinkId = [u8; 16];

struct Offer<C> {
    seq: u64,
    id: LinkId,
    conn: C,
}

#[derive(Default)]
struct Outbound<C> {
    installed: Option<(u64, LinkId)>,
    offers: Vec<Offer<C>>,
}

/// Per-peer exchange state, both roles.
pub struct Exchange<C> {
    next_seq: u64,
    /// Initiator role, by the peer's overlay address.
    out: HashMap<IpAddr, Outbound<C>>,
    /// Responder role: the newest seq installed, by the peer's overlay address
    /// and WireGuard key (a restarted peer has a new key and starts over).
    inbound: HashMap<(IpAddr, String), u64>,
}

impl<C> Default for Exchange<C> {
    fn default() -> Self {
        Self { next_seq: 1, out: HashMap::new(), inbound: HashMap::new() }
    }
}

impl<C: Clone> Exchange<C> {
    /// Initiator: should a tick offer to `peer` on the connection `current`?
    /// `configured` is whether the WireGuard peer is still set up locally: a
    /// peer that was removed (it never handshook, or it was withdrawn) needs a
    /// fresh exchange.
    pub fn wants_offer(&self, peer: IpAddr, current: LinkId, configured: bool) -> bool {
        match self.out.get(&peer) {
            None => true,
            Some(o) => {
                !configured
                    || o.installed.map(|(_, id)| id) != Some(current)
                    || !o.offers.is_empty()
            }
        }
    }

    /// Initiator: record an offer on `conn` and return its seq.
    pub fn offer(&mut self, peer: IpAddr, id: LinkId, conn: C) -> u64 {
        let seq = self.next_seq;
        self.next_seq += 1;
        let o = self.out.entry(peer).or_insert_with(|| Outbound { installed: None, offers: Vec::new() });
        o.offers.push(Offer { seq, id, conn });
        if o.offers.len() > MAX_OFFERS {
            o.offers.remove(0);
        }
        seq
    }

    /// Initiator: the connection to export the answered key from, if this
    /// answer names an offer of ours and is newer than what is installed.
    /// Nothing changes until [`Exchange::answered`] commits it.
    pub fn answer(&self, peer: IpAddr, seq: u64, id: LinkId) -> Option<C> {
        let o = self.out.get(&peer)?;
        if o.installed.is_some_and(|(s, _)| seq <= s) {
            return None;
        }
        o.offers.iter().find(|f| f.seq == seq && f.id == id).map(|f| f.conn.clone())
    }

    /// Initiator: the answered key is installed. Offers up to it are done.
    pub fn answered(&mut self, peer: IpAddr, seq: u64, id: LinkId) {
        if let Some(o) = self.out.get_mut(&peer) {
            o.installed = Some((seq, id));
            o.offers.retain(|f| f.seq > seq);
        }
    }

    /// Responder: is this offer newer than the last one installed?
    pub fn offer_is_newer(&self, peer: IpAddr, peer_key: &str, seq: u64) -> bool {
        self.inbound.get(&(peer, peer_key.to_string())).is_none_or(|&s| seq > s)
    }

    /// Responder: the offered key is installed.
    pub fn offer_installed(&mut self, peer: IpAddr, peer_key: &str, seq: u64) {
        self.inbound.insert((peer, peer_key.to_string()), seq);
    }

    /// Forget a peer (its WireGuard peer was withdrawn).
    pub fn forget(&mut self, peer: IpAddr) {
        self.out.remove(&peer);
        self.inbound.retain(|(p, _), _| *p != peer);
    }
}

/// An offer (`wg-key`) or an answer (`wg-key-ack`): our WireGuard key and
/// port, the offer's seq, and the link id of the connection it was made on.
pub fn message(kind: &str, pubkey: &str, port: u16, seq: u64, link: &LinkId) -> serde_json::Value {
    serde_json::json!({
        "type": kind,
        "pubkey": pubkey,
        "port": port,
        "seq": seq,
        "link": hex::encode(link),
    })
}

/// A parsed offer or answer.
#[derive(Debug, PartialEq)]
pub struct Message {
    /// The sender's WireGuard key, as `wg` prints it.
    pub pubkey: String,
    /// The same key, raw.
    pub key: [u8; 32],
    pub port: u16,
    pub seq: u64,
    pub link: LinkId,
}

impl Message {
    /// `None` for anything malformed: a missing field, a key that is not 32
    /// bytes of base64, a zero port or seq, a link id that is not 16 bytes.
    pub fn parse(v: &serde_json::Value) -> Option<Self> {
        use base64::Engine as _;
        let pubkey = v["pubkey"].as_str()?.to_string();
        let key: [u8; 32] = base64::engine::general_purpose::STANDARD.decode(&pubkey).ok()?.try_into().ok()?;
        let port = u16::try_from(v["port"].as_u64()?).ok().filter(|&p| p != 0)?;
        let seq = v["seq"].as_u64().filter(|&s| s != 0)?;
        let link: LinkId = hex::decode(v["link"].as_str()?).ok()?.try_into().ok()?;
        Some(Self { pubkey, key, port, seq, link })
    }
}

/// The raw bytes of a WireGuard key as `wg` prints it (base64).
pub fn key_bytes(b64: &str) -> Option<[u8; 32]> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.decode(b64).ok()?.try_into().ok()
}

/// The one gate in front of the WireGuard exchange: the link's direct QUIC
/// connection and the UDP address it is pinned to. A link without a QUIC
/// connection (a WebRTC DataChannel, direct or relayed) has no exporter to
/// take a preshared key from, and no single UDP endpoint to name, so it never
/// offers, answers or configures a WireGuard peer.
pub fn wg_link(
    t: &dyn filament_transport::net::Transport,
) -> Option<(quinn::Connection, std::net::SocketAddr)> {
    let conn = t.quic_connection()?;
    let a = conn.remote_address();
    Some((conn, std::net::SocketAddr::new(a.ip().to_canonical(), a.port())))
}

#[cfg(test)]
#[path = "wg_exchange_tests.rs"]
mod tests;
