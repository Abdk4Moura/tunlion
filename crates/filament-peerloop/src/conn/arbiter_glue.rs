//! The daemon's side of `link_arbiter`: which of the links to a device stays.
//!
//! A link joins its device's arbiter once it serves requests for a proven
//! key (`arbiter_link_ready`), leaves it when it goes (`arbiter_link_gone`,
//! from the one unlink), and the two ends' `link-keep` / `link-keep-ack`
//! frames cross on the links themselves (`arbiter_frame`). The arbiter's
//! sends go out at once; its closes are handed back to the caller, which
//! closes them the way a duplicate leaves (its fleet state with it).
//! Placement asks `arbiter_primary` and puts work on the link both ends keep.

use super::*;
use crate::link_arbiter::{Action, Arbiter, Binding, Frame, Held};

/// The control frame the keeper sends on the kept link.
pub const LINK_KEEP: &str = "link-keep";
/// The follower's answer: it holds and uses that link.
pub const LINK_KEEP_ACK: &str = "link-keep-ack";

impl Conn {
    /// The key a link joins its arbiter under: exactly the key placement
    /// reaches the device by (`LinkObs::device_key`, a key proved on a link to
    /// the device's daemon). The arbiter weighs the links work can be placed
    /// on and no others: a second notion of "the links to this device" (a
    /// fleet admission placement does not count) made the arbiter keep a link
    /// placement never chose, and work went on a duplicate the keeper closed.
    pub(crate) fn arbiter_key(l: &Link) -> Option<[u8; 32]> {
        l.peer_daemon.then(|| crate::access_gate::peer_device_key(l)).flatten()
    }

    /// The link as the arbiter weighs it: its channel binding, the path rank
    /// placement uses, and whether the link verdict is Up (the one liveness
    /// source; never the transport's own alive bit).
    fn arbiter_held(&self, pid: &str) -> Option<Held> {
        let l = self.links.get(pid)?;
        let binding = l.transport.as_ref()?.channel_binding()?;
        let up = self.link_liveness(pid).answering();
        let route = l.direct.then(|| crate::route_kind::RouteKind::parse(&l.direct_route)).flatten();
        // path_rank prefers the higher rank; the arbiter orders lower first.
        let rank = u8::MAX - crate::link_manager::path_rank_of(l.direct, route);
        Some(Held { binding, rank, up })
    }

    fn arbiter_entry(&self, pid: &str) -> Option<([u8; 32], Held)> {
        Some((Self::arbiter_key(self.links.get(pid)?)?, self.arbiter_held(pid)?))
    }

    /// The link under `key` whose binding is `b`.
    fn pid_of_binding(&self, key: &[u8; 32], b: &Binding) -> Option<String> {
        self.links
            .iter()
            .find(|(p, l)| Self::arbiter_key(l).as_ref() == Some(key) && self.arbiter_held(p).is_some_and(|h| &h.binding == b))
            .map(|(p, _)| p.clone())
    }

    /// Carry out the arbiter's actions for `key`: sends go out now, closes are
    /// returned as pids for the caller to close.
    fn arbiter_act(&mut self, key: [u8; 32], actions: Vec<Action>) -> Vec<String> {
        let mut closes = Vec::new();
        for a in actions {
            match a {
                Action::Send { on, frame } => {
                    let Some(pid) = self.pid_of_binding(&key, &on) else { continue };
                    let Some(t) = self.transport_of(&pid) else { continue };
                    let msg = frame_json(&frame);
                    self.log.debug(&format!("link arbiter: {} on {pid}", msg["type"].as_str().unwrap_or("?")));
                    tokio::spawn(async move {
                        let _ = t.send_control(&msg).await;
                    });
                }
                Action::Close { binding } => {
                    if let Some(pid) = self.pid_of_binding(&key, &binding) {
                        closes.push(pid);
                    }
                }
                Action::Primary { binding } => {
                    if let Some(pid) = self.pid_of_binding(&key, &binding) {
                        self.log.debug(&format!("link arbiter: work for this device rides {pid}"));
                    }
                }
            }
        }
        closes.extend(std::mem::take(&mut self.arbiter_closes));
        closes.sort();
        closes.dedup();
        closes
    }

    #[cfg(feature = "sim")]
    fn record_arbiter(&self, key: [u8; 32]) {
        let (keeper, primary, held) = match self.arbiters.get(&key) {
            Some(a) => (a.keeper(), a.primary().cloned(), a.held().cloned().collect()),
            None => (false, None, Vec::new()),
        };
        crate::sim::link_trace::record(crate::sim::LinkEvent::Arbiter {
            at_ms: filament_transport::clock::now_ms(),
            uid: self.my_uid.clone(),
            key,
            keeper,
            primary,
            held,
        });
    }

    /// `pid` now serves requests for a proven key: it joins that device's
    /// arbiter. Returns the links the arbiter closes.
    pub fn arbiter_link_ready(&mut self, pid: &str, ours: &[u8; 32]) -> Vec<String> {
        let Some((key, held)) = self.arbiter_entry(pid) else {
            return Vec::new();
        };
        let keeper = crate::link_arbiter::is_keeper(ours, &key);
        let actions = self.arbiters.entry(key).or_insert_with(|| Arbiter::new(keeper)).on_ready(held);
        let closes = self.arbiter_act(key, actions);
        #[cfg(feature = "sim")]
        self.record_arbiter(key);
        closes
    }

    /// A link's verdict changed: refresh its registered device using the
    /// link's current binding and verdict. Returns links to close.
    pub fn arbiter_refresh(&mut self, pid: &str) -> Vec<String> {
        let Some((key, held)) = self.arbiter_entry(pid) else {
            return Vec::new();
        };
        let Some(arb) = self.arbiters.get_mut(&key) else {
            return Vec::new();
        };
        let actions = arb.on_ready(held);
        let closes = self.arbiter_act(key, actions);
        #[cfg(feature = "sim")]
        self.record_arbiter(key);
        closes
    }

    /// A `link-keep` or `link-keep-ack` arrived on `pid`. Returns the links the
    /// arbiter closes.
    pub fn arbiter_frame(&mut self, pid: &str, v: &Value, ours: &[u8; 32]) -> Vec<String> {
        let Some(frame) = frame_from_json(v) else { return Vec::new() };
        let Some((key, held)) = self.arbiter_entry(pid) else {
            return Vec::new();
        };
        let keeper = crate::link_arbiter::is_keeper(ours, &key);
        let arb = self.arbiters.entry(key).or_insert_with(|| Arbiter::new(keeper));
        let mut actions = arb.on_ready(held.clone());
        actions.extend(arb.on_frame(&held.binding, frame));
        let closes = self.arbiter_act(key, actions);
        #[cfg(feature = "sim")]
        self.record_arbiter(key);
        closes
    }

    /// The one unlink: a link that leaves leaves its arbiter. An arbiter with
    /// no held or closing link is retired, so a device's later unbound link is
    /// not blocked by an empty history. Sends go out now; a close it leads to
    /// is held for the next caller that closes.
    pub(super) fn arbiter_link_gone(&mut self, pid: &str) {
        let Some((key, held)) = self.arbiter_entry(pid) else {
            return;
        };
        let Some(arb) = self.arbiters.get_mut(&key) else { return };
        let actions = arb.on_gone(&held.binding);
        if arb.is_empty() {
            self.arbiters.remove(&key);
        }
        let closes = self.arbiter_act(key, actions);
        self.arbiter_closes.extend(closes);
        #[cfg(feature = "sim")]
        self.record_arbiter(key);
    }

    /// The peer closed `pid` on purpose and said so (a `link-close`: a path
    /// refusal or a duplicate the keeper closed), on that link itself
    /// (`source`). The link leaves at once, so placement never picks it again;
    /// a close carried by another path of the same pid leaves the link be.
    pub fn on_link_close(&mut self, pid: &str, source: Option<net::SourceId>) {
        if self.links.get(pid).is_some_and(|l| source.map_or(true, |s| s == l.source)) {
            self.log.debug(&format!("link-close from {pid}: no work goes on it from now"));
            let _ = self.retire_link(pid, DropReason::Refused);
        }
    }

    /// Close `pid`, a link its device's arbiter does not keep: the peer is
    /// told which link stays (`link-revoked`, path refusal `duplicate`) and
    /// acks before the transport closes, so it stops placing work on `pid`
    /// at once instead of finding it dead.
    pub fn close_duplicate(&mut self, pid: &str) -> bool {
        let kept = self
            .arbiter_entry(pid)
            .and_then(|(k, _)| self.arbiters.get(&k))
            .and_then(|a| a.primary().cloned());
        let mut frame = PathRefusal::Duplicate.frame("");
        if let Some(b) = kept {
            frame["kept"] = Value::String(hex::encode(b));
        }
        self.drop_link_after_refusal(pid, frame)
    }

    /// The link work for the device `key` goes on, when its arbiter has one.
    pub fn arbiter_primary(&self, key: &[u8; 32]) -> Option<String> {
        let b = self.arbiters.get(key)?.primary()?.clone();
        self.pid_of_binding(key, &b)
    }
}

fn frame_json(f: &Frame) -> Value {
    match f {
        Frame::Keep { binding, epoch } => json!({ "type": LINK_KEEP, "binding": hex::encode(binding), "epoch": epoch }),
        Frame::KeepAck { binding, epoch } => json!({ "type": LINK_KEEP_ACK, "binding": hex::encode(binding), "epoch": epoch }),
    }
}

fn frame_from_json(v: &Value) -> Option<Frame> {
    let binding = hex::decode(v["binding"].as_str()?).ok()?;
    let epoch = v["epoch"].as_u64()?;
    match v["type"].as_str()? {
        LINK_KEEP => Some(Frame::Keep { binding, epoch }),
        LINK_KEEP_ACK => Some(Frame::KeepAck { binding, epoch }),
        _ => None,
    }
}
