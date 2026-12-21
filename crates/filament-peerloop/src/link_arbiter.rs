//! Which of the links to one device stays: ONE decision, by one end.
//!
//! Two daemons can hold several links to each other at once (they dialed
//! each other, a LAN link and a direct one, a new generation beside the old).
//! Each rule that used to pick the link to drop ran on its own end, over
//! inputs only that end had (the pid it named a link, who dialed, the order it
//! proved keys in, the links it had admitted at that moment), so the two ends
//! could keep different links and lose the one they had in common.
//!
//! Here the choice is [`keep`]: Up first, then the best path class, then the
//! lowest channel binding, inputs both ends share (the verdict only ever
//! removes a link). And one end makes it, the KEEPER (the lower device key):
//! it announces the kept link with a `link-keep` on that link, the other end
//! (the follower) switches to it and acks, and only after the ack does the
//! keeper close the rest. The follower never closes a link on its own. So the
//! set each end holds at a given moment does not matter: there is one choice,
//! and nothing is closed before both ends hold it.
//!
//! Edge-triggered: a keep goes out when the decision changes (a link joins or
//! leaves, or the kept link changes) and at no other time; it rides the kept
//! link's reliable control stream, so it is lost only with that link, which
//! is itself a change. Nothing here reads a clock.
//!
//! Sans-io: the glue feeds links, verdicts and frames in and carries the
//! actions out. Links are named by their channel binding, never a pid.

/// A link's channel binding: the value both ends of one connection derive
/// alike (`Transport::channel_binding`), and the link's name here.
pub type Binding = Vec<u8>;

/// A link to the device, as the arbiter weighs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Held {
    pub binding: Binding,
    /// The path class, lower is better (the race's own order).
    pub rank: u8,
    /// The link verdict is Up.
    pub up: bool,
}

/// The link that stays of `set`: Up first, then the best path class, then
/// the lowest binding. Pure.
pub fn keep(set: &[Held]) -> Option<&Held> {
    set.iter().min_by(|a, b| (!a.up, a.rank, &a.binding).cmp(&(!b.up, b.rank, &b.binding)))
}

/// Which end keeps: the lower device key, a fact both ends hold once either
/// link has proved its key. Pure.
pub fn is_keeper(ours: &[u8; 32], theirs: &[u8; 32]) -> bool {
    ours < theirs
}

/// The links a device's new daemon incarnation replaces. A device runs one
/// daemon, so when a daemon link proves device key `key` on sid `proven`, any
/// other daemon link holding that key belongs to an earlier incarnation of it
/// (a restart, a new signaling socket): it cannot carry bytes again, yet its
/// transport reads as alive until its heartbeat times out, and the device
/// shows as down for that long. A command process is not a daemon and is left
/// alone. Pure over `(sid, device key, is daemon)`.
pub fn superseded_daemon_links(
    links: &[(String, Option<[u8; 32]>, bool)],
    proven: &str,
    key: &[u8; 32],
) -> Vec<String> {
    let proven_is_daemon = links.iter().any(|(sid, _, daemon)| sid == proven && *daemon);
    if !proven_is_daemon {
        return Vec::new();
    }
    let mut out: Vec<String> = links
        .iter()
        .filter(|(sid, k, daemon)| sid != proven && *daemon && k.as_ref() == Some(key))
        .map(|(sid, _, _)| sid.clone())
        .collect();
    out.sort();
    out
}

/// [`superseded_daemon_links`] with each link's route: (sid, key, daemon,
/// lan). A proof never retires a LAN link of that key, whatever route proved
/// it. Each end proves its links in its own order, so "the earlier one" names
/// a different connection on each end: two daemons that discovered each other
/// dial at once and hold two local links, and a direct link may prove the key
/// a moment after the LAN one. Retiring by that order left the two ends with
/// no link in common, and both died. Which LAN link stays is the LAN duplicate
/// rule's alone (`lan_glue::lan_duplicates_for`, the link the lower key
/// dialed), the one answer both ends compute; a LAN link otherwise ends only
/// with its own liveness. Pure.
pub fn superseded_daemon_links_lan(
    links: &[(String, Option<[u8; 32]>, bool, bool)],
    proven: &str,
    key: &[u8; 32],
) -> Vec<String> {
    let plain: Vec<(String, Option<[u8; 32]>, bool)> = links.iter().map(|(s, k, d, _)| (s.clone(), *k, *d)).collect();
    superseded_daemon_links(&plain, proven, key)
        .into_iter()
        .filter(|old| !links.iter().any(|(sid, _, _, lan)| sid == old && *lan))
        .collect()
}

#[cfg(test)]
mod superseded_daemon_links_tests {
    use super::{superseded_daemon_links, superseded_daemon_links_lan};

    #[test]
    fn a_daemon_proving_a_key_replaces_the_earlier_daemon_links_of_that_key_only() {
        let k = [7u8; 32];
        let other = [8u8; 32];
        let links = vec![
            ("new".to_string(), Some(k), true),
            ("old-daemon".to_string(), Some(k), true),
            ("old-command".to_string(), Some(k), false),
            ("another-device".to_string(), Some(other), true),
            ("unproven".to_string(), None, true),
        ];
        assert_eq!(superseded_daemon_links(&links, "new", &k), ["old-daemon"]);
        // A command process proving the key replaces nothing.
        let cmd = vec![("cmd".to_string(), Some(k), false), ("old".to_string(), Some(k), true)];
        assert!(superseded_daemon_links(&cmd, "cmd", &k).is_empty());
    }

    /// Two local-discovery links that the two daemons dialed at each other
    /// prove the same key in either order on either end. Which one stays is
    /// the LAN duplicate rule's (`lan_duplicates_for`: the one the lower key
    /// dialed, the same answer on both ends); retiring "the earlier one" here
    /// kept a different connection on each end, and both died (the pty-resume
    /// V1 setup after a stopped daemon re-linked).
    #[test]
    fn a_lan_link_never_supersedes_another_lan_link_of_the_same_key() {
        let k = [7u8; 32];
        let links = vec![
            ("lan-new".to_string(), Some(k), true, true),
            ("lan-old".to_string(), Some(k), true, true),
            ("wan-old".to_string(), Some(k), true, false),
        ];
        assert_eq!(superseded_daemon_links_lan(&links, "lan-new", &k), ["wan-old"]);
    }

    /// A link of any other route proving the key does not retire a LAN link
    /// either: the far end keeps that LAN link (its duplicate rule chose it),
    /// so retiring it here left the two ends holding no link in common. Seen
    /// in exec gate R: boxb retired its LAN link when a direct link proved
    /// boxa's key a moment later, boxa kept it, and the exec placed on it died.
    #[test]
    fn a_link_of_another_route_never_supersedes_a_lan_link() {
        let k = [7u8; 32];
        let links = vec![
            ("wan-new".to_string(), Some(k), true, false),
            ("lan-old".to_string(), Some(k), true, true),
            ("wan-old".to_string(), Some(k), true, false),
        ];
        assert_eq!(superseded_daemon_links_lan(&links, "wan-new", &k), ["wan-old"]);
    }
}

/// What the two ends say to each other about a device's links.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame {
    /// The keeper keeps the link this names (sent on that link).
    Keep { binding: Binding, epoch: u64 },
    /// The follower holds and uses it.
    KeepAck { binding: Binding, epoch: u64 },
}

/// What the glue does for the arbiter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Send `frame` on the link `on`.
    Send { on: Binding, frame: Frame },
    /// Close this link: the one way a link to the device is closed by choice.
    Close { binding: Binding },
    /// Place work on this link from now on.
    Primary { binding: Binding },
}

/// The arbiter for the links to one device.
#[derive(Clone, Debug)]
pub struct Arbiter {
    keeper: bool,
    held: Vec<Held>,
    /// Links this arbiter closed that have not left yet; never held again.
    closing: Vec<Binding>,
    primary: Option<Binding>,
    epoch: u64,
    /// Keeper: the keep it announced; follower: the keep it was told.
    announced: Option<(Binding, u64)>,
    /// Keeper: the announce the follower acked; follower: the keep it acked.
    acked: Option<(Binding, u64)>,
}

impl Arbiter {
    pub fn new(keeper: bool) -> Arbiter {
        Arbiter {
            keeper,
            held: Vec::new(),
            closing: Vec::new(),
            primary: None,
            epoch: 0,
            announced: None,
            acked: None,
        }
    }

    /// The link work goes on now.
    pub fn primary(&self) -> Option<&Binding> {
        self.primary.as_ref()
    }

    /// The links held now, by binding.
    pub fn held(&self) -> impl Iterator<Item = &Binding> {
        self.held.iter().map(|h| &h.binding)
    }

    /// No link is held and none it closed is still waiting to leave.
    pub fn is_empty(&self) -> bool {
        self.held.is_empty() && self.closing.is_empty()
    }

    /// A link to the device is ready (or its rank or verdict changed).
    pub fn on_ready(&mut self, h: Held) -> Vec<Action> {
        if self.closing.contains(&h.binding) {
            return Vec::new();
        }
        match self.held.iter_mut().find(|x| x.binding == h.binding) {
            Some(x) => *x = h,
            None => self.held.push(h),
        }
        self.settle()
    }

    /// A link is gone (its verdict is Down, or it closed): it leaves the set.
    pub fn on_gone(&mut self, binding: &Binding) -> Vec<Action> {
        self.held.retain(|h| &h.binding != binding);
        self.closing.retain(|b| b != binding);
        if self.primary.as_ref() == Some(binding) {
            self.primary = None;
        }
        if self.announced.as_ref().is_some_and(|(b, _)| b == binding) && !self.keeper {
            self.announced = None;
            self.acked = None;
        }
        self.settle()
    }

    /// The link held under `old` now has `h`: its transport was replaced
    /// under the same pid, so the old binding leaves and the new one takes
    /// its place in one settle, never an intermediate set. An acknowledgement
    /// or announcement naming the old binding does not carry over.
    pub fn rebind(&mut self, old: &Binding, h: Held) -> Vec<Action> {
        if self.closing.iter().any(|b| b == old) {
            self.closing.retain(|b| b != old);
            if !self.closing.contains(&h.binding) {
                self.closing.push(h.binding);
            }
            return Vec::new();
        }
        if old != &h.binding {
            self.held.retain(|x| &x.binding != old);
            if self.announced.as_ref().is_some_and(|(b, _)| b == old) {
                self.announced = None;
            }
            if self.acked.as_ref().is_some_and(|(b, _)| b == old) {
                self.acked = None;
            }
            if self.primary.as_ref() == Some(old) {
                self.primary = None;
            }
        }
        if !self.closing.contains(&h.binding) {
            match self.held.iter_mut().find(|x| x.binding == h.binding) {
                Some(x) => *x = h,
                None => self.held.push(h),
            }
        }
        self.settle()
    }

    /// A frame from the other end, on the link `on`.
    pub fn on_frame(&mut self, on: &Binding, f: Frame) -> Vec<Action> {
        match (self.keeper, f) {
            (false, Frame::Keep { binding, epoch }) => {
                if &binding != on || self.announced.as_ref().is_some_and(|(_, e)| *e > epoch) {
                    return Vec::new();
                }
                self.announced = Some((binding, epoch));
                self.settle()
            }
            (true, Frame::KeepAck { binding, epoch }) => {
                if &binding == on && self.announced.as_ref() == Some(&(binding.clone(), epoch)) {
                    self.acked = Some((binding, epoch));
                }
                self.settle()
            }
            _ => Vec::new(),
        }
    }

    fn set_primary(&mut self, b: Binding, out: &mut Vec<Action>) {
        if self.primary.as_ref() != Some(&b) {
            self.primary = Some(b.clone());
            out.push(Action::Primary { binding: b });
        }
    }

    fn settle(&mut self) -> Vec<Action> {
        let mut out = Vec::new();
        if self.keeper {
            let Some(k) = keep(&self.held).filter(|h| h.up).map(|h| h.binding.clone()) else {
                self.primary = None;
                return out;
            };
            if self.announced.as_ref().map(|(b, _)| b) != Some(&k) {
                self.epoch += 1;
                self.announced = Some((k.clone(), self.epoch));
                self.acked = None;
                out.push(Action::Send { on: k.clone(), frame: Frame::Keep { binding: k.clone(), epoch: self.epoch } });
            }
            self.set_primary(k.clone(), &mut out);
            // Only once the follower holds and uses the kept link.
            if self.acked.as_ref().is_some_and(|(b, _)| b == &k) {
                let rest: Vec<Binding> = self.held.iter().filter(|h| h.binding != k).map(|h| h.binding.clone()).collect();
                for b in rest {
                    self.held.retain(|h| h.binding != b);
                    self.closing.push(b.clone());
                    out.push(Action::Close { binding: b });
                }
            }
        } else {
            // The keeper's choice, once this end holds that link Up; until
            // then (or after it went) this end's own best guess. Never a close.
            let told = self
                .announced
                .clone()
                .filter(|(b, _)| self.held.iter().any(|h| &h.binding == b && h.up));
            match told {
                Some((b, e)) => {
                    self.set_primary(b.clone(), &mut out);
                    if self.acked.as_ref() != Some(&(b.clone(), e)) {
                        self.acked = Some((b.clone(), e));
                        out.push(Action::Send { on: b.clone(), frame: Frame::KeepAck { binding: b, epoch: e } });
                    }
                }
                None => match keep(&self.held).map(|h| h.binding.clone()) {
                    Some(b) => self.set_primary(b, &mut out),
                    None => self.primary = None,
                },
            }
        }
        out
    }
}

#[cfg(test)]
mod tests;
