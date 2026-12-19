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
    primary: Option<Binding>,
    epoch: u64,
    /// Keeper: the keep it announced; follower: the keep it was told.
    announced: Option<(Binding, u64)>,
    /// Keeper: the announce the follower acked.
    acked: Option<(Binding, u64)>,
    /// Keeper: when the unacked keep last went out (ms), for the re-announce.
    sent_at: Option<u64>,
}

/// How long the keeper waits for an ack before it sends the keep again.
pub const REANNOUNCE_MS: u64 = 2_000;

impl Arbiter {
    pub fn new(keeper: bool) -> Arbiter {
        Arbiter { keeper, held: Vec::new(), primary: None, epoch: 0, announced: None, acked: None, sent_at: None }
    }

    /// The link work goes on now.
    pub fn primary(&self) -> Option<&Binding> {
        self.primary.as_ref()
    }

    /// The links held now, by binding.
    pub fn held(&self) -> impl Iterator<Item = &Binding> {
        self.held.iter().map(|h| &h.binding)
    }

    /// A link to the device is ready (or its rank or verdict changed).
    pub fn on_ready(&mut self, h: Held) -> Vec<Action> {
        match self.held.iter_mut().find(|x| x.binding == h.binding) {
            Some(x) => *x = h,
            None => self.held.push(h),
        }
        self.settle()
    }

    /// A link is gone (its verdict is Down, or it closed): it leaves the set.
    pub fn on_gone(&mut self, binding: &Binding) -> Vec<Action> {
        self.held.retain(|h| &h.binding != binding);
        if self.primary.as_ref() == Some(binding) {
            self.primary = None;
        }
        if self.announced.as_ref().is_some_and(|(b, _)| b == binding) && !self.keeper {
            self.announced = None;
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
                self.announced = Some((binding.clone(), epoch));
                let mut out = self.settle();
                // Every keep held here is acked (a re-announce means the last
                // ack was lost), once.
                let ack = Action::Send { on: binding.clone(), frame: Frame::KeepAck { binding: binding.clone(), epoch } };
                if self.held.iter().any(|h| h.binding == binding) && !out.contains(&ack) {
                    out.push(ack);
                }
                out
            }
            (true, Frame::KeepAck { binding, epoch }) => {
                if self.announced.as_ref() == Some(&(binding.clone(), epoch)) {
                    self.acked = Some((binding, epoch));
                }
                self.settle()
            }
            _ => Vec::new(),
        }
    }

    /// The keeper's re-announce of an unacked keep (a lost frame), at most
    /// once per [`REANNOUNCE_MS`] (`now_ms` is the caller's clock): the first
    /// call after an announce only starts the wait.
    pub fn reannounce(&mut self, now_ms: u64) -> Vec<Action> {
        match (&self.announced, &self.acked) {
            (Some(a), acked) if self.keeper && acked.as_ref() != Some(a) => {
                match self.sent_at {
                    Some(at) if now_ms.saturating_sub(at) < REANNOUNCE_MS => Vec::new(),
                    None => {
                        self.sent_at = Some(now_ms);
                        Vec::new()
                    }
                    Some(_) => {
                        self.sent_at = Some(now_ms);
                        vec![Action::Send { on: a.0.clone(), frame: Frame::Keep { binding: a.0.clone(), epoch: a.1 } }]
                    }
                }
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
            let Some(k) = keep(&self.held).map(|h| h.binding.clone()) else {
                self.primary = None;
                return out;
            };
            if self.announced.as_ref().map(|(b, _)| b) != Some(&k) {
                self.epoch += 1;
                self.announced = Some((k.clone(), self.epoch));
                self.acked = None;
                self.sent_at = None;
                out.push(Action::Send { on: k.clone(), frame: Frame::Keep { binding: k.clone(), epoch: self.epoch } });
            }
            self.set_primary(k.clone(), &mut out);
            // Only once the follower holds and uses the kept link.
            if self.acked.as_ref().is_some_and(|(b, _)| b == &k) {
                let rest: Vec<Binding> = self.held.iter().filter(|h| h.binding != k).map(|h| h.binding.clone()).collect();
                for b in rest {
                    self.held.retain(|h| h.binding != b);
                    out.push(Action::Close { binding: b });
                }
            }
        } else {
            // The keeper's choice, once this end holds that link; until then
            // (or after it went) this end's own best guess. Never a close.
            let told = self.announced.clone().filter(|(b, _)| self.held.iter().any(|h| &h.binding == b));
            match told {
                Some((b, e)) => {
                    let first = self.primary.as_ref() != Some(&b);
                    self.set_primary(b.clone(), &mut out);
                    if first {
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
