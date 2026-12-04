//! Requests and answers (design section 10): which answers count, and which
//! requests a device that can answer still shows.
//!
//! A request is a proposed grant signed by its asker; an answer grants exactly
//! the scope it shows. This follows the request half of `Engine` in
//! `proofs/access_model.py` (`req_ok`, `replaced`, `answer_ok`,
//! `open_requests`).

use crate::engine::{Ask, Engine, Service};
use crate::objects::*;

/// Requests an hour per asker and target before the rest are not shown.
pub const RATE: usize = 5;

/// How long an unanswered request lives: 24 hours, 1 hour for shell.
pub fn ttl(verb: &GrantVerb, hour: Time) -> Time {
    match verb {
        GrantVerb::Use(Verb::Shell) => hour,
        _ => 24 * hour,
    }
}

/// The device a request is about.
pub fn request_device(target: &Target) -> Option<&Id> {
    match target {
        Target::Device(d) | Target::Service(d, _) => Some(d),
        _ => None,
    }
}

/// What a request asks the engine: a verb, or connect to the named service.
pub fn request_ask(verb: &GrantVerb, target: &Target) -> Option<Ask> {
    match (verb, target) {
        (GrantVerb::Use(v), Target::Device(_)) => Some(Ask::Use(*v)),
        (GrantVerb::Connect, Target::Service(_, svc)) => Some(Ask::Connect(Service::Named(svc.clone()))),
        _ => None,
    }
}

/// One held request, borrowed from the engine's objects.
#[derive(Clone, Copy, Debug)]
pub struct Req<'b> {
    pub id: &'b Id,
    pub from: &'b Id,
    pub verb: &'b GrantVerb,
    pub target: &'b Target,
    pub until: Time,
    pub at: Time,
    signer: &'b Signer,
}

impl Req<'_> {
    fn same_thing(&self, o: &Req) -> bool {
        self.from == o.from && self.verb == o.verb && self.target == o.target
    }

    fn key(&self) -> (Time, &Id) {
        (self.at, self.id)
    }
}

impl<'a> Engine<'a> {
    fn requests(&self) -> impl Iterator<Item = Req<'_>> + '_ {
        self.objs.iter().filter_map(|o| match o {
            Object::Request { id, from, verb, target, until, at, signer } => {
                Some(Req { id, from, verb, target, until: *until, at: *at, signer })
            }
            _ => None,
        })
    }

    fn request(&self, id: &str) -> Option<Req<'_>> {
        self.requests().find(|r| r.id == id)
    }

    /// Well formed: the asker signed it for itself, about a verb on a device
    /// or connect on a service, and is not cut.
    fn req_ok(&self, r: &Req) -> bool {
        request_ask(r.verb, r.target).is_some()
            && matches!(r.signer, Signer::Device(d) if d == r.from)
            && self.device_ok(r.from)
    }

    /// A later request for the same thing by the same asker was held by `when`.
    fn replaced(&self, r: &Req, when: Time) -> bool {
        self.requests()
            .any(|o| o.id != r.id && o.same_thing(r) && self.req_ok(&o) && o.at <= when && o.key() > r.key())
    }

    /// An answer counts when its request is held and well formed, its signer
    /// may answer for the target (the target itself, or owner proof the
    /// target takes), and it came while the request was current: not from the
    /// future, not expired, not replaced.
    fn answer_ok(&self, request: &str, at: Time, signer: &Signer) -> bool {
        let Some(r) = self.request(request) else { return false };
        if !self.req_ok(&r) {
            return false;
        }
        let Some(t) = request_device(r.target) else { return false };
        match signer {
            Signer::Device(d) => {
                if !self.device_ok(d) || d != t {
                    return false;
                }
            }
            Signer::Credential(_) => {
                if !self.cred_ok(signer) || self.local(t).local_only {
                    return false;
                }
            }
        }
        if at > self.now || at < r.at || at >= r.at.saturating_add(ttl(r.verb, self.world.hour)) {
            return false;
        }
        !self.replaced(&r, at)
    }

    /// The grants the answers that count make. Called once, when the engine
    /// is built, after freezes and removals are known.
    pub(crate) fn answer_grants(&self) -> Vec<Grant> {
        let mut out = Vec::new();
        for o in &self.objs {
            let Object::Answer { request, scope: Some(scope), at, signer } = o else { continue };
            if !self.answer_ok(request, *at, signer) {
                continue;
            }
            let Some(r) = self.request(request) else { continue };
            out.push(Grant {
                from: Grantee::Device(r.from.clone()),
                verb: scope.verb.clone(),
                target: scope.target.clone(),
                until: scope.until,
                signer: signer.clone(),
            });
        }
        out
    }

    fn answered(&self, id: &str) -> bool {
        self.objs.iter().any(|o| {
            matches!(o, Object::Answer { request, at, signer, .. } if request == id && self.answer_ok(request, *at, signer))
        })
    }

    /// The ids of the requests a device that can answer for `t` shows now,
    /// sorted. The same on every device holding the same objects: answered
    /// anywhere, cleared everywhere.
    pub fn open_requests(&self, t: &str) -> Vec<Id> {
        let hour = self.world.hour;
        let mut out: Vec<Id> = Vec::new();
        for r in self.requests() {
            if !self.req_ok(&r) || request_device(r.target).map(String::as_str) != Some(t) {
                continue;
            }
            if !(r.at <= self.now && self.now < r.at.saturating_add(ttl(r.verb, hour))) {
                continue;
            }
            if self.replaced(&r, self.now) || self.answered(r.id) {
                continue;
            }
            // only introduced parties ask
            if self.shares_mesh(t, r.from).is_none() && self.intro_until(t, r.from) <= self.now {
                continue;
            }
            // and not for what is already allowed
            let Some(ask) = request_ask(r.verb, r.target) else { continue };
            if self.decide(t, r.from, &ask).0 {
                continue;
            }
            let earlier = self
                .requests()
                .filter(|o| {
                    o.from == r.from
                        && o.target == r.target
                        && self.req_ok(o)
                        && r.at - hour < o.at
                        && o.at <= r.at
                        && o.key() < r.key()
                })
                .count();
            if earlier >= RATE {
                continue;
            }
            out.push(r.id.clone());
        }
        out.sort();
        out
    }

    /// Why a new request from `from` would not be shown on `t` now, or `None`
    /// when it would be. The asker's side of the same rules, so it is told at
    /// once instead of asking into the void.
    pub fn ask_refusal(&self, t: &str, from: &str, verb: &GrantVerb, target: &Target) -> Option<AskRefusal> {
        let ask = match request_ask(verb, target) {
            Some(a) if request_device(target).map(String::as_str) == Some(t) => a,
            _ => return Some(AskRefusal::Shape),
        };
        if !self.device_ok(from) || !self.device_ok(t) {
            return Some(AskRefusal::Frozen);
        }
        if self.shares_mesh(t, from).is_none() && self.intro_until(t, from) <= self.now {
            return Some(AskRefusal::NotIntroduced);
        }
        if self.decide(t, from, &ask).0 {
            return Some(AskRefusal::AlreadyAllowed);
        }
        let hour = self.world.hour;
        let recent = self
            .requests()
            .filter(|o| o.from == from && o.target == target && self.req_ok(o) && self.now - hour < o.at && o.at <= self.now)
            .count();
        if recent >= RATE {
            return Some(AskRefusal::RateLimited);
        }
        None
    }
}

/// Why a request would not be shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AskRefusal {
    /// Not a verb on one device or connect on one service.
    Shape,
    /// The asker or the target is frozen or removed.
    Frozen,
    /// Only introduced parties ask.
    NotIntroduced,
    /// It is already allowed.
    AlreadyAllowed,
    /// Five requests in the last hour.
    RateLimited,
}

impl AskRefusal {
    pub fn as_str(self) -> &'static str {
        match self {
            AskRefusal::Shape => "shape",
            AskRefusal::Frozen => "frozen",
            AskRefusal::NotIntroduced => "not-introduced",
            AskRefusal::AlreadyAllowed => "already-allowed",
            AskRefusal::RateLimited => "rate-limited",
        }
    }
}
