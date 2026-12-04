//! The device view (design section 7): on one device, who may do what, and
//! which switch stops it. Follows `Engine.view` in `proofs/access_model.py`;
//! the model's VIEW invariant ties every line to `decide`.

use crate::engine::Engine;
use crate::objects::*;

/// A line's state on its device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineState {
    /// Rules decide.
    On,
    /// The device's never switch (its own, or a remote never) is on.
    Never,
    /// An owner device, closed to shell unless admin rights open it.
    OwnerClosed,
}

impl LineState {
    pub fn as_str(self) -> &'static str {
        match self {
            LineState::On => "on",
            LineState::Never => "never",
            LineState::OwnerClosed => "owner-closed",
        }
    }
}

/// What a line is about: a verb, or a service the device published.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Subject {
    Verb(Verb),
    Service(Id),
}

/// One line of the device view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    pub subject: Subject,
    pub state: LineState,
    /// The grantees of the live grants, with each grant's end.
    pub who: Vec<(Grantee, Time)>,
    /// Live passkey exceptions: the subject and the end.
    pub exceptions: Vec<(Id, Time)>,
}

const VERBS: [Verb; 3] = [Verb::Files, Verb::Folders, Verb::Shell];

impl<'a> Engine<'a> {
    fn live_on<'b>(&'b self, t: &'b str, verb: &'b GrantVerb, svc: Option<&'b str>) -> Vec<(Grantee, Time)> {
        let mut who: Vec<(Grantee, Time)> = Vec::new();
        for o in &self.objs {
            let Object::Grant(g) = o else { continue };
            if &g.verb != verb || !self.to_matches(&g.target, t, svc) || !self.signer_may(&g.signer, t) {
                continue;
            }
            if self.is_revoked(g) || g.until <= self.now {
                continue;
            }
            if !matches!(&g.signer, Signer::Device(d) if d == t) && self.mesh_until() <= self.now {
                continue;
            }
            let w = (g.from.clone(), g.until);
            if !who.contains(&w) {
                who.push(w);
            }
        }
        who
    }

    /// The lines of `t`'s view: files, folders and shell, then each service
    /// `t` published, by name.
    pub fn view(&self, t: &str) -> Vec<Line> {
        let loc = self.local(t);
        let mut out = Vec::new();
        for verb in VERBS {
            let state = if self.never(t, verb) {
                LineState::Never
            } else if verb == Verb::Shell && self.world.owner_devices.contains(t) && !loc.admin_shell_open {
                LineState::OwnerClosed
            } else {
                LineState::On
            };
            let mut exceptions: Vec<(Id, Time)> = Vec::new();
            if !loc.local_only {
                for o in &self.objs {
                    if let Object::Exception { device, subject, verb: v, until, signer } = o {
                        if device == t && *v == verb && *until > self.now && self.cred_ok(signer) && self.rank(signer) == 2 {
                            let x = (subject.clone(), *until);
                            if !exceptions.contains(&x) {
                                exceptions.push(x);
                            }
                        }
                    }
                }
            }
            out.push(Line { subject: Subject::Verb(verb), state, who: self.live_on(t, &GrantVerb::Use(verb), None), exceptions });
        }
        let mut services: Vec<&Id> = self
            .objs
            .iter()
            .filter_map(|o| match o {
                Object::Publish { device, service, signer: Signer::Device(sd), .. } if device == t && sd == t => {
                    Some(service)
                }
                _ => None,
            })
            .collect();
        services.sort();
        services.dedup();
        for svc in services {
            out.push(Line {
                subject: Subject::Service(svc.clone()),
                state: LineState::On,
                who: self.live_on(t, &GrantVerb::Connect, Some(svc)),
                exceptions: Vec::new(),
            });
        }
        out
    }
}
