use super::*;
use std::collections::VecDeque;

/// A tiny deterministic generator, so a failing seed replays.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

#[derive(Clone, Debug)]
enum Ev {
    /// The link becomes ready at end `at` (0 keeper, 1 follower).
    Ready { at: usize, link: usize },
    /// A frame on `link` reaches end `at`.
    Deliver { at: usize, link: usize, frame: Frame },
    /// The link is gone at end `at` (closed by the other end, or Down).
    Gone { at: usize, link: usize },
}

struct Run {
    ends: [Arbiter; 2],
    links: Vec<Held>,
    /// Per link: closed (by a close or by going Down) so nothing more crosses it.
    closed: Vec<bool>,
    queue: VecDeque<Ev>,
    rng: Rng,
    loss: u64,
    follower_closed: bool,
    /// A close by the keeper took the follower's only link (it held that one
    /// and no other): the window the per-end rules left (pty-resume V1).
    orphaned: bool,
}

impl Run {
    fn apply(&mut self, at: usize, actions: Vec<Action>) {
        for a in actions {
            match a {
                Action::Send { on, frame } => {
                    let link = self.links.iter().position(|h| h.binding == on).unwrap();
                    if self.closed[link] || self.rng.below(100) < self.loss {
                        continue;
                    }
                    self.insert(Ev::Deliver { at: 1 - at, link, frame });
                }
                Action::Close { binding } => {
                    if at == 1 {
                        self.follower_closed = true;
                    }
                    if at == 0 {
                        let f: Vec<&Binding> = self.ends[1].held().collect();
                        if f.contains(&&binding) && f.len() == 1 {
                            self.orphaned = true;
                        }
                    }
                    let link = self.links.iter().position(|h| h.binding == binding).unwrap();
                    self.closed[link] = true;
                    self.insert(Ev::Gone { at: 1 - at, link });
                }
                Action::Primary { .. } => {}
            }
        }
    }

    /// Queue `ev` at a random place: events reach each end in any order.
    fn insert(&mut self, ev: Ev) {
        let at = self.rng.below(self.queue.len() as u64 + 1) as usize;
        self.queue.insert(at, ev);
    }

    fn step(&mut self, ev: Ev) {
        match ev {
            Ev::Ready { at, link } => {
                if !self.closed[link] {
                    let h = self.links[link].clone();
                    let out = self.ends[at].on_ready(h);
                    self.apply(at, out);
                }
            }
            Ev::Deliver { at, link, frame } => {
                if !self.closed[link] {
                    let on = self.links[link].binding.clone();
                    let out = self.ends[at].on_frame(&on, frame);
                    self.apply(at, out);
                }
            }
            Ev::Gone { at, link } => {
                self.closed[link] = true;
                let b = self.links[link].binding.clone();
                let out = self.ends[at].on_gone(&b);
                self.apply(at, out);
            }
        }
    }

    fn drain(&mut self) {
        let mut rounds = 0;
        loop {
            while let Some(ev) = self.queue.pop_front() {
                self.step(ev);
            }
            // Edge-triggered: nothing more is sent once the queue is empty.
            if rounds > 50 {
                break;
            }
            rounds += 1;
            if self.queue.is_empty() {
                break;
            }
        }
    }
}

fn scenario(seed: u64, loss: u64) -> Run {
    let mut rng = Rng(seed | 1);
    let n = 2 + rng.below(3) as usize;
    let links: Vec<Held> = (0..n)
        .map(|i| Held { binding: vec![rng.below(250) as u8, i as u8], rank: rng.below(3) as u8, up: true })
        .collect();
    let mut run = Run {
        ends: [Arbiter::new(true), Arbiter::new(false)],
        closed: vec![false; n],
        links,
        queue: VecDeque::new(),
        rng,
        loss,
        follower_closed: false,
        orphaned: false,
    };
    for link in 0..n {
        run.insert(Ev::Ready { at: 0, link });
        run.insert(Ev::Ready { at: 1, link });
    }
    // Sometimes a link goes Down partway (seen by each end at its own moment).
    if run.rng.below(3) == 0 {
        let link = run.rng.below(n as u64) as usize;
        let cut = run.rng.below(run.queue.len() as u64) as usize;
        let mut tail = run.queue.split_off(cut);
        run.queue.push_back(Ev::Gone { at: 0, link });
        run.queue.append(&mut tail);
        run.insert(Ev::Gone { at: 1, link });
    }
    run
}

/// Two arbiters fed the same links in different orders, with frames lost and
/// a link going Down mid-switch, always end on one link both hold, and the
/// follower never closes one.
#[test]
fn two_arbiters_converge_on_one_link() {
    for seed in 1..4000u64 {
        // The control stream is reliable: a frame is lost only with its link
        // (a Down), never on a live one.
        for loss in [0] {
            let mut run = scenario(seed, loss);
            run.drain();
            let (a, b) = (run.ends[0].primary().cloned(), run.ends[1].primary().cloned());
            assert!(!run.follower_closed, "seed {seed} loss {loss}: the follower closed a link");
            assert!(!run.orphaned, "seed {seed} loss {loss}: the keeper closed the follower's only link");
            // The kept link itself went Down after the rest were closed: no
            // link is left to agree on (the ends dial again).
            if run.closed.iter().all(|c| *c) {
                continue;
            }
            assert!(a.is_some(), "seed {seed} loss {loss}: the keeper uses no link");
            assert_eq!(a, b, "seed {seed} loss {loss}: the ends use different links");
            let held_by_both = run.ends[1].held().any(|x| Some(x) == a.as_ref());
            assert!(held_by_both, "seed {seed} loss {loss}: the follower does not hold the kept link");
        }
    }
}

/// The instrument: the same runs with each end choosing over its own links
/// and closing the rest at once (the shape of the per-end rules this module
/// replaces) do reach a state with no common link.
#[test]
fn each_end_deciding_alone_can_keep_different_links() {
    let mut diverged = 0;
    for seed in 1..4000u64 {
        let mut rng = Rng(seed | 1);
        let n = 2 + rng.below(3) as usize;
        let bindings: Vec<u8> = (0..n).map(|i| (rng.below(250) as u8).wrapping_add(i as u8)).collect();
        // Each end sees the links ready in its own order and keeps the lowest
        // it holds when the second arrives, closing the other.
        let order = |rng: &mut Rng| {
            let mut o: Vec<usize> = (0..n).collect();
            for i in (1..n).rev() {
                o.swap(i, rng.below(i as u64 + 1) as usize);
            }
            o
        };
        let (oa, ob) = (order(&mut rng), order(&mut rng));
        let first_pair = |o: &[usize]| {
            let (x, y) = (o[0], o[1]);
            if bindings[x] <= bindings[y] { x } else { y }
        };
        if first_pair(&oa) != first_pair(&ob) {
            diverged += 1;
        }
    }
    assert!(diverged > 0, "the per-end rule never diverged, so the convergence test proves nothing");
}

#[test]
fn the_kept_link_is_up_then_best_path_then_lowest_binding() {
    let h = |b: u8, rank, up| Held { binding: vec![b], rank, up };
    assert_eq!(keep(&[h(1, 0, false), h(9, 2, true)]).unwrap().binding, vec![9]);
    assert_eq!(keep(&[h(9, 0, true), h(1, 1, true)]).unwrap().binding, vec![9]);
    assert_eq!(keep(&[h(9, 1, true), h(1, 1, true)]).unwrap().binding, vec![1]);
    assert!(keep(&[]).is_none());
    assert!(is_keeper(&[0; 32], &[1; 32]) && !is_keeper(&[1; 32], &[0; 32]));
}


/// A link whose adoption this end refused (its transport closed here, so
/// its verdict is not Up) is never kept and never replaces the working link,
/// even with the lower binding and even when it proves its key after the
/// refusal (the login-accounts log: a refused 3t- retired the working 5KiN).
#[test]
fn a_refused_link_is_never_kept_and_never_replaces_the_working_one() {
    let good = Held { binding: vec![5], rank: 0, up: true };
    let refused = Held { binding: vec![1], rank: 0, up: false };
    let mut keeper = Arbiter::new(true);
    keeper.on_ready(good.clone());
    let out = keeper.on_ready(refused.clone());
    assert_eq!(keeper.primary(), Some(&good.binding));
    assert!(!out.iter().any(|a| matches!(a, Action::Close { binding } if binding == &good.binding)));
    // Its proof arriving later changes nothing while it is not Up.
    let out = keeper.on_ready(refused.clone());
    assert!(out.is_empty(), "{out:?}");
    // The follower acks the working link; only the refused one is closed.
    let out = keeper.on_frame(&good.binding, Frame::KeepAck { binding: good.binding.clone(), epoch: 1 });
    assert_eq!(out, vec![Action::Close { binding: refused.binding.clone() }]);
    assert_eq!(keeper.primary(), Some(&good.binding));
    // The follower never closes either way, and uses the working link it was told.
    let mut follower = Arbiter::new(false);
    follower.on_ready(good.clone());
    follower.on_ready(refused);
    let out = follower.on_frame(&good.binding, Frame::Keep { binding: good.binding.clone(), epoch: 1 });
    assert!(!out.iter().any(|a| matches!(a, Action::Close { .. })));
    assert_eq!(follower.primary(), Some(&good.binding));
}

/// Edge-triggered: over an unchanged set the keeper sends ONE keep and the
/// follower ONE ack, however many loop passes run (each pass asks the
/// arbiter), including passes while the ack is still on its way. A keep is
/// sent again only when the decision changes (a link joins or leaves, the
/// kept binding changes); the control stream is reliable, so a keep is lost
/// only with its link, which is a change.
#[test]
fn an_unchanged_set_sends_one_keep_and_one_ack_over_many_passes() {
    let (a, b) = (Held { binding: vec![1], rank: 0, up: true }, Held { binding: vec![2], rank: 0, up: true });
    let mut keeper = Arbiter::new(true);
    let mut follower = Arbiter::new(false);
    let mut keeps = 0;
    let mut acks = 0;
    let mut to_follower = Vec::new();
    let mut to_keeper = Vec::new();
    let count = |out: Vec<Action>, keeps: &mut i32, acks: &mut i32, q: &mut Vec<Frame>| {
        for x in out {
            if let Action::Send { frame, .. } = x {
                match &frame {
                    Frame::Keep { .. } => *keeps += 1,
                    Frame::KeepAck { .. } => *acks += 1,
                }
                q.push(frame);
            }
        }
    };
    for h in [&a, &b] {
        count(keeper.on_ready(h.clone()), &mut keeps, &mut acks, &mut to_follower);
        count(follower.on_ready(h.clone()), &mut keeps, &mut acks, &mut to_keeper);
    }
    // Many passes while the keep is still in flight.
    for t in 0..100u64 {
        let _ = t;
        count(keeper.on_ready(a.clone()), &mut keeps, &mut acks, &mut to_follower);
    }
    for f in std::mem::take(&mut to_follower) {
        count(follower.on_frame(&a.binding, f), &mut keeps, &mut acks, &mut to_keeper);
    }
    for f in std::mem::take(&mut to_keeper) {
        let _ = keeper.on_frame(&a.binding, f);
    }
    for t in 100..200u64 {
        let _ = t;
        count(keeper.on_ready(a.clone()), &mut keeps, &mut acks, &mut to_follower);
        count(keeper.on_ready(a.clone()), &mut keeps, &mut acks, &mut to_follower);
        count(follower.on_ready(a.clone()), &mut keeps, &mut acks, &mut to_keeper);
    }
    assert_eq!((keeps, acks), (1, 1), "keeps and acks over an unchanged set");
}

fn held(b: u8, up: bool) -> Held {
    Held { binding: vec![b], rank: 0, up }
}

fn sent(on: &[u8], frame: Frame) -> Action {
    Action::Send { on: on.to_vec(), frame }
}

fn keep_frame(b: &[u8], epoch: u64) -> Frame {
    Frame::Keep { binding: b.to_vec(), epoch }
}

fn ack(b: &[u8], epoch: u64) -> Frame {
    Frame::KeepAck { binding: b.to_vec(), epoch }
}

#[test]
fn follower_switches_and_acks_only_when_the_kept_link_is_up() {
    let good = held(5, true);
    let proving = held(1, false);
    let mut f = Arbiter::new(false);
    f.on_ready(good.clone());
    assert!(f.on_ready(proving.clone()).is_empty());
    let keep = keep_frame(&proving.binding, 1);
    assert!(f.on_frame(&proving.binding, keep.clone()).is_empty());
    assert_eq!(f.primary(), Some(&good.binding));
    assert!(f.on_ready(proving.clone()).is_empty());
    let up = Held { up: true, ..proving.clone() };
    assert_eq!(
        f.on_ready(up.clone()),
        vec![
            Action::Primary { binding: proving.binding.clone() },
            sent(&proving.binding, ack(&proving.binding, 1)),
        ]
    );
    assert!(f.on_ready(up).is_empty());
    assert!(f.on_frame(&proving.binding, keep).is_empty());
}

#[test]
fn follower_acks_once_at_the_up_edge_when_already_primary() {
    let proving = held(3, false);
    let mut f = Arbiter::new(false);
    f.on_ready(proving.clone());
    assert_eq!(f.primary(), Some(&proving.binding));
    let keep = keep_frame(&proving.binding, 7);
    assert!(f.on_frame(&proving.binding, keep.clone()).is_empty());
    let up = Held { up: true, ..proving.clone() };
    assert_eq!(f.on_ready(up.clone()), vec![sent(&proving.binding, ack(&proving.binding, 7))]);
    assert!(f.on_ready(up).is_empty());
    assert!(f.on_frame(&proving.binding, keep).is_empty());
}

#[test]
fn keeper_ignores_ack_on_another_link() {
    let a = held(1, true);
    let z = held(2, true);
    let mut k = Arbiter::new(true);
    assert_eq!(
        k.on_ready(a.clone()),
        vec![
            sent(&a.binding, keep_frame(&a.binding, 1)),
            Action::Primary { binding: a.binding.clone() },
        ]
    );
    assert!(k.on_ready(z.clone()).is_empty());
    let a_ack = ack(&a.binding, 1);
    assert!(k.on_frame(&z.binding, a_ack.clone()).is_empty());
    assert_eq!(k.held().collect::<Vec<_>>(), vec![&a.binding, &z.binding]);
    assert_eq!(k.on_frame(&a.binding, a_ack), vec![Action::Close { binding: z.binding.clone() }]);
}

#[test]
fn keeper_does_not_close_a_duplicate_while_the_kept_link_is_proving() {
    let a = held(1, false);
    let z = held(2, false);
    let mut k = Arbiter::new(true);
    k.on_ready(a.clone());
    k.on_ready(z.clone());
    let out = k.on_frame(&a.binding, ack(&a.binding, 1));
    assert!(out.is_empty(), "{out:?}");
    assert_eq!(k.held().collect::<Vec<_>>(), vec![&a.binding, &z.binding]);
}

/// A same-pid transport swap rebinds the link in one settle: the old
/// binding leaves, the new binding is announced once, and a sibling is
/// never weighed or announced in between.
#[test]
fn rebind_replaces_the_binding_in_one_settle_without_disturbing_a_sibling() {
    let old = Held { binding: vec![2], rank: 0, up: true };
    let sibling = Held { binding: vec![1], rank: 1, up: true };
    let new = Held { binding: vec![3], rank: 0, up: true };
    let mut k = Arbiter::new(true);
    k.on_ready(sibling.clone());
    k.on_ready(old.clone());
    assert_eq!(k.primary(), Some(&old.binding));
    let out = k.rebind(&old.binding, new.clone());
    assert_eq!(
        out,
        vec![
            sent(&new.binding, keep_frame(&new.binding, 3)),
            Action::Primary { binding: new.binding.clone() },
        ],
        "the rebind weighed an intermediate set"
    );
    assert_eq!(k.held().cloned().collect::<Vec<_>>(), vec![sibling.binding, new.binding.clone()]);
    assert_eq!(k.primary(), Some(&new.binding));
}

/// Rebind drops an acknowledgement naming the old binding: a duplicate is
/// closed only after the follower acknowledges the new binding.
#[test]
fn rebind_drops_a_stale_acknowledgement_and_waits_for_the_new_one() {
    let old = Held { binding: vec![1], rank: 0, up: true };
    let new = Held { binding: vec![3], rank: 0, up: true };
    let dup = Held { binding: vec![9], rank: 1, up: true };
    let mut k = Arbiter::new(true);
    k.on_ready(old.clone());
    assert!(k.on_frame(&old.binding, ack(&old.binding, 1)).is_empty());
    let out = k.rebind(&old.binding, new.clone());
    assert_eq!(
        out,
        vec![
            sent(&new.binding, keep_frame(&new.binding, 2)),
            Action::Primary { binding: new.binding.clone() },
        ],
        "the rebind kept the old acknowledgement"
    );
    assert!(k.on_ready(dup.clone()).is_empty(), "a duplicate closed before the new ack");
    assert!(
        k.on_frame(&new.binding, ack(&old.binding, 1)).is_empty(),
        "a stale acknowledgement closed a duplicate"
    );
    assert_eq!(
        k.on_frame(&new.binding, ack(&new.binding, 2)),
        vec![Action::Close { binding: dup.binding }]
    );
}

/// The follower drops the old binding's announcement and acknowledgement on
/// a rebind, then acknowledges only the keeper's keep for the new binding.
#[test]
fn follower_rebind_clears_the_old_announcement_and_acks_the_new_binding() {
    let old = Held { binding: vec![1], rank: 0, up: true };
    let new = Held { binding: vec![2], rank: 0, up: false };
    let mut f = Arbiter::new(false);
    f.on_ready(old.clone());
    f.on_frame(&old.binding, keep_frame(&old.binding, 1));
    assert_eq!(f.primary(), Some(&old.binding));
    let out = f.rebind(&old.binding, new.clone());
    assert_eq!(out, vec![Action::Primary { binding: new.binding.clone() }]);
    assert_eq!(f.primary(), Some(&new.binding));
    assert!(f.on_frame(&new.binding, keep_frame(&old.binding, 1)).is_empty());
    let up = Held { up: true, ..new.clone() };
    assert!(f.on_ready(up).is_empty());
    assert_eq!(
        f.on_frame(&new.binding, keep_frame(&new.binding, 2)),
        vec![sent(&new.binding, ack(&new.binding, 2))]
    );
    assert_eq!(f.primary(), Some(&new.binding));
}
