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
    now: u64,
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
            // The keeper re-announces an unacked keep, a re-announce interval
            // apart (the first call after an announce only starts the wait).
            let mut out = Vec::new();
            for _ in 0..2 {
                self.now += REANNOUNCE_MS;
                out = self.ends[0].reannounce(self.now);
                if !out.is_empty() {
                    break;
                }
            }
            if out.is_empty() || rounds > 50 {
                break;
            }
            rounds += 1;
            self.apply(0, out);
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
        now: 0,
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
        for loss in [0, 30] {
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

/// An unacked keep goes out again at most once per re-announce interval,
/// however often the loop asks (it asks every pass).
#[test]
fn an_unacked_keep_is_re_announced_at_most_once_per_interval() {
    let mut a = Arbiter::new(true);
    let first = a.on_ready(Held { binding: vec![1], rank: 0, up: true });
    assert!(first.iter().any(|x| matches!(x, Action::Send { .. })));
    let mut sends = 0;
    for t in 0..10_000u64 {
        sends += a.reannounce(t).len();
    }
    assert_eq!(sends as u64, (10_000 - 1) / REANNOUNCE_MS, "re-announced {sends} times in 10 s");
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
