//! Wire observations, not link policy. These frames require an authenticated
//! carrier. In QUIC, version 15 in the first nibble distinguishes this framing
//! from IPv4 and IPv6 datagrams.

use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

/// How long a peer's receive loop may go without a pass before its transport
/// stops answering heartbeats. A heartbeat is answered inside the transport,
/// on a task of its own, so a daemon whose loop is wedged (a lock held across
/// an await, a blocked store read) would otherwise keep acking and read Up
/// for as long as its process lives. Under the registry's first-miss deadline
/// (6 s), so a wedge reads Suspect within one probe interval.
pub const LOOP_ANSWER_BOUND_MS: u64 = 4_000;

/// The last pass of the receive loop that owns a transport, shared with the
/// task that answers its heartbeats. Never stamped (a fixture, a process with
/// no loop of its own) answers always; once the loop stamps it, the answer
/// means "the daemon behind this transport is making progress".
#[derive(Clone, Debug, Default)]
pub struct LoopProgress(Arc<AtomicU64>);

impl LoopProgress {
    /// The loop made a pass at `now_ms` (stored +1, so 0 stays "never").
    pub fn note_at(&self, now_ms: u64) {
        self.0.store(now_ms.saturating_add(1), Ordering::Relaxed);
    }

    pub fn note(&self) {
        self.note_at(crate::clock::now_ms());
    }

    /// May a heartbeat be answered at `now_ms`?
    pub fn answers_at(&self, now_ms: u64) -> bool {
        match self.0.load(Ordering::Relaxed) {
            0 => true,
            stamped => now_ms.saturating_sub(stamped - 1) < LOOP_ANSWER_BOUND_MS,
        }
    }

    pub fn answers(&self) -> bool {
        self.answers_at(crate::clock::now_ms())
    }
}

#[cfg(test)]
#[test]
fn a_heartbeat_is_answered_only_while_the_loop_makes_progress() {
    let p = LoopProgress::default();
    assert!(p.answers_at(1_000_000), "a loop that never stamped always answers (a fixture, a command)");
    p.note_at(10_000);
    assert!(p.answers_at(10_000));
    assert!(p.answers_at(10_000 + LOOP_ANSWER_BOUND_MS - 1));
    assert!(!p.answers_at(10_000 + LOOP_ANSWER_BOUND_MS), "a stalled loop's transport must not ack");
    p.note_at(20_000);
    assert!(p.answers_at(20_001), "a pass makes it answer again");
    // Time zero is a stamp, not 'never'.
    let z = LoopProgress::default();
    z.note_at(0);
    assert!(!z.answers_at(LOOP_ANSWER_BOUND_MS));
}

const MAGIC: [u8; 5] = [0xff, b'T', b'L', b'H', 1];
pub(crate) const LEN: usize = MAGIC.len() + 1 + 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeartbeatAck {
    pub nonce: u64,
    pub received_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Frame {
    Probe(u64),
    Ack(u64),
}

impl Frame {
    pub fn encode(self) -> [u8; LEN] {
        let (kind, nonce) = match self {
            Self::Probe(nonce) => (0, nonce),
            Self::Ack(nonce) => (1, nonce),
        };
        let mut frame = [0; LEN];
        frame[..MAGIC.len()].copy_from_slice(&MAGIC);
        frame[MAGIC.len()] = kind;
        frame[MAGIC.len() + 1..].copy_from_slice(&nonce.to_be_bytes());
        frame
    }

    pub fn decode(frame: &[u8]) -> Option<Self> {
        let (kind, nonce) = frame.strip_prefix(&MAGIC)?.split_first()?;
        let nonce = u64::from_be_bytes(nonce.try_into().ok()?);
        match kind {
            0 => Some(Self::Probe(nonce)),
            1 => Some(Self::Ack(nonce)),
            _ => None,
        }
    }
}

#[cfg(test)]
#[test]
fn heartbeat_wire_is_exact_and_disjoint_from_ip() {
    let nonce = 0x0102_0304_0506_0708;
    let probe = Frame::Probe(nonce).encode();
    assert_eq!(
        probe,
        [0xff, b'T', b'L', b'H', 1, 0, 1, 2, 3, 4, 5, 6, 7, 8]
    );
    assert_eq!(Frame::decode(&probe), Some(Frame::Probe(nonce)));
    assert_eq!(
        Frame::decode(&Frame::Ack(nonce).encode()),
        Some(Frame::Ack(nonce))
    );
    assert_eq!(Frame::decode(&probe[..LEN - 1]), None);
    for invalid in [(0, 0x45), (0, 0x60), (4, 2), (5, 3)] {
        let mut invalid_probe = probe;
        invalid_probe[invalid.0] = invalid.1;
        assert_eq!(Frame::decode(&invalid_probe), None);
    }
}
