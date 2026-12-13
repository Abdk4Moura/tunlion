//! Wire observations, not link policy. These frames require an authenticated
//! carrier. In QUIC, version 15 in the first nibble distinguishes this framing
//! from IPv4 and IPv6 datagrams.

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
