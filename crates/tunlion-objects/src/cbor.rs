//! The CBOR subset the objects use, with the bootstrap card's rules (CONTRACT.md
//! "Bootstrap card (fc1)"): RFC 8949 section 4.2.1 core deterministic encoding.
//! Definite lengths, shortest integer heads, map keys (always text) sorted by
//! their encoded bytes, no tags, no floats, no negative integers. The only
//! additions over the card are `true` and `false`.
//!
//! [`decode`] is strict about structure and permissive about head width and
//! key order, so that the caller can tell "not CBOR we understand" (malformed)
//! from "CBOR, but not the one canonical encoding" (re-encode and compare).

use crate::Refusal;

/// Nesting deeper than this is malformed. Objects nest at most five deep (an
/// envelope, a batch, an item, a grant, a route verb).
const MAX_DEPTH: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Uint(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    /// Entries in any order; [`encode`] sorts them.
    Map(Vec<(String, Value)>),
    Bool(bool),
}

fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    if n < 24 {
        out.push(m | n as u8);
    } else if n < 1 << 8 {
        out.extend([m | 24, n as u8]);
    } else if n < 1 << 16 {
        out.push(m | 25);
        out.extend((n as u16).to_be_bytes());
    } else if n < 1 << 32 {
        out.push(m | 26);
        out.extend((n as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend(n.to_be_bytes());
    }
}

/// The canonical encoding.
pub fn encode(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(&mut out, v);
    out
}

fn encode_into(out: &mut Vec<u8>, v: &Value) {
    match v {
        Value::Uint(n) => head(out, 0, *n),
        Value::Bytes(b) => {
            head(out, 2, b.len() as u64);
            out.extend(b);
        }
        Value::Text(s) => {
            head(out, 3, s.len() as u64);
            out.extend(s.as_bytes());
        }
        Value::Array(xs) => {
            head(out, 4, xs.len() as u64);
            for x in xs {
                encode_into(out, x);
            }
        }
        Value::Map(entries) => {
            let mut items: Vec<(Vec<u8>, Vec<u8>)> = entries
                .iter()
                .map(|(k, x)| (encode(&Value::Text(k.clone())), encode(x)))
                .collect();
            items.sort();
            head(out, 5, items.len() as u64);
            for (k, x) in items {
                out.extend(k);
                out.extend(x);
            }
        }
        Value::Bool(b) => out.push(if *b { 0xf5 } else { 0xf4 }),
    }
}

/// Decode exactly one item spanning all of `buf`.
pub fn decode(buf: &[u8]) -> Result<Value, Refusal> {
    let (v, used) = item(buf, 0, 0)?;
    if used != buf.len() {
        return Err(Refusal::Malformed);
    }
    Ok(v)
}

fn item(buf: &[u8], mut off: usize, depth: usize) -> Result<(Value, usize), Refusal> {
    let ib = *buf.get(off).filter(|_| depth <= MAX_DEPTH).ok_or(Refusal::Malformed)?;
    off += 1;
    let (major, ai) = (ib >> 5, ib & 31);
    if major == 7 {
        return match ai {
            20 => Ok((Value::Bool(false), off)),
            21 => Ok((Value::Bool(true), off)),
            _ => Err(Refusal::Malformed),
        };
    }
    let n = match ai {
        0..=23 => ai as u64,
        24..=27 => {
            let w = 1usize << (ai - 24);
            let raw = buf.get(off..off + w).ok_or(Refusal::Malformed)?;
            off += w;
            raw.iter().fold(0u64, |acc, b| acc << 8 | *b as u64)
        }
        _ => return Err(Refusal::Malformed),
    };
    let take = |off: usize| -> Result<&[u8], Refusal> {
        let end = usize::try_from(n).ok().and_then(|n| off.checked_add(n)).ok_or(Refusal::Malformed)?;
        buf.get(off..end).ok_or(Refusal::Malformed)
    };
    match major {
        0 => Ok((Value::Uint(n), off)),
        2 => {
            let raw = take(off)?;
            Ok((Value::Bytes(raw.to_vec()), off + raw.len()))
        }
        3 => {
            let raw = take(off)?;
            let s = std::str::from_utf8(raw).map_err(|_| Refusal::Malformed)?;
            Ok((Value::Text(s.to_string()), off + raw.len()))
        }
        4 => {
            // Every item is at least one byte: bound the count before allocating.
            if n > (buf.len() - off) as u64 {
                return Err(Refusal::Malformed);
            }
            let mut xs = Vec::with_capacity(n as usize);
            for _ in 0..n {
                let (x, next) = item(buf, off, depth + 1)?;
                xs.push(x);
                off = next;
            }
            Ok((Value::Array(xs), off))
        }
        5 => {
            if n > (buf.len() - off) as u64 {
                return Err(Refusal::Malformed);
            }
            let mut entries: Vec<(String, Value)> = Vec::with_capacity(n as usize);
            for _ in 0..n {
                let (k, next) = item(buf, off, depth + 1)?;
                let Value::Text(k) = k else { return Err(Refusal::Malformed) };
                if entries.iter().any(|(e, _)| *e == k) {
                    return Err(Refusal::Malformed);
                }
                let (x, next) = item(buf, next, depth + 1)?;
                entries.push((k, x));
                off = next;
            }
            Ok((Value::Map(entries), off))
        }
        _ => Err(Refusal::Malformed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heads_are_shortest_and_keys_sort_by_encoded_bytes() {
        for (n, want) in [
            (0u64, vec![0x00]),
            (23, vec![0x17]),
            (24, vec![0x18, 24]),
            (255, vec![0x18, 255]),
            (256, vec![0x19, 1, 0]),
            (65536, vec![0x1a, 0, 1, 0, 0]),
            (1 << 32, vec![0x1b, 0, 0, 0, 1, 0, 0, 0, 0]),
        ] {
            assert_eq!(encode(&Value::Uint(n)), want);
            assert_eq!(decode(&want).unwrap(), Value::Uint(n));
        }
        // "v" < "sig" < "body" < "kind" < "signer": length first, then bytes.
        let m = Value::Map(
            ["signer", "kind", "body", "sig", "v"].iter().map(|k| (k.to_string(), Value::Uint(0))).collect(),
        );
        let bytes = encode(&m);
        let Value::Map(back) = decode(&bytes).unwrap() else { panic!() };
        let order: Vec<&str> = back.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(order, ["v", "sig", "body", "kind", "signer"]);
    }

    #[test]
    fn round_trip() {
        let v = Value::Map(vec![
            ("a".into(), Value::Array(vec![Value::Bool(true), Value::Bool(false), Value::Uint(u64::MAX)])),
            ("bb".into(), Value::Bytes(vec![0; 300])),
            ("c".into(), Value::Text("ünïcode".into())),
        ]);
        let bytes = encode(&v);
        assert_eq!(encode(&decode(&bytes).unwrap()), bytes);
    }

    #[test]
    fn refuses_what_the_subset_does_not_have() {
        for bad in [
            &[0x20][..],              // negative integer
            &[0xf6],                  // null
            &[0xf9, 0, 0],            // half float
            &[0xc0, 0x00],            // tag
            &[0x5f, 0xff],            // indefinite bytes
            &[0x9f, 0xff],            // indefinite array
            &[0xa1, 0x01, 0x01],      // non-text key
            &[0xa2, 0x61, b'a', 0x00, 0x61, b'a', 0x00], // duplicate key
            &[0x00, 0x00],            // trailing byte
            &[0x62, 0xff, 0xfe],      // invalid UTF-8
            &[0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], // length past the end
            &[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], // count past the end
            &[],
        ] {
            assert_eq!(decode(bad), Err(Refusal::Malformed), "{bad:02x?}");
        }
        let deep: Vec<u8> = std::iter::repeat(0x81).take(64).chain([0x00]).collect();
        assert_eq!(decode(&deep), Err(Refusal::Malformed));
    }
}
