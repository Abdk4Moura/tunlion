//! The WireGuard preshared key derivation: fixed vectors, the symmetry of the
//! context, and a real hybrid QUIC connection whose two ends agree.

use super::*;
use sha2::{Digest, Sha256, Sha384};
use std::sync::{Arc, Mutex};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn key(s: &str) -> [u8; 32] {
    unhex(s).try_into().unwrap()
}

fn hmac<D: Digest>(block: usize, key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut k = vec![0u8; block];
    if key.len() > block {
        let h = D::digest(key);
        k[..h.len()].copy_from_slice(&h);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = D::new();
    inner.update(k.iter().map(|b| b ^ 0x36).collect::<Vec<u8>>());
    inner.update(msg);
    let inner = inner.finalize();
    let mut outer = D::new();
    outer.update(k.iter().map(|b| b ^ 0x5c).collect::<Vec<u8>>());
    outer.update(&inner);
    outer.finalize().to_vec()
}

fn hkdf_expand_label<D: Digest>(block: usize, secret: &[u8], label: &[u8], ctx: &[u8], len: usize) -> Vec<u8> {
    let full = [b"tls13 ".as_slice(), label].concat();
    let mut info = (len as u16).to_be_bytes().to_vec();
    info.push(full.len() as u8);
    info.extend_from_slice(&full);
    info.push(ctx.len() as u8);
    info.extend_from_slice(ctx);
    let (mut out, mut t, mut i) = (Vec::new(), Vec::new(), 1u8);
    while out.len() < len {
        t = hmac::<D>(block, secret, &[t.as_slice(), &info, &[i]].concat());
        out.extend_from_slice(&t);
        i += 1;
    }
    out.truncate(len);
    out
}

/// RFC 8446 section 7.5, from the exporter master secret.
fn tls13_exporter<D: Digest>(block: usize, ems: &[u8], label: &[u8], ctx: &[u8], len: usize) -> Vec<u8> {
    let hlen = <D as Digest>::output_size();
    let derived = hkdf_expand_label::<D>(block, ems, label, &D::digest(b""), hlen);
    hkdf_expand_label::<D>(block, &derived, b"exporter", &D::digest(ctx), len)
}

/// The exporter for whichever hash the negotiated suite uses (by secret size).
fn exporter(ems: &[u8], label: &[u8], ctx: &[u8], len: usize) -> Vec<u8> {
    match ems.len() {
        32 => tls13_exporter::<Sha256>(64, ems, label, ctx, len),
        48 => tls13_exporter::<Sha384>(128, ems, label, ctx, len),
        n => panic!("unexpected exporter secret length {n}"),
    }
}

const A: &str = "096d9bbdc14ea3c45ddff4fbdda1d8afe66d13a693372f1c55580bc26d3772c4";
const B: &str = "0eec018cb415635401c3e52262d5474641238c5035ea7ec02d942ce581864039";

/// Fixed vectors, computed independently (Python hashlib/hmac, RFC 8446 7.5):
/// exporter secret and the two WireGuard keys in, preshared key and link id out.
#[test]
fn fixed_vectors() {
    for (ems, psk, id) in [
        (
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "c87c7a2ae09d09524784623c36c2428eafa106355b5404fc124bd6820e175435",
            "a9070efb105c19eb81a52a44a2a0f0b9",
        ),
        (
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
             202122232425262728292a2b2c2d2e2f",
            "ec9b5debfe445fd6ec1f99e598ea7a45413356c30e9a5e44b74cdca7f44ffc3c",
            "aeb412556f9d460d71a3443f87bdbb47",
        ),
    ] {
        let ems = unhex(ems);
        for (ours, theirs) in [(key(A), key(B)), (key(B), key(A))] {
            let got = exporter(&ems, WG_PSK_LABEL, &psk_context(&ours, &theirs), 32);
            assert_eq!(got, unhex(psk), "psk, secret of {} bytes", ems.len());
        }
        assert_eq!(exporter(&ems, WG_LINK_ID_LABEL, b"", 16), unhex(id), "link id");
    }
}

/// Both ends pass the same context whichever key is theirs, and it is the two
/// keys in byte order.
#[test]
fn the_context_is_the_sorted_keys_from_either_end() {
    let (a, b) = (key(A), key(B));
    assert_eq!(psk_context(&a, &b), psk_context(&b, &a));
    assert_eq!(&psk_context(&b, &a)[..32], &a[..], "the lower key comes first");
    assert_ne!(psk_context(&a, &a), psk_context(&a, &b));
}

/// The literals are part of the protocol: a rename breaks every peer.
#[test]
fn labels_are_frozen() {
    assert_eq!(WG_PSK_LABEL, b"tunlion-wg-psk-v1");
    assert_eq!(WG_LINK_ID_LABEL, b"tunlion-wg-link-id-v1");
}

#[derive(Debug, Default)]
struct Secrets(Mutex<Vec<(String, Vec<u8>)>>);

impl rustls::KeyLog for Secrets {
    fn log(&self, label: &str, _client_random: &[u8], secret: &[u8]) {
        self.0.lock().unwrap().push((label.to_string(), secret.to_vec()));
    }
}

/// A real direct-link QUIC connection: both ends export the same key with the
/// keys in either order, it is the RFC exporter of the session's own exporter
/// secret (so the fixed vectors describe what runs), and a second connection
/// gives a different key and link id.
#[tokio::test]
async fn both_ends_of_a_hybrid_link_derive_the_same_key() {
    let provider = Arc::new(filament_signal::hybrid_kx::peer_provider());
    let log = Arc::new(Secrets::default());
    let mut crypto = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(filament_signal::hybrid_kx::PEER_VERSIONS)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(crate::direct::handshake::AcceptAnyCert(provider)))
        .with_no_client_auth();
    crypto.alpn_protocols = vec![crate::direct::ALPN.to_vec()];
    crypto.key_log = log.clone();
    let client = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(crypto).unwrap(),
    ));

    let acc = quinn::Endpoint::server(crate::direct::server_config().unwrap(), "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = acc.local_addr().unwrap();
    let dial = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let connect = |client: quinn::ClientConfig| {
        let (dial, acc) = (dial.clone(), acc.clone());
        async move {
            tokio::join!(
                async { dial.connect_with(client, addr, "filament-direct").unwrap().await.unwrap() },
                async { acc.accept().await.unwrap().await.unwrap() },
            )
        }
    };
    let (d, a) = tokio::time::timeout(std::time::Duration::from_secs(20), connect(client.clone()))
        .await
        .expect("handshake within 20 s");
    assert_eq!(
        crate::direct::negotiated_group(&d),
        Some(rustls::NamedGroup::X25519MLKEM768),
        "the key rests on the hybrid group"
    );

    let (ka, kb) = (key(A), key(B));
    let at_dialer = WgPsk::export(&d, &ka, &kb).unwrap();
    let at_acceptor = WgPsk::export(&a, &kb, &ka).unwrap();
    assert_eq!(at_dialer.bytes(), at_acceptor.bytes(), "both ends agree");
    assert_eq!(link_id(&d).unwrap(), link_id(&a).unwrap(), "both ends name the link alike");
    assert_ne!(&link_id(&d).unwrap()[..], &at_dialer.bytes()[..16], "the id is not the key");

    let ems = log
        .0
        .lock()
        .unwrap()
        .iter()
        .find(|(l, _)| l == "EXPORTER_SECRET")
        .map(|(_, s)| s.clone())
        .expect("rustls logs the exporter secret");
    assert_eq!(
        exporter(&ems, WG_PSK_LABEL, &psk_context(&ka, &kb), 32),
        at_dialer.bytes().to_vec(),
        "the export is RFC 8446 7.5 over this label and context"
    );

    let (d2, a2) = tokio::time::timeout(std::time::Duration::from_secs(20), connect(client))
        .await
        .expect("second handshake within 20 s");
    let again = WgPsk::export(&d2, &ka, &kb).unwrap();
    assert_ne!(again.bytes(), at_dialer.bytes(), "a new connection rotates the key");
    assert_ne!(link_id(&d2).unwrap(), link_id(&d).unwrap());
    assert_eq!(again.bytes(), WgPsk::export(&a2, &kb, &ka).unwrap().bytes());
}
