//! The named-services front door: `http://jellyfin` with no port.
//!
//! A peer that resolves a service name gets its device's overlay address
//! (`dns::Zone::lookup`). A browser then connects to port 80 (or 443 for
//! `https://`). The daemon serves those two ports on its overlay address
//! itself, through the overlay capture (`L3::capture_listen`), in front of
//! anything the host has on them. The door reads which service was asked for
//! (the HTTP `Host` header, or the TLS ClientHello's server name), decides
//! whether the peer may use it, and splices the connection to the service's
//! local target, or answers with one sentence saying why not. Nothing hangs:
//! every refusal is an answer (HTTP) or a close (TLS).
//!
//! One decision each:
//! - which service a name means: [`dns::Zone::lookup`];
//! - where an implied-port connection goes: [`route`] (pure);
//! - whether the peer may use the service: the engine, through
//!   [`access_gate::decide_in`], asked per connection and again whenever the
//!   access store changes, so a revoked grant, a stop or a lockdown ends a
//!   live connection.

use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::dns::{self, Lookup, Svc, Zone};
use super::gate::HostAccess;
use crate::access_gate::{self, Verdict};

/// The ports the door serves: plain HTTP and TLS.
pub use crate::services_view::{HTTP_PORT, TLS_PORT};

/// The most a request head (or a ClientHello) may take before it names its
/// service. Browsers send a few hundred bytes to a few KiB.
const HEAD_MAX: usize = 16 * 1024;
/// How long a client may take to say which service it wants.
const HEAD_WITHIN: Duration = Duration::from_secs(10);
/// How long the local target may take to accept.
const CONNECT_WITHIN: Duration = Duration::from_secs(10);
/// The most connections one peer device holds at the door at once; past
/// this a new one is closed at once (what an undecided connection may cost
/// is bounded per key, as every captured-port server must).
pub const PER_PEER: usize = 64;

/// The open connections per peer key, released when a connection ends.
#[derive(Clone, Default)]
pub struct Held(Arc<std::sync::Mutex<std::collections::HashMap<[u8; 32], usize>>>);

/// One held connection: counted while it lives.
pub struct Slot(Held, [u8; 32]);

impl Held {
    /// A slot for `peer`, or `None` when it already holds [`PER_PEER`].
    pub fn take(&self, peer: [u8; 32]) -> Option<Slot> {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let n = m.entry(peer).or_default();
        if *n >= PER_PEER {
            return None;
        }
        *n += 1;
        Some(Slot(self.clone(), peer))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut m = (self.0).0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = m.get_mut(&self.1) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                m.remove(&self.1);
            }
        }
    }
}

/// What the first bytes of a connection name.
#[derive(Debug, PartialEq, Eq)]
pub enum Head {
    /// The host a request or a ClientHello names, lower-case, no port.
    Names(String),
    /// Not enough bytes yet.
    NeedMore,
    /// HTTP with no `Host`, a ClientHello with no server name, or bytes that
    /// are neither.
    Nameless,
}

/// Read the host an HTTP request head names. Pure.
pub fn http_host(buf: &[u8]) -> Head {
    let Some(end) = find(buf, b"\r\n\r\n") else {
        return if buf.len() >= HEAD_MAX { Head::Nameless } else { Head::NeedMore };
    };
    let Ok(text) = std::str::from_utf8(&buf[..end]) else { return Head::Nameless };
    for line in text.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                return host_name(v.trim()).map(Head::Names).unwrap_or(Head::Nameless);
            }
        }
    }
    Head::Nameless
}

/// `jellyfin`, `jellyfin:80`, `[fd00::1]:80` -> the name without a port. An
/// address literal names no service: `None`.
fn host_name(v: &str) -> Option<String> {
    if v.starts_with('[') {
        return None;
    }
    let name = match v.rsplit_once(':') {
        Some((h, p)) if p.bytes().all(|c| c.is_ascii_digit()) => h,
        _ => v,
    };
    let name = dns::canonical(name);
    (!name.is_empty() && name.parse::<IpAddr>().is_err()).then_some(name)
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Read the server name a TLS ClientHello names (RFC 8446 4.1.2, RFC 6066 3).
/// Every read is bounds-checked. Pure.
pub fn tls_server_name(buf: &[u8]) -> Head {
    // Record header: type 22 (handshake), version, length.
    if buf.is_empty() {
        return Head::NeedMore;
    }
    if buf[0] != 22 {
        return Head::Nameless;
    }
    if buf.len() < 5 {
        return Head::NeedMore;
    }
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if buf.len() < 5 + rec_len {
        return if 5 + rec_len > HEAD_MAX { Head::Nameless } else { Head::NeedMore };
    }
    let hs = &buf[5..5 + rec_len];
    client_hello_sni(hs).map(Head::Names).unwrap_or(Head::Nameless)
}

fn client_hello_sni(hs: &[u8]) -> Option<String> {
    let mut r = Reader(hs);
    if r.u8()? != 1 {
        return None; // not a ClientHello
    }
    let len = r.u24()? as usize;
    let mut r = Reader(r.take(len)?);
    r.take(2 + 32)?; // legacy_version, random
    let sid = r.u8()? as usize;
    r.take(sid)?;
    let suites = r.u16()? as usize;
    r.take(suites)?;
    let comp = r.u8()? as usize;
    r.take(comp)?;
    let ext_len = r.u16()? as usize;
    let mut ext = Reader(r.take(ext_len)?);
    while !ext.0.is_empty() {
        let ty = ext.u16()?;
        let len = ext.u16()? as usize;
        let body = ext.take(len)?;
        if ty != 0 {
            continue;
        }
        let mut list = Reader(body);
        let list_len = list.u16()? as usize;
        let mut list = Reader(list.take(list_len)?);
        while !list.0.is_empty() {
            let kind = list.u8()?;
            let n = list.u16()? as usize;
            let name = list.take(n)?;
            if kind == 0 {
                return host_name(std::str::from_utf8(name).ok()?);
            }
        }
    }
    None
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
    fn u24(&mut self) -> Option<u32> {
        self.take(3).map(|b| u32::from_be_bytes([0, b[0], b[1], b[2]]))
    }
}

/// Where a connection to the door goes.
#[derive(Debug, PartialEq, Eq)]
pub enum Route {
    /// To this device's service `service` on `port`.
    Forward { service: String, port: u16 },
    /// Answered with `status` and one sentence; nothing is forwarded.
    Refuse { status: u16, sentence: String },
}

/// THE implied-port decision: the service on this device (`me`, its overlay
/// v6 address) that `host` names, and whether the peer may use it (`may`,
/// the engine's verdict for a connect to a named service). A name that means
/// nothing here is answered with the services the peer may use on this
/// device. Pure.
pub fn route(host: Option<&str>, zone: &Zone, me: Ipv6Addr, may: &dyn Fn(&Svc) -> Verdict) -> Route {
    let Some(host) = host else {
        return Route::Refuse {
            status: 400,
            sentence: format!("Ask for a service by its name, for example http://{}", first_usable(zone, me, may).unwrap_or_else(|| "jellyfin".into())),
        };
    };
    match zone.lookup(host) {
        Lookup::Service(e, s) if e.v6 == me => {
            let v = may(s);
            if v.allowed {
                Route::Forward { service: s.name.clone(), port: crate::services_view::implied_port(HTTP_PORT, s) }
            } else {
                Route::Refuse { status: 403, sentence: sentence(&v.text(&s.name)) }
            }
        }
        Lookup::Service(e, _) => Route::Refuse {
            status: 421,
            sentence: format!("{host} is served by {}, not by this device.", e.name),
        },
        Lookup::Ambiguous => Route::Refuse {
            status: 404,
            sentence: match zone.own().map(|e| e.name.as_str()).filter(|n| !n.is_empty()) {
                Some(here) => format!("More than one device shares {host}: add the device to the name, for example {host}.{here}."),
                None => format!("More than one device shares {host}: add the device's name after it."),
            },
        },
        _ => {
            let usable = usable(zone, me, may);
            let sentence = if usable.is_empty() {
                format!("{host} is not a service this device shares with you.")
            } else {
                format!("{host} is not a service this device shares with you. You can use: {}.", usable.join(", "))
            };
            Route::Refuse { status: 404, sentence }
        }
    }
}

/// A verdict's text as a sentence: a capital and a full stop.
fn sentence(text: &str) -> String {
    let mut s = text.to_string();
    if let Some(c) = s.get(..1) {
        s.replace_range(..1, &c.to_uppercase());
    }
    if !s.ends_with('.') {
        s.push('.');
    }
    s
}

/// The names of this device's services the peer may use, as the zone
/// answers them.
fn usable(zone: &Zone, me: Ipv6Addr, may: &dyn Fn(&Svc) -> Verdict) -> Vec<String> {
    zone.service_names()
        .into_iter()
        .filter(|(_, e, s)| e.v6 == me && may(s).allowed)
        .map(|(n, _, _)| n)
        .collect()
}

fn first_usable(zone: &Zone, me: Ipv6Addr, may: &dyn Fn(&Svc) -> Verdict) -> Option<String> {
    usable(zone, me, may).into_iter().next()
}

/// The HTTP answer for a refusal: the sentence, as plain text.
pub fn http_refusal(status: u16, sentence: &str) -> Vec<u8> {
    let reason = match status {
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        408 => "Request Timeout",
        421 => "Misdirected Request",
        _ => "Bad Gateway",
    };
    let body = format!("{sentence}\n");
    format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

// ------------------------------------------------------------------ serving --

/// What the door needs from the daemon: the access inputs, the names served,
/// this device's address, who a source address is, where a service's port
/// is served locally, and a signal that the access store changed.
#[derive(Clone)]
pub struct Door {
    pub access: Arc<dyn Fn() -> HostAccess + Send + Sync>,
    pub zone: Arc<dyn Fn() -> Zone + Send + Sync>,
    pub me: Ipv6Addr,
    pub device_at: Arc<dyn Fn(IpAddr) -> Option<[u8; 32]> + Send + Sync>,
    /// The local target a published port is served at (`host:port`).
    pub target: Arc<dyn Fn(u16) -> String + Send + Sync>,
    pub changed: tokio::sync::watch::Receiver<u64>,
    /// Connections held per peer key.
    pub held: Held,
}

impl Door {
    /// The engine's verdict for `peer` connecting to this device's service
    /// `svc`, now: the question a connection to the shared port itself is
    /// asked (the door relays to the service's local target, as `expose`
    /// does, so it is a localhost port: its share's grant, or a shell; never
    /// the LAN rule).
    fn verdict(&self, peer: &[u8; 32], svc: &Svc) -> Verdict {
        let a = (self.access)();
        let (Some(store), Some(me)) = (a.store.as_deref(), a.self_key.as_ref()) else {
            return Verdict::refused(tunlion_access::Reason::FailClosed);
        };
        access_gate::decide_in(
            store,
            &a.local,
            me,
            peer,
            &tunlion_access::Ask::Connect(tunlion_access::Service::Loopback(svc.port)),
            a.now_utc,
        )
    }

    /// Serve one port's listener until it fails.
    pub async fn serve(self, port: u16, listener: Box<dyn crate::mesh::MeshListener>) {
        loop {
            let Ok((stream, src)) = listener.accept().await else { return };
            let door = self.clone();
            tokio::spawn(async move { door.one(port, stream, src).await });
        }
    }

    async fn one(self, port: u16, mut stream: Box<dyn crate::mesh::MeshStream>, src: IpAddr) {
        let tls = port == TLS_PORT;
        let src = match src {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
            v4 => v4,
        };
        let Some(peer) = (self.device_at)(src) else { return };
        let Some(_slot) = self.held.take(peer) else { return };
        let mut buf = Vec::with_capacity(2048);
        let head = tokio::time::timeout(HEAD_WITHIN, async {
            let mut chunk = [0u8; 2048];
            loop {
                let head = if tls { tls_server_name(&buf) } else { http_host(&buf) };
                if head != Head::NeedMore {
                    return head;
                }
                match stream.read(&mut chunk).await {
                    Ok(0) | Err(_) => return Head::Nameless,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            }
        })
        .await;
        let head = match head {
            Ok(h) => h,
            Err(_) => {
                if !tls {
                    let _ = stream.write_all(&http_refusal(408, "The request did not name a service in time.")).await;
                }
                return;
            }
        };
        let host = match &head {
            Head::Names(h) => Some(h.as_str()),
            _ => None,
        };
        let zone = (self.zone)();
        let may = |svc: &Svc| self.verdict(&peer, svc);
        let (service, svc_port) = match route(host, &zone, self.me, &may) {
            Route::Forward { service, port } => (service, port),
            Route::Refuse { status, sentence } => {
                if !tls {
                    let _ = stream.write_all(&http_refusal(status, &sentence)).await;
                }
                let _ = stream.shutdown().await;
                return;
            }
        };
        let target = (self.target)(svc_port);
        let up = tokio::time::timeout(CONNECT_WITHIN, tokio::net::TcpStream::connect(&target)).await;
        let Ok(Ok(mut up)) = up else {
            if !tls {
                let _ = stream
                    .write_all(&http_refusal(502, &format!("{service} is shared, but nothing answers on its port on this device.")))
                    .await;
            }
            return;
        };
        if up.write_all(&buf).await.is_err() {
            return;
        }
        // Spliced until either side ends, or the peer may no longer use the
        // service: a revoked grant, a stop or a rename, lockdown.
        let mut changed = self.changed.clone();
        let mut lockdown = crate::access_gate::lockdown_generation();
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        let splice = tokio::io::copy_bidirectional(&mut stream, &mut up);
        tokio::pin!(splice);
        loop {
            tokio::select! {
                _ = &mut splice => return,
                r = changed.changed() => if r.is_err() { return },
                _ = tick.tick() => {
                    // Lockdown is a local switch, not a store change.
                    let now = crate::access_gate::lockdown_generation();
                    if now == lockdown { continue }
                    lockdown = now;
                }
            }
            if !self.still_serves(&peer, &service, svc_port) {
                return;
            }
        }
    }

    /// Does this device still serve `service` on `port`, and may `peer` still
    /// use it? The same two decisions [`route`] rests on.
    fn still_serves(&self, peer: &[u8; 32], service: &str, port: u16) -> bool {
        let zone = (self.zone)();
        zone.services().iter().find(|s| s.device == self.me && s.name == service && s.port == port).is_some_and(|s| self.verdict(peer, s).allowed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::dns::{Entry, Svc};

    fn v6(n: u16) -> Ipv6Addr {
        Ipv6Addr::new(0xfdf1, 0x1af7, 0xc30d, 1, 0, 0, 0, n)
    }

    fn zone() -> Zone {
        Zone::new(Some("m"), [Entry { name: "mac".into(), v6: v6(2), v4: None }], &Default::default())
            .with_own(Some(Entry { name: "home-nas".into(), v6: v6(1), v4: None }))
            .with_services([
                Svc { name: "jellyfin".into(), device: v6(1), port: 8096 },
                Svc { name: "grafana".into(), device: v6(1), port: 3000 },
                Svc { name: "notes".into(), device: v6(2), port: 8080 },
            ])
    }

    fn only(allowed: &'static [&'static str]) -> impl Fn(&Svc) -> Verdict {
        move |s: &Svc| {
            if allowed.contains(&s.name.as_str()) {
                Verdict { allowed: true, reason: tunlion_access::Reason::Grant, until: None, ended: None, ended_on: None, rule: None }
            } else {
                Verdict::refused(tunlion_access::Reason::NoGrant)
            }
        }
    }

    #[test]
    fn the_host_header_names_the_service_and_the_port_is_implied() {
        let head = b"GET / HTTP/1.1\r\nUser-Agent: x\r\nHost: Jellyfin:80\r\n\r\n";
        assert_eq!(http_host(head), Head::Names("jellyfin".into()));
        assert_eq!(http_host(b"GET / HTTP/1.1\r\nHost: jellyf"), Head::NeedMore);
        assert_eq!(http_host(b"GET / HTTP/1.0\r\n\r\n"), Head::Nameless);
        assert_eq!(http_host(b"GET / HTTP/1.1\r\nHost: [fdf1::1]:80\r\n\r\n"), Head::Nameless);
        let z = zone();
        assert_eq!(
            route(Some("jellyfin"), &z, v6(1), &only(&["jellyfin"])),
            Route::Forward { service: "jellyfin".into(), port: 8096 }
        );
        assert_eq!(
            route(Some("jellyfin.home-nas.m"), &z, v6(1), &only(&["jellyfin"])),
            Route::Forward { service: "jellyfin".into(), port: 8096 }
        );
    }

    #[test]
    fn a_refusal_is_one_sentence() {
        let z = zone();
        assert_eq!(
            route(Some("jellyfin"), &z, v6(1), &only(&[])),
            Route::Refuse { status: 403, sentence: "Jellyfin refused: no grant allows it.".into() }
        );
        assert_eq!(
            route(Some("plex"), &z, v6(1), &only(&["grafana"])),
            Route::Refuse { status: 404, sentence: "plex is not a service this device shares with you. You can use: grafana.".into() }
        );
        assert_eq!(
            route(Some("notes"), &z, v6(1), &only(&["notes"])),
            Route::Refuse { status: 421, sentence: "notes is served by mac, not by this device.".into() }
        );
        let r = http_refusal(403, "Jellyfin refused: no grant allows it.");
        let text = String::from_utf8(r).unwrap();
        assert!(text.starts_with("HTTP/1.1 403 Forbidden\r\n") && text.ends_with("\r\n\r\nJellyfin refused: no grant allows it.\n"));
    }

    fn client_hello(name: &str) -> Vec<u8> {
        let mut sni = Vec::new();
        let n = name.as_bytes();
        sni.extend_from_slice(&((n.len() + 3) as u16).to_be_bytes());
        sni.push(0);
        sni.extend_from_slice(&(n.len() as u16).to_be_bytes());
        sni.extend_from_slice(n);
        let mut ext = Vec::new();
        ext.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]); // supported_versions
        ext.extend_from_slice(&0u16.to_be_bytes());
        ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        ext.extend_from_slice(&sni);
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[7u8; 32]);
        body.push(0);
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        body.extend_from_slice(&[0x01, 0x00]);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);
        let mut hs = vec![1];
        hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(&body);
        let mut rec = vec![22, 3, 1];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn the_tls_server_name_names_the_service() {
        let hello = client_hello("grafana.home-nas");
        assert_eq!(tls_server_name(&hello), Head::Names("grafana.home-nas".into()));
        for cut in 0..hello.len() {
            assert_eq!(tls_server_name(&hello[..cut]), Head::NeedMore, "cut at {cut}");
        }
        assert_eq!(tls_server_name(b"GET / HTTP/1.1\r\n"), Head::Nameless);
        // Garbage inside a well-framed record never panics and names nothing.
        let mut bad = hello.clone();
        for i in 5..bad.len() {
            bad[i] = 0xff;
            let _ = tls_server_name(&bad);
        }
    }

    #[test]
    fn a_peer_holds_a_bounded_number_of_connections() {
        let held = Held::default();
        let slots: Vec<Slot> = (0..PER_PEER).map(|_| held.take([1; 32]).expect("under the bound")).collect();
        assert!(held.take([1; 32]).is_none(), "past the bound a new connection is refused");
        assert!(held.take([2; 32]).is_some(), "the bound is per peer");
        drop(slots);
        assert!(held.take([1; 32]).is_some(), "a connection that ends frees its slot");
    }
}
