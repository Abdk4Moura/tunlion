//! One TURN allocation's control transactions and its ChannelData framing.
//!
//! The `turn` crate's own client (`turn::client::Client`) is not used: its data
//! path awaits a mutex per packet and sends Send indications until a binding is
//! ready (docs/design/quic-over-turn.md, 4.1). Only its message types are.
//!
//! Transactions are sequential: one request in flight at a time, retransmitted
//! on [`RTO`]. Anything that arrives while a transaction waits and is not its
//! answer (ChannelData, a Data indication) is queued for [`TurnClient::recv`],
//! so data is never lost to a transaction.

use std::collections::VecDeque;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use tokio::net::UdpSocket;
use webrtc::stun::agent::TransactionId;
use webrtc::stun::attributes::{ATTR_NONCE, ATTR_REALM, ATTR_USERNAME};
use webrtc::stun::error_code::ErrorCodeAttribute;
use webrtc::stun::fingerprint::FINGERPRINT;
use webrtc::stun::integrity::MessageIntegrity;
use webrtc::stun::message::{
    Getter, Message, MessageType, Method, Setter, CLASS_ERROR_RESPONSE, CLASS_INDICATION,
    CLASS_REQUEST, CLASS_SUCCESS_RESPONSE, METHOD_ALLOCATE, METHOD_CHANNEL_BIND,
    METHOD_CREATE_PERMISSION, METHOD_DATA, METHOD_REFRESH,
};
use webrtc::stun::textattrs::TextAttribute;
use webrtc::stun::xoraddr::XorMappedAddress;
use webrtc::turn::proto::channum::{ChannelNumber, MIN_CHANNEL_NUMBER};
use webrtc::turn::proto::data::Data;
use webrtc::turn::proto::dontfrag::DontFragmentAttr;
use webrtc::turn::proto::lifetime::Lifetime;
use webrtc::turn::proto::peeraddr::PeerAddress;
use webrtc::turn::proto::relayaddr::RelayedAddress;
use webrtc::turn::proto::reqtrans::RequestedTransport;
use webrtc::turn::proto::PROTO_UDP;

/// Retransmission schedule for one request: the wait before each resend, then
/// the last wait before the transaction gives up (5.75 s in all).
pub const RTO: [Duration; 5] = [
    Duration::from_millis(250),
    Duration::from_millis(500),
    Duration::from_millis(1000),
    Duration::from_millis(2000),
    Duration::from_millis(2000),
];

/// The first channel number this client hands out.
pub const FIRST_CHANNEL: u16 = MIN_CHANNEL_NUMBER;

/// ChannelData header: channel number and length, two bytes each.
pub const CHANNEL_DATA_HEADER: usize = 4;

/// Inbound packets held while a transaction waits. Past this the oldest go,
/// as a full UDP socket buffer would drop them.
const INBOUND_MAX: usize = 4096;

/// The long-term credential `/api/config` hands out.
#[derive(Clone)]
pub struct Credentials {
    pub username: String,
    pub password: String,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The password is a credential: never in a log line.
        f.debug_struct("Credentials")
            .field("username", &self.username)
            .finish_non_exhaustive()
    }
}

/// Why a transaction failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TurnError {
    /// The server answered with an error code (RFC 8656 section 19).
    Refused {
        method: &'static str,
        code: u16,
        reason: String,
    },
    /// No answer after every retransmission.
    Timeout { method: &'static str },
    /// The socket failed.
    Io(String),
    /// The socket's 5-tuple to the server is gone: the host no longer has
    /// the local address it sent from, so the allocation, which belongs to
    /// that 5-tuple (RFC 8656), cannot be reached again from it.
    Moved(String),
    /// An answer we could not read, or one that failed its integrity check.
    Protocol(String),
}

impl TurnError {
    /// The error code when the server refused.
    pub fn code(&self) -> Option<u16> {
        match self {
            TurnError::Refused { code, .. } => Some(*code),
            _ => None,
        }
    }
}

impl fmt::Display for TurnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TurnError::Refused {
                method,
                code,
                reason,
            } if reason.is_empty() => write!(f, "{method}: refused {code}"),
            TurnError::Refused {
                method,
                code,
                reason,
            } => write!(f, "{method}: refused {code} ({reason})"),
            TurnError::Timeout { method } => write!(f, "{method}: no answer"),
            TurnError::Io(e) => write!(f, "TURN socket: {e}"),
            TurnError::Moved(e) => write!(f, "TURN socket: {e} (the local address is gone)"),
            TurnError::Protocol(e) => write!(f, "TURN answer: {e}"),
        }
    }
}

impl std::error::Error for TurnError {}

fn proto(e: impl fmt::Display) -> TurnError {
    TurnError::Protocol(e.to_string())
}

fn io(e: impl fmt::Display) -> TurnError {
    TurnError::Io(e.to_string())
}

/// What an Allocate granted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Allocation {
    /// The relayed transport address: what peers send to.
    pub relayed: SocketAddr,
    /// Our address as the server saw it.
    pub mapped: Option<SocketAddr>,
    pub lifetime: Duration,
    /// The server accepted DONT-FRAGMENT.
    pub dont_fragment: bool,
}

/// A packet that came through the allocation from a peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Inbound {
    /// ChannelData on a channel this client bound.
    Channel { channel: u16, data: Vec<u8> },
    /// A Data indication: from a peer we hold a permission for but no channel.
    Indication { from: SocketAddr, data: Vec<u8> },
}

/// Encode one ChannelData message. Over UDP no padding is added (RFC 8656
/// section 12.5: padding is required only over a stream).
pub fn encode_channel_data(channel: u16, data: &[u8], out: &mut Vec<u8>) {
    out.clear();
    out.reserve(CHANNEL_DATA_HEADER + data.len());
    out.extend_from_slice(&channel.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

/// Decode a ChannelData message: `(channel, payload)`, or `None` when `buf` is
/// not one (a STUN message starts with two zero bits; ChannelData numbers are
/// 0x4000 to 0x7FFF).
pub fn decode_channel_data(buf: &[u8]) -> Option<(u16, &[u8])> {
    if buf.len() < CHANNEL_DATA_HEADER {
        return None;
    }
    let channel = u16::from_be_bytes([buf[0], buf[1]]);
    if !ChannelNumber(channel).valid() {
        return None;
    }
    let len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    buf.get(CHANNEL_DATA_HEADER..CHANNEL_DATA_HEADER + len)
        .map(|d| (channel, d))
}

/// The long-term auth state learned from the server's first 401.
struct Auth {
    realm: String,
    nonce: String,
    integrity: MessageIntegrity,
}

/// The long-term credential and what the server told us about it (realm and
/// nonce): builds authenticated requests and reads their answers. Shared by
/// [`TurnClient`] and the relay socket's control task, which own the I/O.
pub struct Session {
    creds: Credentials,
    auth: Option<Auth>,
}

impl Session {
    pub fn new(creds: Credentials) -> Session {
        Session { creds, auth: None }
    }

    /// A request with a fresh transaction id, authenticated once the server
    /// has told us its realm and nonce.
    pub fn build(
        &self,
        method: Method,
        attrs: &[Box<dyn Setter + Send>],
    ) -> Result<Message, TurnError> {
        let mut m = Message::new();
        m.build(&[]).map_err(proto)?;
        TransactionId::new().add_to(&mut m).map_err(proto)?;
        MessageType::new(method, CLASS_REQUEST)
            .add_to(&mut m)
            .map_err(proto)?;
        for a in attrs {
            a.add_to(&mut m).map_err(proto)?;
        }
        if let Some(a) = &self.auth {
            TextAttribute::new(ATTR_USERNAME, self.creds.username.clone())
                .add_to(&mut m)
                .map_err(proto)?;
            TextAttribute::new(ATTR_REALM, a.realm.clone())
                .add_to(&mut m)
                .map_err(proto)?;
            TextAttribute::new(ATTR_NONCE, a.nonce.clone())
                .add_to(&mut m)
                .map_err(proto)?;
            a.integrity.add_to(&mut m).map_err(proto)?;
        }
        FINGERPRINT.add_to(&mut m).map_err(proto)?;
        Ok(m)
    }

    /// Read the answer to a request. `Ok(Some(msg))`: success, integrity
    /// checked. `Ok(None)`: send the request again, built anew (a 401 taught
    /// us the realm and nonce, or a 438 a fresh nonce; at most twice per
    /// request, counted in `retries`). `Err`: refused or unreadable.
    /// A session for a new allocation under the same credential that keeps
    /// the realm and nonce this one learned: its first request is
    /// authenticated, with no round spent on a 401 (a stale nonce still
    /// draws a 438 and one more try).
    pub fn carried(&self) -> Session {
        Session {
            creds: self.creds.clone(),
            auth: self.auth.as_ref().map(|a| Auth {
                realm: a.realm.clone(),
                nonce: a.nonce.clone(),
                integrity: a.integrity.clone(),
            }),
        }
    }

    pub fn answer(
        &mut self,
        method: Method,
        res: Message,
        retries: &mut u8,
    ) -> Result<Option<Message>, TurnError> {
        let name = method_name(method);
        if res.typ.class == CLASS_SUCCESS_RESPONSE {
            if let Some(a) = &self.auth {
                let mut checked = res.clone();
                a.integrity
                    .check(&mut checked)
                    .map_err(|e| proto(format!("{name}: integrity: {e}")))?;
            }
            return Ok(Some(res));
        }
        let mut code = ErrorCodeAttribute::default();
        code.get_from(&res).map_err(proto)?;
        let reason = String::from_utf8_lossy(&code.reason).into_owned();
        let c = code.code.0;
        let fresh_nonce = TextAttribute::get_from_as(&res, ATTR_NONCE)
            .ok()
            .map(|n| n.text);
        let want_auth = c == 401 && self.auth.is_none();
        if (want_auth || c == 438) && *retries < 2 {
            if let Some(nonce) = fresh_nonce {
                let realm = match TextAttribute::get_from_as(&res, ATTR_REALM) {
                    Ok(r) => r.text,
                    Err(_) => self
                        .auth
                        .as_ref()
                        .map(|a| a.realm.clone())
                        .unwrap_or_default(),
                };
                let integrity = MessageIntegrity::new_long_term_integrity(
                    self.creds.username.clone(),
                    realm.clone(),
                    self.creds.password.clone(),
                );
                self.auth = Some(Auth {
                    realm,
                    nonce,
                    integrity,
                });
                *retries += 1;
                return Ok(None);
            }
        }
        Err(TurnError::Refused {
            method: name,
            code: c,
            reason,
        })
    }
}

/// A Data indication's peer address and payload, or `None` when `buf` is not one.
pub fn parse_data_indication(buf: &[u8]) -> Option<(SocketAddr, Vec<u8>)> {
    let mut m = Message::new();
    m.unmarshal_binary(buf).ok()?;
    if m.typ.method != METHOD_DATA || m.typ.class != CLASS_INDICATION {
        return None;
    }
    let mut from = PeerAddress::default();
    let mut data = Data::default();
    from.get_from(&m).ok()?;
    data.get_from(&m).ok()?;
    Some((SocketAddr::new(from.ip, from.port), data.0))
}

/// A response to a request (success or error), or `None`.
pub fn parse_response(buf: &[u8]) -> Option<Message> {
    let mut m = Message::new();
    m.unmarshal_binary(buf).ok()?;
    (m.typ.class == CLASS_SUCCESS_RESPONSE || m.typ.class == CLASS_ERROR_RESPONSE).then_some(m)
}

/// The attributes of a ChannelBind request.
pub fn channel_bind_attrs(channel: u16, peer: SocketAddr) -> Vec<Box<dyn Setter + Send>> {
    vec![
        Box::new(ChannelNumber(channel)),
        Box::new(PeerAddress {
            ip: peer.ip(),
            port: peer.port(),
        }),
    ]
}

/// The attributes of a CreatePermission request.
pub fn permission_attrs(peers: &[IpAddr]) -> Vec<Box<dyn Setter + Send>> {
    peers
        .iter()
        .map(|ip| Box::new(PeerAddress { ip: *ip, port: 0 }) as Box<dyn Setter + Send>)
        .collect()
}

/// The lifetime a Refresh or Allocate answer granted.
pub fn granted_lifetime(res: &Message) -> Option<Duration> {
    let mut l = Lifetime::default();
    l.get_from(res).ok().map(|_| l.0)
}

/// The name of a request method, for errors.
pub fn method_name(m: Method) -> &'static str {
    match m {
        METHOD_ALLOCATE => "Allocate",
        METHOD_REFRESH => "Refresh",
        METHOD_CREATE_PERMISSION => "CreatePermission",
        METHOD_CHANNEL_BIND => "ChannelBind",
        _ => "TURN request",
    }
}

/// One allocation's client. Owns its socket, connected to the TURN server.
pub struct TurnClient {
    sock: UdpSocket,
    server: SocketAddr,
    session: Session,
    inbound: VecDeque<Inbound>,
    buf: Vec<u8>,
    out: Vec<u8>,
}

impl TurnClient {
    /// Bind an ephemeral UDP socket and connect it to `server`.
    pub async fn connect(server: SocketAddr, creds: Credentials) -> Result<TurnClient, TurnError> {
        let bind: SocketAddr = if server.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        }
        .parse()
        .expect("literal");
        let sock = UdpSocket::bind(bind).await.map_err(io)?;
        sock.connect(server).await.map_err(io)?;
        Ok(TurnClient {
            sock,
            server,
            session: Session::new(creds),
            inbound: VecDeque::new(),
            buf: vec![0; 65_536],
            out: Vec::new(),
        })
    }

    pub fn server(&self) -> SocketAddr {
        self.server
    }

    /// Replace the credential (a fresh `/api/config`). The server keeps the
    /// username an allocation was made with, so this is for a NEW allocation.
    pub fn set_credentials(&mut self, creds: Credentials) {
        self.session = Session::new(creds);
    }

    /// Use `session` (`Session::carried`) for the requests from here on.
    pub fn set_session(&mut self, session: Session) {
        self.session = session;
    }

    /// Give up the socket and the authenticated session (after an Allocate),
    /// with any peer packets that arrived during the transactions: the relay
    /// socket carries on with them.
    pub fn into_parts(self) -> (UdpSocket, Session, Vec<Inbound>) {
        (self.sock, self.session, self.inbound.into())
    }

    /// Allocate a UDP relay. With `dont_fragment`, ask for DONT-FRAGMENT; a
    /// server that does not support it refuses with 420 and the caller decides.
    pub async fn allocate(
        &mut self,
        dont_fragment: bool,
        lifetime: Option<Duration>,
    ) -> Result<Allocation, TurnError> {
        let mut attrs: Vec<Box<dyn Setter + Send>> = vec![Box::new(RequestedTransport {
            protocol: PROTO_UDP,
        })];
        if dont_fragment {
            attrs.push(Box::new(DontFragmentAttr));
        }
        if let Some(l) = lifetime {
            attrs.push(Box::new(Lifetime(l)));
        }
        let res = self.request(METHOD_ALLOCATE, attrs).await?;
        let mut relayed = RelayedAddress::default();
        relayed.get_from(&res).map_err(proto)?;
        let mut mapped = XorMappedAddress::default();
        let mapped = mapped
            .get_from(&res)
            .ok()
            .map(|_| SocketAddr::new(mapped.ip, mapped.port));
        let mut granted = Lifetime::default();
        granted.get_from(&res).map_err(proto)?;
        Ok(Allocation {
            relayed: SocketAddr::new(relayed.ip, relayed.port),
            mapped,
            lifetime: granted.0,
            dont_fragment,
        })
    }

    /// Refresh the allocation for `lifetime` (zero releases it). Returns the
    /// lifetime the server granted.
    pub async fn refresh(&mut self, lifetime: Duration) -> Result<Duration, TurnError> {
        let res = self
            .request(METHOD_REFRESH, vec![Box::new(Lifetime(lifetime))])
            .await?;
        let mut granted = Lifetime::default();
        Ok(granted
            .get_from(&res)
            .map(|_| granted.0)
            .unwrap_or(lifetime))
    }

    /// Install (or refresh) permissions for these peer IPs.
    pub async fn create_permission(&mut self, peers: &[IpAddr]) -> Result<(), TurnError> {
        let attrs: Vec<Box<dyn Setter + Send>> = peers
            .iter()
            .map(|ip| Box::new(PeerAddress { ip: *ip, port: 0 }) as Box<dyn Setter + Send>)
            .collect();
        self.request(METHOD_CREATE_PERMISSION, attrs)
            .await
            .map(|_| ())
    }

    /// Bind `channel` to `peer` (or refresh the binding). Also installs the
    /// permission for the peer's IP.
    pub async fn channel_bind(&mut self, channel: u16, peer: SocketAddr) -> Result<(), TurnError> {
        let attrs: Vec<Box<dyn Setter + Send>> = vec![
            Box::new(ChannelNumber(channel)),
            Box::new(PeerAddress {
                ip: peer.ip(),
                port: peer.port(),
            }),
        ];
        self.request(METHOD_CHANNEL_BIND, attrs).await.map(|_| ())
    }

    /// Send `data` to the peer bound to `channel`, as ChannelData.
    pub async fn send_channel(&mut self, channel: u16, data: &[u8]) -> Result<(), TurnError> {
        let mut out = std::mem::take(&mut self.out);
        encode_channel_data(channel, data, &mut out);
        let r = self.sock.send(&out).await.map(|_| ()).map_err(io);
        self.out = out;
        r
    }

    /// The next packet from a peer, or `None` after `wait` with nothing.
    pub async fn recv(&mut self, wait: Duration) -> Result<Option<Inbound>, TurnError> {
        if let Some(p) = self.inbound.pop_front() {
            return Ok(Some(p));
        }
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let n = match tokio::time::timeout_at(deadline, self.sock.recv(&mut self.buf)).await {
                Err(_) => return Ok(None),
                Ok(r) => r.map_err(io)?,
            };
            if let Some(p) = self.classify_data(n) {
                return Ok(Some(p));
            }
        }
    }

    /// ChannelData or a Data indication in `self.buf[..n]`; anything else
    /// (a stray response) is `None`.
    fn classify_data(&self, n: usize) -> Option<Inbound> {
        let b = &self.buf[..n];
        if let Some((channel, data)) = decode_channel_data(b) {
            return Some(Inbound::Channel {
                channel,
                data: data.to_vec(),
            });
        }
        parse_data_indication(b).map(|(from, data)| Inbound::Indication { from, data })
    }

    fn hold(&mut self, p: Inbound) {
        if self.inbound.len() >= INBOUND_MAX {
            self.inbound.pop_front();
        }
        self.inbound.push_back(p);
    }

    /// One authenticated request (see [`Session::answer`]).
    async fn request(
        &mut self,
        method: Method,
        attrs: Vec<Box<dyn Setter + Send>>,
    ) -> Result<Message, TurnError> {
        let name = method_name(method);
        let mut retries = 0;
        loop {
            let msg = self.session.build(method, &attrs)?;
            let res = self.transact(&msg, name).await?;
            if let Some(ok) = self.session.answer(method, res, &mut retries)? {
                return Ok(ok);
            }
        }
    }

    /// Send `msg` and wait for the response with its transaction id, resending
    /// on [`RTO`]. Data that arrives meanwhile is held for [`Self::recv`].
    async fn transact(&mut self, msg: &Message, name: &'static str) -> Result<Message, TurnError> {
        for wait in RTO {
            self.sock.send(&msg.raw).await.map_err(io)?;
            let deadline = tokio::time::Instant::now() + wait;
            loop {
                let n = match tokio::time::timeout_at(deadline, self.sock.recv(&mut self.buf)).await
                {
                    Err(_) => break,
                    Ok(r) => r.map_err(io)?,
                };
                if let Some(p) = self.classify_data(n) {
                    self.hold(p);
                    continue;
                }
                let mut res = Message::new();
                if res.unmarshal_binary(&self.buf[..n]).is_err() {
                    continue;
                }
                if res.transaction_id == msg.transaction_id
                    && (res.typ.class == CLASS_SUCCESS_RESPONSE
                        || res.typ.class == CLASS_ERROR_RESPONSE)
                {
                    return Ok(res);
                }
            }
        }
        Err(TurnError::Timeout { method: name })
    }
}
