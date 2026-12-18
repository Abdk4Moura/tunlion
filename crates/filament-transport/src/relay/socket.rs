//! A TURN allocation as quinn's UDP socket (docs/design/quic-over-turn.md,
//! 4.1 and 4.2). Not built yet: the gate in `socket_tests` is red.

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};

use super::turn_client::{Credentials, TurnError};

pub struct RelaySocket;

impl fmt::Debug for RelaySocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RelaySocket")
    }
}

fn not_built() -> TurnError {
    TurnError::Protocol("the relay socket is not built yet".into())
}

impl RelaySocket {
    pub async fn allocate(
        server: SocketAddr,
        creds: Credentials,
    ) -> Result<Arc<RelaySocket>, TurnError> {
        let _ = (server, creds);
        Err(not_built())
    }
    pub fn relayed(&self) -> SocketAddr {
        unimplemented!()
    }
    pub fn dont_fragment(&self) -> bool {
        unimplemented!()
    }
    pub fn lost(&self) -> bool {
        unimplemented!()
    }
    pub fn lost_reason(&self) -> Option<String> {
        unimplemented!()
    }
    pub async fn permit(&self, _ips: Vec<IpAddr>) -> Result<(), TurnError> {
        Err(not_built())
    }
    pub async fn check(&self) -> Result<(), TurnError> {
        Err(not_built())
    }
    pub async fn release(&self) -> Result<(), TurnError> {
        Err(not_built())
    }
    pub fn channel(&self, _peer: SocketAddr) -> Option<u16> {
        None
    }
}

impl AsyncUdpSocket for RelaySocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        unimplemented!()
    }
    fn try_send(&self, _t: &Transmit) -> io::Result<()> {
        Err(io::Error::other("not built"))
    }
    fn poll_recv(
        &self,
        _cx: &mut Context,
        _b: &mut [IoSliceMut<'_>],
        _m: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        Poll::Pending
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Err(io::Error::other("not built"))
    }
}
