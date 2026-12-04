//! The macOS network helper: the only part of tunlion that runs as root there.
//!
//! A utun, its addresses and its routes need root, and the daemon runs as the
//! user. The helper is a LaunchDaemon that does exactly this for ONE uid (the
//! one that installed it): create a utun, give it the overlay addresses, add or
//! remove routes on it, and pass the utun's descriptor to the daemon over a
//! Unix socket (SCM_RIGHTS). It holds no keys and no state beyond the open
//! connection. Packets, the inbound gate and every access decision stay in the
//! daemon, exactly as on Linux.
//!
//! The protocol is one request per line, one reply per line:
//!
//! ```text
//! open <overlay v6>/128 <mtu>   ->  ok <utunN>   (the descriptor rides this reply)
//! addr <overlay v4>/32          ->  ok
//! route add|del <prefix>        ->  ok
//! anything refused              ->  err <why>
//! ```
//!
//! `open` comes first and once per connection; everything after it applies to
//! the utun that connection created, so a request cannot name an interface.
//! Closing the connection drops the helper's copy of the descriptor, and the
//! kernel removes the utun and its routes once the daemon's copy closes too.
//!
//! Parsing and validation are pure and tested on every platform; the socket,
//! the utun and the commands are the macOS shell below them.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use tunlion_access::Prefix;

/// launchd label, also the stem of the installed files.
pub const LABEL: &str = "autumated.tunlion.utun-helper";
/// Where the helper listens. Owned by the allowed uid, mode 0600.
pub const SOCKET: &str = "/var/run/autumated.tunlion.utun-helper.sock";
/// The installed (root-owned) helper binary.
pub const BINARY: &str = "/Library/PrivilegedHelperTools/autumated.tunlion.utun-helper";
/// The LaunchDaemon plist.
pub const PLIST: &str = "/Library/LaunchDaemons/autumated.tunlion.utun-helper.plist";

/// Longest request line accepted; the longest valid one is well under this.
const MAX_LINE: usize = 128;
/// Shortest route prefix accepted, per family. Anything shorter is a default
/// route or one of its halves (`0.0.0.0/1` + `128.0.0.0/1`), which would
/// capture the traffic that carries the overlay.
const MIN_V4_LEN: u8 = 8;
const MIN_V6_LEN: u8 = 16;

/// One parsed request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    Open { addr: Ipv6Addr, mtu: u32 },
    Addr(Ipv4Addr),
    Route { add: bool, net: Prefix },
}

/// Parse one request line (without its newline). Strict: exact token count,
/// canonical prefixes, nothing else.
pub fn parse(line: &str) -> Result<Request, String> {
    if line.len() > MAX_LINE {
        return Err("request too long".into());
    }
    let words: Vec<&str> = line.split(' ').collect();
    match words.as_slice() {
        ["open", cidr, mtu] => {
            let p: Prefix = cidr.parse()?;
            let IpAddr::V6(addr) = p.addr else {
                return Err("open takes the overlay IPv6 address".into());
            };
            if p.len != 128 {
                return Err("open takes a /128".into());
            }
            let mtu: u32 = mtu.parse().map_err(|_| format!("bad mtu {mtu}"))?;
            Ok(Request::Open { addr, mtu })
        }
        ["addr", cidr] => {
            let p: Prefix = cidr.parse()?;
            match p.addr {
                IpAddr::V4(a) if p.len == 32 => Ok(Request::Addr(a)),
                _ => Err("addr takes the overlay IPv4 address as a /32".into()),
            }
        }
        ["route", verb @ ("add" | "del"), cidr] => {
            let net: Prefix = cidr.parse()?;
            if masked(net) != net.addr {
                return Err(format!("{cidr} has host bits set"));
            }
            Ok(Request::Route { add: *verb == "add", net })
        }
        _ => Err("unknown request".into()),
    }
}

/// The network address of `p` (host bits cleared).
fn masked(p: Prefix) -> IpAddr {
    match p.addr {
        IpAddr::V4(a) => {
            let m = if p.len == 0 { 0 } else { u32::MAX << (32 - p.len) };
            IpAddr::V4(Ipv4Addr::from(u32::from(a) & m))
        }
        IpAddr::V6(a) => {
            let m = if p.len == 0 { 0 } else { u128::MAX << (128 - p.len) };
            IpAddr::V6(Ipv6Addr::from(u128::from(a) & m))
        }
    }
}

/// Do two prefixes share any address? Families never overlap.
fn overlaps(a: Prefix, b: Prefix) -> bool {
    Prefix { addr: a.addr, len: a.len.min(b.len) }.contains(b.addr)
}

fn overlay_v6() -> Prefix {
    filament_overlay::prefix_cidr().parse().expect("overlay prefix")
}

fn overlay_v4() -> Prefix {
    filament_overlay::prefix_v4_cidr().parse().expect("overlay v4 prefix")
}

/// What the host already has, minus what this connection itself assigned.
/// `addrs`/`subnets` come from every interface (`gate::interface_addrs`).
pub struct Host<'a> {
    pub addrs: &'a [IpAddr],
    pub subnets: &'a [Prefix],
    /// Addresses this connection put on its own utun.
    pub own: &'a [IpAddr],
}

impl Host<'_> {
    /// The first address or subnet held by an interface other than ours that
    /// `net` would overlap.
    fn foreign_overlap(&self, net: Prefix) -> Option<String> {
        let mine = |a: &IpAddr| self.own.contains(a);
        if let Some(a) = self.addrs.iter().filter(|a| !mine(*a)).find(|a| net.contains(**a)) {
            return Some(a.to_string());
        }
        self.subnets
            .iter()
            .filter(|s| !mine(&s.addr))
            .find(|s| overlaps(net, **s))
            .map(|s| format!("{}/{}", masked(*s), s.len))
    }
}

/// May `req` run now? `opened` is whether this connection already has a utun.
/// Pure: the helper's whole policy.
pub fn validate(req: &Request, opened: bool, host: &Host) -> Result<(), String> {
    match req {
        Request::Open { .. } if opened => return Err("already open".into()),
        Request::Open { .. } => {}
        _ if !opened => return Err("open first".into()),
        _ => {}
    }
    match *req {
        Request::Open { addr, mtu } => {
            if !overlay_v6().contains(IpAddr::V6(addr)) {
                return Err(format!("{addr} is not an overlay address"));
            }
            if !(1280..=9000).contains(&mtu) {
                return Err(format!("mtu {mtu} out of range 1280-9000"));
            }
            if host.addrs.contains(&IpAddr::V6(addr)) {
                return Err(format!("{addr} is already on another interface"));
            }
        }
        Request::Addr(a) => {
            if !overlay_v4().contains(IpAddr::V4(a)) {
                return Err(format!("{a} is not an overlay address"));
            }
            if host.addrs.contains(&IpAddr::V4(a)) && !host.own.contains(&IpAddr::V4(a)) {
                return Err(format!("{a} is already on another interface"));
            }
        }
        Request::Route { net, .. } => {
            let min = if net.addr.is_ipv4() { MIN_V4_LEN } else { MIN_V6_LEN };
            if net.len < min {
                return Err(format!("{net} is a default route or wider than /{min}"));
            }
            if let Some(s) = tunlion_access::net::special_prefixes().into_iter().find(|s| overlaps(net, *s)) {
                return Err(format!("{net} overlaps reserved {s}"));
            }
            if let Some(other) = host.foreign_overlap(net) {
                return Err(format!("{net} overlaps {other} on another interface"));
            }
        }
    }
    Ok(())
}

/// Only the uid the helper was installed for may connect. Not root either:
/// a root daemon creates its own utun and never needs the helper.
pub fn peer_allowed(peer_uid: Option<u32>, owner: u32) -> bool {
    peer_uid == Some(owner) && owner != 0
}

/// Is the helper installed here?
pub fn installed() -> bool {
    std::path::Path::new(PLIST).exists()
}

#[cfg(target_os = "macos")]
pub use shell::{client_open, client_request, serve};

#[cfg(target_os = "macos")]
mod shell {
    use super::*;
    use anyhow::{anyhow, bail, Context, Result};
    use std::collections::HashSet;
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::Mutex;

    // ---- the helper (root) ----------------------------------------------

    /// Listen on [`SOCKET`] and serve `owner` until killed. Run by launchd.
    pub fn serve(owner: u32) -> Result<()> {
        if unsafe { libc::geteuid() } != 0 {
            bail!("the network helper must run as root");
        }
        if owner == 0 {
            bail!("the network helper serves a user, not root");
        }
        let _ = std::fs::remove_file(SOCKET);
        let listener = UnixListener::bind(SOCKET).with_context(|| format!("bind {SOCKET}"))?;
        let c = std::ffi::CString::new(SOCKET).expect("no NUL");
        if unsafe { libc::chown(c.as_ptr(), owner, 0) } != 0 {
            bail!("chown {SOCKET}: {}", std::io::Error::last_os_error());
        }
        std::fs::set_permissions(SOCKET, std::fs::Permissions::from_mode(0o600))?;
        eprintln!("tunlion utun helper: serving uid {owner} on {SOCKET}");
        for conn in listener.incoming() {
            match conn {
                Ok(s) => {
                    std::thread::spawn(move || session(s, owner));
                }
                Err(e) => eprintln!("accept: {e}"),
            }
        }
        Ok(())
    }

    fn peer_uid(s: &UnixStream) -> Option<u32> {
        let (mut uid, mut gid) = (0, 0);
        (unsafe { libc::getpeereid(s.as_raw_fd(), &mut uid, &mut gid) } == 0).then_some(uid)
    }

    /// What one connection owns: its utun and the addresses it assigned.
    struct Session {
        utun: Option<(OwnedFd, String)>,
        own: Vec<IpAddr>,
        routes: HashSet<Prefix>,
    }

    fn session(mut s: UnixStream, owner: u32) {
        let uid = peer_uid(&s);
        if !peer_allowed(uid, owner) {
            eprintln!("refused a connection from uid {uid:?}");
            let _ = s.write_all(b"err not permitted\n");
            return;
        }
        let mut st = Session { utun: None, own: Vec::new(), routes: HashSet::new() };
        while let Some(line) = read_line(&mut s) {
            let reply = match handle(&mut st, &line) {
                Ok(Some((fd, name))) => send_with_fd(&s, format!("ok {name}\n").as_bytes(), fd),
                Ok(None) => s.write_all(b"ok\n"),
                Err(e) => {
                    eprintln!("refused {line:?}: {e}");
                    s.write_all(format!("err {e}\n").as_bytes())
                }
            };
            if reply.is_err() {
                break;
            }
        }
        // Dropping `st` closes the helper's copy of the utun.
    }

    /// Validate and carry out one request. `Ok(Some)` is a fresh utun whose
    /// descriptor goes back with the reply.
    fn handle(st: &mut Session, line: &str) -> Result<Option<(RawFd, String)>, String> {
        let req = parse(line)?;
        let (addrs, subnets) = crate::l3::gate::interface_addrs();
        validate(&req, st.utun.is_some(), &Host { addrs: &addrs, subnets: &subnets, own: &st.own })?;
        let e = |e: anyhow::Error| format!("{e:#}");
        match req {
            Request::Open { addr, mtu } => {
                let (fd, name) = super::super::macos::create_utun().map_err(e)?;
                super::super::macos::configure(&name, &format!("{addr}/128"), mtu).map_err(e)?;
                st.own.push(IpAddr::V6(addr));
                let raw = fd.as_raw_fd();
                st.utun = Some((fd, name.clone()));
                Ok(Some((raw, name)))
            }
            Request::Addr(a) => {
                let name = &st.utun.as_ref().expect("validated").1;
                super::super::macos::alias(&format!("{a}/32"), name).map_err(e)?;
                st.own.push(IpAddr::V4(a));
                Ok(None)
            }
            Request::Route { add, net } => {
                if !add && !st.routes.contains(&net) {
                    return Err(format!("{net} was not added by this connection"));
                }
                let name = &st.utun.as_ref().expect("validated").1;
                super::super::macos::route(add, &net.to_string(), name).map_err(e)?;
                if add {
                    st.routes.insert(net);
                } else {
                    st.routes.remove(&net);
                }
                Ok(None)
            }
        }
    }

    /// Read one request line, byte by byte (requests are tiny). `None` at EOF,
    /// on an error, or for a line longer than the protocol allows.
    fn read_line(s: &mut UnixStream) -> Option<String> {
        let mut line = Vec::new();
        let mut b = [0u8; 1];
        loop {
            match s.read(&mut b) {
                Ok(1) if b[0] == b'\n' => return String::from_utf8(line).ok(),
                Ok(1) if line.len() < MAX_LINE => line.push(b[0]),
                _ => return None,
            }
        }
    }

    /// One `sendmsg` carrying `data` and `fd` as SCM_RIGHTS.
    fn send_with_fd(s: &UnixStream, data: &[u8], fd: RawFd) -> std::io::Result<()> {
        let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;
        let mut cbuf = vec![0u8; space];
        let mut iov = libc::iovec { iov_base: data.as_ptr() as *mut libc::c_void, iov_len: data.len() };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = space as _;
        unsafe {
            let c = libc::CMSG_FIRSTHDR(&msg);
            (*c).cmsg_level = libc::SOL_SOCKET;
            (*c).cmsg_type = libc::SCM_RIGHTS;
            (*c).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
            std::ptr::write_unaligned(libc::CMSG_DATA(c) as *mut RawFd, fd);
        }
        if unsafe { libc::sendmsg(s.as_raw_fd(), &msg, 0) } as usize != data.len() {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    // ---- the daemon (user) ----------------------------------------------

    /// The daemon's open connection to the helper. Its routes and addresses
    /// apply to the utun it opened; replaced when the overlay is reopened.
    static SESSION: Mutex<Option<UnixStream>> = Mutex::new(None);

    /// Ask the helper for a utun carrying `cidr` (`<overlay v6>/128`).
    pub fn client_open(cidr: &str, mtu: u32) -> Result<(OwnedFd, String)> {
        let mut s = match UnixStream::connect(SOCKET) {
            Ok(s) => s,
            Err(_) if !installed() => bail!(
                "macOS needs the tunlion network helper for a kernel overlay when the daemon is \
                 not root, and it is not installed. Add it with: tunlion up --install"
            ),
            Err(e) => bail!("the tunlion network helper is installed but did not answer at {SOCKET}: {e}"),
        };
        s.write_all(format!("open {cidr} {mtu}\n").as_bytes())?;
        let (reply, fd) = recv_with_fd(&s)?;
        let name = reply
            .strip_prefix("ok ")
            .ok_or_else(|| anyhow!("the network helper refused: {}", reply.trim_start_matches("err ")))?
            .to_string();
        let fd = fd.ok_or_else(|| anyhow!("the network helper sent no descriptor"))?;
        *SESSION.lock().unwrap_or_else(|p| p.into_inner()) = Some(s);
        Ok((fd, name))
    }

    /// Send one `addr`/`route` request over the open session.
    pub fn client_request(req: &str) -> Result<()> {
        let mut guard = SESSION.lock().unwrap_or_else(|p| p.into_inner());
        let s = guard.as_mut().ok_or_else(|| anyhow!("no network helper session (not root, no helper utun)"))?;
        s.write_all(format!("{req}\n").as_bytes())?;
        let reply = read_line(s).ok_or_else(|| anyhow!("the network helper closed the connection"))?;
        match reply.as_str() {
            "ok" => Ok(()),
            r => bail!("the network helper refused `{req}`: {}", r.trim_start_matches("err ")),
        }
    }

    /// Read the `open` reply: its line and, with `ok`, the descriptor.
    fn recv_with_fd(s: &UnixStream) -> Result<(String, Option<OwnedFd>)> {
        let mut data = [0u8; MAX_LINE];
        let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;
        let mut cbuf = vec![0u8; space];
        let mut iov = libc::iovec { iov_base: data.as_mut_ptr() as *mut libc::c_void, iov_len: data.len() };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = space as _;
        let n = unsafe { libc::recvmsg(s.as_raw_fd(), &mut msg, 0) };
        if n <= 0 {
            bail!("the network helper closed the connection: {}", std::io::Error::last_os_error());
        }
        let mut fd = None;
        unsafe {
            let c = libc::CMSG_FIRSTHDR(&msg);
            if !c.is_null() && (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                let raw = std::ptr::read_unaligned(libc::CMSG_DATA(c) as *const RawFd);
                fd = Some(OwnedFd::from_raw_fd(raw));
            }
        }
        let text = String::from_utf8_lossy(&data[..n as usize]);
        Ok((text.trim_end_matches('\n').to_string(), fd))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Prefix {
        s.parse().unwrap()
    }
    fn a(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    const ME6: &str = "fdf1:1af7:c30d:1:2:3:4:5";
    const ME4: &str = "198.18.7.9";

    /// A Mac on a home LAN, with loopback, after this connection opened its utun.
    fn host<'a>(own: &'a [IpAddr], addrs: &'a [IpAddr], subnets: &'a [Prefix]) -> Host<'a> {
        Host { addrs, subnets, own }
    }

    fn lan() -> (Vec<IpAddr>, Vec<Prefix>) {
        let mut addrs = vec![a("127.0.0.1"), a("::1"), a("192.168.1.20"), a("fe80::1"), a(ME6)];
        let subnets = vec![p("127.0.0.1/8"), p("192.168.1.20/24")];
        addrs.push(a("100.101.102.103")); // another VPN's utun
        (addrs, subnets)
    }

    fn check(line: &str, opened: bool) -> Result<(), String> {
        let (addrs, subnets) = lan();
        let own = [a(ME6)];
        validate(&parse(line)?, opened, &host(&own, &addrs, &subnets))
    }

    #[test]
    fn parses_exactly_the_three_requests() {
        assert_eq!(parse(&format!("open {ME6}/128 1280")), Ok(Request::Open { addr: ME6.parse().unwrap(), mtu: 1280 }));
        assert_eq!(parse(&format!("addr {ME4}/32")), Ok(Request::Addr(ME4.parse().unwrap())));
        assert_eq!(parse("route add 10.66.0.0/24"), Ok(Request::Route { add: true, net: p("10.66.0.0/24") }));
        assert_eq!(parse("route del fdf1:1af7:c30d::/48"), Ok(Request::Route { add: false, net: p("fdf1:1af7:c30d::/48") }));
        for bad in [
            "",
            "open",
            &format!("open {ME6}/64 1280"),
            &format!("open {ME4}/128 1280"),
            &format!("open {ME6}/128 1280 utun9"),
            &format!("open  {ME6}/128 1280"),
            &format!("addr {ME4}/24"),
            "addr fdf1:1af7:c30d::1/32",
            "route add 10.66.0.1/24",
            "route add 10.66.0.0",
            "route flush 10.66.0.0/24",
            "route add 10.66.0.0/24 -interface en0",
            "ROUTE add 10.66.0.0/24",
            &format!("route add 10.0.0.0/8{}", " ".repeat(200)),
        ] {
            assert!(parse(bad).is_err(), "{bad:?} parsed");
        }
    }

    #[test]
    fn open_takes_only_an_overlay_address_once() {
        let (addrs, subnets) = lan();
        let fresh = host(&[], &addrs[..4], &subnets);
        let open = |l: &str| validate(&parse(l).unwrap(), false, &fresh);
        assert_eq!(open(&format!("open {ME6}/128 1280")), Ok(()));
        assert!(open("open fd00::1/128 1280").is_err(), "outside the overlay prefix");
        assert!(open("open 2001:db8::1/128 1280").is_err());
        assert!(open(&format!("open {ME6}/128 576")).is_err(), "mtu below IPv6 minimum");
        assert!(open(&format!("open {ME6}/128 65535")).is_err());
        // The address already lives on another interface (another user's overlay).
        let taken = host(&[], &addrs, &subnets);
        assert!(validate(&parse(&format!("open {ME6}/128 1280")).unwrap(), false, &taken).is_err());
        assert_eq!(check(&format!("open {ME6}/128 1280"), true), Err("already open".into()));
    }

    #[test]
    fn nothing_runs_before_open() {
        assert_eq!(check(&format!("addr {ME4}/32"), false), Err("open first".into()));
        assert_eq!(check("route add 10.66.0.0/24", false), Err("open first".into()));
    }

    #[test]
    fn addr_takes_only_the_overlay_v4() {
        assert_eq!(check(&format!("addr {ME4}/32"), true), Ok(()));
        assert!(check("addr 192.168.1.77/32", true).is_err());
        assert!(check("addr 10.0.0.1/32", true).is_err());
    }

    #[test]
    fn routes_accept_the_overlay_and_granted_subnets() {
        assert_eq!(check("route add fdf1:1af7:c30d::/48", true), Ok(()), "own address is excluded");
        assert_eq!(check("route add 198.18.0.0/15", true), Ok(()));
        assert_eq!(check("route add 10.66.0.0/24", true), Ok(()));
        assert_eq!(check("route add 10.0.0.0/8", true), Ok(()));
        assert_eq!(check("route add fd00:66::/64", true), Ok(()));
    }

    #[test]
    fn routes_refuse_defaults_and_their_halves() {
        for r in ["0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1", "64.0.0.0/7", "::/0", "::/1", "8000::/1", "2000::/3"] {
            let e = check(&format!("route add {r}"), true).unwrap_err();
            assert!(e.contains("default route"), "{r}: {e}");
        }
    }

    #[test]
    fn routes_refuse_reserved_ranges() {
        for r in ["127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/8", "239.1.0.0/16", "fe80::/64", "ff02::/16"] {
            let e = check(&format!("route add {r}"), true).unwrap_err();
            assert!(e.contains("reserved"), "{r}: {e}");
        }
    }

    #[test]
    fn routes_refuse_what_another_interface_holds() {
        // The LAN itself, a slice of it, and another VPN's address.
        for r in ["192.168.1.0/24", "192.168.1.128/25", "192.168.0.0/16", "100.64.0.0/10"] {
            let e = check(&format!("route add {r}"), true).unwrap_err();
            assert!(e.contains("another interface"), "{r}: {e}");
        }
        // Another user's overlay utun: an overlay address that is not ours.
        let (mut addrs, subnets) = lan();
        addrs.push(a("fdf1:1af7:c30d:9::9"));
        addrs.push(a("198.18.200.1"));
        let own = [a(ME6), a(ME4)];
        let h = host(&own, &addrs, &subnets);
        for r in ["fdf1:1af7:c30d::/48", "198.18.0.0/15"] {
            let e = validate(&parse(&format!("route add {r}")).unwrap(), true, &h).unwrap_err();
            assert!(e.contains("another interface"), "{r}: {e}");
        }
        let e = validate(&parse("addr 198.18.200.1/32").unwrap(), true, &h).unwrap_err();
        assert!(e.contains("another interface"), "{e}");
    }

    #[test]
    fn only_the_installing_uid_may_connect() {
        assert!(peer_allowed(Some(501), 501));
        assert!(!peer_allowed(Some(502), 501));
        assert!(!peer_allowed(Some(0), 501), "root does not need the helper");
        assert!(!peer_allowed(None, 501), "unknown peer");
        assert!(!peer_allowed(Some(0), 0), "never installed for root");
    }
}
