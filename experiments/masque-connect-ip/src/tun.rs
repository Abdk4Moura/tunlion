//! A TUN device the namespace script created and handed to the builder user
//! (`ip tuntap add mode tun user builder`). Opening it needs no privilege.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use anyhow::{anyhow, Result};
use tokio::io::unix::AsyncFd;

#[repr(C)]
struct IfReq {
    name: [u8; 16],
    flags: i16,
    pad: [u8; 22],
}

const IFF_TUN: i16 = 0x0001;
const IFF_NO_PI: i16 = 0x1000;
const TUNSETIFF: u64 = 0x4004_54ca;

pub struct Tun {
    fd: AsyncFd<OwnedFd>,
}

impl Tun {
    pub fn open(name: &str) -> Result<Tun> {
        if name.is_empty() || name.len() > 15 {
            return Err(anyhow!("bad interface name {name:?}"));
        }
        // SAFETY: plain syscalls on a descriptor owned here; `ifr` is a live repr(C) struct of the kernel's size.
        let fd = unsafe { libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(anyhow!("open /dev/net/tun: {}", std::io::Error::last_os_error()));
        }
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        let mut ifr = IfReq { name: [0; 16], flags: IFF_TUN | IFF_NO_PI, pad: [0; 22] };
        ifr.name[..name.len()].copy_from_slice(name.as_bytes());
        if unsafe { libc::ioctl(owned.as_raw_fd(), TUNSETIFF as _, &mut ifr as *mut IfReq) } < 0 {
            return Err(anyhow!("TUNSETIFF {name}: {}", std::io::Error::last_os_error()));
        }
        Ok(Tun { fd: AsyncFd::new(owned)? })
    }

    /// The next packet the host sent to the device.
    pub async fn read(&self) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; 65536];
        loop {
            let mut g = self.fd.readable().await?;
            match g.try_io(|f| {
                let n = unsafe { libc::read(f.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
                if n < 0 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(Ok(n)) => {
                    buf.truncate(n);
                    return Ok(buf);
                }
                Ok(Err(e)) => return Err(e.into()),
                Err(_would_block) => continue,
            }
        }
    }

    /// Hand one packet to the host. False when the device would block: the packet is dropped, as a full queue does.
    pub fn write(&self, pkt: &[u8]) -> bool {
        let n = unsafe { libc::write(self.fd.as_raw_fd(), pkt.as_ptr().cast(), pkt.len()) };
        n == pkt.len() as isize
    }
}
