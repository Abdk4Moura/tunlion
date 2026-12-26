//! Android kernel TUN backend: the descriptor an Android `VpnService` establishes.
//!
//! An Android app cannot open `/dev/net/tun`; the platform owner (`VpnService`)
//! creates the interface from the routes, addresses, DNS server and search
//! domains the core plan names, and hands back a ready file descriptor. The app
//! passes that descriptor to the core, which adopts it here as the platform TUN.
//! `add_route`, `del_route` and `add_addr` are no-ops because `VpnService` owns
//! interface configuration; the core's overlay plan is the one decision about
//! which routes and names the interface carries.

use std::os::fd::RawFd;
use std::sync::Mutex;

use anyhow::{bail, Result};

use super::fd::FdTun;
use super::KernelRights;

struct State {
    pending: Option<RawFd>,
    live: usize,
}

static STATE: Mutex<State> = Mutex::new(State { pending: None, live: 0 });

fn state() -> std::sync::MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(|p| p.into_inner())
}

/// Adopt the descriptor a `VpnService` just established. The core owns it from
/// now on: the next kernel TUN open consumes it, and `clear_vpn_fd` closes it
/// when no engine took it.
pub fn install_vpn_fd(fd: RawFd) {
    if fd < 0 {
        return;
    }
    let old = state().pending.replace(fd);
    if let Some(old) = old {
        unsafe { libc::close(old) };
    }
}

/// Drop any pending descriptor that no engine consumed (stop before start).
pub fn clear_vpn_fd() {
    if let Some(old) = state().pending.take() {
        unsafe { libc::close(old) };
    }
}

/// True while the VPN owns a kernel TUN (a descriptor is waiting or open).
pub fn vpn_up() -> bool {
    let st = state();
    st.pending.is_some() || st.live > 0
}

/// The fd-backed platform TUN. Dropping it closes the descriptor and the
/// Android VPN interface goes down once the last copy is closed.
pub struct KernelTun {
    inner: FdTun,
}

impl KernelTun {
    pub fn name(&self) -> &str {
        self.inner.name()
    }

    pub fn open(requested: &str, _cidr: &str, _mtu: u32) -> Result<KernelTun> {
        let fd = match state().pending.take() {
            Some(fd) => fd,
            None => bail!("Android VPN is not up: the app must establish a VpnService and pass its descriptor"),
        };
        let inner = FdTun::from_raw_fd(fd, requested)?;
        state().live += 1;
        Ok(KernelTun { inner })
    }

    pub async fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        self.inner.recv(buf).await
    }

    pub async fn send(&self, packet: &[u8]) -> Result<usize> {
        self.inner.send(packet).await
    }
}

impl Drop for KernelTun {
    fn drop(&mut self) {
        let mut st = state();
        st.live = st.live.saturating_sub(1);
    }
}

#[async_trait::async_trait]
impl super::TunDevice for KernelTun {
    fn name(&self) -> &str {
        KernelTun::name(self)
    }
    async fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        KernelTun::recv(self, buf).await
    }
    async fn send(&self, packet: &[u8]) -> Result<usize> {
        KernelTun::send(self, packet).await
    }
}

/// Routes and addresses are installed by `VpnService.Builder` from the core's
/// plan; the kernel overlay does not shell out to `ip` on Android.
pub fn add_route(_cidr: &str, _dev: &str) -> Result<()> {
    Ok(())
}

pub fn del_route(_cidr: &str, _dev: &str) -> Result<()> {
    Ok(())
}

pub fn add_addr(_cidr: &str, _dev: &str) -> Result<()> {
    Ok(())
}

/// The VPN descriptor is the grant; there is no capability to acquire.
pub fn ensure_net_admin_for_l3() -> bool {
    vpn_up()
}

pub fn l3_grant_pending() -> Option<String> {
    None
}

pub fn l3_blocker() -> Option<String> {
    (!vpn_up()).then(|| "Android VPN is not up; establish a VpnService to use the kernel overlay".to_string())
}

/// Present only while the app has handed the core a VPN descriptor.
pub fn kernel_rights() -> KernelRights {
    if vpn_up() {
        KernelRights::Present
    } else {
        KernelRights::Unavailable
    }
}
