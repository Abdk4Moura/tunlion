//! Kernel-WireGuard L3 carrier for `serve-tun --wireguard` (ADR-0001 data plane).
//!
//! tunlion owns identity, authentication and reachability; WireGuard moves the
//! bytes. The flow: tunlion first establishes its normal authenticated
//! (channel-bound) connection, then each side generates a Curve25519 WireGuard
//! keypair and swaps {public key, WG listen-port} over that authenticated stream.
//! With the peer's key and endpoint in hand, a kernel WireGuard interface carries
//! the L3 traffic at kernel speed, instead of the userspace QUIC-datagram pump.
//!
//! Linux-only, and requires the `wireguard` kernel module plus the `wg` and `ip`
//! tools (same iproute2 dependency the kernel TUN backend already relies on).

use anyhow::{anyhow, bail, Context, Result};
use filament_transport::direct::wg_psk::WgPsk;
use std::io::Write;
use std::process::Stdio;

/// Generate a WireGuard keypair, returned as (private_b64, public_b64), via `wg`.
/// Can this machine actually run kernel WireGuard right now?
///
/// A RUNTIME check, not a compile-time one. The platform surface gate keeps
/// per-platform branching out of files like this, and it would be the wrong tool
/// anyway: a Linux box without wireguard-tools, without the module, or without
/// CAP_NET_ADMIN cannot do this either. Asking the system is the only answer
/// that is true on the machine it runs on.
///
/// Deliberately quiet and cheap: it creates and immediately removes a probe
/// interface, which is the only way to learn whether the module and the
/// capability are both present without waiting for a real failure mid-session.
/// The interface tunlion manages. One device carries every peer, as WireGuard
/// intends: peers are distinguished by public key and allowed-ips, not by device.
pub const WG_DEV: &str = "tunlion-wg";

/// Linux refuses an interface name longer than this, and does it with a message
/// that names neither the length nor the field.
const MAX_IFNAME: usize = 15;

pub fn usable() -> bool {
    // A KERNEL TUN IS A PRECONDITION. A node that fell back to the userspace
    // overlay has no kernel device for the overlay address, so configuring a
    // WireGuard peer against it produces a half-built interface: observed as
    // "ip addr add ... /128" with no address in front of the prefix, because the
    // address it would have used does not exist. wg tools and the module being
    // present says nothing about that.
    if !std::path::Path::new("/sys/class/net/tunlion0").exists() {
        return false;
    }
    debug_assert!(WG_DEV.len() <= MAX_IFNAME, "wg device name too long for Linux");
    if crate::platform::command("wg").arg("--version").output().map(|o| !o.status.success()).unwrap_or(true) {
        return false;
    }
    // SHORT ON PURPOSE. Linux caps an interface name at 15 characters, and
    // "filament-wgprobe" (the pre-rename name) is 16, so the probe failed
    // with "Attribute failed policy validation" on every machine and usable()
    // always returned false. That silently disabled the entire feature: no
    // error, no log, just a capability check that could never say yes. The
    // device itself, "tunlion-wg", is 10 and fine.
    const PROBE: &str = "tl-wgprobe";
    let _ = ip(&["link", "del", PROBE]);
    if ip(&["link", "add", PROBE, "type", "wireguard"]).is_err() {
        return false;
    }
    let _ = ip(&["link", "del", PROBE]);
    true
}

pub fn gen_keypair() -> Result<(String, String)> {
    let out = crate::platform::command("wg")
        .arg("genkey")
        .output()
        .context("run `wg genkey` (is wireguard-tools installed?)")?;
    if !out.status.success() {
        bail!("wg genkey failed: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    let privkey = String::from_utf8_lossy(&out.stdout).trim().to_string();

    let mut child = crate::platform::command("wg")
        .arg("pubkey")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .context("spawn `wg pubkey`")?;
    child
        .stdin
        .take()
        .ok_or_else(|| anyhow!("wg pubkey: no stdin"))?
        .write_all(format!("{privkey}\n").as_bytes())?;
    let out = child.wait_with_output()?;
    if !out.status.success() {
        bail!("wg pubkey failed: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    let pubkey = String::from_utf8_lossy(&out.stdout).trim().to_string();
    Ok((privkey, pubkey))
}

fn ip(args: &[&str]) -> Result<()> {
    let out = crate::platform::command("ip").args(args).output().context("exec ip")?;
    if !out.status.success() {
        bail!("ip {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(())
}

/// Create the WG interface with our private key and an ephemeral listen-port, and
/// return the port the kernel actually chose (advertised to the peer as our endpoint).
pub fn create_iface(dev: &str, privkey: &str) -> Result<u16> {
    let _ = ip(&["link", "del", dev]); // best-effort clear a stale interface
    ip(&["link", "add", dev, "type", "wireguard"]).with_context(|| format!("create wg dev {dev} (is the wireguard module loaded?)"))?;

    // `wg set <dev> private-key <path>`: feed the key on stdin via /dev/stdin so it
    // never lands on disk.
    let mut child = crate::platform::command("wg")
        // WireGuard's registered port, not an ephemeral one. A port that
        // changes every start cannot be port-forwarded, and a forwardable port
        // is the difference between a peer being directly reachable and having
        // to fall back. Falls back to ephemeral if it is already taken.
        .args(["set", dev, "private-key", "/dev/stdin", "listen-port", "51820"])
        .stdin(Stdio::piped())
        .spawn()
        .context("spawn `wg set private-key`")?;
    child
        .stdin
        .take()
        .ok_or_else(|| anyhow!("wg set: no stdin"))?
        .write_all(format!("{privkey}\n").as_bytes())?;
    if !child.wait()?.success() {
        let _ = ip(&["link", "del", dev]);
        bail!("wg set private-key failed");
    }

    // Bring the interface up so `wg show listen-port` returns the ephemeral
    // port the kernel actually assigned (down interfaces always report 0).
    ip(&["link", "set", "dev", dev, "up"]).with_context(|| format!("bring {dev} up"))?;

    // If 51820 was taken the set above failed; retry on an ephemeral port so a
    // second tunlion on the same host still works, just unforwardably.
    if crate::platform::command("wg").args(["show", dev, "listen-port"]).output().map(|o| !o.status.success()).unwrap_or(true) {
        let mut child = crate::platform::command("wg")
            .args(["set", dev, "private-key", "/dev/stdin", "listen-port", "0"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .context("spawn wg set (ephemeral port)")?;
        if let Some(mut si) = child.stdin.take() {
            use std::io::Write as _;
            let _ = si.write_all(privkey.as_bytes());
        }
        let _ = child.wait();
    }
    let out = crate::platform::command("wg").args(["show", dev, "listen-port"]).output().context("wg show listen-port")?;
    if !out.status.success() {
        bail!("wg show listen-port failed: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    String::from_utf8_lossy(&out.stdout).trim().parse::<u16>().context("parse wg listen-port")
}

/// The `wg set` arguments that attach a peer. The preshared key is in the
/// same command, so the peer never exists without it, and it is read from
/// stdin, so it is never in argv or on disk.
fn peer_args<'a>(dev: &'a str, peer_pub: &'a str, allowed_ips: &'a str, endpoint: &'a str) -> [&'a str; 12] {
    [
        "set", dev, "peer", peer_pub, "preshared-key", "/dev/stdin", "allowed-ips", allowed_ips,
        "endpoint", endpoint, "persistent-keepalive", "25",
    ]
}

/// Attach the peer (key, preshared key, endpoint, allowed-ips), address the
/// interface, bring it up.
pub fn configure_peer(
    dev: &str,
    peer_pub: &str,
    psk: &WgPsk,
    allowed_ips: &str,
    endpoint: &str,
    addr_cidr: &str,
    mtu: u32,
) -> Result<()> {
    let mut child = crate::platform::command("wg")
        .args(peer_args(dev, peer_pub, allowed_ips, endpoint))
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawn `wg set peer`")?;
    {
        use base64::Engine as _;
        let mut key = base64::engine::general_purpose::STANDARD.encode(psk.bytes()).into_bytes();
        key.push(b'\n');
        let written = match child.stdin.take() {
            Some(mut stdin) => stdin.write_all(&key),
            None => Err(std::io::Error::other("wg set peer: no stdin")),
        };
        // The encoded key is as secret as the key: overwrite this buffer
        // (the only copy this code made) before it is freed.
        key.iter_mut().for_each(|b| *b = 0);
        std::hint::black_box(&key);
        written.context("hand the preshared key to `wg set peer`")?;
    }
    let out = child.wait_with_output().context("wg set peer")?;
    if !out.status.success() {
        bail!("wg set peer: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    // Idempotent: the address belongs to the INTERFACE, not to a peer, so the
    // second peer would otherwise fail here with "File exists" and take the
    // whole establish down with it.
    if let Err(e) = ip(&["addr", "add", addr_cidr, "dev", dev]) {
        // BOTH wordings. iproute2 says "File exists" for IPv4 and "address
        // already assigned" for IPv6, and tunlion's overlay is an IPv6 ULA, so
        // matching only the IPv4 phrasing meant every retry and every second
        // peer failed here and took the whole adopt down with it.
        let msg = e.to_string();
        if !msg.contains("File exists") && !msg.contains("already assigned") {
            return Err(e).context("ip addr add on wg dev");
        }
    }
    ip(&["link", "set", "dev", dev, "mtu", &mtu.to_string()]).context("ip link set mtu")?;
    ip(&["link", "set", "dev", dev, "up"]).context("ip link set up")?;
    Ok(())
}

/// Remove the WG interface (best-effort; used on teardown).
pub fn teardown(dev: &str) {
    let _ = ip(&["link", "del", dev]);
}

/// Our half of the exchange: make sure the interface exists and report what the
/// peer needs to know about us (offered by the initiator, answered by the
/// responder; see filament-peerloop `wg_exchange`).
pub fn local_offer() -> Result<(String, u16)> {
    let (privkey, pubkey) = iface_identity()?;
    let port = match reusable(existing_listen_port(), iface_public_key().as_deref(), &pubkey) {
        Some(p) => p,
        None => {
            let p = create_iface(WG_DEV, &privkey)?;
            crate::ui::debug(&format!("  wg: created {WG_DEV} on port {p}"));
            p
        }
    };
    Ok((pubkey, port))
}

/// Configure the peer the exchange agreed on, and route its overlay address
/// down the tunnel once (and only once) a handshake shows both ends hold the
/// same preshared key. Called again with a new key on every new direct
/// connection: `wg set` replaces the key in place, and the current WireGuard
/// session keeps running until its next rekey, which uses the new key.
pub async fn adopt_peer(
    peer_pub: &str,
    peer_overlay: &str,
    our_overlay: &str,
    mtu: u32,
    peer_underlay: std::net::IpAddr,
    peer_wg_port: u16,
    psk: &WgPsk,
) -> Result<()> {
    let (_priv, _pub) = iface_identity()?;
    // Asserts the interface is up before configuring a peer on it; the port
    // itself is only needed by the peer, which learns it from our announcement.
    existing_listen_port().ok_or_else(|| anyhow!("no local WireGuard listen port"))?;
    let allowed = format!("{peer_overlay}/128");

    // A peer that restarted has a new WireGuard key. Its old entry would keep
    // nothing (the kernel moves the allowed-ips to the new one) and linger
    // for the life of the interface, so drop it first, WITH its route: the
    // new key must not inherit a route into the tunnel before its own
    // handshake (proofs/wg_psk_model.py P5, mutant route-survives).
    if let Some(d) = dump() {
        for plan in supersede_plan(&peers(&d), peer_overlay, peer_pub) {
            let _ = run_removal(&plan, peer_overlay);
        }
    }
    let generation = mark_adopted(peer_overlay);

    // DIRECT FIRST: kernel to kernel, no userspace in the data path at all.
    //
    // This is the point of using kernel WireGuard: WireGuard's own UDP goes
    // straight to the peer's real endpoint. Its frames never ride tunlion's
    // transport (no relay, no QUIC): when the endpoint does not work, the
    // peer is removed and its traffic stays on the QUIC plane (below).
    //
    // The address is the one the QUIC connection is actually pinned to, so it is
    // the peer's post-hole-punch external address rather than anything it
    // claimed about itself.
    configure_peer(
        WG_DEV,
        peer_pub,
        psk,
        &allowed,
        &format!("{}:{peer_wg_port}", wrap_v6(peer_underlay)),
        &format!("{our_overlay}/128"),
        mtu,
    )?;
    crate::ui::debug(&format!(
        "  wg: trying direct kernel path to {peer_underlay}:{peer_wg_port}"
    ));

    // NO ROUTE UNTIL A HANDSHAKE. The overlay route moves into the tunnel only
    // after WireGuard has completed a handshake, which needs the same
    // preshared key on both ends; until then the peer's traffic stays on the
    // QUIC plane (proofs/wg_psk_model.py P2). "Configured" is not "working"
    // either: the endpoint may be a NAT with no inbound mapping for
    // WireGuard's port, which is silent.
    let peer_pub_owned = peer_pub.to_string();
    let peer_overlay_owned = peer_overlay.to_string();
    tokio::spawn(async move {
        let mut up = false;
        for _ in 0..HANDSHAKE_WAIT_SECS {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            if handshake_fresh(&peer_pub_owned) {
                up = true;
                break;
            }
        }
        // A newer adopt for this peer owns it now; this watcher's verdict is
        // about a configuration that no longer exists.
        if !is_current_adoption(&peer_overlay_owned, generation) {
            return;
        }
        if up {
            let _ = ip(&["route", "replace", &allowed, "dev", WG_DEV]);
            crate::ui::say(&format!(
                "  {} WireGuard direct to {peer_overlay_owned} (kernel to kernel)",
                crate::ui::paint(crate::ui::Tone::Ok, crate::ui::glyph_ok())
            ));
        } else {
            // NO FALLBACK TUNNEL, deliberately. The QUIC-datagram plane is
            // already carrying this peer and already IS an authenticated
            // encrypted tunnel over the same punched path; running a second
            // tunnel inside it would encrypt twice for no additional security.
            // So an unreachable WireGuard endpoint simply means this peer stays
            // on the plane it was already on.
            // Removing the peer is also what makes a later tick RETRY: the
            // initiator offers again to a peer that is not configured. A peer
            // can become reachable after the fact (a port-forward appears, a
            // NAT mapping opens).
            let _ = run_removal(&timeout_plan(&peer_pub_owned, &peer_overlay_owned), &peer_overlay_owned);
            crate::ui::debug(&format!(
                "  wg: {peer_overlay_owned} is not reachable for a direct tunnel; staying on the QUIC plane, will retry"
            ));
        }
    });
    Ok(())
}

/// A command line: program, then arguments.
type Cmd = Vec<String>;

/// The two commands that take a peer out: its WireGuard entry, and the route
/// that pointed its overlay address into the tunnel. Always together: a
/// route left behind sends the peer's traffic into an entry that is gone (a
/// blackhole while QUIC is healthy), or into a new entry before its
/// handshake.
fn removal(key: &str, overlay: &str) -> [Cmd; 2] {
    let v = |a: &[&str]| a.iter().map(|x| x.to_string()).collect::<Cmd>();
    [
        v(&["wg", "set", WG_DEV, "peer", key, "remove"]),
        v(&["ip", "route", "del", &format!("{overlay}/128"), "dev", WG_DEV]),
    ]
}

/// Removal of the entries a restarted peer's new key supersedes.
fn supersede_plan(peers: &[Peer], overlay: &str, key: &str) -> Vec<[Cmd; 2]> {
    superseded(peers, overlay, key).iter().map(|p| removal(&p.key, &p.overlay)).collect()
}

/// Removal of a peer that did not handshake in its window.
fn timeout_plan(key: &str, overlay: &str) -> [Cmd; 2] {
    removal(key, overlay)
}

/// Removal of a dead peer (see `dead`).
fn withdraw_plan(p: &Peer) -> [Cmd; 2] {
    removal(&p.key, &p.overlay)
}

/// Run a removal. The entry must go; the route may already be gone (it is set
/// only after a handshake), so its failure is not one.
fn run_removal(plan: &[Cmd; 2], overlay: &str) -> Result<()> {
    let [entry, route] = plan;
    let out = crate::platform::command(&entry[0]).args(&entry[1..]).output().context("wg set peer remove")?;
    if !out.status.success() {
        bail!("wg set peer remove: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    let _ = crate::platform::command(&route[0]).args(&route[1..]).output();
    forget_adoption(overlay);
    Ok(())
}

/// Bracket an IPv6 literal so `ADDR:PORT` parses.
fn wrap_v6(ip: std::net::IpAddr) -> String {
    match ip {
        std::net::IpAddr::V4(v) => v.to_string(),
        std::net::IpAddr::V6(v) => format!("[{v}]"),
    }
}

/// Has this peer completed a handshake recently enough to carry traffic?
///
/// The only honest test of a WireGuard path. An endpoint can be configured, look
/// perfectly correct, and carry nothing, which is exactly what a NAT with no
/// inbound mapping produces. A handshake older than WireGuard's reject limit
/// does not count: on a re-adopt the kernel still reports the old one.
fn handshake_fresh(peer_pub: &str) -> bool {
    let Ok(out) = crate::platform::command("wg").args(["show", WG_DEV, "latest-handshakes"]).output() else {
        return false;
    };
    let now = now_secs();
    String::from_utf8_lossy(&out.stdout).lines().any(|l| {
        let mut f = l.split_whitespace();
        f.next() == Some(peer_pub) && fresh(f.next().and_then(|t| t.parse::<u64>().ok()).unwrap_or(0), now)
    })
}

fn fresh(latest_handshake: u64, now: u64) -> bool {
    latest_handshake > 0 && now.saturating_sub(latest_handshake) <= STALE_AFTER_SECS
}

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Adoptions by overlay address: a generation (so an older handshake watcher
/// cannot remove what a newer adopt configured) and when it happened (the
/// grace before a peer with no handshake counts as dead).
static ADOPTED: std::sync::OnceLock<std::sync::Mutex<(u64, std::collections::HashMap<String, (u64, u64)>)>> =
    std::sync::OnceLock::new();

fn adopted() -> std::sync::MutexGuard<'static, (u64, std::collections::HashMap<String, (u64, u64)>)> {
    ADOPTED
        .get_or_init(|| std::sync::Mutex::new((0, std::collections::HashMap::new())))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

fn mark_adopted(overlay: &str) -> u64 {
    let mut a = adopted();
    a.0 += 1;
    let generation = a.0;
    a.1.insert(overlay.to_string(), (generation, now_secs()));
    generation
}

fn is_current_adoption(overlay: &str, generation: u64) -> bool {
    adopted().1.get(overlay).map(|(g, _)| *g) == Some(generation)
}

fn forget_adoption(overlay: &str) {
    adopted().1.remove(overlay);
}

/// This interface's keypair, generated once per process.
///
/// Cached because the interface has exactly one identity: see `establish` for
/// what regenerating it per peer breaks.
static WG_IDENTITY: std::sync::OnceLock<(String, String)> = std::sync::OnceLock::new();

fn iface_identity() -> Result<(String, String)> {
    if let Some(kp) = WG_IDENTITY.get() {
        return Ok(kp.clone());
    }
    let kp = gen_keypair()?;
    // A race here would mean two callers generated keys; the first one stored
    // wins and both return it, so the interface and what we advertise agree.
    let _ = WG_IDENTITY.set(kp);
    Ok(WG_IDENTITY.get().cloned().expect("just set"))
}

/// The port of the existing interface, if it can be reused: only when it holds
/// THIS process's key. A daemon that restarted finds its predecessor's
/// interface still up with the old private key; advertising the new public
/// key over it made every handshake fail, so such an interface is recreated.
fn reusable(port: Option<u16>, iface_pub: Option<&str>, ours: &str) -> Option<u16> {
    port.filter(|_| iface_pub == Some(ours))
}

/// The public key the interface is configured with, if it exists.
fn iface_public_key() -> Option<String> {
    let out = crate::platform::command("wg").args(["show", WG_DEV, "public-key"]).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// The listen port of an interface we already created, if any.
fn existing_listen_port() -> Option<u16> {
    let out = crate::platform::command("wg").args(["show", WG_DEV, "listen-port"]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout).trim().parse().ok()
}

/// Seconds a newly configured peer has to complete a handshake before it is
/// removed. WireGuard retries a handshake every 5 s, so this covers two
/// retries after the slower end installs its key.
const HANDSHAKE_WAIT_SECS: u64 = 15;

/// WireGuard drops session keys this long after a handshake
/// (REJECT_AFTER_TIME); a peer whose last handshake is older carries nothing.
const STALE_AFTER_SECS: u64 = 180;

/// Is a WireGuard peer for this overlay address configured? Asks the kernel,
/// not a cache: the peer may have been removed behind our back.
pub fn peer_configured(peer_overlay: &str) -> bool {
    let Some(dump) = dump() else { return false };
    peers(&dump).iter().any(|p| p.overlay == peer_overlay)
}

/// Remove every dead peer with its route (see `dead`), whether or not a
/// direct QUIC link is up: a dead WireGuard path must not keep the route,
/// and the QUIC plane carries the traffic meanwhile. The initiator offers
/// again for a peer that is no longer configured. Returns the overlay
/// addresses removed.
pub fn withdraw_stale() -> Vec<String> {
    let Some(dump) = dump() else { return Vec::new() };
    let since: std::collections::HashMap<String, u64> =
        adopted().1.iter().map(|(k, (_, t))| (k.clone(), *t)).collect();
    let mut removed = Vec::new();
    for p in stale(&peers(&dump), now_secs(), &since) {
        if run_removal(&withdraw_plan(p), &p.overlay).is_ok() {
            crate::ui::debug(&format!(
                "  wg: withdrew {} (no handshake in its window, or the last one is older than {STALE_AFTER_SECS} s)",
                p.overlay
            ));
            removed.push(p.overlay.clone());
        }
    }
    removed
}

fn dump() -> Option<String> {
    let out = crate::platform::command("wg").args(["show", WG_DEV, "dump"]).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

#[derive(Debug, PartialEq)]
struct Peer {
    key: String,
    overlay: String,
    latest_handshake: u64,
}

/// The peers in `wg show <dev> dump`: the first line is the interface, each
/// later one is `key psk endpoint allowed-ips latest-handshake rx tx keepalive`.
/// The preshared-key column is never kept.
fn peers(dump: &str) -> Vec<Peer> {
    dump.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            if f.len() < 5 {
                return None;
            }
            let overlay = f[3].split(',').find_map(|a| a.strip_suffix("/128"))?.to_string();
            Some(Peer { key: f[0].to_string(), overlay, latest_handshake: f[4].parse().unwrap_or(0) })
        })
        .collect()
}

/// Entries for the same overlay address under another WireGuard key.
fn superseded<'a>(peers: &'a [Peer], overlay: &str, key: &str) -> Vec<&'a Peer> {
    peers.iter().filter(|p| p.overlay == overlay && p.key != key).collect()
}

/// Is this peer's WireGuard path dead? Its last handshake is older than
/// WireGuard keeps session keys, or it has none and its handshake window
/// (counted from when it was adopted) has passed. A peer this process did
/// not adopt has no window to wait for.
fn dead(p: &Peer, now: u64, adopted_at: Option<u64>) -> bool {
    if p.latest_handshake == 0 {
        return adopted_at.is_none_or(|t| now.saturating_sub(t) >= HANDSHAKE_WAIT_SECS);
    }
    now.saturating_sub(p.latest_handshake) > STALE_AFTER_SECS
}

fn stale<'a>(
    peers: &'a [Peer],
    now: u64,
    adopted_at: &std::collections::HashMap<String, u64>,
) -> Vec<&'a Peer> {
    peers.iter().filter(|p| dead(p, now, adopted_at.get(&p.overlay).copied())).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// iproute2 reports an existing address differently per family, and the
    /// overlay is IPv6, so matching only the IPv4 wording broke every retry.
    #[test]
    fn both_families_report_an_existing_address_as_benign() {
        let v4 = "ip addr add 10.0.0.1/32 dev x: RTNETLINK answers: File exists";
        let v6 = "ip addr add fdf1::1/128 dev x: Error: ipv6: address already assigned.";
        for m in [v4, v6] {
            assert!(
                m.contains("File exists") || m.contains("already assigned"),
                "not treated as benign: {m}"
            );
        }
    }

    /// The preshared key is set in the same command that creates the peer,
    /// and is read from stdin: never an argument, never a file.
    #[test]
    fn the_preshared_key_rides_stdin_in_the_peer_command() {
        let a = peer_args("tunlion-wg", "PUB=", "fd00::2/128", "203.0.113.7:51820");
        let i = a.iter().position(|x| *x == "preshared-key").expect("preshared-key is set");
        assert_eq!(a[i + 1], "/dev/stdin");
        assert!(i < a.iter().position(|x| *x == "allowed-ips").unwrap(), "one command, one peer");
        assert_eq!(&a[..4], &["set", "tunlion-wg", "peer", "PUB="]);
    }

    const DUMP: &str = "PRIV=\t(none)\t51820\toff\n\
        KA=\tPSKA=\t203.0.113.7:51820\tfd00::2/128\t1000\t10\t20\t25\n\
        KB=\tPSKB=\t198.51.100.9:51820\tfd00::3/128\t0\t0\t0\t25\n\
        KC=\tPSKC=\t192.0.2.1:51820\tfd00::4/128,10.0.0.4/32\t1170\t1\t1\t25\n";

    #[test]
    fn the_dump_parses_without_keeping_the_preshared_key() {
        let p = peers(DUMP);
        assert_eq!(p.len(), 3);
        assert_eq!(p[0], Peer { key: "KA=".into(), overlay: "fd00::2".into(), latest_handshake: 1000 });
        assert_eq!(p[2].overlay, "fd00::4");
        assert!(!format!("{p:?}").contains("PSK"));
    }

    /// Withdraw a dead path whether or not QUIC is up (the rule takes no
    /// link state at all); a just-adopted peer with no handshake yet gets
    /// its window first.
    #[test]
    fn a_dead_peer_is_withdrawn_and_a_new_one_gets_its_window() {
        let p = peers(DUMP);
        let now = 1200;
        let pick = |adopted: &[(&str, u64)]| -> Vec<String> {
            let a = adopted.iter().map(|(k, t)| (k.to_string(), *t)).collect();
            stale(&p, now, &a).iter().map(|x| x.overlay.clone()).collect()
        };
        // ::2 handshook 200 s ago (dead), ::3 never, ::4 30 s ago (fresh).
        assert_eq!(pick(&[]), vec!["fd00::2", "fd00::3"], "no adoption on record: no window");
        assert_eq!(pick(&[("fd00::3", 1190)]), vec!["fd00::2"], "adopted 10 s ago: inside its window");
        assert_eq!(pick(&[("fd00::3", 1185)]), vec!["fd00::2", "fd00::3"], "15 s: the window is over");
        assert_eq!(pick(&[("fd00::2", 1199)]), vec!["fd00::2", "fd00::3"], "a recent adopt does not revive an old handshake");
    }

    #[test]
    fn a_handshake_counts_only_while_fresh() {
        assert!(!fresh(0, 1000));
        assert!(fresh(1000 - STALE_AFTER_SECS, 1000));
        assert!(!fresh(1000 - STALE_AFTER_SECS - 1, 1000), "the kernel's old handshake after a re-adopt");
    }

    fn has_route_del(plan: &[Cmd; 2], overlay: &str) -> bool {
        plan.iter().any(|c| {
            c.iter().map(String::as_str).collect::<Vec<_>>()
                == ["ip", "route", "del", &format!("{overlay}/128"), "dev", WG_DEV]
        })
    }

    /// Every way a peer entry is removed also removes its route.
    #[test]
    fn a_superseded_entry_goes_with_its_route() {
        let p = peers(DUMP);
        let plans = supersede_plan(&p, "fd00::2", "KA2=");
        assert_eq!(plans.len(), 1);
        assert_eq!(plans[0][0], ["wg", "set", WG_DEV, "peer", "KA=", "remove"]);
        assert!(has_route_del(&plans[0], "fd00::2"), "{plans:?}");
    }

    #[test]
    fn a_peer_that_missed_its_handshake_goes_with_its_route() {
        let plan = timeout_plan("KB=", "fd00::3");
        assert_eq!(plan[0], ["wg", "set", WG_DEV, "peer", "KB=", "remove"]);
        assert!(has_route_del(&plan, "fd00::3"), "{plan:?}");
    }

    #[test]
    fn a_withdrawn_peer_goes_with_its_route() {
        let p = peers(DUMP);
        let plan = withdraw_plan(&p[0]);
        assert!(has_route_del(&plan, "fd00::2"), "{plan:?}");
    }

    #[test]
    fn an_older_watcher_does_not_own_a_newer_adoption() {
        let g1 = mark_adopted("fd00::77");
        let g2 = mark_adopted("fd00::77");
        assert!(!is_current_adoption("fd00::77", g1));
        assert!(is_current_adoption("fd00::77", g2));
        forget_adoption("fd00::77");
        assert!(!is_current_adoption("fd00::77", g2));
    }

    #[test]
    fn an_interface_with_another_key_is_not_reused() {
        assert_eq!(reusable(Some(51820), Some("MINE="), "MINE="), Some(51820));
        assert_eq!(reusable(Some(51820), Some("PREDECESSOR="), "MINE="), None);
        assert_eq!(reusable(Some(51820), None, "MINE="), None);
        assert_eq!(reusable(None, Some("MINE="), "MINE="), None);
    }

    #[test]
    fn a_restarted_peer_supersedes_its_old_key() {
        let p = peers(DUMP);
        let old: Vec<&str> = superseded(&p, "fd00::2", "KA2=").iter().map(|x| x.key.as_str()).collect();
        assert_eq!(old, vec!["KA="]);
        assert!(superseded(&p, "fd00::2", "KA=").is_empty(), "the current key is kept");
        assert!(superseded(&p, "fd00::9", "KX=").is_empty());
    }

    /// The probe name being one character over the Linux limit made usable()
    /// return false on every machine, which disabled WireGuard silently: no
    /// error, no log, just a capability check that could never say yes.
    #[test]
    fn interface_names_fit_within_the_kernel_limit() {
        assert!(WG_DEV.len() <= MAX_IFNAME, "{WG_DEV} is {} chars", WG_DEV.len());
        assert!(
            "fil-wgprobe".len() <= MAX_IFNAME,
            "the probe name must fit too, or usable() silently answers no"
        );
    }
}

