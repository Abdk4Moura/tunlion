//! Which local addresses a direct link offers: the interface filter
//! settings, the observed public IP cache, and candidate gathering.

use super::*;

// ====================================================== candidate gathering ==

// ============================================================= CIDR filter ==

/// A single CIDR rule: network IP + prefix length.
struct CidrRule {
    ip: IpAddr,
    prefix_len: u8,
}

fn parse_cidr(s: &str) -> Option<CidrRule> {
    let s = s.trim();
    let (ip_str, len_str) = s.split_once('/')?;
    let ip: IpAddr = ip_str.parse().ok()?;
    let prefix_len: u8 = len_str.parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    if prefix_len > max {
        return None;
    }
    Some(CidrRule { ip, prefix_len })
}

fn ip_matches_cidr(ip: &IpAddr, rule: &CidrRule) -> bool {
    match (ip, &rule.ip) {
        (IpAddr::V4(a), IpAddr::V4(net)) => {
            let mask = u32::MAX.checked_shl(32 - rule.prefix_len as u32).unwrap_or(0);
            u32::from(*a) & mask == u32::from(*net) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(net)) => {
            let mask = u128::MAX.checked_shl(128 - rule.prefix_len as u32).unwrap_or(0);
            u128::from(*a) & mask == u128::from(*net) & mask
        }
        _ => false,
    }
}

/// Expand a friendly group name into CIDR rules. Groups:
///   tailscale → 100.64.0.0/10  (Tailscale / CGNAT overlay)
///   docker    → 172.17.0.0/16  (docker0 bridge default)
fn expand_group(item: &str) -> Vec<CidrRule> {
    match item.to_ascii_lowercase().as_str() {
        "tailscale" => parse_cidr("100.64.0.0/10").into_iter().collect(),
        "docker" => parse_cidr("172.17.0.0/16").into_iter().collect(),
        _ => vec![],
    }
}

/// Parse one avoid/prefer CSV entry, normalizing both CIDRs and groups.
fn parse_rule_item(item: &str) -> Vec<CidrRule> {
    let item = item.trim();
    if item.is_empty() {
        return vec![];
    }
    // Try as CIDR first
    if let Some(r) = parse_cidr(item) {
        return vec![r];
    }
    // Try as friendly group
    let groups = expand_group(item);
    if !groups.is_empty() {
        return groups;
    }
    // Not a CIDR or group — could be an interface name (not supported yet).
    // Silently ignore; avoid being noisy.
    vec![]
}

fn parse_rule_list(csv: &str) -> Vec<CidrRule> {
    csv.split(',')
        .flat_map(parse_rule_item)
        .collect()
}

/// Read one iface setting, per-peer aware. For the membership store
/// ("interfaces"), returns the raw JSON. For prefer, reads from config.
fn read_iface_setting(context: &crate::TransportContext, key: &str, peer: Option<&str>) -> String {
    if key == "interfaces" {
        return context.membership(peer);
    }
    context.setting(key, peer).unwrap_or_default()
}

/// Filter local IPs for candidate gathering using membership (avoid/only store)
/// and arrangement (prefer ordering). Membership decides which IPs are ELIGIBLE;
/// prefer only orders the survivors.
pub(super) fn filter_local_ips(context: &crate::TransportContext, ips: Vec<IpAddr>, peer: Option<&str>) -> Vec<IpAddr> {
    // --- membership: eligible set from the shared interfaces store ---
    let membership_raw = read_iface_setting(context, "interfaces", peer);
    let (membership_mode, membership_items) = parse_membership(&membership_raw);
    let avoid_rules = if membership_mode == "avoid" {
        parse_rule_list(&membership_items)
    } else {
        vec![]
    };
    let only_rules = if membership_mode == "only" {
        parse_rule_list(&membership_items)
    } else {
        vec![]
    };

    // --- arrangement: prefer ordering (soft by default) ---
    let prefer = read_iface_setting(context, "prefer", peer);
    let prefer_rules = parse_rule_list(&prefer);

    // If no rules at all, pass through unchanged
    if membership_mode.is_empty() && prefer.is_empty() {
        return ips;
    }

    let mut kept: Vec<(IpAddr, u8)> = ips
        .into_iter()
        .filter(|ip| {
            if ip.is_loopback() {
                return true; // never filter loopback
            }
            // Avoid mode: drop matching IPs (deny list)
            for r in &avoid_rules {
                if ip_matches_cidr(ip, r) {
                    return false;
                }
            }
            // Only mode: keep only matching IPs (allow list)
            if !only_rules.is_empty() {
                return only_rules.iter().any(|r| ip_matches_cidr(ip, r));
            }
            true
        })
        .map(|ip| {
            // Prefer: weight 0 for preferred, 1 for fallback
            let weight: u8 = if prefer_rules.iter().any(|r| ip_matches_cidr(&ip, r)) {
                0
            } else {
                1
            };
            (ip, weight)
        })
        .collect();

    if kept.is_empty() {
        crate::hooks::debug("membership filter removed ALL host candidates");
        return vec![];
    }

    kept.sort_by_key(|(_, w)| *w);
    kept.into_iter().map(|(ip, _)| ip).collect()
}

/// Parse the shared interfaces store value (JSON membership) into (mode, items).
/// Returns ("", "") when the store is empty or unparseable.
fn parse_membership(raw: &str) -> (String, String) {
    if raw.is_empty() {
        return (String::new(), String::new());
    }
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(raw) {
        let mode = v["m"].as_str().unwrap_or("").to_string();
        let items = v["i"].as_str().unwrap_or("").to_string();
        return (mode, items);
    }
    (String::new(), String::new())
}

/// Every local non-loopback interface IP (v4+v6). Std-only: enumerate by
/// "connecting" UDP sockets to public anchors and reading the chosen local
/// addr (no packets sent). This yields the primary routable v4 and v6 source
/// addresses, the ones a peer on the same LAN / overlay can actually reach.
pub(crate) fn local_ips() -> Vec<IpAddr> {
    let mut out = Vec::new();
    // v4 default route source
    if let Ok(s) = UdpSocket::bind("0.0.0.0:0") {
        if s.connect(("8.8.8.8", 9)).is_ok() {
            if let Ok(la) = s.local_addr() {
                let ip = la.ip();
                if !ip.is_loopback() && !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
    }
    // v6 default route source
    if let Ok(s) = UdpSocket::bind("[::]:0") {
        if s.connect(("2001:4860:4860::8888", 9)).is_ok() {
            if let Ok(la) = s.local_addr() {
                let ip = la.ip();
                if !ip.is_loopback() && !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
    }
    // Loopback last-resort: same-host gates (and CI) dial 127.0.0.1. Real
    // cross-host pairing ignores it (the peer can't reach our loopback).
    let lo: IpAddr = "127.0.0.1".parse().unwrap();
    out.push(lo);
    out
}

pub fn local_ip_snapshot_with_context(context: &crate::TransportContext) -> Vec<String> {
    #[cfg(feature = "sim")]
    if let Some(backend) = context.direct_backend() {
        return backend.local_ip_snapshot();
    }
    #[cfg(not(feature = "sim"))]
    let _ = context;
    local_ip_snapshot()
}

/// P5 (GAP-6): a stable, sorted snapshot of the local ROUTABLE source addresses
/// (loopback excluded, it never changes and would mask a real handoff). The
/// relay->direct prober polls this each tick: a change (new/removed interface,
/// wifi<->cellular handoff, default-route move) is the strongest portable "a new
/// direct path may exist NOW" signal, and triggers an immediate re-probe. Cheap
/// (two UDP `connect`s, no packets) and dependency-free, no platform netlink.
pub fn local_ip_snapshot() -> Vec<String> {
    let mut v: Vec<String> = local_ips()
        .into_iter()
        .filter(|ip| !ip.is_loopback())
        .map(|ip| ip.to_string())
        .collect();
    v.sort();
    v.dedup();
    v
}

/// Public IP for cross-NAT reachability: `TUNLION_PUBLIC_IP` override wins,
/// else a one-line `GET /api/whoami` echo of CF-Connecting-IP (the droplet is
/// behind Cloudflare; the backend reads that header). Best-effort, failure
/// just means we advertise no public candidate.
/// Our public IP, learned from `{server}/api/whoami`. This sits on the
/// CRITICAL PATH of every connect: `gather_candidates` calls it before the
/// transport-offer can be sent, and the long-lived `up` acceptor pays it on
/// EVERY incoming connect (the initiator waits on that reply). The public IP is
/// STABLE for a box, only the ephemeral UDP port rotates per bind, so the IP is
/// safe to memoize for a short TTL even though the endpoint cache (which keyed on
/// the rotating port) was not. A cache miss/expiry just refetches; the env
/// override always wins and never touches the network.
const PUBIP_TTL: std::time::Duration = std::time::Duration::from_secs(300);

pub(crate) struct PubIpEntry {
    pub(super) server: String,
    pub(super) ip: IpAddr,
    pub(super) at: crate::clock::Instant,
}


/// Our public IP as OBSERVED by an authenticated peer (#237): the peer saw us
/// connect from this address, so it is the only source NOT chosen by the party
/// under suspicion (the signaling server). It SUPERSEDES the `/api/whoami`
/// assertion (the context-owned public-IP cache, including the
/// `warm_public_ip` pre-warm at daemon start): once a peer has seen us, the
/// server's guess is ignored. Empty until a peer has actually connected to us.

/// The address an authenticated peer observed us connecting from, if any.
pub async fn observed_public_ip(context: &crate::TransportContext) -> Option<IpAddr> {
    *context.observed_ip().lock().await
}

pub(super) async fn record_observed_ip(context: &crate::TransportContext, ip: IpAddr) {
    *context.observed_ip().lock().await = Some(ip);
}

/// Pure freshness test, split out so the TTL/server-match logic is unit-testable
/// without a clock or the network. A cached IP is reusable only for the SAME
/// server and only while younger than the TTL.
pub(super) fn pubip_fresh(cached_server: &str, age: std::time::Duration, want_server: &str, ttl: std::time::Duration) -> bool {
    cached_server == want_server && age < ttl
}

async fn public_ip(context: &crate::TransportContext, server: &str) -> Option<IpAddr> {
    if let Ok(v) = std::env::var("TUNLION_PUBLIC_IP") {
        if let Ok(ip) = v.trim().parse::<IpAddr>() {
            return Some(ip);
        }
    }
    let cache = context.public_ip_cache();
    // Read the cache under a short-held lock (NEVER across the await below).
    let stale = {
        let guard = cache.lock().await;
        match guard.as_ref() {
            Some(e) if pubip_fresh(&e.server, e.at.elapsed(), server, PUBIP_TTL) => return Some(e.ip),
            Some(e) if e.server == server => Some(e.ip),
            _ => None,
        }
    };
    // An expired answer for this server is still the best guess (a box's
    // public IP rarely moves). Use it now and refresh off the caller: this runs
    // inside a fleet arm in the daemon event loop, and a whoami against a
    // server that stopped answering held the loop for its whole timeout on
    // every arm. Only a cold cache (first connect) waits for the round trip.
    if let Some(ip) = stale {
        if !PUBIP_REFRESHING.swap(true, std::sync::atomic::Ordering::SeqCst) {
            let (context, server) = (context.clone(), server.to_string());
            tokio::spawn(async move {
                let _ = fetch_public_ip(&context, &server).await;
                PUBIP_REFRESHING.store(false, std::sync::atomic::Ordering::SeqCst);
            });
        }
        return Some(ip);
    }
    fetch_public_ip(context, server).await
}

/// At most one background whoami refresh at a time.
static PUBIP_REFRESHING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The `/api/whoami` round trip, recording the answer in the cache.
async fn fetch_public_ip(context: &crate::TransportContext, server: &str) -> Option<IpAddr> {
    let cache = context.public_ip_cache();
    let url = format!("{server}/api/whoami");
    let client = crate::http::client_builder()
        .ok()?
        .timeout(std::time::Duration::from_secs(3))
        .build()
        .ok()?;
    let resp = client.get(&url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let v: Value = resp.json().await.ok()?;
    let ip = v["ip"].as_str()?.trim().parse::<IpAddr>().ok()?;
    // Record for the next connect. A concurrent cold fetch may overwrite this
    // with an identical value, which is harmless (idempotent).
    let mut guard = cache.lock().await;
    *guard = Some(PubIpEntry { server: server.to_string(), ip, at: crate::clock::Instant::now() });
    Some(ip)
}

/// Pre-resolve and cache our public IP. The `up` acceptor calls this at startup
/// so its FIRST incoming connect answers the transport-offer without an inline
/// `/api/whoami` round trip (subsequent connects already hit the warm cache).
/// Best-effort: a failure leaves the cache empty and the normal lazy path runs.
pub async fn warm_public_ip(context: &crate::TransportContext, server: &str) {
    let _ = public_ip(context, server).await;
}

/// Format an addr as a candidate string; v6 gets brackets so `[ip]:port` parses.
/// tunlion's overlay prefixes. They equal `filament_overlay::prefix_cidr` and
/// `prefix_v4_cidr` (pinned by a CLI test); not a dependency, because the
/// overlay crate must stay out of a transport graph built without the mesh.
pub const OVERLAY_PREFIXES: [&str; 2] = ["fdf1:1af7:c30d::/48", "198.18.0.0/15"];

/// Inside tunlion's overlay prefixes.
fn in_own_overlay_range(ip: &IpAddr) -> bool {
    OVERLAY_PREFIXES.iter().filter_map(|c| parse_cidr(c)).any(|r| ip_matches_cidr(ip, &r))
}

fn cand_str(ip: IpAddr, port: u16) -> String {
    SocketAddr::new(ip, port).to_string()
}

/// Test-only: suppress rung-1's public (`whoami`) candidate. `/api/whoami`
/// returns IP only, NO port, so rung-1 advertises `public_ip:local_port`, which
/// is correct ONLY when the NAT preserves the source port (Linux MASQUERADE in
/// the lab happens to). On the very common NAT that does NOT preserve the port,
/// that guessed candidate is wrong and rung-1's public path fails, which is
/// exactly the class rung-2's STUN-learned srflx (real external port) exists to
/// catch. This knob models that NAT class so the cone gate can exercise rung-2 in
/// isolation. NOT a product knob, only the hole-punch gate sets it.
fn suppress_public() -> bool {
    std::env::var("TUNLION_DIRECT_NO_PUBLIC").map(|v| v == "1").unwrap_or(false)
}

/// Test-only: advertise ONLY the server-asserted (`whoami`) public candidate.
/// Uses the SAME single adopted-value computation as the normal path and returns
/// `(vec![the adopted address], Some(it))` when one was adopted. The gate C
/// fixture uses it to make the direct race DIAL a real, unanswerable address
/// (TEST-NET) and fail for real, so the fallback attribution names a candidate
/// that was actually dialed on the wire - not a simulated stand-in. NOT a
/// product knob, only the whoami-candidate gate sets it.
fn only_public() -> bool {
    std::env::var("TUNLION_DIRECT_ONLY_PUBLIC").map(|v| v == "1").unwrap_or(false)
}

/// Test-only: pin candidates to loopback (`127.0.0.1`). A multi-homed host (a
/// cloud box with eth0/private/docker/tailscale/bridge IPs) advertises many
/// local candidates; the simultaneous-open race can then pick a pair that can't
/// actually carry data, so even a CLEAN same-host transfer is flaky. This knob
/// makes same-host gates deterministic by advertising ONLY loopback. NOT a
/// product knob, only the local sim gates set it.
/// Test-only, compiled in ONLY under `--features test-hooks`; the production
/// twin returns `false` so a default/release build never reads the env and
/// advertises the real candidate set.
#[cfg(feature = "test-hooks")]
fn loopback_only() -> bool {
    std::env::var("TUNLION_DIRECT_LOOPBACK_ONLY").map(|v| v == "1").unwrap_or(false)
}
#[cfg(not(feature = "test-hooks"))]
#[inline]
fn loopback_only() -> bool {
    false
}

/// True exactly when the dial-ahead for candidate `cand` is a dial OF the
/// peer's claimed server-asserted address. The peer's claim comes off the
/// wire untrusted, so this is the ONLY thing that may let the fallback name
/// it: the name and the dialed address must be the SAME socket. A claim that
/// does not parse, or a candidate that does not parse, or two addresses that
/// merely look alike, all yield false - the attribution may only state a fact
/// it established by dialing.
pub(super) fn dials_claimed(claimed: Option<SocketAddr>, cand: &str) -> bool {
    match (claimed, cand.parse::<SocketAddr>()) {
        (Some(c), Ok(a)) => c == a,
        _ => false,
    }
}

/// Gather all advertisable candidates for our bound endpoint port, and return
/// (cands, adopted_server_public) where the second element is exactly the
/// server-asserted (`whoami`) candidate that was ADOPTED into the set - computed
/// in the SAME place the push decision is made, so there is no second copy of
/// the rule to desynchronize. `Some(s)` means `s` was appended on the server's
/// say-so alone (no peer had observed us, whoami not suppressed, and the answer
/// was not a local address); `None` means no server-chosen address was adopted.
/// The relay fallback carries that value to name it at the decision, so the
/// attribution can never name an address the candidate set did not contain.
/// `peer` is optional — when provided, per-peer avoid/prefer overrides are read.
pub async fn gather_candidates(context: &crate::TransportContext, server: &str, port: u16) -> (Vec<String>, Option<String>) {
    #[cfg(feature = "sim")]
    if let Some(backend) = context.direct_backend() {
        return backend.gather_candidates(server, port).await;
    }
    let peer: Option<&str> = None; // per-peer filter not yet wired from callers
    if loopback_only() {
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        return (vec![cand_str(lo, port)], None);
    }
    let mut all_local = local_ips();
    // Local discovery on: offer every interface's addresses, not only the
    // default-route sources, so a peer on the same switch, tunnel or overlay
    // is dialed there (docs/protocol/local-discovery.md, "candidate merge").
    // Interfaces by capability, none by name; the membership filter below
    // still applies.
    if crate::lan::enabled(context) {
        let skip = crate::lan::skip(context);
        for i in crate::lan::interfaces() {
            if skip.matches(&i) || i.flags.loopback {
                continue;
            }
            for a in &i.addrs {
                // The signaled race on the far end has no route-ownership
                // guard, and our own overlay address is only reachable over
                // our link to that peer: keep tunlion's overlay ranges out of
                // this path. (The lan hello carries them; its receiver drops
                // exactly the circular ones by ownership.)
                if in_own_overlay_range(&a.ip) {
                    continue;
                }
                if tunlion_lan::record::advertisable(&a.ip) && !all_local.contains(&a.ip) {
                    all_local.insert(all_local.len().saturating_sub(1), a.ip);
                }
            }
        }
    }
    let ips = filter_local_ips(context, all_local.clone(), peer);
    let mut cands: Vec<String> = ips.into_iter().map(|ip| cand_str(ip, port)).collect();
    if cands.is_empty() && !all_local.is_empty() {
        crate::hooks::debug("iface filter removed ALL host candidates; connectivity may fail");
    }
    let mut adopted_server_public: Option<String> = None;
    if !suppress_public() {
        // #237: the peer-observed address (an authenticated peer saw us connect
        // from it) SUPERSEDES the server's whoami assertion, including the
        // warm pre-warm cache. whoami is only a bootstrap hint for FIRST
        // contact, before any peer has observed us; a wrong answer there costs
        // one slow connection instead of a standing downgrade.
        let observed = observed_public_ip(context).await;
        let pip = match observed {
            Some(ip) => Some(ip),
            None => public_ip(context, server).await,
        };
        if let Some(pip) = pip {
            let s = cand_str(pip, port);
            if !cands.contains(&s) {
                if observed.is_none() && !all_local.contains(&pip) {
                    // Gate C (#237): the SAME edge that makes this candidate
                    // server-asserted (adopted on the server's say-so, before
                    // any peer observed us, not local) is the one the fallback
                    // uses to NAME it. Carried value first, forecast second -
                    // one computation, one condition.
                    adopted_server_public = Some(s.clone());
                    // Diagnostic detail, demoted to -v. The HEADLINE is the
                    // fallback attribution in `expired_direct` (the moment of
                    // the symptom), not this forecast.
                    crate::hooks::debug(&format!(
                        "public candidate {s} is server-asserted (bootstrap hint) and unverified; the relay fallback will name it if it never answers"
                    ));
                }
                cands.push(s);
            }
        }
    }
    // Test-only (gate C positive): strip everything but the adopted server-
    // asserted candidate so the race DIALS it for real and fails for real.
    if only_public() {
        return match adopted_server_public.as_ref() {
            Some(s) => (vec![s.clone()], adopted_server_public),
            None => (Vec::new(), None),
        };
    }
    (cands, adopted_server_public)
}

