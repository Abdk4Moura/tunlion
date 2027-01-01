//! Reaching the signaling server over HTTP: happy-eyeballs DNS with a
//! per-context address cache, and the `/api/config` and `/api/room` fetches.

use super::*;
use std::path::{Path, PathBuf};

pub const SIGNALING_DNS_CACHE_FILE: &str = "signaling-dns.json";

pub fn signaling_dns_cache_path(root: &Path) -> PathBuf {
    root.join(SIGNALING_DNS_CACHE_FILE)
}

// ----------------------------------------------------------- DNS happy-eyes --
//
// Why this exists: on some hosts (notably a multi-homed systemd-resolved box
// with both a LAN resolver and Tailscale MagicDNS) the FIRST `getaddrinfo` of
// the signaling host after the resolver state goes cold stalls ~5 s before it
// answers, even though each upstream server answers in milliseconds when asked
// directly. Every `tunlion ssh`/`send`/`recv` is a fresh process, so its DNS
// cache is cold and that stall lands squarely on the signaling phase (measured
// 5.6 s vs a ~0.5 s warm connect, blowing the 1.2 s budget).
//
// The fix is in-app and helps every user, not just that box: after a connect
// succeeds we remember the host's resolved IPs in the config dir, and on the
// next connect we RACE a fresh OS resolution against the cached IPs. A slow
// resolver can no longer gate the connection, the cached IP wins the race and
// the connect proceeds in ~0.5 s; the fresh resolution, when it lands, refreshes
// the cache. TLS SNI / Host stay the original hostname (we only steer which IP
// the TCP connect targets, via reqwest `resolve_to_addrs`), so certificate
// validation is unchanged. The cached IP is never trusted blindly: it is only
// ever an alternate connect target for the same hostname+TLS, and the fresh
// resolution always runs alongside it.

/// Bounded wait for the fresh OS resolution before the cached IPs are allowed
/// to win the race outright. Comfortably above a healthy resolver's answer
/// (single-digit to low-hundreds ms) and well below the ~5 s cold stall, so a
/// healthy box always uses fresh DNS and only a stalling resolver falls back to
/// the cache. Overridable via `TUNLION_DNS_RACE_MS`.
const DNS_RACE_MS_DEFAULT: u64 = 700;

fn dns_race_ms() -> u64 {
    std::env::var("TUNLION_DNS_RACE_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(DNS_RACE_MS_DEFAULT)
}

/// Hard cap on the fresh OS resolution itself, so our own pre-resolve can never
/// hang the process even when the cache is empty (first ever connect from a box
/// with the cold-resolver stall). Above the observed worst case (~7.4 s) with
/// headroom. Overridable via `TUNLION_DNS_TIMEOUT_MS`.
const DNS_TIMEOUT_MS_DEFAULT: u64 = 9_000;

fn dns_timeout_ms() -> u64 {
    std::env::var("TUNLION_DNS_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(DNS_TIMEOUT_MS_DEFAULT)
}

/// Pull `host` and `port` out of an `http(s)://` URL for resolution. Returns the
/// conventional port for the scheme when none is given. Pure (no I/O) so the
/// parse is unit-testable.
pub(crate) fn host_port_from_url(url: &str) -> Option<(String, u16)> {
    let (scheme, rest) = url.split_once("://")?;
    // Strip path/query, keep only the authority.
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    // Drop any userinfo.
    let hostport = authority.rsplit('@').next().unwrap_or(authority);
    let default_port = match scheme.to_ascii_lowercase().as_str() {
        "https" | "wss" => 443,
        "http" | "ws" => 80,
        _ => return None,
    };
    // IPv6 literal: [::1]:443
    if let Some(hp) = hostport.strip_prefix('[') {
        let (h, after) = hp.split_once(']')?;
        let port = after
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(default_port);
        return Some((h.to_string(), port));
    }
    match hostport.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() => {
            let port = p.parse::<u16>().unwrap_or(default_port);
            Some((h.to_string(), port))
        }
        _ => Some((hostport.to_string(), default_port)),
    }
}

/// Parse a persisted DNS-cache document for `host` into usable `SocketAddr`s at
/// `port`. The document is `{ "<host>": ["ip", ...], ... }`. Pure (no I/O) so
/// selection is unit-testable; robust to a missing host / malformed entries.
pub(crate) fn cached_addrs_from_doc(doc: &Value, host: &str, port: u16) -> Vec<SocketAddr> {
    doc.get(host)
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str())
                .filter_map(|s| s.parse::<IpAddr>().ok())
                .map(|ip| SocketAddr::new(ip, port))
                .collect()
        })
        .unwrap_or_default()
}

fn read_cached_addrs(context: &crate::TransportContext, host: &str, port: u16) -> Vec<SocketAddr> {
    let Some(path) = context.dns_cache_path() else { return Vec::new() };
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let Ok(doc) = serde_json::from_str::<Value>(&text) else {
        return Vec::new();
    };
    cached_addrs_from_doc(&doc, host, port)
}

/// Persist the freshly-resolved IPs for `host` (best-effort, never fatal). Reads
/// the existing doc so other hosts' entries survive.
fn write_cached_addrs(context: &crate::TransportContext, host: &str, addrs: &[SocketAddr]) {
    if addrs.is_empty() {
        return;
    }
    let Some(path) = context.dns_cache_path() else { return };
    if let Some(dir) = path.parent() {
        if !dir.is_dir() {
            let _ = secret_write::create_private_dir_all(dir);
        }
    }
    let mut doc = std::fs::read_to_string(&path)
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .filter(|v| v.is_object())
        .unwrap_or_else(|| json!({}));
    let ips: Vec<String> = addrs.iter().map(|a| a.ip().to_string()).collect();
    doc[host] = json!(ips);
    // Owner-only whatever the umask: this sits in the config directory, and a
    // world-writable cache lets anyone point the next connect elsewhere.
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    if let Ok(mut f) = opts.open(&path) {
        use std::io::Write;
        let _ = f.write_all(doc.to_string().as_bytes());
    }
}

/// Resolve `host:port` to connect targets, immune to a cold-resolver stall.
///
/// Races a fresh OS resolution (capped at `dns_timeout_ms`) against the IPs
/// cached from a previous successful connect:
///   - Fresh resolution wins if it answers within `dns_race_ms` (the healthy
///     case): its result is returned AND written back to the cache.
///   - Otherwise the cached IPs are returned immediately so a stalling resolver
///     never gates the connect; the fresh resolution keeps running and updates
///     the cache when (if) it lands, for next time.
///   - No cache and a slow resolver: we wait out the fresh resolution (bounded
///     by `dns_timeout_ms`), the unavoidable first-ever-connect cost.
///
/// Returns the IPs to hand to reqwest `resolve_to_addrs`. An empty result means
/// "resolve normally" (caller omits the override and lets reqwest resolve).
/// Side effect: a successful fresh lookup also warms the OS resolver cache, so a
/// socket.io connect that resolves the same host moments later hits warm cache.
pub(crate) async fn resolve_warm(context: &crate::TransportContext, host: &str, port: u16) -> Vec<SocketAddr> {
    resolve_warm_with(
        context,
        host,
        port,
        Duration::from_millis(dns_race_ms()),
        Duration::from_millis(dns_timeout_ms()),
        |host: String| async move {
            match tokio::net::lookup_host(host).await {
                Ok(it) => it.collect(),
                Err(_) => Vec::new(),
            }
        },
    )
    .await
}

/// The resolver is a parameter so a test can hold the fresh lookup and prove the
/// detached writer captures the context it was started with, without real DNS.
async fn resolve_warm_with<F, Fut>(
    context: &crate::TransportContext,
    host: &str,
    port: u16,
    race: Duration,
    timeout: Duration,
    lookup: F,
) -> Vec<SocketAddr>
where
    F: FnOnce(String) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Vec<SocketAddr>> + Send + 'static,
{
    // Skip the dance for an IP literal: nothing to resolve or cache.
    if host.parse::<IpAddr>().is_ok() {
        return Vec::new();
    }
    let cached = read_cached_addrs(context, host, port);
    let host_owned = format!("{host}:{port}");
    let host_for_cache = host.to_string();
    let context = context.clone();
    let fresh = tokio::spawn(async move {
        match tokio::time::timeout(timeout, lookup(host_owned)).await {
            Ok(addrs) => {
                if !addrs.is_empty() {
                    write_cached_addrs(&context, &host_for_cache, &addrs);
                }
                addrs
            }
            Err(_) => Vec::new(),
        }
    });

    let result = if cached.is_empty() {
        // Nothing to fall back to: take whatever fresh resolution returns
        // (bounded inside the task by the timeout). Empty => caller resolves
        // normally as a last resort.
        fresh.await.unwrap_or_default()
    } else {
        // Have a fallback: give fresh DNS a short head start, else use the cache.
        match tokio::time::timeout(race, fresh).await {
            Ok(Ok(addrs)) if !addrs.is_empty() => addrs,
            // Fresh lost the race (still resolving) or failed: use the cache now.
            // The spawned task keeps running and refreshes the cache when it lands.
            _ => cached,
        }
    };
    prefer_v4(result)
}

/// Steer CONTROL-PLANE calls (config/signaling) at targets the host can actually
/// reach, then order IPv4 first. Many hosts have NO route to public IPv6 - a home
/// network with v4-only internet, or any overlay node whose `tunlion0` ULA nudges
/// the stack into "thinking" it has v6 - so a v6 target dead-ends the connect with
/// ENETUNREACH (the "Network unreachable (os error 101)" a v4-only box hit). We DROP
/// any address the host has no source route to (a route lookup via `source_ip_for`,
/// no packets sent), so reqwest can't even attempt the unroutable family, then put
/// v4 first. Filtering to empty (paranoia) falls back to the original list so we
/// never make things worse than before.
fn prefer_v4(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let routable: Vec<SocketAddr> = addrs.iter().copied().filter(|a| source_ip_for(*a).is_some()).collect();
    let mut result = if routable.is_empty() { addrs } else { routable };
    result.sort_by_key(|a| a.is_ipv6());
    result
}

// ------------------------------------------------------------- HTTP config --

#[derive(Clone)]
pub struct ServerConfig {
    pub ice_servers: Vec<RTCIceServer>,
    pub chunk_size: usize,
}

/// True when an ICE server is STUN-only (no relay). `--no-relay` keeps only these
/// so the connection can still discover its public address (srflx) but can never
/// fall onto a TURN relay. A server whose every url is `stun:` is relay-free; a
/// `turn:`/`turns:` url makes it a relay.
pub fn is_stun_only(s: &RTCIceServer) -> bool {
    !s.urls.is_empty()
        && s.urls.iter().all(|u| {
            let u = u.trim().to_ascii_lowercase();
            u.starts_with("stun:") || u.starts_with("stuns:")
        })
}

/// The STUN server a device uses until its owner says otherwise (the `stun`
/// setting's default). Google sees the device's public IP when it is asked.
pub const DEFAULT_STUN: &str = "stun:stun.l.google.com:19302";

/// How the `stun` setting spells an empty list: a stored empty value reads as
/// unset, which would bring the default back.
pub const STUN_NONE: &str = "none";

fn is_stun_url(u: &str) -> bool {
    let u = u.trim().to_ascii_lowercase();
    u.starts_with("stun:") || u.starts_with("stuns:")
}

/// The owner's STUN list from the `stun` setting: the default when there is no
/// setting at all, nothing for `none` or an explicit empty value. Pure.
pub fn stun_list(setting: Option<&str>) -> Vec<String> {
    match setting.map(str::trim) {
        None => vec![DEFAULT_STUN.to_string()],
        Some(v) if v.is_empty() || v.eq_ignore_ascii_case(STUN_NONE) => Vec::new(),
        Some(v) => v.split(',').map(str::trim).filter(|u| !u.is_empty()).map(String::from).collect(),
    }
}

/// The ICE servers a connection uses: the owner's STUN list first, then the
/// server's relays with every STUN url the server advertised removed. This is
/// the one place a STUN server is chosen; a server can hand out TURN, never
/// decide which STUN server sees this device. Pure.
pub fn ice_with_stun(server_ice: Vec<RTCIceServer>, stun: &[String]) -> Vec<RTCIceServer> {
    let mut out = Vec::new();
    if !stun.is_empty() {
        out.push(RTCIceServer { urls: stun.to_vec(), username: String::new(), credential: String::new() });
    }
    out.extend(server_ice.into_iter().filter_map(|mut s| {
        s.urls.retain(|u| !is_stun_url(u));
        (!s.urls.is_empty()).then_some(s)
    }));
    out
}

/// [`ice_with_stun`] with the STUN list this context's settings name.
pub fn context_ice(context: &crate::TransportContext, server_ice: Vec<RTCIceServer>) -> Vec<RTCIceServer> {
    ice_with_stun(server_ice, &stun_list(context.setting("stun", None).as_deref()))
}

/// A config that finds direct paths without the API: the owner's STUN list
/// only (possibly empty), default chunks.
pub fn stun_only_config(context: &crate::TransportContext) -> ServerConfig {
    ServerConfig { ice_servers: context_ice(context, Vec::new()), chunk_size: 64 * 1024 }
}

/// C5: callers fetch this fresh before EVERY peer connection, TURN
/// credentials are expiry-stamped HMACs and go stale in long-lived processes.
pub async fn fetch_config(context: &crate::TransportContext, server: &str) -> Result<ServerConfig> {
    let body: Value = http_get_json(context, &format!("{server}/api/config")).await?;
    let mut ice_servers = Vec::new();
    if let Some(arr) = body["iceServers"].as_array() {
        for s in arr {
            let urls: Vec<String> = match &s["urls"] {
                Value::String(u) => vec![u.clone()],
                Value::Array(us) => us
                    .iter()
                    .filter_map(|u| u.as_str().map(|x| x.to_string()))
                    .collect(),
                _ => continue,
            };
            ice_servers.push(RTCIceServer {
                urls,
                username: s["username"].as_str().unwrap_or_default().to_string(),
                credential: s["credential"].as_str().unwrap_or_default().to_string(),
            });
        }
    }
    let chunk_size = body["chunkSize"].as_u64().unwrap_or(64 * 1024) as usize;
    record_relays(&ice_servers);
    Ok(ServerConfig {
        ice_servers: context_ice(context, ice_servers),
        chunk_size: chunk_size.min(MAX_DC_PAYLOAD),
    })
}

/// The TURN servers the signaling server last handed out, as URLs.
static RELAYS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

fn record_relays(ice: &[RTCIceServer]) {
    let urls: Vec<String> = ice.iter().flat_map(|s| s.urls.iter()).filter(|u| !is_stun_url(u)).cloned().collect();
    *RELAYS.lock().unwrap_or_else(|e| e.into_inner()) = urls;
}

/// The TURN server URLs of the last config [`fetch_config`] read (none
/// before one): what an exit route keeps on the ordinary path.
pub fn relay_urls() -> Vec<String> {
    RELAYS.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

pub async fn fetch_auto_room(context: &crate::TransportContext, server: &str) -> Result<String> {
    let body: Value = http_get_json(context, &format!("{server}/api/room")).await?;
    body["room"]
        .as_str()
        .map(|s| s.to_string())
        .ok_or_else(|| anyhow!("no room in /api/room response"))
}

pub async fn http_get_json(context: &crate::TransportContext, url: &str) -> Result<Value> {
    #[cfg(feature = "sim")]
    if let Some(http) = context.http_backend() {
        return http.get_json(url).await;
    }

    // rust_socketio already pulls in reqwest; reuse it instead of adding a dep.
    // 3 quick attempts: establish() refetches config per connection attempt
    // (C5), and one blip of the API mustn't kill a transfer in progress.
    //
    // Happy-eyeballs DNS: resolve the host ourselves (cached IP raced against a
    // fresh lookup) so a cold-resolver stall can't gate the connect, then steer
    // reqwest at those IPs with `resolve_to_addrs`. Host/SNI stay the hostname,
    // so TLS verification is unchanged. Done once, reused across the 3 attempts.
    let host_port = host_port_from_url(url);
    let overrides = match &host_port {
        Some((host, port)) => {
            let addrs = resolve_warm(context, host, *port).await;
            (!addrs.is_empty()).then(|| (host.clone(), addrs))
        }
        None => None,
    };
    let mut last = None;
    for attempt in 0..3 {
        if attempt > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(700)).await;
        }
        // Explicit timeout: reqwest has none by default, and this is awaited
        // from the event loop, a hung GET must not freeze the process.
        let mut builder = match crate::http::client_builder() {
            Ok(builder) => builder.timeout(std::time::Duration::from_secs(10)),
            Err(error) => {
                last = Some(anyhow!(error));
                continue;
            }
        };
        if let Some((host, addrs)) = &overrides {
            builder = builder.resolve_to_addrs(host, addrs);
        }
        let client = builder.build();
        let Ok(client) = client else { continue };
        match client.get(url).send().await {
            Ok(resp) if resp.status().is_success() => match resp.json().await {
                Ok(v) => return Ok(v),
                Err(e) => last = Some(anyhow!(e)),
            },
            Ok(resp) => last = Some(anyhow!("GET {url} -> {}", resp.status())),
            Err(e) => last = Some(anyhow!(e)),
        }
    }
    Err(last.unwrap_or_else(|| anyhow!("GET {url} failed"))).with_context(|| format!("GET {url}"))
}

#[cfg(test)]
mod context_cache_tests {
    //! Same-process isolation for the signalling DNS cache. Each context owns
    //! one explicit file; no test consults the working directory or a global.
    use super::*;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    fn temp_root(tag: &str) -> PathBuf {
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "fil-dns-context-{}-{tag}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn context(root: &Path) -> crate::TransportContext {
        crate::TransportContext::new(
            Some(root.join("signaling-dns.json")),
            |_: &str, _: Option<&str>| None,
            |_: Option<&str>| String::new(),
        )
    }

    fn seed(root: &Path, ip: &str) {
        std::fs::write(
            root.join("signaling-dns.json"),
            json!({ "api.example.test": [ip] }).to_string(),
        )
        .unwrap();
    }

    #[test]
    fn each_root_reads_and_writes_only_its_own_cache() {
        let a_root = temp_root("a");
        let b_root = temp_root("b");
        seed(&a_root, "192.0.2.10");
        seed(&b_root, "198.51.100.20");
        let a = context(&a_root);
        let b = context(&b_root);

        assert_eq!(
            read_cached_addrs(&a, "api.example.test", 443),
            vec!["192.0.2.10:443".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(
            read_cached_addrs(&b, "api.example.test", 443),
            vec!["198.51.100.20:443".parse::<SocketAddr>().unwrap()]
        );

        write_cached_addrs(&a, "api.example.test", &["203.0.113.30:443".parse().unwrap()]);
        assert_eq!(
            read_cached_addrs(&a, "api.example.test", 443),
            vec!["203.0.113.30:443".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(
            read_cached_addrs(&b, "api.example.test", 443),
            vec!["198.51.100.20:443".parse::<SocketAddr>().unwrap()],
            "A's write must not touch B"
        );
        let _ = std::fs::remove_dir_all(&a_root);
        let _ = std::fs::remove_dir_all(&b_root);
    }

    #[test]
    fn default_context_never_reads_or_writes_a_file() {
        let c = crate::TransportContext::default();
        assert!(c.dns_cache_path().is_none());
        assert!(read_cached_addrs(&c, "api.example.test", 443).is_empty());
        write_cached_addrs(&c, "api.example.test", &["192.0.2.1:443".parse().unwrap()]);
        assert!(read_cached_addrs(&c, "api.example.test", 443).is_empty());
    }

    #[test]
    fn detached_refresh_writes_the_origin_context_not_another() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let a_root = temp_root("refresh-a");
            let b_root = temp_root("refresh-b");
            seed(&a_root, "192.0.2.10");
            seed(&b_root, "198.51.100.20");
            let a = context(&a_root);
            let b = context(&b_root);

            // Hold the "fresh" lookup until after the cached address has won
            // this context's race. No real DNS, no internet timing.
            let (release, held) = tokio::sync::oneshot::channel::<()>();
            let lookup = move |_host: String| async move {
                let _ = held.await;
                vec!["203.0.113.30:443".parse::<SocketAddr>().unwrap()]
            };
            let got = resolve_warm_with(
                &a,
                "api.example.test",
                443,
                Duration::from_millis(5),
                Duration::from_secs(5),
                lookup,
            )
            .await;
            assert_eq!(
                got,
                vec!["192.0.2.10:443".parse::<SocketAddr>().unwrap()],
                "the cache must win while the fresh lookup is held"
            );
            assert_eq!(
                read_cached_addrs(&b, "api.example.test", 443),
                vec!["198.51.100.20:443".parse::<SocketAddr>().unwrap()]
            );

            release.send(()).unwrap();
            let fresh = "203.0.113.30:443".parse::<SocketAddr>().unwrap();
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if read_cached_addrs(&a, "api.example.test", 443).contains(&fresh) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("detached refresh did not update its origin context");

            assert_eq!(
                read_cached_addrs(&b, "api.example.test", 443),
                vec!["198.51.100.20:443".parse::<SocketAddr>().unwrap()],
                "the detached write must stay on A's root"
            );

            let _ = std::fs::remove_dir_all(&a_root);
            let _ = std::fs::remove_dir_all(&b_root);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
use std::path::{Path, PathBuf};

    #[test]
    fn host_port_parses_scheme_defaults_and_explicit() {
        assert_eq!(
            host_port_from_url("https://api.tunlion.autumated.com"),
            Some(("api.tunlion.autumated.com".to_string(), 443))
        );
        assert_eq!(
            host_port_from_url("http://example.com/api/config?x=1"),
            Some(("example.com".to_string(), 80))
        );
        assert_eq!(
            host_port_from_url("https://example.com:8443/api/config"),
            Some(("example.com".to_string(), 8443))
        );
        assert_eq!(
            host_port_from_url("wss://relay.example.com"),
            Some(("relay.example.com".to_string(), 443))
        );
        // userinfo is dropped; path/query ignored.
        assert_eq!(
            host_port_from_url("https://user:pass@host.example/path"),
            Some(("host.example".to_string(), 443))
        );
        // IPv6 literal with and without explicit port.
        assert_eq!(
            host_port_from_url("https://[2606:4700::1]:443/api"),
            Some(("2606:4700::1".to_string(), 443))
        );
        assert_eq!(
            host_port_from_url("http://[::1]"),
            Some(("::1".to_string(), 80))
        );
        // Unknown scheme: no default port, decline.
        assert_eq!(host_port_from_url("ftp://example.com"), None);
        assert_eq!(host_port_from_url("not a url"), None);
    }

    #[test]
    fn cached_addrs_select_host_and_apply_port() {
        let doc = json!({
            "api.tunlion.autumated.com": ["104.21.73.85", "172.67.142.8"],
            "other.example": ["10.0.0.1"]
        });
        let mut got = cached_addrs_from_doc(&doc, "api.tunlion.autumated.com", 443);
        got.sort();
        assert_eq!(got.len(), 2);
        assert!(got.contains(&"104.21.73.85:443".parse::<SocketAddr>().unwrap()));
        assert!(got.contains(&"172.67.142.8:443".parse::<SocketAddr>().unwrap()));
        // Other host, different port applied.
        let other = cached_addrs_from_doc(&doc, "other.example", 8443);
        assert_eq!(other, vec!["10.0.0.1:8443".parse::<SocketAddr>().unwrap()]);
    }

    #[test]
    fn cached_addrs_robust_to_missing_or_malformed() {
        // Host absent.
        assert!(cached_addrs_from_doc(&json!({}), "nope.example", 443).is_empty());
        // Entry not an array.
        assert!(cached_addrs_from_doc(&json!({"h": "oops"}), "h", 443).is_empty());
        // Array with junk: only valid IPs survive, no panic.
        let doc = json!({"h": ["not-an-ip", "192.0.2.7", 42, null]});
        assert_eq!(
            cached_addrs_from_doc(&doc, "h", 443),
            vec!["192.0.2.7:443".parse::<SocketAddr>().unwrap()]
        );
    }
}

#[cfg(test)]
mod stun_list_tests {
    //! The owner's STUN list is the only STUN a connection asks: the server's
    //! advertised STUN never overrides it, and an empty list asks none while
    //! the server's relays stay.
    use super::*;

    fn ctx(stun: Option<&'static str>) -> crate::TransportContext {
        crate::TransportContext::new(
            None,
            move |key: &str, _: Option<&str>| (key == "stun").then_some(stun).flatten().map(String::from),
            |_: Option<&str>| String::new(),
        )
    }

    fn turn() -> RTCIceServer {
        RTCIceServer {
            urls: vec!["turn:198.51.100.9:3478".into(), "stun:198.51.100.9:3478".into()],
            username: "1".into(),
            credential: "c".into(),
        }
    }

    fn stun_urls(ice: &[RTCIceServer]) -> Vec<String> {
        ice.iter().flat_map(|s| s.urls.iter()).filter(|u| is_stun_url(u)).cloned().collect()
    }

    #[test]
    fn the_list_is_the_setting_google_by_default_and_none_is_empty() {
        assert_eq!(stun_list(None), vec![DEFAULT_STUN.to_string()]);
        assert!(stun_list(Some("none")).is_empty());
        assert!(stun_list(Some("")).is_empty());
        assert_eq!(
            stun_list(Some("stun:a.example:3478, stun:b.example:3478")),
            vec!["stun:a.example:3478".to_string(), "stun:b.example:3478".to_string()]
        );
    }

    #[test]
    fn the_server_never_chooses_stun_and_its_relays_stay() {
        let server = vec![RTCIceServer { urls: vec![DEFAULT_STUN.into()], ..Default::default() }, turn()];
        let mine = vec!["stun:stun.example.net:3478".to_string()];
        let ice = ice_with_stun(server.clone(), &mine);
        assert_eq!(stun_urls(&ice), mine, "only the owner's STUN, the server's is dropped");
        assert!(ice.iter().any(|s| s.urls.iter().any(|u| u.starts_with("turn:"))), "TURN kept");

        let none = ice_with_stun(server, &[]);
        assert!(stun_urls(&none).is_empty(), "empty list asks no STUN server");
        assert_eq!(none.len(), 1);
        assert_eq!(none[0].urls, vec!["turn:198.51.100.9:3478".to_string()]);
        assert_eq!(none[0].username, "1", "relay credentials untouched");
    }

    #[test]
    fn the_fallback_config_uses_the_list_and_is_empty_for_none() {
        assert_eq!(stun_urls(&stun_only_config(&ctx(None)).ice_servers), vec![DEFAULT_STUN.to_string()]);
        assert!(stun_only_config(&ctx(Some("none"))).ice_servers.is_empty());
        assert_eq!(
            stun_urls(&stun_only_config(&ctx(Some("stun:x.example:1"))).ice_servers),
            vec!["stun:x.example:1".to_string()]
        );
    }

    /// A real `/api/config` over HTTP that advertises Google STUN and a TURN
    /// relay: with the list empty, nothing in the fetched config would contact
    /// a STUN server, while the relay a connection falls back to is still
    /// there.
    #[tokio::test]
    async fn an_empty_list_fetches_a_config_with_relays_and_no_stun() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let body = json!({
            "iceServers": [
                { "urls": "stun:stun.l.google.com:19302" },
                { "urls": ["turn:127.0.0.1:3478"], "username": "1797644451", "credential": "pw" }
            ],
            "chunkSize": 65536
        })
        .to_string();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { return };
                let body = body.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = sock.read(&mut buf).await;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        let server = format!("http://{addr}");

        let cfg = fetch_config(&ctx(Some("none")), &server).await.expect("config");
        let urls: Vec<String> = cfg.ice_servers.iter().flat_map(|s| s.urls.iter().cloned()).collect();
        assert!(stun_urls(&cfg.ice_servers).is_empty(), "no STUN contact with an empty list: {urls:?}");
        assert_eq!(
            crate::relay::servers::relay_servers(&cfg.ice_servers).len(),
            1,
            "the relay a connection falls back to is still offered: {urls:?}"
        );

        let cfg = fetch_config(&ctx(Some("stun:stun.example.net:3478")), &server).await.expect("config");
        assert_eq!(stun_urls(&cfg.ice_servers), vec!["stun:stun.example.net:3478".to_string()]);

        let cfg = fetch_config(&ctx(None), &server).await.expect("config");
        assert_eq!(stun_urls(&cfg.ice_servers), vec![DEFAULT_STUN.to_string()]);
    }
}
