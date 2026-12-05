// sshkeys: the client-side ssh material tunlion keeps for `shell --ssh`,
// `mount` and `backup`, all under the tunlion config dir: a private
// known_hosts pinning each device's host keys (fetched over the authenticated
// tunlion channel) and a bootstrap cache. It reads the device's own public host
// keys on the serving side.
//
// tunlion writes NOTHING into the system ssh setup: no authorized_keys line,
// no sshd_config edit, nothing under /etc/ssh. ssh authenticates with the
// user's own keys. `no_system_ssh_tests.rs` holds this.

use anyhow::{Context, Result};
use std::path::PathBuf;

use crate::platform::SecretFile;

/// Directory holding tunlion's private known_hosts and bootstrap cache.
fn ssh_dir() -> PathBuf {
    crate::settings::config_dir().join("ssh")
}

/// Tunlion-private known_hosts (pin store), never the user's.
pub fn known_hosts_path() -> PathBuf {
    ssh_dir().join("known_hosts")
}

/// Read this machine's public ssh host keys (read only). Prod reads
/// /etc/ssh/ssh_host_*.pub; tests point TUNLION_SSH_HOSTKEY at a throwaway
/// pubfile. Returns the raw pubkey lines (e.g. "ssh-ed25519 AAAA...").
pub fn host_pubkeys() -> Vec<String> {
    if let Ok(p) = std::env::var("TUNLION_SSH_HOSTKEY") {
        if let Ok(s) = std::fs::read_to_string(&p) {
            return s.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect();
        }
    }
    let mut keys = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/etc/ssh") {
        for e in rd.flatten() {
            let name = e.file_name();
            let name = name.to_string_lossy();
            if name.starts_with("ssh_host_") && name.ends_with(".pub") {
                if let Ok(s) = std::fs::read_to_string(e.path()) {
                    if let Some(l) = s.lines().next() {
                        let l = l.trim();
                        if !l.is_empty() {
                            keys.push(l.to_string());
                        }
                    }
                }
            }
        }
    }
    keys
}

/// Pin the acceptor's host keys into our private known_hosts, keyed by the EXACT
/// destination token ssh will use (so the pin is not silently inert). Replaces
/// any prior pins for that token (host keys can rotate). Each `hostkeys` entry is
/// a pubkey line like "ssh-ed25519 AAAA...".
pub fn pin_host_keys(dest_token: &str, hostkeys: &[String]) -> Result<()> {
    let path = known_hosts_path();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).context("create the ssh pin dir")?;
        crate::platform::tighten_new_dir(dir);
    }
    let existing = std::fs::read_to_string(&path).unwrap_or_default();
    // Drop prior lines for this token (first field == dest_token).
    let mut out: String = existing
        .lines()
        .filter(|l| l.split_whitespace().next() != Some(dest_token))
        .map(|l| format!("{l}\n"))
        .collect();
    for k in hostkeys {
        let k = k.trim();
        if k.is_empty() {
            continue;
        }
        out.push_str(&format!("{dest_token} {k}\n"));
    }
    SecretFile::write_str(&path, &out).context("write known_hosts")?;
    Ok(())
}

// ---- bootstrap fast-path cache ---------------------------------------------
// A repeat `tunlion shell --ssh <dev>` re-ran the host-key/cap bootstrap every
// time (a second establish before the data link). Once a device has been
// bootstrapped its host keys are pinned, so the next ssh can skip straight to
// the data link. The skip self-heals: if the device since rotated keys or
// revoked the cap the ssh attempt fails and the caller falls back to a full
// bootstrap + one retry.

fn bootstrap_cache_path() -> PathBuf {
    ssh_dir().join("bootstrap-cache.json")
}

/// How long a recorded bootstrap lets ssh skip the pre-flight (s). 24h: repeat
/// ssh stays instant across a working day. A stale skip self-heals, the
/// ssh-layer 255 retry re-runs a fresh bootstrap.
const BOOTSTRAP_TTL_SECS: u64 = 24 * 3600;

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// True if `dest_token` already has a pinned host key in our known_hosts (the
/// bootstrap already ran for it at least once).
pub fn host_pinned(dest_token: &str) -> bool {
    std::fs::read_to_string(known_hosts_path())
        .map(|s| s.lines().any(|l| l.split_whitespace().next() == Some(dest_token)))
        .unwrap_or(false)
}

/// The cached login for `device` if its bootstrap is still fresh, else None
/// (None = do a full bootstrap). Outer Some = fresh cache hit; the inner Option
/// is the login account the acceptor last reported (None when it reported none).
pub fn bootstrap_cache_get(device: &str) -> Option<Option<String>> {
    let raw = std::fs::read_to_string(bootstrap_cache_path()).ok()?;
    let v: serde_json::Value = serde_json::from_str(&raw).ok()?;
    let e = v.get(device)?;
    let ts = e.get("ts")?.as_u64()?;
    if now_secs().saturating_sub(ts) > BOOTSTRAP_TTL_SECS {
        return None;
    }
    Some(
        e.get("user")
            .and_then(|u| u.as_str())
            .filter(|s| !s.is_empty())
            .map(String::from),
    )
}

/// Record a successful bootstrap so the next ssh to `device` skips it.
pub fn bootstrap_cache_put(device: &str, user: Option<&str>) {
    let path = bootstrap_cache_path();
    let mut v: serde_json::Value = std::fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| serde_json::json!({}));
    v[device] = serde_json::json!({ "user": user.unwrap_or(""), "ts": now_secs() });
    let _ = SecretFile::write_str(&path, &v.to_string());
}

/// Drop the cached bootstrap for `device` (forces a full bootstrap next time).
pub fn bootstrap_cache_clear(device: &str) {
    let path = bootstrap_cache_path();
    let Ok(s) = std::fs::read_to_string(&path) else { return };
    let Ok(mut v) = serde_json::from_str::<serde_json::Value>(&s) else { return };
    if let Some(obj) = v.as_object_mut() {
        obj.remove(device);
    }
    let _ = SecretFile::write_str(&path, &v.to_string());
}
