//! What listens on this host, for the share flow: which TCP ports accept
//! connections and the process behind each, the container that publishes a
//! port, and the title of the page a port serves. Facts only: the name they
//! suggest and whether a port is worth offering are decided in
//! `filament_peerloop::share_name`. Every platform's arm is here; each
//! reader is bounded and answers "nothing known" rather than wait.

use std::collections::BTreeMap;
use std::time::Duration;

use filament_peerloop::share_name::Facts;

/// How long any one reader may take.
const WITHIN: Duration = Duration::from_millis(1500);

/// The listening TCP ports of this host, with the process behind each when
/// it can be read (another user's process may not be). Sorted by port.
pub(crate) async fn listening() -> Vec<(u16, Option<String>)> {
    let read = tokio::task::spawn_blocking(listening_blocking);
    let mut out = tokio::time::timeout(WITHIN * 2, read).await.ok().and_then(Result::ok).unwrap_or_default();
    out.sort();
    out.dedup_by(|a, b| a.0 == b.0 && (a.1 == b.1 || b.1.is_some()));
    out
}

#[cfg(target_os = "linux")]
fn listening_blocking() -> Vec<(u16, Option<String>)> {
    let mut socks: Vec<(u16, u64)> = Vec::new();
    for f in ["/proc/net/tcp", "/proc/net/tcp6"] {
        socks.extend(proc_net_listeners(&std::fs::read_to_string(f).unwrap_or_default()));
    }
    let owners = socket_owners_blocking();
    socks.into_iter().map(|(port, inode)| (port, owners.get(&inode).cloned())).collect()
}

/// Which process owns each socket inode, from `/proc/<pid>/fd` (only the
/// processes this user may read).
#[cfg(target_os = "linux")]
fn socket_owners_blocking() -> BTreeMap<u64, String> {
    let mut out = BTreeMap::new();
    let Ok(procs) = std::fs::read_dir("/proc") else { return out };
    for p in procs.flatten() {
        let pid = p.file_name();
        if !pid.to_string_lossy().bytes().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let Ok(fds) = std::fs::read_dir(p.path().join("fd")) else { continue };
        let comm = std::fs::read_to_string(p.path().join("comm")).unwrap_or_default().trim().to_string();
        for fd in fds.flatten() {
            if let Some(inode) = std::fs::read_link(fd.path())
                .ok()
                .and_then(|l| l.to_string_lossy().strip_prefix("socket:[")?.strip_suffix(']')?.parse::<u64>().ok())
            {
                out.entry(inode).or_insert_with(|| comm.clone());
            }
        }
    }
    out
}

/// `/proc/net/tcp{,6}` rows in LISTEN state: (port, socket inode). Pure.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn proc_net_listeners(text: &str) -> Vec<(u16, u64)> {
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 10 || f[3] != "0A" {
                return None;
            }
            let port = u16::from_str_radix(f[1].rsplit(':').next()?, 16).ok()?;
            Some((port, f[9].parse().ok()?))
        })
        .collect()
}

#[cfg(target_os = "macos")]
fn listening_blocking() -> Vec<(u16, Option<String>)> {
    let out = bounded_output("lsof", &["-nP", "-iTCP", "-sTCP:LISTEN", "-F", "cn"]);
    lsof_listeners(&out)
}

/// `lsof -F cn` output: `c<command>` then `n<addr>:<port>` lines. Pure.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn lsof_listeners(text: &str) -> Vec<(u16, Option<String>)> {
    let mut cmd: Option<String> = None;
    let mut out = Vec::new();
    for l in text.lines() {
        if let Some(c) = l.strip_prefix('c') {
            cmd = Some(c.to_string());
        } else if let Some(n) = l.strip_prefix('n') {
            if let Some(port) = n.rsplit(':').next().and_then(|p| p.parse::<u16>().ok()) {
                out.push((port, cmd.clone()));
            }
        }
    }
    out
}

#[cfg(windows)]
fn listening_blocking() -> Vec<(u16, Option<String>)> {
    let out = bounded_output(
        "powershell",
        &[
            "-NoProfile",
            "-Command",
            "Get-NetTCPConnection -State Listen | ForEach-Object { \"$($_.LocalPort) $((Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName)\" }",
        ],
    );
    port_name_lines(&out)
}

/// `<port> <process>` lines. Pure.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn port_name_lines(text: &str) -> Vec<(u16, Option<String>)> {
    text.lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            let port = w.next()?.parse().ok()?;
            Some((port, w.next().map(str::to_string)))
        })
        .collect()
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn listening_blocking() -> Vec<(u16, Option<String>)> {
    Vec::new()
}

/// A command's stdout, or nothing when it fails or outlives [`WITHIN`].
#[cfg_attr(target_os = "linux", allow(dead_code))]
fn bounded_output(cmd: &str, args: &[&str]) -> String {
    use std::io::Read;
    let Ok(mut child) = crate::platform::command(cmd)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
    else {
        return String::new();
    };
    let deadline = std::time::Instant::now() + WITHIN;
    let mut stdout = child.stdout.take();
    let reader = std::thread::spawn(move || {
        let mut s = String::new();
        if let Some(o) = stdout.as_mut() {
            let _ = o.read_to_string(&mut s);
        }
        s
    });
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if std::time::Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
        }
    }
    reader.join().unwrap_or_default()
}

/// The container publishing each host port (`docker ps`), when Docker runs.
pub(crate) async fn containers() -> BTreeMap<u16, String> {
    let read = tokio::task::spawn_blocking(|| docker_ports(&bounded_output("docker", &["ps", "--format", "{{.Names}}\t{{.Ports}}"])));
    tokio::time::timeout(WITHIN * 2, read).await.ok().and_then(Result::ok).unwrap_or_default()
}

/// `docker ps --format '{{.Names}}\t{{.Ports}}'`: host port -> container.
/// Ports look like `0.0.0.0:8096->8096/tcp, :::8096->8096/tcp`. Pure.
pub(crate) fn docker_ports(text: &str) -> BTreeMap<u16, String> {
    let mut out = BTreeMap::new();
    for l in text.lines() {
        let Some((name, ports)) = l.split_once('\t') else { continue };
        for p in ports.split(',') {
            let Some((host, _)) = p.trim().split_once("->") else { continue };
            if let Some(port) = host.rsplit(':').next().and_then(|x| x.parse::<u16>().ok()) {
                out.entry(port).or_insert_with(|| name.trim().to_string());
            }
        }
    }
    out
}

/// The `<title>` of the page `target` (`host:port`) serves at `/`, when it
/// answers plain HTTP within [`WITHIN`].
pub(crate) async fn page_title(target: &str) -> Option<String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let fetch = async {
        let mut s = tokio::net::TcpStream::connect(target).await.ok()?;
        let host = target.rsplit_once(':').map(|(h, _)| h).unwrap_or(target);
        s.write_all(format!("GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: tunlion\r\nAccept: text/html\r\nConnection: close\r\n\r\n").as_bytes())
            .await
            .ok()?;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        while buf.len() < 64 * 1024 {
            match s.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
            if html_title(&String::from_utf8_lossy(&buf)).is_some() {
                break;
            }
        }
        // Only a page that answered: an error page's title ("404 Not Found",
        // "Error response") names no service.
        let text = String::from_utf8_lossy(&buf);
        answered_ok(&text).then(|| html_title(&text)).flatten()
    };
    tokio::time::timeout(WITHIN, fetch).await.ok().flatten()
}

/// Did the response start with a 2xx status line? Pure.
pub(crate) fn answered_ok(response: &str) -> bool {
    let mut w = response.split_whitespace();
    matches!(w.next(), Some(v) if v.starts_with("HTTP/")) && w.next().is_some_and(|c| c.len() == 3 && c.starts_with('2'))
}

/// The text of the first `<title>` in `html`, entities left alone. Pure.
pub(crate) fn html_title(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let open = lower.find("<title")?;
    let start = open + lower[open..].find('>')? + 1;
    let end = start + lower[start..].find("</title")?;
    let t = html.get(start..end)?.split_whitespace().collect::<Vec<_>>().join(" ");
    (!t.is_empty()).then_some(t)
}

/// [`page_title`] of a port on this host.
pub(crate) async fn page_title_at(port: u16) -> Option<String> {
    page_title(&format!("127.0.0.1:{port}")).await
}

/// Everything known about `port`, served locally at `target`.
pub(crate) async fn facts(port: u16, target: &str) -> Facts {
    let (listen, containers) = tokio::join!(listening(), containers());
    let target_port = target.rsplit(':').next().and_then(|p| p.parse::<u16>().ok()).unwrap_or(port);
    let mut facts = Facts {
        port: target_port,
        process: listen.into_iter().find(|(p, _)| *p == target_port).and_then(|(_, n)| n),
        container: containers.get(&target_port).cloned(),
        title: None,
    };
    if filament_peerloop::share_name::looks_http(&facts) {
        facts.title = page_title(target).await;
    }
    facts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listeners_read_from_each_platform_format() {
        let proc = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:1FA0 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 43210 1\n   1: 0100007F:1FA1 0100007F:0016 01 00000000:00000000 00:00000000 00000000  1000        0 43211 1\n";
        assert_eq!(proc_net_listeners(proc), vec![(8096, 43210)]);
        let lsof = "p123\ncjellyfin\nn*:8096\nn[::1]:8096\np9\ncpython3\nn127.0.0.1:8000\n";
        assert_eq!(
            lsof_listeners(lsof),
            vec![(8096, Some("jellyfin".into())), (8096, Some("jellyfin".into())), (8000, Some("python3".into()))]
        );
        assert_eq!(port_name_lines("8096 jellyfin\r\n445 System\r\n135\r\n"), vec![(8096, Some("jellyfin".into())), (445, Some("System".into())), (135, None)]);
        let docker = "media_jellyfin_1\t0.0.0.0:8096->8096/tcp, :::8096->8096/tcp\ngrafana\t127.0.0.1:3001->3000/tcp\nbusy\t\n";
        let d = docker_ports(docker);
        assert_eq!(d.get(&8096).map(String::as_str), Some("media_jellyfin_1"));
        assert_eq!(d.get(&3001).map(String::as_str), Some("grafana"));
        assert_eq!(html_title("<html><head><TITLE>\n  Jellyfin\n</TITLE></head>"), Some("Jellyfin".into()));
        assert_eq!(html_title("<html><title></title>"), None);
        assert!(answered_ok("HTTP/1.1 200 OK\r\n"));
        assert!(!answered_ok("HTTP/1.0 404 File not found\r\n"), "an error page names nothing");
        assert!(!answered_ok("garbage"));
    }
}
