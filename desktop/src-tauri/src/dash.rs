//! The dashboard child: `tunlion dashboard --json`, started when a window
//! opens and killed when it closes.
//!
//! The one-time secret arrives ONLY on the child's stdout pipe. It is never
//! put in argv, env, a log, a title or an error message.
//! - For the tray, Send and Make a code windows, this process trades the
//!   secret for the session cookie and holds it. The page's API calls come in
//!   over Tauri IPC and are forwarded here.
//! - For the dashboard window, the webview opens the URL itself and trades the
//!   secret once, as a browser would. That window gets no IPC.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, Stdio};
use std::time::Duration;
use tunlion_desktop_common as common;
use tunlion_desktop_common::api_types::DashboardLine;

pub struct Dash {
    child: Child,
    pub port: u16,
    /// The URL with the secret, until it is used once.
    url: Option<String>,
    cookie: Option<String>,
}

impl Drop for Dash {
    fn drop(&mut self) {
        // A code made in this window ends with it: cancel it first, so no
        // `tunlion add` outlives the page that showed its words.
        if self.cookie.is_some() {
            let _ = self.http("POST", "/api/code/cancel", Some("{}"));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// What a failed start says. It never carries the child's stdout.
pub fn start() -> Result<Dash, String> {
    let mut child = common::cli_command(&["dashboard", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("could not start tunlion: {e}"))?;
    let out = child.stdout.take().ok_or("no stdout")?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut r = BufReader::new(out);
        let mut line = String::new();
        let _ = r.read_line(&mut line);
        let _ = tx.send(line);
        // Keep draining so the child never blocks on a full pipe.
        let mut sink = [0u8; 4096];
        while matches!(r.read(&mut sink), Ok(n) if n > 0) {}
    });
    let line = rx.recv_timeout(Duration::from_secs(10)).unwrap_or_default();
    let parsed: Option<DashboardLine> = serde_json::from_str(line.trim()).ok();
    match parsed {
        Some(d) if d.url.starts_with("http://127.0.0.1:") && d.url.contains("#k=") => {
            Ok(Dash { child, port: d.port, url: Some(d.url), cookie: None })
        }
        _ => {
            let code = child.try_wait().ok().flatten().and_then(|s| s.code());
            let _ = child.kill();
            let _ = child.wait();
            Err(match code {
                // exit_codes: NoIdentity.
                Some(_) => "tunlion is not set up on this device yet. Run `tunlion init`, or join with a code.".into(),
                None => "tunlion did not start its local page.".into(),
            })
        }
    }
}

impl Dash {
    /// The URL for the dashboard window, with an optional screen in front of
    /// the secret (`#asks&k=...`). It can be taken only once.
    pub fn take_url(&mut self, route: &str) -> Option<String> {
        let u = self.url.take()?;
        let (base, secret) = u.split_once("#k=")?;
        Some(if route.is_empty() { format!("{base}#k={secret}") } else { format!("{base}#{route}&k={secret}") })
    }

    /// Trade the secret for the session, held here.
    pub fn sign_in(&mut self) -> Result<(), String> {
        if self.cookie.is_some() {
            return Ok(());
        }
        let u = self.url.take().ok_or("the local page link was already used")?;
        let secret = u.split_once("#k=").map(|x| x.1.to_string()).ok_or("bad link")?;
        let body = serde_json::json!({ "secret": secret }).to_string();
        let (status, headers, _) = self.http("POST", "/api/session", Some(&body))?;
        if status != 200 {
            return Err("the local page refused the session".into());
        }
        let c = headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
            .find_map(|(_, v)| v.split(';').next().filter(|kv| kv.starts_with("tl_dash=")).map(str::to_string))
            .ok_or("no session cookie")?;
        self.cookie = Some(c);
        Ok(())
    }

    /// One request to the dashboard child, as the page would make it: the
    /// listener's own Host and Origin (the Host/Origin gate is unchanged) and
    /// the session cookie.
    pub fn http(&self, method: &str, path: &str, body: Option<&str>) -> Result<(u16, Vec<(String, String)>, Vec<u8>), String> {
        let mut s = TcpStream::connect(("127.0.0.1", self.port)).map_err(|_| "the local page is not answering")?;
        let _ = s.set_read_timeout(Some(Duration::from_secs(90)));
        let site = format!("127.0.0.1:{}", self.port);
        let body = body.unwrap_or("");
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {site}\r\nOrigin: http://{site}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        );
        if let Some(c) = &self.cookie {
            req.push_str(&format!("Cookie: {c}\r\n"));
        }
        req.push_str("\r\n");
        req.push_str(body);
        s.write_all(req.as_bytes()).map_err(|_| "the local page closed")?;
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let split = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or("no answer")?;
        let head = String::from_utf8_lossy(&raw[..split]).to_string();
        let mut lines = head.lines();
        let status: u16 = lines.next().and_then(|l| l.split_whitespace().nth(1)).and_then(|c| c.parse().ok()).ok_or("bad answer")?;
        let headers = lines.filter_map(|l| l.split_once(':').map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))).collect();
        Ok((status, headers, raw[split + 4..].to_vec()))
    }
}

/// Only API paths the page may use. The session is this process's own
/// business, so a page cannot ask for it, and nothing outside /api/ is
/// reachable.
pub fn allowed(method: &str, path: &str) -> bool {
    matches!(method, "GET" | "POST")
        && path.starts_with("/api/")
        && !path.starts_with("/api/session")
        && path.len() < 256
        && path.bytes().all(|b| b.is_ascii_graphic())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_page_reaches_only_api_paths_and_never_the_session() {
        assert!(allowed("GET", "/api/state"));
        assert!(allowed("POST", "/api/code/cancel"));
        assert!(!allowed("POST", "/api/session"));
        assert!(!allowed("GET", "/"));
        assert!(!allowed("DELETE", "/api/state"));
        assert!(!allowed("GET", "/api/x\r\nHost: evil"));
        assert!(!allowed("GET", "/api/a b"));
    }
}
