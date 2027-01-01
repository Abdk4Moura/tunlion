//! `tunlion ssh`, mount and backup over ssh: host-key bootstrap,
//! transport proxy launch, and sshd health probes.
//!
//! tunlion never writes to the device's ssh setup (no authorized_keys line, no
//! sshd_config edit, no CA trust). ssh authenticates with the user's own keys,
//! agent and ~/.ssh/config, so a key must already be authorized on the device.
//! The bootstrap only fetches the device's host keys over the authenticated
//! tunlion channel and pins them in tunlion's own known_hosts.

use super::{bring_up_to_known, recv_selected_event};
use crate::net::{self, Ev};
use anyhow::{Result, anyhow};
use serde_json::json;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// ssh bootstrap (initiator): over the already-authenticated tunlion channel,
/// fetch the acceptor's host keys, login account and sshd status. The exchange
/// is pure control JSON over the transport `bring_up_to_known` returns (no mux
/// needed). Nothing is installed on the acceptor.
///
/// Returns `Ok(hostkeys)` on grant; the caller pins the host keys and spawns
/// ssh. Returns `Err` if the acceptor DENIES (the
/// device lacks the `shell` cap) or times out, in which case the caller MUST NOT
/// fall through to a key-less ssh attempt (that would be a muddy auth failure
/// instead of a clear "zero shell" denial).
/// Result of the bootstrap (warm or cold path). `sshd` is
/// the peer's report of whether an sshd is listening on the port `tunlion ssh`
/// will dial: `true` reachable, `false` nothing there (so ssh would fail
/// blindly - caller bails with a clear message).
struct BootstrapInfo {
    hostkeys: Vec<String>,
    user: Option<String>,
    sshd: bool,
}

/// The bootstrap answer's `sshd` report; an answer without it is refused.
fn reported_sshd(v: &serde_json::Value) -> Result<bool> {
    v["sshd"].as_bool().ok_or_else(|| anyhow!("the peer's shell bootstrap answer does not say whether sshd is listening"))
}

async fn shell_bootstrap(
    server: &str,
    peer: &crate::device_names::DeviceAddr,
    relay: bool,
    ssh_port: u16,
) -> Result<BootstrapInfo> {
    // Bound the connect so an unreachable peer fails with a clear, actionable
    // message instead of looping forever (the heartbeat inside reports progress
    // meanwhile). Override with TUNLION_SSH_CONNECT_SECS.
    let connect_secs: u64 = std::env::var("TUNLION_SSH_CONNECT_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|n| *n > 0)
        .unwrap_or(45);
    let (t, mut rx, guard, mut diag) = match tokio::time::timeout(
        std::time::Duration::from_secs(connect_secs),
        bring_up_to_known(server, &peer, relay, "bootstrap"),
    )
    .await
    {
        Ok(inner) => inner?,
        Err(_) => {
            crate::ui::problem(
                &format!("tunlion ssh: can't reach '{peer}'", peer = peer.shown()),
                &format!(
                    "couldn't establish a link to '{peer}' in {connect_secs}s - it may be offline or unreachable from here.",
                    peer = peer.shown()
                ),
                &[
                    format!(
                        "check it's reachable: {}",
                        crate::ui::paint(crate::ui::Tone::Brand, &format!("tunlion reach {peer}", peer = peer.shown()))
                    ),
                    format!(
                        "diagnose the connect: {}",
                        crate::ui::paint(
                            crate::ui::Tone::Brand,
                            &format!("tunlion doctor {peer}", peer = peer.shown())
                        )
                    ),
                ],
            );
            return Err(crate::exit_codes::exit_with(1));
        }
    };
    // The bootstrap rides the bring-up transport directly (pure control JSON, no
    // mux), so the link being usable IS the end of this span. Record `up`; the
    // ssh data link is a SEPARATE nc span instrumented in its own right.
    diag.up("tunnel", "datachannel-or-direct");
    let link_fps = guard.proof_fps(&t).await;
    let mut frame = json!({
        "type": "shell-bootstrap",
        "v": 1,
        "ssh_port": ssh_port
    });
    if let Some(account) = crate::login_target::requested() {
        frame["as"] = json!(account);
    }
    t.send_control(&frame).await?;

    // Await the verdict (bounded, a daemon without TUNLION_L2 / without the cap
    // must not hang us forever). Capture it, then ALWAYS tear this link down
    // BEFORE returning, so the ssh data link (nc ProxyCommand) is the only
    // boxA peer the acceptor sees, no concurrent same-device supersede churn.
    // One identity service for this bootstrap flow: the acceptor may challenge
    // more than once, and a rebuilt service would forget what it already logged.
    let identity = crate::identity_lifecycle::service_with_log(std::sync::Arc::new(
        crate::host_impl::CliLog,
    ));
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(20);
    let verdict: Result<BootstrapInfo> = loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break Err(anyhow!(
                "shell bootstrap timed out with no answer from '{peer}'. If it is running \
                 `tunlion up`, this device may hold no shell grant there.",
                 peer = peer.shown()
            ));
        }
        match tokio::time::timeout(remaining, recv_selected_event(&mut rx, t.source_id())).await {
            Ok(Some(Ev::Control(_pid, v))) => match v["type"].as_str() {
                // #30: the acceptor challenges us to prove device-key possession
                // before it decides the shell gate. Answer it (shared responder)
                // so our binding is upgraded to Proven; otherwise the acceptor
                // refuses the bootstrap on Inferred ("identity not proven").
                Some("identity-nonce-challenge") => {
                    crate::respond_to_identity_challenge(&identity, &t, &v, link_fps.clone()).await;
                    continue;
                }
                // The acceptor SAYS why it refused, in an l2-close `err`. This
                // arm used to fall through to `_ => continue`, so `--ssh` threw
                // that sentence away, spun for the full 20s, and then guessed
                // at a cause: "is '<peer>' running `tunlion up` with shell
                // access granted?" The plain `tunlion shell` path surfaces the
                // same message immediately. Same refusal, same wire, two very
                // different errors, and the useless one was on the path a user
                // reaches for when the first attempt fails.
                Some("l2-close") => {
                    if let Some(why) = v["err"].as_str() {
                        break Err(anyhow!("{}: {why}", crate::refusal::refused_by("shell", &peer)));
                    }
                    continue;
                }
                Some("shell-bootstrap-ack") => break bootstrap_info(&v),
                Some("shell-bootstrap-deny") => break Err(bootstrap_denied(peer, &v)),
                _ => continue,
            },
            Ok(Some(_)) => continue, // other events on this link, ignore
            Ok(None) => break Err(anyhow!("channel closed before shell bootstrap completed")),
            Err(_) => continue, // timeout sliver, loop re-checks the deadline
        }
    };

    // Tear down the bootstrap link before the caller opens the ssh data link.
    drop(t);
    guard.close().await;
    verdict
}

/// The error for an acceptor's `shell-bootstrap-deny` frame (`reason`, and on a
/// peer of this build `code` and `as`): one sentence, one remedy. The cold
/// path and the answer this device's daemon relays read the same.
fn bootstrap_denied(peer: &crate::device_names::DeviceAddr, v: &serde_json::Value) -> anyhow::Error {
    let why = v["reason"]
        .as_str()
        .unwrap_or("shell capability not granted");
    // A peer of this build says exactly why (`code`) and what it
    // calls us (`as`); one remedy per cause, never two.
    let (code, as_name) = crate::refusal::from_frame(v, "reason");
    if code.is_some() {
        return anyhow!(
            "{}",
            crate::refusal::explain("a shell", &peer, why, code, as_name.as_deref())
        );
    }
    // Same trap as the non-ssh path: a grant cannot widen an enrolment
    // ceiling, so do not prescribe one when the ceiling is the reason. A
    // reason that already carries its own fix gets no second one bolted on.
    let fix = if why == crate::capability::CEILING_REASON {
        format!(
            " shell is outside this device's invitation ceiling, and a grant cannot widen one. {}",
            crate::identity_state::reenrol_steps(&crate::device_names::DeviceAddr::new(crate::display_name()), &peer.shown(), "shell", &[])
        )
    } else if why == crate::capability::SHELL_OFF_REASON {
        String::new()
    } else {
        format!(" For a shell on '{peer}': {}", crate::refusal::shell_remedy_command(&peer), peer = peer.shown())
    };
    anyhow!("{}: {why}.{fix}", crate::refusal::refused_by("shell", &peer))
}

/// What this device's daemon answered to a relayed `shell-bootstrap`: the host
/// keys (granted), the acceptor's refusal (an error to show, never a miss), or
/// nothing (a miss: no warm link, no answer).
fn warm_bootstrap_answer(peer: &crate::device_names::DeviceAddr, v: &serde_json::Value) -> Option<Result<BootstrapInfo>> {
    if v["denied"].as_bool() == Some(true) {
        return Some(Err(bootstrap_denied(peer, v)));
    }
    if v["ok"].as_bool() != Some(true) {
        return None;
    }
    Some(bootstrap_info(v))
}

/// What a granted shell bootstrap says, read from the acceptor's
/// `shell-bootstrap-ack` (cold) or the copy this device's daemon relays
/// (warm): the ONE reading of that answer. The host keys (none when the
/// device has no sshd host keys, as on a Mac with Remote Login off), the
/// account the acceptor serves as (authoritative for the ssh login, see
/// [`resolve_login`]) and whether an sshd listens. A granted answer is the
/// answer on either path: the warm copy once threw away an ack with no host
/// keys as a miss, and the fallback (a member has no cold dial) said "the
/// daemon holds no link" about a device the daemon had just reached.
fn bootstrap_info(v: &serde_json::Value) -> Result<BootstrapInfo> {
    let hostkeys: Vec<String> = v["hostkeys"]
        .as_array()
        .map(|a| a.iter().filter_map(|k| k.as_str().map(String::from)).collect())
        .unwrap_or_default();
    reported_sshd(v).map(|sshd| BootstrapInfo {
        hostkeys,
        user: v["user"].as_str().map(String::from),
        sshd,
    })
}

/// Bootstrap `peer`, WARM-first: ask the local `up` daemon to run the
/// `shell-bootstrap` over its already-established link (instant, no cold
/// establish), and fall back to a fresh `shell_bootstrap` on a miss/timeout (a refusal is the answer),
/// under `--relay`, or off-unix. This is what closes the last gap that left
/// `tunlion ssh` slow while `pty` was already warm: the bootstrap was the only
/// remaining cold establish in the ssh path.
async fn bootstrap_key(
    server: &str,
    peer: &crate::device_names::DeviceAddr,
    relay: bool,
    ssh_port: u16,
) -> Result<BootstrapInfo> {
    if !relay {
        let reply = crate::ctl::try_bootstrap(peer.address_form(), ssh_port, crate::login_target::requested().as_deref()).await;
        if let crate::ctl::DaemonReply::Answered(v) = &reply {
            if let Some(answer) = warm_bootstrap_answer(peer, v) {
                if answer.is_ok() {
                    crate::ui::trace(&format!(
                        "tunlion: reusing warm link to '{peer}' for ssh bootstrap (no establish)",
                        peer = peer.address_form()
                    ));
                }
                return answer;
            }
        }
        match warm_bootstrap_next(&reply) {
            // A member has no cold path: what the daemon said is the answer,
            // as for exec. A paired device is dialed cold below, only on a miss.
            BootstrapNext::Cold(said) | BootstrapNext::Stop(said, _) if !crate::l2::dials_cold_to(peer) => {
                let (kind, text) = crate::l2::key_member_error(peer, said.as_deref()).await;
                return Err(crate::exit_codes::err(kind, text));
            }
            BootstrapNext::Cold(_) => {}
            BootstrapNext::Stop(said, kind) => {
                let said = said.unwrap_or_default();
                return Err(crate::exit_codes::err(
                    kind,
                    format!("could not ask {} for its ssh host keys: this device's daemon said: {said}", peer.shown()),
                ));
            }
        }
    }
    shell_bootstrap(server, peer, relay, ssh_port).await
}

/// What a warm bootstrap that did not carry the peer's verdict leaves to do.
#[derive(Debug, Clone, PartialEq, Eq)]
enum BootstrapNext {
    /// The daemon holds no usable link (its typed miss) or none runs: a
    /// paired device is dialed cold. The daemon's words, when it said any.
    Cold(Option<String>),
    /// Any other answer is final: the daemon's own no, a refusal, or a
    /// daemon that runs and gave no answer. Its words and the exit kind.
    Stop(Option<String>, crate::exit_codes::ExitKind),
}

/// [`BootstrapNext`] for `reply`, when it was not the peer's verdict. Only
/// the daemon's miss, or no daemon at all, falls back cold: a cold dial
/// after the daemon's own no asked again what it had answered. Pure.
fn warm_bootstrap_next(reply: &crate::ctl::DaemonReply<serde_json::Value, crate::ctl::DaemonNo>) -> BootstrapNext {
    use crate::ctl::{DaemonNo, DaemonReply, NoAnswer};
    use crate::exit_codes::ExitKind;
    match reply {
        DaemonReply::Refused(DaemonNo::NoLink(words)) => BootstrapNext::Cold(Some(words.clone())),
        DaemonReply::NoAnswer(NoAnswer::NotRunning | NoAnswer::NotUsed) => BootstrapNext::Cold(None),
        // An answered reply here carried no verdict (neither ok nor denied).
        DaemonReply::Answered(_) => BootstrapNext::Stop(Some("an answer with no verdict".into()), ExitKind::Unreachable),
        DaemonReply::Refused(DaemonNo::Peer(said)) => BootstrapNext::Stop(Some(said.reason.clone()), ExitKind::Denied),
        DaemonReply::Refused(DaemonNo::Daemon(words)) => BootstrapNext::Stop(Some(words.clone()), ExitKind::Unreachable),
        DaemonReply::NoAnswer(why) => BootstrapNext::Stop(Some(why.sentence().to_string()), ExitKind::Unreachable),
    }
}

/// The key the bootstrap cache keeps a peer's answer under: the peer, or
/// `account@peer` when an account was asked for. Pure.
pub(crate) fn login_cache_key(peer: &str, account: Option<&str>) -> String {
    match account {
        Some(a) => format!("{a}@{peer}", peer = crate::device_names::address_form(&peer)),
        None => peer.to_string(),
    }
}

/// The login account for the ssh destination: TUNLION_SSH_USER wins, else the
/// account the ACCEPTOR serves as (from the bootstrap-ack, or the cache), else local $USER, else root. The acceptor's report is authoritative
/// over a local $USER guess, which is usually wrong cross-machine (someone@laptop
/// vs root@server, the "Permission denied (publickey)" mismatch).
fn resolve_login(remote_user: Option<String>) -> String {
    std::env::var("TUNLION_SSH_USER")
        .ok()
        .or(remote_user)
        .or_else(|| std::env::var("USER").ok())
        .unwrap_or_else(|| "root".into())
}

/// Run the user's own `ssh` (their keys, agent and ~/.ssh/config) against the
/// peer, preferring the resilient L3 overlay: L3 connects to the stable overlay
/// address directly (no ProxyCommand), so the session survives a link repair.
/// Falls back to the L2 tunnel when L3 isn't viable or its connect fails (255).
/// The destination on L2 is always `<login>@tunlion-<peer>`.
async fn run_ssh(
    server: &str,
    peer: &crate::device_names::DeviceAddr,
    relay: bool,
    host: &str,
    login: &str,
    rport: u16,
    extra: &[String],
    revive: bool,
) -> Result<SshOutcome> {
    #[cfg(not(target_os = "linux"))]
    let _ = revive;
    #[cfg(target_os = "linux")]
    if std::env::var("TUNLION_NO_L3_SSH").as_deref() != Ok("1") {
        if let Some((mesh_host, addr)) = l3_mesh_addr(peer.address_form(), rport) {
            // The peer IS on the overlay. PREFER L3 (survives link repairs); only
            // fall to L2 when the overlay genuinely can't carry ssh.
            if probe_sshd(addr, std::time::Duration::from_millis(600)) {
                crate::ui::debug(&format!(
                    "ssh over the L3 overlay ({mesh_host}) - survives link repairs"
                ));
                let outcome = spawn_ssh_direct(login, &mesh_host, extra)?;
                if outcome.code != 255 {
                    return Ok(outcome);
                }
                crate::render::l3_ssh_fallback();
            } else if revive {
                // The route exists but the overlay path looks dead (a lapsed/zombie
                // transport). Kick the revive nudge in the BACKGROUND and fall back to
                // L2 immediately. The user must never wait the revive ceiling for an
                // interactive ssh; the next ssh will find L3 up if the revive worked.
                crate::render::l3_overlay_reviving(peer);
                let peer = peer.clone();
                tokio::spawn(async move {
                    revive_l3(&peer, rport).await;
                });
            }
            // else (revive=false, e.g. the post-255 re-bootstrap retry): don't pay the
            // revive wait twice - go straight to the L2 tunnel below.
        }
    }
    spawn_ssh(server, peer, relay, host, login, rport, extra)
}

/// What a refused ssh login means now that tunlion installs no keys: one
/// sentence, naming the shells that need no ssh setup at all. Printed only
/// when ssh itself said the login was refused (see [`auth_refused_in`]), never
/// for a tunnel refusal or a changed host key.
pub(crate) fn own_key_refusal(peer: &crate::device_names::DeviceAddr) -> String {
    format!(
        "tunlion: '{peer}' refused the ssh login. No ssh keys are installed and sshd is never \
         changed on devices, so ssh needs your own key authorized there; for a shell that needs \
         no ssh setup use `tunlion shell {peer}` or the browser shell.",
         peer = peer.shown()
    )
}

/// Options on every ssh tunlion launches (`ssh`, mount, backup): never
/// prompt for a password. A key the device does not accept fails once, with
/// ssh's own "Permission denied", instead of asking for a password.
pub(crate) const NO_PROMPT_SSH_OPTS: [&str; 3] = [
    "BatchMode=yes",
    "PasswordAuthentication=no",
    "PreferredAuthentications=publickey",
];

/// How a launched ssh (or sshfs/rsync over ssh) ended: its exit code, and
/// whether ssh reported that the server refused the login.
pub(crate) struct SshOutcome {
    pub code: i32,
    pub auth_refused: bool,
}

/// Whether ssh's stderr says the server refused authentication. Only the
/// authentication refusal counts: a refused tunnel, a closed connection or a
/// changed host key read differently and must not be blamed on the key.
pub(crate) fn auth_refused_in(stderr: &str) -> bool {
    stderr.contains("Permission denied (") || stderr.contains("Too many authentication failures")
}

/// Run `cmd`, passing its stderr through to ours as it arrives, and report
/// whether ssh said the login was refused. stdin/stdout stay as they are, so
/// an interactive session is unaffected.
pub(crate) fn status_watching_auth(cmd: &mut std::process::Command) -> Result<SshOutcome> {
    use std::io::{Read, Write};
    cmd.stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn()?;
    let mut err = child.stderr.take();
    let watcher = std::thread::spawn(move || {
        let mut refused = false;
        let Some(err) = err.as_mut() else { return refused };
        let mut buf = [0u8; 4096];
        let mut tail: Vec<u8> = Vec::new();
        loop {
            match err.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let mut out = std::io::stderr().lock();
                    let _ = out.write_all(&buf[..n]);
                    let _ = out.flush();
                    tail.extend_from_slice(&buf[..n]);
                    refused = refused || auth_refused_in(&String::from_utf8_lossy(&tail));
                    // Keep a short tail so a message split across reads still matches.
                    if tail.len() > 512 {
                        tail.drain(..tail.len() - 256);
                    }
                }
            }
        }
        refused
    });
    let status = child.wait()?;
    let auth_refused = watcher.join().unwrap_or(false);
    Ok(SshOutcome { code: status.code().unwrap_or(1), auth_refused })
}

/// ssh directly to a stable overlay host (no ProxyCommand), with the user's own
/// keys and the pinned known_hosts the L2 path uses. The overlay address is cryptographically
/// bound to the peer, so accept-new pins the host key on first use.
#[cfg(target_os = "linux")]
fn spawn_ssh_direct(
    login: &str,
    mesh_host: &str,
    extra: &[String],
) -> Result<SshOutcome> {
    let kh = crate::sshkeys::known_hosts_path();
    let dest_token = format!("{login}@{mesh_host}");
    let mut cmd = crate::platform::command("ssh");
    for opt in NO_PROMPT_SSH_OPTS {
        cmd.arg("-o").arg(opt);
    }
    cmd.arg("-o")
        .arg(format!("UserKnownHostsFile={}", kh.display()))
        .arg("-o")
        .arg("GlobalKnownHostsFile=/dev/null")
        .arg("-o")
        .arg("StrictHostKeyChecking=accept-new")
        .arg("-o")
        .arg("ConnectTimeout=10")
        .arg("-o")
        .arg("ServerAliveInterval=15")
        .arg("-o")
        .arg("ServerAliveCountMax=4");
    push_ssh_args(&mut cmd, &dest_token, extra);
    status_watching_auth(&mut cmd)
}

fn spawn_ssh(
    server: &str,
    peer: &crate::device_names::DeviceAddr,
    relay: bool,
    host: &str,
    login: &str,
    rport: u16,
    extra: &[String],
) -> Result<SshOutcome> {
    let exe = std::env::current_exe()?;
    let proxy = crate::l2::ssh_proxy_command(&exe, server, relay, peer.address_form(), rport);

    let kh = crate::sshkeys::known_hosts_path();
    let dest_token = format!("{login}@{host}");
    let mut cmd = crate::platform::command("ssh");
    for opt in NO_PROMPT_SSH_OPTS {
        cmd.arg("-o").arg(opt);
    }
    cmd.arg("-o")
        .arg(proxy)
        .arg("-o")
        .arg(format!("UserKnownHostsFile={}", kh.display()))
        .arg("-o")
        .arg("GlobalKnownHostsFile=/dev/null")
        .arg("-o")
        .arg("StrictHostKeyChecking=accept-new")
        // Bound the ssh-side connect and detect a dead session, so the data link
        // (the tunlion nc ProxyCommand) can't hang ssh indefinitely either.
        .arg("-o")
        .arg("ConnectTimeout=25")
        .arg("-o")
        .arg("ServerAliveInterval=15")
        .arg("-o")
        .arg("ServerAliveCountMax=3");
    push_ssh_args(&mut cmd, &dest_token, extra);
    status_watching_auth(&mut cmd)
}

/// Where the destination goes among the extra ssh arguments: after the options
/// and before the remote command. Options that take a value consume the next
/// token when the value is not attached (`-o BatchMode=yes`). Pure.
fn ssh_destination_index(extra: &[String]) -> usize {
    const VALUE_OPTS: &str = "BbcDEeFIiJLlmOoPpQRSWw";
    let mut i = 0;
    while i < extra.len() {
        let arg = &extra[i];
        if arg == "--" {
            return i + 1;
        }
        if !arg.starts_with('-') || arg.len() == 1 {
            return i;
        }
        let mut takes_next = false;
        for (pos, c) in arg.char_indices().skip(1) {
            if VALUE_OPTS.contains(c) {
                takes_next = pos + c.len_utf8() == arg.len();
                break;
            }
        }
        i += 1;
        if takes_next {
            i += 1;
        }
    }
    i.min(extra.len())
}

/// Pass the user's ssh arguments through verbatim, with our destination placed
/// between the options and the remote command. Pure argv.
fn push_ssh_args(cmd: &mut std::process::Command, dest_token: &str, extra: &[String]) {
    let at = ssh_destination_index(extra);
    for a in &extra[..at] {
        cmd.arg(a);
    }
    cmd.arg(dest_token);
    for a in &extra[at..] {
        cmd.arg(a);
    }
}

/// Resolve a device's name (`<device>.<mesh>`, or the bare name while no mesh
/// name is set) through the system resolver, which the daemon's responder
/// answers, to its overlay socket address. Only an overlay address counts: a
/// bare name a LAN host also answers to is never taken for the device. `Some` iff the peer is on the overlay (has a route); the address is the
/// crypto-derived, STABLE overlay IP (only the transport swaps under it on a
/// repair), so it's a valid target to probe/connect across repairs. `None` means
/// the peer isn't on the mesh at all -> the caller goes straight to the L2 tunnel.
/// (Note: unlike the old `l3_ssh_target`, this does NOT probe here - the caller
/// probes and, if the route is present but dead, REVIVES rather than dumping to L2.)
#[cfg(target_os = "linux")]
fn l3_mesh_addr(peer: &str, port: u16) -> Option<(String, std::net::SocketAddr)> {
    use std::net::ToSocketAddrs;
    // No live kernel overlay here: nothing to resolve, and the system
    // resolver would only wait on upstream DNS for a name it cannot know.
    if !crate::l3_state::system_sockets_reach(&crate::l3_state::read_file_for(crate::daemon_alive())) {
        return None;
    }
    let name = crate::l3::device_host(&crate::l3::sanitize_host(peer), crate::l3::mesh_name().as_deref());
    let addr = (name.as_str(), port).to_socket_addrs().ok()?.find(|a| match a.ip() {
        std::net::IpAddr::V6(v6) => filament_overlay::prefix_contains_v6(&v6),
        std::net::IpAddr::V4(v4) => filament_overlay::prefix_contains_v4(&v4),
    })?;
    Some((name, addr))
}

/// Quick reachability probe of an sshd over the overlay: a bounded TCP connect.
#[cfg(target_os = "linux")]
fn probe_sshd(addr: std::net::SocketAddr, to: std::time::Duration) -> bool {
    std::net::TcpStream::connect_timeout(&addr, to).is_ok()
}

/// Nudge the daemon to revive the overlay link to `peer`: a warm-open over the
/// control socket triggers the daemon's verify-before-accept, which drops a zombie
/// link so its re-dial / 8s self-heal rebuilds it (add_peer re-installs the SAME
/// stable overlay IP). The opened stream is discarded - the open itself is the
/// nudge. Bounded (ctl's open has no internal timeout).
#[cfg(target_os = "linux")]
async fn revive_l3(peer: &crate::device_names::DeviceAddr, rport: u16) {
    // The open is the nudge; its answer changes nothing here, and the
    // overlay wait that follows says what came of it.
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        crate::ctl::try_open_reason(peer.address_form(), rport),
    )
    .await;
}

/// How long to wait for the overlay to come back after a revive nudge (default 15s;
/// override with TUNLION_L3_REVIVE_MS). This is a CEILING, not a fixed wait:
/// Info needed to connect to a peer over SSH (or sshfs/rsync). Returned by
/// `ensure_peer_bootstrap` after host key pinning.
pub(crate) struct PeerSshInfo {
    pub login: String,
    pub host: String,
    pub rport: u16,
    pub known_hosts_path: std::path::PathBuf,
    pub took_fast_path: bool,
}

// `tunlion-<peer>` is the host alias written into the managed known_hosts /
// bootstrap pin store and looked up by exactly this spelling.
const SSH_HOST_ALIAS_PREFIX: &str = "tunlion-";

/// The host alias for `peer`.
fn ssh_host_alias(peer: &str) -> String {
    format!("{SSH_HOST_ALIAS_PREFIX}{peer}", peer = crate::device_names::address_form(&peer))
}

/// The peer name inside a host alias.
#[allow(dead_code)] // only the Linux L3 path reads it outside tests
fn peer_from_ssh_host_alias(host: &str) -> &str {
    host.strip_prefix(SSH_HOST_ALIAS_PREFIX).unwrap_or(host)
}

pub(crate) async fn ensure_peer_bootstrap(
    server: &str,
    peer: &crate::device_names::DeviceAddr,
    relay: bool,
) -> Result<PeerSshInfo> {
    let peer = &crate::device_names::DeviceAddr::new(crate::l3::strip_mesh_suffix(peer.address_form(), &crate::l3::mesh_names()));
    let _host = ssh_host_alias(peer.address_form());
    let rport: u16 = std::env::var("TUNLION_SSH_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(22);

    ensure_peer_bootstrap_port(server, peer, relay, rport).await
}

/// Pin `peer`'s host keys (bootstrapping over the tunlion channel unless the
/// cache already has them) and resolve the login. Returns `PeerSshInfo` with
/// everything needed to spawn sshfs/rsync/ssh. Installs nothing on the peer.
pub(crate) async fn ensure_peer_bootstrap_port(
    server: &str,
    peer: &crate::device_names::DeviceAddr,
    relay: bool,
    rport: u16,
) -> Result<PeerSshInfo> {
    let peer = &crate::device_names::DeviceAddr::new(crate::l3::strip_mesh_suffix(peer.address_form(), &crate::l3::mesh_names()));
    let host = ssh_host_alias(peer.address_form());

    // What the acceptor reports is per account asked for: `root@dev` must
    // never reuse what `dev` answered for its default account.
    let cache_key = login_cache_key(peer.address_form(), crate::login_target::requested().as_deref());
    let cached = if crate::sshkeys::host_pinned(&host) {
        crate::sshkeys::bootstrap_cache_get(&cache_key)
    } else {
        None
    };

    let (login, took_fast_path) = match cached {
        Some(cached_user) => (resolve_login(cached_user), true),
        None => {
            let info = bootstrap_key(server, peer, relay, rport).await?;
            ensure_sshd(peer, rport, info.sshd).await?;
            crate::sshkeys::pin_host_keys(&host, &info.hostkeys)?;
            crate::sshkeys::bootstrap_cache_put(&cache_key, info.user.as_deref());
            (resolve_login(info.user), false)
        }
    };

    Ok(PeerSshInfo {
        login,
        host,
        rport,
        known_hosts_path: crate::sshkeys::known_hosts_path(),
        took_fast_path,
    })
}

/// Invalidate bootstrap cache and re-bootstrap a peer (for retry after exit 255).
pub(crate) async fn rebootstrap_peer(server: &str, peer: &crate::device_names::DeviceAddr, relay: bool) -> Result<PeerSshInfo> {
    let peer = &crate::device_names::DeviceAddr::new(crate::l3::strip_mesh_suffix(peer.address_form(), &crate::l3::mesh_names()));
    let host = ssh_host_alias(peer.address_form());
    let rport: u16 = std::env::var("TUNLION_SSH_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(22);

    let cache_key = login_cache_key(peer.address_form(), crate::login_target::requested().as_deref());
    crate::sshkeys::bootstrap_cache_clear(&cache_key);
    let info = shell_bootstrap(server, peer, relay, rport).await?;
    ensure_sshd(peer, rport, info.sshd).await?;
    crate::sshkeys::pin_host_keys(&host, &info.hostkeys)?;
    crate::sshkeys::bootstrap_cache_put(&cache_key, info.user.as_deref());

    Ok(PeerSshInfo {
        login: resolve_login(info.user),
        host,
        rport,
        known_hosts_path: crate::sshkeys::known_hosts_path(),
        took_fast_path: false,
    })
}

/// Build ssh option args for use with sshfs/rsync (known_hosts, proxy, etc).
pub(crate) fn ssh_transport_args(
    info: &PeerSshInfo,
    server: &str,
    peer: &str,
    relay: bool,
) -> Vec<String> {
    let mut args: Vec<String> = NO_PROMPT_SSH_OPTS
        .iter()
        .flat_map(|opt| ["-o".to_string(), opt.to_string()])
        .collect();
    args.extend([
        "-o".into(),
        format!("UserKnownHostsFile={}", info.known_hosts_path.display()),
        "-o".into(),
        "GlobalKnownHostsFile=/dev/null".into(),
        "-o".into(),
        "StrictHostKeyChecking=accept-new".into(),
        "-o".into(),
        "ConnectTimeout=10".into(),
        "-o".into(),
        "ServerAliveInterval=15".into(),
        "-o".into(),
        "ServerAliveCountMax=4".into(),
    ]);
    let exe = std::env::current_exe().unwrap();
    let proxy = crate::l2::ssh_proxy_command(&exe, server, relay, peer, info.rport);
    args.push("-o".into());
    args.push(proxy);
    args
}

/// Build the L3 direct destination for sshfs/rsync (login@<device>.<mesh>). The
/// kernel overlay path with system name registration is Linux-only, so on other
/// platforms there is no L3 path: return `None` and let the caller fall back to
/// the L2 tunnel (same semantics as "peer isn't on the mesh").
#[cfg(not(target_os = "linux"))]
pub(crate) fn l3_dest(_info: &PeerSshInfo) -> Option<String> {
    None
}

/// Build the L3 direct destination for sshfs/rsync (login@<device>.<mesh>).
#[cfg(target_os = "linux")]
pub(crate) fn l3_dest(info: &PeerSshInfo) -> Option<String> {
    let peer = peer_from_ssh_host_alias(&info.host);
    let (mesh_host, addr) = l3_mesh_addr(peer, info.rport)?;

    // Retry with increasing timeouts (like run_ssh does with revive+poll).
    // A single 600ms probe is too aggressive - overlay may be temporarily slow.
    for attempt in 0..3 {
        if probe_sshd(addr, std::time::Duration::from_millis(1000)) {
            return Some(format!("{}@{mesh_host}", info.login));
        }
        if attempt < 2 {
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
    }
    None
}

pub async fn ssh_cmd(server: &str, peer: &crate::device_names::DeviceAddr, extra: &[String], relay: bool) -> Result<()> {
    let peer = &crate::device_names::DeviceAddr::new(crate::l3::strip_mesh_suffix(peer.address_form(), &crate::l3::mesh_names()));

    // The peer's own ssh server on its overlay address: no bootstrap, no key.
    // Once ssh has started there, its outcome is final: nothing runs twice.
    #[cfg(feature = "ssh-server")]
    if let Some(outcome) = builtin_ssh(peer, extra)? {
        return if outcome.code == 0 { Ok(()) } else { Err(crate::exit_codes::exit_with(outcome.code)) };
    }

    // The bootstrap fetches host keys + sshd status only and installs NOTHING
    // on the peer; ssh authenticates with the user's own keys.
    let rport: u16 = std::env::var("TUNLION_SSH_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(22);
    let info = ensure_peer_bootstrap_port(server, peer, relay, rport).await?;

    let outcome = run_ssh(
        server,
        &peer,
        relay,
        &info.host,
        &info.login,
        info.rport,
        extra,
        true,
    )
    .await?;

    // A cached skip that failed at the ssh layer (connect/auth, exit 255) may mean
    // the device rotated its key/host-key or revoked the cap. Invalidate, run a
    // real bootstrap, and retry ssh ONCE.
    if outcome.code == 255 && info.took_fast_path {
        crate::render::reauthenticating(&peer);
        let retry = rebootstrap_peer(server, peer, relay).await?;
        // revive=false: don't pay the L3 revive-wait twice on the same invocation.
        let outcome = run_ssh(
            server,
            &peer,
            relay,
            &retry.host,
            &retry.login,
            retry.rport,
            extra,
            false,
        )
        .await?;
        ssh_failed_hint(peer, &outcome);
        return if outcome.code == 0 {
            Ok(())
        } else {
            Err(crate::exit_codes::exit_with(outcome.code))
        };
    }
    ssh_failed_hint(peer, &outcome);
    if outcome.code == 0 {
        Ok(())
    } else {
        Err(crate::exit_codes::exit_with(outcome.code))
    }
}

/// The host alias the built-in server's pin is kept under: by device key, so
/// a rename never leaves a stale pin, and apart from the user's own sshd's
/// (`tunlion-<peer>`), which holds other keys.
#[cfg(feature = "ssh-server")]
fn builtin_host_alias(device: &[u8; 32]) -> String {
    format!("tunlion-key-{}", hex::encode(&device[..16]))
}

/// The options every ssh to a built-in server gets: the pin from the store,
/// checked strictly, never a prompt (the server asks for no key or password:
/// the overlay already proved this device).
#[cfg(feature = "ssh-server")]
fn builtin_ssh_opts(alias: &str) -> Vec<String> {
    let kh = crate::sshkeys::known_hosts_path();
    [
        format!("HostKeyAlias={alias}"),
        format!("UserKnownHostsFile={}", kh.display()),
        "GlobalKnownHostsFile=/dev/null".to_string(),
        "StrictHostKeyChecking=yes".to_string(),
        "BatchMode=yes".to_string(),
        "ConnectTimeout=10".to_string(),
        "ServerAliveInterval=15".to_string(),
        "ServerAliveCountMax=4".to_string(),
    ]
    .into_iter()
    .flat_map(|o| ["-o".to_string(), o])
    .collect()
}

/// `tunlion ssh` to the peer's built-in ssh server, on every platform with a
/// kernel overlay: its overlay address and its host key both derive from its
/// device key, which this device holds, so there is no round trip before ssh
/// starts. `None` when this machine's sockets do not reach the overlay, or no
/// device here goes by that name; the caller then takes the user's own sshd.
#[cfg(feature = "ssh-server")]
fn builtin_ssh(peer: &crate::device_names::DeviceAddr, extra: &[String]) -> Result<Option<SshOutcome>> {
    if !crate::l3_state::system_sockets_reach(&crate::l3_state::read_file_for(crate::daemon_alive())) {
        return Ok(None);
    }
    let known = crate::device_names::known_devices();
    let Some(key) = crate::device_names::key_named(&known, &crate::device_names::given_names_here(), peer.address_form()) else {
        return Ok(None);
    };
    let addr = filament_overlay::addr_from_pubkey(&key);
    // The server says what it is before ssh starts: its identification
    // line. Anything else there (an older tunlion, whose overlay port 22 is
    // its host's, or nothing) is the user's own sshd's case.
    if !serves_builtin_ssh(std::net::SocketAddr::new(addr.into(), 22)) {
        crate::ui::debug("the peer's overlay port 22 is not tunlion's ssh server; using its own sshd");
        return Ok(None);
    }
    let alias = builtin_host_alias(&key);
    crate::sshkeys::pin_host_keys(&alias, &[filament_peerloop::ssh_server::host_key_line(&key)])?;
    // `account@device` names the account; else ssh's own (the server takes
    // a name it does not lend as the default).
    let account = std::env::var("TUNLION_SSH_USER").ok().filter(|a| !a.is_empty()).or_else(crate::login_target::requested);
    let dest = match account {
        Some(a) => format!("{a}@{addr}"),
        None => addr.to_string(),
    };
    let mut cmd = crate::platform::command("ssh");
    cmd.args(builtin_ssh_opts(&alias));
    push_ssh_args(&mut cmd, &dest, extra);
    status_watching_auth(&mut cmd).map(Some)
}

/// Does the server at `at` identify itself as tunlion's built-in ssh server
/// (its first line is [`filament_peerloop::ssh_server::IDENT`])? A bounded
/// connect and one line: the peer's typed answer, never a guess from how an
/// ssh run ended.
#[cfg(feature = "ssh-server")]
fn serves_builtin_ssh(at: std::net::SocketAddr) -> bool {
    use std::io::Read;
    let Ok(mut s) = std::net::TcpStream::connect_timeout(&at, std::time::Duration::from_secs(10)) else { return false };
    let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(10)));
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    while line.len() < 255 && s.read(&mut byte).is_ok_and(|n| n == 1) && byte[0] != b'\n' {
        line.push(byte[0]);
    }
    filament_peerloop::ssh_server::is_builtin_ident(&String::from_utf8_lossy(&line))
}

/// ssh exit 255 is ssh's own connect/session failure (no sshd reachable, timed
/// out, auth) - distinct from a remote command's non-zero exit. A refused login
/// gets the own-key sentence; any other 255 points at the tunlion-native shell,
/// which needs no sshd and survives repairs.
fn ssh_failed_hint(peer: &crate::device_names::DeviceAddr, outcome: &SshOutcome) {
    if outcome.code != 255 {
        return;
    }
    if outcome.auth_refused {
        crate::render::line(&own_key_refusal(peer));
    } else {
        crate::render::ssh_shell_tip(&peer);
    }
}

/// Confirm an sshd is reachable on `rport` before spawning ssh, so it fails fast
/// with a clear message instead of hanging on a refused/black-holed connection.
/// The peer `reported` it in the bootstrap ack.
async fn ensure_sshd(peer: &crate::device_names::DeviceAddr, rport: u16, reported: bool) -> anyhow::Result<()> {
    if reported {
        return Ok(());
    }
    crate::ui::problem(
        &format!("tunlion ssh: no sshd on '{peer}'", peer = peer.shown()),
        &format!(
            "'{peer}' is reachable, but nothing is listening on localhost:{rport} for ssh. \
             (sshd may be bound to a non-localhost address like the mesh ULA; \
             `tunlion ssh` connects to localhost:{rport} on the peer.)", peer = peer.shown()),
        &[
            format!("start an sshd on '{peer}' listening on localhost (or all interfaces)", peer = peer.shown()),
            format!(
                "set {} to a different port",
                crate::ui::paint(crate::ui::Tone::Brand, "TUNLION_SSH_PORT")
            ),
            format!(
                "use {} for a shell that needs no sshd",
                crate::ui::paint(crate::ui::Tone::Brand, &format!("tunlion shell {peer}", peer = peer.shown()))
            ),
        ],
    );
    Err(crate::exit_codes::exit_with(1))
}

#[cfg(test)]
mod auth_refusal_tests {
    use super::*;

    #[test]
    fn ssh_args_keep_option_values_and_place_the_destination_before_the_command() {
        let words = |w: &[&str]| w.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        for (args, want) in [
            (words(&["-o", "BatchMode=yes", "true"]), 2),
            (words(&["hostname"]), 0),
            (words(&["-p", "2222", "hostname"]), 2),
            (words(&["-oBatchMode=yes", "hostname"]), 1),
            (words(&["-vv", "-o", "X=Y", "true"]), 3),
            (words(&["-o", "BatchMode=yes"]), 2),
            (words(&["--", "-l"]), 1),
        ] {
            assert_eq!(ssh_destination_index(&args), want, "{args:?}");
        }
    }

    #[test]
    fn proxy_command_is_tunlion_nc() {
        let exe = std::path::Path::new("/usr/bin/tunlion");
        assert_eq!(
            crate::l2::ssh_proxy_command(exe, "http://s", false, "boxb", 22),
            "ProxyCommand=/usr/bin/tunlion --server http://s nc boxb 22"
        );
        assert_eq!(
            crate::l2::ssh_proxy_command(exe, "http://s", true, "boxb", 2222),
            "ProxyCommand=/usr/bin/tunlion --server http://s --relay nc boxb 2222"
        );
    }

    #[test]
    fn only_a_refused_login_reads_as_refused() {
        assert!(auth_refused_in("alice@tunlion-box: Permission denied (publickey).\n"));
        assert!(auth_refused_in("Received disconnect from 10.0.0.2: Too many authentication failures"));
        for other in [
            "Host key verification failed.\n",
            "@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @",
            "kex_exchange_identification: Connection closed by remote host",
            "ssh: connect to host box port 22: Connection refused",
            "tunlion: forward refused by 'box': tunnel not granted",
        ] {
            assert!(!auth_refused_in(other), "{other}");
        }
    }

    #[test]
    fn every_launch_refuses_to_prompt() {
        for want in ["BatchMode=yes", "PasswordAuthentication=no", "PreferredAuthentications=publickey"] {
            assert!(NO_PROMPT_SSH_OPTS.contains(&want), "{want}");
        }
    }
}

#[cfg(test)]
mod ssh_host_alias_tests {
    use super::*;

    /// The alias is on-disk format: pinned by the SHA-256 of the prefix
    /// (`printf '%s' '<prefix>' | sha256sum`), which a find-and-replace cannot
    /// keep in step.
    #[test]
    fn writer_uses_the_frozen_prefix() {
        use sha2::{Digest, Sha256};
        let got: String = Sha256::digest(SSH_HOST_ALIAS_PREFIX.as_bytes())
            .as_slice()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(got, "3968f8daf6d3c64a6f999b30e787260f3a254279af6cda2b611a1e31183d66be");
        assert_eq!(ssh_host_alias("laptop"), format!("{SSH_HOST_ALIAS_PREFIX}laptop"));
    }

    #[test]
    fn reader_maps_the_alias_back_to_its_peer() {
        assert_eq!(peer_from_ssh_host_alias(&ssh_host_alias("laptop")), "laptop");
        assert_eq!(peer_from_ssh_host_alias("tunlion-laptop"), "laptop");
        assert_eq!(peer_from_ssh_host_alias("laptop"), "laptop");
        // Any other prefix is not ours and is left as it is.
        assert_eq!(peer_from_ssh_host_alias("filament-laptop"), "filament-laptop");
    }
}

#[cfg(test)]
mod warm_bootstrap_answer_tests {
    #[test]
    fn what_a_device_answers_for_one_account_is_never_reused_for_another() {
        assert_eq!(super::login_cache_key("boxb", None), "boxb");
        assert_ne!(super::login_cache_key("boxb", Some("root")), super::login_cache_key("boxb", None));
        assert_ne!(super::login_cache_key("boxb", Some("root")), super::login_cache_key("boxb", Some("builder")));
    }

    use super::*;
    use serde_json::json;

    /// Only the daemon's typed miss, or no daemon, sends ssh to a cold
    /// bootstrap; the daemon's own no, a refusal and a silent daemon are the
    /// answer. Before, any refusal or no-answer fell back cold.
    #[test]
    fn only_a_miss_falls_back_to_a_cold_bootstrap() {
        use crate::ctl::{DaemonNo, DaemonReply, NoAnswer};
        use crate::exit_codes::ExitKind;
        let reply = |v: serde_json::Value| -> DaemonReply<serde_json::Value, DaemonNo> {
            DaemonReply::Refused(tunlion_client::DaemonNo::NoLink(v["err"].as_str().unwrap().into()))
        };
        assert_eq!(
            warm_bootstrap_next(&reply(json!({"err": "no warm link to that peer"}))),
            BootstrapNext::Cold(Some("no warm link to that peer".into()))
        );
        assert_eq!(warm_bootstrap_next(&DaemonReply::NoAnswer(NoAnswer::NotRunning)), BootstrapNext::Cold(None));
        // The daemon's reaper answers a link that never carried the peer's
        // answer with the same typed miss (the client reads `miss` into NoLink).
        let reaped = filament_peerloop::control::miss_reply(filament_peerloop::daemon_ctl::BOOTSTRAP_LINK_SILENT);
        assert_eq!(reaped["miss"], true);
        assert_eq!(
            warm_bootstrap_next(&reply(reaped)),
            BootstrapNext::Cold(Some(filament_peerloop::daemon_ctl::BOOTSTRAP_LINK_SILENT.into()))
        );
        assert_eq!(
            warm_bootstrap_next(&DaemonReply::Refused(DaemonNo::Daemon("unknown peer".into()))),
            BootstrapNext::Stop(Some("unknown peer".into()), ExitKind::Unreachable)
        );
        assert_eq!(
            warm_bootstrap_next(&DaemonReply::NoAnswer(NoAnswer::TimedOut)),
            BootstrapNext::Stop(Some(NoAnswer::TimedOut.sentence().into()), ExitKind::Unreachable)
        );
        assert_eq!(
            warm_bootstrap_next(&DaemonReply::NoAnswer(NoAnswer::HeldTooLong)),
            BootstrapNext::Stop(Some(NoAnswer::HeldTooLong.sentence().into()), ExitKind::Unreachable)
        );
    }

    /// The acceptor's refusal, relayed by this device's daemon, is the answer:
    /// it reads exactly as it does on the cold path and never falls back to a
    /// second attempt (a member has no cold dial, so the fallback only said
    /// "the daemon holds no link" over the real reason).
    #[test]
    fn a_refusal_the_daemon_relays_is_the_error_not_a_miss() {
        let _cfg = crate::tests::scratch_config_dir("warm-bootstrap-answer");
        let frame = json!({
            "reason": "shell not granted to 'abc' here",
            "code": "no_grant",
            "as": "boxc"
        });
        let relayed = json!({ "ok": false, "denied": true, "reason": frame["reason"], "code": frame["code"], "as": frame["as"] });
        let got = warm_bootstrap_answer(&crate::device_names::DeviceAddr::new("boxb"), &relayed).expect("a refusal is an answer");
        let cold = bootstrap_denied(&crate::device_names::DeviceAddr::new("boxb"), &frame);
        assert_eq!(got.err().map(|e| e.to_string()), Some(cold.to_string()));
        // A miss (no warm link) is still no answer.
        assert!(warm_bootstrap_answer(&crate::device_names::DeviceAddr::new("boxb"), &json!({ "ok": false, "err": "no warm link to that peer" })).is_none());
        // A grant is the host keys.
        let ack = json!({ "ok": true, "hostkeys": ["ssh-ed25519 AAAA"], "user": "u", "sshd": true });
        assert!(warm_bootstrap_answer(&crate::device_names::DeviceAddr::new("boxb"), &ack).is_some_and(|r| r.is_ok()));
    }

    /// A device with no sshd and no host keys (a Mac with Remote Login off)
    /// answers the bootstrap: that answer is what `tunlion ssh` says, on the
    /// warm path as on the cold one. The warm copy once read it as a miss and
    /// fell to a cold dial a member never has, so ssh said "the daemon holds
    /// no link to it" while exec over the same link worked (2027-01-01).
    #[test]
    fn a_granted_answer_without_host_keys_is_the_answer_on_both_paths() {
        let peer = crate::device_names::DeviceAddr::new("mac");
        let relayed = json!({ "ok": true, "hostkeys": [], "user": "mac", "sshd": false });
        let warm = warm_bootstrap_answer(&peer, &relayed).expect("a granted answer is never a miss").expect("granted");
        let cold = bootstrap_info(&json!({ "type": "shell-bootstrap-ack", "hostkeys": [], "user": "mac", "sshd": false, "ssh_port": 22 })).expect("granted");
        for info in [&warm, &cold] {
            assert!(info.hostkeys.is_empty() && !info.sshd && info.user.as_deref() == Some("mac"));
        }
    }
}
