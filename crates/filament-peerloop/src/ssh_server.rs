//! The built-in ssh server on this device's overlay addresses.
//!
//! tunlion owns TCP 22 on the overlay addresses: the peers' packets to it
//! reach the daemon's own TCP stack in the packet path
//! ([`crate::l3::L3::capture_listen`]), never the host's, so it works with an
//! sshd listening on `0.0.0.0:22` and leaves that sshd on every other address.
//!
//! WHO: a connection's overlay source address is the peer's proven device key
//! (the gate admits a peer's packets only from its own overlay addresses,
//! which derive from its key: [`crate::l3::gate::Gate::device_at`]). So the
//! ssh layer proves nobody itself: every client from a known address gets in
//! with the `none` method (or any key it offers, for clients that never try
//! `none`), and an unknown source is refused before any channel.
//!
//! WHAT: every session, command, subsystem and forward asks the one ssh
//! decision, [`admit`]: the shell gate for that key
//! ([`crate::shell_gate::shell_gate_for_key`], the engine question `tunlion
//! shell` asks) and the account for the login name
//! ([`crate::shell::admit::ssh_login_for`] over
//! [`crate::login_account::resolve`]). A refusal is one sentence on the
//! client's stderr and a non-zero exit, worded by the host from the same
//! refusal `tunlion shell` prints, never a silent drop. A live connection is
//! asked again on the revocation ticker and at lockdown, and ends with the
//! sentence when the answer turns.
//!
//! SERVED: a login shell or a command on a pseudoterminal (pty-req, window
//! changes, exit codes), a command on pipes (exec: scp, rsync, VS Code), the
//! sftp subsystem (the system's sftp-server, run as the account), and local
//! forwarding (`-L`) to this device's loopback only, which a shell reaches
//! anyway. Refused: remote forwarding (`-R`, said on the session's stderr),
//! agent forwarding, X11, streamlocal. No banner, no MOTD.
//!
//! Nothing is written to `~/.ssh` or `/etc/ssh`: the host key is this
//! device's own Ed25519 key ([`host_key`]), which every peer already holds,
//! so `tunlion ssh` pins it with no round trip and plain ssh asks once.
//!
//! Spawning is the native shell's: [`crate::shell::exec_server::prepare_exec`]
//! for commands (argv exact, the account's environment, the same user drop)
//! and the host's PTY spawn for terminals ([`SshHost::open_terminal`]).

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};
use russh::keys::PrivateKey;
use russh::server::{Auth, ChannelOpenHandle, Msg, Session};
use russh::{Channel, ChannelId, ChannelMsg, ChannelOpenFailure, ChannelWriteHalf, Disconnect, MethodKind, MethodSet, Sig};
use tokio::io::{AsyncWriteExt, AsyncWrite};

use crate::access_store::SharedAccessStore;
use crate::host::{HostServices, LogSink};
use crate::l2::mux::TreeSignal;
use crate::login_account::Login;
use crate::mesh::MeshTunnel;
use crate::refusal::{Code, Refusal};
use crate::shell::exec::{ExecChild, ExecProcess};
use crate::shell::ShellHost;

/// The port the built-in server owns on the overlay addresses.
pub const SSH_PORT: u16 = 22;

/// The server's identification line: what `tunlion ssh` reads to know the
/// peer serves the built-in server before it starts ssh.
pub const IDENT: &str = "SSH-2.0-tunlion";

/// Is `line` (a server's first line, without its CR LF) the built-in
/// server's identification? Pure.
pub fn is_builtin_ident(line: &str) -> bool {
    line.trim_end_matches('\r') == IDENT
}

/// How long a connection may go without logging in: an unauthenticated
/// connection has a bounded life (sshd's LoginGraceTime). Banner, key
/// exchange and the `none` login take one round trip or two.
pub const LOGIN_GRACE: std::time::Duration = std::time::Duration::from_secs(30);

/// Connections one peer device may hold at once, counted by its key (both
/// its overlay addresses together). VS Code holds two or three.
pub const CONNECTIONS_PER_KEY: usize = 8;

/// How long a connection whose use was withdrawn (revoked, locked down, its
/// account changed) keeps its session after the refusal is sent, so the
/// DISCONNECT can reach the client; then the session is dropped, whatever the
/// client does, and every channel's process tree has already been ended.
pub const DISCONNECT_FLUSH: std::time::Duration = std::time::Duration::from_secs(2);

/// Channels one connection may open: a shell, commands, sftp and forwards.
pub const CHANNELS_PER_CONNECTION: usize = 10;

/// Input a session channel holds before its command starts.
pub const EARLY_INPUT: usize = 32 * 1024;

/// What the host supplies: machine facts and process effects only. Every
/// decision (who, which account, what is served) is in this module.
pub trait SshHost: Send + Sync {
    /// The native exec path's process primitive.
    fn exec_process(&self) -> Arc<dyn ExecProcess>;
    /// The shell argv a terminal runs for the user drop `drop_to` (the native
    /// shell's `PtyBackend::shell_argv`).
    fn shell_argv(&self, drop_to: &Option<String>) -> Vec<String>;
    /// This daemon cannot switch to `drop_to` (the native shell's admission
    /// fact: a switch needs a root daemon and a platform that can).
    fn user_drop_unavailable(&self, drop_to: &Option<String>) -> bool;
    /// Start `argv` on a pseudoterminal, or say why not.
    fn open_terminal(&self, argv: &[String], cols: u16, rows: u16, term: &str) -> Result<Terminal, String>;
    /// The system's sftp-server program, if this machine has one. Reads the
    /// disk: called on a blocking thread.
    fn sftp_server_blocking(&self) -> Option<PathBuf>;
    /// The one sentence a refused client is shown: who (`who`, this device's
    /// name for `peer`), as which account (`named`: the login asked for it by
    /// name; else it is the default), why (the refusal's words, the ones
    /// `tunlion shell` prints), and what would allow it.
    fn refusal_sentence(&self, refusal: &Refusal, peer: &[u8; 32], who: &str, account: &str, named: bool) -> String;
    /// The PKCS#8 bytes of this device's own key file (the overlay identity).
    fn device_key_pkcs8(&self) -> Result<Vec<u8>, String>;
    /// Is `name` an account on this machine (the platform's account
    /// database)? Reads it: called on a blocking thread.
    fn account_exists_blocking(&self, name: &str) -> bool;
    /// Open a TCP connection to `addr` (this device's loopback) as the login
    /// account would: `drop_to` is the account to act as, `None` the
    /// daemon's own. Blocking.
    fn connect_loopback_blocking(&self, addr: std::net::SocketAddr, drop_to: &Option<String>) -> std::io::Result<std::net::TcpStream>;
}

/// A program on a pseudoterminal: its output, its input and its control.
pub struct Terminal {
    pub output: Box<dyn std::io::Read + Send>,
    pub input: Box<dyn std::io::Write + Send>,
    pub control: Box<dyn TerminalControl>,
}

/// What the server drives on a running terminal.
pub trait TerminalControl: Send {
    fn resize(&mut self, cols: u16, rows: u16);
    /// Wait for the program to end (its output has ended) and give its exit
    /// code. Blocking.
    fn wait(&mut self) -> Option<u32>;
    /// End the program now and reap it. Blocking.
    fn end(&mut self);
}

/// The accounts this machine lends (the `shell-user` setting as the receive
/// loop holds it, live): read at every login.
static LEND: RwLock<Option<String>> = RwLock::new(None);

/// The receive loop's `shell-user` now (at start and at every reconfigure).
pub fn set_lend(shell_user: &Option<String>) {
    *LEND.write().unwrap_or_else(|p| p.into_inner()) = shell_user.clone();
}

fn lend() -> Option<String> {
    LEND.read().unwrap_or_else(|p| p.into_inner()).clone()
}

/// Everything a connection asks with.
pub struct Served {
    pub host: Arc<dyn HostServices>,
    pub cache: SharedAccessStore,
    pub ssh: Arc<dyn SshHost>,
    pub log: Arc<dyn LogSink>,
}

/// Who is asking: the key behind the connection's overlay source address,
/// and this device's name for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    pub key: [u8; 32],
    pub name: String,
}

/// May `peer` log in here as `user` (the ssh login name)? THE ssh decision:
/// a cut device is refused as a live session is ended
/// ([`crate::liveness::session_end`]), then the engine's shell question
/// ([`crate::shell_gate::shell_gate_for_key`]), then the account
/// ([`crate::shell::admit::ssh_login_for`]), then whether this daemon can
/// switch to it. Reads the store: call off the async threads.
pub fn admit(
    host: &dyn HostServices,
    cache: &SharedAccessStore,
    peer: &Peer,
    user: &str,
    shell_user: &Option<String>,
    drop_unavailable: impl Fn(&Option<String>) -> bool,
    exists: impl Fn(&str) -> bool,
) -> Result<Login, Refusal> {
    let name = Some(peer.name.clone());
    if let Some(end) = crate::liveness::session_end(host, Some(&peer.key), None) {
        let mut r = Refusal::new(end.code, name);
        r.reason = end.reason;
        r.ended_at = end.ended_at;
        return Err(r);
    }
    let gate = crate::shell_gate::shell_gate_for_key(host, cache, Some(peer.key), name.clone());
    if !gate.allowed() {
        return Err(gate.refusal());
    }
    let login = crate::shell::admit::ssh_login_for(&host.daemon_account(), user, exists, &gate, shell_user, &host.machine_label())?;
    if login.switch && drop_unavailable(&login.drop_to()) {
        return Err(Refusal::new(Code::UserDropUnavailable, name));
    }
    Ok(login)
}

/// This device's ssh host key: its own Ed25519 key (the overlay identity),
/// from the key file's PKCS#8 bytes. Refused unless it is exactly the key
/// `expect` names (the device's public key every peer holds), so the server
/// can never present a key `tunlion ssh` did not pin. Pure.
pub fn host_key(pkcs8: &[u8], expect: &[u8; 32]) -> Result<PrivateKey, String> {
    let seed = ed25519_seed(pkcs8).ok_or("this device's key file is not an Ed25519 PKCS#8 key")?;
    let pair = Ed25519Keypair::from_seed(&seed);
    if pair.public.0 != *expect {
        return Err("this device's key file does not hold its own key".to_string());
    }
    PrivateKey::new(KeypairData::Ed25519(pair), "").map_err(|e| e.to_string())
}

/// The known_hosts key for the built-in server of the device whose key is
/// `device` (`ssh-ed25519 <base64>`): what `tunlion ssh` pins from the store
/// with no round trip, because the server's host key IS the device key
/// ([`host_key`]). Pure.
pub fn host_key_line(device: &[u8; 32]) -> String {
    let key = russh::keys::ssh_key::PublicKey::from(russh::keys::ssh_key::public::Ed25519PublicKey(*device));
    key.to_openssh().unwrap_or_default()
}

/// The 32-byte seed of an Ed25519 PKCS#8 document (RFC 8410), v1 or v2 (the
/// form ring writes). Pure.
fn ed25519_seed(doc: &[u8]) -> Option<[u8; 32]> {
    // SEQUENCE, version 0 or 1, AlgorithmIdentifier { 1.3.101.112 },
    // OCTET STRING { OCTET STRING (32) }.
    const ALG_AND_KEY: [u8; 11] = [0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];
    if doc.len() < 2 + 3 + ALG_AND_KEY.len() + 32 || doc[0] != 0x30 || usize::from(doc[1]) + 2 != doc.len() {
        return None;
    }
    if doc[2..4] != [0x02, 0x01] || doc[4] > 1 {
        return None;
    }
    let rest = doc.get(5..)?;
    if !rest.starts_with(&ALG_AND_KEY) {
        return None;
    }
    rest.get(ALG_AND_KEY.len()..ALG_AND_KEY.len() + 32)?.try_into().ok()
}

/// The server's protocol settings.
fn config(key: PrivateKey) -> russh::server::Config {
    let mut c = russh::server::Config::default();
    c.server_id = russh::SshId::Standard(IDENT.into());
    c.keys = vec![key];
    // `none` is the proof (the overlay already proved the device); a client
    // that never tries it may offer a key or answer no prompts.
    c.methods = MethodSet::from(&[MethodKind::None, MethodKind::PublicKey, MethodKind::KeyboardInteractive][..]);
    // Nothing is checked at auth time, so nothing to hide in its timing.
    c.auth_rejection_time = std::time::Duration::ZERO;
    c.auth_rejection_time_initial = Some(std::time::Duration::ZERO);
    c.max_auth_attempts = 4;
    // Like sshd: an idle session stays. A client that vanished is found by
    // keepalives it fails to answer.
    c.inactivity_timeout = None;
    c.keepalive_interval = Some(std::time::Duration::from_secs(30));
    c.keepalive_max = 4;
    c.max_channels = CHANNELS_PER_CONNECTION;
    c
}

/// A v4 peer arrives from the served stack as an IPv4-mapped IPv6 address.
fn unmapped(a: IpAddr) -> IpAddr {
    match a {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(a),
        v4 => v4,
    }
}

/// Serve ssh on this device's overlay addresses until the overlay goes (or
/// the caller drops this future). `Err` says why it could not start.
#[cfg(feature = "mesh")]
pub async fn serve(tunnel: Arc<dyn MeshTunnel>, served: Arc<Served>) -> Result<(), String> {
    let s = served.clone();
    let key = crate::sim_rt::run_blocking(move || host_key(&s.ssh.device_key_pkcs8()?, &s.host.overlay_pubkey()?))
        .await
        .map_err(|e| e.to_string())??;
    let listener = tunnel.capture_listen(SSH_PORT).await?;
    served.log.say(&format!("  ssh on the overlay: port {SSH_PORT}, as this device's grants allow"));
    let config = Arc::new(config(key));
    let slots: Slots = Default::default();
    loop {
        let (stream, src) = listener
            .accept()
            .await
            .map_err(|e| format!("the overlay's served stack ended ({e})"))?;
        // A source no peer device holds can never log in: closed at accept.
        let Some(peer) = tunnel.device_at(unmapped(src)).map(|(key, name)| Peer { key, name }) else {
            continue;
        };
        // A peer holds at most CONNECTIONS_PER_KEY connections; one more is
        // closed before any protocol runs.
        let Some(slot) = Slot::take(&slots, peer.key) else {
            served.log.say(&format!("ssh: {} holds {CONNECTIONS_PER_KEY} connections already; closed one more", peer.name));
            continue;
        };
        let handler = Connection::new(served.clone(), Some(peer));
        let authed = handler.authed.clone();
        let ended = handler.ended.clone();
        let config = config.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let mut use_ended = ended.subscribe();
            // The session is this task's to drive, so it can be dropped.
            let deadline = tokio::time::Instant::now() + LOGIN_GRACE;
            if let Ok(Ok((_, session))) = tokio::time::timeout_at(deadline, russh::server::start_stream(config, stream, handler)).await {
                tokio::pin!(session);
                // Banner, key exchange and login within LOGIN_GRACE, whatever
                // the client sends meanwhile; at the deadline the session is
                // dropped and the connection closes.
                let logged_in = tokio::select! {
                    _ = &mut session => false,
                    _ = authed.notified() => true,
                    _ = tokio::time::sleep_until(deadline) => false,
                };
                if logged_in {
                    tokio::select! {
                        _ = &mut session => {}
                        // Withdrawn: the refusal was sent; it gets
                        // DISCONNECT_FLUSH to leave, then the session goes.
                        _ = withdrawn(&mut use_ended) => {
                            let _ = tokio::time::timeout(DISCONNECT_FLUSH, &mut session).await;
                        }
                    }
                }
            }
            // Every channel task of this connection ends its work now.
            ended.send_replace(true);
        });
    }
}

/// Live connections per peer key.
type Slots = Arc<std::sync::Mutex<std::collections::HashMap<[u8; 32], usize>>>;

/// One live connection of a peer, given back when it ends.
struct Slot {
    slots: Slots,
    key: [u8; 32],
}

impl Slot {
    fn take(slots: &Slots, key: [u8; 32]) -> Option<Slot> {
        let mut m = slots.lock().unwrap_or_else(|p| p.into_inner());
        let n = m.entry(key).or_default();
        if *n >= CONNECTIONS_PER_KEY {
            return None;
        }
        *n += 1;
        Some(Slot { slots: slots.clone(), key })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut m = self.slots.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(n) = m.get_mut(&self.key) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.key);
            }
        }
    }
}

/// One ssh connection.
struct Connection {
    served: Arc<Served>,
    peer: Option<Peer>,
    user: String,
    /// The client asked for remote forwarding, which is refused: said on the
    /// first session's stderr (the global request has no words of its own).
    remote_forward: Arc<AtomicBool>,
    watcher: Option<tokio::task::JoinHandle<()>>,
    /// Told when the login succeeded (the grace deadline stops).
    authed: Arc<tokio::sync::Notify>,
    /// The account the first admitted use of this connection runs as; every
    /// later decision must give the same one.
    account: Arc<std::sync::OnceLock<String>>,
    /// The login name mapped to the default account has been said.
    mapped_said: Arc<AtomicBool>,
    /// True once this connection's use is withdrawn or its session ended:
    /// every channel task ends its process tree or forward on it.
    ended: Arc<tokio::sync::watch::Sender<bool>>,
}

impl Drop for Connection {
    fn drop(&mut self) {
        if let Some(w) = self.watcher.take() {
            w.abort();
        }
    }
}

/// What a session channel was asked to run.
enum Start {
    Shell,
    Exec(String),
    Sftp,
}

/// What every channel task of one connection needs.
#[derive(Clone)]
struct Who {
    served: Arc<Served>,
    peer: Peer,
    user: String,
    remote_forward: Arc<AtomicBool>,
    account: Arc<std::sync::OnceLock<String>>,
    mapped_said: Arc<AtomicBool>,
    ended: Arc<tokio::sync::watch::Sender<bool>>,
}

impl Who {
    /// [`admit`] off the async threads, with the live lend set. A task that
    /// could not run is a busy store.
    async fn admit(&self) -> Result<Login, Refusal> {
        let me = self.clone();
        let login = crate::sim_rt::run_blocking(move || {
            let ssh = me.served.ssh.clone();
            admit(
                me.served.host.as_ref(),
                &me.served.cache,
                &me.peer,
                &me.user,
                &lend(),
                |d| ssh.user_drop_unavailable(d),
                |u| ssh.account_exists_blocking(u),
            )
        })
        .await
        .unwrap_or_else(|_| Err(Refusal::new(Code::Busy, Some(self.peer.name.clone()))))?;
        // One connection, one account: the first admitted use fixes it, and a
        // later answer naming another account ends the use (the lend set or
        // the account database changed under a live connection).
        let first = self.account.get_or_init(|| login.account.clone());
        if *first != login.account {
            let mut r = Refusal::new(Code::Account, Some(self.peer.name.clone()));
            r.reason = format!("this connection logged in as {first}, which {} no longer gives it", self.served.host.machine_label());
            return Err(r);
        }
        Ok(login)
    }

    /// Said once per connection when the login name is no account here and
    /// the login runs as the default account instead.
    fn mapped_notice(&self, login: &Login) -> Option<String> {
        (login.account != self.user && !self.mapped_said.swap(true, Ordering::Relaxed)).then(|| {
            format!(
                "tunlion: logged in as {} ({} has no account {})",
                login.account,
                self.served.host.machine_label(),
                shown_name(&self.user)
            )
        })
    }

    /// The sentence for `r` (the host reads its stores for the remedy: off
    /// the async threads).
    async fn sentence(&self, r: &Refusal) -> String {
        let (me, owned) = (self.clone(), r.clone());
        crate::sim_rt::run_blocking(move || {
            let ssh = me.served.ssh.clone();
            // Whether an account exists is asked only of a caller the gate
            // let through: a refusal before it must not tell anyone which
            // accounts this machine has.
            let past_gate = matches!(owned.code, Code::Account | Code::UserDropUnavailable);
            let exists = |u: &str| past_gate && ssh.account_exists_blocking(u);
            let (account, named) = crate::shell::admit::ssh_account_asked(&me.served.host.daemon_account(), &me.user, exists, &lend());
            me.served.ssh.refusal_sentence(&owned, &me.peer.key, &me.peer.name, &account, named)
        })
        .await
        .unwrap_or_else(|_| format!("tunlion: refused: {}", r.reason))
    }

    fn log_refused(&self, what: &str, r: &Refusal) {
        self.served.log.say(&format!("ssh: {what} refused: {} as {}: {}", self.peer.name, shown_name(&self.user), r.reason));
    }
}

/// A login name the client chose, as it may be shown in a log or on a
/// terminal: control characters escaped, at most 64 characters. Pure.
fn shown_name(user: &str) -> String {
    let mut out: String = user.chars().take(64).flat_map(char::escape_default).collect();
    if user.chars().count() > 64 {
        out.push_str("...");
    }
    out
}

impl Connection {
    fn new(served: Arc<Served>, peer: Option<Peer>) -> Connection {
        Connection {
            served,
            peer,
            user: String::new(),
            remote_forward: Arc::new(AtomicBool::new(false)),
            watcher: None,
            authed: Arc::new(tokio::sync::Notify::new()),
            account: Arc::new(std::sync::OnceLock::new()),
            mapped_said: Arc::new(AtomicBool::new(false)),
            ended: Arc::new(tokio::sync::watch::channel(false).0),
        }
    }

    fn who(&self) -> Option<Who> {
        Some(Who {
            served: self.served.clone(),
            peer: self.peer.clone()?,
            user: self.user.clone(),
            remote_forward: self.remote_forward.clone(),
            account: self.account.clone(),
            mapped_said: self.mapped_said.clone(),
            ended: self.ended.clone(),
        })
    }

    /// In by the overlay's proof, or not at all: a source address no peer
    /// holds gets no method to try.
    fn auth(&mut self, user: &str) -> Auth {
        if self.peer.is_none() {
            return Auth::Reject { proceed_with_methods: Some(MethodSet::empty()), partial_success: false };
        }
        self.user = user.to_string();
        Auth::Accept
    }
}

impl russh::server::Handler for Connection {
    type Error = russh::Error;

    async fn auth_none(&mut self, user: &str) -> Result<Auth, Self::Error> {
        Ok(self.auth(user))
    }

    async fn auth_publickey_offered(&mut self, user: &str, _offer: russh::server::PublicKeyOffer<'_>) -> Result<Auth, Self::Error> {
        Ok(self.auth(user))
    }

    async fn auth_publickey(&mut self, user: &str, _key: russh::server::VerifiedPublicKey<'_>) -> Result<Auth, Self::Error> {
        Ok(self.auth(user))
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _submethods: &str,
        _response: Option<russh::server::Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        Ok(self.auth(user))
    }

    async fn auth_succeeded(&mut self, session: &mut Session) -> Result<(), Self::Error> {
        self.authed.notify_one();
        if let Some(who) = self.who() {
            self.watcher = Some(tokio::spawn(watch(who, session.handle())));
        }
        Ok(())
    }

    async fn channel_open_session(&mut self, channel: Channel<Msg>, reply: ChannelOpenHandle, _session: &mut Session) -> Result<(), Self::Error> {
        let Some(who) = self.who() else {
            reply.reject(ChannelOpenFailure::AdministrativelyProhibited).await;
            return Ok(());
        };
        // Decided before the channel exists: a refused peer gets the
        // sentence as the open's failure reason, and holds nothing.
        tokio::spawn(async move {
            match who.admit().await {
                Ok(_) => {
                    reply.accept().await;
                    session_channel(channel, who).await;
                }
                Err(r) => {
                    who.log_refused("session", &r);
                    reply.reject(ChannelOpenFailure::Other { code: 1, reason: who.sentence(&r).await }).await;
                }
            }
        });
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(who) = self.who() else {
            reply.reject(ChannelOpenFailure::AdministrativelyProhibited).await;
            return Ok(());
        };
        let target = host_to_connect.to_string();
        tokio::spawn(forward_local(channel, reply, who, target, port_to_connect));
        Ok(())
    }

    async fn channel_open_direct_streamlocal(
        &mut self,
        _channel: Channel<Msg>,
        _socket_path: &str,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.reject(ChannelOpenFailure::AdministrativelyProhibited).await;
        Ok(())
    }

    async fn channel_open_x11(
        &mut self,
        _channel: Channel<Msg>,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.reject(ChannelOpenFailure::AdministrativelyProhibited).await;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)
    }

    async fn x11_request(
        &mut self,
        channel: ChannelId,
        _single_connection: bool,
        _x11_auth_protocol: &str,
        _x11_auth_cookie: &str,
        _x11_screen_number: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_failure(channel)
    }

    async fn env_request(&mut self, channel: ChannelId, _name: &str, _value: &str, session: &mut Session) -> Result<(), Self::Error> {
        // The account's own environment, as sshd builds it; nothing the
        // client sends is passed on.
        session.channel_failure(channel)
    }

    async fn shell_request(&mut self, channel: ChannelId, session: &mut Session) -> Result<(), Self::Error> {
        session.channel_success(channel)
    }

    async fn exec_request(&mut self, channel: ChannelId, _data: &[u8], session: &mut Session) -> Result<(), Self::Error> {
        session.channel_success(channel)
    }

    async fn subsystem_request(&mut self, channel: ChannelId, name: &str, session: &mut Session) -> Result<(), Self::Error> {
        if name == "sftp" {
            session.channel_success(channel)
        } else {
            session.channel_failure(channel)
        }
    }

    async fn agent_request(&mut self, _channel: ChannelId, _session: &mut Session) -> Result<bool, Self::Error> {
        // Off: the client's agent never reaches this device.
        Ok(false)
    }

    async fn tcpip_forward(&mut self, _address: &str, _port: &mut u32, _session: &mut Session) -> Result<bool, Self::Error> {
        self.remote_forward.store(true, Ordering::Relaxed);
        Ok(false)
    }
}

/// Why `ssh -R` is refused, said on the first session's stderr.
pub const REMOTE_FORWARD_REFUSED: &str =
    "tunlion: remote forwarding (ssh -R) is not offered; to share a port of the machine you type on, run `tunlion expose <port>` there";

/// Ask the decision again while the connection lives: on the revocation
/// ticker and at once when lockdown begins. A refusal ends the connection
/// with its sentence (OpenSSH prints a disconnect's words); a busy store is no
/// answer.
async fn watch(who: Who, handle: russh::server::Handle) {
    let mut tick = tokio::time::interval(who.served.host.revoke_recheck_interval());
    tick.tick().await;
    let mut served = crate::access_gate::ServedSession::begin();
    loop {
        served.tick_or_lockdown(&mut tick).await;
        match who.admit().await {
            Err(r) if r.code != Code::Busy => {
                who.log_refused("session", &r);
                let _ = handle.disconnect(Disconnect::ByApplication, who.sentence(&r).await, String::new()).await;
                who.ended.send_replace(true);
                return;
            }
            _ => {}
        }
    }
}

/// Resolves once the connection's use is withdrawn or its session ended.
async fn withdrawn(ended: &mut tokio::sync::watch::Receiver<bool>) {
    let _ = ended.wait_for(|e| *e).await;
}

/// A channel's end, with a sentence on stderr: written, the exit status, EOF
/// and close, in the order OpenSSH reads them.
async fn refuse(tx: &ChannelWriteHalf<Msg>, sentence: &str, status: u32, raw: bool) {
    let nl = if raw { "\r\n" } else { "\n" };
    let _ = tx.extended_data_bytes(1, format!("{sentence}{nl}").into_bytes()).await;
    finish(tx, status).await;
}

async fn finish(tx: &ChannelWriteHalf<Msg>, status: u32) {
    let _ = tx.exit_status(status).await;
    let _ = tx.eof().await;
    let _ = tx.close().await;
}

/// One session channel: collect the terminal request, wait for what to run,
/// ask the decision, run it.
async fn session_channel(channel: Channel<Msg>, who: Who) {
    let (mut rx, tx) = channel.split();
    let mut pty: Option<(String, u16, u16)> = None;
    let mut early: Vec<u8> = Vec::new();
    let mut early_eof = false;
    let mut ended = who.ended.subscribe();
    let start = loop {
        let msg = tokio::select! {
            m = rx.wait() => m,
            _ = withdrawn(&mut ended) => return,
        };
        match msg {
            Some(ChannelMsg::RequestPty { term, col_width, row_height, .. }) => {
                pty = Some((term, clamp_size(col_width), clamp_size(row_height)));
            }
            Some(ChannelMsg::WindowChange { col_width, row_height, .. }) => {
                if let Some(p) = pty.as_mut() {
                    p.1 = clamp_size(col_width);
                    p.2 = clamp_size(row_height);
                }
            }
            Some(ChannelMsg::RequestShell { .. }) => break Start::Shell,
            Some(ChannelMsg::Exec { command, .. }) => break Start::Exec(String::from_utf8_lossy(&command).into_owned()),
            Some(ChannelMsg::RequestSubsystem { name, .. }) if name == "sftp" => break Start::Sftp,
            // Input sent before the command started waits for it (bounded).
            Some(ChannelMsg::Data { data }) if early.len() + data.len() <= EARLY_INPUT => early.extend_from_slice(&data),
            // More than that before any command: the client is not waiting
            // for one; end the channel.
            Some(ChannelMsg::Data { .. }) => {
                let _ = tx.close().await;
                return;
            }
            Some(ChannelMsg::Eof) => early_eof = true,
            Some(ChannelMsg::Close) | None => return,
            Some(_) => {}
        }
    };
    let raw = pty.is_some() && !matches!(start, Start::Sftp);
    if who.remote_forward.swap(false, Ordering::Relaxed) {
        let nl = if raw { "\r\n" } else { "\n" };
        let _ = tx.extended_data_bytes(1, format!("{REMOTE_FORWARD_REFUSED}{nl}").into_bytes()).await;
    }
    let login = match who.admit().await {
        Ok(l) => l,
        Err(r) => {
            who.log_refused("login", &r);
            refuse(&tx, &who.sentence(&r).await, 1, raw).await;
            return;
        }
    };
    who.served.log.say(&format!("ssh: {} logged in as {}", who.peer.name, login.account));
    if let Some(notice) = who.mapped_notice(&login) {
        let nl = if raw { "\r\n" } else { "\n" };
        let _ = tx.extended_data_bytes(1, format!("{notice}{nl}").into_bytes()).await;
    }
    match (start, pty) {
        (Start::Sftp, _) => match crate::sim_rt::run_blocking({
            let ssh = who.served.ssh.clone();
            move || ssh.sftp_server_blocking()
        })
        .await
        .unwrap_or_default()
        {
            Some(p) => run_exec(rx, tx, &who, &login, vec![p.to_string_lossy().into_owned()], early, early_eof).await,
            None => {
                let s = format!("tunlion: {} has no sftp-server, so sftp and scp cannot run there; `scp -O` copies through the shell instead", who.served.host.machine_label());
                refuse(&tx, &s, 127, false).await;
            }
        },
        (start, Some((term, cols, rows))) => {
            let cmd = match start {
                Start::Exec(c) => c,
                _ => String::new(),
            };
            run_terminal(rx, tx, &who, &login, &cmd, (term, cols, rows), early).await
        }
        (Start::Shell, None) => {
            let (w, drop) = (who.clone(), login.drop_to());
            let shell = crate::sim_rt::run_blocking(move || account_shell_blocking(&w, &drop)).await.unwrap_or_else(|_| vec!["/bin/sh".to_string()]);
            let argv = ShellHost::new(&shell).interactive_args();
            run_exec(rx, tx, &who, &login, argv, early, early_eof).await
        }
        (Start::Exec(cmd), None) => {
            let (w, drop) = (who.clone(), login.drop_to());
            let shell = crate::sim_rt::run_blocking(move || account_shell_blocking(&w, &drop)).await.unwrap_or_else(|_| vec!["/bin/sh".to_string()]);
            let argv = ShellHost::new(&shell).exec_cmd_args(&cmd);
            run_exec(rx, tx, &who, &login, argv, early, early_eof).await
        }
    }
}

/// A terminal size from the wire: a u32 the client chose, capped.
fn clamp_size(n: u32) -> u16 {
    u16::try_from(n).unwrap_or(u16::MAX)
}

/// The shell a command runs under for the user drop `drop`, as sshd picks
/// it: the account's login shell, else the shell a terminal here runs. Reads
/// the password database and settings.
fn account_shell_blocking(who: &Who, drop: &Option<String>) -> Vec<String> {
    let process = who.served.ssh.exec_process();
    match process.user_context(drop.as_deref()).ok().and_then(|u| u.shell).filter(|s| !s.is_empty()) {
        Some(shell) => vec![shell],
        None => {
            // The terminal's argv without its user-drop prefix: the exec path
            // applies the drop itself.
            let argv = who.served.ssh.shell_argv(&None);
            if argv.is_empty() {
                vec!["/bin/sh".to_string()]
            } else {
                argv
            }
        }
    }
}

/// A channel signal, as the tree signal the exec path delivers.
fn tree_signal(s: &Sig) -> Option<TreeSignal> {
    match s {
        Sig::INT => Some(TreeSignal::Interrupt),
        Sig::TERM => Some(TreeSignal::Terminate),
        Sig::HUP => Some(TreeSignal::Hangup),
        Sig::KILL => Some(TreeSignal::Kill),
        _ => None,
    }
}

/// A command on pipes: spawned by the native exec path, stdout and stderr to
/// the channel, stdin from it, signals to its process group, its exit code.
async fn run_exec(
    mut rx: russh::ChannelReadHalf,
    tx: ChannelWriteHalf<Msg>,
    who: &Who,
    login: &Login,
    argv: Vec<String>,
    early: Vec<u8>,
    early_eof: bool,
) {
    let (ssh, drop, log) = (who.served.ssh.clone(), login.drop_to(), who.served.log.clone());
    let spawned = crate::sim_rt::run_blocking(move || spawn_command_blocking(ssh.as_ref(), &argv, drop.as_deref(), log.as_ref()))
        .await
        .unwrap_or_else(|e| Err(e.to_string()));
    let mut child: Box<dyn ExecChild> = match spawned {
        Ok(c) => c,
        Err(why) => {
            let s = format!("tunlion: {} could not start it: {why}", who.served.host.machine_label());
            refuse(&tx, &s, 127, false).await;
            return;
        }
    };
    let mut stdin = child.take_stdin();
    if let Some(w) = stdin.as_mut() {
        if !early.is_empty() && w.write_all(&early).await.is_err() {
            stdin = None;
        }
    }
    if early_eof {
        if let Some(mut w) = stdin.take() {
            let _ = w.shutdown().await;
        }
    }
    let out = pump(child.take_stdout(), tx.make_writer());
    let err = pump(child.take_stderr(), tx.make_writer_ext(Some(1)));
    let mut ended = who.ended.subscribe();
    let status = loop {
        tokio::select! {
            exit = child.wait() => break exit.ok().and_then(|e| e.wire_code()),
            // Withdrawn: the whole tree ends now, whatever the client does.
            _ = withdrawn(&mut ended) => {
                out.abort();
                err.abort();
                crate::shell::exec_server::stop_session_tree(child.as_mut(), TreeSignal::Kill, false, "its ssh use was withdrawn", who.served.log.as_ref()).await;
                return;
            }
            msg = rx.wait() => match msg {
                Some(ChannelMsg::Data { data }) => {
                    if let Some(w) = stdin.as_mut() {
                        if w.write_all(&data).await.is_err() {
                            stdin = None;
                        }
                    }
                }
                Some(ChannelMsg::Eof) => {
                    if let Some(mut w) = stdin.take() {
                        let _ = w.shutdown().await;
                    }
                }
                Some(ChannelMsg::Signal { signal }) => {
                    if let Some(sig) = tree_signal(&signal) {
                        child.signal_group(sig);
                    }
                }
                Some(ChannelMsg::Close) | None => {
                    // The client is gone: the whole tree, by the exec path's ladder.
                    out.abort();
                    err.abort();
                    crate::shell::exec_server::stop_session_tree(child.as_mut(), TreeSignal::Hangup, false, "the ssh client closed", who.served.log.as_ref()).await;
                    return;
                }
                Some(_) => {}
            },
        }
    };
    // Everything the command wrote, then its status (unless withdrawn).
    tokio::select! {
        _ = async { let _ = out.await; let _ = err.await; } => {}
        _ = withdrawn(&mut ended) => return,
    }
    finish(&tx, status.map(|c| c as u32).unwrap_or(255)).await;
}

/// The one spawn of a command on pipes the server makes (exec requests, a
/// shell with no terminal, the sftp subsystem): the native exec path, so the
/// child carries this daemon's served-session marker and its group is a
/// recorded root that lockdown ends (`served_procs`). Blocking.
pub fn spawn_command_blocking(ssh: &dyn SshHost, argv: &[String], drop: Option<&str>, log: &dyn LogSink) -> Result<Box<dyn ExecChild>, String> {
    let process = ssh.exec_process();
    crate::shell::exec_server::prepare_exec(process.as_ref(), argv, &[], None, false, drop, log).map_err(|r| r.err)
}

/// The one terminal the server opens (a login shell, or `cmd` when there is
/// one): the host's PTY spawn, the one `tunlion shell` uses, so the shell
/// carries the served-session marker and is a recorded root. Reads the
/// settings (the shell policy): blocking.
pub fn open_terminal_blocking(ssh: &dyn SshHost, drop: &Option<String>, cmd: &str, (term, cols, rows): (&str, u16, u16)) -> Result<Terminal, String> {
    let shell = ShellHost::new(&ssh.shell_argv(drop));
    let argv = if cmd.is_empty() { shell.interactive_args() } else { shell.exec_cmd_args(cmd) };
    ssh.open_terminal(&argv, cols, rows, term)
}

/// Copy one of a command's outputs to the channel until it ends.
fn pump(from: Option<Box<dyn tokio::io::AsyncRead + Unpin + Send>>, mut to: impl AsyncWrite + Unpin + Send + 'static) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if let Some(mut from) = from {
            let _ = tokio::io::copy(&mut from, &mut to).await;
            let _ = to.flush().await;
        }
    })
}

/// A login shell or a command on a pseudoterminal, spawned by the host the
/// way `tunlion shell` spawns one: its output to the channel, input and
/// window changes from it, its exit code.
async fn run_terminal(
    mut rx: russh::ChannelReadHalf,
    tx: ChannelWriteHalf<Msg>,
    who: &Who,
    login: &Login,
    cmd: &str,
    (term, cols, rows): (String, u16, u16),
    early: Vec<u8>,
) {
    let ssh = who.served.ssh.clone();
    let (drop, cmd) = (login.drop_to(), cmd.to_string());
    let opened = crate::sim_rt::run_blocking(move || open_terminal_blocking(ssh.as_ref(), &drop, &cmd, (&term, cols, rows)))
        .await
        .unwrap_or_else(|e| Err(e.to_string()));
    let Terminal { mut output, mut input, mut control } = match opened {
        Ok(t) => t,
        Err(why) => {
            let s = format!("tunlion: {} could not start a terminal: {why}", who.served.host.machine_label());
            refuse(&tx, &s, 127, true).await;
            return;
        }
    };
    // The terminal's file handles are blocking: one thread reads, one writes.
    let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
    std::thread::spawn(move || {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match output.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if out_tx.blocking_send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    let (in_tx, in_rx) = std::sync::mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        while let Ok(b) = in_rx.recv() {
            if input.write_all(&b).and_then(|_| input.flush()).is_err() {
                break;
            }
        }
    });
    if !early.is_empty() {
        let _ = in_tx.send(early);
    }
    let mut ended = who.ended.subscribe();
    loop {
        tokio::select! {
            _ = withdrawn(&mut ended) => break,
            chunk = out_rx.recv() => match chunk {
                Some(b) => {
                    // A client that stopped reading must not hold this loop.
                    let sent = tokio::select! {
                        r = tx.data_bytes(b) => r.is_ok(),
                        _ = withdrawn(&mut ended) => false,
                    };
                    if !sent {
                        break;
                    }
                }
                // The program ended (its terminal closed).
                None => {
                    let code = crate::sim_rt::run_blocking(move || control.wait()).await.ok().flatten();
                    finish(&tx, code.unwrap_or(255)).await;
                    return;
                }
            },
            msg = rx.wait() => match msg {
                Some(ChannelMsg::Data { data }) => {
                    let _ = in_tx.send(data.to_vec());
                }
                Some(ChannelMsg::WindowChange { col_width, row_height, .. }) => {
                    control.resize(clamp_size(col_width), clamp_size(row_height));
                }
                Some(ChannelMsg::Close) | None => break,
                Some(_) => {}
            },
        }
    }
    // The client is gone before the program: end it.
    let _ = crate::sim_rt::run_blocking(move || control.end()).await;
}

/// Local forwarding (`ssh -L`, VS Code's tunnel): to this device's loopback
/// only, the reach a shell here already has (the engine's loopback rule rests
/// on shell the same way), for a login the decision admits.
async fn forward_local(channel: Channel<Msg>, reply: ChannelOpenHandle, who: Who, target: String, port: u32) {
    let refuse_open = |reason: String| ChannelOpenFailure::Other { code: 1, reason };
    let Some(addrs) = loopback_targets(&target, port) else {
        let here = who.served.host.machine_label();
        reply
            .reject(refuse_open(format!("tunlion: forwarding reaches only {here}'s own loopback (localhost, 127.0.0.1, ::1), not {target}")))
            .await;
        return;
    };
    let login = match who.admit().await {
        Ok(l) => l,
        Err(r) => {
            who.log_refused("forward", &r);
            reply.reject(refuse_open(who.sentence(&r).await)).await;
            return;
        }
    };
    // As the login account: a local service sees the account connect, not
    // the daemon.
    let (ssh, drop) = (who.served.ssh.clone(), login.drop_to());
    let connected = crate::sim_rt::run_blocking(move || {
        addrs.into_iter().find_map(|a| ssh.connect_loopback_blocking(a, &drop).ok())
    })
    .await
    .ok()
    .flatten()
    .and_then(|s| s.set_nonblocking(true).ok().map(|_| s))
    .and_then(|s| tokio::net::TcpStream::from_std(s).ok());
    let Some(mut tcp) = connected else {
        reply.reject(ChannelOpenFailure::ConnectFailed).await;
        return;
    };
    reply.accept().await;
    let mut ch = channel.into_stream();
    let mut ended = who.ended.subscribe();
    tokio::select! {
        _ = tokio::io::copy_bidirectional(&mut ch, &mut tcp) => {}
        _ = withdrawn(&mut ended) => {}
    }
}

/// The loopback addresses a forward to `host:port` may dial, or `None` when
/// the target is not this device's loopback. Pure.
pub fn loopback_targets(host: &str, port: u32) -> Option<Vec<std::net::SocketAddr>> {
    let port = u16::try_from(port).ok().filter(|p| *p != 0)?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let ips: Vec<IpAddr> = if host.eq_ignore_ascii_case("localhost") {
        vec![IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)]
    } else {
        let ip: IpAddr = host.parse().ok()?;
        if !ip.is_loopback() {
            return None;
        }
        vec![ip]
    };
    Some(ips.into_iter().map(|ip| std::net::SocketAddr::new(ip, port)).collect())
}


#[cfg(test)]
mod tests {
    use super::*;


    /// THE ssh decision has one home: `admit` asks the shell gate for the key
    /// and the account for the login name, and nothing else in the crate asks
    /// either for an ssh login. The auth callbacks decide nothing (the overlay
    /// proved the device; every use asks `admit`), and every way in to a
    /// process or a socket asks `admit` first.
    #[test]
    fn one_function_decides_an_ssh_login() {
        use tunlion_source_scan::{production, workspace_sources};
        let body = |text: &str, f: &str| -> String {
            let start = text.find(f).unwrap_or_else(|| panic!("{f} is gone"));
            let rest = &text[start..];
            let end = rest[1..].find("\nfn ").or_else(|| rest[1..].find("\nasync fn ")).or_else(|| rest[1..].find("\npub fn ")).map_or(rest.len(), |e| e + 1);
            rest[..end].to_string()
        };
        let mine = production(tunlion_source_scan::source_static!("ssh_server.rs"));
        // Only `admit` asks the gate or resolves an ssh account.
        for call in ["shell_gate_for_key(", "ssh_login_for(", "login_account::resolve("] {
            let hits = mine.matches(call).count();
            assert_eq!(hits, if call == "login_account::resolve(" { 0 } else { 1 }, "{call} outside admit");
            if hits == 1 {
                assert!(body(&mine, "pub fn admit(").contains(call), "{call} outside admit");
            }
        }
        for (rel, text) in workspace_sources(&["crates", "cli/src"]) {
            if rel.contains("/tests/") || rel.ends_with("ssh_server.rs") || rel.ends_with("_tests.rs") {
                continue;
            }
            let code = production(&text);
            let calls = code.matches("ssh_login_for(").count() - code.matches("fn ssh_login_for(").count();
            assert_eq!(calls, 0, "{rel} decides an ssh login");
            if !rel.ends_with("shell_gate.rs") {
                assert!(!code.contains("shell_gate_for_key("), "{rel} asks the key gate");
            }
        }
        // The auth callbacks only take the overlay's word.
        let auth = &mine[mine.find("    fn auth(&mut self, user: &str)").expect("auth")..];
        let auth = &auth[..auth.find("\n    }\n").expect("its end")];
        assert!(!auth.contains("admit") && !auth.contains("gate"), "auth decides nothing: {auth}");
        // Every way in asks first.
        let session = body(&mine, "async fn session_channel(");
        let asked = session.find("who.admit().await").expect("a session asks");
        for run in ["run_exec(", "run_terminal("] {
            assert!(session.find(run).is_some_and(|at| at > asked), "{run} before the decision");
        }
        let forward = body(&mine, "async fn forward_local(");
        let asked = forward.find("who.admit().await").expect("a forward asks");
        assert!(forward.find("connect_loopback_blocking").is_some_and(|at| at > asked), "a connect before the decision");
        // A session channel is decided before it is accepted.
        let open = body(&mine, "    async fn channel_open_session(");
        let open = &open[..open.find("\n    }\n").unwrap_or(open.len())];
        let asked = open.find("who.admit().await").expect("an open asks");
        assert!(open.find("reply.accept()").is_some_and(|at| at > asked), "accepted before the decision");
        assert!(body(&mine, "async fn watch(").contains("who.admit().await"), "a live connection is asked again");
    }

    #[test]
    fn a_forward_reaches_only_this_devices_loopback() {
        assert!(loopback_targets("localhost", 8080).is_some_and(|v| v.len() == 2));
        assert_eq!(loopback_targets("127.0.0.1", 22).unwrap(), vec!["127.0.0.1:22".parse::<std::net::SocketAddr>().unwrap()]);
        assert_eq!(loopback_targets("127.0.0.53", 53).unwrap(), vec!["127.0.0.53:53".parse::<std::net::SocketAddr>().unwrap()]);
        assert_eq!(loopback_targets("::1", 443).unwrap(), vec!["[::1]:443".parse::<std::net::SocketAddr>().unwrap()]);
        assert_eq!(loopback_targets("[::1]", 443).unwrap(), vec!["[::1]:443".parse::<std::net::SocketAddr>().unwrap()]);
        for bad in ["10.0.0.1", "192.168.1.9", "example.com", "0.0.0.0", "::", "fdf1::1", "localhost.evil", ""] {
            assert!(loopback_targets(bad, 80).is_none(), "{bad}");
        }
        assert!(loopback_targets("127.0.0.1", 0).is_none());
        assert!(loopback_targets("127.0.0.1", 70000).is_none());
    }

    #[test]
    fn the_host_key_is_the_devices_own_key_and_nothing_else() {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let rng = ring::rand::SystemRandom::new();
        let doc = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap();
        let public: [u8; 32] = pair.public_key().as_ref().try_into().unwrap();
        let key = host_key(doc.as_ref(), &public).unwrap();
        assert_eq!(key.public_key().key_data().ed25519().unwrap().0, public, "the ssh host key is the device key");
        // What the client pins is what the server presents.
        assert_eq!(host_key_line(&public), key.public_key().to_openssh().unwrap());
        assert!(host_key_line(&public).starts_with("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5"));
        // Another device's key is refused.
        let other = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        assert!(host_key(other.as_ref(), &public).is_err());
        // Garbage, truncation and trailing bytes are refused.
        assert!(host_key(b"not a key", &public).is_err());
        assert!(host_key(&doc.as_ref()[..40], &public).is_err());
        let mut long = doc.as_ref().to_vec();
        long.push(0);
        assert!(host_key(&long, &public).is_err());
    }

    #[test]
    fn the_server_is_known_by_its_identification_line_only() {
        assert!(is_builtin_ident("SSH-2.0-tunlion\r"));
        assert!(is_builtin_ident(IDENT));
        for other in ["SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13", "SSH-2.0-tunlion-fake", "", "SSH-2.0-tunlio"] {
            assert!(!is_builtin_ident(other), "{other:?}");
        }
    }

    #[test]
    fn a_login_name_is_shown_escaped_and_short() {
        assert_eq!(shown_name("alice"), "alice");
        assert_eq!(shown_name("a\nb\x1b[2Jc"), "a\\nb\\u{1b}[2Jc");
        assert!(shown_name(&"x".repeat(200)).ends_with("..."));
    }

    #[test]
    fn a_v4_peer_is_named_by_its_v4_address() {
        let v4: IpAddr = "198.18.3.4".parse().unwrap();
        let mapped = IpAddr::V6(std::net::Ipv4Addr::new(198, 18, 3, 4).to_ipv6_mapped());
        assert_eq!(unmapped(mapped), v4);
        let v6: IpAddr = "fdf1:1af7:c30d::7".parse().unwrap();
        assert_eq!(unmapped(v6), v6);
    }

    #[test]
    fn signals_map_to_the_exec_paths_tree_signals() {
        assert_eq!(tree_signal(&Sig::INT), Some(TreeSignal::Interrupt));
        assert_eq!(tree_signal(&Sig::TERM), Some(TreeSignal::Terminate));
        assert_eq!(tree_signal(&Sig::HUP), Some(TreeSignal::Hangup));
        assert_eq!(tree_signal(&Sig::KILL), Some(TreeSignal::Kill));
        assert_eq!(tree_signal(&Sig::USR1), None);
    }
}

#[cfg(all(test, unix))]
mod e2e {
    // End to end: a real OpenSSH client (`ssh`, `scp`, `sftp`, `rsync`) against
    // the built-in server, over two userspace overlays joined by an in-process
    // link. B serves ssh on its captured overlay port 22, deciding with its real
    // access store on disk; A's overlay carries the client's TCP, bridged from a
    // loopback port the client dials. Commands run through the real exec path
    // (`prepare_exec`) and terminals on a real pseudoterminal.
    //
    // The client pins B's host key from B's device key (what `tunlion ssh`
    // writes) with `StrictHostKeyChecking=yes` and `BatchMode=yes`: no prompt,
    // no password, no key.

    use super::*;
    use crate::access_gate::test_store::TestMesh;
    use crate::host::NoHost;
    use crate::l3::{HostAccess, L3Options, L3};
    use crate::mesh::L3Mode;
    use crate::shell::exec::{ExecExit, ExecSpawnSpec, ExecUserContext};
    use filament_overlay::Identity;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::path::Path;
    use std::process::Stdio;
    use std::time::Duration;
    use tokio::io::{AsyncRead, AsyncReadExt};

    /// A harness bound, not a behaviour: a test that hangs fails here instead.
    const BOUND: Duration = Duration::from_secs(60);

    struct Host {
        dir: PathBuf,
        me: [u8; 32],
        pkcs8: Vec<u8>,
    }

    impl HostServices for Host {
        fn settings_get_str(&self, key: &str) -> Option<String> {
            NoHost.settings_get_str(key)
        }
        fn pairings(&self) -> Vec<crate::recv::store::Pairing> {
            NoHost.pairings()
        }
        fn is_self_uid(&self, a: &str, b: Option<&str>) -> bool {
            NoHost.is_self_uid(a, b)
        }
        fn rejoin_unwarned(&self) -> Duration {
            NoHost.rejoin_unwarned()
        }
        fn relay_banner(&self) -> String {
            NoHost.relay_banner()
        }
        fn relay_forbidden(&self) -> bool {
            NoHost.relay_forbidden()
        }
        fn channel_of(&self, secret: &str) -> String {
            NoHost.channel_of(secret)
        }
        fn fleet_rv_present(&self) -> bool {
            false
        }
        fn config_dir(&self) -> PathBuf {
            self.dir.clone()
        }
        fn device_pubkey_bytes(&self) -> Option<[u8; 32]> {
            Some(self.me)
        }
        fn now_secs(&self) -> u64 {
            crate::access_store::now_utc_secs()
        }
        fn daemon_account(&self) -> (String, bool) {
            (me_account(), false)
        }
        fn machine_label(&self) -> String {
            "bee".to_string()
        }
        fn overlay_identity(&self) -> Result<Identity, String> {
            Identity::from_pkcs8(&self.pkcs8).map_err(|e| e.to_string())
        }
        fn revoke_recheck_interval(&self) -> Duration {
            Duration::from_millis(300)
        }
    }

    fn me_account() -> String {
        std::env::var("USER").ok().filter(|u| !u.is_empty()).unwrap_or_else(|| {
            let out = std::process::Command::new("id").arg("-un").output().unwrap();
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        })
    }

    /// The exec primitive: a direct spawn on piped stdio in its own group.
    struct Exec;

    struct Child {
        child: tokio::process::Child,
        pgid: i32,
    }

    #[async_trait::async_trait]
    impl ExecChild for Child {
        fn take_stdin(&mut self) -> Option<Box<dyn tokio::io::AsyncWrite + Unpin + Send>> {
            self.child.stdin.take().map(|s| Box::new(s) as _)
        }
        fn take_stdout(&mut self) -> Option<Box<dyn AsyncRead + Unpin + Send>> {
            self.child.stdout.take().map(|s| Box::new(s) as _)
        }
        fn take_stderr(&mut self) -> Option<Box<dyn AsyncRead + Unpin + Send>> {
            self.child.stderr.take().map(|s| Box::new(s) as _)
        }
        async fn wait(&mut self) -> std::io::Result<ExecExit> {
            self.child.wait().await.map(ExecExit::from_std)
        }
        fn try_wait(&mut self) -> std::io::Result<Option<ExecExit>> {
            Ok(self.child.try_wait()?.map(ExecExit::from_std))
        }
        fn start_kill(&mut self) {
            let _ = self.child.start_kill();
        }
        fn signal_group(&self, sig: TreeSignal) -> bool {
            let n = match sig {
                TreeSignal::Hangup => libc::SIGHUP,
                TreeSignal::Interrupt => libc::SIGINT,
                TreeSignal::Terminate => libc::SIGTERM,
                TreeSignal::Kill => libc::SIGKILL,
            };
            unsafe { libc::kill(-self.pgid, n) == 0 }
        }
        fn group_alive(&self) -> bool {
            unsafe { libc::kill(-self.pgid, 0) == 0 }
        }
    }

    impl ExecProcess for Exec {
        fn resolve_program(&self, program: &str) -> Option<PathBuf> {
            if program.contains('/') {
                return Some(PathBuf::from(program));
            }
            std::env::var("PATH").ok()?.split(':').map(|d| Path::new(d).join(program)).find(|p| p.is_file())
        }
        fn daemon_environment(&self) -> Vec<(String, String)> {
            std::env::vars().collect()
        }
        fn user_context(&self, user: Option<&str>) -> Result<ExecUserContext, String> {
            if user.is_some() {
                return Err("no account switch in this test".into());
            }
            Ok(ExecUserContext {
                name: me_account(),
                home: std::env::temp_dir(),
                shell: Some("/bin/sh".into()),
                uid: None,
            })
        }
        fn user_drop_argv(&self, _program: &Path, _args: &[String], _user: &str) -> Result<Vec<String>, String> {
            Err("no account switch in this test".into())
        }
        fn spawn(&self, spec: ExecSpawnSpec) -> Result<Box<dyn ExecChild>, String> {
            let mut cmd = tokio::process::Command::new(&spec.program);
            cmd.args(&spec.args)
                .current_dir(&spec.cwd)
                .env_clear()
                .envs(spec.env)
                // The client's PATH for tools the test runs remotely (rsync).
                .env("PATH", std::env::var("PATH").unwrap_or_default())
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .process_group(0)
                .kill_on_drop(true);
            let child = cmd.spawn().map_err(|e| e.to_string())?;
            let pgid = child.id().unwrap_or(0) as i32;
            Ok(Box::new(Child { child, pgid }))
        }
    }

    /// A real pseudoterminal pair, the master side first.
    fn openpty(cols: u16, rows: u16) -> (OwnedFd, OwnedFd) {
        let (mut m, mut s) = (0, 0);
        let mut ws = libc::winsize { ws_row: rows, ws_col: cols, ws_xpixel: 0, ws_ypixel: 0 };
        // `&mut` and `null_mut` fit both signatures (Linux takes `*const`, macOS `*mut`).
        let rc = unsafe { libc::openpty(&mut m, &mut s, std::ptr::null_mut(), std::ptr::null_mut(), &mut ws) };
        assert_eq!(rc, 0, "openpty");
        unsafe { (OwnedFd::from_raw_fd(m), OwnedFd::from_raw_fd(s)) }
    }

    fn set_size(master: &OwnedFd, cols: u16, rows: u16) {
        let ws = libc::winsize { ws_row: rows, ws_col: cols, ws_xpixel: 0, ws_ypixel: 0 };
        unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ, &ws) };
    }

    /// Spawn `cmd` as a session leader whose controlling terminal is `slave`.
    fn spawn_on_tty(cmd: &mut std::process::Command, slave: &OwnedFd) -> std::process::Child {
        use std::os::unix::process::CommandExt;
        cmd.stdin(Stdio::from(slave.try_clone().unwrap()))
            .stdout(Stdio::from(slave.try_clone().unwrap()))
            .stderr(Stdio::from(slave.try_clone().unwrap()));
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        cmd.spawn().unwrap()
    }

    struct Tty {
        master: Arc<OwnedFd>,
        child: std::sync::Mutex<std::process::Child>,
    }

    impl TerminalControl for Arc<Tty> {
        fn resize(&mut self, cols: u16, rows: u16) {
            set_size(&self.master, cols, rows);
        }
        fn wait(&mut self) -> Option<u32> {
            self.child.lock().unwrap().wait().ok()?.code().map(|c| c as u32)
        }
        fn end(&mut self) {
            let mut c = self.child.lock().unwrap();
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    struct Ssh {
        refused: std::sync::Mutex<Vec<String>>,
        pkcs8: Vec<u8>,
    }

    impl SshHost for Ssh {
        fn exec_process(&self) -> Arc<dyn ExecProcess> {
            Arc::new(Exec)
        }
        fn shell_argv(&self, _drop_to: &Option<String>) -> Vec<String> {
            vec!["/bin/sh".into()]
        }
        fn user_drop_unavailable(&self, drop_to: &Option<String>) -> bool {
            drop_to.is_some()
        }
        fn open_terminal(&self, argv: &[String], cols: u16, rows: u16, _term: &str) -> Result<Terminal, String> {
            let (cols, rows) = crate::shell::served_size(cols, rows);
            let (master, slave) = openpty(cols, rows);
            let child = spawn_on_tty(std::process::Command::new(&argv[0]).args(&argv[1..]), &slave);
            drop(slave);
            let output = std::fs::File::from(master.try_clone().unwrap());
            let input = std::fs::File::from(master.try_clone().unwrap());
            let tty = Arc::new(Tty { master: Arc::new(master), child: std::sync::Mutex::new(child) });
            Ok(Terminal { output: Box::new(output), input: Box::new(input), control: Box::new(tty) })
        }
        fn sftp_server_blocking(&self) -> Option<PathBuf> {
            ["/usr/lib/openssh/sftp-server", "/usr/libexec/openssh/sftp-server", "/usr/libexec/sftp-server"]
                .iter()
                .map(PathBuf::from)
                .find(|p| p.is_file())
        }
        fn refusal_sentence(&self, refusal: &Refusal, _peer: &[u8; 32], who: &str, account: &str, named: bool) -> String {
            let s = format!("refused {who} as {account} (named {named}): {}", refusal.reason);
            self.refused.lock().unwrap().push(s.clone());
            s
        }
        fn device_key_pkcs8(&self) -> Result<Vec<u8>, String> {
            Ok(self.pkcs8.clone())
        }
        fn account_exists_blocking(&self, name: &str) -> bool {
            // This machine's accounts: the test's own and root.
            name == me_account() || name == "root"
        }
        fn connect_loopback_blocking(&self, addr: std::net::SocketAddr, _drop_to: &Option<String>) -> std::io::Result<std::net::TcpStream> {
            std::net::TcpStream::connect(addr)
        }
    }

    /// The log lines, to learn when the server listens.
    struct Lines(tokio::sync::mpsc::UnboundedSender<String>);

    impl LogSink for Lines {
        fn debug(&self, _line: &str) {}
        fn trace(&self, _line: &str) {}
        fn say(&self, line: &str) {
            let _ = self.0.send(line.to_string());
        }
        fn critical(&self, line: &str) {
            let _ = self.0.send(line.to_string());
        }
        fn paint(&self, _tone: crate::host::Tone, s: &str) -> String {
            s.to_string()
        }
        fn glyph_ok(&self) -> &'static str {
            ""
        }
        fn glyph_warn(&self) -> &'static str {
            ""
        }
        fn enabled(&self, _level: crate::host::Level) -> bool {
            true
        }
    }

    struct Rig {
        grant: Option<tunlion_objects::Hash>,
        port: u16,
        dir: PathBuf,
        mesh: TestMesh,
        a_key: [u8; 32],
        ssh: Arc<Ssh>,
        _a: Arc<L3>,
        _b: Arc<L3>,
        _tasks: Vec<tokio::task::JoinHandle<()>>,
    }

    impl Drop for Rig {
        fn drop(&mut self) {
            for t in &self._tasks {
                t.abort();
            }
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn keypair() -> (Vec<u8>, Identity) {
        let doc = ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
        let id = Identity::from_pkcs8(doc.as_ref()).unwrap();
        (doc.as_ref().to_vec(), id)
    }

    /// A and B on two userspace overlays, B serving ssh; `grant`: B's owner
    /// granted A a shell.
    async fn rig(grant: bool) -> Rig {
        let (_, a_id) = keypair();
        let (b_pkcs8, b_id) = keypair();
        let (a_key, b_key) = (a_id.pubkey(), b_id.pubkey());
        let (a_addr, b_addr) = (a_id.addr(), b_id.addr());
        let mesh = TestMesh::new(b_key, &[a_key]);
        let grant = grant.then(|| mesh.grant(a_key, tunlion_objects::Verb::Shell));
        let a = tokio::time::timeout(BOUND, L3::start(&format!("{a_addr}/128"), 1280, Some(a_id), L3Mode::Userspace))
            .await
            .expect("A's overlay starts")
            .unwrap();
        let b = L3::start_with(
            &format!("{b_addr}/128"),
            1280,
            Some(b_id),
            L3Mode::Userspace,
            L3Options { access: Arc::new(HostAccess::default), ..L3Options::default() },
        )
        .await
        .unwrap();
        let (ab, ba) = crate::l3::test_link::TestLink::pair();
        a.add_peer("pid-b", "bee", IpAddr::V6(b_addr), None, Some(b_key), ab).await;
        b.add_peer("pid-a", "ant", IpAddr::V6(a_addr), None, Some(a_key), ba).await;
        let up = filament_proto::link_liveness::Liveness::Up { rtt_ms: 1 };
        a.note_link_verdicts(vec![("pid-b".into(), up)]);
        b.note_link_verdicts(vec![("pid-a".into(), up)]);

        let (tx, mut lines) = tokio::sync::mpsc::unbounded_channel();
        let ssh = Arc::new(Ssh { refused: Default::default(), pkcs8: b_pkcs8.clone() });
        let host = Arc::new(Host { dir: mesh.dir.clone(), me: b_key, pkcs8: b_pkcs8 });
        let served = Arc::new(Served { host: host.clone(), cache: SharedAccessStore::new(), ssh: ssh.clone(), log: Arc::new(Lines(tx)) });
        let b_tunnel: Arc<dyn MeshTunnel> = b.clone();
        let said = served.log.clone();
        let server = tokio::spawn(async move {
            if let Err(why) = serve(b_tunnel, served).await {
                said.say(&format!("serve ended: {why}"));
            }
        });
        // Listening once it says so; a server that could not start says why.
        let mut seen = Vec::new();
        loop {
            let line = tokio::time::timeout(BOUND, lines.recv())
                .await
                .unwrap_or_else(|_| panic!("the server never said it listens: {seen:?}"))
                .expect("the server's log");
            assert!(!line.starts_with("serve ended"), "{line}");
            if line.contains("ssh on the overlay") {
                break;
            }
            seen.push(line);
        }
        tokio::spawn(async move { while lines.recv().await.is_some() {} });
        // The client's way in: a loopback port bridged over A's overlay.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let a2 = a.clone();
        let bridge = tokio::spawn(async move {
            while let Ok((mut tcp, _)) = listener.accept().await {
                let a = a2.clone();
                tokio::spawn(async move {
                    if let Ok(mut ov) = a.dial(b_addr, SSH_PORT).await {
                        let _ = tokio::io::copy_bidirectional(&mut tcp, &mut ov).await;
                    }
                });
            }
        });
        let dir = std::env::temp_dir().join(format!("tunlion-ssh-e2e-{}-{port}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // What `tunlion ssh` pins: B's device key, no prompt.
        let line = format!("tunlion-bee {}\n", host_key_line(&b_key));
        std::fs::write(dir.join("known_hosts"), line).unwrap();
        Rig { grant, port, dir, mesh, a_key, ssh, _a: a, _b: b, _tasks: vec![server, bridge] }
    }

    impl Rig {
        fn opts(&self) -> Vec<String> {
            let kh = self.dir.join("known_hosts");
            [
                "-F", "/dev/null",
                "-o", "HostKeyAlias=tunlion-bee",
                "-o", &format!("UserKnownHostsFile={}", kh.display()),
                "-o", "GlobalKnownHostsFile=/dev/null",
                "-o", "StrictHostKeyChecking=yes",
                "-o", "BatchMode=yes",
                "-o", "PubkeyAuthentication=no",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect()
        }

        fn ssh(&self) -> tokio::process::Command {
            let mut c = tokio::process::Command::new("ssh");
            c.args(self.opts()).args(["-p", &self.port.to_string()]);
            c.kill_on_drop(true);
            c
        }

        async fn run(&self, mut c: tokio::process::Command, stdin: &[u8]) -> (i32, String, String) {
            c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
            let mut child = c.spawn().expect("the OpenSSH client runs");
            let mut input = child.stdin.take().unwrap();
            let data = stdin.to_vec();
            tokio::spawn(async move {
                use tokio::io::AsyncWriteExt;
                let _ = input.write_all(&data).await;
            });
            let out = tokio::time::timeout(BOUND, child.wait_with_output()).await.expect("the client ends").unwrap();
            (
                out.status.code().unwrap_or(-1),
                String::from_utf8_lossy(&out.stdout).into_owned(),
                String::from_utf8_lossy(&out.stderr).into_owned(),
            )
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn ssh_logs_in_with_no_key_runs_commands_and_returns_their_exit_code() {
        let r = rig(true).await;
        let mut c = r.ssh();
        c.args(["someone@127.0.0.1", "echo hi; echo err >&2; exit 3"]);
        let (code, out, err) = r.run(c, b"").await;
        assert_eq!((code, out.as_str()), (3, "hi\n"), "stderr: {err}");
        assert!(err.contains("err"), "{err}");
        // A name that is no account here logs in as the default and says so,
        // once.
        assert_eq!(
            err.matches(&format!("tunlion: logged in as {} (bee has no account someone)", me_account())).count(),
            1,
            "{err}"
        );
        // A real account this machine does not lend is refused, naming what
        // it lends (owner decision 2027-01-01), never replaced.
        if me_account() != "root" {
            let mut c = r.ssh();
            c.args(["root@127.0.0.1", "echo should-not-run"]);
            let (code, out, err) = r.run(c, b"").await;
            assert_ne!(code, 0);
            assert_eq!(out, "");
            assert!(err.contains(&format!("does not lend root: it lends only {}", me_account())), "{err}");
        }
        // stdin reaches the command, and its end is the command's EOF
        let mut c = r.ssh();
        c.args(["127.0.0.1", "cat; echo done"]);
        let (code, out, err) = r.run(c, b"through stdin\n").await;
        assert_eq!((code, out.as_str()), (0, "through stdin\ndone\n"), "{err}");
        // quiet: nothing but what the command said
        assert_eq!(err, "", "no banner, no motd, no warning");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_refused_login_says_one_sentence_and_never_hangs() {
        let r = rig(false).await;
        let mut c = r.ssh();
        c.args(["someone@127.0.0.1", "echo should-not-run"]);
        let (code, out, err) = r.run(c, b"").await;
        assert_ne!(code, 0);
        assert_eq!(out, "");
        let said = r.ssh.refused.lock().unwrap().clone();
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].starts_with(&format!("refused ant as {} (named false): ", me_account())), "{said:?}");
        assert!(err.contains(&said[0]), "the client shows the sentence: {err}");
        // A forward is refused in the same words, not silently.
        let mut c = r.ssh();
        c.args(["-W", "127.0.0.1:9", "127.0.0.1"]);
        let (code, _, err) = r.run(c, b"").await;
        assert_ne!(code, 0);
        assert!(err.contains("refused ant as"), "{err}");
        // The client's own account name is this machine's: a request by name.
        let mut c = r.ssh();
        c.args(["127.0.0.1", "true"]);
        let (_, _, err) = r.run(c, b"").await;
        assert!(err.contains(&format!("refused ant as {} (named true)", me_account())), "{err}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_withdrawn_grant_ends_the_live_session_with_its_sentence() {
        let r = rig(true).await;
        let mut c = r.ssh();
        c.args(["127.0.0.1", "echo up; read x"]);
        c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = c.spawn().unwrap();
        let _keep_stdin_open = child.stdin.take();
        let mut out = child.stdout.take().unwrap();
        let mut first = [0u8; 3];
        tokio::time::timeout(BOUND, out.read_exact(&mut first)).await.unwrap().unwrap();
        assert_eq!(&first, b"up\n");
        // The owner revokes the grant; the next recheck ends the connection.
        r.mesh.owner(tunlion_objects::Object::Revoke { grant: r.grant.unwrap() });
        let status = tokio::time::timeout(BOUND, child.wait()).await.expect("the session ends").unwrap();
        assert_ne!(status.code(), Some(0));
        let mut err = String::new();
        child.stderr.take().unwrap().read_to_string(&mut err).await.unwrap();
        assert!(err.contains("refused ant as"), "the disconnect carries the sentence: {err}");
        let _ = r.a_key;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn local_forwarding_reaches_loopback_only_and_remote_forwarding_is_refused_in_words() {
        let r = rig(true).await;
        // An echo service on this machine's loopback.
        let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let eport = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = echo.accept().await {
                tokio::spawn(async move {
                    let (mut rd, mut wr) = s.split();
                    let _ = tokio::io::copy(&mut rd, &mut wr).await;
                });
            }
        });
        // -W is a direct-tcpip channel, the one `-L` and VS Code open.
        let mut c = r.ssh();
        c.args(["-W", &format!("127.0.0.1:{eport}"), "127.0.0.1"]);
        let (code, out, err) = r.run(c, b"round trip").await;
        assert_eq!((code, out.as_str()), (0, "round trip"), "{err}");
        let mut c = r.ssh();
        c.args(["-W", "192.0.2.1:80", "127.0.0.1"]);
        let (code, _, err) = r.run(c, b"").await;
        assert_ne!(code, 0);
        assert!(err.contains("forwarding reaches only bee's own loopback"), "{err}");
        // -R: refused, and said on the session's stderr.
        let mut c = r.ssh();
        c.args(["-R", "0:127.0.0.1:9", "127.0.0.1", "echo ran"]);
        let (code, out, err) = r.run(c, b"").await;
        assert_eq!((code, out.as_str()), (0, "ran\n"), "{err}");
        assert!(err.contains(REMOTE_FORWARD_REFUSED), "{err}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn scp_sftp_and_rsync_copy_files_both_ways() {
        let r = rig(true).await;
        let src = r.dir.join("src.txt");
        std::fs::write(&src, b"file body\n").unwrap();
        let remote = r.dir.join("remote.txt");
        let back = r.dir.join("back.txt");
        let port = r.port.to_string();
        // scp (the sftp protocol since OpenSSH 9) up and down
        let mut c = tokio::process::Command::new("scp");
        c.args(r.opts()).args(["-P", &port, src.to_str().unwrap(), &format!("127.0.0.1:{}", remote.display())]);
        let (code, _, err) = r.run(c, b"").await;
        assert_eq!(code, 0, "scp up: {err}");
        assert_eq!(std::fs::read(&remote).unwrap(), b"file body\n");
        let mut c = tokio::process::Command::new("scp");
        c.args(r.opts()).args(["-P", &port, &format!("127.0.0.1:{}", remote.display()), back.to_str().unwrap()]);
        let (code, _, err) = r.run(c, b"").await;
        assert_eq!(code, 0, "scp down: {err}");
        assert_eq!(std::fs::read(&back).unwrap(), b"file body\n");
        // sftp batch
        let batch = r.dir.join("batch");
        let via_sftp = r.dir.join("via-sftp.txt");
        std::fs::write(&batch, format!("put {} {}\nls {}\n", src.display(), via_sftp.display(), via_sftp.display())).unwrap();
        let mut c = tokio::process::Command::new("sftp");
        c.args(r.opts()).args(["-P", &port, "-b", batch.to_str().unwrap(), "127.0.0.1"]);
        let (code, _, err) = r.run(c, b"").await;
        assert_eq!(code, 0, "sftp: {err}");
        assert_eq!(std::fs::read(&via_sftp).unwrap(), b"file body\n");
        // rsync over ssh (an exec of `rsync --server`)
        let via_rsync = r.dir.join("via-rsync.txt");
        let rsh = format!("ssh {} -p {port}", r.opts().join(" "));
        let mut c = tokio::process::Command::new("rsync");
        c.args(["-e", &rsh, src.to_str().unwrap(), &format!("127.0.0.1:{}", via_rsync.display())]);
        let (code, _, err) = r.run(c, b"").await;
        assert_eq!(code, 0, "rsync: {err}");
        assert_eq!(std::fs::read(&via_rsync).unwrap(), b"file body\n");
    }

    /// One peer holds at most CONNECTIONS_PER_KEY connections; one more is
    /// closed at once, and a slot comes back when a connection ends.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_peer_holds_a_bounded_number_of_connections() {
        let r = rig(true).await;
        let mut held = Vec::new();
        for _ in 0..CONNECTIONS_PER_KEY {
            let mut c = r.ssh();
            c.args(["127.0.0.1", "echo up; read x"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
            let mut child = c.spawn().unwrap();
            let mut up = [0u8; 3];
            tokio::time::timeout(BOUND, child.stdout.as_mut().unwrap().read_exact(&mut up)).await.unwrap().unwrap();
            held.push(child);
        }
        let mut c = r.ssh();
        c.args(["127.0.0.1", "true"]);
        let (code, _, _) = r.run(c, b"").await;
        assert_eq!(code, 255, "one more connection is closed");
        drop(held.pop());
        // The slot frees when that connection ends on the server.
        let mut ok = false;
        for _ in 0..50 {
            let mut c = r.ssh();
            c.args(["127.0.0.1", "true"]);
            if r.run(c, b"").await.0 == 0 {
                ok = true;
                break;
            }
        }
        assert!(ok, "a slot comes back");
    }

    /// A session whose use is withdrawn ends its commands even when the
    /// client never closes its side (a stopped client keeps the socket
    /// open): the process tree ends, then the session is dropped.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_withdrawn_session_ends_its_commands_even_if_the_client_never_closes() {
        let r = rig(true).await;
        let mut c = r.ssh();
        c.args(["127.0.0.1", "echo $$; exec sleep 60"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
        let mut child = c.spawn().unwrap();
        let mut out = tokio::io::BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        tokio::time::timeout(BOUND, tokio::io::AsyncBufReadExt::read_line(&mut out, &mut line)).await.unwrap().unwrap();
        let remote: i32 = line.trim().parse().expect("the command's pid");
        let client = child.id().unwrap() as i32;
        unsafe { libc::kill(client, libc::SIGSTOP) };
        r.mesh.owner(tunlion_objects::Object::Revoke { grant: r.grant.unwrap() });
        let gone = async {
            while unsafe { libc::kill(remote, 0) } == 0 {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        };
        // The recheck (300 ms here), DISCONNECT_FLUSH and the kill: seconds,
        // not whenever the client's keepalives finally lapse.
        let ended = tokio::time::timeout(DISCONNECT_FLUSH + Duration::from_secs(8), gone).await;
        // This test's own processes, whatever the outcome.
        unsafe {
            libc::kill(remote, libc::SIGKILL);
            libc::kill(client, libc::SIGKILL);
        }
        assert!(ended.is_ok(), "the revoked session's command still runs while its client holds the socket");
    }

    /// LOGIN_GRACE bounds the key exchange too: a client that sends its
    /// identification and then only keeps the connection busy (an ignored
    /// message now and then) is closed at the deadline.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_client_that_never_finishes_the_key_exchange_is_closed_at_the_grace() {
        let r = rig(true).await;
        let started = tokio::time::Instant::now();
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", r.port)).await.unwrap();
        let (mut rd, mut wr) = tcp.into_split();
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            if wr.write_all(b"SSH-2.0-probe\r\n").await.is_err() {
                return;
            }
            // A cleartext SSH_MSG_IGNORE: length 12, padding 6, [2, empty string].
            let ignore = [0u8, 0, 0, 12, 6, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            loop {
                if wr.write_all(&ignore).await.is_err() {
                    return;
                }
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
        let mut sink = Vec::new();
        let closed = tokio::time::timeout(LOGIN_GRACE + Duration::from_secs(10), rd.read_to_end(&mut sink)).await;
        assert!(closed.is_ok(), "still open after the grace");
        assert!(started.elapsed() >= LOGIN_GRACE - Duration::from_secs(1));
    }

    /// A connection from an overlay address no peer device holds is closed
    /// at accept: it could never log in.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_source_no_device_holds_is_closed_at_accept() {
        let r = rig(true).await;
        let (_, c_id) = keypair();
        let c_addr = c_id.addr();
        let c = L3::start(&format!("{c_addr}/128"), 1280, Some(c_id), L3Mode::Userspace).await.unwrap();
        let (cb, bc) = crate::l3::test_link::TestLink::pair();
        let b_addr = r._b.my_addr().unwrap();
        c.add_peer("pid-b", "bee", IpAddr::V6(b_addr), None, None, cb).await;
        // The link is known, its device is not.
        r._b.add_peer("pid-c", "cat", IpAddr::V6(c_addr), None, None, bc).await;
        let up = filament_proto::link_liveness::Liveness::Up { rtt_ms: 1 };
        c.note_link_verdicts(vec![("pid-b".into(), up)]);
        r._b.note_link_verdicts(vec![("pid-c".into(), up)]);
        let mut s = tokio::time::timeout(BOUND, c.dial(b_addr, SSH_PORT)).await.unwrap().expect("the stack accepts");
        let mut got = Vec::new();
        tokio::time::timeout(BOUND, s.read_to_end(&mut got)).await.expect("closed").ok();
        assert!(got.is_empty(), "no protocol ran: {:?}", String::from_utf8_lossy(&got));
    }

    /// A peer the gate refuses learns nothing about which accounts exist:
    /// its refusal names the default account whatever name it sent.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_refused_peer_cannot_tell_which_accounts_exist() {
        let r = rig(false).await;
        for user in ["root", "no-such-account-here"] {
            let mut c = r.ssh();
            c.args([format!("{user}@127.0.0.1").as_str(), "true"]);
            let (_, _, err) = r.run(c, b"").await;
            assert!(err.contains(&format!("refused ant as {} (named false)", me_account())), "{user}: {err}");
        }
    }

    /// A connection that never logs in is closed by LOGIN_GRACE.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_connection_that_never_logs_in_has_a_bounded_life() {
        let r = rig(true).await;
        let started = tokio::time::Instant::now();
        let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", r.port)).await.unwrap();
        let mut sink = Vec::new();
        // Read the banner and then nothing more: the server closes it.
        let closed = tokio::time::timeout(LOGIN_GRACE + Duration::from_secs(10), tcp.read_to_end(&mut sink)).await;
        assert!(closed.is_ok(), "still open after the grace");
        assert!(started.elapsed() >= LOGIN_GRACE - Duration::from_secs(1), "closed by the grace, not before");
        assert!(String::from_utf8_lossy(&sink).starts_with("SSH-2.0-tunlion"));
    }

    /// A terminal: the client's size, a resize followed live, the program's exit
    /// code. The client runs on a pseudoterminal of its own, as a person's ssh
    /// does, so its window changes are real SIGWINCHes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_terminal_follows_the_clients_size_and_exit_code() {
        let r = rig(true).await;
        let (master, slave) = openpty(100, 30);
        let mut cmd = std::process::Command::new("ssh");
        cmd.args(r.opts()).args(["-tt", "-p", &r.port.to_string(), "127.0.0.1", "stty size; read x; stty size; exit 5"]);
        let mut child = spawn_on_tty(&mut cmd, &slave);
        drop(slave);
        let pid = child.id() as i32;
        // The client's screen, read on a thread of its own (never joined: a
        // terminal that stops talking fails the test, it cannot hang it).
        let mut file = std::fs::File::from(master.try_clone().unwrap());
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        std::thread::spawn(move || {
            use std::io::Read;
            let mut buf = [0u8; 1024];
            while let Ok(n) = file.read(&mut buf) {
                if n == 0 || tx.send(buf[..n].to_vec()).is_err() {
                    break;
                }
            }
        });
        let mut seen = String::new();
        let mut until = async |needle: &str, seen: &mut String| {
            while !seen.contains(needle) {
                match tokio::time::timeout(BOUND, rx.recv()).await {
                    Ok(Some(b)) => seen.push_str(&String::from_utf8_lossy(&b)),
                    _ => {
                        unsafe { libc::kill(pid, libc::SIGKILL) };
                        panic!("the terminal never showed {needle:?}: {seen:?}");
                    }
                }
            }
        };
        until("30 100", &mut seen).await;
        set_size(&master, 120, 40);
        {
            use std::io::Write;
            std::fs::File::from(master.try_clone().unwrap()).write_all(b"\n").unwrap();
        }
        until("40 120", &mut seen).await;
        let status = tokio::time::timeout(BOUND, tokio::task::spawn_blocking(move || child.wait()))
            .await
            .unwrap_or_else(|_| {
                unsafe { libc::kill(pid, libc::SIGKILL) };
                panic!("the client never exited: {seen:?}")
            })
            .unwrap()
            .unwrap();
        assert_eq!(status.code(), Some(5), "{seen}");
    }
}
