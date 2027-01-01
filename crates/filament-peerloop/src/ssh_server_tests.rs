//! End to end: a real OpenSSH client (`ssh`, `scp`, `sftp`, `rsync`) against
//! the built-in server, over two userspace overlays joined by an in-process
//! link. B serves ssh on its captured overlay port 22, deciding with its real
//! access store on disk; A's overlay carries the client's TCP, bridged from a
//! loopback port the client dials. Commands run through the real exec path
//! (`prepare_exec`) and terminals on a real pseudoterminal.
//!
//! The client pins B's host key from B's device key (what `tunlion ssh`
//! writes) with `StrictHostKeyChecking=yes` and `BatchMode=yes`: no prompt,
//! no password, no key.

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
    let a = L3::start(&format!("{a_addr}/128"), 1280, Some(a_id), L3Mode::Userspace).await.unwrap();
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
    let server = tokio::spawn(async move {
        let _ = serve(b_tunnel, served).await;
    });
    // Listening once it says so.
    loop {
        let line = lines.recv().await.expect("the server says it listens");
        if line.contains("ssh on the overlay") {
            break;
        }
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
    let reader = Screen { file: std::fs::File::from(master.try_clone().unwrap()), seen: String::new() };
    let mut writer = std::fs::File::from(master.try_clone().unwrap());
    let reader = tokio::time::timeout(BOUND, tokio::task::spawn_blocking(move || reader.until("30 100")))
        .await
        .expect("the size the client has")
        .unwrap();
    set_size(&master, 120, 40);
    {
        use std::io::Write;
        writer.write_all(b"\n").unwrap();
    }
    let reader = tokio::time::timeout(BOUND, tokio::task::spawn_blocking(move || reader.until("40 120")))
        .await
        .expect("the size after the resize")
        .unwrap();
    let status = tokio::task::spawn_blocking(move || child.wait()).await.unwrap().unwrap();
    assert_eq!(status.code(), Some(5), "{}", reader.seen);
}

/// What a terminal has shown, read until it shows `needle`.
struct Screen {
    file: std::fs::File,
    seen: String,
}

impl Screen {
    fn until(mut self, needle: &str) -> Screen {
        use std::io::Read;
        let mut buf = [0u8; 1024];
        while !self.seen.contains(needle) {
            match self.file.read(&mut buf) {
                Ok(0) | Err(_) => panic!("the terminal ended before {needle:?}: {}", self.seen),
                Ok(n) => self.seen.push_str(&String::from_utf8_lossy(&buf[..n])),
            }
        }
        self
    }
}
