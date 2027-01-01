//! The host half of the built-in ssh server (`filament_peerloop::ssh_server`):
//! machine facts and process effects only. Who may log in as which account,
//! and what is served, is decided in the library.

use std::path::PathBuf;
use std::sync::Arc;

use filament_peerloop::refusal::Refusal;
use filament_peerloop::shell::exec::ExecProcess;
use filament_peerloop::ssh_server::{SshHost, Terminal, TerminalControl};

/// Where systems keep OpenSSH's sftp-server: Debian/Ubuntu, Fedora/RHEL,
/// Arch, macOS, Windows' optional OpenSSH Server feature.
const SFTP_SERVERS: [&str; 5] = [
    "/usr/lib/openssh/sftp-server",
    "/usr/libexec/openssh/sftp-server",
    "/usr/lib/ssh/sftp-server",
    "/usr/libexec/sftp-server",
    r"C:\Windows\System32\OpenSSH\sftp-server.exe",
];

pub(crate) struct CliSsh {
    pub(crate) exec: Arc<dyn ExecProcess>,
}

struct Control(crate::platform::pty::ShellControl);

impl TerminalControl for Control {
    fn resize(&mut self, cols: u16, rows: u16) {
        self.0.resize(cols, rows)
    }
    fn wait(&mut self) -> Option<u32> {
        self.0.wait()
    }
    fn end(&mut self) {
        self.0.end()
    }
}

impl SshHost for CliSsh {
    fn exec_process(&self) -> Arc<dyn ExecProcess> {
        self.exec.clone()
    }
    fn shell_argv(&self, drop_to: &Option<String>) -> Vec<String> {
        crate::shell_support::shell_argv(None, drop_to.as_deref()).0
    }
    fn user_drop_unavailable(&self, drop_to: &Option<String>) -> bool {
        crate::shell_support::user_drop_unavailable(drop_to)
    }
    fn open_terminal(&self, argv: &[String], cols: u16, rows: u16, term: &str) -> Result<Terminal, String> {
        let (output, input, control) = crate::platform::pty::spawn_shell(argv, cols, rows, term)?;
        Ok(Terminal { output, input, control: Box::new(Control(control)) })
    }
    fn sftp_server_blocking(&self) -> Option<PathBuf> {
        SFTP_SERVERS.iter().map(PathBuf::from).find(|p| p.is_file())
    }
    fn refusal_sentence(&self, refusal: &Refusal, peer: &[u8; 32], who: &str, account: &str, named: bool) -> String {
        crate::refusal::ssh_refusal_sentence(refusal, who, account, named, crate::refusal::in_my_mesh(peer))
    }
    fn device_key_pkcs8(&self) -> Result<Vec<u8>, String> {
        crate::overlay::key().load_pkcs8().map_err(|e| e.to_string())
    }
    fn account_exists_blocking(&self, name: &str) -> bool {
        crate::platform::account_exists(name)
    }
    fn connect_loopback_blocking(&self, addr: std::net::SocketAddr, drop_to: &Option<String>) -> std::io::Result<std::net::TcpStream> {
        crate::platform::connect_as(addr, drop_to)
    }
}

#[cfg(test)]
mod tests {
    /// The daemon's receive loop hands the ssh server this host: without it
    /// the server never starts (a lost wiring is a silent "no ssh").
    #[test]
    fn the_daemon_serves_ssh_through_this_host() {
        use filament_peerloop::recv::ports::RecvServers;
        let _config = crate::tests::scratch_config_dir("ssh-host-wiring");
        assert!(crate::recv_ports::CliRecv::default().ssh_host().is_some());
    }

    /// Everything the ssh server starts is a served session, as `tunlion
    /// shell` and exec sessions are: a command on pipes and a terminal each
    /// carry the marker this daemon hands out (`hand_out_marker`: its pid),
    /// are a recorded root in this daemon's served record (so an owner
    /// action run inside one is refused: `in_served_session`), and are in
    /// what lockdown's sweep ends. Through the same spawns the server makes
    /// (`spawn_command_blocking`, `open_terminal_blocking`).
    #[test]
    fn what_the_ssh_server_starts_carries_the_marker_and_lockdown_ends_it() {
        use filament_peerloop::served_procs;
        use filament_peerloop::ssh_server::{open_terminal_blocking, spawn_command_blocking};
        use std::io::Read;
        use tokio::io::AsyncReadExt;
        // Where the process table is read (Linux, macOS): the served-session
        // rule and lockdown's sweep both read it.
        if !served_procs::READS_THE_TREE {
            return;
        }
        let _config = crate::tests::scratch_config_dir("ssh-host-served");
        // Where the daemon records its served roots (main does this at start).
        served_procs::record_roots_in(crate::consent::served_dir);
        let recorded = |pid: i32| -> bool {
            let path = crate::consent::served_dir().join(std::process::id().to_string());
            let record = std::fs::read_to_string(path).map(|t| served_procs::parse_record(&t)).unwrap_or_default();
            served_procs::in_served_session(&record, None, pid, Some(&served_procs::process_table()))
        };
        let ssh = super::CliSsh { exec: std::sync::Arc::new(crate::exec_recv::CliExecProcess) };
        let probe = "echo \"served $$ ${TUNLION_REMOTE_SESSION:-none}\"; exec sleep 30";
        let daemon = std::process::id().to_string();
        let parse = |text: &str| -> Option<(i32, String)> {
            let line = text.lines().find_map(|l| l.trim().strip_prefix("served "))?;
            let (pid, marker) = line.split_once(' ')?;
            Some((pid.parse().ok()?, marker.trim().to_string()))
        };
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        // A command on pipes (exec, a shell with no terminal, sftp).
        rt.block_on(async {
            let argv = vec!["/bin/sh".to_string(), "-c".to_string(), probe.to_string()];
            let mut child = spawn_command_blocking(&ssh, &argv, None, &filament_peerloop::host::NoLog).expect("the command starts");
            let mut out = child.take_stdout().expect("its stdout");
            let mut seen = String::new();
            let mut buf = [0u8; 256];
            let got = tokio::time::timeout(std::time::Duration::from_secs(20), async {
                loop {
                    let n = out.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return None;
                    }
                    seen.push_str(&String::from_utf8_lossy(&buf[..n]));
                    if let Some(p) = parse(&seen) {
                        return Some(p);
                    }
                }
            })
            .await
            .ok()
            .flatten();
            let swept = served_procs::sweep_targets();
            let served = got.as_ref().is_some_and(|(pid, _)| recorded(*pid));
            child.signal_group(filament_peerloop::l2::mux::TreeSignal::Kill);
            let _ = child.wait().await;
            let (pid, marker) = got.unwrap_or_else(|| panic!("the command said nothing: {seen:?}"));
            assert_eq!(marker, daemon, "a command carries this daemon's marker");
            assert!(served, "the command {pid} is a recorded served session");
            assert!(swept.contains(&pid), "lockdown ends the command {pid}: {swept:?}");
        });
        // A terminal (a login shell, or a command on a pseudoterminal).
        let mut term = open_terminal_blocking(&ssh, &None, probe, ("xterm", 80, 24)).expect("the terminal opens");
        let (tx, rx) = std::sync::mpsc::channel();
        let mut output = term.output;
        std::thread::spawn(move || {
            let mut seen = String::new();
            let mut buf = [0u8; 256];
            while let Ok(n) = output.read(&mut buf) {
                if n == 0 {
                    break;
                }
                seen.push_str(&String::from_utf8_lossy(&buf[..n]));
                let _ = tx.send(seen.clone());
            }
        });
        let mut seen = String::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        let got = loop {
            if let Some(p) = parse(&seen) {
                break Some(p);
            }
            match rx.recv_timeout(deadline.saturating_duration_since(std::time::Instant::now())) {
                Ok(s) => seen = s,
                Err(_) => break None,
            }
        };
        let swept = served_procs::sweep_targets();
        let served = got.as_ref().is_some_and(|(pid, _)| recorded(*pid));
        term.control.end();
        let (pid, marker) = got.unwrap_or_else(|| panic!("the terminal said nothing: {seen:?}"));
        assert_eq!(marker, daemon, "a terminal carries this daemon's marker");
        assert!(served, "the terminal {pid} is a recorded served session");
        assert!(swept.contains(&pid), "lockdown ends the terminal {pid}: {swept:?}");
    }
}
