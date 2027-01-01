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
}
