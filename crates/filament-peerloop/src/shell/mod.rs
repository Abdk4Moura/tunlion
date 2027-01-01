//! SHELL INVOCATION: which flag runs a command, per shell family.
//!
//! This is process policy with no host opinion: it does not resolve a shell,
//! read a setting, or touch a file. The caller passes the argv it already
//! resolved (from `--shell-program`, the environment, config, `$SHELL` or the
//! platform default) and this decides how to invoke it. It moved here from
//! `cli::platform` so the receive loop can name it without the CLI, and so a
//! library consumer that serves a PTY asks the same rule.
//!
//! The sibling modules own the other host-free half of a shell-class open:
//! [`admit`] decides whether a `pty-open`/`exec-open` may exist and returns a
//! sanitized plan or a typed denial; [`exec`] is the pure `exec-open` frame
//! parser and process seam; [`off`] is the serving-off refusal (ceiling-aware,
//! asks once); `exec_server` is the feature-gated `exec-open` protocol state
//! machine. The host supplies only the process primitive; spawning a PTY and
//! all machine-bound process effects stay in the CLI adapter.

pub mod admit;
pub mod exec;
pub mod standard_account;
pub mod user_env;
#[cfg(feature = "exec-server")]
pub mod exec_server;
pub mod off;

use std::path::Path;

/// Shell invocation strategy: the correct flag for running a command depends
/// on the shell family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShellKind {
    /// sh / bash / zsh / fish / dash: `-c 'cmd'`
    Posix,
    /// powershell.exe / pwsh.exe / pwsh: `-Command 'cmd'`
    PowerShell,
    /// cmd.exe: `/c cmd`
    Cmd,
}

/// Resolves the shell program and provides the correct invocation for
/// interactive (login PTY) and one-shot (`exec cmd`) modes.
pub struct ShellHost {
    argv: Vec<String>,
    kind: ShellKind,
}

impl ShellHost {
    /// Resolve the shell from the precedence chain. No external resolution
    /// is done here: callers pass the already-resolved argv (from
    /// --shell-program / TUNLION_SHELL / config / $SHELL / platform default).
    pub fn new(shell_argv: &[String]) -> Self {
        let binary = shell_argv.first().map(|s| s.as_str()).unwrap_or("");
        let name = Path::new(binary)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_lowercase();
        let kind = if name.contains("pwsh") || name.contains("powershell") {
            ShellKind::PowerShell
        } else if name == "cmd.exe" || name == "cmd" {
            ShellKind::Cmd
        } else {
            ShellKind::Posix
        };
        ShellHost {
            argv: shell_argv.to_vec(),
            kind,
        }
    }

    /// The `--shell-user` drop `shell_argv` built, if the argv is one: the
    /// platform's login switch (`runuser -l -- <user>`, or `su -l <user>`
    /// where there is no runuser).
    fn user_drop(&self) -> Option<&'static str> {
        if self.argv.len() < 3 {
            return None;
        }
        match Path::new(&self.argv[0]).file_name().and_then(|n| n.to_str()) {
            Some("runuser") => Some("runuser"),
            Some("su") => Some("su"),
            _ => None,
        }
    }

    /// Args for spawning an INTERACTIVE login shell (PTY session).
    pub fn interactive_args(&self) -> Vec<String> {
        let mut args = self.argv.clone();
        match self.kind {
            ShellKind::Posix => {
                if !args.iter().any(|a| a == "-l" || a == "--login") {
                    args.push("-l".into());
                }
                args
            }
            _ => args,
        }
    }

    /// Args for running a one-shot COMMAND (returns, no interactive shell).
    pub fn exec_cmd_args(&self, cmd: &str) -> Vec<String> {
        // A `--shell-user` argv is `runuser -l <user>`. Keeping only argv[0]
        // here would yield `runuser -c <cmd>`, and runuser with no user named
        // defaults to root: the one-shot command would run as root while the
        // operator asked for <user>. Keep the whole drop prefix instead.
        match self.user_drop() {
            // runuser takes the command before `--` (after it, a second name).
            Some("runuser") => {
                let mut args = self.argv.clone();
                let at = args.iter().position(|a| a == "--").unwrap_or(args.len());
                args.splice(at..at, ["-c".to_string(), cmd.to_string()]);
                return args;
            }
            // su hands the words after the account to its login shell.
            Some(_) => {
                let mut args = self.argv.clone();
                args.extend(["-c".to_string(), cmd.to_string()]);
                return args;
            }
            None => {}
        }
        let mut args = vec![self.argv[0].clone()];
        match self.kind {
            ShellKind::Posix => {
                args.push("-c".into());
                args.push(cmd.to_string());
            }
            ShellKind::PowerShell => {
                args.push("-Command".into());
                args.push(cmd.to_string());
            }
            ShellKind::Cmd => {
                args.push("/c".into());
                args.push(cmd.to_string());
            }
        }
        args
    }
}

#[cfg(test)]
mod tests {
    use super::ShellHost;

    #[test]
    fn shell_host_interactive_posix_adds_login() {
        let sh = ShellHost::new(&["/bin/bash".into()]);
        assert!(sh.interactive_args().contains(&"-l".into()));
    }

    #[test]
    fn shell_host_exec_posix_uses_minus_c() {
        let sh = ShellHost::new(&["bash".into()]);
        let args = sh.exec_cmd_args("echo hi");
        assert_eq!(args[0], "bash");
        assert_eq!(args[1], "-c");
        assert_eq!(args[2], "echo hi");
    }

    #[test]
    fn shell_host_exec_powershell_uses_command_flag() {
        let sh = ShellHost::new(&["pwsh.exe".into()]);
        let args = sh.exec_cmd_args("Get-Date");
        assert_eq!(args[1], "-Command");
        assert_eq!(args[2], "Get-Date");
    }

    #[test]
    fn shell_host_exec_cmd_uses_slash_c() {
        let sh = ShellHost::new(&["cmd.exe".into()]);
        let args = sh.exec_cmd_args("dir");
        assert_eq!(args[1], "/c");
        assert_eq!(args[2], "dir");
    }

    // --shell-user one-shot PTY command: the drop prefix must survive, or
    // `runuser -c <cmd>` runs the command as root.
    #[test]
    fn shell_host_exec_keeps_the_shell_user_drop() {
        // The account follows `--`: whatever it is, runuser reads it as a name,
        // never as an option. The command goes before `--` (after it, it
        // would be a second positional).
        let sh = ShellHost::new(&["runuser".into(), "-l".into(), "--".into(), "nobody".into()]);
        assert_eq!(
            sh.exec_cmd_args("id -un"),
            vec!["runuser", "-l", "-c", "id -un", "--", "nobody"]
        );
        assert_eq!(sh.interactive_args(), vec!["runuser", "-l", "--", "nobody"]);
    }

    // macOS has no runuser: `su -l <user>` and the command after the account,
    // never as root.
    #[test]
    fn shell_host_exec_keeps_the_su_drop() {
        let sh = ShellHost::new(&["su".into(), "-l".into(), "nobody".into()]);
        assert_eq!(sh.exec_cmd_args("id -un"), vec!["su", "-l", "nobody", "-c", "id -un"]);
        assert_eq!(sh.interactive_args(), vec!["su", "-l", "nobody"]);
    }
}

/// The window a served terminal gets when its client could not tell its own
/// (a pipe, a terminal that reports 0x0): the classic 80x24.
pub const UNKNOWN_SIZE: (u16, u16) = (80, 24);

/// The `(cols, rows)` to serve for a requested window: a zero is an unknown
/// dimension and takes [`UNKNOWN_SIZE`]'s, never one column or row (line
/// editing in a one-column terminal echoes nothing usable). The one rule for
/// every side that sizes a terminal.
pub fn served_size(cols: u16, rows: u16) -> (u16, u16) {
    (
        if cols == 0 { UNKNOWN_SIZE.0 } else { cols },
        if rows == 0 { UNKNOWN_SIZE.1 } else { rows },
    )
}

