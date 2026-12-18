use anyhow::{bail, Result};

pub async fn backup_cmd(
    server: &str,
    peer: &str,
    source: &str,
    dest: &str,
    excludes: Vec<String>,
    dry_run: bool,
    delete: bool,
    extra_opts: Option<String>,
    relay: bool,
) -> Result<()> {
    // Check rsync is available.
    if crate::platform::command("which")
        .arg("rsync")
        .output()
        .map(|o| !o.status.success())
        .unwrap_or(true)
    {
        crate::ui::problem(
            "rsync not found",
            "rsync is required for `tunlion backup` but is not installed.",
            &[
                "apt install rsync          # Debian/Ubuntu".to_string(),
                "brew install rsync         # macOS".to_string(),
                "pacman -S rsync            # Arch".to_string(),
            ],
        );
        return Err(crate::exit_codes::exit_with(1));
    }

    let info = crate::l2::ensure_peer_bootstrap(server, &crate::device_names::DeviceAddr::new(peer), relay).await?;

    // Build rsync command. Use -e to specify the remote shell.
    // For L3 direct: rsync -e "ssh <opts>" source login@<device>.<mesh>:dest
    // For L2 fallback: rsync -e "ssh <opts> -o ProxyCommand=..." source login@tunlion-peer:dest
    let mut cmd = crate::platform::command("rsync");
    cmd.arg("-avz");

    if dry_run {
        cmd.arg("--dry-run");
    }
    if delete {
        cmd.arg("--delete");
    }
    for pattern in &excludes {
        cmd.arg("--exclude").arg(pattern);
    }

    // Build the ssh command for rsync -e.
    let peer_name = crate::l3::strip_mesh_suffix(peer, &crate::l3::mesh_names());
    let mut ssh_cmd = crate::platform::command("ssh");
    for opt in crate::l2::NO_PROMPT_SSH_OPTS {
        ssh_cmd.arg("-o").arg(opt);
    }
    ssh_cmd
        .arg("-o").arg(format!("UserKnownHostsFile={}", info.known_hosts_path.display()))
        .arg("-o").arg("GlobalKnownHostsFile=/dev/null")
        .arg("-o").arg("StrictHostKeyChecking=accept-new")
        .arg("-o").arg("ConnectTimeout=10")
        .arg("-o").arg("ServerAliveInterval=15")
        .arg("-o").arg("ServerAliveCountMax=4");

    let dest_token;
    if let Some(dest) = crate::l2::l3_dest(&info) {
        crate::ui::debug("backing up over the L3 overlay (survives link repairs)");
        // dest is "login@<device>.<mesh>", use it directly.
        dest_token = dest;
    } else {
        // L2 fallback: add ProxyCommand.
        let exe = std::env::current_exe()?;
        let exe = exe.to_string_lossy();
        let mut proxy = format!("{exe} --server {server}");
        if relay {
            proxy.push_str(" --relay");
        }
        proxy.push_str(&format!(" forward {peer_name}:{} --stdio", info.rport, peer_name = crate::device_names::address_form(&peer_name)));
        ssh_cmd.arg("-o").arg(format!("ProxyCommand={proxy}"));
        dest_token = format!("{}@{}", info.login, info.host);
    }

    // Use the ssh command string as the -e argument.
    // We need to reconstruct it as a single string for rsync -e.
    let ssh_args: Vec<String> = ssh_cmd.get_args().map(|a| a.to_string_lossy().into_owned()).collect();
    let ssh_cmd_str = format!("ssh {}", ssh_args.join(" "));
    cmd.arg("-e").arg(&ssh_cmd_str);

    if let Some(opts) = &extra_opts {
        for opt in opts.split_whitespace() {
            cmd.arg(opt);
        }
    }

    // source is local, dest is remote.
    cmd.arg(source);
    cmd.arg(format!("{dest_token}:{dest}"));

    crate::render::backup_starting(source, peer, dest);
    let status = crate::l2::status_watching_auth(&mut cmd);
    match status {
        Ok(s) if s.code == 0 => {
            crate::render::backup_complete();
            Ok(())
        }
        Ok(s) => {
            let code = s.code;
            if code == 255 && info.took_fast_path && !s.auth_refused {
                // Retry with fresh bootstrap.
                crate::render::reauthenticating(peer);
                let retry = crate::l2::rebootstrap_peer(server, &crate::device_names::DeviceAddr::new(peer), relay).await?;
                let mut cmd = crate::platform::command("rsync");
                cmd.arg("-avz");
                if dry_run { cmd.arg("--dry-run"); }
                if delete { cmd.arg("--delete"); }
                for pattern in &excludes {
                    cmd.arg("--exclude").arg(pattern);
                }
                let mut ssh_cmd = crate::platform::command("ssh");
                for opt in crate::l2::NO_PROMPT_SSH_OPTS {
                    ssh_cmd.arg("-o").arg(opt);
                }
                ssh_cmd
                    .arg("-o").arg(format!("UserKnownHostsFile={}", retry.known_hosts_path.display()))
                    .arg("-o").arg("GlobalKnownHostsFile=/dev/null")
                    .arg("-o").arg("StrictHostKeyChecking=accept-new")
                    .arg("-o").arg("ConnectTimeout=10")
                    .arg("-o").arg("ServerAliveInterval=15")
                    .arg("-o").arg("ServerAliveCountMax=4");
                let dest_token;
                if let Some(d) = crate::l2::l3_dest(&retry) {
                    dest_token = d;
                } else {
                    let exe = std::env::current_exe()?;
                    let exe = exe.to_string_lossy();
                    let mut proxy = format!("{exe} --server {server}");
                    if relay { proxy.push_str(" --relay"); }
                    proxy.push_str(&format!(" forward {peer_name}:{} --stdio", retry.rport, peer_name = crate::device_names::address_form(&peer_name)));
                    ssh_cmd.arg("-o").arg(format!("ProxyCommand={proxy}"));
                    dest_token = format!("{}@{}", retry.login, retry.host);
                }
                let ssh_args: Vec<String> = ssh_cmd.get_args().map(|a| a.to_string_lossy().into_owned()).collect();
                cmd.arg("-e").arg(format!("ssh {}", ssh_args.join(" ")));
                if let Some(opts) = &extra_opts {
                    for opt in opts.split_whitespace() { cmd.arg(opt); }
                }
                cmd.arg(source).arg(format!("{dest_token}:{dest}"));
                let s = crate::l2::status_watching_auth(&mut cmd)?;
                if s.auth_refused {
                    crate::render::line(&crate::l2::own_key_refusal(&crate::device_names::DeviceAddr::new(peer)));
                }
                return Err(crate::exit_codes::exit_with(s.code));
            }
            if s.auth_refused {
                crate::render::line(&crate::l2::own_key_refusal(&crate::device_names::DeviceAddr::new(peer)));
            }
            bail!("rsync exited with code {code}");
        }
        Err(e) => {
            bail!("failed to run rsync: {e}");
        }
    }
}
