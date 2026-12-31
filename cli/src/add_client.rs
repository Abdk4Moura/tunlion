//! `tunlion add <name> --for connect-ip`: enrol a standard MASQUE CONNECT-IP client (RFC 9484).
//!
//! The owner signs one `ClientEnrol` through the same ceremony as every owner change; this file only
//! makes the client's key and writes its credential file. What the client may reach is not decided
//! here: it is what the owner grants it afterwards (`tunlion grant <client-id> route <cidr> --on
//! <router>`), and the engine decides.

use std::path::PathBuf;

use anyhow::{Context, Result};
use filament_peerloop::access_store::{device_id, now_utc_secs};
use filament_peerloop::l3::connect_ip::{credential, listener};
use tunlion_objects::Object;
use tunlion_owner_proof::OwnerVerifier;

use crate::bail_usage;
use crate::cli_def::OwnerAuthArgs;
use crate::grant_cmd::{grant_until, through_the_ceremony};
use crate::owner_proof::open_initialized_store;
use crate::ui;

/// How long a client lasts when `--expires` is not given. A client is bounded: the owner renews it.
const DEFAULT_LIFE: &str = "30d";

/// A client's name: what the owner calls it in lists. One line of plain text.
pub(crate) fn client_name(raw: Option<&str>) -> Result<String> {
    let Some(name) = raw.map(str::trim).filter(|n| !n.is_empty()) else {
        bail_usage!("a client needs a name: tunlion add <name> --for connect-ip");
    };
    if name.chars().count() > 64 || name.chars().any(char::is_control) {
        bail_usage!("a client's name is one line of at most 64 characters");
    }
    // The name is also the default file name: it must not leave the directory.
    if name.contains(['/', '\\']) || name == "." || name == ".." {
        bail_usage!("a client's name is not a path: no slashes");
    }
    Ok(name.to_string())
}

/// The credential file: the client's key. It does not name the router or pin it: the router is the
/// device the owner grants the client a route on, and only that device knows its own listener key.
pub(crate) fn credential_file(name: &str, id: &str, port: u16, c: &credential::Credential) -> String {
    format!(
        "# tunlion CONNECT-IP client \"{name}\" (id {id})\n\
         # Keep this file private: it holds the client's key.\n\
         # Connect to the router's address, UDP port {port}, ALPN h3. Trust only the router's server key:\n\
         # its SHA-256 (SPKI) is `datagrams.connect_ip.server_pin_sha256` in `tunlion status --json` run on the\n\
         # router, the device that serves. Do not turn pinning off.\n\
         port {port}\n{cert}{key}",
        cert = c.cert_pem,
        key = c.key_pem,
    )
}

pub(crate) async fn add_client_cmd(name: Option<String>, expires: Option<String>, out: Option<PathBuf>) -> Result<()> {
    let name = client_name(name.as_deref())?;
    let now = now_utc_secs();
    let until = grant_until(Some(expires.as_deref().unwrap_or(DEFAULT_LIFE)), now)?;
    let config_dir = crate::settings::config_dir();
    let me = crate::overlay::overlay_pubkey_bytes()?;
    let mut ps = open_initialized_store(&config_dir, OwnerVerifier::tunlion())?;
    let cred = credential::new_client(&name)?;
    let (key, id) = (cred.key, device_id(&cred.key));
    let path = out.unwrap_or_else(|| PathBuf::from(format!("{name}.connect-ip")));
    // Written before the signature, never over a file: an enrolment that is then not signed leaves a
    // key nobody enrolled, which opens nothing; the reverse would leave an enrolment with no key.
    let (n, i, p) = (name.clone(), id.clone(), path.clone());
    tokio::task::spawn_blocking(move || -> Result<()> {
        write_new_private_blocking(&p, credential_file(&n, &i, listener::DEFAULT_PORT, &cred).as_bytes())
    })
    .await??;
    let text = format!("add the CONNECT-IP client {name}");
    let signed = through_the_ceremony(
        &mut ps,
        vec![Object::ClientEnrol { key, until, name: name.clone() }],
        me,
        &OwnerAuthArgs::default(),
        false,
        false,
        "add",
        &text,
        vec![
            format!("  Enrol the client \"{name}\" ({}). It is not one of your devices.", &id[..8]),
            "  It reaches nothing until you grant it a route; it never gets files, folders or a shell.".into(),
        ],
        "  Sign it now?",
    )
    .await;
    match signed {
        Ok(Some(_)) => {}
        // Cancelled, challenged or queued: nothing was enrolled, so the key file goes.
        other => {
            let p = path.clone();
            let _ = tokio::task::spawn_blocking(move || std::fs::remove_file(p)).await;
            other?;
            return Ok(());
        }
    }
    ui::say(&format!("{} added the client {name} ({id})", ui::paint(ui::Tone::Ok, "ok")));
    ui::say(&format!("  Its credential is in {} (private). Turn the listener on with `tunlion set connect-ip on`.", path.display()));
    ui::say(&format!("  Give it a route: tunlion grant {id} route <cidr> --on <router device>"));
    ui::say("  To trust the router, pin its key: run `tunlion status --json` on the router and read datagrams.connect_ip.server_pin_sha256.");
    Ok(())
}

/// Write `data` to a new file readable by its owner only; an existing file is an error, never replaced.
fn write_new_private_blocking(path: &std::path::Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(path).with_context(|| format!("create {} (it must not exist already)", path.display()))?;
    f.write_all(data).with_context(|| format!("write {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_client_needs_one_plain_line_for_a_name() {
        assert_eq!(client_name(Some("  laptop ")).unwrap(), "laptop");
        assert!(client_name(None).is_err());
        assert!(client_name(Some("  ")).is_err());
        assert!(client_name(Some("a\nb")).is_err());
        assert!(client_name(Some(&"x".repeat(65))).is_err());
        for bad in ["../x", "a/b", "a\\b", "..", "."] {
            assert!(client_name(Some(bad)).is_err(), "{bad}");
        }
    }

    /// The file holds the key and says where the router's pin is read; it pins no key of this device.
    #[test]
    fn the_file_names_where_the_pin_is_read_and_holds_none() {
        let c = credential::new_client("x").unwrap();
        let t = credential_file("x", "abcd", 4437, &c);
        assert!(!t.contains("server-pin-sha256 "), "no pin value of the device that ran add");
        assert!(t.contains("datagrams.connect_ip.server_pin_sha256") && t.contains("PRIVATE KEY"));
    }

    /// The credential file never overwrites, and holds only the owner's permissions.
    #[test]
    fn the_credential_file_is_private_and_never_overwrites() {
        let dir = std::env::temp_dir().join(format!("addc-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("c.connect-ip");
        write_new_private_blocking(&p, b"one").unwrap();
        assert!(write_new_private_blocking(&p, b"two").is_err());
        assert_eq!(std::fs::read(&p).unwrap(), b"one");
        #[cfg(unix)]
        assert_eq!(std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&p).unwrap().permissions()) & 0o777, 0o600);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
