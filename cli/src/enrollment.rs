//! The enrolment command surface, lifted out of `main.rs`.
//!
//! `tunlion join` (join an owner's mesh with an invitation). The join
//! acknowledgement's persistence lives in
//! `filament_peerloop::recv::enrollment::persist_join_ack`, so the CLI and Core
//! run the same bound checks and write the local certificate last.
//!
//! One `tokio::spawn` lives here and is self-contained: the command owns its
//! event loop and spawns only owned values. No cfg branches, no test hooks, no
//! dlog.
use crate::shutdown;
use crate::ui;
use crate::{capability_list_summary, display_name, local_device_cert_path};
use anyhow::{Result, anyhow, bail};
use serde_json::{Value, json};

/// The warning for a join the owner filed under a different name than the one
/// asked for (None when it kept the name). The owner only does that when the
/// name is held by another key, which after a reset is this machine's own
/// stale record, so the way back names both commands, run on the owner.
pub(crate) fn renamed_note(asked: &str, stored: &str) -> Option<String> {
    let asked = crate::sanitize_device_name(asked);
    if asked.is_empty() || asked == stored {
        return None;
    }
    let (aw, sw) = (crate::refusal::word(&asked), crate::refusal::word(stored));
    Some(format!(
        "! asked to join as '{asked}', but the owner already holds another key under that name, so it filed this device as '{stored}'. If '{asked}' is this machine's old record, on the owner run: tunlion devices forget {aw} -y && tunlion devices rename {sw} {aw}"
    ))
}

pub(crate) async fn enroll_cmd(
    server: &str,
    inv: crate::ephemeral::Invitation,
    to_name: Option<String>,
    relay: bool,
    proposed_name: Option<&str>,
    json_output: bool,
) -> Result<()> {
    let lease = lease_from_env()?;
    if !json_output {
        ui::say(&format!(
            "{} invitation loaded (caps: {})",
            ui::paint(ui::Tone::Ok, ui::glyph_ok()),
            capability_list_summary(&inv.caps)
        ));
    }

    let transport_context = crate::transport_context::for_root(&crate::settings::config_dir())?;
    let overlay = filament_peerloop::recv::store::OverlayKey::new(
        crate::platform::Paths::config_path("overlay.ed25519"),
    );
    let cancel = filament_peerloop::driver::Cancellation::default();
    {
        let cancel = cancel.clone();
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            shutdown::arm_force_exit(130, shutdown::grace());
            cancel.cancel();
        });
    }
    let asked_name = proposed_name
        .map(str::to_string)
        .unwrap_or_else(display_name);
    let request = filament_peerloop::recv::join::JoinRequest {
        server: server.to_string(),
        invitation: inv.clone(),
        proposed_name: asked_name.clone(),
        peer_name: to_name,
        relay,
        lease,
        timeout: filament_peerloop::recv::join::JOIN_BUDGET,
        quiet: json_output,
    };
    let outcome = filament_peerloop::recv::join::drive(
        request,
        &crate::devices_store::store(),
        &overlay,
        transport_context,
        crate::host_impl::cli_log(),
        crate::host_impl::cli_host(),
        &cancel,
    )
    .await
    .map_err(|failure| anyhow!("{failure}"))?;

    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "verb": "join",
                "joined": true,
                "name": outcome.name,
                "devicePub": hex::encode(outcome.device_pub),
                "ceiling": outcome.ceiling,
                "expires": outcome.expires,
                "ephemeral": outcome.ephemeral,
                "persistsAcrossReconnect": true,
            }))?
        );
    } else {
        ui::say(&format!(
            "{} joined as '{}' with a persisted ceiling (device_pub: {})",
            ui::paint(ui::Tone::Ok, ui::glyph_ok()),
            outcome.name,
            hex::encode(outcome.device_pub)
        ));
    }
    // The owner files a new key under a free name when the one asked for is
    // held by another key (a stale record of this same machine, usually). Say
    // so, with the way back.
    if let Some(note) = proposed_name.and_then(|asked| renamed_note(asked, &outcome.name)) {
        ui::critical(&note);
    }
    // A signed own-device invitation: this device may take its owner's mesh
    // only if its person says yes here. Never under --json or in a pipe.
    if let Some(inviter) = outcome.own_inviter.filter(|_| !json_output && crate::interactive_allowed()) {
        crate::own_device::consent_and_record(&outcome.owner_name, inviter, filament_peerloop::own_enrol::ClaimedBy::Invitation)?;
    }
    Ok(())
}

/// `TUNLION_LEASE` (e.g. `120m`, `2h`): how long this box will exist, for a
/// CI job that joins with a runner invitation. The owner ends the box's access
/// at that point (or at the invitation's end, whichever is first) and removes
/// it from its device list. Unset means the owner's default lease.
pub(crate) const LEASE_ENV: &str = "TUNLION_LEASE";

fn lease_from_env() -> Result<Option<u64>> {
    match std::env::var(LEASE_ENV) {
        Ok(raw) if !raw.trim().is_empty() => parse_lease(raw.trim()).map(Some),
        _ => Ok(None),
    }
}

/// Parse a lease. Bounded like an invitation's own lifetime. Pure.
pub(crate) fn parse_lease(raw: &str) -> Result<u64> {
    let secs = crate::file_io::parse_mint_ttl(raw)
        .map_err(|e| anyhow!("{LEASE_ENV}={raw}: {e}"))?;
    if secs == 0 || secs > 30 * 24 * 3600 {
        bail!("{LEASE_ENV}={raw}: a lease must be between 1 second and 30 days");
    }
    Ok(secs)
}

/// Did this device join with an ephemeral (runner) invitation? Read from the
/// local certificate record `persist_join_ack` wrote.
pub(crate) fn joined_ephemeral() -> bool {
    std::fs::read_to_string(local_device_cert_path())
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .is_some_and(|record| record["ephemeral"].as_bool() == Some(true))
}

#[cfg(test)]
mod lease_tests {
    use super::parse_lease;

    #[test]
    fn a_lease_is_a_bounded_duration() {
        assert_eq!(parse_lease("120m").unwrap(), 7200);
        assert_eq!(parse_lease("2h").unwrap(), 7200);
        assert!(parse_lease("0s").is_err());
        assert!(parse_lease("31d").is_err());
        let err = parse_lease("soon").unwrap_err().to_string();
        assert!(err.contains("TUNLION_LEASE"), "{err}");
    }
}
