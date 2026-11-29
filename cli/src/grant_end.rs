//! `tunlion grant <device> <capability> --for <duration|never>`: set when
//! access that already exists ends.
//!
//! The rule is the design's "ends follows consent" (docs/design-relationship-ux.md
//! 1.2, and the UI handoff: Ends is Tomorrow / a date / Never, and a later end
//! becomes an ask):
//!
//! * An EARLIER end narrows, and narrowing is unilateral: it applies at once,
//!   on every path that reads the end.
//! * A LATER end, or no end, widens. It applies when this device owns the
//!   access being granted, because then this write IS the grantor's consent.
//!   That is every local `grant <device> <capability> --for`: the access is to
//!   this machine.
//! * With `--on <target>` the owner key writes about access to ANOTHER device.
//!   The owner may shorten what it granted there, but a later end is the
//!   target's to give, so it is refused as needing that device's consent and
//!   nothing is changed.
//!
//! Where an end lives, by kind of device:
//!
//! * A pair or fleet device: per capability, in the record's `capExpires` (what
//!   the pair gate and the live cut read) and, for a certified peer on the
//!   owner device, in the owner-signed grant op (what the capability gate
//!   reads). Both are rewritten, and an earlier end is checked against the
//!   evaluator so no other live grant keeps the capability past it.
//! * An invited (delegated) device: its invitation has ONE end for everything
//!   it allows (`principalExpires`). That is the end the gate, the live cut and
//!   certificate renewal already read since #415, so moving it moves them all.
//! * `--on`: the per-grant `expires` of the owner-authored fleet grant, which
//!   the target checks on every decision once the next set reaches it.
use anyhow::Result;
use serde_json::{json, Value};

use crate::capability::CapOpKind;
use crate::exit_codes::{err, ExitKind};
use filament_peerloop::consent::format_approval_expiry;

/// The refusal for a later end through `--on`, worded as the owner chose.
pub(crate) const TARGET_DECIDES: &str = "the target decides; nothing changed";

/// The refusal when an invitation's access has already run out (its end, its
/// certificate, or a lapse), on the CLI and through the dashboard's extend.
pub(crate) const INVITATION_ENDED: &str = "this invitation has ended; send a new code";

/// What a partly written end says. Retrying is safe: every write sets the
/// same end again.
pub(crate) const PARTLY_APPLIED: &str = "the new end was only partly applied; run the same command again";

/// `--for` changes only the end of access that exists now. Pure.
pub(crate) fn no_access_message(device: &str, cap: &str) -> String {
    format!("{device} has no {cap} access to extend; grant it first")
}

/// What an invitation end does, said before it is written. One end covers
/// everything the invitation allows, so the line says "all".
pub(crate) fn invitation_preface(device: &str, c: Change, t: u64) -> String {
    let at = format_approval_expiry(t);
    match c {
        Change::Earlier => format!("Ends all of {device}'s access at {at}"),
        Change::Same | Change::Later => format!("Extends all of {device}'s access to {at}"),
    }
}

/// What `--for` asked for: an end at a time, or no end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum End {
    At(u64),
    Never,
}

impl End {
    pub(crate) fn at(self) -> Option<u64> {
        match self {
            End::At(t) => Some(t),
            End::Never => None,
        }
    }
}

/// `--for` as an end: `never` (no end time), or a duration from now in the
/// same syntax as `requests approve --for` (30m, 1h, 7d).
pub(crate) fn parse_end(raw: &str, now: u64) -> Result<End> {
    if raw.trim().eq_ignore_ascii_case("never") {
        return Ok(End::Never);
    }
    let secs = crate::file_io::parse_duration_secs(raw)
        .map_err(|e| err(ExitKind::Usage, format!("{e}; or `never` for no end time")))?;
    Ok(End::At(now.saturating_add(secs)))
}

/// How a new end compares with the one in force. `current` None means the
/// access has no end now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Change {
    Earlier,
    Same,
    Later,
}

pub(crate) fn change(current: Option<u64>, new: End) -> Change {
    match (current, new) {
        (None, End::Never) => Change::Same,
        (None, End::At(_)) => Change::Earlier,
        (Some(_), End::Never) => Change::Later,
        (Some(c), End::At(t)) if t < c => Change::Earlier,
        (Some(c), End::At(t)) if t == c => Change::Same,
        (Some(_), End::At(_)) => Change::Later,
    }
}

/// May this write take effect, or does it need the consent of the device that
/// owns the access? `owns_access` is true when that device is this one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    Apply,
    Ask,
}

pub(crate) fn verdict(owns_access: bool, c: Change) -> Verdict {
    if owns_access || c != Change::Later {
        Verdict::Apply
    } else {
        Verdict::Ask
    }
}

fn when(end: End) -> String {
    match end {
        End::At(t) => format!("until {}", format_approval_expiry(t)),
        End::Never => "with no end time".to_string(),
    }
}

/// The local form: this device owns the access, so every end applies.
pub(crate) async fn grant_end_cmd(device: &str, spec: &str, end: End) -> Result<()> {
    crate::dispatch::validate_grant_spec(spec).map_err(crate::dispatch::grant_usage)?;
    if spec.contains(':') {
        crate::bail_usage!(
            "--for sets when a capability on this device ends; '{spec}' names a resource, which has no end of its own here. Grant it without --for"
        );
    }
    let cap = crate::capability::canonical_capability(spec).map_err(crate::dispatch::grant_usage)?;
    let arr: Vec<Value> = std::fs::read_to_string(crate::devices_path())
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();
    let Some(record) = arr.iter().find(|d| d["name"].as_str() == Some(device)).cloned() else {
        return Err(err(
            ExitKind::UnknownDevice,
            format!("no known device named '{device}', run `tunlion devices` to see who you've paired"),
        ));
    };
    let now = crate::capability::now_secs();
    if record["principalKind"].as_str() == Some("delegated") {
        return invitation_end(device, &cap, &record, end, now);
    }
    if cap == "transfer" {
        crate::bail_usage!(
            "file transfer comes with the pairing and has no end of its own. To stop it, run `tunlion demote {} --to cut`",
            crate::refusal::word(device)
        );
    }
    let signing_key = crate::identity::UserKey::load(&crate::platform::PlatformKeyStore).ok().flatten();
    let cert = crate::device_cert_for(device);
    let config_dir = crate::settings::config_dir();
    let mut store = crate::capability::load_cap_store(&config_dir);

    // Only the END of access that exists now changes. A deny recorded here
    // (`revoke`) is a decision this command never touches, and access that is
    // not there is granted with `grant`, not extended into being.
    let recorded = crate::device_caps::device_caps(device).is_some_and(|c| c.iter().any(|g| g == &cap));
    let effective = crate::capability::evaluation_cap_store(&config_dir);
    let signed_now = cert.as_ref().is_some_and(|c| {
        crate::capability::fleet_inputs_in(&effective, "self", &cap, Some(&c.device_pub), Some(&c.user_pub), None, now).1
    });
    if crate::device_caps::device_capability_denied(device, &cap) || !(recorded || signed_now) {
        return Err(err(ExitKind::Usage, no_access_message(device, &cap)));
    }
    if let (Some(cert), Some(_)) = (&cert, end.at()) {
        // A same-owner Proven device gets the scoped defaults (mount) with no
        // grant at all, so an end on one would print and change nothing.
        let mine = crate::conn::owner_pub_for_resources().is_some_and(|o| o == cert.user_pub);
        if mine && crate::capability::is_scoped_default_action(&cap) {
            crate::bail_usage!(
                "'{cap}' is a default for your own devices, so it has no end of its own on '{device}'. To stop it, run `tunlion revoke {} {cap}`",
                crate::refusal::word(device)
            );
        }
        // A joined device can hold an owner grant for this peer (`grant --on`).
        // A local end cannot shorten it; say so rather than claim it applied.
        if crate::devices_store::store().fleet_grant_held(&cert.device_pub, &cap, now) {
            return Err(err(
                ExitKind::Denied,
                format!(
                    "your owner key also grants '{cap}' to '{device}' here, and a local end cannot shorten that grant. \
                     Nothing was changed. Shorten it on the owner device (`tunlion grant {} {cap} --on <this device> --for ...`), \
                     or stop it here with `tunlion revoke {} {cap}`",
                    crate::refusal::word(device),
                    crate::refusal::word(device)
                ),
            ));
        }
    }

    // The owner-signed half is computed in memory first: if an earlier end
    // cannot be made true there, nothing at all is written.
    let mut signed_store = None;
    if let (Some(user_key), Some(cert)) = (&signing_key, &cert) {
        if cert.verify(crate::identity::now_secs()).is_err() {
            return Err(anyhow::anyhow!(
                "peer identity cert for '{device}' is expired; re-pair to refresh it"
            ));
        }
        let op_expires = end.at().unwrap_or_else(|| now.saturating_add(90 * 24 * 3600));
        rebound_signed_grant(&mut store, user_key, cert.device_pub, &cap, op_expires, now)?;
        if let End::At(t) = end {
            if granted_after(&store, cert, &cap, t) {
                return Err(err(
                    ExitKind::Denied,
                    format!(
                        "another grant (a user-wide or tag grant) still gives '{device}' '{cap}' after {}, so this end would not hold. \
                         Nothing was changed. Remove that grant first, for example `tunlion revoke {} {cap} --user`",
                        format_approval_expiry(t),
                        crate::refusal::word(device)
                    ),
                ));
            }
        }
        signed_store = Some(store);
    }
    let record_end = record["capExpires"][cap.as_str()].as_u64();
    let earlier = change(record_end, end) == Change::Earlier;
    write_end(&mut FileStores { config_dir }, device, &cap, end, earlier, signed_store.as_deref())?;
    #[cfg(feature = "ssh-server")]
    if cap == "shell" {
        crate::sshd::arm_ssh_ca_for_serving().await;
    }
    crate::outln!("'{device}' can use '{cap}' on this device {}.", when(end));
    if end.at().is_some() {
        crate::ui::say(&crate::ui::paint(
            crate::ui::Tone::Dim,
            "  every new open checks it, and a session still open then is closed",
        ));
    }
    Ok(())
}

/// The writes an end makes, behind a seam so their order and a failure part
/// way are tested.
pub(crate) trait EndStores {
    fn save_signed(&mut self, store: &[Value]) -> Result<()>;
    fn set_record_end(&mut self, device: &str, cap: &str, end: Option<u64>) -> Result<()>;
    fn mark_signed(&mut self, device: &str, cap: &str) -> Result<()>;
}

struct FileStores {
    config_dir: std::path::PathBuf,
}

impl EndStores for FileStores {
    fn save_signed(&mut self, store: &[Value]) -> Result<()> {
        crate::capability::save_and_list_revoked(store, &self.config_dir)
            .map(|_| ())
            .map_err(|e| anyhow::anyhow!("save cap store: {e}"))
    }
    fn set_record_end(&mut self, device: &str, cap: &str, end: Option<u64>) -> Result<()> {
        crate::with_devices_mut(|arr| set_cap_end_in(arr, device, cap, end))
    }
    fn mark_signed(&mut self, device: &str, cap: &str) -> Result<()> {
        crate::device_caps::mark_bounded_cap_source(device, cap, "signed")
    }
}

/// Write a new end to the device record and the owner-signed store, then the
/// record's note that a signed grant backs it.
///
/// Every gate reads the EARLIER of the two ends (the record's end clamps the
/// signed store's, and a signed-backed record end needs the signed grant
/// live), so the order is chosen to keep the earlier end the new one's lower
/// bound at every step: an earlier end goes to the record first, a later one
/// (or none) to the signed store first. A failure part way therefore never
/// leaves more access than either the old end or the new one. Every step sets
/// the same end, so running the command again finishes the job. A failure
/// before anything was written is the plain error; after the first write it
/// says the end was only partly applied.
pub(crate) fn write_end(
    w: &mut dyn EndStores,
    device: &str,
    cap: &str,
    end: End,
    earlier: bool,
    signed: Option<&[Value]>,
) -> Result<()> {
    let mut wrote = false;
    let mut step = |w: &mut dyn EndStores, record: bool| -> Result<()> {
        let r = if record {
            w.set_record_end(device, cap, end.at())
        } else if let Some(store) = signed {
            w.save_signed(store)
        } else {
            return Ok(());
        };
        match r {
            Ok(()) => {
                wrote = true;
                Ok(())
            }
            Err(e) if wrote => Err(anyhow::anyhow!("{PARTLY_APPLIED} ({e})")),
            Err(e) => Err(e),
        }
    };
    step(w, earlier)?;
    step(w, !earlier)?;
    if signed.is_some() && end.at().is_some() {
        w.mark_signed(device, cap)
            .map_err(|e| anyhow::anyhow!("{PARTLY_APPLIED} ({e})"))?;
    }
    Ok(())
}

/// Set the end of `cap` on the record. The capability must already be on the
/// record; nothing else is changed (the deny list in particular).
pub(crate) fn set_cap_end_in(arr: &mut [Value], device: &str, cap: &str, end: Option<u64>) -> Result<()> {
    let Some(rec) = arr.iter_mut().find(|d| d["name"].as_str() == Some(device)) else {
        anyhow::bail!("no known device named '{device}'");
    };
    let obj = rec.as_object_mut().ok_or_else(|| anyhow::anyhow!("invalid device record"))?;
    let has = obj
        .get("caps")
        .and_then(|c| c.as_array())
        .is_some_and(|c| c.iter().any(|g| g.as_str() == Some(cap)));
    let mut expires = obj.get("capExpires").and_then(|v| v.as_object()).cloned().unwrap_or_default();
    let mut sources = obj.get("capSources").and_then(|v| v.as_object()).cloned().unwrap_or_default();
    if !has {
        // Signed-only access (no record grant): nothing on the record to move.
        expires.remove(cap);
        sources.remove(cap);
    } else if let Some(t) = end {
        expires.insert(cap.to_string(), json!(t));
        sources.insert(cap.to_string(), json!("legacy"));
    } else {
        expires.remove(cap);
        sources.remove(cap);
    }
    obj.insert("capExpires".into(), json!(expires));
    obj.insert("capSources".into(), json!(sources));
    Ok(())
}

/// Replace every owner-signed grant op for (this owner, "self", this device)
/// so `cap` ends at `expires`, keeping each other capability those ops carried
/// at its own end.
///
/// Entries are keyed by target, not by capability, and the bounded-grant writer
/// appends a second entry for the same key, so overwriting one entry could
/// leave a longer one behind that still authorizes: the evaluator allows on ANY
/// live match. The key is tombstoned first (that removes every entry), then
/// the capability is granted with its new end above the tombstone, then the
/// other capabilities are re-issued with their old ends.
pub(crate) fn rebound_signed_grant(
    store: &mut Vec<Value>,
    user_key: &crate::identity::UserKey,
    device_pub: [u8; 32],
    cap: &str,
    expires: u64,
    now: u64,
) -> Result<()> {
    let header = crate::device_caps::ensure_self_header(store, user_key)?;
    let target = crate::capability::CapTarget::Device(device_pub);
    let target = (target.kind_byte(), target.target_bytes());
    let (grantor_hex, target_hex) = (hex::encode(user_key.public_key_bytes()), hex::encode(target.1));
    let mut keep: Vec<(Vec<String>, u64)> = Vec::new();
    let mut any = false;
    for e in store.iter() {
        let is_key = e["grantor"].as_str() == Some(grantor_hex.as_str())
            && e["resource"].as_str() == Some("self")
            && e["targetKind"].as_u64() == Some(target.0 as u64)
            && e["target"].as_str() == Some(target_hex.as_str());
        if !is_key {
            continue;
        }
        any = true;
        let exp = e["expires"].as_u64().unwrap_or(0);
        if e["type"].as_str() != Some("cap_grant") || !crate::capability::grant_active(exp, now) {
            continue;
        }
        let others: Vec<String> = e["permissions"]
            .as_array()
            .map(|p| p.iter().filter_map(|c| c.as_str()).filter(|c| *c != cap).map(str::to_string).collect())
            .unwrap_or_default();
        if !others.is_empty() {
            keep.push((others, exp));
        }
    }
    let sign = |store: &[Value], kind, perms: Vec<String>, exp| {
        crate::device_caps::sign_next_cap_op(store, user_key, kind, target, "self", perms, exp)
    };
    if any {
        let tomb = sign(store, CapOpKind::Revoke, vec![cap.to_string()], now.saturating_add(90 * 24 * 3600));
        crate::capability::apply_cap_op(store, &header, &tomb, now)?;
    }
    let grant = sign(store, CapOpKind::Grant, vec![cap.to_string()], expires);
    crate::capability::apply_cap_op(store, &header, &grant, now)?;
    for (perms, exp) in keep {
        // Validated like every other op, then kept beside the new grant: one
        // op has one end, so capabilities with different ends need two.
        let op = sign(store, CapOpKind::Grant, perms, exp);
        crate::capability::apply_cap_op_alongside(store, &header, &op, now)?;
    }
    Ok(())
}

/// Does any owner-signed grant in `store` (device, user-wide or tag) still
/// authorize `cap` for this peer one second after `t`?
pub(crate) fn granted_after(store: &[Value], cert: &crate::identity::DeviceCert, cap: &str, t: u64) -> bool {
    crate::capability::fleet_inputs_in(
        store,
        "self",
        cap,
        Some(&cert.device_pub),
        Some(&cert.user_pub),
        None,
        t.saturating_add(1),
    )
    .1
}

/// An invited device: move its invitation end. One end covers everything the
/// invitation allows, so the capability named must be inside it.
fn invitation_end(device: &str, cap: &str, record: &Value, end: End, now: u64) -> Result<()> {
    let w = crate::refusal::word(device);
    if crate::device_caps::device_capability_denied(device, cap) {
        return Err(err(ExitKind::Usage, no_access_message(device, cap)));
    }
    let access = crate::identity_state::delegated_access_from_record(record);
    let ceiling = access.as_ref().map(|a| a.ceiling.clone()).unwrap_or_default();
    if !ceiling.iter().any(|c| c.eq_ignore_ascii_case(cap)) {
        return Err(err(
            ExitKind::Denied,
            format!(
                "{cap} is outside {device}'s invitation ceiling ({}). An end can only be set on what the invitation allows.",
                ceiling.join(", ")
            ),
        ));
    }
    if let Some(bar) = crate::request_bar(device) {
        use filament_peerloop::consent::RequestBar;
        let msg = match bar {
            RequestBar::Revoked => format!("'{device}' is revoked here; a new end cannot let it back in. To restore it, run `tunlion promote {w}`"),
            RequestBar::Expired(at) => format!(
                "{INVITATION_ENDED} ('{device}''s access ended {}). A new end cannot bring it back: `tunlion add --for {w}`",
                format_approval_expiry(at)
            ),
            RequestBar::Forgotten => format!("'{device}' is no longer paired here"),
        };
        return Err(err(ExitKind::Denied, msg));
    }
    let End::At(t) = end else {
        crate::bail_usage!(
            "'{device}' was invited, and an invitation always has an end. Pick one, for example `--for 30d`"
        );
    };
    let current = record["principalExpires"].as_u64();
    let c = change(current, end);
    // Said before acting: the one end moves everything the invitation allows.
    crate::outln!("{} ({} on this device).", invitation_preface(device, c, t), ceiling.join(", "));
    set_invitation_end(device, t)?;
    match c {
        Change::Earlier => crate::ui::say(&crate::ui::paint(
            crate::ui::Tone::Dim,
            "  every new open checks it, and a session still open then is closed",
        )),
        Change::Later => crate::ui::say(&crate::ui::paint(
            crate::ui::Tone::Dim,
            "  its certificate is renewed up to the new end while it stays in touch",
        )),
        Change::Same => {}
    }
    let _ = now;
    Ok(())
}

/// Write the invitation end on the record. Pure over the array, for tests.
pub(crate) fn set_invitation_end_in(arr: &mut [Value], device: &str, t: u64) -> Result<()> {
    let Some(rec) = arr.iter_mut().find(|d| d["name"].as_str() == Some(device)) else {
        anyhow::bail!("no known device named '{device}'");
    };
    if rec["principalKind"].as_str() != Some("delegated") {
        anyhow::bail!("'{device}' was not invited");
    }
    rec["principalExpires"] = json!(t);
    Ok(())
}

fn set_invitation_end(device: &str, t: u64) -> Result<()> {
    crate::with_devices_mut(|arr| set_invitation_end_in(arr, device, t))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn earlier_later_and_never_compare_against_the_end_in_force() {
        // An end in force at 1000.
        assert_eq!(change(Some(1000), End::At(500)), Change::Earlier);
        assert_eq!(change(Some(1000), End::At(1000)), Change::Same);
        assert_eq!(change(Some(1000), End::At(2000)), Change::Later);
        assert_eq!(change(Some(1000), End::Never), Change::Later, "no end is later than any end");
        // No end in force.
        assert_eq!(change(None, End::At(500)), Change::Earlier);
        assert_eq!(change(None, End::Never), Change::Same);
    }

    #[test]
    fn only_a_later_end_on_someone_elses_access_needs_their_consent() {
        for c in [Change::Earlier, Change::Same, Change::Later] {
            assert_eq!(verdict(true, c), Verdict::Apply, "the device that owns the access decides: {c:?}");
        }
        assert_eq!(verdict(false, Change::Earlier), Verdict::Apply, "narrowing is unilateral");
        assert_eq!(verdict(false, Change::Same), Verdict::Apply);
        assert_eq!(verdict(false, Change::Later), Verdict::Ask);
    }

    #[test]
    fn an_invitation_end_says_it_moves_all_access_first() {
        let t = 1_800_000_000;
        let at = format_approval_expiry(t);
        assert_eq!(invitation_preface("dana", Change::Later, t), format!("Extends all of dana's access to {at}"));
        assert_eq!(invitation_preface("dana", Change::Same, t), format!("Extends all of dana's access to {at}"));
        assert_eq!(invitation_preface("dana", Change::Earlier, t), format!("Ends all of dana's access at {at}"));
        assert_eq!(INVITATION_ENDED, "this invitation has ended; send a new code");
        assert_eq!(TARGET_DECIDES, "the target decides; nothing changed");
    }

    #[test]
    fn the_record_end_moves_and_the_deny_list_is_never_written() {
        let mut arr = vec![json!({"name": "pal", "caps": ["transfer", "mount"], "deniedCaps": ["shell"],
            "capExpires": {"mount": 5}, "capSources": {"mount": "signed"}})];
        set_cap_end_in(&mut arr, "pal", "mount", Some(99)).unwrap();
        assert_eq!(arr[0]["capExpires"]["mount"], 99);
        set_cap_end_in(&mut arr, "pal", "mount", None).unwrap();
        assert!(arr[0]["capExpires"].get("mount").is_none(), "never clears the end");
        assert!(arr[0]["capSources"].get("mount").is_none());
        // A capability the record does not hold is not added.
        set_cap_end_in(&mut arr, "pal", "shell", Some(99)).unwrap();
        assert_eq!(arr[0]["caps"], json!(["transfer", "mount"]));
        assert!(arr[0]["capExpires"].get("shell").is_none());
        assert_eq!(arr[0]["deniedCaps"], json!(["shell"]), "the deny list is left alone");
        assert!(set_cap_end_in(&mut arr, "nobody", "mount", None).is_err());
        assert_eq!(no_access_message("laptop", "shell"), "laptop has no shell access to extend; grant it first");
    }

    /// Records each write in order and fails the one at `fail_at`.
    struct Fake {
        log: Vec<&'static str>,
        fail_at: Option<&'static str>,
    }
    impl EndStores for Fake {
        fn save_signed(&mut self, _: &[Value]) -> Result<()> {
            self.step("signed")
        }
        fn set_record_end(&mut self, _: &str, _: &str, _: Option<u64>) -> Result<()> {
            self.step("record")
        }
        fn mark_signed(&mut self, _: &str, _: &str) -> Result<()> {
            self.step("mark")
        }
    }
    impl Fake {
        fn step(&mut self, s: &'static str) -> Result<()> {
            if self.fail_at == Some(s) {
                anyhow::bail!("injected {s} failure");
            }
            self.log.push(s);
            Ok(())
        }
    }

    #[test]
    fn the_earlier_end_is_written_first_and_a_partial_write_says_so() {
        let store = vec![json!({})];
        let run = |fail_at, signed: bool, end, earlier| {
            let mut f = Fake { log: vec![], fail_at };
            let r = write_end(&mut f, "pal", "mount", end, earlier, signed.then_some(store.as_slice()));
            (f.log, r.err().map(|e| e.to_string()))
        };
        // An earlier end narrows through the record first; a later one widens
        // the signed store first. Either way the record end, which clamps the
        // signed one, is never ahead of what was asked.
        assert_eq!(run(None, true, End::At(5), true), (vec!["record", "signed", "mark"], None));
        assert_eq!(run(None, true, End::At(5), false), (vec!["signed", "record", "mark"], None));
        assert_eq!(run(None, true, End::Never, false), (vec!["signed", "record"], None));
        assert_eq!(run(None, false, End::At(5), true), (vec!["record"], None));
        // Nothing written yet: the plain error, nothing about a partial end.
        for (fail, earlier) in [("record", true), ("signed", false)] {
            let (log, e) = run(Some(fail), true, End::At(5), earlier);
            assert!(log.is_empty());
            assert!(!e.unwrap().contains(PARTLY_APPLIED), "{fail}");
        }
        let (log, e) = run(Some("record"), false, End::At(5), false);
        assert!(log.is_empty());
        assert!(!e.unwrap().contains(PARTLY_APPLIED));
        // After the first write: it says so, and says to run it again.
        for (fail, earlier, first) in [("signed", true, "record"), ("record", false, "signed"), ("mark", true, "record")] {
            let (log, e) = run(Some(fail), true, End::At(5), earlier);
            assert_eq!(log[0], first);
            let e = e.unwrap();
            assert!(e.contains("the new end was only partly applied; run the same command again"), "{fail}: {e}");
        }
    }

    #[test]
    fn a_grant_alongside_is_checked_like_any_other() {
        let uk = owner();
        let now = crate::capability::now_secs();
        let dev = [0x11; 32];
        let mut store = store_with(&uk, dev, "shell", now + 60, now);
        let hdr = crate::device_caps::ensure_self_header(&mut store, &uk).unwrap();
        let t = crate::capability::CapTarget::Device(dev);
        let op = crate::device_caps::sign_next_cap_op(
            &store, &uk, CapOpKind::Grant, (t.kind_byte(), t.target_bytes()), "self", vec!["mount".into()], now + 600,
        );
        // A replay at or below the key's newest version is refused.
        let mut stale = op.clone();
        stale.version = 1;
        stale.sig = crate::capability::sign_cap_op(&stale, uk.keypair());
        assert!(crate::capability::apply_cap_op_alongside(&mut store, &hdr, &stale, now).is_err());
        // A forged signature is refused.
        let mut forged = op.clone();
        forged.sig = [0u8; 64];
        assert!(crate::capability::apply_cap_op_alongside(&mut store, &hdr, &forged, now).is_err());
        crate::capability::apply_cap_op_alongside(&mut store, &hdr, &op, now).unwrap();
        let user = uk.public_key_bytes();
        assert!(allowed(&store, dev, user, "shell", now + 30), "the first grant stays");
        assert!(allowed(&store, dev, user, "mount", now + 300));
    }

    #[test]
    fn for_takes_the_approve_durations_and_never() {
        assert_eq!(parse_end("1h", 100).unwrap(), End::At(3700));
        assert_eq!(parse_end("7d", 0).unwrap(), End::At(7 * 86400));
        assert_eq!(parse_end("never", 5).unwrap(), End::Never);
        assert_eq!(parse_end("Never", 5).unwrap(), End::Never);
        for bad in ["", "0h", "forever", "1y", "-1h", "1.5h"] {
            assert!(parse_end(bad, 0).is_err(), "{bad}");
        }
    }

    fn owner() -> crate::identity::UserKey {
        crate::identity::UserKey::from_seed(&[7u8; 32]).unwrap()
    }

    fn allowed(store: &[Value], dev: [u8; 32], user: [u8; 32], cap: &str, at: u64) -> bool {
        crate::capability::fleet_inputs_in(store, "self", cap, Some(&dev), Some(&user), None, at).1
    }

    fn store_with(uk: &crate::identity::UserKey, dev: [u8; 32], cap: &str, exp: u64, now: u64) -> Vec<Value> {
        let mut store = Vec::new();
        let hdr = crate::device_caps::ensure_self_header(&mut store, uk).unwrap();
        let t = crate::capability::CapTarget::Device(dev);
        let op = crate::device_caps::sign_next_cap_op(
            &store, uk, CapOpKind::Grant, (t.kind_byte(), t.target_bytes()), "self", vec![cap.into()], exp,
        );
        crate::capability::apply_cap_op(&mut store, &hdr, &op, now).unwrap();
        store
    }

    #[test]
    fn an_earlier_end_stops_the_signed_grant_at_that_end() {
        let uk = owner();
        let (dev, user) = ([0x11; 32], uk.public_key_bytes());
        let now = crate::capability::now_secs();
        let mut store = store_with(&uk, dev, "shell", now + 90 * 86400, now);
        assert!(allowed(&store, dev, user, "shell", now + 86400));
        rebound_signed_grant(&mut store, &uk, dev, "shell", now + 60, now).unwrap();
        assert!(allowed(&store, dev, user, "shell", now + 30), "still allowed before the new end");
        assert!(!allowed(&store, dev, user, "shell", now + 61), "the old 90-day grant must not survive");
        assert!(!allowed(&store, dev, user, "shell", now + 86400));
    }

    #[test]
    fn a_later_end_and_never_extend_the_signed_grant() {
        let uk = owner();
        let (dev, user) = ([0x11; 32], uk.public_key_bytes());
        let now = crate::capability::now_secs();
        let mut store = store_with(&uk, dev, "shell", now + 60, now);
        rebound_signed_grant(&mut store, &uk, dev, "shell", now + 3600, now).unwrap();
        assert!(allowed(&store, dev, user, "shell", now + 120));
        assert!(!allowed(&store, dev, user, "shell", now + 3601));
        // never: the same 90-day op a plain grant writes.
        rebound_signed_grant(&mut store, &uk, dev, "shell", now + 90 * 86400, now).unwrap();
        assert!(allowed(&store, dev, user, "shell", now + 30 * 86400));
    }

    #[test]
    fn a_second_entry_for_the_device_cannot_outlive_the_earlier_end() {
        // The bounded-approval writer appends; a longer appended entry used to
        // be able to keep authorizing after the first one was overwritten.
        let uk = owner();
        let (dev, user) = ([0x11; 32], uk.public_key_bytes());
        let now = crate::capability::now_secs();
        let mut store = store_with(&uk, dev, "mount", now + 1000, now);
        let t = crate::capability::CapTarget::Device(dev);
        for (perms, exp) in [(vec!["shell".to_string()], now + 90 * 86400)] {
            let op = crate::device_caps::sign_next_cap_op(
                &store, &uk, CapOpKind::Grant, (t.kind_byte(), t.target_bytes()), "self", perms, exp,
            );
            let mut v = op.to_json();
            v["type"] = json!("cap_grant");
            store.push(v);
        }
        rebound_signed_grant(&mut store, &uk, dev, "shell", now + 60, now).unwrap();
        assert!(!allowed(&store, dev, user, "shell", now + 61), "appended shell entry outlived the end");
        assert!(allowed(&store, dev, user, "mount", now + 500), "mount keeps its own end");
        assert!(!allowed(&store, dev, user, "mount", now + 1001));
        // Exactly one live entry for this device carries shell, and it ends at
        // the new end; the entries placed alongside never carry it, and
        // nothing from before the tombstone is left to match.
        let key = hex::encode(dev);
        let for_dev: Vec<&Value> = store
            .iter()
            .filter(|e| e["type"].as_str() == Some("cap_grant") && e["target"].as_str() == Some(key.as_str()))
            .collect();
        let with_shell: Vec<&&Value> = for_dev
            .iter()
            .filter(|e| e["permissions"].as_array().unwrap().iter().any(|p| p.as_str() == Some("shell")))
            .collect();
        assert_eq!(with_shell.len(), 1, "{for_dev:?}");
        assert_eq!(with_shell[0]["expires"].as_u64(), Some(now + 60));
        let shell_version = with_shell[0]["version"].as_u64().unwrap();
        for e in &for_dev {
            assert!(e["version"].as_u64().unwrap() >= shell_version, "an entry older than the new grant survived: {e}");
        }
    }

    #[test]
    fn a_user_wide_grant_is_reported_as_outliving_the_end() {
        let uk = owner();
        let now = crate::capability::now_secs();
        let cert = crate::identity::DeviceCert::certify(&uk, [0x11; 32], now, 86400).unwrap();
        let mut store = store_with(&uk, cert.device_pub, "shell", now + 90 * 86400, now);
        let hdr = crate::device_caps::ensure_self_header(&mut store, &uk).unwrap();
        let ut = crate::capability::CapTarget::User(cert.user_pub);
        let op = crate::device_caps::sign_next_cap_op(
            &store, &uk, CapOpKind::Grant, (ut.kind_byte(), ut.target_bytes()), "self", vec!["shell".into()], now + 90 * 86400,
        );
        crate::capability::apply_cap_op(&mut store, &hdr, &op, now).unwrap();
        rebound_signed_grant(&mut store, &uk, cert.device_pub, "shell", now + 60, now).unwrap();
        assert!(granted_after(&store, &cert, "shell", now + 60), "the user-wide grant must be caught");
        let plain = store_with(&uk, cert.device_pub, "shell", now + 60, now);
        assert!(!granted_after(&plain, &cert, "shell", now + 60));
    }

    #[test]
    fn an_invitation_end_moves_the_deadline_the_gate_reads() {
        let now = 1_800_000_000u64;
        let mut arr = vec![json!({
            "name": "guest", "principalKind": "delegated", "principalCeiling": ["shell", "transfer"],
            "principalExpires": now + 600,
        })];
        // A certificate that outlives every end below, so the invitation end
        // is the clock that binds.
        let cert = crate::identity::DeviceCert::certify(&owner(), [1u8; 32], now, 86400).unwrap();
        let deadline = |arr: &[Value]| {
            let mut r = arr[0].clone();
            r["deviceCert"] = cert.to_json();
            crate::identity_state::delegated_access_from_record(&r).unwrap().deadline
        };
        assert_eq!(deadline(&arr), now + 600);
        set_invitation_end_in(&mut arr, "guest", now + 60).unwrap();
        assert_eq!(deadline(&arr), now + 60, "an earlier end is the deadline at once");
        set_invitation_end_in(&mut arr, "guest", now + 3600).unwrap();
        assert_eq!(deadline(&arr), now + 3600);
        let mut pair = vec![json!({"name": "pal", "caps": ["shell"]})];
        assert!(set_invitation_end_in(&mut pair, "pal", now).is_err(), "only an invited record has an invitation end");
    }
}
