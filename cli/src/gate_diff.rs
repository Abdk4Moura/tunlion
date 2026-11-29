//! `tunlion debug gate-diff`: a read-only dry run of the earliest-end rule.
//!
//! For every device record with a certificate, and every capability its record
//! or a signed grant for its key names, it evaluates the two places a gate reads
//! an end, the device record and the signed capability store, under the rule
//! before the earliest-end change and under the current one, and prints every
//! device and capability where the answer now or the signed end differs.
//!
//! It only reads `devices.json` and `caps.json`. It writes nothing, restarts
//! nothing and asks the daemon nothing, so it is safe to run on a live machine
//! before deploying.
use anyhow::Result;
use serde_json::{json, Value};
use std::path::Path;

/// One device and capability, before and after.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Row {
    pub device: String,
    pub cap: String,
    /// The record allows it now: before / after.
    pub record: (bool, bool),
    /// The signed store allows it now: before / after.
    pub signed: (bool, bool),
    /// The latest end of a signed grant for this device and capability:
    /// before / after (None: no such grant).
    pub signed_end: (Option<u64>, Option<u64>),
    /// The record's own end for the capability, if it has one.
    pub record_end: Option<u64>,
}

impl Row {
    pub(crate) fn differs(&self) -> bool {
        self.record.0 != self.record.1 || self.signed.0 != self.signed.1 || self.signed_end.0 != self.signed_end.1
    }
}

/// The record's capabilities under the rule before: the stored list less any
/// `capExpires` entry that has passed. Pure.
fn record_caps_before(d: &Value, now: u64) -> Vec<String> {
    let mut caps: Vec<String> = match d.get("caps").and_then(|c| c.as_array()) {
        Some(list) => list.iter().filter_map(|c| c.as_str().map(String::from)).collect(),
        None => vec!["transfer".to_string()],
    };
    if let Some(expiries) = d.get("capExpires").and_then(|v| v.as_object()) {
        caps.retain(|cap| {
            expiries
                .get(cap)
                .and_then(|v| v.as_u64())
                .map(|e| crate::capability::grant_active(e, now))
                .unwrap_or(true)
        });
    }
    caps
}

/// The latest end among grants naming `device` that carry `cap`. Pure.
fn latest_device_end(store: &[Value], device: &[u8; 32], cap: &str) -> Option<u64> {
    let target = hex::encode(device);
    store
        .iter()
        .filter(|e| {
            e.get("type").and_then(|v| v.as_str()) == Some("cap_grant")
                && e["targetKind"].as_u64() == Some(0x01)
                && e["target"].as_str() == Some(target.as_str())
                && e["permissions"].as_array().is_some_and(|p| p.iter().any(|c| c.as_str() == Some(cap)))
        })
        .filter_map(|e| e["expires"].as_u64())
        .max()
}

/// Every device and capability in `config_dir`, evaluated at `now`. Reads only.
pub(crate) fn rows_at(config_dir: &Path, now: u64) -> Vec<Row> {
    let devices_path = config_dir.join("devices.json");
    let records: Vec<Value> = std::fs::read_to_string(&devices_path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();
    let raw = crate::capability::load_cap_store(config_dir);
    let eval = crate::capability::clamp_to_record_ends(&raw, &crate::capability::record_ends(config_dir));
    let mut rows = Vec::new();
    for d in &records {
        let Some(name) = d["name"].as_str() else { continue };
        let Some(cert) = crate::identity::DeviceCert::from_json(&d["deviceCert"]) else { continue };
        let target = hex::encode(cert.device_pub);
        let mut caps: Vec<String> = d["caps"]
            .as_array()
            .map(|l| l.iter().filter_map(|c| c.as_str().map(String::from)).collect())
            .unwrap_or_default();
        for e in &raw {
            if e["targetKind"].as_u64() == Some(0x01) && e["target"].as_str() == Some(target.as_str()) {
                for p in e["permissions"].as_array().into_iter().flatten().filter_map(|c| c.as_str()) {
                    caps.push(p.to_string());
                }
            }
        }
        caps.sort();
        caps.dedup();
        let before = record_caps_before(d, now);
        let after = crate::device_caps::device_caps_at_time(&devices_path, name, now).unwrap_or_default();
        for cap in caps {
            let allows = |store: &[Value]| {
                crate::capability::fleet_inputs_in(store, "self", &cap, Some(&cert.device_pub), Some(&cert.user_pub), None, now).1
            };
            rows.push(Row {
                device: name.to_string(),
                record: (before.contains(&cap), after.contains(&cap)),
                signed: (allows(&raw), allows(&eval)),
                signed_end: (latest_device_end(&raw, &cert.device_pub, &cap), latest_device_end(&eval, &cert.device_pub, &cap)),
                record_end: d["capExpires"][cap.as_str()].as_u64(),
                cap,
            });
        }
    }
    rows
}

fn yes(b: bool) -> &'static str {
    if b { "allowed" } else { "refused" }
}

fn end(e: Option<u64>) -> String {
    e.map(filament_peerloop::consent::format_approval_expiry).unwrap_or_else(|| "none".to_string())
}

/// The report: one line per difference, then a count. Pure.
pub(crate) fn render(rows: &[Row]) -> String {
    let diffs: Vec<&Row> = rows.iter().filter(|r| r.differs()).collect();
    let mut out = String::new();
    for r in &diffs {
        out.push_str(&format!(
            "{} {}: record {} -> {}; signed {} -> {}; signed end {} -> {}; record end {}\n",
            r.device,
            r.cap,
            yes(r.record.0),
            yes(r.record.1),
            yes(r.signed.0),
            yes(r.signed.1),
            end(r.signed_end.0),
            end(r.signed_end.1),
            end(r.record_end),
        ));
    }
    out.push_str(&format!("{} of {} device capabilities differ\n", diffs.len(), rows.len()));
    out
}

pub(crate) fn gate_diff_cmd(json: bool) -> Result<()> {
    let rows = rows_at(&crate::settings::config_dir(), crate::capability::now_secs());
    if json {
        let diffs: Vec<Value> = rows
            .iter()
            .filter(|r| r.differs())
            .map(|r| {
                json!({"device": r.device, "cap": r.cap,
                    "record": {"before": r.record.0, "after": r.record.1},
                    "signed": {"before": r.signed.0, "after": r.signed.1},
                    "signed_end": {"before": r.signed_end.0, "after": r.signed_end.1},
                    "record_end": r.record_end})
            })
            .collect();
        crate::outln!("{}", json!({"ok": true, "checked": rows.len(), "differences": diffs}));
    } else {
        crate::outln!("{}", render(&rows).trim_end());
    }
    Ok(())
}
