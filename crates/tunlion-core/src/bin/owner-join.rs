//! Process adapter for one `Core::owner_join_begin` call: this Core hosts one
//! of the owner's own devices joining by code.
//!
//! Tiny on purpose: the ceremony is the library's (`owner_join.rs`). This
//! binary exists so a shell gate can run the real Core host against a real
//! CLI joiner and assert on the JSON facts. It prints one JSON line per step:
//! the code, the question, the end, then this Core's own device list.
//!
//! `--answer yes|no` is the person's answer to the question; the code is a
//! credential and is printed only because the gate is the person here.

use std::path::PathBuf;
use std::process::ExitCode;

use serde_json::json;
use tunlion_core::{Core, OwnerJoinRequest, OwnerJoinState};

fn usage() -> &'static str {
    "usage: owner-join --config-dir DIR [--name NAME] [--answer yes|no] [--timeout SECS]"
}

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(message) => {
            eprintln!("owner-join: {message}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<bool, String> {
    let mut config_dir = None;
    let mut name = None;
    let mut answer = true;
    let mut timeout = 300u64;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = |field: &str| args.next().ok_or_else(|| format!("{field} needs a value; {}", usage()));
        match arg.as_str() {
            "--config-dir" => config_dir = Some(PathBuf::from(value("--config-dir")?)),
            "--name" => name = Some(value("--name")?),
            "--answer" => {
                answer = match value("--answer")?.as_str() {
                    "yes" => true,
                    "no" => false,
                    other => return Err(format!("--answer is yes or no, not {other:?}; {}", usage())),
                }
            }
            "--timeout" => timeout = value("--timeout")?.parse().map_err(|_| format!("--timeout must be seconds; {}", usage()))?,
            other => return Err(format!("unknown argument {other:?}; {}", usage())),
        }
    }
    let config_dir = config_dir.ok_or_else(|| format!("missing --config-dir; {}", usage()))?;
    let core = Core::open(&config_dir).map_err(|e| e.to_string())?;
    let id = core.owner_join_begin(OwnerJoinRequest { name }, None).map_err(|e| e.to_string())?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout);
    let mut shown_code = false;
    let mut answered = false;
    let end = loop {
        if std::time::Instant::now() >= deadline {
            let _ = core.end_owner_join(&id);
            return Err("the join did not end in time".into());
        }
        let status = core.wait_owner_join(&id, 5).map_err(|e| e.to_string())?;
        if let (false, Some(code)) = (shown_code, status.code.as_deref()) {
            shown_code = true;
            println!("{}", json!({ "code": code, "link": status.link, "expires_at": status.expires_at }));
        }
        if status.state == OwnerJoinState::Asking && !answered {
            if let Some(q) = &status.question {
                println!("{}", json!({ "question": { "name": q.name, "device_pub": q.device_pub, "lines": q.lines } }));
            }
            answered = true;
            core.owner_join_answer(&id, answer).map_err(|e| e.to_string())?;
        }
        if matches!(
            status.state,
            OwnerJoinState::Enrolled | OwnerJoinState::Declined | OwnerJoinState::Failed | OwnerJoinState::Ended
        ) {
            break status;
        }
    };
    println!(
        "{}",
        json!({
            "state": format!("{:?}", end.state),
            "failure": end.failure,
            "joined": end.joined.as_ref().map(|j| json!({ "name": j.name, "device_pub": j.device_pub, "owner_proof": format!("{:?}", j.owner_proof) })),
        })
    );
    let devices = core.devices().map_err(|e| e.to_string())?;
    let rows: Vec<_> = devices
        .iter()
        .map(|d| json!({ "name": d.name, "device_key": d.device_key, "relationship": format!("{:?}", d.relationship) }))
        .collect();
    println!("{}", json!({ "devices": rows }));
    Ok(end.state == OwnerJoinState::Enrolled)
}
