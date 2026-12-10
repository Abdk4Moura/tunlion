//! Process adapter for one `Core::join_with_key` call.
//!
//! Tiny on purpose: the key join is the library's
//! `recv::join_authkey::join_with_authkey`, reached through `Core`. This
//! binary exists so a shell gate can run the real Core joiner against a real
//! CLI owner and assert on the JSON facts.
//!
//! The key is read from a file, never from the command line (where any local
//! user can see it), and is never printed.

use std::path::PathBuf;
use std::process::ExitCode;

use serde_json::json;
use tunlion_core::Core;

fn usage() -> &'static str {
    "usage: join-key --config-dir DIR [--key-file FILE [--name NAME] [--timeout SECS] [--mine]] [--serve SECS]"
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("join-key: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let mut config_dir = None;
    let mut key_file = None;
    let mut name = "device".to_string();
    let mut timeout = None;
    let mut join_as = tunlion_core::CoreJoinAs::Temporary;
    let mut serve = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = |field: &str| args.next().ok_or_else(|| format!("{field} needs a value; {}", usage()));
        match arg.as_str() {
            "--config-dir" => config_dir = Some(PathBuf::from(value("--config-dir")?)),
            "--key-file" => key_file = Some(PathBuf::from(value("--key-file")?)),
            "--name" => name = value("--name")?,
            "--mine" => join_as = tunlion_core::CoreJoinAs::Mine,
            "--serve" => {
                serve = Some(value("--serve")?.parse::<u64>().map_err(|_| format!("--serve must be seconds; {}", usage()))?)
            }
            "--timeout" => {
                timeout = Some(value("--timeout")?.parse::<u64>().map_err(|_| format!("--timeout must be seconds; {}", usage()))?)
            }
            other => return Err(format!("unknown argument {other:?}; {}", usage())),
        }
    }
    let config_dir = config_dir.ok_or_else(|| format!("missing --config-dir; {}", usage()))?;
    // `--serve SECS` with no key: a device that joined earlier starts its
    // engine now, as the app's availability service does after a join.
    if key_file.is_none() {
        let secs = serve.ok_or_else(|| format!("missing --key-file; {}", usage()))?;
        let core = Core::open(&config_dir).map_err(|e| e.to_string())?;
        core.start().map_err(|e| format!("start the engine: {e}"))?;
        println!("{}", json!({ "serving": true }));
        std::thread::sleep(std::time::Duration::from_secs(secs));
        return core.stop_blocking().map_err(|e| format!("stop the engine: {e}"));
    }
    let key_file = key_file.ok_or_else(|| format!("missing --key-file; {}", usage()))?;
    let key = std::fs::read(&key_file).map_err(|e| format!("read key file {}: {e}", key_file.display()))?;
    let core = Core::open(&config_dir).map_err(|e| e.to_string())?;
    let joined = core.join_with_key(key, name, timeout, join_as).map_err(|e| e.to_string())?;
    println!(
        "{}",
        json!({
            "name": joined.name,
            "owner_name": joined.owner_name,
            "device_pub": joined.device_pub,
            "ceiling": joined.ceiling,
            "expires": joined.expires,
            "ephemeral": joined.ephemeral,
            "owner_consent": joined.owner_consent,
            "approval": joined.approval.as_ref().map(|a| json!({
                "ask_id": a.ask_id, "number": a.number, "device_short": a.device_short,
                "expires_at": a.expires_at, "state": format!("{:?}", a.state), "line": a.line,
            })),
        })
    );
    // `--serve SECS`: then run this Core's engine, as the app's availability
    // service does, for SECS seconds (the gate's stand-in for a phone that
    // stays up after it joined).
    if let Some(secs) = serve {
        core.start().map_err(|e| format!("start the engine: {e}"))?;
        println!("{}", json!({ "serving": true }));
        std::thread::sleep(std::time::Duration::from_secs(secs));
        core.stop_blocking().map_err(|e| format!("stop the engine: {e}"))?;
    }
    Ok(())
}
