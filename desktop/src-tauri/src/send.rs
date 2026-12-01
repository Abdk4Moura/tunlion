//! Send a file: runs `tunlion send PATH --to DEVICE --json` directly.
//! - Progress events, when the CLI prints them, come as NDJSON lines with
//!   an `event` field, and are shown as they arrive.
//! - The last line is the result.
//!
//! The page polls `send_status`, so no event permission is needed.

use serde_json::{Value, json};
use std::io::{BufRead, BufReader};
use std::process::{Child, Stdio};
use std::sync::{Arc, Mutex};
use tunlion_desktop_common as common;

#[derive(Default)]
pub struct Job {
    pub lines: Vec<Value>,
    pub done: bool,
    pub exit: Option<i32>,
    child: Option<Child>,
}

pub type Shared = Arc<Mutex<Option<Job>>>;

pub fn start(state: &Shared, path: &str, to: &str) -> Result<(), String> {
    if state.lock().unwrap().as_ref().is_some_and(|j| !j.done) {
        return Err("A send is already running.".into());
    }
    if !std::path::Path::new(path).exists() {
        return Err("That file is not there any more.".into());
    }
    if to.is_empty() || to.starts_with('-') || to.len() > 128 {
        return Err("Pick a device.".into());
    }
    // `--` ends the options, so a file named like a flag is still a file.
    let mut child = common::cli_command(&["send", "--to", to, "--json", "--", path])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("could not start tunlion: {e}"))?;
    let out = child.stdout.take().ok_or("no stdout")?;
    *state.lock().unwrap() = Some(Job { child: Some(child), ..Default::default() });
    let _ = common::write_atomic(&common::state_file(common::BUSY), b"send");
    let st = state.clone();
    std::thread::spawn(move || {
        for line in BufReader::new(out).lines().map_while(Result::ok) {
            if let Ok(v) = serde_json::from_str::<Value>(line.trim()) {
                if let Some(j) = st.lock().unwrap().as_mut() {
                    j.lines.push(v);
                    if j.lines.len() > 200 {
                        // Keep the first and the recent ones.
                        j.lines.remove(1);
                    }
                }
            }
        }
        let mut g = st.lock().unwrap();
        if let Some(j) = g.as_mut() {
            j.exit = j.child.as_mut().and_then(|c| c.wait().ok()).and_then(|s| s.code());
            j.done = true;
        }
        let _ = std::fs::remove_file(common::state_file(common::BUSY));
    });
    Ok(())
}

pub fn status(state: &Shared) -> Value {
    let g = state.lock().unwrap();
    match g.as_ref() {
        None => json!({ "running": false }),
        Some(j) => {
            let progress = j.lines.iter().rev().find(|l| l.get("event").is_some()).cloned();
            let result = if j.done { j.lines.iter().rev().find(|l| l.get("event").is_none()).cloned() } else { None };
            json!({ "running": !j.done, "done": j.done, "exit": j.exit, "progress": progress, "result": result })
        }
    }
}

pub fn cancel(state: &Shared) {
    if let Some(j) = state.lock().unwrap().as_mut() {
        if let Some(c) = j.child.as_mut() {
            let _ = c.kill();
        }
    }
}
