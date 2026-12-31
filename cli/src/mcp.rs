//! `tunlion mcp`: a Model Context Protocol server on stdio.
//!
//! It holds no authority and decides nothing: each tool is one run of this
//! same binary as a command, and what that command may do is what the devices
//! it reaches allow. [`command_for`] is the only place a tool becomes a
//! command, and none it builds can approve, grant, revoke or confirm.

use std::collections::HashMap;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

/// The protocol revision this server speaks.
const PROTOCOL: &str = "2025-06-18";

/// The most of each output stream a tool result carries.
const OUTPUT_CAP: usize = 256 * 1024;

/// How long a command may take unless the call says otherwise, and the most it
/// may say (an approval is waited for up to the hour its ask lives).
const DEFAULT_WAIT_SECS: u64 = 120;
const MAX_WAIT_SECS: u64 = 3600;

/// One tool as a command: its arguments, what goes to its stdin and how long
/// it may run.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Command {
    pub(crate) argv: Vec<String>,
    pub(crate) stdin: Option<String>,
    pub(crate) wait: Duration,
}

/// The tools, as `tools/list` gives them.
fn tools() -> Value {
    let text = |d: &str| json!({ "type": "string", "description": d });
    let wait = json!({ "type": "integer", "minimum": 1, "maximum": MAX_WAIT_SECS, "description": "Seconds to wait before the command is stopped (default 120)." });
    let tool = |name: &str, about: &str, properties: Value, required: &[&str]| {
        json!({ "name": name, "description": about, "inputSchema": { "type": "object", "properties": properties, "required": required, "additionalProperties": false } })
    };
    json!([
        tool("devices", "List the devices known here.", json!({}), &[]),
        tool("status", "Whether the tunlion daemon here runs, and what it did recently.", json!({}), &[]),
        tool("grants", "The grants that count now.", json!({}), &[]),
        tool("requests_list", "Access requests waiting here, including this device's own asks and their state.", json!({}), &[]),
        tool(
            "exec",
            "Run a command on a device. The argument vector crosses exactly; no shell unless you name one. The device refuses what it has not granted. With request, a refusal asks the device's owner for shell access and waits.",
            json!({
                "device": text("A device name, or account@device to run as that account."),
                "argv": { "type": "array", "items": { "type": "string" }, "minItems": 1, "description": "The command and its arguments." },
                "request": { "type": "boolean" },
                "wait_secs": wait,
            }),
            &["device", "argv"],
        ),
        tool(
            "request_run",
            "Ask the owner to approve one run of exactly this script as an account (root included) on a device, wait, and run it once. Calling again with the same script resumes the same ask.",
            json!({
                "device": text("account@device: the account the script runs as, on which device."),
                "script": text("The /bin/sh script: plain ASCII, at most 16 KiB. The owner reads all of it."),
                "wait_secs": wait,
            }),
            &["device", "script"],
        ),
        tool(
            "send",
            "Send files or directories from this machine to a device.",
            json!({
                "device": text("A device name."),
                "paths": { "type": "array", "items": { "type": "string" }, "minItems": 1 },
                "wait_secs": wait,
            }),
            &["device", "paths"],
        ),
    ])
}

/// A value that becomes one command argument: never empty, never read as a flag.
fn word(args: &Value, key: &str) -> Result<String, String> {
    match args[key].as_str() {
        Some(v) if !v.is_empty() && !v.starts_with('-') => Ok(v.to_string()),
        _ => Err(format!("{key} must be a non-empty string that does not start with '-'")),
    }
}

fn words(args: &Value, key: &str) -> Result<Vec<String>, String> {
    let all: Option<Vec<String>> = args[key].as_array().and_then(|a| a.iter().map(|v| v.as_str().map(str::to_string)).collect());
    all.filter(|a| !a.is_empty()).ok_or_else(|| format!("{key} must be a non-empty array of strings"))
}

/// The command a tool call runs. Pure.
pub(crate) fn command_for(tool: &str, args: &Value) -> Result<Command, String> {
    let wait = Duration::from_secs(args["wait_secs"].as_u64().unwrap_or(DEFAULT_WAIT_SECS).clamp(1, MAX_WAIT_SECS));
    let argv = |parts: &[&str]| parts.iter().map(|p| p.to_string()).collect::<Vec<_>>();
    let mut stdin = None;
    let argv = match tool {
        "devices" => argv(&["devices", "--json"]),
        "status" => argv(&["status", "--json"]),
        "grants" => argv(&["grants", "--json"]),
        "requests_list" => argv(&["requests", "--json"]),
        "exec" => {
            let mut a = argv(&["exec"]);
            if args["request"].as_bool() == Some(true) {
                a.push("--request".into());
            }
            a.push(word(args, "device")?);
            // After `--` everything is the remote command's.
            a.push("--".into());
            a.extend(words(args, "argv")?);
            a
        }
        "request_run" => {
            let device = word(args, "device")?;
            if !device.contains('@') {
                return Err("device must be account@device: a run names the account it runs as".into());
            }
            stdin = Some(args["script"].as_str().filter(|s| !s.is_empty()).ok_or("script must be a non-empty string")?.to_string());
            vec!["exec".into(), "--request".into(), device]
        }
        "send" => {
            let mut a = vec!["send".into(), "--json".into(), "--to".into(), word(args, "device")?, "--".into()];
            let paths = words(args, "paths")?;
            if paths.iter().any(|p| p == "-") {
                return Err("paths must name files or directories".into());
            }
            a.extend(paths);
            a
        }
        other => return Err(format!("no tool named {other}")),
    };
    Ok(Command { argv, stdin, wait })
}

/// Up to [`OUTPUT_CAP`] bytes of a stream as text, the rest drained and said.
async fn capped(mut from: impl tokio::io::AsyncRead + Unpin) -> String {
    let (mut kept, mut dropped, mut buf) = (Vec::new(), 0usize, [0u8; 8192]);
    while let Ok(n @ 1..) = from.read(&mut buf).await {
        let take = n.min(OUTPUT_CAP - kept.len());
        kept.extend_from_slice(&buf[..take]);
        dropped += n - take;
    }
    let mut text = String::from_utf8_lossy(&kept).into_owned();
    if dropped > 0 {
        text.push_str(&format!("\n[{dropped} more bytes not shown]"));
    }
    text
}

/// Run `command` with the program and leading arguments `base`: the text of
/// the result and whether it failed.
async fn run(base: &[String], command: Command) -> (String, bool) {
    let mut child = crate::platform::tokio_command(&base[0]);
    child
        .args(&base[1..])
        .args(&command.argv)
        // No person is at a child's prompt.
        .env("TUNLION_NONINTERACTIVE", "1")
        .stdin(if command.stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = match child.spawn() {
        Ok(c) => c,
        Err(e) => return (format!("the command did not start: {e}"), true),
    };
    if let (Some(input), Some(mut pipe)) = (command.stdin, child.stdin.take()) {
        tokio::spawn(async move {
            let _ = pipe.write_all(input.as_bytes()).await;
        });
    }
    let out = tokio::spawn(capped(child.stdout.take().expect("piped")));
    let err = tokio::spawn(capped(child.stderr.take().expect("piped")));
    let status = tokio::time::timeout(command.wait, child.wait()).await;
    if status.is_err() {
        let _ = child.kill().await;
    }
    // A stopped command's grandchildren may hold a pipe open.
    let drain = Duration::from_secs(2);
    let out = tokio::time::timeout(drain, out).await.ok().and_then(Result::ok).unwrap_or_default();
    let err = tokio::time::timeout(drain, err).await.ok().and_then(Result::ok).unwrap_or_default();
    let exit = match &status {
        Ok(Ok(s)) => s.code(),
        _ => None,
    };
    let mut result = json!({ "exit": exit, "stdout": out, "stderr": err });
    if status.is_err() {
        result["stopped"] = json!(format!("no result within {} seconds", command.wait.as_secs()));
    }
    (result.to_string(), exit != Some(0))
}

fn reply(id: &Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn failure(id: &Value, code: i32, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

/// Serve one client until it closes its end. Calls run side by side, so a call
/// that waits for an approval blocks no other.
async fn serve(input: impl tokio::io::AsyncBufRead + Unpin, mut output: impl tokio::io::AsyncWrite + Unpin, base: Vec<String>) -> Result<()> {
    let base = Arc::new(base);
    let running: Arc<Mutex<HashMap<String, tokio::task::AbortHandle>>> = Arc::default();
    let (tx, mut rx) = mpsc::unbounded_channel::<Value>();
    let mut lines = input.lines();
    let mut calls = tokio::task::JoinSet::new();
    let mut open = true;
    while open || !calls.is_empty() || !rx.is_empty() {
        tokio::select! {
            line = lines.next_line(), if open => match line? {
                // A closed client hears nothing more: its calls are stopped.
                None => {
                    open = false;
                    calls.abort_all();
                }
                Some(line) if line.trim().is_empty() => {}
                Some(line) => {
                    let Ok(message) = serde_json::from_str::<Value>(&line) else {
                        let _ = tx.send(failure(&Value::Null, -32700, "not JSON"));
                        continue;
                    };
                    let id = message["id"].clone();
                    let method = message["method"].as_str().unwrap_or("");
                    if method == "notifications/cancelled" {
                        let cancelled = message["params"]["requestId"].to_string();
                        if let Some(call) = running.lock().unwrap_or_else(|e| e.into_inner()).remove(&cancelled) {
                            call.abort();
                        }
                        continue;
                    }
                    // Other notifications, and replies, need no answer.
                    if id.is_null() || method.is_empty() {
                        continue;
                    }
                    match method {
                        "initialize" => {
                            let _ = tx.send(reply(&id, json!({
                                "protocolVersion": PROTOCOL,
                                "capabilities": { "tools": {} },
                                "serverInfo": { "name": "tunlion", "version": env!("CARGO_PKG_VERSION") },
                            })));
                        }
                        "ping" => {
                            let _ = tx.send(reply(&id, json!({})));
                        }
                        "tools/list" => {
                            let _ = tx.send(reply(&id, json!({ "tools": tools() })));
                        }
                        "tools/call" => {
                            let name = message["params"]["name"].as_str().unwrap_or("");
                            match command_for(name, &message["params"]["arguments"]) {
                                Err(why) => {
                                    let _ = tx.send(reply(&id, json!({ "content": [{ "type": "text", "text": why }], "isError": true })));
                                }
                                Ok(command) => {
                                    let (tx, base, running2, key) = (tx.clone(), base.clone(), running.clone(), id.to_string());
                                    let mut held = running.lock().unwrap_or_else(|e| e.into_inner());
                                    let call = calls.spawn(async move {
                                        let (text, failed) = run(&base, command).await;
                                        running2.lock().unwrap_or_else(|e| e.into_inner()).remove(&id.to_string());
                                        let _ = tx.send(reply(&id, json!({ "content": [{ "type": "text", "text": text }], "isError": failed })));
                                    });
                                    held.insert(key, call);
                                }
                            }
                        }
                        _ => {
                            let _ = tx.send(failure(&id, -32601, "no such method"));
                        }
                    }
                }
            },
            Some(message) = rx.recv() => {
                if open {
                    let mut line = message.to_string();
                    line.push('\n');
                    output.write_all(line.as_bytes()).await?;
                    output.flush().await?;
                }
            }
            Some(_) = calls.join_next(), if !calls.is_empty() => {}
        }
    }
    Ok(())
}

/// `tunlion mcp`.
pub(crate) async fn mcp_cmd(server: &str, relay: bool) -> Result<()> {
    let mut base = vec![std::env::current_exe()?.to_string_lossy().into_owned(), "--server".into(), server.into()];
    if relay {
        base.push("--relay".into());
    }
    serve(tokio::io::BufReader::new(tokio::io::stdin()), tokio::io::stdout(), base).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    fn every_tool() -> Vec<(String, Value)> {
        tools()
            .as_array()
            .unwrap()
            .iter()
            .map(|t| {
                let name = t["name"].as_str().unwrap().to_string();
                let args = json!({ "device": "root@laptop", "argv": ["id", "--yes"], "script": "id\n", "paths": ["a"], "request": true });
                (name, args)
            })
            .collect()
    }

    /// The server's boundary: every tool is a command that reads, or one the
    /// reached device authorizes. None approves, grants, revokes, confirms or
    /// auto-confirms, and each parses as typed.
    #[test]
    fn every_tool_is_a_command_that_holds_no_owner_authority() {
        let all = every_tool();
        assert_eq!(all.len(), 7);
        for (name, args) in all {
            let c = command_for(&name, &args).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(["devices", "status", "grants", "requests", "exec", "send"].contains(&c.argv[0].as_str()), "{name}: {:?}", c.argv);
            let own: Vec<&String> = c.argv.iter().take_while(|a| *a != "--").collect();
            for forbidden in ["approve", "deny", "grant", "revoke", "confirm", "--yes", "-y"] {
                assert!(!own.iter().any(|a| *a == forbidden), "{name}: {:?}", c.argv);
            }
            if c.argv[0] == "requests" {
                assert_eq!(c.argv, ["requests", "--json"], "listing only");
            }
            let typed = std::iter::once("tunlion".to_string()).chain(c.argv.clone());
            assert!(crate::cli_def::Cli::try_parse_from(typed).is_ok(), "{name}: {:?}", c.argv);
        }
        let src = tunlion_source_scan::production(&tunlion_source_scan::source!("mcp.rs"));
        for own_authority in ["access_store", "owner_sign", "owner_ceremony", "signed_requests", "filament_peerloop", "tunlion_access", "tunlion_objects"] {
            assert!(!src.contains(own_authority), "the server only runs commands: {own_authority}");
        }
    }

    /// A value from the model never becomes a flag, and a remote command stays
    /// behind `--`.
    #[test]
    fn an_argument_is_never_read_as_a_flag() {
        for device in ["--yes", "-y", ""] {
            assert!(command_for("exec", &json!({ "device": device, "argv": ["id"] })).is_err(), "{device}");
            assert!(command_for("send", &json!({ "device": device, "paths": ["a"] })).is_err(), "{device}");
            assert!(command_for("request_run", &json!({ "device": device, "script": "id" })).is_err(), "{device}");
        }
        assert!(command_for("exec", &json!({ "device": "a", "argv": [] })).is_err());
        assert!(command_for("send", &json!({ "device": "a", "paths": ["-"] })).is_err());
        assert!(command_for("request_run", &json!({ "device": "laptop", "script": "id" })).is_err(), "no account");
        let c = command_for("exec", &json!({ "device": "a", "argv": ["--tty"] })).unwrap();
        assert_eq!(c.argv, ["exec", "a", "--", "--tty"]);
        assert_eq!(command_for("send", &json!({ "device": "a", "paths": ["--code"] })).unwrap().argv, ["send", "--json", "--to", "a", "--", "--code"]);
        let c = command_for("request_run", &json!({ "device": "root@a", "script": "id\n", "wait_secs": 99999 })).unwrap();
        assert_eq!((c.argv, c.stdin.as_deref(), c.wait.as_secs()), (vec!["exec".into(), "--request".into(), "root@a".into()], Some("id\n"), MAX_WAIT_SECS));
    }

    /// This test binary as a stand-in program that is slow, or loud.
    fn stand_in(which: &str) -> Vec<String> {
        let exe = std::env::current_exe().unwrap().to_string_lossy().into_owned();
        [exe.as_str(), which, "--exact", "--ignored", "--nocapture"].map(String::from).to_vec()
    }

    #[test]
    #[ignore = "a stand-in program for a_slow_or_loud_command_is_bounded"]
    fn sleeps() {
        std::thread::sleep(Duration::from_secs(30));
    }

    #[test]
    #[ignore = "a stand-in program for a_slow_or_loud_command_is_bounded"]
    fn shouts() {
        use std::io::Write;
        let _ = std::io::stdout().write_all(&vec![b'x'; 400_000]);
    }

    /// A command past its wait is stopped and says so; output is bounded.
    #[tokio::test]
    async fn a_slow_or_loud_command_is_bounded() {
        let command = |wait| Command { argv: vec![], stdin: None, wait };
        let started = std::time::Instant::now();
        let (text, failed) = run(&stand_in("mcp::tests::sleeps"), command(Duration::from_millis(200))).await;
        assert!(started.elapsed() < Duration::from_secs(10), "the command was stopped, not waited out");
        assert!(failed && text.contains("no result within"), "{text}");
        let (text, failed) = run(&stand_in("mcp::tests::shouts"), command(Duration::from_secs(20))).await;
        assert!(!failed && text.contains("more bytes not shown") && text.len() < OUTPUT_CAP + 1024, "{}", text.len());
    }
}
