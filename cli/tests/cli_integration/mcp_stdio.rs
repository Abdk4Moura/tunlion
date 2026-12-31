//! `tunlion mcp` against the real binary: the handshake, the tool list and a
//! call, over stdin and stdout.

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use serde_json::{json, Value};

#[test]
fn a_client_initializes_lists_and_calls() {
    let dir = std::env::temp_dir().join(format!("tunlion-mcp-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut server = Command::new(env!("CARGO_BIN_EXE_tunlion"))
        .env("TUNLION_CONFIG_DIR", &dir)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("run tunlion mcp");
    let mut input = server.stdin.take().unwrap();
    let mut output = BufReader::new(server.stdout.take().unwrap()).lines();
    let mut ask = |message: Value| -> Value {
        writeln!(input, "{message}").unwrap();
        if message["id"].is_null() {
            return Value::Null;
        }
        serde_json::from_str(&output.next().expect("a reply").unwrap()).expect("one JSON object per line")
    };

    let hello = ask(json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} }));
    assert_eq!(hello["result"]["serverInfo"]["name"], "tunlion");
    assert!(hello["result"]["protocolVersion"].is_string());
    ask(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));
    let list = ask(json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }));
    assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 7);

    let called = ask(json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": { "name": "requests_list", "arguments": {} } }));
    assert_eq!(called["result"]["isError"], false, "{called}");
    let text: Value = serde_json::from_str(called["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(text["exit"], 0);
    let listed: Value = serde_json::from_str(text["stdout"].as_str().unwrap().trim()).expect("the command's --json");
    assert!(listed.is_object(), "{listed}");

    // A command's refusal comes back as a failed call with its exit status.
    let refused = ask(json!({ "jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": { "name": "exec", "arguments": { "device": "nobody", "argv": ["id"] } } }));
    assert_eq!(refused["result"]["isError"], true, "{refused}");
    let unknown = ask(json!({ "jsonrpc": "2.0", "id": 5, "method": "nope" }));
    assert_eq!(unknown["error"]["code"], -32601);

    drop(input);
    assert!(server.wait().unwrap().success(), "a closed client ends the server");
    let _ = std::fs::remove_dir_all(&dir);
}
