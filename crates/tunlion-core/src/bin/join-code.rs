//! Process adapter for one `Core::join_code` or `Core::answer_owner` call.
//!
//! Tiny on purpose: the code ceremony is the library's `pair::drive`, reached
//! through `Core`. This binary exists so a shell gate can run the real Core
//! claimer against a real CLI creator (`tunlion add`) and assert on the JSON
//! facts.
//!
//! The code is read from a file or from stdin, never from argv (argv lands in
//! `ps` output and shell history), and it is never printed.

use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;

use serde_json::json;
use tunlion_core::Core;

struct Args {
    config_dir: PathBuf,
    code_file: Option<PathBuf>,
    name: String,
    timeout: Option<u64>,
    /// `--answer-owner DEVICE_PUB yes|no`: answer a held own-device question.
    answer: Option<(String, bool)>,
}

fn usage() -> &'static str {
    "usage: join-code --config-dir DIR [--code-file FILE | code on stdin] [--name NAME] [--timeout SECS]\n       join-code --config-dir DIR --answer-owner DEVICE_PUB yes|no"
}

fn parse_args() -> Result<Args, String> {
    let mut config_dir = None;
    let mut code_file = None;
    let mut name = "device".to_string();
    let mut timeout = None;
    let mut answer = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = |field: &str| args.next().ok_or_else(|| format!("{field} needs a value; {}", usage()));
        match arg.as_str() {
            "--config-dir" => config_dir = Some(PathBuf::from(value("--config-dir")?)),
            "--code-file" => code_file = Some(PathBuf::from(value("--code-file")?)),
            "--name" => name = value("--name")?,
            "--timeout" => {
                let raw = value("--timeout")?;
                timeout = Some(raw.parse::<u64>().map_err(|_| format!("--timeout must be seconds; {}", usage()))?);
            }
            "--answer-owner" => {
                let key = value("--answer-owner")?;
                let yes = match value("--answer-owner")?.as_str() {
                    "yes" => true,
                    "no" => false,
                    _ => return Err(format!("--answer-owner takes yes or no; {}", usage())),
                };
                answer = Some((key, yes));
            }
            "-h" | "--help" => return Err(usage().to_string()),
            other => return Err(format!("unknown argument {other:?}; {}", usage())),
        }
    }
    Ok(Args {
        config_dir: config_dir.ok_or_else(|| format!("missing --config-dir; {}", usage()))?,
        code_file,
        name,
        timeout,
        answer,
    })
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("join-code: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let args = parse_args()?;
    let core = Core::open(&args.config_dir).map_err(|e| e.to_string())?;
    if let Some((device_pub, yes)) = args.answer {
        let answered = core.answer_owner(device_pub, yes).map_err(|e| e.to_string())?;
        println!("{}", json!({ "answer": format!("{answered:?}") }));
        return Ok(());
    }
    let mut code = String::new();
    match &args.code_file {
        Some(path) => {
            code = std::fs::read_to_string(path).map_err(|e| format!("read the code file {}: {e}", path.display()))?;
        }
        None => {
            std::io::stdin().read_to_string(&mut code).map_err(|e| format!("read the code from stdin: {e}"))?;
        }
    }
    let joined = core.join_code(code, args.name, args.timeout).map_err(|e| e.to_string())?;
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
        })
    );
    Ok(())
}
