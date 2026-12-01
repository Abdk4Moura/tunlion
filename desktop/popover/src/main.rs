//! tunlion-popover: the tray popover as its own on-demand process.
//!
//!     tunlion-popover [--ask ID] [--at X,Y] [--me NAME]
//!     tunlion-popover --png OUT.png --theme light|dark [--scale 2]
//!         [--fixture asks.json] [--focus ID] [--status ok|declined|gone]
//!
//! It exits when the popover closes (Escape, focus loss, or after asking the
//! tray to open a window). TUNLION_POPOVER_T0_NS (Unix ns, set by the tray)
//! is when the click happened, for the click-to-first-frame figure written
//! to TUNLION_POPOVER_TIMING by benchmarks.

#![cfg_attr(windows, windows_subsystem = "windows")]

use tunlion_desktop_common::api_types::RequestsReport;
use tunlion_popover as pop;

fn main() {
    let started = std::time::Instant::now();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let get = |k: &str| args.iter().position(|a| a == k).and_then(|i| args.get(i + 1)).cloned();
    if args.iter().any(|a| a == "--version") {
        println!("tunlion-popover {} (Slint, software renderer)", env!("CARGO_PKG_VERSION"));
        return;
    }
    if let Some(out) = get("--png") {
        std::process::exit(match png(&out, &get) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("{e}");
                1
            }
        });
    }
    let opts = pop::Opts {
        ask: get("--ask").and_then(|s| s.parse().ok()),
        at: get("--at").and_then(|s| {
            let (x, y) = s.split_once(',')?;
            Some((x.trim().parse().ok()?, y.trim().parse().ok()?))
        }),
        me: get("--me").filter(|s| !s.is_empty()),
        t0_unix_ns: std::env::var("TUNLION_POPOVER_T0_NS").ok().and_then(|s| s.parse().ok()),
    };
    if let Err(e) = pop::init_backend() {
        eprintln!("tunlion-popover: no window backend: {e}");
        std::process::exit(1);
    }
    let holder: std::rc::Rc<std::cell::RefCell<Option<pop::Open>>> = Default::default();
    let h2 = holder.clone();
    slint::Timer::single_shot(std::time::Duration::ZERO, move || {
        let hooks = pop::Hooks {
            closed: Box::new(|| {
                let _ = slint::quit_event_loop();
            }),
            open: Box::new(pop::ask_tray),
        };
        match pop::open(opts, hooks, started) {
            Ok(o) => *h2.borrow_mut() = Some(o),
            Err(e) => {
                eprintln!("tunlion-popover: {e}");
                let _ = slint::quit_event_loop();
            }
        }
    });
    let _ = slint::run_event_loop_until_quit();
    drop(holder);
}

/// A headless render of fixture asks to a PNG, with no window and no display.
fn png(out: &str, get: &dyn Fn(&str) -> Option<String>) -> Result<(), String> {
    let window = pop::headless::install();
    let ui = pop::Popover::new().map_err(|e| e.to_string())?;
    ui.global::<pop::Theme>().set_force(match get("--theme").as_deref() {
        Some("dark") => 2,
        _ => 1,
    });
    ui.set_rounded(true);
    let rep: RequestsReport = match get("--fixture") {
        Some(f) => serde_json::from_str(&std::fs::read_to_string(&f).map_err(|e| format!("{f}: {e}"))?).map_err(|e| format!("{f}: {e}"))?,
        None => serde_json::from_str(FIXTURE).map_err(|e| e.to_string())?,
    };
    let status = match get("--status").as_deref() {
        Some("ok") => Some((1, pop::model::accepted_line("dovm", "jane", "shell", "for 1 hour"))),
        Some("declined") => Some((3, pop::model::DECLINED_LINE.to_string())),
        Some("gone") => Some((2, pop::model::gone_line("web"))),
        _ => None,
    };
    let focus = get("--focus").and_then(|s| s.parse().ok()).or(Some(3));
    pop::fixture_state(&get("--me").unwrap_or_else(|| "dovm".into()), rep, focus, status, &ui);
    let scale = get("--scale").and_then(|s| s.parse().ok()).unwrap_or(2.0);
    use slint::ComponentHandle;
    let (w, h) = pop::headless::render_png(&window, &ui, scale, std::path::Path::new(out))?;
    println!("{out}: {w}x{h}");
    Ok(())
}

const FIXTURE: &str = r#"{"api_version":1,"asks":[
 {"ago":"1m ago","capability":"shell","id":3,"peer":"jane"},
 {"ago":"4m ago","capability":"transfer","id":4,"peer":"phone","wants":"3d"},
 {"ago":"9m ago","capability":"mount","id":5,"peer":"web","wants":"never"},
 {"ago":"12m ago","capability":"shell","id":6,"peer":"ci","wants":"45d"}],
 "devices":{"online":2,"total":4},"ending_soon":[],"ok":true,"verb":"requests"}"#;
