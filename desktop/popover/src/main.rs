//! tunlion-popover: the tray popover as its own on-demand process.
//!
//!     tunlion-popover [--ask ID] [--at X,Y] [--me NAME] [--first]
//!     tunlion-popover --png OUT.png --theme light|dark [--scale 2]
//!         [--fixture asks.json] [--focus ID] [--status ok|declined|gone]
//!         [--state B/STATE [--preview]]
//!     tunlion-popover --window [--me NAME] [--route LINK]
//!     tunlion-popover --window --png OUT.png --theme light|dark
//!         [--scale 2] --state SCREEN/STATE [--preview]
//!
//! `--window` is the app window, in this same binary so the app ships one
//! copy of Slint. `--route` is a deep link (`device=studio`, `ask=7`,
//! `requests`); links only navigate. `--first` is the popover's first-run
//! note. A render's `--state` is one of the mockup's (window-mock/
//! index.html), drawn from fixtures/window.json; `--preview` allows the
//! states whose commands have not landed.
//!
//! It exits when the popover closes (Escape, focus loss, or after asking the
//! tray to open a window), with a non-zero status when it could not be shown.
//! TUNLION_POPOVER_T0_NS
//! (Unix ns, set by the tray) is when the click happened, for the
//! click-to-first-frame figure written to TUNLION_POPOVER_TIMING by
//! benchmarks.

#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(feature = "renders")]
use tunlion_desktop_common::answer;
#[cfg(feature = "renders")]
use tunlion_desktop_common::api_types::RequestsReport;
use tunlion_popover as pop;

fn main() {
    let started = std::time::Instant::now();
    let args = pop::parse_args(&std::env::args().skip(1).collect::<Vec<_>>());
    if args.version {
        println!("tunlion-popover {} (Slint, software renderer)", env!("CARGO_PKG_VERSION"));
        return;
    }
    // Every state a render can show, one a line: `A/pop live` or `A/jane
    // preview` (its command has not landed).
    #[cfg(feature = "renders")]
    {
        if args.states {
            for (st, p) in pop::window::STATES {
                println!("{st} {}", if *p { "preview" } else { "live" });
            }
            return;
        }
        if let Some(out) = args.get("--png") {
            std::process::exit(match if args.window { window_png(&out, &args) } else { png(&out, &args) } {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("{e}");
                    1
                }
            });
        }
    }
    // Release builds carry no renders (the `renders` feature).
    #[cfg(not(feature = "renders"))]
    if args.states || args.get("--png").is_some() {
        eprintln!("tunlion-popover: renders are not in this build (the `renders` feature)");
        std::process::exit(2);
    }
    // A panic ends this process (release: abort); the tray says why.
    tunlion_desktop_common::note_panics();
    if args.window {
        // One window: a start while one runs hands its deep link to that
        // window (to the front, on the link) and ends here.
        let route = args.get("--route").unwrap_or_default();
        let Some(_window) = tunlion_desktop_common::claim_window(&route) else { return };
        if let Err(e) = pop::init_backend(false) {
            eprintln!("tunlion-popover: no window backend: {e}");
            std::process::exit(1);
        }
        if let Err(e) = pop::window::run(args.get("--me").filter(|s| !s.is_empty()), args.get("--route")) {
            eprintln!("tunlion-popover: {e}");
            std::process::exit(1);
        }
        return;
    }
    let opts = pop::Opts {
        ask: args.get("--ask").and_then(|s| s.parse().ok()),
        at: args.get("--at").and_then(|s| {
            let (x, y) = s.split_once(',')?;
            Some((x.trim().parse().ok()?, y.trim().parse().ok()?))
        }),
        me: args.get("--me").filter(|s| !s.is_empty()),
        first: args.first,
        t0_unix_ns: std::env::var("TUNLION_POPOVER_T0_NS").ok().and_then(|s| s.parse().ok()),
    };
    if let Err(e) = pop::init_backend(true) {
        eprintln!("tunlion-popover: no window backend: {e}");
        std::process::exit(1);
    }
    let holder: std::rc::Rc<std::cell::RefCell<Option<pop::Open>>> = Default::default();
    let h2 = holder.clone();
    let opened = std::rc::Rc::new(std::cell::Cell::new(true));
    let o2 = opened.clone();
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
                o2.set(false);
                let _ = slint::quit_event_loop();
            }
        }
    });
    let ran = slint::run_event_loop_until_quit();
    drop(holder);
    if ran.is_err() || !opened.get() || pop::failed() {
        std::process::exit(1);
    }
}

#[cfg(feature = "renders")]
/// A headless render of fixture asks to a PNG, with no window and no display.
fn png(out: &str, args: &pop::Args) -> Result<(), String> {
    let window = pop::headless::install();
    let ui = pop::Popover::new().map_err(|e| e.to_string())?;
    ui.global::<pop::Theme>().set_force(match args.get("--theme").as_deref() {
        Some("dark") => 2,
        _ => 1,
    });
    ui.set_rounded(true);
    if args.get("--live").is_some() {
        // This device's own popover, read now.
        pop::live_state(&ui, args.get("--open").is_some_and(|o| o.contains("more")));
    } else if let Some(state) = args.get("--state") {
        // The popover beside the window, in one of the mockup's B states.
        pop::popover_state(&ui, &state, args.preview)?;
    } else {
        let rep: RequestsReport = match args.get("--fixture") {
            Some(f) => serde_json::from_str(&std::fs::read_to_string(&f).map_err(|e| format!("{f}: {e}"))?).map_err(|e| format!("{f}: {e}"))?,
            None => serde_json::from_str(FIXTURE).map_err(|e| e.to_string())?,
        };
        let status = match args.get("--status").as_deref() {
            Some("ok") => Some((1, answer::applied_line("dvps", "jane", "shell", "1h"))),
            Some("declined") => Some((3, answer::DECLINED_LINE.to_string())),
            Some("gone") => Some((2, answer::gone_line("web"))),
            _ => None,
        };
        let focus = args.get("--focus").and_then(|s| s.parse().ok()).or(Some(3));
        pop::fixture_state(&args.get("--me").unwrap_or_else(|| "dvps".into()), rep, focus, status, None, &ui);
    }
    let scale = args.get("--scale").and_then(|s| s.parse().ok()).unwrap_or(2.0);
    use slint::ComponentHandle;
    let (w, h) = pop::headless::render_png(&window, &ui, scale, std::path::Path::new(out))?;
    println!("{out}: {w}x{h}");
    Ok(())
}

#[cfg(feature = "renders")]
/// A headless render of the app window from fixtures/window.json, in one
/// of the mockup's states.
fn window_png(out: &str, args: &pop::Args) -> Result<(), String> {
    use slint::ComponentHandle;
    let window = pop::headless::install();
    let ui = pop::AppWindow::new().map_err(|e| e.to_string())?;
    ui.global::<pop::Theme>().set_force(match args.get("--theme").as_deref() {
        Some("dark") => 2,
        _ => 1,
    });
    let _state = match args.get("--live") {
        Some(route) => pop::window::live(&ui, &route, &args.get("--open").unwrap_or_default())?,
        None => pop::window::fixture(&ui, &args.get("--state").unwrap_or_else(|| "A/pop".into()), args.preview)?,
    };
    let scale = args.get("--scale").and_then(|s| s.parse().ok()).unwrap_or(2.0);
    let (w, h) = pop::headless::render_window_png(&window, &ui, pop::window::WIDTH, pop::window::HEIGHT, scale, std::path::Path::new(out))?;
    println!("{out}: {w}x{h}");
    Ok(())
}

#[cfg(feature = "renders")]
const FIXTURE: &str = r#"{"api_version":1,"asks":[
 {"ago":"1m ago","capability":"shell","id":3,"peer":"jane"},
 {"ago":"4m ago","capability":"transfer","id":4,"peer":"phone","wants":"3d"},
 {"ago":"9m ago","capability":"mount","id":5,"peer":"web","wants":"never"},
 {"ago":"12m ago","capability":"shell","id":6,"peer":"ci","wants":"45d"}],
 "devices":{"online":2,"total":4},"ending_soon":[],"ok":true,"verb":"requests"}"#;
