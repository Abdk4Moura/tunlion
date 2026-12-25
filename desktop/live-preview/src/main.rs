//! access-live: render the app window's access screens from the .slint
//! source as it is on disk, with no build.
//!
//!     access-live --repo DIR --out DIR [--states a,b] [--themes light,dark]
//!
//! Each state is `<state>-<theme>.png` in OUT, plus `timing.json` (compile
//! and render milliseconds) and `diagnostics.txt` when the .slint does not
//! compile. The data is desktop/common/access-contract, turned into rows by
//! tunlion_desktop_common::access, the same functions the window uses.

use serde_json::{json, Value as J};
use slint_interpreter::{ComponentHandle, ComponentInstance, SharedString, Value};
use slint::platform::software_renderer::{MinimalSoftwareWindow, PremultipliedRgbaColor, RepaintBufferType};
use slint::platform::{Platform, WindowAdapter};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Instant;
use tunlion_desktop_common::access as ax;

struct Headless(Rc<MinimalSoftwareWindow>);

impl Platform for Headless {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
        Ok(self.0.clone())
    }
}

// The window as it opens (window.rs WIDTH): overflow shows here as it would in the app.
const W: f32 = 920.0;
const H: f32 = 900.0;
const NOW: u64 = 1796394900;
pub const STATES: &[&str] = &["rules", "rule-open", "rules-empty", "rules-error", "rules-keys", "composer", "composer-pattern", "composer-filter", "composer-clash", "composer-refused", "queued", "group", "group-default", "group-create", "device", "device-leave", "this"];

fn arg(name: &str) -> Option<String> {
    let a: Vec<String> = std::env::args().collect();
    a.iter().position(|x| x == name).and_then(|i| a.get(i + 1).cloned())
}

/// JSON to an interpreter value: objects are structs, arrays models.
fn val(j: &J) -> Value {
    match j {
        J::Null => Value::Void,
        J::Bool(b) => Value::Bool(*b),
        J::Number(n) => Value::Number(n.as_f64().unwrap_or(0.0)),
        J::String(s) => Value::String(SharedString::from(s.as_str())),
        J::Array(a) => Value::Model(slint::ModelRc::new(slint::VecModel::from(a.iter().map(val).collect::<Vec<_>>()))),
        J::Object(o) => Value::Struct(o.iter().map(|(k, v)| (k.clone(), val(v))).collect()),
    }
}

fn read(dir: &Path, f: &str) -> J {
    serde_json::from_str(&std::fs::read_to_string(dir.join(f)).unwrap_or_else(|e| panic!("{f}: {e}"))).unwrap()
}

fn choices(v: &[ax::Sel]) -> J {
    J::Array(v.iter().map(|s| json!({"value": format!("{}:{}", s.kind, s.name), "label": ax::choice_label(s)})).collect())
}

fn side(names: &[(&str, &str, &str)]) -> J {
    let mut v = vec![json!({"kind": 0, "text": "Your devices", "fold": "", "open": false, "count": "", "device": dev("", "", "", "")})];
    for (k, n, right) in names {
        v.push(json!({"kind": 2, "text": "", "fold": "", "open": false, "count": "", "device": dev(k, n, right, "")}));
    }
    J::Array(v)
}

fn dev(key: &str, name: &str, right: &str, line: &str) -> J {
    json!({"key": key, "name": name, "online": 1, "person": false, "kind": 0, "warn": false, "line": line, "right": right, "chip": "", "spoken": name})
}

/// Every property of one state, as (global or "", property, value).
fn state(name: &str, c: &Path) -> Vec<(&'static str, &'static str, J)> {
    let rules = ax::rules(&read(c, "rules.json")).unwrap();
    let groups = ax::groups(&read(c, "groups.json")).unwrap();
    let devices = ax::known_devices(&groups, &rules);
    let rows = ax::rule_rows(&rules, NOW);
    let named = groups.iter().filter(|g| !g.computed).count();
    let mut p: Vec<(&'static str, &'static str, J)> = vec![
        ("", "me", json!("work-macbook-pro")),
        ("", "this-lower", json!("this Mac")),
        ("", "me-sub", json!("macOS · primary device · 10 devices, 10 online")),
        ("", "loading", json!(false)),
        ("", "side", side(&[("this", "work-macbook-pro", "this Mac"), ("dovm", "dovm", "direct"), ("build-1", "build-1", "direct"), ("pop-os", "pop-os", "local network"), ("jane", "jane", "direct"), ("sam", "sam", "via relay")])),
        ("Access", "live", json!(true)),
        ("Access", "rules", serde_json::to_value(&rows).unwrap()),
        ("Access", "group-count", json!(named)),
        ("Access", "who-choices", choices(&ax::sel_choices(&groups, &devices, true))),
        ("Access", "on-choices", choices(&ax::sel_choices(&groups, &devices, false))),
        ("Access", "who-notes", J::Array(ax::sel_choices(&groups, &devices, true).iter().map(|x| json!(ax::choice_note(x, &groups))).collect())),
        ("Access", "on-notes", J::Array(ax::sel_choices(&groups, &devices, false).iter().map(|x| json!(ax::choice_note(x, &groups))).collect())),
        ("Access", "verb-choices", J::Array(ax::VERBS.iter().map(|v| json!({"value": v, "label": ax::verb_phrase(v)})).collect())),
        ("Access", "until-choices", J::Array(ax::UNTILS.iter().map(|u| json!({"value": "", "label": u.label(NOW)})).collect())),
    ];
    let group_view = |p: &mut Vec<(&'static str, &'static str, J)>, gname: &str| {
        let tabs: Vec<&ax::Group> = groups.iter().filter(|g| !g.computed).chain(groups.iter().filter(|g| g.computed)).collect();
        let i = tabs.iter().position(|g| g.name == gname).unwrap();
        let g = tabs[i];
        p.push(("", "sel", json!("groups")));
        p.push(("Access", "group-tabs", J::Array(tabs.iter().map(|g| json!({"value": g.name, "label": g.name})).collect())));
        p.push(("Access", "group", json!(i)));
        p.push(("Access", "group-name", json!(g.name)));
        p.push(("Access", "group-line", json!(ax::group_line(g))));
        p.push(("Access", "group-fixed", json!(g.computed)));
        p.push(("Access", "members", serde_json::to_value(ax::member_rows(g)).unwrap()));
        p.push(("Access", "group-rules", serde_json::to_value(ax::group_rule_rows(g, &rules, NOW)).unwrap()));
        let others: Vec<J> = devices.iter().filter(|d| !g.members.contains(d)).map(|d| json!({"value": d, "label": d})).collect();
        p.push(("Access", "add-choices", J::Array(others)));
    };
    let device_view = |p: &mut Vec<(&'static str, &'static str, J)>, d: &str| {
        p.push(("Access", "dev-name", json!(d)));
        p.push(("Access", "dev-groups", json!(ax::groups_of(&groups, d))));
        let joinable: Vec<J> = groups.iter().filter(|g| !g.computed && !g.members.iter().any(|m| m == d)).map(|g| json!({"value": g.name, "label": g.name})).collect();
        p.push(("Access", "join-choices", J::Array(joinable)));
        p.push(("Access", "others", serde_json::to_value(ax::other_rows(&rules, d)).unwrap()));
    };
    match name {
        "rules" => p.push(("", "sel", json!("rules"))),
        "rules-empty" => {
            p.push(("", "sel", json!("rules")));
            p.push(("Access", "rules", json!([])));
        }
        "rules-error" => {
            p.push(("", "sel", json!("rules")));
            p.push(("Access", "live", json!(false)));
            p.push(("Access", "missing", json!("Could not read the rules: the tunlion daemon is not running. Nothing was changed.")));
        }
        "rules-keys" => {
            p.push(("", "sel", json!("rules")));
            p.push(("Access", "focus-rule", json!(rows[1].key)));
            p.push(("Access", "open-rule", json!(rows[1].key)));
        }
        "rule-open" => {
            p.push(("", "sel", json!("rules")));
            p.push(("Access", "open-rule", json!(rows[0].key)));
        }
        "queued" => {
            p.push(("", "sel", json!("rules")));
            p.push(("Access", "said-kind", json!(3)));
            p.push(("Access", "said", json!(tunlion_desktop_common::grants::QUEUED_LINE)));
        }
        "composer" | "composer-pattern" => {
            p.push(("", "sel", json!("rules")));
            p.push(("Access", "composing", json!(true)));
            let who = if name == "composer" { ax::Sel::all() } else { ax::Sel::named("pattern", "web-*") };
            let on = if name == "composer" { ax::Sel::named("group", "servers") } else { ax::Sel::default_set() };
            let verb = if name == "composer" { "shell" } else { "files" };
            let file = if name == "composer" { "preview-grant.json" } else { "preview-grant.json" };
            let pv = ax::preview(&read(c, file)).unwrap();
            p.push(("Access", "who-word", json!(who.word())));
            p.push(("Access", "who-picked", json!(true)));
            p.push(("Access", "on-picked", json!(true)));
            p.push(("Access", "who", json!(if name == "composer" { named } else { named + 2 + devices.len() })));
            p.push(("Access", "verb-word", json!(ax::verb_phrase(verb))));
            p.push(("Access", "verb", json!(ax::VERBS.iter().position(|v| *v == verb).unwrap())));
            p.push(("Access", "prep", json!(ax::prep(verb))));
            p.push(("Access", "on-word", json!(on.word())));
            p.push(("Access", "until-word", json!("until revoked")));
            p.push(("Access", "effect-state", json!(2)));
            p.push(("Access", "effect", json!(ax::effect_words(&pv))));
            let (gains, loses) = ax::effect_parts(&pv);
            p.push(("Access", "gains", json!(gains)));
            p.push(("Access", "loses", json!(loses)));
            if name == "composer-pattern" {
                p.push(("Access", "patterning", json!(true)));
                p.push(("Access", "pattern", json!("web-*")));
                p.push(("Access", "matches", json!("Pattern web-* matches 2 devices now (web-1, web-2).")));
                p.push(("Access", "slot", json!(0)));
            }
        }
        "composer-filter" => {
            p.push(("", "sel", json!("rules")));
            p.push(("Access", "composing", json!(true)));
            p.push(("Access", "slot", json!(0)));
            p.push(("Access", "query", json!("lap")));
            let who = ax::narrow(&ax::sel_choices(&groups, &devices, true), "lap");
            p.push(("Access", "who-choices", choices(&who)));
            p.push(("Access", "who-notes", J::Array(who.iter().map(|x| json!(ax::choice_note(x, &groups))).collect())));
        }
        "composer-clash" | "composer-refused" => {
            p.push(("", "sel", json!("rules")));
            p.push(("Access", "composing", json!(true)));
            let d = ax::Draft { never: false, who: ax::Sel::named("group", "laptops"), verb: "shell".into(), on: ax::Sel::named("group", if name == "composer-clash" { "web-services" } else { "servers" }), until: None };
            p.push(("Access", "who-word", json!(d.who.word())));
            p.push(("Access", "who-picked", json!(true)));
            p.push(("Access", "on-picked", json!(true)));
            p.push(("Access", "verb-word", json!(ax::verb_phrase(&d.verb))));
            p.push(("Access", "on-word", json!(d.on.word())));
            if name == "composer-clash" {
                p.push(("Access", "pick-problem", json!(ax::kind_problem(&d, &groups).unwrap_or_default())));
            } else {
                let pv = ax::preview(&read(c, "preview-grant.json")).unwrap();
                p.push(("Access", "effect-state", json!(2)));
                p.push(("Access", "effect", json!(ax::effect_words(&pv))));
                let (g, l) = ax::effect_parts(&pv);
                p.push(("Access", "gains", json!(g)));
                p.push(("Access", "loses", json!(l)));
                p.push(("Access", "refusal", json!(ax::refusal(&read(c, "refused.json")))));
            }
        }
        "group" => group_view(&mut p, "servers"),
        "group-default" => group_view(&mut p, "@default"),
        "group-create" => {
            group_view(&mut p, "servers");
            p.push(("Access", "creating", json!(true)));
            p.push(("Access", "new-name", json!("kids")));
            p.push(("Access", "new-choices", J::Array(devices.iter().map(|d| json!({"value": d, "label": d})).collect())));
            p.push(("Access", "new-pick", json!(devices.iter().position(|d| d == "pixel").unwrap_or(0))));
            p.push(("Access", "change-at", json!("create")));
            p.push(("Access", "change-state", json!(2)));
            p.push(("Access", "change-effect", json!("pixel joins kids and leaves @default. No device gains or loses access.")));
        }
        "device" => {
            p.push(("", "sel", json!("build-1")));
            p.push(("", "device", dev("build-1", "build-1", "direct", "")));
            p.push(("", "device-status", json!("online · direct (18 ms)")));
            p.push(("", "device-sub", json!("Linux · your device")));
            device_view(&mut p, "build-1");
            let pv = ax::preview(&read(c, "preview-group-add.json")).unwrap();
            p.push(("Access", "change-at", json!("device")));
            p.push(("Access", "change-group", json!("laptops")));
            p.push(("Access", "change-add", json!(true)));
            p.push(("Access", "change-state", json!(2)));
            p.push(("Access", "change-effect", json!(ax::group_effect(&pv, "laptops", true, "build-1", &ax::groups_of(&groups, "build-1"), &rules, NOW))));
        }
        "device-leave" => {
            p.push(("", "sel", json!("build-1")));
            p.push(("", "device", dev("build-1", "build-1", "direct", "")));
            p.push(("", "device-status", json!("online · direct (18 ms)")));
            p.push(("", "device-sub", json!("Linux · your device")));
            device_view(&mut p, "build-1");
            let pv = ax::preview(&read(c, "preview-group-remove.json")).unwrap();
            p.push(("Access", "change-at", json!("device")));
            p.push(("Access", "change-group", json!("servers")));
            p.push(("Access", "change-add", json!(false)));
            p.push(("Access", "change-state", json!(2)));
            p.push(("Access", "change-effect", json!(ax::group_effect(&pv, "servers", false, "build-1", &ax::groups_of(&groups, "build-1"), &rules, NOW))));
        }
        "this" => {
            p.push(("", "sel", json!("this")));
            device_view(&mut p, "work-macbook-pro");
        }
        _ => panic!("no state {name}"),
    }
    p
}

fn set(inst: &ComponentInstance, props: &[(&'static str, &'static str, J)]) -> Vec<String> {
    let mut errs = vec![];
    for (g, k, v) in props {
        let r = if g.is_empty() { inst.set_property(k, val(v)).map_err(|e| e.to_string()) } else { inst.set_global_property(g, k, val(v)).map_err(|e| e.to_string()) };
        if let Err(e) = r {
            errs.push(format!("{g}.{k}: {e}"));
        }
    }
    errs
}

fn draw(window: &MinimalSoftwareWindow, scale: f32, out: &Path) {
    let (w, h) = ((W * scale) as u32, (H * scale) as u32);
    window.set_size(slint::PhysicalSize::new(w, h));
    window.dispatch_event(slint::platform::WindowEvent::Resized { size: slint::LogicalSize::new(W, H) });
    slint::platform::update_timers_and_animations();
    let mut buf = vec![PremultipliedRgbaColor::default(); (w * h) as usize];
    window.request_redraw();
    window.draw_if_needed(|r| {
        r.render(&mut buf, w as usize);
    });
    let mut rgba = Vec::with_capacity(buf.len() * 4);
    for p in &buf {
        let a = p.alpha as u32;
        let un = |c: u8| (c as u32 * 255 + a / 2).checked_div(a).map_or(0, |v| v.min(255) as u8);
        rgba.extend_from_slice(&[un(p.red), un(p.green), un(p.blue), p.alpha]);
    }
    let tmp = out.with_extension("png.part");
    let f = std::fs::File::create(&tmp).unwrap();
    let mut enc = png::Encoder::new(std::io::BufWriter::new(f), w, h);
    enc.set_color(png::ColorType::Rgba);
    enc.set_depth(png::BitDepth::Eight);
    enc.write_header().and_then(|mut wr| wr.write_image_data(&rgba)).unwrap();
    std::fs::rename(&tmp, out).unwrap();
}

fn main() {
    let t0 = Instant::now();
    let repo = PathBuf::from(arg("--repo").expect("--repo DIR"));
    let out = PathBuf::from(arg("--out").expect("--out DIR"));
    let states: Vec<String> = arg("--states").map(|s| s.split(',').map(str::to_string).collect()).unwrap_or_else(|| STATES.iter().map(|s| s.to_string()).collect());
    let themes: Vec<String> = arg("--themes").unwrap_or_else(|| "light,dark".into()).split(',').map(str::to_string).collect();
    let scale: f32 = arg("--scale").and_then(|s| s.parse().ok()).unwrap_or(1.0);
    std::fs::create_dir_all(&out).unwrap();
    let window = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    slint::platform::set_platform(Box::new(Headless(window.clone()))).unwrap();
    let mut compiler = slint_interpreter::Compiler::default();
    compiler.set_library_paths(std::collections::HashMap::from([("tunlion".to_string(), repo.join("desktop/ui-slint/index.slint"))]));
    let result = spin_on::spin_on(compiler.build_from_path(repo.join("desktop/popover/ui/app.slint")));
    // Errors first: they are why nothing rendered; warnings after.
    let mut diags: Vec<(bool, String)> = result.diagnostics().map(|d| (d.level() != slint_interpreter::DiagnosticLevel::Error, d.to_string())).collect();
    diags.sort_by_key(|d| d.0);
    let diags: Vec<String> = diags.into_iter().map(|d| if d.0 { d.1 } else { format!("error: {}", d.1) }).collect();
    let compiled_ms = t0.elapsed().as_millis();
    let Some(def) = result.component("AppWindow") else {
        std::fs::write(out.join("diagnostics.txt"), diags.join("\n")).unwrap();
        eprintln!("{}", diags.join("\n"));
        std::process::exit(1);
    };
    let _ = std::fs::remove_file(out.join("diagnostics.txt"));
    let contract = repo.join("desktop/common/access-contract");
    let mut errors = vec![];
    for theme in &themes {
        for st in &states {
            let inst = def.create().unwrap();
            if let Err(e) = inst.set_global_property("Theme", "force", Value::Number(if theme == "dark" { 2.0 } else { 1.0 })) { errors.push(format!("Theme.force: {e}")); }
            let _ = inst.set_global_property("Motion", "still", Value::Bool(true));
            errors.extend(set(&inst, &state(st, &contract)));
            inst.show().unwrap();
            window.dispatch_event(slint::platform::WindowEvent::ScaleFactorChanged { scale_factor: scale });
            draw(&window, scale, &out.join(format!("{st}-{theme}.png")));
            inst.hide().unwrap();
        }
    }
    errors.sort();
    errors.dedup();
    let timing = json!({"compile_ms": compiled_ms, "total_ms": t0.elapsed().as_millis(), "states": states.len() * themes.len(), "warnings": diags, "errors": errors});
    std::fs::write(out.join("timing.json"), serde_json::to_string_pretty(&timing).unwrap()).unwrap();
    println!("{timing}");
}
