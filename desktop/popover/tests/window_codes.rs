//! Make a code, I have a code and Rename run their CLI verbs through a fake
//! `tunlion` that answers each way the CLI can:
//! - `add --via code --json` prints the code event, then a result line
//!   naming the outcome (member, paired, browser, unconfirmed), or an error,
//!   or a second code (a re-mint), or waits on its stdin;
//! - `join` and `devices rename` record their argv.
//! The window must show the code it was given, say only what the result line
//! says, end the command on Cancel code (no process left) and when the window
//! goes, make Let someone in's code for a person with the access and length
//! picked, and refuse what is not a pairing code before running anything.
//!
//! One test in its own process: the testing platform is installed once.
#![cfg(unix)]
#[cfg(not(feature = "renders"))]
compile_error!("the popover tests drive the mockup fixtures: run them with --features renders (tunlion-popover/renders)");

use slint::{ComponentHandle, Model};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use tunlion_popover as pop;

const FAKE: &str = r#"#!/bin/sh
d="$FAKE_DIR"
echo "$*" >> "$d/argv.log"
case "$1" in
  add)
    echo $$ > "$d/add.pid"
    case "$(cat "$d/mode")" in
      error) echo '{"ok":false,"error":{"code":"other","exit":1,"message":"no owner key here"}}'; exit 1 ;;
      remint) echo '{"event":"code","code":"first-word-111"}'; sleep 0.3; echo '{"event":"code","code":"second-word-222"}'; exec cat > /dev/null ;;
      wait) echo '{"event":"code","code":"brave-otter-1234"}'; exec cat > /dev/null ;;
      silent) echo '{"event":"code","code":"brave-otter-1234"}'; sleep 0.2; exit 0 ;;
      *) echo '{"event":"code","code":"brave-otter-1234"}'; sleep 0.2; echo "{\"ok\":true,\"verb\":\"add\",\"name\":\"phone\",\"outcome\":\"$(cat "$d/mode")\"}"; exit 0 ;;
    esac ;;
  join) echo '{"ok":true}' ;;
  devices)
    if [ "$2" = rename ]; then echo '{"ok":true}'; else cat "$d/devices.json"; fi ;;
  requests) cat "$d/requests.json" ;;
  status) cat "$d/status.json" ;;
  *) exit 2 ;;
esac
"#;

/// Let timers and the worker threads run until `f` holds.
fn until(what: &str, f: impl Fn() -> bool) {
    for _ in 0..600 {
        if f() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
        i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(20));
    }
    panic!("timed out waiting for {what}");
}

fn alive(pid: &str) -> bool {
    std::process::Command::new("kill").args(["-0", pid]).stderr(std::process::Stdio::null()).status().is_ok_and(|s| s.success())
}

struct Fake {
    dir: PathBuf,
}

impl Fake {
    fn new() -> Fake {
        let dir = std::env::temp_dir().join(format!("tl-window-codes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let v: serde_json::Value = serde_json::from_str(pop::window::FIXTURE).unwrap();
        for (f, k) in [("devices.json", "devices"), ("requests.json", "requests"), ("status.json", "status")] {
            std::fs::write(dir.join(f), v[k].to_string()).unwrap();
        }
        let exe = dir.join("tunlion");
        std::fs::write(&exe, FAKE).unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        // SAFETY: set before any thread of this test reads the environment.
        unsafe {
            std::env::set_var("TUNLION_DESKTOP_CLI", &exe);
            std::env::set_var("FAKE_DIR", &dir);
            std::env::set_var("TUNLION_DESKTOP_STATE", dir.join("state"));
        }
        Fake { dir }
    }

    fn arm(&self, mode: &str) {
        std::fs::write(self.dir.join("mode"), mode).unwrap();
        let _ = std::fs::remove_file(self.dir.join("argv.log"));
        let _ = std::fs::remove_file(self.dir.join("add.pid"));
    }

    fn argv(&self) -> Vec<String> {
        argv(&self.dir)
    }

    fn pid(&self) -> String {
        std::fs::read_to_string(self.dir.join("add.pid")).unwrap_or_default().trim().to_string()
    }
}

fn argv(d: &Path) -> Vec<String> {
    let all = std::fs::read_to_string(d.join("argv.log")).unwrap_or_default();
    all.lines().filter(|l| l.starts_with("add ") || l.starts_with("join ") || l.starts_with("devices rename")).map(str::to_string).collect()
}

fn window(state: &str) -> pop::AppWindow {
    let ui = pop::AppWindow::new().unwrap();
    pop::window::fixture(&ui, state, false).unwrap();
    ui.show().unwrap();
    ui
}

/// Make a code for `kind` and `name` with the fake in `mode`; returns the
/// window once it ended.
fn made(fake: &Fake, mode: &str, kind: i32) -> pop::AppWindow {
    fake.arm(mode);
    let ui = window("A/this");
    ui.invoke_connect_device();
    assert_eq!(ui.get_sheet().as_str(), "make");
    ui.invoke_make_code(kind, "phone".into());
    until("the result", || ui.get_sheet() == "mdone");
    ui
}

#[test]
fn codes_join_and_rename_say_only_what_the_cli_said() {
    i_slint_backend_testing::init_no_event_loop();
    let fake = Fake::new();

    // The window asks for a device of mine by default, through --json, and
    // shows the CLI's code; the result line decides what it says.
    let ui = made(&fake, "member", 0);
    assert_eq!(fake.argv(), ["add --for device --name phone --via code --json"]);
    assert_eq!(ui.get_make_tone(), 1);
    assert_eq!(ui.get_make_line().as_str(), "They used the code. phone is one of your devices now.");

    let ui = made(&fake, "browser", 0);
    assert!(ui.get_make_line().contains("can't be one of your devices"), "{}", ui.get_make_line());
    assert!(!ui.get_make_line().contains("is one of your devices now"));

    let ui = made(&fake, "external", 0);
    assert!(ui.get_make_line().contains("not one of your devices"), "{}", ui.get_make_line());
    assert_eq!(ui.get_make_tone(), 2, "a device of another owner is not what was asked");

    let ui = made(&fake, "unconfirmed", 0);
    assert_eq!(ui.get_make_tone(), 2, "an unconfirmed certificate is not done");

    // A person's code without the access and length picked is not made:
    // Another person is the one way to a person's code.
    fake.arm("paired");
    let ui = window("A/this");
    ui.invoke_make_code(1, "phone".into());
    assert!(fake.argv().is_empty(), "{:?}", fake.argv());
    assert_ne!(ui.get_sheet().as_str(), "making");

    // Exit 0 with no result line claims nothing.
    let ui = made(&fake, "silent", 0);
    assert!(!ui.get_make_line().contains("one of your devices"), "{}", ui.get_make_line());

    // An error before any code: said, nothing shown as a code.
    let ui = made(&fake, "error", 0);
    assert_eq!(ui.get_make_line().as_str(), "No code was made: no owner key here");

    // The code on screen is the CLI's, and a re-mint replaces it.
    fake.arm("remint");
    let ui = window("A/this");
    ui.invoke_make_code(0, "phone".into());
    until("the second code", || ui.get_sheet_code() == "second-word-222");
    assert_eq!(ui.get_sheet().as_str(), "mcode");

    // Cancel code ends the command: no process left, and the sheet says so.
    let pid = fake.pid();
    assert!(alive(&pid), "the fake add is not running");
    ui.invoke_cancel_code();
    until("the cancel", || ui.get_sheet() == "mdone");
    assert_eq!(ui.get_make_line().as_str(), "Code cancelled. Nobody can use it now.");
    assert!(!alive(&pid), "Cancel code left `tunlion add` running");

    // The window going ends a code being shown.
    fake.arm("wait");
    let ui = window("A/this");
    ui.invoke_make_code(0, "phone".into());
    until("the code", || ui.get_sheet() == "mcode");
    let pid = fake.pid();
    assert!(alive(&pid));
    ui.hide().unwrap();
    drop(ui);
    // The window's state goes with its last handle (the callbacks hold it).
    until("the add to end", || !alive(&pid));

    // Let someone in > Another person: a code for a person with exactly
    // the access and length on screen, the CLI's default length first; the
    // sentence shown is whole, and the page says what they got.
    fake.arm("paired");
    let ui = window("C/sheet");
    assert_eq!((ui.get_sel().as_str(), ui.get_sheet().as_str()), ("letin", "sheet"));
    assert_eq!((ui.get_invite_files(), ui.get_invite_folders(), ui.get_invite_shell(), ui.get_sheet_len()), (true, false, false, 2));
    let shown = ui.invoke_invite_line(1, ui.get_sheet_len(), ui.get_this_lower());
    assert!(shown.contains("use this Mac for files, for 1 day,") && !shown.contains("until"), "{shown}");
    let lens: Vec<String> = (0..ui.get_sheet_lens().row_count()).map(|i| ui.get_sheet_lens().row_data(i).unwrap().label.to_string()).collect();
    assert_eq!(lens, ["1 hour", "8 hours", "1 day", "1 week"]);
    ui.invoke_show_code();
    until("the result", || ui.get_sheet() == "mdone");
    assert_eq!(fake.argv(), ["add --for person --allow transfer --expires 24h --via code --json"]);
    assert_eq!(ui.get_make_kind(), 1, "Let someone in made a code for a device of mine");
    assert_eq!(ui.get_make_line().as_str(), "They used the code. The other device is paired with this device. They can use this Mac for files, for 1 day.");
    // Folders and a shell for 1 hour are folders and a shell for 1 hour;
    // the code is in the open list while it works, and Cancel there ends it.
    fake.arm("wait");
    let ui = window("C/sheet");
    ui.set_invite_files(false);
    ui.set_invite_folders(true);
    ui.set_invite_shell(true);
    ui.set_sheet_len(0);
    ui.invoke_show_code();
    until("the code", || ui.get_sheet() == "mcode");
    assert_eq!(fake.argv(), ["add --for person --allow mount,shell --expires 1h --via code --json"]);
    assert_eq!(ui.get_make_gets().as_str(), "use this Mac for folders and a shell, for 1 hour");
    let open: Vec<String> = (0..ui.get_open_items().row_count()).map(|i| ui.get_open_items().row_data(i).unwrap().key.to_string()).collect();
    assert_eq!(open.first().map(String::as_str), Some("code"), "{open:?}");
    // Another path waits while a code is out.
    ui.invoke_pick_path(0);
    assert_eq!(ui.get_sheet().as_str(), "mcode");
    ui.invoke_open_act("code".into());
    until("the cancel", || ui.get_sheet() == "mdone");
    assert_eq!(ui.get_make_line().as_str(), "Code cancelled. Nobody can use it now.");
    assert!((0..ui.get_open_items().row_count()).all(|i| ui.get_open_items().row_data(i).unwrap().key != "code"), "a cancelled code is not open");
    // Nothing ticked: nothing runs.
    fake.arm("member");
    ui.invoke_pick_path(2);
    ui.set_invite_files(false);
    ui.set_invite_folders(false);
    ui.set_invite_shell(false);
    ui.invoke_show_code();
    assert_eq!(ui.get_sheet().as_str(), "sheet");
    assert!(fake.argv().is_empty(), "{:?}", fake.argv());
    // My own new device is the plain code, and says nothing of an access
    // it does not give.
    ui.invoke_pick_path(0);
    assert_eq!((ui.get_sheet().as_str(), ui.get_make_kind()), ("make", 0));
    ui.invoke_make_code(0, "phone".into());
    until("the result", || ui.get_sheet() == "mdone");
    assert_eq!(fake.argv(), ["add --for device --name phone --via code --json"]);
    assert_eq!(ui.get_make_line().as_str(), "They used the code. phone is one of your devices now.");

    // An open invitation's Withdraw runs the CLI's own withdraw, by its id;
    // an id that is not one runs nothing.
    fake.arm("member");
    let ui = window("C/letin");
    ui.invoke_open_act("inv:a1b2c3d4e5f6".into());
    until("the withdraw", || ui.get_status() != 0);
    assert_eq!(fake.argv(), ["add --withdraw a1b2c3d4e5f6 --yes --json"]);
    fake.arm("member");
    ui.invoke_open_act("inv:-rf x".into());
    assert!(fake.argv().is_empty(), "{:?}", fake.argv());

    // I have a code: only a pairing code runs, after `--`.
    fake.arm("member");
    let ui = window("A/this");
    ui.invoke_have_code();
    assert_eq!(ui.get_sheet().as_str(), "join");
    ui.invoke_join_code("laptop.invite".into());
    assert!(fake.argv().is_empty(), "a path ran: {:?}", fake.argv());
    ui.invoke_join_code("Brave-Otter-1234".into());
    until("the join", || ui.get_status() == 1);
    assert_eq!(fake.argv(), ["join -y --json -- brave-otter-1234"]);

    // Rename runs `devices rename -- OLD NEW` and shows the new name.
    fake.arm("member");
    let ui = window("A/pop");
    let old = ui.get_sel().to_string();
    ui.invoke_menu_item("Rename…".into());
    assert_eq!((ui.get_sheet().as_str(), ui.get_entry().as_str()), ("rename", old.as_str()));
    ui.invoke_rename_device("studio-mini".into());
    until("the rename", || ui.get_status() == 1);
    assert_eq!(fake.argv(), [format!("devices rename -- {old} studio-mini")]);
}
