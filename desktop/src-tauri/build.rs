fn main() {
    // The app's own commands. Declaring them in an app manifest means each one
    // must be granted to a window by a capability. capabilities/local.json
    // grants them only to the local windows (tray, send, code). The dashboard
    // window ("main") loads the 127.0.0.1 page and is granted nothing.
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(tauri_build::AppManifest::new().commands(&[
        "api",
        "open_window",
        "quit_app",
        "devices",
        "pick_file",
        "send_file",
        "send_status",
        "cancel_send",
        "set_busy",
        "close_me",
    ])))
    .expect("tauri build");
}
