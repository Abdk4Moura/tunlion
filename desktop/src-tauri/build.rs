fn main() {
    // The app's own commands. Declaring them in an app manifest means each one
    // must be granted to a window by a capability. capabilities/local.json
    // grants them only to the Send window.
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(tauri_build::AppManifest::new().commands(&[
        "devices",
        "pick_file",
        "send_file",
        "send_status",
        "cancel_send",
    ])))
    .expect("tauri build");
}
