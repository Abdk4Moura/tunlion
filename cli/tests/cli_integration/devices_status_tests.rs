//! Tests for `tunlion devices` status table display.
//!
//! These tests verify that `tunlion devices` shows aligned, colored output
//! with address and last-seen information.

use std::process::Command;

/// Get the path to the tunlion binary built with test-hooks feature.
fn filament_bin() -> std::path::PathBuf {
    // Cargo hands integration tests the exact path of the package binary it
    // built. Deriving it from `current_exe` assumed a `target/debug/tunlion`
    // that only exists when some earlier step happened to build it.
    std::path::PathBuf::from(env!("CARGO_BIN_EXE_tunlion"))
}

/// Test that `tunlion devices` shows the final empty-state copy.
#[test]
fn devices_empty_shows_message() {
    let bin = filament_bin();

    let output = Command::new(&bin)
        .env("TUNLION_CONFIG_DIR", std::env::temp_dir().join("filament-devices-test-empty"))
        .arg("devices")
        .output()
        .expect("failed to execute tunlion");

    let stdout = String::from_utf8_lossy(&output.stdout);

    assert!(
        stdout.contains("No devices yet."),
        "Expected the empty devices message, got: {}",
        stdout
    );
}

/// Test that `tunlion devices` shows the tiered listing for legacy records.
#[test]
fn devices_shows_table_headers() {
    let bin = filament_bin();
    let config_dir = std::env::temp_dir().join("filament-devices-test-headers");

    // Create a minimal devices.json with a test device
    std::fs::create_dir_all(&config_dir).unwrap();
    let devices_json = config_dir.join(filament_peerloop::recv::store::DEVICES_FILE);
    filament_peerloop::recv::store::write_devices_json(devices_json.parent().unwrap(), r#"[
        {
            "name": "test-device",
            "secret": "abc123def456",
            "lastSeen": 1700000000,
            "overlayV6": "fd00::1"
        }
    ]"#).unwrap();

    let output = Command::new(&bin)
        .env("TUNLION_CONFIG_DIR", &config_dir)
        .arg("devices")
        .output()
        .expect("failed to execute tunlion");

    let stdout = String::from_utf8_lossy(&output.stdout);

    // #240: this test used to require "promote to continue" and the hint
    // "tunlion devices promote test-device". Both were removed because the
    // verb does not exist (#191), nothing was actually blocked (a transfer to
    // such a device works immediately, verified between two machines), and the
    // tier heading blamed "paired before scoped trust" for pairings made
    // minutes earlier on the current build.
    //
    // The test was pinning the defect, so it failed when the defect was fixed.
    // It now pins the property that matters and that a future rewrite must not
    // lose: the row states the condition and prescribes no action.
    assert!(
        stdout.contains("NEEDS REVIEW"),
        "Expected the needs-review listing, got: {}",
        stdout
    );

    assert!(
        !stdout.contains("promote to continue"),
        "Must not claim something is blocked: nothing is. Got: {}",
        stdout
    );

    assert!(
        !stdout.contains("devices promote"),
        "Must not prescribe `devices promote`, which is not a verb (#191). Got: {}",
        stdout
    );

    // Should contain the device name
    assert!(
        stdout.contains("test-device"),
        "Expected 'test-device' in output, got: {}",
        stdout
    );

    // The address is not on the human row: like a capability or a
    // certificate's expiry, it is in `devices --json` (`address`). The row is
    // `doctor`'s shape: name, one status word, a short state.
    assert!(
        !stdout.contains("fd00::1"),
        "the address belongs to devices --json, not the human row, got: {}",
        stdout
    );

    // The closing "local index" note is cut; no dots anywhere.
    assert!(
        !stdout.contains("local index") && !stdout.contains('\u{25cf}') && !stdout.contains('\u{25d0}'),
        "the list must read like doctor, got: {}",
        stdout
    );

    // Cleanup
    std::fs::remove_dir_all(&config_dir).ok();
}

/// Test that `tunlion devices --json` includes new fields.
#[test]
fn devices_json_includes_new_fields() {
    let bin = filament_bin();
    let config_dir = std::env::temp_dir().join("filament-devices-test-json");

    // Create a minimal devices.json with a test device
    std::fs::create_dir_all(&config_dir).unwrap();
    let devices_json = config_dir.join(filament_peerloop::recv::store::DEVICES_FILE);
    filament_peerloop::recv::store::write_devices_json(devices_json.parent().unwrap(), r#"[
        {
            "name": "test-device",
            "secret": "abc123def456",
            "lastSeen": 1700000000,
            "overlayV6": "fd00::1",
            "caps": ["transfer", "shell"]
        }
    ]"#).unwrap();

    let output = Command::new(&bin)
        .env("TUNLION_CONFIG_DIR", &config_dir)
        .arg("devices")
        .arg("--json")
        .output()
        .expect("failed to execute tunlion");

    let stdout = String::from_utf8_lossy(&output.stdout);

    // One JSON document in the shared envelope (schema 2; schema 1 was the
    // bare array, now `data.devices` unchanged one level down).
    let doc: serde_json::Value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|e| panic!("devices --json is not one JSON document ({e}): {stdout}"));
    assert_eq!(doc["ok"], serde_json::json!(true), "{stdout}");
    assert_eq!(doc["verb"], serde_json::json!("devices"), "{stdout}");
    assert_eq!(doc["schema"], serde_json::json!(2), "{stdout}");
    let rows = doc["data"]["devices"].as_array().expect("data.devices is the array");
    assert_eq!(rows.len(), 1, "{stdout}");
    assert_eq!(rows[0]["name"], serde_json::json!("test-device"));
    // No daemon here: nothing can know whether it is online, so it says null,
    // the same as the human row omitting it, never a confident false.
    assert!(rows[0]["online"].is_null(), "{stdout}");

    // Should contain the new fields
    assert!(
        stdout.contains("\"lastSeen\""),
        "Expected 'lastSeen' field in JSON, got: {}",
        stdout
    );
    assert!(
        stdout.contains("\"address\""),
        "Expected 'address' field in JSON, got: {}",
        stdout
    );
    assert!(
        stdout.contains("\"mesh\""),
        "Expected 'mesh' field in JSON, got: {}",
        stdout
    );

    // Should contain the device data
    assert!(
        stdout.contains("test-device"),
        "Expected 'test-device' in JSON, got: {}",
        stdout
    );
    assert!(
        stdout.contains("fd00::1"),
        "Expected address in JSON, got: {}",
        stdout
    );

    // Cleanup
    std::fs::remove_dir_all(&config_dir).ok();
}
