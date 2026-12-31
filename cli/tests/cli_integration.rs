//! Single-binary consolidation for standalone CLI integration tests.
//!
//! Compiling 18 separate integration binaries linked 18 copies of tokio,
//! webrtc, quinn, ring, reqwest, and clap on every test build. Keeping them as
//! modules in one integration crate cuts 18 links down to 1 while running the
//! exact same tests (`cargo test --test cli_integration <mod>::`).

#[path = "cli_integration/access_bootstrap.rs"]
mod access_bootstrap;
#[path = "cli_integration/access_cut_target.rs"]
mod access_cut_target;
#[path = "cli_integration/arm_mechanism_tests.rs"]
mod arm_mechanism_tests;
#[path = "cli_integration/caps_display_tests.rs"]
mod caps_display_tests;
#[path = "cli_integration/daemon_identity_tests.rs"]
mod daemon_identity_tests;
#[path = "cli_integration/devices_status_tests.rs"]
mod devices_status_tests;
#[path = "cli_integration/home_env_guard.rs"]
mod home_env_guard;
#[path = "cli_integration/id_json_tests.rs"]
mod id_json_tests;
#[path = "cli_integration/install_binary.rs"]
mod install_binary;
#[path = "cli_integration/l3_state_cli.rs"]
mod l3_state_cli;
#[path = "cli_integration/man_install_tests.rs"]
mod man_install_tests;
#[path = "cli_integration/man_tests.rs"]
mod man_tests;
#[path = "cli_integration/one_version_order.rs"]
mod one_version_order;
#[path = "cli_integration/one_restart_advice.rs"]
mod one_restart_advice;
#[path = "cli_integration/one_identity_role.rs"]
mod one_identity_role;
#[path = "cli_integration/proxy_http_pac_tests.rs"]
mod proxy_http_pac_tests;
#[path = "cli_integration/real_device_fixtures.rs"]
mod real_device_fixtures;
#[path = "cli_integration/restart_tests.rs"]
mod restart_tests;
#[path = "cli_integration/requests_json_tests.rs"]
mod requests_json_tests;
#[path = "cli_integration/mcp_stdio.rs"]
mod mcp_stdio;
#[path = "cli_integration/set_contract.rs"]
mod set_contract;
#[path = "cli_integration/status_json_tests.rs"]
mod status_json_tests;
#[path = "cli_integration/surface_output.rs"]
mod surface_output;
#[path = "cli_integration/surface_platform.rs"]
mod surface_platform;
#[path = "cli_integration/surface_state_dirs.rs"]
mod surface_state_dirs;
#[path = "cli_integration/surface_spawn.rs"]
mod surface_spawn;
#[path = "cli_integration/timeout_tests.rs"]
mod timeout_tests;
#[path = "cli_integration/up_already_running_tests.rs"]
mod up_already_running_tests;
#[path = "cli_integration/warm_one_shot_tests.rs"]
mod warm_one_shot_tests;
#[path = "cli_integration/warm_pty_tests.rs"]
mod warm_pty_tests;
#[path = "cli_integration/one_engine_copy.rs"]
mod one_engine_copy;
#[path = "cli_integration/one_ceiling_reader.rs"]
mod one_ceiling_reader;
#[path = "cli_integration/one_lockdown_predicate.rs"]
mod one_lockdown_predicate;
#[path = "cli_integration/one_session_end.rs"]
mod one_session_end;
#[path = "cli_integration/one_fixture_flags.rs"]
mod one_fixture_flags;
#[path = "cli_integration/one_grant_words.rs"]
mod one_grant_words;
#[path = "cli_integration/one_refusal_code.rs"]
mod one_refusal_code;
#[path = "cli_integration/one_refusal_heads.rs"]
mod one_refusal_heads;
#[path = "cli_integration/one_standing_words.rs"]
mod one_standing_words;
#[path = "cli_integration/one_binary_install.rs"]
mod one_binary_install;
