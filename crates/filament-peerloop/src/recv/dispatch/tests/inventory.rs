use serde_json::json;

/// The receive loop's regression suite moved with the loop. Names are part
/// of the contract: a relocation that silently drops one (or a suite) must
/// fail here, not be hidden by unrelated new tests elsewhere.
const RECEIVE_LOOP_TESTS: &[&str] = &[
    "older_version_only_when_no_peer_ran_a_ceremony",
    "a_code_is_consent_and_nothing_else_is",
    "the_receive_help_promises_what_the_code_path_does",
    "a_code_receive_ends_after_its_files_even_while_the_browser_stays_connected",
    "nothing_arrived_at_the_deadline_is_a_timeout",
    "a_received_file_beats_the_deadline",
    "no_deadline_means_no_deadline",
    "accepts_only_a_well_formed_sha256",
    "compares_digest_hex_case_insensitively_and_requires_a_digest",
    "driver_setup_failure_returns_without_a_process_exit",
    "the_library_engine_drives_the_real_receive_dispatch",
    "driver_pre_cancel_is_local_and_returns_after_cleanup",
    "cleanup_stops_a_started_watchdog_before_tasks_and_flush",
    "cancellation_then_cleanup_stops_a_started_watchdog",
    "cleanup_awaits_a_gated_blocking_writer_before_flush",
    "writer_reaping_joins_finished_tasks_and_keeps_running_ones",
    "verify_retry_joins_stream_writers_before_reset",
    "file_end_claims_after_the_last_writer_drained_first",
    "file_end_defers_to_the_last_writer_and_it_emits_once",
    "completion_gate_rearms_after_a_verify_retry",
    "file_end_and_last_writer_emit_one_maybe_complete_when_both_see_zero",
    "sync_task_reaping_and_cleanup_join_owned_servers",
    "daemon_skips_a_failed_peer_step",
    "one_shot_keeps_the_error_unchanged",
    "a_skipped_step_is_logged_to_the_sink",
    "success_passes_through",
    "an_unfronted_question_reaches_the_sink_once",
    "park_budget_bounds",
    "sweep_arms_cover_fire_and_each_stale_way",
    "challenge_hold_expires_at_its_deadline",
    "settle_timeout_reason_names_the_bound",
    "the_redrive_never_overturns_a_final_deny",
    "a_deny_about_missing_proof_still_parks",
    "a_policy_decline_carries_its_reason",
];

#[test]
fn unserved_forward_and_sync_opens_are_named_closes() {
    let forward = json!({ "type": "l2-open", "sid": 0x8000_0042u32 });
    let close = super::unserved_open_close(&forward, crate::refusal::TUNNEL_OFF_REASON)
        .expect("a valid forward sid must get a close");
    assert_eq!(close["type"], "l2-close");
    assert_eq!(close["sid"], 0x8000_0042u32);
    assert!(close["err"]
        .as_str()
        .is_some_and(|reason| reason.contains("tunnelling is off")));

    let sync = json!({ "type": "sync-open", "sid": 0x8000_0043u32 });
    let (sid, close) = crate::recv::servers::sync_unavailable_close(&sync)
        .expect("a valid sync sid must get a close");
    assert_eq!(sid, 0x8000_0043u32);
    assert_eq!(close["type"], "l2-close");
    assert!(close["err"]
        .as_str()
        .is_some_and(|reason| reason.contains("sync")));
}

#[test]
fn unserved_mount_open_is_a_named_close_without_l2() {
    // A Core-like reduced host has l2_enabled=false. The mount-open arm
    // must still answer with a valid sid and a named reason.
    let open = json!({ "type": "mount-open", "sid": 0x8000_0041u32 });
    let close = super::unserved_open_close(&open, "mount serving is off in this core profile")
        .expect("a valid sid must get a close");
    assert_eq!(close["type"], "l2-close");
    assert_eq!(close["sid"], 0x8000_0041u32);
    assert!(close["err"]
        .as_str()
        .is_some_and(|reason| reason.contains("mount serving is off")));
    // A malformed open has no stream to close; it is not fabricated.
    assert!(super::unserved_open_close(&json!({ "type": "mount-open" }), "x").is_none());
}

#[test]
fn fleet_presence_is_disabled_without_a_verifier() {
    #[cfg(not(feature = "fleet"))]
    assert!(!super::fleet_presence_allowed(true, false));
    #[cfg(feature = "fleet")]
    assert!(super::fleet_presence_allowed(true, false));
    assert!(!super::fleet_presence_allowed(false, false));
    assert!(!super::fleet_presence_allowed(true, true), "a cut peer is not dialled on presence");
}

#[test]
fn every_receive_loop_test_is_present_once() {
    // Every file of the module: the loop, its helpers and their tests.
    let source = super::source::everything();
    assert_eq!(RECEIVE_LOOP_TESTS.len(), 34, "the base suite has 34 tests");
    let mut seen = std::collections::HashSet::new();
    for name in RECEIVE_LOOP_TESTS {
        assert!(seen.insert(*name), "duplicate inventory name {name}");
        let needle = format!("fn {name}(");
        assert!(
            source.matches(&needle).count() == 1,
            "receive-loop test {name} is missing or duplicated"
        );
    }
}
