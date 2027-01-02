//! The Android app renders what the core answers; it decides nothing. This
//! guard reads the app's Kotlin sources and fails on the patterns of a second
//! source: a ceremony step the core owns, "online" from a timestamp, a name
//! made from a key, a permission worked out locally, the rules of what a typed
//! join text is, a device list read from a file. Each rule names the core
//! answer to render instead. An allowed use is listed by file with its reason.


struct Rule {
    /// The text that marks the pattern (matched on code lines, comments skipped).
    needle: &'static str,
    /// Only a line that also holds this, when set.
    also: Option<&'static str>,
    /// What the core answers instead.
    use_instead: &'static str,
    /// Files (by name) where the pattern is a rendering detail, with the reason in the entry.
    allowed: &'static [&'static str],
}

const RULES: &[Rule] = &[
    Rule { needle: "pendingOwnerConsent", also: None, use_instead: "the core's joining_line (the joiner is told, not asked)", allowed: &[] },
    Rule { needle: "answerOwner(", also: None, use_instead: "no joiner question exists; the owner's yes is the one consent", allowed: &[] },
    Rule { needle: "OwnerConsentScreen", also: None, use_instead: "the core's joining_line, shown on the joined screen", allowed: &[] },
    Rule { needle: "ConsentOutcome", also: None, use_instead: "the core's joining_line", allowed: &[] },
    Rule { needle: "lastSeen >", also: None, use_instead: "DeviceAccess.presence from the core, never a timestamp", allowed: &[] },
    Rule { needle: "lastSeen <", also: None, use_instead: "DeviceAccess.presence from the core, never a timestamp", allowed: &[] },
    Rule { needle: "- lastSeen", also: None, use_instead: "DeviceAccess.presence from the core, never a timestamp", allowed: &[] },
    Rule {
        needle: "currentTimeMillis",
        also: None,
        use_instead: "a core answer; the wall clock decides no state on the phone",
        // Connect.kt: the countdown of a code the core gave an end time for.
        // DevicePage.kt: how long a probe has been waited for.
        // AskMyPhone.kt: the zone offset the core asks for to word times.
        // Feedback.kt: the time stamped on a report file name.
        allowed: &["Connect.kt", "DevicePage.kt", "AskMyPhone.kt", "Feedback.kt"],
    },
    Rule { needle: "chunked(4)", also: None, use_instead: "the key words the core gives (DeviceFacts), never formatted from a key here", allowed: &[] },
    Rule { needle: "Build.MODEL", also: None, use_instead: "Core.device_name(); the model is only the hint PhoneName.hint hands Core.proposed_name and Core.default_device_name", allowed: &["PhoneName.kt"] },
    Rule { needle: "DEVICE_NAME", also: None, use_instead: "PhoneName.hint, the one choice of this phone's own word for itself", allowed: &["PhoneName.kt"] },
    Rule { needle: "devices.count {", also: None, use_instead: "Core.device_counts(), the one count behind \"N of M online\"", allowed: &[] },
    Rule { needle: "canAttemptSend", also: None, use_instead: "DeviceAccess.may_send from the core", allowed: &[] },
    Rule { needle: "isEffective(", also: None, use_instead: "DeviceAccess.may_send / may_shell from the core", allowed: &[] },
    Rule { needle: "isPairingCode", also: None, use_instead: "classify_join_text from the core", allowed: &[] },
    Rule { needle: "isTransferCode", also: None, use_instead: "classify_join_text from the core", allowed: &[] },
    Rule { needle: "base58", also: None, use_instead: "classify_join_text from the core", allowed: &[] },
    Rule { needle: "\"filament-invite:", also: None, use_instead: "classify_join_text from the core", allowed: &[] },
    Rule { needle: "\"tlk_", also: None, use_instead: "classify_join_text from the core", allowed: &[] },
    Rule { needle: "devices.json", also: None, use_instead: "the core's device list", allowed: &[] },
    Rule { needle: "access/local.json", also: None, use_instead: "the core's status", allowed: &[] },
    Rule { needle: "0.0.0.0/0", also: None, use_instead: "the core's VpnPlan routes; an exit node never decides default routes in Kotlin", allowed: &[] },
    Rule { needle: "::/0", also: None, use_instead: "the core's VpnPlan routes; an exit node never decides default routes in Kotlin", allowed: &[] },
    Rule { needle: "fdf1:1af7:c30d", also: None, use_instead: "the core's VpnPlan addresses, DNS server and routes", allowed: &[] },
    Rule { needle: "198.18.0.0", also: None, use_instead: "the core's VpnPlan routes", allowed: &[] },
    Rule { needle: "addRoute(", also: None, use_instead: "only AvailabilityService applies the core VpnPlan, never a screen", allowed: &["AvailabilityService.kt"] },
    Rule { needle: "addDnsServer(", also: None, use_instead: "only AvailabilityService applies the core VpnPlan, never a screen", allowed: &["AvailabilityService.kt"] },
    Rule { needle: "addDisallowedApplication(", also: None, use_instead: "only AvailabilityService applies the core VpnPlan, never a screen", allowed: &["AvailabilityService.kt"] },
];

fn is_comment(line: &str) -> bool {
    let t = line.trim_start();
    t.starts_with("//") || t.starts_with("/*") || t.starts_with('*')
}

/// Every violation in `source`: `(line, needle, use_instead)`. Pure.
fn violations(file: &str, source: &str) -> Vec<(usize, &'static str, &'static str)> {
    let mut hits = Vec::new();
    for (i, line) in source.lines().enumerate() {
        if is_comment(line) {
            continue;
        }
        for rule in RULES {
            if rule.allowed.contains(&file) || !line.contains(rule.needle) {
                continue;
            }
            if rule.also.is_some_and(|also| !line.to_lowercase().contains(also)) {
                continue;
            }
            hits.push((i + 1, rule.needle, rule.use_instead));
        }
    }
    hits
}

#[test]
fn the_guard_sees_each_known_second_source() {
    let sample = "val a = core.pendingOwnerConsent()\nval b = f.deviceKey?.take(8)?.chunked(4)\nval o = lastSeen > now - 60\nval c = x.canAttemptSend\n// answerOwner( in a comment is fine\n";
    let found: Vec<&str> = violations("X.kt", sample).iter().map(|v| v.1).collect();
    assert_eq!(found, ["pendingOwnerConsent", "chunked(4)", "lastSeen >", "canAttemptSend"]);
}

#[test]
fn android_renders_the_core_and_decides_nothing() {
    // The debug demo core fabricates sample data and is not shipped. The
    // generated bindings (`uniffi`) are the core's own surface, not app code.
    let files: Vec<(String, std::path::PathBuf)> =
        tunlion_source_scan::workspace_files_with(&["android/app/src/main"], "kt")
            .into_iter()
            .filter(|(rel, _)| !rel.split('/').any(|c| c == "uniffi"))
            .collect();
    assert!(!files.is_empty(), "no Kotlin sources found under android/app/src");
    let mut report = Vec::new();
    for (rel, path) in files {
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        let source = tunlion_source_scan::read(&path);
        for (line, needle, instead) in violations(&name, &source) {
            report.push(format!("{rel}:{line}: `{needle}`; render {instead}"));
        }
    }
    assert!(report.is_empty(), "second sources in the Android app:\n{}", report.join("\n"));
}

/// Each of these sentences has one home; a second copy in any shipped Rust or
/// Kotlin source fails here.
const ONE_HOME: &[(&str, &[&str])] = &[
    ("internet traffic would go out through", &["cli/src/request_words.rs"]),
    ("can join group {g} with this key", &["cli/src/let_in.rs"]),
    ("The code works once, for 10 minutes", &["cli/src/let_in.rs"]),
    ("No, keep off", &["crates/tunlion-core/src/phone_net.rs"]),
    // A person's lengths, the phone's included.
    ("\"1 week\"", &["cli/src/let_in.rs"]),
    // Which requests are listed.
    ("r.target_is_here || r.target_owner_enrolled", &["crates/filament-peerloop/src/access_store.rs"]),
];

#[test]
fn shared_wording_has_one_home() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let scopes = ["crates", "cli/src", "desktop/common/src", "desktop/popover/src", "android/app/src/main"];
    let files: Vec<String> = tunlion_source_scan::workspace_files_with(&scopes, "rs")
        .into_iter()
        .chain(tunlion_source_scan::workspace_files_with(&["android/app/src/main"], "kt"))
        .map(|(rel, _)| rel)
        .filter(|rel| !rel.contains("/tests/") && !rel.split('/').any(|c| c == "uniffi" || c == "target"))
        .collect();
    for (sentence, homes) in ONE_HOME {
        let found: Vec<&String> = files
            .iter()
            .filter(|rel| {
                let source = tunlion_source_scan::read(&root.join(rel));
                let shipped = tunlion_source_scan::production(&source);
                shipped.lines().any(|l| !is_comment(l) && l.contains(sentence))
            })
            .collect();
        assert_eq!(found, *homes, "{sentence}");
    }
}

/// Who may approve a request is the core's `RequestRow::approve_with`
/// (`requests::approve_with`, from `may_approve`'s rule): the phone's core
/// renders it, and never decides it again from the verb and the target.
#[test]
fn the_phone_reads_who_approves_from_the_core() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/phone_net.rs");
    let source = tunlion_source_scan::read(&root);
    let shipped = tunlion_source_scan::production(&source);
    for l in shipped.lines().filter(|l| !is_comment(l) && l.contains("target_is_here")) {
        for n in ["Asked::Route", "Asked::Use", "is_exit", "is_route"] {
            assert!(!l.contains(n), "who approves is decided again: {l}");
        }
    }
    assert!(shipped.contains("approve_with"), "the card reads approve_with");
}

/// A device nobody is at joins with a join key, through Let someone in alone
/// (`phone_let_in`): the app makes no key or code for it itself, and keeps no
/// lengths of its own.
#[test]
fn the_phone_makes_no_code_for_an_unattended_device() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for (rel, _) in tunlion_source_scan::workspace_files_with(&["android/app/src/main"], "kt") {
        if rel.split('/').any(|c| c == "uniffi") {
            continue;
        }
        let source = tunlion_source_scan::read(&root.join(&rel));
        for l in source.lines().filter(|l| !is_comment(l)) {
            let lengths = ["\"Today\"", "\"1 hour\"", "\"8 hours\"", "\"1 day\"", "\"7 days\"", "\"1 week\"", "\"30 days\"", "\"90 days\""];
            for needle in ["CoreInviteKind.JOIN_KEY", "JoinCodeKind.JOIN_KEY", "CODE_LENGTHS", "untilMidnight"].into_iter().chain(lengths) {
                assert!(!l.contains(needle), "{rel}: {}", l.trim());
            }
        }
    }
}

/// Every way this phone introduces itself (a code, a join key, an invitation)
/// is a core call from the adapter alone, handing the core the typed name and
/// PhoneName.hint: the core's `Core::proposed_name` chooses, so a blank never
/// becomes a key suffix (`device-557a`, what the owner saw).
#[test]
fn every_join_hands_the_core_the_phones_hint() {
    let calls = ["session.redeemJoinCode(", "session.joinWithKey(", "session.joinInvitation("];
    let mut seen = std::collections::BTreeMap::new();
    for (rel, path) in tunlion_source_scan::workspace_files_with(&["android"], "kt") {
        if rel.split('/').any(|c| c == "uniffi" || c == "build") {
            continue;
        }
        let source = tunlion_source_scan::read(&path);
        for l in source.lines().filter(|l| !is_comment(l)) {
            for call in calls.iter().filter(|c| l.contains(*c)) {
                assert!(rel.ends_with("/NativeTunlionCore.kt"), "{call} outside the adapter: {rel}: {}", l.trim());
                assert!(l.contains("PhoneName.hint(context)"), "{call} must hand the core PhoneName.hint: {}", l.trim());
                *seen.entry(*call).or_insert(0) += 1;
            }
        }
    }
    assert_eq!(seen.len(), calls.len(), "a join call is missing from the adapter: {seen:?}");
}
