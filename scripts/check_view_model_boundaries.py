#!/usr/bin/env python3
"""View-model boundary guard (docs/design-view-model.md step 3).

Surfaces render the published model; they never re-derive it. This
scan bans the old derivations in the listing/status paths: raw
list-warm JSON reads, active ping oracles, presence-from-stamps, and
label/short-key formatting. The one adapter module that parses the
model (`cli/src/view_adapter.rs`), the ctl transport, and the
status refused-links read are allowlisted explicitly below.

Usage: python3 scripts/check_view_model_boundaries.py [--self-test]
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

# file -> banned substrings. The status refused read is the one
# surviving list-warm consumer (no refused field in model v1), so
# status_cmd.rs bans the derivation, not the transport call.
BANNED = {
    "cli/src/dispatch/devices_view.rs": [
        "try_list_warm", "try_ping_verdict", "answering_links",
        "split_by_ping", "silent_names", '["links"]', '["route"]',
        '["silent"]', "DeviceRef::resolve", "short_key(",
        "warm_device_names", "warm_route_kind", "warm_device_route",
        "sibling_lockdown", "member_labels_here", "name_by_link",
        "key_member_labels",
    ],
    "cli/src/device_view.rs": [
        "presence(", "PRESENCE_FRESH", '["links"]', '["route"]',
        "warm_device_names", "warm_device_route", "sibling_lockdown",
        "DeviceRef::resolve",
    ],
    "cli/src/dispatch.rs": [
        "answering_links", "try_list_warm",
    ],
    "cli/src/status_cmd.rs": [
        "linked_names", '["links"]',
    ],
    "cli/src/daemon_health.rs": [
        "linked_names", '["links"]',
    ],
    "cli/src/main.rs": [
        "fn warm_device_names", "fn warm_route_kind",
        "fn warm_device_route", "fn sibling_lockdown",
    ],
}


def scan_file(path: pathlib.Path, needles: list[str]) -> list[str]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    # Test code may name the banned things to pin their absence in
    # comments about history; production text only, split like the
    # access-lock guard splits its sources.
    cut = text.find("\n#[cfg(test)]\n")
    if cut >= 0:
        text = text[:cut]
    out = []
    for needle in needles:
        if needle in text:
            out.append(f"{path.relative_to(ROOT)}: banned derivation `{needle}`")
    return out


def scan(root: pathlib.Path = ROOT) -> list[str]:
    errors: list[str] = []
    for rel, needles in BANNED.items():
        errors.extend(scan_file(root / rel, needles))
    return errors


def self_test() -> int:
    fails = 0

    def expect(cond: bool, msg: str) -> None:
        nonlocal fails
        if not cond:
            print(f"FAIL: {msg}")
            fails += 1

    sample = root_sample = None
    del sample, root_sample
    # The banned list itself covers every derivation the adapter
    # deletes; assert the load-bearing needles are present so a
    # future edit cannot quietly empty the guard.
    for rel, needles in BANNED.items():
        expect(len(needles) >= 2, f"{rel} keeps at least two banned patterns")
    expect("try_list_warm" in BANNED["cli/src/dispatch/devices_view.rs"], "listing path bans list-warm reads")
    expect("presence(" in BANNED["cli/src/device_view.rs"], "device_view bans presence derivation")
    expect("linked_names" in BANNED["cli/src/status_cmd.rs"], "status bans linked-from-warm derivation")
    # The refusal read survives by design: status_cmd must not ban the
    # transport call it still legitimately makes for refused links.
    expect("try_list_warm" not in BANNED["cli/src/status_cmd.rs"], "status keeps its refused-links transport read")
    if fails:
        print(f"{fails} self-test failure(s)")
        return 1
    print("boundary guard self-test: ok")
    return 0


def main() -> int:
    if "--self-test" in sys.argv:
        return self_test()
    errors = scan()
    for e in errors:
        print(e)
    if errors:
        print(f"view-model boundaries: FAIL ({len(errors)} violation(s))")
        return 1
    print("view-model boundaries: ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
