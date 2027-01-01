#!/usr/bin/env python3
"""The `tunlion` the app runs during a flowcheck (TUNLION_DESKTOP_CLI).

Every call the app makes comes here, is logged (calls.log), and is checked
against a list of what a flowcheck may do. Anything else is refused before
it reaches tunlion (refused.log, and the app sees a failed command), so a
stray click can never remove, freeze, revoke, grant, answer a request or
touch an owner key.

Allowed:
- reads: status, requests (the list), devices [NAME], set (the list, or one
  key), owner list, pending list, join-keys (the list), grants, rules,
  groups (the list), reach, id, --version;
- any command with --preview (it signs and changes nothing);
- `set telemetry -- on|off` (the diagnostics toggle) and `set stun --
  +URL|-URL` for flowcheck's own test entry only, and `set telemetry|stun
  --unset` (the restore);
- `add --for device|person [--name N] --via code` (a pairing code; it ends
  when the window cancels it), unless FLOWCHECK_NO_CODES=1.

    cli_guard.py real BIN DIR ARGS...    forward allowed calls to BIN
    cli_guard.py fake FIXTURE DIR ARGS... answer from FIXTURE (a JSON file),
                                          keeping changes in DIR/fake-state.json
"""
import json
import os
import signal
import subprocess
import sys
import time

TEST_STUN = "stun:flowcheck.invalid:3478"


def allowed(a):
    """(True, why) when argv `a` may run in a flowcheck."""
    if not a:
        return False, "no command"
    if "--preview" in a:
        return True, "preview"
    v = a[0]
    rest = [x for x in a[1:] if x != "--json"]
    if v in ("--version", "version", "status", "id", "grants", "reach"):
        return True, "read"
    if v == "requests":
        return (not rest or rest[0].startswith("-")), "read" if not rest else "requests " + rest[0]
    if v == "devices":
        return (len(rest) <= 1 and not (rest and rest[0] in ("rename", "remove", "freeze"))), "read"
    if v in ("owner", "pending"):
        return (rest[:1] == ["list"]), " ".join(a[:2])
    if v == "join-keys":
        return (not rest), "read"
    if v in ("rules", "groups"):
        return (not rest), "read"
    if v == "set":
        if len(rest) <= 1 and not any(x.startswith("--") and x not in ("--json",) for x in rest):
            return True, "read"
        key = rest[0]
        if rest[1:] == ["--unset"] and key in ("telemetry", "stun"):
            return True, "restore"
        if "--" in rest:
            val = rest[rest.index("--") + 1:]
            if key == "telemetry" and val in (["on"], ["off"]) and rest.index("--") == 1:
                return True, "diagnostics toggle"
            if key == "stun" and val in (["+" + TEST_STUN], ["-" + TEST_STUN]) and rest.index("--") == 1:
                return True, "test STUN entry"
        return False, f"set {key} (only telemetry and flowcheck's own STUN entry may change)"
    if v == "add" and os.environ.get("FLOWCHECK_NO_CODES") != "1":
        ok = "--withdraw" not in a and "--via" in a and a[a.index("--via") + 1:a.index("--via") + 2] == ["code"]
        return ok, "pairing code"
    return False, v


def log(d, name, line):
    with open(os.path.join(d, name), "a") as f:
        f.write(f"{time.strftime('%H:%M:%S')} {line}\n")


def refuse(d, a, why):
    log(d, "refused.log", " ".join(a) + f"  [{why}]")
    print(json.dumps({"ok": False, "error": "flowcheck refused this command: it would change something"}))
    print("flowcheck refused this command: it would change something", file=sys.stderr)
    return 1


# ---------------------------------------------------------------------------
# The fake: answers from a fixture (the desktop's fixtures/window.json shapes).

def fake(fixture, d, a):
    sp = os.path.join(d, "fake-state.json")
    if os.path.exists(sp):
        st = json.load(open(sp))
    else:
        st = json.load(open(fixture))
        # Move the fixture's Unix times to now, so nothing reads as days old.
        shift = int(time.time()) - int(st.get("now", time.time()))

        def mv(v):
            if isinstance(v, dict):
                return {k: mv(x) for k, x in v.items()}
            if isinstance(v, list):
                return [mv(x) for x in v]
            if isinstance(v, int) and not isinstance(v, bool) and 1_700_000_000 < v < 1_900_000_000:
                return v + shift
            return v

        st = mv(st)
    out = lambda v: print(json.dumps(v))
    rest = [x for x in a[1:] if x != "--json"]
    v = a[0]
    if v == "--version":
        print("tunlion 0.0.0-fake (flowcheck fixture)")
    elif v == "status":
        out(st["status"])
    elif v == "requests":
        out(st["requests"])
    elif v == "devices":
        out(st["views"].get(rest[0], {"ok": False, "error": f"no device {rest[0]}"}) if rest else st["devices"])
    elif v == "owner":
        out(st["owner"])
    elif v == "pending":
        out(st.get("pending", {"ok": True, "count": 0, "items": []}))
    elif v == "join-keys":
        out(st["keys"])
    elif v == "grants":
        out(st.get("grants", {"ok": True, "grants": []}))
    elif v == "rules":
        out(st.get("rules", {"ok": True, "rules": []}))
    elif v == "groups":
        out(st.get("groups", {"ok": True, "groups": []}))
    elif v == "reach":
        time.sleep(1)
        out(st["reach"]["direct"])
    elif v == "id":
        out({"ok": True, "name": st["me"]})
    elif "--preview" in a:
        out(st.get("preview_grant", {"ok": True, "preview": True}))
    elif v == "set":
        rows = {r["key"]: r for r in st["settings"]}
        if not rest:
            out(st["settings"])
        elif len(rest) == 1:
            r = rows.get(rest[0])
            out({"ok": True, "key": rest[0], "value": r["value"] if r else None} if rest[0] != "name" else {"ok": True, "value": st["me"]})
        else:
            r = rows[rest[0]]
            if "--unset" in rest:
                r["value"], r["origin"] = r["default"], "default"
            else:
                val = rest[rest.index("--") + 1]
                if rest[0] == "stun":
                    items = [x for x in r["value"].split(",") if x]
                    if val.startswith("+") and val[1:] not in items:
                        items.append(val[1:])
                    elif val.startswith("-"):
                        items = [x for x in items if x != val[1:]]
                    r["value"] = ",".join(items)
                else:
                    r["value"] = val
                r["origin"] = "config"
            print(f"✓ {rest[0]} set; applied to the running daemon", file=sys.stderr)
            out({"ok": True})
    elif v == "add":
        # A code, then wait (as the CLI waits for the other side) until the
        # window ends it: its stdin closes, or SIGTERM.
        print(json.dumps({"event": "code", "code": "7-flowcheck-otter"}), flush=True)
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
        end = time.time() + 600
        while time.time() < end:
            if not sys.stdin.read(1):
                break
        return 1
    else:
        out({"ok": True})
    tmp = sp + ".new"
    json.dump(st, open(tmp, "w"))
    os.replace(tmp, sp)
    return 0


def main(argv):
    mode, target, d, a = argv[0], argv[1], argv[2], argv[3:]
    ok, why = allowed(a)
    log(d, "calls.log", ("" if ok else "REFUSED ") + " ".join(a))
    if not ok:
        return refuse(d, a, why)
    if mode == "fake":
        return fake(target, d, a)
    # Real: become the command, so the window's own timeouts and signals
    # (SIGTERM on Cancel code) reach tunlion itself.
    os.execv(target, [target] + a)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
