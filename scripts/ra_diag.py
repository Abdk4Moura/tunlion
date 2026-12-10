#!/usr/bin/env python3
"""Headless rust-analyzer diagnostics for agents and terminals.

    scripts/ra_diag.py FILE...          diagnostics for these files
    scripts/ra_diag.py --stop           stop the background server

`rust-analyzer diagnostics <dir>` loads and analyzes the whole workspace on
every call, which costs a minute on this repo. This script keeps one
rust-analyzer process alive in the background (one per checkout, behind a
unix socket in target/ra-diag/) and asks it about the given files only, so
after the first call an answer takes seconds or less.

What it reports is rust-analyzer's own analysis: unresolved names, type
mismatches, wrong argument counts, missing fields or match arms and similar.
It does not run the borrow checker or rustc lints; `cargo check` (or
`scripts/dev.sh check`) is the authority, and this is the fast first look.
`checkOnSave` is off, so the server never starts a cargo build of its own.

Output is one line per diagnostic, `path:line:col: severity: message [code]`,
or JSON with --json. Exit status 1 when any error was reported.
Standard library only; works with the python3 that ships with macOS.
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STATE = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")) / "ra-diag"
SOCK = STATE / "sock"
SEVERITY = {1: "error", 2: "warning", 3: "info", 4: "hint"}


class Lsp:
    """A minimal LSP client over the rust-analyzer process's stdio."""

    def __init__(self, root: Path):
        ra = os.environ.get("RUST_ANALYZER", "rust-analyzer")
        self.proc = subprocess.Popen(
            [ra], cwd=root, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=open(STATE / "ra.log", "ab"))
        self.lock = threading.Lock()
        self.cond = threading.Condition()
        self.next_id = 1
        self.replies: dict[int, dict] = {}
        self.diags: dict[str, tuple[float, int | None, list]] = {}
        self.quiescent = False
        self.status: dict = {}
        self.texts: dict[str, str] = {}
        self.pull = False
        self.versions: dict[str, int] = {}
        threading.Thread(target=self._read, daemon=True).start()

    def _send(self, msg: dict) -> None:
        body = json.dumps(msg).encode()
        with self.lock:
            self.proc.stdin.write(b"Content-Length: %d\r\n\r\n" % len(body) + body)
            self.proc.stdin.flush()

    def request(self, method: str, params: dict, timeout: float = 120) -> dict:
        with self.cond:
            rid = self.next_id
            self.next_id += 1
        self._send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        with self.cond:
            self.cond.wait_for(lambda: rid in self.replies, timeout)
            return self.replies.pop(rid, {})

    def notify(self, method: str, params: dict) -> None:
        self._send({"jsonrpc": "2.0", "method": method, "params": params})

    def _read(self) -> None:
        out = self.proc.stdout
        while True:
            length = 0
            while True:
                line = out.readline()
                if not line:
                    return
                if line in (b"\r\n", b"\n"):
                    break
                if line.lower().startswith(b"content-length:"):
                    length = int(line.split(b":")[1])
            msg = json.loads(out.read(length))
            method = msg.get("method")
            if "id" in msg and method:
                # A server-to-client request (configuration, progress tokens).
                result = None
                if method == "workspace/configuration":
                    result = [None for _ in msg["params"].get("items", [])]
                self._send({"jsonrpc": "2.0", "id": msg["id"], "result": result})
                continue
            with self.cond:
                if "id" in msg:
                    self.replies[msg["id"]] = msg
                elif method == "textDocument/publishDiagnostics":
                    p = msg["params"]
                    self.diags[p["uri"]] = (time.monotonic(), p.get("version"), p["diagnostics"])
                elif method == "experimental/serverStatus":
                    self.quiescent = bool(msg["params"].get("quiescent"))
                    self.status = msg["params"]
                self.cond.notify_all()


def serve(root: Path) -> None:
    lsp = Lsp(root)
    init = lsp.request("initialize", {
        "processId": os.getpid(),
        "rootUri": root.as_uri(),
        "capabilities": {
            "textDocument": {"publishDiagnostics": {"versionSupport": True}},
            "window": {"workDoneProgress": True},
            "experimental": {"serverStatusNotification": True},
        },
        "initializationOptions": {
            "checkOnSave": False,
            "cargo": {"buildScripts": {"enable": True}},
            "procMacro": {"enable": True},
            "cachePriming": {"enable": True},
        },
    })
    caps = init.get("result", {}).get("capabilities", {})
    # Pull diagnostics answer for the current text even when nothing changed;
    # push diagnostics are only re-sent when they differ.
    lsp.pull = bool(caps.get("diagnosticProvider"))
    lsp.notify("initialized", {})
    if SOCK.exists():
        SOCK.unlink()
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(SOCK))
    srv.listen(4)
    (STATE / "pid").write_text(str(os.getpid()))
    while True:
        conn, _ = srv.accept()
        with conn:
            line = conn.makefile().readline()
            if not line.strip():
                continue  # a liveness probe
            req = json.loads(line)
            if req.get("stop"):
                lsp.proc.terminate()
                SOCK.unlink()
                return
            try:
                reply = answer(lsp, req)
            except Exception as e:  # report, keep serving
                reply = {"error": repr(e), "diagnostics": []}
            conn.sendall((json.dumps(reply) + "\n").encode())


def answer(lsp: Lsp, req: dict) -> dict:
    t0 = time.monotonic()
    wait = float(req.get("wait", 120))
    # Wait for the initial load and indexing; afterwards this returns at once.
    with lsp.cond:
        lsp.cond.wait_for(lambda: lsp.quiescent, wait)
    sent = time.monotonic()
    uris = []
    for f in req["files"]:
        path = Path(f).resolve()
        uri = path.as_uri()
        text = path.read_text()
        if lsp.texts.get(uri) != text:
            lsp.texts[uri] = text
            v = v_next(lsp, uri)
            if v == 1:
                lsp.notify("textDocument/didOpen", {"textDocument": {
                    "uri": uri, "languageId": "rust", "version": v, "text": text}})
            else:
                lsp.notify("textDocument/didChange", {
                    "textDocument": {"uri": uri, "version": v},
                    "contentChanges": [{"text": text}]})
        uris.append((uri, str(path), lsp.versions[uri]))
    result = []
    for uri, path, v in uris:
        left = max(1.0, wait - (time.monotonic() - t0))
        items = None
        if lsp.pull:
            r = lsp.request("textDocument/diagnostic", {"textDocument": {"uri": uri}}, left)
            items = (r.get("result") or {}).get("items")
        if items is None:
            with lsp.cond:
                # Push: wait for diagnostics of this version. RA re-sends only
                # when they change, so once it is idle again the last set stands.
                def ready(uri=uri, v=v):
                    got = lsp.diags.get(uri)
                    if got is not None and (got[1] == v or (got[1] is None and got[0] >= sent)):
                        return True
                    return lsp.quiescent and time.monotonic() - sent > 3.0 and got is not None
                lsp.cond.wait_for(ready, left)
                items = lsp.diags.get(uri, (0, None, []))[2]
        for d in items:
            st = d["range"]["start"]
            result.append({
                "path": os.path.relpath(path, ROOT),
                "line": st["line"] + 1, "column": st["character"] + 1,
                "severity": SEVERITY.get(d.get("severity", 1), "error"),
                "code": (d.get("code") or ""), "message": d["message"]})
    return {"diagnostics": result, "seconds": round(time.monotonic() - t0, 3),
            "mode": "pull" if lsp.pull else "push", "server": lsp.status}


def v_next(lsp: Lsp, uri: str) -> int:
    lsp.versions[uri] = lsp.versions.get(uri, 0) + 1
    return lsp.versions[uri]


def ensure_server() -> None:
    if SOCK.exists():
        try:
            socket.socket(socket.AF_UNIX).connect(str(SOCK))
            return
        except OSError:
            SOCK.unlink()
    STATE.mkdir(parents=True, exist_ok=True)
    if os.fork() == 0:
        os.setsid()
        devnull = os.open(os.devnull, os.O_RDWR)
        for fd in (0, 1, 2):
            os.dup2(devnull, fd)
        try:
            serve(ROOT)
        finally:
            os._exit(0)
    for _ in range(600):
        if SOCK.exists():
            return
        time.sleep(0.1)
    sys.exit("ra_diag: the rust-analyzer server did not start (see target/ra-diag/ra.log)")


def call(req: dict) -> dict:
    s = socket.socket(socket.AF_UNIX)
    s.connect(str(SOCK))
    s.sendall((json.dumps(req) + "\n").encode())
    return json.loads(s.makefile().readline() or "{}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("files", nargs="*")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--wait", type=float, default=300,
                    help="seconds to wait for the first load (default 300)")
    ap.add_argument("--all", action="store_true",
                    help="also show hints and info (inactive cfg code and similar)")
    ap.add_argument("--stop", action="store_true")
    a = ap.parse_args()
    if a.stop:
        if SOCK.exists():
            call({"stop": True})
        return 0
    if not a.files:
        ap.error("give at least one .rs file")
    ensure_server()
    res = call({"files": a.files, "wait": a.wait})
    diags = res.get("diagnostics", [])
    if not a.all:
        diags = [d for d in diags if d["severity"] in ("error", "warning")]
        res["diagnostics"] = diags
    if a.json:
        print(json.dumps(res, indent=1))
    else:
        for d in diags:
            code = f" [{d['code']}]" if d["code"] else ""
            print(f"{d['path']}:{d['line']}:{d['column']}: {d['severity']}: {d['message']}{code}")
        print(f"ra_diag: {len(diags)} diagnostics in {res.get('seconds')} s", file=sys.stderr)
    return 1 if any(d["severity"] == "error" for d in diags) else 0


if __name__ == "__main__":
    sys.exit(main())
