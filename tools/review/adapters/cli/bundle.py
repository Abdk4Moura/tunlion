#!/usr/bin/env python3
"""Scripted terminal flows of the CLI, run in a private tmux server, as coloured SVG captures.

  bundle.py OUT_BUNDLE TUNLION_BINARY [--sha SHA] [--branch B]

Declared screens: the help of every command the binary's own --help lists, and FLOWS. Each
runs with a scratch HOME against a server address that answers nothing.
"""
import argparse
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
sys.path.insert(0, HERE)
import ansi  # noqa: E402
import common  # noqa: E402

COLUMNS = 100
DEAD_SERVER = "http://127.0.0.1:9"
# name, device state ("fresh" has no identity, "owner" ran setup), arguments
FLOWS = [
    ("fresh/status", "fresh", ["status"]),
    ("fresh/id", "fresh", ["id"]),
    ("fresh/devices", "fresh", ["devices"]),
    ("fresh/unknown-command", "fresh", ["frobnicate"]),
    ("fresh/shell-unknown-device", "fresh", ["shell", "nas"]),
    ("owner/status", "owner", ["status"]),
    ("owner/id", "owner", ["id"]),
    ("owner/devices", "owner", ["devices"]),
    ("owner/grants", "owner", ["grants"]),
    ("owner/rules", "owner", ["rules"]),
    ("owner/groups", "owner", ["groups"]),
    ("owner/requests", "owner", ["requests"]),
    ("owner/owner-list", "owner", ["owner", "list"]),
    ("owner/join-keys", "owner", ["join-keys"]),
    ("owner/shell-unknown-device", "owner", ["shell", "nas"]),
]
# Values that differ on every run and would show as a change.
SCRUB = [
    (r"\b\d{4}-\d\d-\d\d(?:[ T]\d\d:\d\d(?::\d\d)?(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?)?", "DATE"),
    (r"\b\d\d:\d\d:\d\d\b", "TIME"),
    (r"\b(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{8,}\b", "HEX"),
    (r"\b(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[a-z])(?=[A-Za-z0-9_-]*[A-Z])[A-Za-z0-9_+/=-]{16,}", "KEY"),
    (r"\b(?:10|100|127|192|198)\.\d+\.\d+\.\d+\b", "ADDRESS"),
    (r"\bfd[0-9a-f]{2}:[0-9a-f:]+", "ADDRESS"),
    (r"(?<=<device>\.)[a-z0-9]{10}\b", "MESH"),  # the random suffix of this identity's local names
]


def scrub(text, work):
    text = text.replace(work, "~")
    for pattern, word in SCRUB:
        text = re.sub(pattern, word, text)
    return text


class Terminal:
    """One private tmux server; only it is ever stopped."""

    def __init__(self):
        self.socket = f"review-{os.getpid()}"

    def tmux(self, *args, check=True):
        return subprocess.run(["tmux", "-L", self.socket, "-f", "/dev/null", *args],
                              capture_output=True, text=True, check=check).stdout

    def run(self, argv, env):
        done = os.path.join(env["HOME"], ".done")
        if os.path.exists(done):
            os.remove(done)
        command = "env -i " + " ".join(f"{k}={shlex.quote(v)}" for k, v in env.items()) + " " + shlex.join(argv)
        self.tmux("new-session", "-d", "-s", "shot", "-x", str(COLUMNS), "-y", "1000",
                  f"{command}; echo $? > {shlex.quote(done)}; exec sleep 600")
        try:
            end = time.time() + 30
            while not os.path.exists(done):
                if time.time() > end:
                    raise RuntimeError("still running after 30 s")
                time.sleep(0.1)
            time.sleep(0.2)
            lines = self.tmux("capture-pane", "-t", "shot", "-e", "-p", "-J", "-S", "-").split("\n")
        finally:
            self.tmux("kill-session", "-t", "shot", check=False)
        while lines and not ansi.plain(lines[-1]).strip():
            lines.pop()
        return lines

    def close(self):
        self.tmux("kill-server", check=False)


def commands_of(help_text):
    """The command words under COMMANDS in the binary's help."""
    block = help_text.split("COMMANDS", 1)[1].split("EXAMPLES", 1)[0]
    found = re.findall(r"^    ([a-z][a-z-]*)\b", block, re.M)
    return list(dict.fromkeys(found))


def source_of_command(name):
    path = "cli/src/cli_def.rs"
    variant = "".join(part.title() for part in name.split("-"))
    with open(os.path.join(common.REPO, path)) as f:
        for number, line in enumerate(f, 1):
            if re.match(rf"    {variant}\b\s*[\{{\(,]", line):
                return f"{path}:{number}"
    return ""


def links_of(ident, shots):
    """The help lists lead to each command's help; a flow's step leads to its next."""
    state, _, themes = shots[ident]
    _, size, anchors = themes["light"]
    out = []
    if ident == "cli/help":
        for anchor in anchors:
            word = anchor["key"].removeprefix("line:").split(" ", 1)[0]
            if f"cli/help/{word}" in shots:
                out.append({"box": anchor["box"], "kind": "nav", "label": word, "to": f"cli/help/{word}"})
    steps = [f"cli/{name}" for name, s, _ in FLOWS if s == state and f"cli/{name}" in shots]
    if ident in steps and steps.index(ident) + 1 < len(steps):
        after = steps[steps.index(ident) + 1]
        command = next(args for name, _, args in FLOWS if f"cli/{name}" == after)
        out.append({"box": [0, 0, *size], "kind": "nav", "label": "Next: tunlion " + shlex.join(command), "to": after})
    return out


def add_screens(bundle, shots):
    starts = {"cli/help": "home", "cli/fresh/status": "fresh", "cli/owner/status": "owner"}
    for ident, (state, source, themes) in shots.items():
        for theme, (path, size, anchors) in themes.items():
            bundle.add(ident, theme, size, path, state=state, source=source, anchors=anchors,
                       stateLabel={"fresh": "Fresh install", "owner": "Set up"}[state], links=links_of(ident, shots),
                       # A command and its help are different screens with one name.
                       twin=ident.split("/", 1)[1] if ident.startswith("cli/help") else ident.split("/", 2)[-1],
                       title="tunlion " + ident.split("/", 2)[-1].replace("help/", "help ").replace("-", " "),
                       start=starts.get(ident))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("out")
    p.add_argument("binary")
    p.add_argument("--sha", default="HEAD")
    p.add_argument("--branch")
    a = p.parse_args()
    binary = os.path.abspath(a.binary)
    bundle = common.Bundle(a.out, "cli")
    work = tempfile.mkdtemp(prefix="review-cli-")
    terminal = Terminal()

    def env_of(state):
        home = os.path.join(work, state)
        os.makedirs(home, exist_ok=True)
        return {"HOME": home, "TUNLION_CONFIG_DIR": os.path.join(home, "config"), "PATH": "/usr/bin:/bin",
                "TERM": "xterm-256color", "TUNLION_SERVER": DEAD_SERVER, "TZ": "UTC", "LANG": "C.UTF-8"}

    shots = {}  # id -> (state, source, {theme: (svg file, size, anchors)})

    def shot(screen, state, args, command):
        ident = f"cli/{screen}"
        bundle.declare(ident)
        argv = [binary, "--color", "always", "--name-as", "review-box", *args]
        try:
            lines = terminal.run(argv, env_of(state))
        except (RuntimeError, subprocess.CalledProcessError) as e:
            print(f"{ident}: {e}", file=sys.stderr)  # left uncaptured: shows as missing
            return
        lines = [scrub(line, work) for line in ["$ tunlion " + shlex.join(args), *lines]]
        themes = {}
        for theme in ("light", "dark"):
            svg, size, anchors = ansi.render(lines, theme, COLUMNS)
            path = os.path.join(work, f"shot-{len(shots)}-{theme}.svg")
            with open(path, "w") as f:
                f.write(svg)
            themes[theme] = (path, size, anchors)
        shots[ident] = (state, source_of_command(command), themes)

    try:
        help_text = subprocess.run([binary, "--help"], capture_output=True, text=True, check=True,
                                   env=env_of("fresh")).stdout
        shot("help", "fresh", ["--help"], "")
        for command in commands_of(help_text):
            shot(f"help/{command}", "fresh", [command, "--help"], command)
        # The phrase of this throwaway identity goes into the scratch folder, deleted below.
        setup = subprocess.run([binary, "--name-as", "review-box", "setup", "--yes", "--posture", "files",
                                "--phrase-out", os.path.join(work, "phrase")], env=env_of("owner"),
                               capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)
        if setup.returncode:
            print(f"setup exited {setup.returncode}; owner screens show the result\n{setup.stderr[-800:]}", file=sys.stderr)
        for name, state, args in FLOWS:
            shot(name, state, args, args[0])
        bundle.presentation = {"label": "CLI", "states": ["fresh", "owner"]}
        add_screens(bundle, shots)
    finally:
        terminal.close()
        shutil.rmtree(work, ignore_errors=True)
    bundle.write(common.build_info(a.sha, a.branch))


if __name__ == "__main__":
    main()
