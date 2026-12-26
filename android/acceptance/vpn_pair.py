#!/usr/bin/env python3
"""Drive the host's `tunlion add --for device` code confirmation in a PTY.

The owner's confirmation is the person's yes on the host screen. This runs the
interactive add on a pseudo-terminal, publishes the spoken code to --code-out,
and answers the "Add it? [y/N]" prompt when the phone claims the code.

--code-out is the gate's FIFO. It is opened at start and closed as soon as the
code is written, or when add ends without one, so the reader waits on exactly
that event: one line holding the code, or end of file.
"""
import argparse
import os
import pty
import re
import select
import subprocess
import sys
import time

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
# The code screen's join link, printed once the server allocated the nameplate.
# It carries the code exactly, whatever words were chosen, and the line ending
# says the code is complete.
CODE = re.compile(r"https://tunlion\.net/j#([a-z0-9-]+)\r?\n")
PROMPT = re.compile(r"Add it\?|\[y/N\]", re.IGNORECASE)


def find_code(text):
    """The pairing code in the host's output so far (ANSI removed), or None."""
    m = CODE.search(text)
    return m.group(1) if m else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--config-dir", required=True)
    ap.add_argument("--word", required=True)
    ap.add_argument("--code-out", required=True)
    ap.add_argument("--log", required=True)
    ap.add_argument("--expires", default="1h")
    args = ap.parse_args()

    code_out = open(args.code_out, "w")
    env = os.environ.copy()
    env["TUNLION_CONFIG_DIR"] = args.config_dir
    env.pop("TUNLION_NONINTERACTIVE", None)
    master, slave = pty.openpty()
    proc = subprocess.Popen(
        [args.bin, "add", "--for=device", "--expires", args.expires, "--word", args.word],
        stdin=slave, stdout=slave, stderr=slave, env=env, close_fds=True,
    )
    os.close(slave)
    deadline = time.time() + 180
    code_written = False
    answered = False
    text = ""
    with open(args.log, "wb") as log:
        while time.time() < deadline:
            ready, _, _ = select.select([master], [], [], 0.2)
            if ready:
                try:
                    data = os.read(master, 4096)
                except OSError:
                    data = b""
                if not data:
                    break
                log.write(data)
                log.flush()
                text += ANSI.sub("", data.decode("utf-8", "replace"))
                if not code_written:
                    code = find_code(text)
                    if code:
                        code_out.write(code + "\n")
                        code_out.close()
                        code_written = True
                if not answered and PROMPT.search(text):
                    os.write(master, b"y\n")
                    answered = True
            elif proc.poll() is not None:
                break
        else:
            proc.terminate()
    if not code_written:
        print("no pairing code was printed; add's output is in " + args.log, file=sys.stderr)
        sys.stderr.flush()
        code_out.close()
    os.close(master)
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
    return 0 if code_written else 1


if __name__ == "__main__":
    sys.exit(main())
