#!/usr/bin/env python3
"""Keystroke echo probe for the link-latency gates (L4).

    python3 echo_probe.py N COMMAND...

Runs COMMAND (a `tunlion shell <device>`) on a pseudo terminal of 80x24,
waits until the remote shell runs a first command, then types N keystrokes
one at a time and times each until its echo comes back. Prints JSON:
{"ms": [...]} or {"error": ...}. Stdlib only.
"""
import os, pty, select, sys, time, json, fcntl, termios, struct
argv = sys.argv[2:]; n = int(sys.argv[1])
pid, fd = pty.fork()
if pid == 0:
    # A terminal of a real size: a 0x0 window reached the remote shell as
    # one column, where line editing echoes nothing usable.
    fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
    os.execvp(argv[0], argv)
seen = b""
def strip_terminal(data):
    """Visible bytes only: OSC/CSI/other ESC strings and their payloads are
    terminal control, not prompt text or echoed keys. A shell-integration
    prompt (OSC 3008) carries a cwd path, hostname and ids in those bytes;
    counting them as prompt characters left too few markers for L4."""
    out = bytearray(); i = 0; n = len(data)
    while i < n:
        b = data[i]
        if b != 0x1b:
            out.append(b); i += 1; continue
        if i + 1 >= n:
            break
        c = data[i + 1]
        if c == ord("["):  # CSI ... final byte
            i += 2
            while i < n and not (0x40 <= data[i] <= 0x7e):
                i += 1
            i += 1
        elif c in b"]PX^_":  # OSC/DCS/SOS/PM/APC ... BEL or ST
            i += 2
            while i < n:
                if data[i] == 0x07:
                    i += 1; break
                if data[i] == 0x1b and i + 1 < n and data[i + 1] == ord("\\"):
                    i += 2; break
                i += 1
        else:
            i += 2
    return bytes(out)
def read_until(want, secs):
    global seen
    buf = b""; end = time.monotonic() + secs
    wants = want if isinstance(want, tuple) else (want,)
    while not any(w in strip_terminal(buf) for w in wants):
        left = end - time.monotonic()
        if left <= 0: return None
        r, _, _ = select.select([fd], [], [], left)
        if r:
            try: chunk = os.read(fd, 65536)
            except OSError: return None
            if not chunk: return None
            buf += chunk
            seen = (seen + chunk)[-8192:]
    return buf
# The remote shell is up when it runs a first command (the quotes keep the
# typed line itself from matching).
os.write(fd, b"echo RE''ADY\r")
if read_until(b"READY", 30) is None:
    print(json.dumps({"error": "no remote terminal", "seen": strip_terminal(seen).decode(errors="replace")})); sys.exit(1)
# Each keystroke is a character the visible remote prompt does not hold and no
# terminal control sequence uses ('[', '?', ';', digits and letters are never
# picked), and none is typed twice: the probe matches only the echo of the key
# it just typed, so neither a redraw of the prompt nor a redraw of the line
# typed so far can stand in for it. A probe that typed letters counted the
# shell's redraw of a prompt holding that letter ("runner@fv-az...") as the
# echo: 0.5 ms over a 100 ms path.
CANDIDATES = [bytes([c]) for c in b"{}|^<>+_*&()',\"!%`=\\~$#@:-./]"]
visible = strip_terminal(seen)
at = visible.rfind(b"READY")
prompt = visible[at + len(b"READY"):] if at >= 0 else visible  # after the first command's output
MARKERS = [m for m in CANDIDATES if m not in prompt]
if n > len(MARKERS):
    print(json.dumps({"error": f"the remote prompt leaves {len(MARKERS)} marker characters for {n} keystrokes", "seen": prompt.decode(errors="replace")})); sys.exit(1)
lat = []
# ECHO_PROBE_WINDOWS names a file each keystroke's wall-clock window goes
# to ("i start_us end_us"), so a slow echo can be matched with the marks.
windows = open(os.environ["ECHO_PROBE_WINDOWS"], "w") if os.environ.get("ECHO_PROBE_WINDOWS") else None
for i in range(n):
    ch = MARKERS[i]
    wall = time.time_ns() // 1000
    t = time.monotonic(); os.write(fd, ch)
    if read_until(ch, 10) is None:
        print(json.dumps({"error": f"keystroke {i} not echoed", "ms": lat})); sys.exit(1)
    lat.append(round((time.monotonic() - t) * 1000, 1))
    if windows:
        windows.write(f"{i + 1} {wall} {time.time_ns() // 1000}\n"); windows.flush()
os.write(fd, b"\x15exit\r")
print(json.dumps({"ms": lat}))
