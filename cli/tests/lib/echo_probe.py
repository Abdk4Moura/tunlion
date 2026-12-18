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
def read_until(want, secs):
    global seen
    buf = b""; end = time.monotonic() + secs
    wants = want if isinstance(want, tuple) else (want,)
    while not any(w in buf for w in wants):
        left = end - time.monotonic()
        if left <= 0: return None
        r, _, _ = select.select([fd], [], [], left)
        if r:
            try: chunk = os.read(fd, 65536)
            except OSError: return None
            if not chunk: return None
            buf += chunk
            seen = (seen + chunk)[-400:]
    return buf
# The remote shell is up when it runs a first command (the quotes keep the
# typed line itself from matching).
os.write(fd, b"echo RE''ADY\r")
if read_until(b"READY", 30) is None:
    print(json.dumps({"error": "no remote terminal", "seen": seen.decode(errors="replace")})); sys.exit(1)
lat = []
for i in range(n):
    ch = bytes([ord("a") + i % 26])
    t = time.monotonic(); os.write(fd, ch)
    if read_until(ch, 10) is None:
        print(json.dumps({"error": f"keystroke {i} not echoed", "ms": lat})); sys.exit(1)
    lat.append(round((time.monotonic() - t) * 1000, 1))
os.write(fd, b"\x15exit\r")
print(json.dumps({"ms": lat}))
