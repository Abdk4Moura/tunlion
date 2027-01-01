#!/usr/bin/env python3
"""Record a real terminal session as asciicast v2.

A bash on a pseudo terminal runs the real commands; this script types them at a
calm, even pace (no typos) and records every byte the terminal prints, with its
time. Nothing in the output is edited.

  record.py SCRIPT.json OUT.cast

The shell inherits this process's environment (the caller sets the device's
TUNLION_CONFIG_DIR, HOME and TUNLION_SERVER), plus the spec's "env".

SCRIPT: {"cols":72,"rows":16,"device":"laptop","env":{...},"steps":[
   {"type":"cmd","text":"tunlion devices","wait":"prompt","after":1.2},
   {"type":"keys","text":"y\r","wait":"regex","after":0.4},
   {"type":"pause","s":1.0}]}
"""
import json, os, pty, re, select, sys, time, fcntl, termios, struct

spec = json.load(open(sys.argv[1]))
out_path = sys.argv[2]
cols, rows = spec.get("cols", 72), spec.get("rows", 16)
dev = spec["device"]
env = dict(os.environ)
for k in ("PROMPT_COMMAND", "BASH_ENV", "ENV"):
    env.pop(k, None)
env.update({"TERM": "xterm-256color", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
            "COLUMNS": str(cols), "LINES": str(rows), "TUNLION_AUTO_PROXY": "0"})
env.update({k: os.path.expandvars(v) for k, v in spec.get("env", {}).items()})
PS1 = spec.get("ps1", dev + " $ ")
env["PS1"] = PS1
workdir = os.path.expandvars(spec.get("cwd", os.getcwd()))
os.makedirs(workdir, exist_ok=True)

pid, fd = pty.fork()
if pid == 0:
    os.chdir(workdir)
    os.execve("/bin/bash", ["bash", "--norc", "--noprofile", "-i"], env)
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

t0 = None
events = []
buf = ""

def pump(timeout):
    global buf
    end = time.time() + timeout
    while True:
        left = end - time.time()
        if left <= 0: return
        r, _, _ = select.select([fd], [], [], left)
        if not r: return
        try: data = os.read(fd, 65536)
        except OSError: return
        if not data: return
        s = data.decode("utf-8", "replace")
        buf += s
        if t0 is not None:
            events.append([round(time.time() - t0, 4), "o", s])

VARS = {}
SEEN = ""

def wait_for(pattern, timeout=90):
    global buf, SEEN
    end = time.time() + timeout
    while time.time() < end:
        m = re.search(pattern, buf)
        if m:
            SEEN += buf[:m.end()]
            buf = buf[m.end():]
            return True
        pump(0.05)
    sys.stderr.write("timeout waiting for %r; tail: %r\n" % (pattern, buf[-400:]))
    return False

# Let bash settle, then start the clock on a clean screen.
pump(1.0)
os.write(fd, b"clear\r")
pump(0.6)
buf = ""
t0 = time.time()
# First prompt after the clear.
os.write(fd, b"\r")
pump(0.3)
events = [[0.0, "o", "\x1b[H\x1b[2J" + PS1]]
buf = ""
ok = True
for st in spec["steps"]:
    ty = st["type"]
    if ty == "pause":
        pump(st["s"]); continue
    text = st["text"].format(**VARS)
    pump(st.get("before", 0.5))
    per = st.get("cps", 18)
    for ch in text:
        os.write(fd, ch.encode())
        pump(1.0 / per)
    if ty == "cmd":
        os.write(fd, b"\r")
    w = st.get("wait", "prompt")
    if w == "prompt":
        ok = wait_for(re.escape(PS1.rstrip()) + r"\s*$|" + re.escape(PS1), st.get("timeout", 90)) and ok
    elif w:
        ok = wait_for(w, st.get("timeout", 90)) and ok
    pump(st.get("after", 0.8))
    if "capture" in st:
        m = re.findall(st["capture"], re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", SEEN + buf))
        if not m:
            sys.stderr.write("capture %r found nothing\n" % st["capture"]); ok = False
        else:
            VARS[st.get("var", "v")] = m[-1]

pump(spec.get("tail", 2.0))
try: os.write(fd, b"exit\r")
except OSError: pass
with open(out_path, "w") as f:
    f.write(json.dumps({"version": 2, "width": cols, "height": rows, "timestamp": int(time.time()),
                        "env": {"TERM": "xterm-256color"}, "title": spec.get("title", "")}) + "\n")
    for e in events:
        f.write(json.dumps(e) + "\n")
print(("ok " if ok else "INCOMPLETE ") + out_path, "%.1fs" % (events[-1][0] if events else 0))
sys.exit(0 if ok else 1)
