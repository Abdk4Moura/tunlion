#!/usr/bin/env python3
"""Render an asciicast v2 recording to two SVGs: an animated one that plays the
session once and stops on its last screen, and a still of that last screen.

  render.py IN.cast OUT-BASENAME [--title TEXT] [--redact REGEX=>TEXT ...]
            [--public-ips] [--max-gap S] [--ips-out FILE]

--public-ips rewrites every public IPv4 address in the output to a
documentation address (RFC 5737: 203.0.113.x, then 198.51.100.x), the same
address each time it recurs, padded to the original length where it can be so
the wrapping stays as recorded; --ips-out lists what was rewritten (without the
originals). --max-gap caps idle pauses (seconds) so a long wait does not hold
the playback; it is reported.

The terminal emulator is pyte, so what is drawn is what a terminal showed.
Frames share their lines through <use>, and one CSS animation steps a strip of
frames through a clip, so a 10 s session is a few tens of KB. Colours are the
site's dark code block colours. --redact replaces a literal detail of the
recording host (its public IP) with a documentation address; it is reported.
"""
import json, re, sys, html, pyte

args = sys.argv[1:]
src, base = args[0], args[1]
title = ""
redacts = []
public_ips = False
max_gap = None
ips_out = None
i = 2
while i < len(args):
    if args[i] == "--title":
        title = args[i + 1]; i += 2
    elif args[i] == "--public-ips":
        public_ips = True; i += 1
    elif args[i] == "--max-gap":
        max_gap = float(args[i + 1]); i += 2
    elif args[i] == "--ips-out":
        ips_out = args[i + 1]; i += 2
    elif args[i] == "--redact":
        a, b = args[i + 1].split("=>"); redacts.append((re.compile(a), b)); i += 2
    else:
        i += 1

lines = open(src).read().splitlines()
hdr = json.loads(lines[0])
cols, rows = hdr["width"], hdr["height"]
events = [json.loads(l) for l in lines[1:]]

# Cap idle gaps (the recording keeps its order and content; only waits shrink).
capped = 0.0
if max_gap is not None:
    shift, prev = 0.0, 0.0
    for e in events:
        gap = e[0] - prev
        prev = e[0]
        if gap > max_gap:
            shift += gap - max_gap
        e[0] = round(e[0] - shift, 4)
    capped = shift

IP_MAP = {}
DOC = ["203.0.113.%d" % n for n in (10, 20, 30, 40, 50, 60)] + ["198.51.100.%d" % n for n in (10, 20, 30, 40)]


def is_public(ip):
    import ipaddress
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_reserved or a.is_unspecified:
        return False
    for net in ("100.64.0.0/10", "198.18.0.0/15", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"):
        if a in ipaddress.ip_network(net):
            return False
    return True


def rewrite_ips(data):
    def sub(m):
        ip = m.group(0)
        if not is_public(ip):
            return ip
        if ip not in IP_MAP:
            n = len(IP_MAP)
            head = "203.0.113." if n < 6 else "198.51.100."
            want = len(ip) - len(head)  # digits left for the last octet
            last = {1: str(n + 1), 2: str(11 * (n % 6 + 1)), 3: str(110 + 11 * (n % 6))}.get(want, str(10 * (n % 6 + 1)))
            IP_MAP[ip] = head + last
        return IP_MAP[ip]
    def sub6(m):
        import ipaddress
        try:
            a = ipaddress.ip_address(m.group(0))
        except ValueError:
            return m.group(0)
        if not a.is_global:
            return m.group(0)
        if m.group(0) not in IP_MAP:
            IP_MAP[m.group(0)] = "2001:db8::%x" % (len(IP_MAP) + 1)
        return IP_MAP[m.group(0)]
    data = re.sub(r"(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9.])", sub, data)
    return re.sub(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f:]*[0-9A-Fa-f](?![0-9A-Fa-f:])", sub6, data)


# Rewrite over the whole stream, so an address split across two writes of
# the terminal is still found; the writes keep their times.
if public_ips:
    full = "".join(e[2] for e in events if e[1] == "o")
    new = rewrite_ips(full)
    if len(new) == len(full):
        pos = 0
        for e in events:
            if e[1] == "o":
                e[2] = new[pos:pos + len(e[2])]
                pos += len(e[2])
    else:
        for e in events:
            if e[1] == "o":
                e[2] = rewrite_ips(e[2])

scr = pyte.Screen(cols, rows)
st = pyte.Stream(scr)

PAL = {"default": "#f2efe6", "black": "#a29e94", "red": "#f58a8b", "green": "#73c385",
       "brown": "#ffc857", "yellow": "#ffc857", "blue": "#8fb4d9", "magenta": "#d7a0c8",
       "cyan": "#8fc9c0", "white": "#f2efe6", "brightblack": "#a29e94", "brightred": "#f58a8b",
       "brightgreen": "#73c385", "brightyellow": "#ffc857", "brightblue": "#8fb4d9",
       "brightmagenta": "#d7a0c8", "brightcyan": "#8fc9c0", "brightwhite": "#ffffff"}
ACC = "#e36927"
SUB = "#a29e94"


def color(c):
    if c in PAL: return PAL[c]
    if re.fullmatch(r"[0-9a-fA-F]{6}", c or ""):
        # 256-colour greys and dims map to the sub colour, others keep a muted tone
        r, g, b = int(c[0:2], 16), int(c[2:4], 16), int(c[4:6], 16)
        if abs(r - g) < 16 and abs(g - b) < 16:
            return SUB if r < 200 else PAL["default"]
        if g > r and g > b:
            return PAL["green"]
        if r > 180 and 80 <= g < 170 and b < 90:
            return ACC
        if r > g * 1.6 and r > b * 1.6 and g < 110:
            return PAL["red"]
        if r > 180 and g >= 170 and b < 120:
            return PAL["yellow"]
        if b > r and b >= g:
            return PAL["blue"]
        return "#" + c
    return PAL["default"]


def snapshot():
    out = []
    for y in range(rows):
        row = scr.buffer[y]
        runs = []  # (text, fg, bold)
        for x in range(cols):
            ch = row[x]
            d = ch.data
            fg = color(ch.fg)
            key = (fg, ch.bold)
            if runs and runs[-1][1] == key:
                runs[-1][0].append(d)
            else:
                runs.append([[d], key])
        txt = "".join("".join(r[0]) for r in runs).rstrip()
        out.append((txt, tuple(("".join(r[0]), r[1]) for r in runs)))
    cur = (scr.cursor.x, scr.cursor.y, not scr.cursor.hidden)
    return out, cur


# Group events into frames: a frame is the screen after a burst of output.
frames = []  # (t, lines, cursor)
pending_t = None
for t, kind, data in events:
    if kind != "o":
        continue
    for rx, rep in redacts:
        data = rx.sub(rep, data)

    # pyte drops SGR 2 (faint); draw faint text in the sub colour as a terminal would dim it
    data = re.sub(r"\x1b\[2m", "\x1b[90m", data)
    data = re.sub(r"\x1b\[2;", "\x1b[90;", data)
    st.feed(data)
    snap = snapshot()
    if frames and t - frames[-1][0] < 0.025:
        frames[-1] = (frames[-1][0], snap[0], snap[1])
    else:
        frames.append((t, snap[0], snap[1]))

# drop identical consecutive frames
ded = []
for f in frames:
    if ded and [l[0] for l in ded[-1][1]] == [l[0] for l in f[1]] and ded[-1][2] == f[2]:
        continue
    ded.append(f)
frames = ded

# Only the rows that are ever used.
used = 0
for _, ls, cur in frames:
    for y, l in enumerate(ls):
        if l[0]:
            used = max(used, y + 1)
    used = max(used, cur[1] + 1)
vis_rows = used

CW, LH, FS = 8.4, 19, 14  # char width, line height, font size (px in viewBox units)
PADX, PADY, BAR = 18, 14, 34
W = round(PADX * 2 + cols * CW + 8)
H = BAR + PADY * 2 + vis_rows * LH
TH = vis_rows * LH  # frame height inside the clip

PROMPT = re.compile(r"^([a-z][a-z0-9-]* [$#])")


def esc(s):
    return html.escape(s.replace("⚡", "⚡︎"), quote=False)


line_ids = {}
defs = []


def line_ref(line):
    txt, runs = line
    if not txt:
        return None
    key = runs
    if key in line_ids:
        return line_ids[key]
    lid = "l%d" % len(line_ids)
    line_ids[key] = lid
    # strip trailing blanks from the last run
    parts = []
    total = 0
    m = PROMPT.match(txt)
    plen = len(m.group(1)) if m else 0
    pos = 0
    for text, (fg, bold) in runs:
        seg = text
        if pos >= len(txt):
            break
        seg = seg[: max(0, len(txt) - pos)]
        # colour the prompt in the accent
        chunks = []
        if pos < plen:
            k = min(len(seg), plen - pos)
            chunks.append((seg[:k], ACC, True))
            chunks.append((seg[k:], fg, bold))
        else:
            chunks.append((seg, fg, bold))
        for c, f, b in chunks:
            if not c:
                continue
            a = ""
            if f != PAL["default"]:
                a += ' fill="%s"' % f
            if b:
                a += ' font-weight="700"'
            parts.append("<tspan%s>%s</tspan>" % (a, esc(c)) if a else esc(c))
        pos += len(text)
    defs.append('<text id="%s" xml:space="preserve">%s</text>' % (lid, "".join(parts)))
    return lid


frame_svgs = []
for i, (t, ls, cur) in enumerate(frames):
    y0 = i * TH
    items = []
    for y in range(vis_rows):
        lid = line_ref(ls[y])
        if lid:
            items.append('<use href="#%s" y="%.0f"/>' % (lid, y0 + y * LH + FS))
    cx, cy, show = cur
    if show and cy < vis_rows:
        items.append('<rect x="%.1f" y="%.0f" width="%.1f" height="%d" fill="%s" opacity=".75"/>'
                     % (cx * CW, y0 + cy * LH + 2, CW, LH - 2, PAL["default"]))
    frame_svgs.append("".join(items))

HOLD = 0.0
dur = frames[-1][0] + 0.001
kf = []
for i, (t, _, _) in enumerate(frames):
    kf.append("%.3f%%{transform:translateY(-%dpx)}" % (t / dur * 100, i * TH))
kf.append("100%%{transform:translateY(-%dpx)}" % ((len(frames) - 1) * TH))

fonts = "ui-monospace,'SFMono-Regular','JetBrains Mono','DejaVu Sans Mono',Menlo,Consolas,'Liberation Mono',monospace"


def svg(animated):
    last = len(frames) - 1
    style = (
        "text{font-family:%s;font-size:%dpx;fill:%s;white-space:pre}" % (fonts, FS, PAL["default"])
    )
    if animated:
        style += ("#strip{animation:play %.2fs linear forwards;animation-timing-function:steps(1,end)}"
                  "@keyframes play{%s}"
                  "@media (prefers-reduced-motion:reduce){#strip{animation:none;transform:translateY(-%dpx)}}"
                  % (dur, "".join(kf), last * TH))
        strip = "".join(frame_svgs)
        tr = ""
    else:
        strip = frame_svgs[last].replace('y="', 'y="')  # positioned at last*TH
        tr = ' transform="translate(0 -%d)"' % (last * TH)
    bar = ('<rect width="%d" height="%d" rx="10" fill="#1d1c1a"/>'
           '<path d="M0 %d H%d" stroke="#33312d"/>'
           '<text x="%d" y="%d" font-size="12" fill="%s" style="font-size:12px;fill:%s">%s</text>'
           % (W, H, BAR, W, PADX, 22, SUB, SUB, esc(title)))
    return ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" role="img">'
            '<title>%s</title><style>%s</style><defs>%s<clipPath id="c"><rect width="%d" height="%d"/></clipPath></defs>'
            '%s<g transform="translate(%d %d)" clip-path="url(#c)"><g id="strip"%s>%s</g></g></svg>'
            % (W, H, W, H, esc(title), style, "".join(defs), W - PADX, TH, bar, PADX, BAR + PADY - 2,
               tr, strip))


open(base + ".txt", "w").write("\n".join(l[0] for l in frames[-1][1][:vis_rows]).rstrip() + "\n")
open(base + ".svg", "w").write(svg(True))
open(base + "-still.svg", "w").write(svg(False))
if ips_out:
    open(ips_out, "w").write("".join("public IPv4 -> %s\n" % v for v in IP_MAP.values()))
if capped:
    print("idle waits shortened by %.1fs in total (max gap %.1fs)" % (capped, max_gap))
print(base, "frames", len(frames), "rows", vis_rows, "dur %.1fs" % dur, "size", W, "x", H)
