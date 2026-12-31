"""A terminal screen with SGR colours (tmux capture-pane -e) as an SVG."""
import re
from xml.sax.saxutils import escape

CELL_W, CELL_H, PAD = 8, 18, 12
THEMES = {
    "dark": {"bg": "#161514", "fg": "#e6e3dc", "colours": [
        "#3b3936", "#f2777a", "#99cc99", "#ffcc66", "#6699cc", "#cc99cc", "#66cccc", "#d3d0c8",
        "#747369", "#ff8f91", "#b5e3b5", "#ffdd99", "#8fbce6", "#e3b5e3", "#8fe3e3", "#f2f0ec"]},
    "light": {"bg": "#fbfaf8", "fg": "#1d1c1a", "colours": [
        "#1d1c1a", "#b3261e", "#2e7d32", "#8a5a00", "#1d5fa8", "#8b3a8b", "#00707a", "#6b675f",
        "#8a857c", "#d0453c", "#3f9143", "#a87000", "#2a76c9", "#a64fa6", "#00858f", "#3b3936"]},
}
SGR = re.compile(r"\x1b\[([0-9;:]*)m")


def colour(n, theme):
    if n < 16:
        return theme["colours"][n]
    if n >= 232:
        v = 8 + 10 * (n - 232)
        return f"#{v:02x}{v:02x}{v:02x}"
    n -= 16
    steps = (0, 95, 135, 175, 215, 255)
    return "#%02x%02x%02x" % (steps[n // 36], steps[n // 6 % 6], steps[n % 6])


def apply(style, codes, theme):
    codes = [int(c or 0) for c in re.split("[;:]", codes)]
    i = 0
    while i < len(codes):
        c = codes[i]
        if c == 0:
            style.clear()
        elif c in (1, 2, 4, 7):
            style[{1: "bold", 2: "dim", 4: "under", 7: "reverse"}[c]] = True
        elif c == 22:
            style.pop("bold", None)
            style.pop("dim", None)
        elif c in (24, 27):
            style.pop("under" if c == 24 else "reverse", None)
        elif c in (39, 49):
            style.pop("fg" if c == 39 else "bg", None)
        elif 30 <= c <= 37 or 90 <= c <= 97:
            style["fg"] = colour(c - 30 if c < 90 else c - 82, theme)
        elif 40 <= c <= 47 or 100 <= c <= 107:
            style["bg"] = colour(c - 40 if c < 100 else c - 92, theme)
        elif c in (38, 48) and i + 2 < len(codes):
            key = "fg" if c == 38 else "bg"
            if codes[i + 1] == 5:
                style[key], i = colour(codes[i + 2], theme), i + 2
            elif i + 4 < len(codes):
                style[key], i = "#%02x%02x%02x" % tuple(codes[i + 2:i + 5]), i + 4
        i += 1


def plain(text):
    return SGR.sub("", text)


def render(lines, theme_name, columns):
    """(svg, [width, height], anchors): one anchor per non-blank line."""
    theme = THEMES[theme_name]
    width, height = columns * CELL_W + 2 * PAD, max(1, len(lines)) * CELL_H + 2 * PAD
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" '
           f'font-family="DejaVu Sans Mono, Menlo, Consolas, monospace" font-size="13">',
           f'<rect width="{width}" height="{height}" fill="{theme["bg"]}"/>']
    anchors, style = [], {}
    for row, line in enumerate(lines):
        column, top = 0, PAD + row * CELL_H
        for i, part in enumerate(SGR.split(line)):
            if i % 2:
                apply(style, part, theme)
                continue
            if not part:
                continue
            fg, bg = style.get("fg", theme["fg"]), style.get("bg")
            if style.get("reverse"):
                fg, bg = bg or theme["bg"], fg
            x, w = PAD + column * CELL_W, len(part) * CELL_W
            if bg:
                out.append(f'<rect x="{x}" y="{top}" width="{w}" height="{CELL_H}" fill="{bg}"/>')
            extra = (' font-weight="bold"' if style.get("bold") else "") + (' opacity="0.65"' if style.get("dim") else "") \
                + (' text-decoration="underline"' if style.get("under") else "")
            if part.strip():
                out.append(f'<text x="{x}" y="{top + 13}" fill="{fg}" textLength="{w}" xml:space="preserve"{extra}>{escape(part)}</text>')
            column += len(part)
        text = plain(line).strip()
        if text:
            anchors.append({"key": f"line:{text[:80]}", "box": [PAD, top, columns * CELL_W, CELL_H]})
    return "\n".join(out) + "\n</svg>\n", [width, height], anchors
