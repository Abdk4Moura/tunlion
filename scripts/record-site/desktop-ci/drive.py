#!/usr/bin/env python3
"""Drive the installed desktop app's window and capture it, on a CI runner.

    drive.py --bin DIR --work MESHDIR --out OUTDIR [--themes light,dark]

DIR holds the installed app's tunlion-popover (the window) and tunlion (the
CLI); MESHDIR is a mesh made by mesh.py. For each theme the window is
started on the owner device's config (laptop), sized to 920x700 logical
pixels like the Linux captures, and shown:

    home            This computer (the Devices home)
    device-studio   another device's page
    rules           Rules
    settings        Settings
    letin           Let someone in, My own new device, before a code
    letin-code      the pairing code (a throwaway mesh's code, cancelled
                    right after the shots; it dies with the runner anyway)
    letin-qr        the same code's QR

Pages are opened with the window's own deep links (the route request file
the tray writes, window-route.request in TUNLION_DESKTOP_STATE), so
navigation needs no clicks. The two buttons of the pairing sheet are
pressed through the accessibility API (UI Automation on Windows, AX on
macOS), never with the pointer. Shots are of the app's window only
(PrintWindow on Windows, screencapture -l on macOS), so no cursor and no
other window can be in them.

OUTDIR gets window-<name>-<theme>.png (the whole window, native title bar
included), <name>-<theme>.png (the window's content only, the same framing
as the Linux captures: this is what is published), shots.json (what each
file shows, the window's size and scale, and any public IP address the
window's text holds), and tree-<name>-<theme>.txt (the window's
accessibility text, for review).
"""
import argparse
import ipaddress
import json
import os
import re
import subprocess
import sys
import time

MAC = sys.platform == "darwin"
WIN = os.name == "nt"
WIDTH, HEIGHT = 920, 700  # logical, as on Linux (1840x1400 at scale 2)
SHOTS = [
    # name, deep link, what it shows
    ("home", "this", "Devices home: This computer (laptop), with studio and nas"),
    # A device's page is opened from its row in the sidebar (the deep link
    # to a device is not taken once the window is open).
    ("device-studio", "press:studio, .*", "a device page (studio)"),
    ("rules", "rules", "Rules: who can do what"),
    ("settings", "settings", "Settings"),
]


def log(*a):
    print("drive:", *a, file=sys.stderr, flush=True)


# ---------------------------------------------------------------- platform

class Platform:
    """What differs between Windows and macOS: theme, window, input, shot."""

    def set_theme(self, theme): ...
    def scale(self): return 1.0
    def find_window(self, pid): ...
    def activate(self, pid, win): ...
    def resize(self, pid, win, w, h): ...
    def capture(self, pid, win, path): ...
    def content_box(self, pid, win, img_size): ...
    def press(self, pid, name): ...
    def texts(self, pid): return []
    def park_pointer(self): ...


class WindowsPlatform(Platform):
    def __init__(self):
        import ctypes
        from ctypes import wintypes
        self.c, self.w = ctypes, wintypes
        self.u32 = ctypes.windll.user32
        self.g32 = ctypes.windll.gdi32
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(2)  # per monitor: real pixels
        except Exception:
            self.u32.SetProcessDPIAware()

    def set_theme(self, theme):
        import winreg
        k = winreg.CreateKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize")
        v = 1 if theme == "light" else 0
        winreg.SetValueEx(k, "AppsUseLightTheme", 0, winreg.REG_DWORD, v)
        winreg.SetValueEx(k, "SystemUsesLightTheme", 0, winreg.REG_DWORD, v)
        winreg.CloseKey(k)
        # Tell running windows (the app reads it again when it starts anyway).
        self.u32.SendMessageTimeoutW(0xFFFF, 0x001A, 0, self.c.c_wchar_p("ImmersiveColorSet"), 2, 2000, None)

    def scale(self):
        try:
            return self.u32.GetDpiForSystem() / 96.0
        except Exception:
            return 1.0

    def screen_pts(self):
        s = self.scale()
        return self.u32.GetSystemMetrics(0) / s, self.u32.GetSystemMetrics(1) / s

    def prepare_display(self, need_h):
        """The tallest display mode the runner offers, when the current one
        is shorter than need_h pixels (the 2x window and its title bar)."""
        c, w = self.c, self.w

        class DEVMODE(c.Structure):
            _fields_ = [("dmDeviceName", w.WCHAR * 32), ("dmSpecVersion", w.WORD), ("dmDriverVersion", w.WORD),
                        ("dmSize", w.WORD), ("dmDriverExtra", w.WORD), ("dmFields", w.DWORD),
                        ("dmPositionX", w.LONG), ("dmPositionY", w.LONG), ("dmDisplayOrientation", w.DWORD),
                        ("dmDisplayFixedOutput", w.DWORD), ("dmColor", w.SHORT), ("dmDuplex", w.SHORT),
                        ("dmYResolution", w.SHORT), ("dmTTOption", w.SHORT), ("dmCollate", w.SHORT),
                        ("dmFormName", w.WCHAR * 32), ("dmLogPixels", w.WORD), ("dmBitsPerPel", w.DWORD),
                        ("dmPelsWidth", w.DWORD), ("dmPelsHeight", w.DWORD), ("dmDisplayFlags", w.DWORD),
                        ("dmDisplayFrequency", w.DWORD), ("dmICMMethod", w.DWORD), ("dmICMIntent", w.DWORD),
                        ("dmMediaType", w.DWORD), ("dmDitherType", w.DWORD), ("dmReserved1", w.DWORD),
                        ("dmReserved2", w.DWORD), ("dmPanningWidth", w.DWORD), ("dmPanningHeight", w.DWORD)]
        modes, i = [], 0
        while True:
            d = DEVMODE()
            d.dmSize = c.sizeof(DEVMODE)
            if not self.u32.EnumDisplaySettingsW(None, i, c.byref(d)):
                break
            modes.append((d.dmPelsWidth, d.dmPelsHeight, d.dmBitsPerPel, d))
            i += 1
        sizes = sorted({(m[0], m[1]) for m in modes})
        log(f"display modes: {sizes}")
        cur_h = self.u32.GetSystemMetrics(1)
        if cur_h >= need_h:
            return f"{self.u32.GetSystemMetrics(0)}x{cur_h}"
        best = max((m for m in modes if m[2] == 32), key=lambda m: (m[1], m[0]), default=None)
        if best and best[1] > cur_h:
            d = best[3]
            d.dmFields = 0x80000 | 0x100000  # DM_PELSWIDTH | DM_PELSHEIGHT
            rc = self.u32.ChangeDisplaySettingsW(c.byref(d), 0)
            log(f"display -> {best[0]}x{best[1]}: {rc}")
            time.sleep(2)
        return f"{self.u32.GetSystemMetrics(0)}x{self.u32.GetSystemMetrics(1)}"

    def find_window(self, pid):
        found = []
        proto = self.c.WINFUNCTYPE(self.w.BOOL, self.w.HWND, self.w.LPARAM)

        def cb(h, _):
            p = self.w.DWORD()
            self.u32.GetWindowThreadProcessId(h, self.c.byref(p))
            if p.value == pid and self.u32.IsWindowVisible(h):
                n = self.c.create_unicode_buffer(256)
                self.u32.GetWindowTextW(h, n, 256)
                found.append((h, n.value))
            return True
        self.u32.EnumWindows(proto(cb), 0)
        # The app window is titled tunlion and is app-sized (the first
        # windows a starting process shows are not).
        for h, t in found:
            r = self.w.RECT()
            self.u32.GetWindowRect(h, self.c.byref(r))
            if t == "tunlion" and r.right - r.left > 400 and r.bottom - r.top > 300:
                return h
        return None

    def activate(self, pid, hwnd):
        # Foreground rules: attach to the foreground thread for the switch.
        fg = self.u32.GetForegroundWindow()
        cur = self.c.windll.kernel32.GetCurrentThreadId()
        other = self.u32.GetWindowThreadProcessId(fg, None)
        self.u32.AttachThreadInput(cur, other, True)
        self.u32.ShowWindow(hwnd, 9)
        self.u32.SetForegroundWindow(hwnd)
        self.u32.BringWindowToTop(hwnd)
        self.u32.AttachThreadInput(cur, other, False)

    def client_size(self, hwnd):
        r = self.w.RECT()
        self.u32.GetClientRect(hwnd, self.c.byref(r))
        return r.right - r.left, r.bottom - r.top

    def resize(self, pid, hwnd, w, h):
        # Outer size for a client area of w x h at this window's DPI.
        r = self.w.RECT(0, 0, w, h)
        style = self.u32.GetWindowLongW(hwnd, -16)
        exstyle = self.u32.GetWindowLongW(hwnd, -20)
        dpi = self.u32.GetDpiForWindow(hwnd)
        self.u32.AdjustWindowRectExForDpi(self.c.byref(r), style, False, exstyle, dpi)
        # SWP_NOZORDER | SWP_NOACTIVATE; placed at the top left.
        self.u32.SetWindowPos(hwnd, 0, 0, 0, r.right - r.left, r.bottom - r.top, 0x0004 | 0x0010)

    def _frame(self, hwnd):
        """The window's visible frame (no invisible resize borders)."""
        r = self.w.RECT()
        if self.c.windll.dwmapi.DwmGetWindowAttribute(hwnd, 9, self.c.byref(r), self.c.sizeof(r)) != 0:
            self.u32.GetWindowRect(hwnd, self.c.byref(r))
        return r

    def capture(self, pid, hwnd, path):
        from PIL import Image
        wr = self.w.RECT()
        self.u32.GetWindowRect(hwnd, self.c.byref(wr))
        W, H = wr.right - wr.left, wr.bottom - wr.top
        hdc = self.u32.GetWindowDC(hwnd)
        mdc = self.g32.CreateCompatibleDC(hdc)
        bmp = self.g32.CreateCompatibleBitmap(hdc, W, H)
        self.g32.SelectObject(mdc, bmp)
        # PW_RENDERFULLCONTENT: the window as DWM composes it, even where
        # another window or the screen edge covers it. Never the cursor.
        ok = self.u32.PrintWindow(hwnd, mdc, 2)

        class BMI(self.c.Structure):
            _fields_ = [("biSize", self.w.DWORD), ("biWidth", self.w.LONG), ("biHeight", self.w.LONG),
                        ("biPlanes", self.w.WORD), ("biBitCount", self.w.WORD), ("biCompression", self.w.DWORD),
                        ("biSizeImage", self.w.DWORD), ("biXPelsPerMeter", self.w.LONG),
                        ("biYPelsPerMeter", self.w.LONG), ("biClrUsed", self.w.DWORD), ("biClrImportant", self.w.DWORD)]
        bi = BMI(self.c.sizeof(BMI), W, -H, 1, 32, 0, 0, 0, 0, 0, 0)
        buf = self.c.create_string_buffer(W * H * 4)
        self.g32.GetDIBits(mdc, bmp, 0, H, buf, self.c.byref(bi), 0)
        self.g32.DeleteObject(bmp)
        self.g32.DeleteDC(mdc)
        self.u32.ReleaseDC(hwnd, hdc)
        if not ok:
            raise RuntimeError("PrintWindow failed")
        img = Image.frombuffer("RGBA", (W, H), buf, "raw", "BGRA", 0, 1).convert("RGB")
        # Only the visible frame: the invisible resize borders are dropped.
        f = self._frame(hwnd)
        img = img.crop((f.left - wr.left, f.top - wr.top, f.right - wr.left, f.bottom - wr.top))
        img.save(path)
        return img.size

    def content_box(self, pid, hwnd, img_size):
        pt = self.w.POINT(0, 0)
        self.u32.ClientToScreen(hwnd, self.c.byref(pt))
        f = self._frame(hwnd)
        cw, ch = self.client_size(hwnd)
        x, y = pt.x - f.left, pt.y - f.top
        return (x, y, x + cw, y + ch)

    def _uia(self, pid):
        from pywinauto import Application
        return Application(backend="uia").connect(process=pid, timeout=10).top_window()

    def press(self, pid, name):
        w = self._uia(pid)
        for el in w.descendants():
            try:
                t = el.window_text()
            except Exception:
                continue
            if re.fullmatch(name, t or ""):
                for how in (lambda: el.invoke(), lambda: el.select(),
                            lambda: el.iface_legacy_iaccessible.DoDefaultAction()):
                    try:
                        how()
                        return True
                    except Exception:
                        pass
                return False
        return False

    def texts(self, pid):
        out = []
        try:
            for el in self._uia(pid).descendants():
                try:
                    t = el.window_text()
                    if t:
                        out.append(f"[{el.element_info.control_type}] {t}")
                except Exception:
                    pass
        except Exception as e:
            out.append(f"(no UIA tree: {e})")
        return out

    def park_pointer(self):
        self.u32.SetCursorPos(self.u32.GetSystemMetrics(0) - 1, self.u32.GetSystemMetrics(1) - 1)


class MacPlatform(Platform):
    def __init__(self):
        import AppKit
        import ApplicationServices as AX
        import Quartz
        self.AppKit, self.AX, self.Q = AppKit, AX, Quartz
        self.trusted = bool(AX.AXIsProcessTrusted())
        log(f"accessibility trusted: {self.trusted}")

    def set_theme(self, theme):
        # The system appearance, as System Settings sets it (System Events);
        # the global default too, for a window that reads it at start.
        dark = "true" if theme == "dark" else "false"
        r = subprocess.run(["osascript", "-e", 'tell application "System Events" to tell appearance preferences '
                            f"to set dark mode to {dark}"], capture_output=True, text=True, timeout=60)
        log(f"appearance {theme}: rc {r.returncode} {r.stderr.strip()}")
        if theme == "dark":
            subprocess.run(["defaults", "write", "-g", "AppleInterfaceStyle", "Dark"], check=False)
        else:
            subprocess.run(["defaults", "delete", "-g", "AppleInterfaceStyle"], capture_output=True)

    def scale(self):
        if getattr(self, "mode_scale", None):
            return self.mode_scale
        s = self.AppKit.NSScreen.mainScreen()
        return float(s.backingScaleFactor()) if s else 1.0

    def screen_pts(self):
        Q = self.Q
        m = Q.CGDisplayCopyDisplayMode(Q.CGMainDisplayID())
        return float(Q.CGDisplayModeGetWidth(m)), float(Q.CGDisplayModeGetHeight(m))

    def prepare_display(self, need_h):
        """A HiDPI (2x) display mode tall enough for the window when the
        runner's display offers one; else the tallest mode."""
        Q = self.Q
        did = Q.CGMainDisplayID()
        modes = Q.CGDisplayCopyAllDisplayModes(did, {Q.kCGDisplayShowDuplicateLowResolutionModes: True}) or []
        info = []
        for m in modes:
            w, h = Q.CGDisplayModeGetWidth(m), Q.CGDisplayModeGetHeight(m)
            pw, ph = Q.CGDisplayModeGetPixelWidth(m), Q.CGDisplayModeGetPixelHeight(m)
            info.append((w, h, pw, ph, m))
        log("display modes (points, pixels): " + ", ".join(sorted({f"{i[0]}x{i[1]}/{i[2]}x{i[3]}" for i in info})))
        cur = Q.CGDisplayCopyDisplayMode(did)
        self.mode_scale = Q.CGDisplayModeGetPixelWidth(cur) / max(1, Q.CGDisplayModeGetWidth(cur))
        hidpi = [i for i in info if i[2] >= 2 * i[0] and i[1] >= HEIGHT + 70]
        pick = min(hidpi, key=lambda i: i[1]) if hidpi else None
        if pick is None and Q.CGDisplayModeGetHeight(cur) < need_h:
            tall = [i for i in info if i[1] > Q.CGDisplayModeGetHeight(cur)]
            pick = max(tall, key=lambda i: i[1]) if tall else None
        if pick:
            err, cfg = Q.CGBeginDisplayConfiguration(None)
            Q.CGConfigureDisplayWithDisplayMode(cfg, did, pick[4], None)
            rc = Q.CGCompleteDisplayConfiguration(cfg, Q.kCGConfigureForSession)
            log(f"display -> {pick[0]}x{pick[1]} points, {pick[2]}x{pick[3]} pixels: {rc}")
            time.sleep(3)
            cur = Q.CGDisplayCopyDisplayMode(did)
            self.mode_scale = Q.CGDisplayModeGetPixelWidth(cur) / max(1, Q.CGDisplayModeGetWidth(cur))
        w, h = self.screen_pts()
        return f"{w:g}x{h:g} points at {self.mode_scale:g}x"

    def _windows(self, pid):
        Q = self.Q
        info = Q.CGWindowListCopyWindowInfo(Q.kCGWindowListOptionOnScreenOnly | Q.kCGWindowListExcludeDesktopElements,
                                            Q.kCGNullWindowID) or []
        return [w for w in info if int(w.get("kCGWindowOwnerPID", 0)) == pid and int(w.get("kCGWindowLayer", 1)) == 0]

    def find_window(self, pid):
        ws = self._windows(pid)
        ws.sort(key=lambda w: -float(w["kCGWindowBounds"]["Height"]))
        return int(ws[0]["kCGWindowNumber"]) if ws else None

    def bounds(self, pid, wid):
        for w in self._windows(pid):
            if int(w["kCGWindowNumber"]) == wid:
                b = w["kCGWindowBounds"]
                return float(b["X"]), float(b["Y"]), float(b["Width"]), float(b["Height"])
        return None

    def activate(self, pid, wid):
        app = self.AppKit.NSRunningApplication.runningApplicationWithProcessIdentifier_(pid)
        if app:
            app.activateWithOptions_(self.AppKit.NSApplicationActivateIgnoringOtherApps)

    def _ax_window(self, pid):
        AX = self.AX
        app = AX.AXUIElementCreateApplication(pid)
        err, wins = AX.AXUIElementCopyAttributeValue(app, "AXWindows", None)
        if err or not wins:
            return None
        return wins[0]

    def resize(self, pid, wid, w, h):
        """Resize the window so its content is w x h points (AX)."""
        AX = self.AX
        win = self._ax_window(pid)
        if win is None:
            return False
        b = self.bounds(pid, wid)
        self.content_h = h
        # Slint keeps the content size it is given; the title bar is added.
        err, cur = AX.AXUIElementCopyAttributeValue(win, "AXSize", None)
        AX.AXUIElementSetAttributeValue(win, "AXPosition", AX.AXValueCreate(AX.kAXValueCGPointType, (0, 30)))
        AX.AXUIElementSetAttributeValue(win, "AXSize", AX.AXValueCreate(AX.kAXValueCGSizeType, (w, h + 32)))
        time.sleep(1)
        b = self.bounds(pid, wid)
        log(f"window bounds after resize: {b}")
        return True

    def capture(self, pid, wid, path):
        from PIL import Image
        # -o: no shadow; -x: no sound; -l: this window only (never the cursor).
        r = subprocess.run(["screencapture", "-x", "-o", "-l", str(wid), path], capture_output=True, text=True)
        if r.returncode != 0 or not os.path.exists(path):
            raise RuntimeError(f"screencapture failed: {r.stderr.strip()}")
        with Image.open(path) as im:
            return im.size

    def content_box(self, pid, wid, img_size):
        # The content is the window less its title bar, at the bottom.
        b = self.bounds(pid, wid)
        W, H = img_size
        s = W / b[2] if b and b[2] else 1.0
        # The title bar is what the window has above the content the driver
        # asked for; a standard one when that does not add up.
        title = b[3] - self.content_h if b and getattr(self, "content_h", 0) else 0
        if not 20 <= title <= 40:
            title = 32
        return (0, round(title * s), W, H)

    def _walk(self, el, depth=0, out=None):
        AX = self.AX
        out = [] if out is None else out
        if depth > 40:
            return out
        attrs = {}
        for a in ("AXRole", "AXTitle", "AXDescription", "AXValue"):
            err, v = AX.AXUIElementCopyAttributeValue(el, a, None)
            attrs[a] = v if not err else None
        out.append((el, attrs))
        err, kids = AX.AXUIElementCopyAttributeValue(el, "AXChildren", None)
        for k in (kids or []) if not err else []:
            self._walk(k, depth + 1, out)
        return out

    def press(self, pid, name):
        win = self._ax_window(pid)
        if win is None:
            return False
        for el, a in self._walk(win):
            for k in ("AXTitle", "AXDescription", "AXValue"):
                v = a.get(k)
                if isinstance(v, str) and re.fullmatch(name, v):
                    return self.AX.AXUIElementPerformAction(el, "AXPress") == 0
        return False

    def texts(self, pid):
        win = self._ax_window(pid)
        if win is None:
            return ["(no AX window: accessibility not granted?)"]
        out = []
        for _, a in self._walk(win):
            t = " | ".join(str(a[k]) for k in ("AXTitle", "AXDescription", "AXValue") if isinstance(a.get(k), str) and a[k])
            if t:
                out.append(f"[{a.get('AXRole')}] {t}")
        return out

    def park_pointer(self):
        self.Q.CGWarpMouseCursorPosition((1, 1))


# ---------------------------------------------------------------- driving

PRIVATE = ("10.", "127.", "192.168.", "169.254.", "100.64.")


def public_ips(lines):
    """Public IPv4/IPv6 addresses in the window's text (to be redacted)."""
    found = set()
    for l in lines:
        for m in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b|\b[0-9a-f]{1,4}(?::[0-9a-f]{0,4}){2,7}\b", l, re.I):
            try:
                ip = ipaddress.ip_address(m)
            except ValueError:
                continue
            if ip.is_global:
                found.add(m)
    return sorted(found)


class Run:
    def __init__(self, a, plat):
        self.a, self.p = a, plat
        self.out = os.path.abspath(a.out)
        os.makedirs(self.out, exist_ok=True)
        meta = json.load(open(os.path.join(a.work, "env.json")))
        self.env = dict(os.environ)
        self.env.update(meta["devices"]["laptop"])
        self.state = self.env["TUNLION_DESKTOP_STATE"]
        os.makedirs(self.state, exist_ok=True)
        self.shots = []
        self.problems = []
        self.proc = None

    def popover(self):
        return os.path.join(self.a.bin, "tunlion-popover.exe" if WIN else "tunlion-popover")

    def start(self, theme, slint_scale):
        env = dict(self.env)
        env["TUNLION_DESKTOP_CLI"] = os.path.join(self.a.bin, "tunlion.exe" if WIN else "tunlion")
        if slint_scale != 1:
            env["SLINT_SCALE_FACTOR"] = f"{slint_scale:g}"
        argv = [self.popover(), "--window", "--me", "laptop"]
        if MAC:
            # The argument domain, in case the global default is read late.
            argv += ["-AppleInterfaceStyle", "Dark"] if theme == "dark" else []
        log("start: " + " ".join(argv) + f" (SLINT_SCALE_FACTOR={slint_scale:g})")
        self.proc = subprocess.Popen(argv, env=env, stdout=open(os.path.join(self.out, f"window-{theme}.log"), "w"),
                                     stderr=subprocess.STDOUT)
        end = time.time() + 90
        self.win = None
        while time.time() < end and self.win is None:
            if self.proc.poll() is not None:
                raise RuntimeError(f"the window exited ({self.proc.returncode})")
            self.win = self.p.find_window(self.proc.pid)
            time.sleep(0.5)
        if self.win is None:
            raise RuntimeError("no window within 90 s")
        time.sleep(2)
        self.p.activate(self.proc.pid, self.win)
        time.sleep(0.5)

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.proc = None

    def route(self, link):
        """Open a page the way the tray does: the window reads this file."""
        p = os.path.join(self.state, "window-route.request")
        tmp = p + ".tmp"
        with open(tmp, "w") as f:
            f.write(link)
        os.replace(tmp, p)
        end = time.time() + 5
        while os.path.exists(p) and time.time() < end:
            time.sleep(0.1)
        if os.path.exists(p):
            self.problems.append(f"the window did not take the link {link!r}")

    def has(self, rx, secs):
        end = time.time() + secs
        while time.time() < end:
            if any(re.search(rx, t) for t in self.p.texts(self.proc.pid)):
                return True
            time.sleep(0.7)
        return False

    # What the window's text must hold for each shot to be the right page.
    EXPECT = {"home": r"this (PC|Mac) · running", "device-studio": r"^\[\w+\] studio$",
              "rules": r"(?i)who can do what", "settings": r"This device's name",
              "letin": r"Show pairing code", "letin-code": r"The code: ", "letin-qr": r"A QR code of the link"}

    def shot(self, name, theme, what, page_key):
        from PIL import Image
        self.p.park_pointer()
        self.p.activate(self.proc.pid, self.win)
        time.sleep(0.8)
        full = os.path.join(self.out, f"window-{name}-{theme}.png")
        size = self.p.capture(self.proc.pid, self.win, full)
        box = self.p.content_box(self.proc.pid, self.win, size)
        with Image.open(full) as im:
            c = im.crop(box)
            if c.mode in ("RGBA", "LA", "P"):
                # macOS windows have rounded bottom corners, transparent in
                # the capture: fill them with the window's own background.
                c = c.convert("RGBA")
                bg = Image.new("RGBA", c.size, c.getpixel((2, c.size[1] // 2))[:3] + (255,))
                c = Image.alpha_composite(bg, c).convert("RGB")
            c.save(os.path.join(self.out, f"{name}-{theme}.png"))
        with Image.open(os.path.join(self.out, f"{name}-{theme}.png")) as im:
            g = im.convert("L").resize((64, 64))
            mean = sum(g.getdata()) / 4096
        if (mean < 110) != (theme == "dark"):
            self.problems.append(f"{name}-{theme}: the window is not {theme} (mean brightness {mean:.0f})")
        texts = self.p.texts(self.proc.pid)
        if name in self.EXPECT and not any(re.search(self.EXPECT[name], t) for t in texts):
            self.problems.append(f"{name}-{theme}: the window does not show what it should (/{self.EXPECT[name]}/)")
        with open(os.path.join(self.out, f"tree-{name}-{theme}.txt"), "w", encoding="utf-8") as f:
            f.write("\n".join(texts) + "\n")
        self.shots.append({
            "file": f"{name}-{theme}.png", "window_file": f"window-{name}-{theme}.png",
            "name": name, "theme": theme, "what": what, "page": page_key,
            "window_px": list(size), "content_px": [box[2] - box[0], box[3] - box[1]],
            "public_ips": public_ips(texts),
        })
        log(f"shot {name}-{theme}: window {size}, content {box}")

    def one_theme(self, theme, slint_scale):
        self.p.set_theme(theme)
        time.sleep(1)
        self.start(theme, slint_scale)
        try:
            self.p.resize(self.proc.pid, self.win, round(WIDTH * self.px_per_pt), round(HEIGHT * self.px_per_pt)) \
                if WIN else self.p.resize(self.proc.pid, self.win, round(WIDTH * slint_scale), round(HEIGHT * slint_scale))
            time.sleep(1.5)
            # The first read of devices, rules and status.
            if not self.has(r"studio", 30):
                self.problems.append(f"{theme}: studio never showed in the window")
            time.sleep(2)
            for name, link, what in SHOTS:
                if link.startswith("press:"):
                    if not self.p.press(self.proc.pid, link[6:]):
                        self.problems.append(f"{theme}: could not open {name}")
                else:
                    self.route(link)
                time.sleep(2.5)
                self.shot(name, theme, what, name)
            # Let someone in: My own new device, then its code and QR.
            self.route("code")
            time.sleep(2)
            self.shot("letin", theme, "Let someone in: My own new device, before a code", "letin")
            if self.p.press(self.proc.pid, r"Show pairing code"):
                if self.has(r"Show (a )?QR code", 40):
                    time.sleep(1.5)
                    self.shot("letin-code", theme, "Let someone in: a pairing code for my own new device "
                              "(a throwaway mesh's code, cancelled after the shot)", "letin-code")
                    if self.p.press(self.proc.pid, r"Show (a )?QR code.*"):
                        time.sleep(2)
                        self.shot("letin-qr", theme, "Let someone in: the pairing code's QR", "letin-qr")
                    else:
                        self.problems.append(f"{theme}: no Show QR code button to press")
                else:
                    self.problems.append(f"{theme}: no pairing code within 40 s")
                if not self.p.press(self.proc.pid, r"Cancel code"):
                    self.problems.append(f"{theme}: no Cancel code button; the code ends with the window")
                time.sleep(2)
            else:
                self.problems.append(f"{theme}: could not press Show pairing code (accessibility)")
        finally:
            self.stop()
            time.sleep(1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--themes", default="light,dark")
    a = ap.parse_args()
    plat = MacPlatform() if MAC else WindowsPlatform()
    r = Run(a, plat)
    # Aim for 2 device pixels per logical pixel, like the Linux captures. On
    # a 2x screen the window is 2x already; on a 1x screen Slint draws at 2x
    # itself (SLINT_SCALE_FACTOR), so the content is as sharp, and only the
    # native title bar (which is not published) stays at 1x. The window
    # must fit the screen (a part off screen is never drawn), so on a
    # runner display too short for 2x (GitHub's are 1200 pixels at most,
    # and 1x) the largest scale that fits is used, 1.5x there
    # (1380x1050), and the manifest says so.
    display = plat.prepare_display(2 * HEIGHT + 80)
    screen = plat.scale()
    sw, sh = plat.screen_pts()
    slint_scale = 1
    if screen < 2:
        slint_scale = next((f for f in (2, 1.75, 1.5, 1.25) if HEIGHT * f + 80 <= sh), 1)
    r.px_per_pt = screen * slint_scale
    info = {"os": "macos" if MAC else "windows", "display": display, "screen_scale": screen, "slint_scale": slint_scale}
    if MAC:
        info["ax_trusted"] = plat.trusted
    log(json.dumps(info))
    for theme in a.themes.split(","):
        try:
            r.one_theme(theme, slint_scale)
        except Exception as e:
            r.problems.append(f"{theme}: {type(e).__name__}: {e}")
            log(f"{theme} failed: {e}")
            r.stop()
    plat.set_theme("light")
    info.update({"shots": r.shots, "problems": r.problems})
    with open(os.path.join(r.out, "shots.json"), "w") as f:
        json.dump(info, f, indent=1)
    log(f"{len(r.shots)} shots, problems: {r.problems}")
    sys.exit(0 if r.shots else 1)


if __name__ == "__main__":
    main()
