#!/usr/bin/env python3
"""flowcheck's private session bus helpers.

The app under test runs on a private D-Bus session bus that flowcheck owns,
never the desktop's own. On it this file serves:

- org.freedesktop.portal.Desktop (Settings): the colour scheme Slint reads,
  so light and dark are switched for the app only (the desktop's own setting
  is never touched);
- org.a11y.Bus / org.a11y.Status: points AccessKit and the AT-SPI client at
  this same bus with accessibility on, so the window's text can be read;
- org.kde.StatusNotifierWatcher: the tray (ksni) registers its icon here, so
  the tray and its menu are checked without an icon in the desktop's panel;
- dev.flowcheck.Ctl: SetScheme(u) and Items() for the client commands below.

    bus.py serve READY_FILE            the services (runs until killed)
    bus.py scheme light|dark           switch the colour scheme
    bus.py items                       registered tray items
    bus.py tray-props                  the first item's Title, Status, ToolTip
    bus.py menu                        the tray menu's labels (one per line)
    bus.py menu-click LABEL            press a menu item (exact label)
    bus.py activate X Y                a left click on the tray icon
    bus.py a11y-dump PID [MAX]         the window's accessible tree as text
    bus.py a11y-focus PID              the focused element (role, name)
    bus.py a11y-find PID REGEX [ROLE]  where a showing element is, in the window: 'cx cy x y w h'
    bus.py a11y-tabto PID WIN REGEX MAX [KEY]
                                       press Tab (only while window WIN has the
                                       focus) until the focused element matches

Needs python3-gi (Gio, and Atspi 2.0 for the a11y commands).
"""
import sys
import time

import gi
from gi.repository import Gio, GLib

CTL_NAME = "dev.flowcheck.Ctl"
XML = """
<node>
 <interface name="org.freedesktop.portal.Settings">
  <method name="ReadAll"><arg type="as" direction="in"/><arg type="a{sa{sv}}" direction="out"/></method>
  <method name="Read"><arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="v" direction="out"/></method>
  <method name="ReadOne"><arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="v" direction="out"/></method>
  <signal name="SettingChanged"><arg type="s"/><arg type="s"/><arg type="v"/></signal>
  <property name="version" type="u" access="read"/>
 </interface>
 <interface name="org.a11y.Bus">
  <method name="GetAddress"><arg type="s" direction="out"/></method>
 </interface>
 <interface name="org.a11y.Status">
  <property name="IsEnabled" type="b" access="readwrite"/>
  <property name="ScreenReaderEnabled" type="b" access="readwrite"/>
 </interface>
 <interface name="org.kde.StatusNotifierWatcher">
  <method name="RegisterStatusNotifierItem"><arg type="s" direction="in"/></method>
  <method name="RegisterStatusNotifierHost"><arg type="s" direction="in"/></method>
  <property name="RegisteredStatusNotifierItems" type="as" access="read"/>
  <property name="IsStatusNotifierHostRegistered" type="b" access="read"/>
  <property name="ProtocolVersion" type="i" access="read"/>
  <signal name="StatusNotifierItemRegistered"><arg type="s"/></signal>
  <signal name="StatusNotifierItemUnregistered"><arg type="s"/></signal>
  <signal name="StatusNotifierHostRegistered"/>
 </interface>
 <interface name="dev.flowcheck.Ctl">
  <method name="SetScheme"><arg type="u" direction="in"/></method>
  <method name="Items"><arg type="as" direction="out"/></method>
 </interface>
</node>
"""


def serve(ready_file):
    info = Gio.DBusNodeInfo.new_for_xml(XML)
    addr = GLib.getenv("DBUS_SESSION_BUS_ADDRESS")
    conn = Gio.bus_get_sync(Gio.BusType.SESSION, None)
    state = {"scheme": 2, "items": []}  # 2 = light, 1 = dark (the portal's values)
    watches = {}

    def emit(path, iface, name, params):
        conn.emit_signal(None, path, iface, name, params)

    def drop_item(item):
        if item in state["items"]:
            state["items"].remove(item)
            emit("/StatusNotifierWatcher", "org.kde.StatusNotifierWatcher", "StatusNotifierItemUnregistered", GLib.Variant("(s)", (item,)))

    def call(c, sender, path, iface, method, params, inv):
        p = params.unpack()
        if iface == "org.freedesktop.portal.Settings":
            ns_key = (p[0], p[1]) if method != "ReadAll" else None
            if method == "ReadAll":
                val = {"org.freedesktop.appearance": {"color-scheme": GLib.Variant("u", state["scheme"])}}
                inv.return_value(GLib.Variant("(a{sa{sv}})", (val,)))
            elif ns_key == ("org.freedesktop.appearance", "color-scheme"):
                v = GLib.Variant("u", state["scheme"])
                inv.return_value(GLib.Variant("(v)", (GLib.Variant("v", v),) if method == "Read" else (v,)))
            else:
                inv.return_dbus_error("org.freedesktop.portal.Error.NotFound", "Requested setting not found")
        elif iface == "org.a11y.Bus":
            inv.return_value(GLib.Variant("(s)", (addr,)))
        elif iface == "org.kde.StatusNotifierWatcher":
            if method == "RegisterStatusNotifierItem":
                svc = p[0]
                item = sender + svc if svc.startswith("/") else svc + "/StatusNotifierItem"
                if item not in state["items"]:
                    state["items"].append(item)
                    owner = sender
                    watches[item] = Gio.bus_watch_name_on_connection(conn, owner, Gio.BusNameWatcherFlags.NONE, None, lambda *_a, it=item: drop_item(it))
                emit("/StatusNotifierWatcher", "org.kde.StatusNotifierWatcher", "StatusNotifierItemRegistered", GLib.Variant("(s)", (item,)))
            inv.return_value(None)
        elif iface == CTL_NAME:
            if method == "SetScheme":
                state["scheme"] = p[0]
                emit("/org/freedesktop/portal/desktop", "org.freedesktop.portal.Settings", "SettingChanged",
                     GLib.Variant("(ssv)", ("org.freedesktop.appearance", "color-scheme", GLib.Variant("u", p[0]))))
                inv.return_value(None)
            else:
                inv.return_value(GLib.Variant("(as)", (list(state["items"]),)))

    def get_prop(c, sender, path, iface, prop):
        return {
            "version": GLib.Variant("u", 2),
            "IsEnabled": GLib.Variant("b", True),
            "ScreenReaderEnabled": GLib.Variant("b", False),
            "RegisteredStatusNotifierItems": GLib.Variant("as", list(state["items"])),
            "IsStatusNotifierHostRegistered": GLib.Variant("b", True),
            "ProtocolVersion": GLib.Variant("i", 0),
        }.get(prop)

    def set_prop(c, sender, path, iface, prop, value):
        return True

    ifaces = {i.name: i for i in info.interfaces}
    reg = [
        ("/org/freedesktop/portal/desktop", "org.freedesktop.portal.Settings"),
        ("/org/a11y/bus", "org.a11y.Bus"),
        ("/org/a11y/bus", "org.a11y.Status"),
        ("/StatusNotifierWatcher", "org.kde.StatusNotifierWatcher"),
        ("/", CTL_NAME),
    ]
    for path, name in reg:
        conn.register_object(path, ifaces[name], call, get_prop, set_prop)
    names = ["org.freedesktop.portal.Desktop", "org.a11y.Bus", "org.kde.StatusNotifierWatcher", CTL_NAME]
    for n in names:
        r = conn.call_sync("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "RequestName",
                           GLib.Variant("(su)", (n, 4)), GLib.VariantType("(u)"), Gio.DBusCallFlags.NONE, 5000, None).unpack()[0]
        if r != 1:
            sys.exit(f"bus.py: could not own {n} ({r})")
    emit("/StatusNotifierWatcher", "org.kde.StatusNotifierWatcher", "StatusNotifierHostRegistered", None)
    with open(ready_file, "w") as f:
        f.write("ready\n")
    GLib.MainLoop().run()


def conn():
    return Gio.bus_get_sync(Gio.BusType.SESSION, None)


def call(dest, path, iface, method, params=None, reply=None, timeout=5000):
    v = conn().call_sync(dest, path, iface, method, params, GLib.VariantType(reply) if reply else None, Gio.DBusCallFlags.NONE, timeout, None)
    return v.unpack() if v is not None else None


def items():
    return call(CTL_NAME, "/", CTL_NAME, "Items", None, "(as)")[0]


def first_item():
    it = items()
    if not it:
        sys.exit("no tray item registered")
    i = it[0].index("/")
    return it[0][:i], it[0][i:]


def item_prop(dest, path, prop):
    try:
        return call(dest, path, "org.freedesktop.DBus.Properties", "Get", GLib.Variant("(ss)", ("org.kde.StatusNotifierItem", prop)), "(v)")[0]
    except GLib.Error as e:
        return f"<{e.message}>"


def layout():
    dest, path = first_item()
    menu = item_prop(dest, path, "Menu")
    try:
        call(dest, menu, "com.canonical.dbusmenu", "AboutToShow", GLib.Variant("(i)", (0,)), "(b)")
    except GLib.Error:
        pass
    _, root = call(dest, menu, "com.canonical.dbusmenu", "GetLayout", GLib.Variant("(iias)", (0, -1, [])), "(u(ia{sv}av))")
    return dest, menu, root


def walk(node, depth=0, out=None):
    out = [] if out is None else out
    nid, props, kids = node
    label = props.get("label")
    if label is not None or props.get("type") == "separator":
        vis = props.get("visible", True)
        en = props.get("enabled", True)
        out.append((nid, depth, "---" if props.get("type") == "separator" else label.replace("_", ""), vis, en))
    for k in kids:
        walk(k, depth + (1 if label is not None else 0), out)
    return out


def atspi_app(pid, wait=10.0):
    gi.require_version("Atspi", "2.0")
    from gi.repository import Atspi
    end = time.time() + wait
    while True:
        d = Atspi.get_desktop(0)
        for i in range(d.get_child_count()):
            a = d.get_child_at_index(i)
            try:
                if a is not None and a.get_process_id() == pid:
                    return Atspi, a
            except GLib.Error:
                pass
        if time.time() > end:
            return Atspi, None
        time.sleep(0.3)


def a11y_dump(pid, limit=600):
    Atspi, app = atspi_app(pid)
    if app is None:
        print(f"no accessible app for pid {pid}")
        return 2
    n = [0]

    def rec(o, depth):
        if n[0] >= limit or o is None:
            return
        try:
            st = o.get_state_set()
            if not st.contains(Atspi.StateType.SHOWING) and depth > 1:
                return
            role = o.get_role_name()
            name = (o.get_name() or "").replace("\n", " ")
            desc = (o.get_description() or "").replace("\n", " ")
            flags = "".join(f for f, s in (("*", Atspi.StateType.FOCUSED), ("x", Atspi.StateType.CHECKED), ("x", Atspi.StateType.PRESSED), ("S", Atspi.StateType.SELECTED)) if st.contains(s))
            val = ""
            try:
                t = o.get_text_iface() if hasattr(o, "get_text_iface") else None
                if t is not None and role in ("entry", "text", "password text"):
                    val = Atspi.Text.get_text(t, 0, -1)
            except Exception:
                pass
            if name or desc or val or flags:
                print(f"{'  ' * depth}[{role}{(' ' + flags) if flags else ''}] {name}" + (f" | {desc}" if desc and desc != name else "") + (f" = {val!r}" if val else ""))
                n[0] += 1
            for i in range(o.get_child_count()):
                rec(o.get_child_at_index(i), depth + 1)
        except GLib.Error:
            return

    rec(app, 0)
    return 0


def a11y_find(pid, pattern, role=None):
    """The first showing element whose name matches `pattern` (a regex,
    whole-name match) and role (if given): 'x y w h' in screen pixels,
    centre first. Exit 1 when none."""
    import re
    Atspi, app = atspi_app(pid, wait=3)
    if app is None:
        return 2
    rx = re.compile(pattern)
    found = []

    def rec(o, depth):
        if o is None or found or depth > 80:
            return
        try:
            st = o.get_state_set()
            if depth > 1 and not st.contains(Atspi.StateType.SHOWING):
                return
            if rx.fullmatch(o.get_name() or "") and (role is None or o.get_role_name() == role):
                e = o.get_extents(Atspi.CoordType.SCREEN)
                if e.width > 0 and e.height > 0:
                    found.append(f"{e.x + e.width // 2} {e.y + e.height // 2} {e.x} {e.y} {e.width} {e.height}")
                    return
            for i in range(o.get_child_count()):
                rec(o.get_child_at_index(i), depth + 1)
        except GLib.Error:
            return

    rec(app, 0)
    if not found:
        return 1
    # Relative to the window's own frame (its extents are where the client
    # area is drawn, as the toolkit reports it), so a click needs no
    # knowledge of the window manager's decorations.
    fx = fy = 0
    for i in range(app.get_child_count()):
        f = app.get_child_at_index(i)
        if f is not None and f.get_role_name() in ("frame", "window"):
            e = f.get_extents(Atspi.CoordType.SCREEN)
            fx, fy = e.x, e.y
            break
    cx, cy, x, y, w, h = (int(v) for v in found[0].split())
    print(f"{cx - fx} {cy - fy} {x - fx} {y - fy} {w} {h}")
    return 0


def a11y_tabto(pid, win, pattern, limit, key="Tab"):
    """Press KEY (xdotool, only while window WIN has the focus) until the
    focused element's name matches PATTERN (whole match). 0 found, 1 not
    found within LIMIT presses, 3 the window lost the focus."""
    import re
    import subprocess
    rx = re.compile(pattern)
    for i in range(limit + 1):
        f = focused_of(pid)
        if f is not None and rx.fullmatch(f[1]):
            print(f"[{f[0]}] {f[1]}")
            return 0
        if i == limit:
            break
        a = subprocess.run(["xdotool", "getactivewindow"], capture_output=True, text=True).stdout.strip()
        if not a:
            a = subprocess.run(["xdotool", "getwindowfocus"], capture_output=True, text=True).stdout.strip()
        if not a or int(a) != int(win):
            print("the window lost the focus", file=sys.stderr)
            return 3
        subprocess.run(["xdotool", "key", key])
        time.sleep(0.12)
    return 1


_APP = {}


def focused_of(pid):
    if pid not in _APP:
        _APP[pid] = atspi_app(pid, wait=3)
    Atspi, app = _APP[pid]
    if app is None:
        return None
    found = []

    def rec(o, depth):
        if o is None or found or depth > 60:
            return
        try:
            st = o.get_state_set()
            if depth > 1 and not st.contains(Atspi.StateType.SHOWING):
                return
            if st.contains(Atspi.StateType.FOCUSED) and depth > 0 and o.get_role_name() not in ("frame", "window"):
                found.append((o.get_role_name(), o.get_name() or ""))
                return
            for i in range(o.get_child_count()):
                rec(o.get_child_at_index(i), depth + 1)
        except GLib.Error:
            return

    rec(app, 0)
    return found[0] if found else None


def a11y_focus(pid):
    Atspi, app = atspi_app(pid, wait=3)
    if app is None:
        return 2
    found = []

    def rec(o, depth):
        if o is None or found or depth > 60:
            return
        try:
            st = o.get_state_set()
            if st.contains(Atspi.StateType.FOCUSED) and depth > 0 and o.get_role_name() not in ("frame", "window"):
                found.append(f"[{o.get_role_name()}] {o.get_name() or ''}")
                return
            for i in range(o.get_child_count()):
                rec(o.get_child_at_index(i), depth + 1)
        except GLib.Error:
            return

    rec(app, 0)
    print(found[0] if found else "")
    return 0


def main(a):
    if not a:
        print(__doc__)
        return 2
    cmd = a[0]
    if cmd == "serve":
        serve(a[1])
    elif cmd == "scheme":
        call(CTL_NAME, "/", CTL_NAME, "SetScheme", GLib.Variant("(u)", (1 if a[1] == "dark" else 2,)))
    elif cmd == "items":
        print("\n".join(items()))
    elif cmd == "tray-props":
        dest, path = first_item()
        for p in ("Id", "Title", "Status", "ToolTip", "Menu"):
            print(f"{p}: {item_prop(dest, path, p)}")
    elif cmd == "menu":
        _, _, root = layout()
        for nid, depth, label, vis, en in walk(root):
            if vis:
                print(f"{'  ' * depth}{label}{'' if en else ' (disabled)'}")
    elif cmd == "menu-click":
        dest, menu, root = layout()
        for nid, depth, label, vis, en in walk(root):
            if label == a[1] and vis and en:
                call(dest, menu, "com.canonical.dbusmenu", "Event", GLib.Variant("(isvu)", (nid, "clicked", GLib.Variant("i", 0), int(time.time()) & 0xffffffff)))
                print(f"clicked {label!r} (id {nid})")
                return 0
        print(f"no enabled menu item {a[1]!r}")
        return 1
    elif cmd == "activate":
        dest, path = first_item()
        call(dest, path, "org.kde.StatusNotifierItem", "Activate", GLib.Variant("(ii)", (int(a[1]), int(a[2]))))
    elif cmd == "a11y-dump":
        return a11y_dump(int(a[1]), int(a[2]) if len(a) > 2 else 600)
    elif cmd == "a11y-focus":
        return a11y_focus(int(a[1]))
    elif cmd == "a11y-tabto":
        return a11y_tabto(int(a[1]), a[2], a[3], int(a[4]), a[5] if len(a) > 5 else "Tab")
    elif cmd == "a11y-find":
        return a11y_find(int(a[1]), a[2], a[3] if len(a) > 3 else None)
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except GLib.Error as e:
        print(f"bus.py: {e.message}", file=sys.stderr)
        sys.exit(1)
