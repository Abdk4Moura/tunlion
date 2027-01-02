#!/usr/bin/env python3
"""Tunlion backend: one Flask app that does three things and nothing else.

  1. Serves the built React app (frontend/dist) as a single-page app.
  2. Exposes a tiny REST surface under /api (config + default room name).
  3. Relays WebRTC signaling over Socket.IO (see signaling.py).

Files themselves never touch this server: they go peer-to-peer over a WebRTC
data channel. The server only helps two browsers find each other.
"""
import os

# Eventlet's cooperative concurrency must be installed BEFORE anything imports
# threading/socket, so this runs first — but ONLY for a direct `python app.py`
# run that opts in via FIL_SELF_MONKEYPATCH=1 (the gate fixture). Prod runs
# under `gunicorn -k eventlet`, which already monkey-patches in the worker, and
# sets FIL_ASYNC_MODE=eventlet but NOT this flag — so prod's import path is
# untouched. Rationale: the threading + Werkzeug dev server services socket.io
# heartbeats poorly under load (a browser whose pings lag disconnects →
# reconnects → stale-answer glare, the gate-6/12 flake); eventlet matches prod
# and handles the concurrency reliably.
if os.environ.get("FIL_SELF_MONKEYPATCH") == "1":
    import eventlet  # noqa: E402
    eventlet.monkey_patch()

import json  # noqa: E402
import hashlib  # noqa: E402
import ipaddress  # noqa: E402
import secrets  # noqa: E402

from flask import Flask, jsonify, request, send_from_directory
from flask_cors import CORS
from flask_socketio import SocketIO
from werkzeug.middleware.proxy_fix import ProxyFix

import config
import ratelimit
import signaling

# No silent default secret outside development (see config.ensure_secret).
# Under gunicorn this raises during import, so the worker never boots.
config.ensure_secret(dev_entrypoint=(__name__ == "__main__"))

# The React build lands here (see frontend/vite.config.js -> build.outDir).
# In the split deploy (Cloudflare Pages serves the SPA) this may be absent — the
# API still works; only the SPA-fallback routes return 503.
DIST_DIR = os.path.join(os.path.dirname(__file__), "..", "frontend", "dist")

# CORS origins: "*" or a comma-separated allowlist (the Pages origin in prod).
_origins = "*" if config.CORS_ALLOWED_ORIGINS == "*" else [
    o.strip() for o in config.CORS_ALLOWED_ORIGINS.split(",") if o.strip()
]

app = Flask(__name__, static_folder=None)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
# The SPA on Pages fetches /api/* cross-origin, so allow it there.
CORS(app, resources={r"/api/*": {"origins": _origins}})

# Dev defaults to the dependency-light threading server; prod sets
# FIL_ASYNC_MODE=eventlet and runs under gunicorn's eventlet worker.
ASYNC_MODE = os.environ.get("FIL_ASYNC_MODE", "threading")
# FIL_REDIS_URL turns on horizontal scaling: a shared message queue (so emits
# reach peers on any replica) + a shared room registry. Unset = single instance.
# ping_timeout/interval govern how long a transiently-unresponsive client is
# tolerated before engine.io declares it gone. The engine.io defaults (25s
# interval / 20s timeout) let a SIGKILL'd polling/half-open client haunt
# channels as a ghost peer for up to ~45s; 5s/10s caps that window at ~15s
# while still tolerating multi-second stalls on slow links. The liveness lease
# in signaling.py keeps ghosts out of rosters in the meantime. A CPU-STARVED
# headless browser in CI can't service pings in time, gets disconnected,
# reconnects with a fresh sid, and triggers a stale-answer negotiation glare —
# the gate-6/12 flake — so the test fixture overrides FIL_PING_TIMEOUT
# generously to keep a briefly-starved tab connected.
# engine.io caps how many packets one HTTP long-poll payload may carry
# (default 16). A high-RTT browser on the polling transport batches its queued
# signaling messages into a single POST; during a candidate burst (parallel
# srflx gather + multiple ICE candidates + the offer) that easily exceeds 16,
# and engine.io rejects the WHOLE payload with "Too many packets in payload" —
# silently dropping a batch of offers/candidates so establishment stalls or
# never completes. Raise the cap; signaling payloads are tiny so this is cheap.
from engineio.payload import Payload as _EioPayload
_EioPayload.max_decode_packets = int(os.environ.get("FIL_MAX_DECODE_PACKETS", "250"))

socketio = SocketIO(
    app,
    async_mode=ASYNC_MODE,
    cors_allowed_origins=_origins,
    message_queue=config.REDIS_URL or None,
    ping_timeout=int(os.environ.get("FIL_PING_TIMEOUT", "10")),
    ping_interval=int(os.environ.get("FIL_PING_INTERVAL", "5")),
)
# Outermost, so it sees every socket.io long-poll GET before engine.io holds it
# (signaling.PollWatch: a dead polling client is closed in seconds, not after
# the ping timeout).
POLL_WATCH = signaling.PollWatch(app.wsgi_app)
app.wsgi_app = POLL_WATCH
REGISTRY = signaling.make_registry(config.REDIS_URL)
signaling.register(socketio, REGISTRY, poll_watch=POLL_WATCH)

# Pagehide beacons are bearer-token authenticated by (token, gen). They are
# never keyed by uid. Keep a per-IP budget and honor the configured origin
# allowlist when it is not the wildcard dev default.
_CLOSE_LIMIT = int(os.environ.get("FIL_CLOSE_LIMIT", "120"))
_close_limiter = ratelimit.make_limiter("session-close", _CLOSE_LIMIT, 60.0,
                                        getattr(REGISTRY, "r", None))
_ALLOWED_ORIGINS = "*" if config.CORS_ALLOWED_ORIGINS == "*" else [
    o.strip() for o in config.CORS_ALLOWED_ORIGINS.split(",") if o.strip()
]


# ---------------------------------------------------------------- REST API ---
@app.get("/api/config")
def api_config():
    """Everything the frontend needs to bootstrap (signaling kind, ICE, ...)."""
    return jsonify(config.public_config())


@app.get("/api/whoami")
def api_whoami():
    """Echo the caller's public IP (CF-Connecting-IP behind Cloudflare).

    Used by the direct CLI<->CLI transport (FILAMENT_DIRECT) to learn its own
    public address — a one-line STUN-free substitute for advertising a public
    candidate. No room, no auth: it reveals only the IP the caller already has.
    """
    return jsonify({"ip": _client_ip()})


# Human-friendly code alphabet: no 0/O/1/I/L to avoid mistyping.
_CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"


def _client_ip():
    # CF-Connecting-IP only from a configured trusted proxy: a forged header
    # would otherwise pick another network's auto room (and its peers).
    return ratelimit.client_ip(request)


def _network_key(ip_str):
    """Group peers onto the same LAN.

    IPv4 devices behind a home/office router share one public IPv4, so the full
    address groups them. IPv6 devices each get a unique address but share a /64
    prefix on the same link, so we group on that prefix instead — otherwise
    every IPv6 device would land in its own room and never see each other.
    """
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return ("raw", ip_str)
    if ip.version == 6:
        return ("ipv6", str(ipaddress.ip_network(f"{ip}/64", strict=False).network_address))
    return ("ipv4", str(ip))


@app.get("/api/room")
def api_room():
    """A stable default room derived from the caller's network — 'people near you'.

    Devices on the same WiFi resolve to the same room automatically (no link to
    share). WebRTC/ICE then connects them host-to-host straight over the LAN.
    """
    network, key = _network_key(_client_ip())
    room = hashlib.sha256(f"{config.SECRET}:{key}".encode()).hexdigest()[:12]
    return jsonify({"room": room, "network": network, "scope": "auto"})


@app.get("/api/room/code")
def api_room_code():
    """Mint a short human code for pairing ACROSS networks (over the internet).

    For when the IP-grouping can't help — different WiFi, mobile data, CGNAT.
    The code maps to a deterministic room id both sides join.
    """
    code = "".join(secrets.choice(_CODE_ALPHABET) for _ in range(6))
    return jsonify({"code": code, "room": f"code-{code}", "scope": "code"})


@app.get("/api/health")
def api_health():
    """Process liveness only. Test harnesses poll this to learn the server is
    up; it deliberately does not consult Redis (see /health for that)."""
    return jsonify({"ok": True})


# A dedicated client for the readiness probe, with short timeouts, so a
# blackholed Redis makes /health answer 503 within about a second instead of
# hanging the monitor. It shares only the URL with the registry's client.
_HEALTH_REDIS = None
if config.REDIS_URL:
    import redis as _redis
    _HEALTH_REDIS = _redis.Redis.from_url(
        config.REDIS_URL, socket_connect_timeout=1.0, socket_timeout=1.0)


@app.get("/health")
def health():
    """Readiness for external monitors. An explicit route, so it never falls
    through to the SPA fallback (which answers 503 when the frontend build is
    absent, as it is in the split deploy). 200 while signalling can serve;
    503 only when the configured Redis, a real dependency of the registry and
    the Socket.IO message queue, does not answer a PING. No error detail is
    returned, so the probe cannot leak connection strings."""
    if _HEALTH_REDIS is None:
        return jsonify({"ok": True, "redis": "not-configured"})
    try:
        _HEALTH_REDIS.ping()
    except Exception:  # any failure to PING means the dependency is down
        return jsonify({"ok": False, "redis": "down"}), 503
    return jsonify({"ok": True, "redis": "up"})


# ----------------------------------------------------------- Telemetry -------
@app.post("/api/telemetry")
def telemetry():
    """C24: browser clients beacon lifecycle events here (sendBeacon survives
    page-hide). One TEL line per event into the container logs. Size-capped;
    no file names or contents are ever sent."""
    from signaling import _tel

    raw = request.get_data(cache=False, as_text=True)[:8192]
    try:
        events = json.loads(raw)
        if not isinstance(events, list):
            events = [events]
        for e in events[:50]:
            if isinstance(e, dict) and isinstance(e.get("ev"), str):
                _tel("web:" + e.pop("ev")[:40], **{k: v for k, v in list(e.items())[:12]})
    except (ValueError, TypeError):
        pass
    return {"ok": True}


# ------------------------------------------------------- Session close -------
def _origin_allowed(origin):
    return signaling.origin_allowed(origin, _ALLOWED_ORIGINS)


@app.post("/api/session/close")
def session_close():
    """Synchronous pagehide beacon for a token+generation session. A late,
    forged or cross-origin beacon cannot drop a live link; it always returns
    the same 204 so it cannot be used as a token oracle."""
    origin = request.headers.get("Origin")
    if not _origin_allowed(origin):
        return "", 204
    ip_key = "ip:" + ratelimit.ip_bucket(ratelimit.client_ip(request))
    if not _close_limiter.allow([ip_key]):
        return "", 204
    raw = request.get_data(cache=False, as_text=True)[:2048]
    try:
        body = json.loads(raw or "{}")
    except (ValueError, TypeError):
        body = {}
    if not isinstance(body, dict):
        body = {}
    gen, token = body.get("gen"), body.get("token")
    if isinstance(gen, str) and isinstance(token, str) and gen and token:
        signaling.close_session(socketio, REGISTRY, token[:512], gen[:128])
    return "", 204


# --------------------------------------------------------- Static / SPA -------
@app.get("/")
@app.get("/rooms/<path:_room_id>")
def index(_room_id=None):
    return _send_index()


@app.get("/<path:path>")
def static_proxy(path):
    """Serve real build assets; fall back to index.html for client-side routes."""
    full = os.path.join(DIST_DIR, path)
    if os.path.isfile(full):
        return send_from_directory(DIST_DIR, path)
    return _send_index()


def _send_index():
    index_path = os.path.join(DIST_DIR, "index.html")
    if not os.path.isfile(index_path):
        return (
            "Frontend not built yet. Run `npm install && npm run build` in "
            "../frontend (or `npm run dev` for the live dev server).",
            503,
        )
    return send_from_directory(DIST_DIR, "index.html")


if __name__ == "__main__":
    # debug=True enables the Werkzeug auto-reloader, which forks + watches
    # files and can RESTART the server mid-run — dropping every socket, which
    # makes clients reconnect and triggers the stale-answer negotiation glare
    # (the gate-6/12 browser flake). Default OFF; set FIL_DEBUG=1 for local
    # dev. (Prod runs via gunicorn, unaffected by this block.)
    _debug = os.environ.get("FIL_DEBUG", "0") == "1"
    _server_log = {}
    if ASYNC_MODE == "eventlet":
        import sys

        # eventlet's server says "wsgi starting up on ..." once it accepts,
        # the line a gate waits on before it pairs (werkzeug says "Running
        # on"). Its log is off by default, which drops that line too; this
        # keeps it and the server's errors, not one access line per request.
        _ACCESS = "\0access"

        class _ServerLog:
            def info(self, msg, *args, **kwargs):
                if msg != _ACCESS:
                    sys.stderr.write((msg % args if args else msg) + "\n")
                    sys.stderr.flush()

            error = info

            def debug(self, msg, *args, **kwargs):
                pass

        _server_log = {"log_output": True, "log": _ServerLog(), "log_format": _ACCESS}
    socketio.run(app, host="0.0.0.0", port=config.PORT, debug=_debug,
                 use_reloader=False, allow_unsafe_werkzeug=True, **_server_log)
