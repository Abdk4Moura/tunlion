"""The review server: the page, the captures and the feedback API.

Authors: a request with `Authorization: Bearer <token>` is that token's name, from
data/auth.json ({"<token>": {"name": "owner", "owner": true}}). Without a token the author is
the body's "author" (or X-Author), is never the owner, and cannot use a token holder's name.
"""
import gzip
import json
import mimetypes
import os
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

from .store import Problem, read_json

WEB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "web")
NAME = re.compile(r"^[A-Za-z0-9._ :-]{1,60}$")


def author_of(tokens, header, claimed):
    if header:
        holder = tokens.get(header.removeprefix("Bearer ").strip())
        if not holder:
            raise Problem("unknown token", 401)
        return {"name": holder["name"], "owner": bool(holder.get("owner")), "token": True}
    name = str(claimed or "").strip()
    if not NAME.match(name):
        raise Problem("say who you are: an author name or a token", 401)
    reserved = {"owner"} | {t["name"].lower() for t in tokens.values()}
    if name.lower() in reserved:
        raise Problem(f"{name!r} needs its token", 401)
    return {"name": name, "owner": False}


def within(base, relative):
    base = os.path.realpath(base)
    full = os.path.realpath(os.path.join(base, relative))
    return full if full.startswith(base + os.sep) and os.path.isfile(full) else None


def make_handler(store, hosts):
    class Handler(BaseHTTPRequestHandler):
        timeout = 30  # a sender that stops mid-request does not keep its thread
        def log_message(self, fmt, *args):
            if self.command != "GET":
                sys.stderr.write("%s %s\n" % (self.address_string(), fmt % args))

        def send(self, body, kind, code=200, cache="no-cache"):
            encoded = None
            if (len(body) > 2048 and "gzip" in (self.headers.get("Accept-Encoding") or "")
                    and kind.split(";")[0] in ("application/json", "text/css", "text/javascript", "text/html", "image/svg+xml")):
                body, encoded = gzip.compress(body, 5), "gzip"
            self.send_response(code)
            if encoded:
                self.send_header("Content-Encoding", encoded)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", cache)
            self.send_header("X-Content-Type-Options", "nosniff")
            # Captures are other programs' output: an SVG opened directly runs nothing.
            self.send_header("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; "
                             "style-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
            self.end_headers()
            self.wfile.write(body)

        def json(self, value, code=200):
            self.send(json.dumps(value).encode(), "application/json", code)

        def file(self, path, cache="no-cache"):
            if not path:
                return self.json({"error": "not found"}, 404)
            kind = "image/webp" if path.endswith(".webp") else mimetypes.guess_type(path)[0]
            if path.endswith(".md"):
                kind = "text/markdown; charset=utf-8"
            with open(path, "rb") as f:
                self.send(f.read(), kind or "application/octet-stream", cache=cache)

        def guard(self, run):
            try:
                # A name this server was not given is another site pointing at it (DNS rebinding).
                if (self.headers.get("Host") or "") not in hosts:
                    raise Problem("unknown host", 421)
                run()
            except Problem as e:
                self.json({"error": str(e)}, e.code)
            except Exception as e:  # report it; do not drop the connection silently
                sys.stderr.write(f"error on {self.command} {self.path}: {e!r}\n")
                self.json({"error": "server error"}, 500)

        def do_GET(self):
            self.guard(self.get)

        def get(self):
            url = urlparse(self.path)
            path = unquote(url.path)
            q = {k: v[0] for k, v in parse_qs(url.query).items()}
            parts = path.strip("/").split("/")
            if parts == ["api", "builds"]:
                return self.json([{k: v[k] for k in ("id", "sha", "branch", "time", "counts", "absent")}
                                  for v in (store.view(b["id"]) for b in store.builds())])
            if parts[:2] == ["api", "builds"] and len(parts) == 3:
                return self.json(store.view(parts[2], q.get("base")))
            if parts[:2] == ["api", "builds"] and parts[3:] == ["check"]:
                return self.json(store.check(parts[2], q.get("allow_missing") == "1",
                                             [c for c in q.get("clients", "").split(",") if c]))
            if parts in (["api", "comments"], ["api", "new"]):
                try:
                    since = int(q.get("since", 0))
                except ValueError:
                    raise Problem("since must be a number")
                return self.json(store.comments(q.get("build"), q.get("owner"), since))
            if parts == ["api", "export"]:
                with store.lock():
                    text = store.markdown(q.get("owner"))
                return self.send(text.encode(), "text/markdown; charset=utf-8")
            # The build and client segments choose the base folder, so their shape is checked too.
            if (parts[0] == "b" and len(parts) > 3 and re.fullmatch(r"[0-9a-f]{7,12}", parts[1])
                    and re.fullmatch(r"[a-z][a-z0-9-]*", parts[2])):
                # ?h=<hash> names the pixels, so such an image never goes stale.
                return self.file(within(os.path.join(store.builds_dir, parts[1], "files", parts[2]),
                                        "/".join(parts[3:])),
                                 cache="public, max-age=604800, immutable" if "h" in q else "no-cache")
            if parts[0] in ("diff", "crops") and len(parts) == 2 and parts[1].endswith((".png", ".svg")):
                return self.file(within(store.path(parts[0]), parts[1]))
            if path == "/COMMENTS.md":
                return self.file(within(store.root, "COMMENTS.md"))
            if path == "/brand.svg":  # the deployment's own mark, if it put one in the data folder
                return self.file(within(store.root, "brand.svg") or within(WEB, "brand.svg"))
            return self.file(within(WEB, path.lstrip("/") or "index.html"))

        def do_POST(self):
            self.guard(self.write)

        do_PATCH = do_DELETE = do_POST

        def write(self):
            # A browser form on another site cannot send JSON without a preflight we never answer.
            if not (self.headers.get("Content-Type") or "").startswith("application/json"):
                raise Problem("send application/json", 415)
            length = self.headers.get("Content-Length") or "0"
            if not length.isdigit():
                raise Problem("bad Content-Length")
            length = int(length)
            if length > 100_000:
                raise Problem("too large", 413)
            try:
                data = json.loads(self.rfile.read(length) or b"{}")
                assert isinstance(data, dict)
            except (ValueError, AssertionError):
                raise Problem("body must be a JSON object")
            tokens = read_json(store.path("auth.json"), {})
            author = author_of(tokens, self.headers.get("Authorization"),
                               data.get("author") or self.headers.get("X-Author"))
            parts = urlparse(self.path).path.strip("/").split("/")
            method = self.command
            if parts[:2] == ["api", "builds"] and parts[3:] == ["approvals"] and method in ("POST", "DELETE"):
                if method == "POST" and not data.get("theme"):
                    raise Problem("say which theme you looked at: an approval covers no other")
                return self.json(store.approve(parts[2], str(data.get("screen")), author, data.get("theme"),
                                               revoke=method == "DELETE"))
            if parts == ["api", "whoami"] and method == "POST":
                return self.json(author)
            if parts[:2] != ["api", "comments"]:
                raise Problem("not found", 404)
            if len(parts) == 2 and method == "POST":
                return self.json(store.add_comment(data, author), 201)
            if len(parts) == 3 and method == "PATCH" and "resolved" in data:
                return self.json(store.change_comment(parts[2], author, "resolve", data))
            if len(parts) == 3 and method in ("PATCH", "DELETE"):
                return self.json(store.change_comment(parts[2], author, "edit" if method == "PATCH" else "delete", data))
            if len(parts) == 4 and parts[3] == "replies" and method == "POST":
                return self.json(store.change_comment(parts[2], author, "reply", data), 201)
            if len(parts) == 5 and parts[3] == "replies" and method in ("PATCH", "DELETE"):
                return self.json(store.change_comment(parts[2], author, "edit" if method == "PATCH" else "delete",
                                                      data, reply=parts[4]))
            raise Problem("not found", 404)

    return Handler


def make_server(store, host, port, names=()):
    if host in ("", "0.0.0.0", "::"):
        raise SystemExit("give a specific address; refusing a wildcard")
    hosts = set()
    server = ThreadingHTTPServer((host, port), make_handler(store, hosts))
    port = server.server_address[1]
    hosts.update(f"{h}:{port}" for h in (host, *names))
    return server
