"""python3 -m reviewcore <validate|ingest|serve|check|export> ..."""
import argparse
import json
import sys

from .server import make_server
from .store import Problem, Store
from .validate import bundle_errors


def main(argv=None):
    p = argparse.ArgumentParser(prog="reviewcore")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("validate", help="check a bundle").add_argument("bundle")
    for name, text in (("ingest", "add bundles to the store"), ("serve", "run the server"),
                       ("check", "the release gate: exit 0 pass, 1 fail, 2 cannot tell"),
                       ("export", "comments as markdown")):
        s = sub.add_parser(name, help=text)
        s.add_argument("--data", required=True)
        if name == "ingest":
            s.add_argument("bundle", nargs="+")
        if name == "serve":
            s.add_argument("--host", required=True)
            s.add_argument("--port", type=int, required=True)
            s.add_argument("--name", action="append", default=[], help="another Host name to answer to")
        if name == "check":
            s.add_argument("build", help="sha or a prefix of it")
            s.add_argument("--allow-missing", action="store_true")
            s.add_argument("--clients", default="")
        if name == "export":
            s.add_argument("--owner")
    a = p.parse_args(argv)
    try:
        if a.cmd == "validate":
            errors = bundle_errors(a.bundle)
            print("\n".join(errors) if errors else "ok")
            return 1 if errors else 0
        store = Store(a.data)
        if a.cmd == "ingest":
            for bundle in a.bundle:
                build = store.ingest(bundle)
                print(f"ingested {bundle} into build {build['id']}: "
                      + json.dumps(store.view(build["id"])["counts"]))
            return 0
        if a.cmd == "serve":
            server = make_server(store, a.host, a.port, a.name)
            print(f"serving http://{a.host}:{server.server_address[1]}/", flush=True)
            server.serve_forever()
        if a.cmd == "check":
            result = store.check(a.build, a.allow_missing, [c for c in a.clients.split(",") if c])
            print(json.dumps(result, indent=1))
            return 0 if result["ok"] else 1
        if a.cmd == "export":
            print(store.markdown(a.owner), end="")
    except (Problem, OSError, ValueError, RuntimeError) as e:
        print(e, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
