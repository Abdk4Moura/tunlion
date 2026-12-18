"""After `remove b` returns on the owner, an exec from b to the owner is refused at once.

  python3 -m proofs.rulebook.gate_remove_refuses --tunlion BIN --backend-py PY --backend-dir backend

The owner's CLI tells its daemon (access-sync) and the daemon answers after its
store facts are rebuilt, so the next admission cannot decide on the store as it
was. No settle wait sits between the remove and the exec: the exec is the probe.
"""
import argparse
import sys

from . import model as m
from .netns import build


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--tunlion", required=True)
    p.add_argument("--backend-py", required=True)
    p.add_argument("--backend-dir", required=True)
    p.add_argument("--mesh", choices=["local", "netns"], default="local")
    p.add_argument("--service", choices=["root", "user"], default="user")
    a = p.parse_args()
    labels = ["a", "b", "c"]
    be = build(a.mesh, a.tunlion, a.backend_py, a.backend_dir, a.service)
    be.start(labels, ())
    code = 1
    try:
        s = m.initial(labels)
        for name, args in [("setup", {"d": "a"}), ("code_join", {"d": "b"})]:
            be.apply(name, args, s)
            s = m.apply(s, name, args)
        be.apply("remove", {"d": "b"}, s)
        post = be._probe_exec("b", "a")
        if post == "ok":
            print(f"FAIL: an exec from the removed device was admitted right after remove returned ({post})")
        else:
            print(f"PASS: an exec from the removed device is refused right after remove returned ({post})")
            code = 0
    finally:
        be.stop() if hasattr(be, "stop") else None
    sys.exit(code)


if __name__ == "__main__":
    main()
