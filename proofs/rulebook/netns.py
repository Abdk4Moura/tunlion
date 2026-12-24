"""The real mesh in network namespaces with kernel L3 (needs root).

Each device is a daemon in its own namespace on one bridge; the signaling
server runs on the bridge's host address. Two service modes, the two ways the
product runs a kernel TUN:

  root    the daemon runs as root
  user    the daemon runs as an unprivileged user holding only CAP_NET_ADMIN as
          an ambient capability: what the system unit's `User=` plus
          `AmbientCapabilities=CAP_NET_ADMIN` gives it

`l3` is observed over the kernel: an HTTP request from a's namespace to b's
overlay address. `dns` is observed by name through the daemon's proxy (the
namespaces have no systemd-resolved; the resolver registration is proved by
the dns-resolver workflow).
"""
from __future__ import annotations

import os
import shutil
import socket
import subprocess
import threading

from . import model as m
from .real import LocalMesh

BRIDGE = "tlbr"
HOST = "10.88.0.1"
USER_UID = int(os.environ.get("RULEBOOK_UID", "1000"))


# One AAAA query to the daemon's name responder, from inside a namespace; prints the answers.
ASK = r"""
import socket, struct, sys
name, server = sys.argv[1], sys.argv[2]
port = int(sys.argv[3]) if len(sys.argv) > 3 else 53
q = struct.pack('>HHHHHH', 0x4242, 0x0100, 1, 0, 0, 0) + b''.join(bytes([len(p)]) + p.encode() for p in name.strip('.').split('.')) + b'\0' + struct.pack('>HH', 28, 1)
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.settimeout(3); s.sendto(q, (server, port)); r = s.recv(1500)
i = 12
while r[i]: i += r[i] + 1
i += 5
for _ in range(struct.unpack('>H', r[6:8])[0]):
    while r[i] and not r[i] & 0xC0: i += r[i] + 1
    i += 2 if r[i] & 0xC0 else 1
    t, _c, _ttl, n = struct.unpack('>HHIH', r[i:i + 10]); i += 10
    if t == 28: print(socket.inet_ntop(socket.AF_INET6, r[i:i + 16]))
    i += n
"""
RESPONDER = "fdf1:1af7:c30d::53"


def nxdomain_upstream(stop):
    """The host's upstream DNS as the daemons' namespaces see it: every name is
    absent (NXDOMAIN). Without an upstream that answers, the daemon's check
    'does this name resolve elsewhere' never settles and no name is served."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((HOST, 53))
    s.settimeout(0.5)
    while not stop.is_set():
        try:
            q, peer = s.recvfrom(1500)
        except socket.timeout:
            continue
        except OSError:
            break
        if len(q) >= 12:
            s.sendto(q[:2] + b"\x81\x83" + q[4:6] + b"\0\0\0\0\0\0" + q[12:], peer)
    s.close()


def sh(*cmd, check=True):
    return subprocess.run(cmd, check=check, capture_output=True, text=True)


class NetnsMesh(LocalMesh):
    mode = "kernel"
    host = HOST
    partitioned = None

    def __init__(self, tunlion, backend_python=None, backend_dir=None, service="root"):
        super().__init__(tunlion, backend_python, backend_dir)
        assert service in ("root", "user"), service
        self.service = service
        self.ns = {}

    # ------------------------------------------------------------ namespaces
    def start(self, labels, previous=()):
        sh("ip", "link", "add", BRIDGE, "type", "bridge")
        sh("ip", "addr", "add", f"{HOST}/24", "dev", BRIDGE)
        sh("ip", "link", "set", BRIDGE, "up")
        self.stop_dns = threading.Event()
        threading.Thread(target=nxdomain_upstream, args=(self.stop_dns,), daemon=True).start()
        try:
            super().start(labels, previous)
            for i, l in enumerate(sorted(labels)):
                ns = f"tlm{i}"
                self.ns[l] = ns
                sh("ip", "netns", "add", ns)
                os.makedirs(f"/etc/netns/{ns}", exist_ok=True)
                with open(f"/etc/netns/{ns}/resolv.conf", "w") as f:
                    f.write(f"nameserver {HOST}\n")
                sh("ip", "link", "add", f"tlh{i}", "type", "veth", "peer", "name", f"tlg{i}")
                sh("ip", "link", "set", f"tlg{i}", "netns", ns)
                sh("ip", "link", "set", f"tlh{i}", "master", BRIDGE)
                sh("ip", "link", "set", f"tlh{i}", "up")
                sh("ip", "netns", "exec", ns, "ip", "addr", "add", f"10.88.0.{10 + i}/24", "dev", f"tlg{i}")
                sh("ip", "netns", "exec", ns, "ip", "link", "set", f"tlg{i}", "up")
                sh("ip", "netns", "exec", ns, "ip", "link", "set", "lo", "up")
            if self.service == "user":
                sh("chown", "-R", f"{USER_UID}:{USER_UID}", self.root)
        except Exception:
            self.stop()
            raise

    def diagnose(self):
        """What each device sees, written under $RULEBOOK_DIAG (a CI artifact)."""
        out = os.environ.get("RULEBOOK_DIAG")
        if not out or not self.root:
            return
        import time
        base = os.path.join(out, f"{self.service}-{int(time.time())}-{os.getpid()}")
        os.makedirs(base, exist_ok=True)
        for l, d in self.devs.items():
            cmds = [["ip", "-6", "addr"], ["ip", "-6", "route"], ["ip", "-4", "route"], ["ss", "-ltnp"]]
            with open(os.path.join(base, l + ".txt"), "w") as f:
                f.write("notes:\n" + "\n".join(d.notes) + "\n\n")
                for c in cmds:
                    f.write("$ " + " ".join(c) + "\n" + subprocess.run(["ip", "netns", "exec", self.ns[l], *c], capture_output=True, text=True).stdout + "\n")
                for a in (["status", "--json"], ["devices", "--json"], ["addr", "--json"]):
                    rc, o = self.run(d, a, timeout=30)
                    f.write("$ tunlion " + " ".join(a) + f" (rc {rc})\n{o}\n")
                for peer in self.devs.values():
                    if peer is d or not peer.addr_known():
                        continue
                    r = subprocess.run(self.prefix(d) + ["curl", "-sv", "-g", "-m", "5", f"http://[{peer.addr}]:{peer.port}/"], capture_output=True, text=True)
                    f.write(f"$ curl {peer.label} (rc {r.returncode})\n{r.stdout}{r.stderr}\n")
                for peer in self.devs.values():
                    if not peer.addr_known():
                        continue
                    label = (self.j(d, ["status"]).get("names") or {}).get("label")
                    for n in (m.host_name(peer.label), f"{m.host_name(peer.label)}.{label}"):
                        r = subprocess.run(self.prefix(d) + ["python3", "-c", ASK, n, RESPONDER], capture_output=True, text=True)
                        f.write(f"$ ask responder for {n} (want {peer.addr}) rc {r.returncode}: {r.stdout.strip()} {r.stderr.strip()[-200:]}\n")
                for peer in self.devs.values():
                    if peer is not d and d.phrase is not None:
                        rc, o = self.run(d, ["exec", m.host_name(peer.label), "--", "hostname"], timeout=45)
                        f.write(f"$ exec {m.host_name(peer.label)} -- hostname (rc {rc})\n{o}\n")
                for root, _, files in os.walk(d.dir):
                    for n in files:
                        if n.endswith(".log"):
                            text = open(os.path.join(root, n), errors="replace").read()
                            f.write(f"--- {n}\n" + text[-6000:] + "\n--- names lines\n"
                                    + "\n".join(x for x in text.splitlines() if "names:" in x)[-4000:] + "\n")
                            # The verdicts the oracle reads ("ignored", "another owner's
                            # device") are logged early in a step: the tail above misses
                            # them. Keep the whole log (capped), and those lines alone.
                            with open(os.path.join(base, f"{l}-{n}"), "w") as full:
                                full.write(text[-3_000_000:])
                            f.write("--- verdict lines\n" + "\n".join(
                                x for x in text.splitlines()
                                if "l3-announce from" in x or "a device of another owner" in x)[-6000:] + "\n")

    def stop(self):
        self.diagnose()
        super().stop()
        if getattr(self, "stop_dns", None):
            self.stop_dns.set()
        for ns in self.ns.values():
            sh("ip", "netns", "del", ns, check=False)
            shutil.rmtree(f"/etc/netns/{ns}", ignore_errors=True)
        for i in range(len(self.ns)):
            sh("ip", "link", "del", f"tlh{i}", check=False)
        sh("ip", "link", "del", BRIDGE, check=False)
        self.ns = {}

    # -------------------------------------------------------------- the device
    def prefix(self, d):
        # The namespace shares /run with the host: hide the host's system bus, or
        # a daemon here would reach the host's systemd-resolved (whose link
        # numbers are the host's) and change the host's links.
        p = ["ip", "netns", "exec", self.ns[d.label], "unshare", "--mount", "sh", "-c",
             'mount -t tmpfs tmpfs /run/dbus && exec "$@"', "sh"]
        if self.service == "user":
            p += ["setpriv", f"--reuid={USER_UID}", f"--regid={USER_UID}", "--clear-groups",
                  "--inh-caps=+net_admin", "--ambient-caps=+net_admin"]
        return p

    def up_flags(self, d):
        if os.environ.get("RULEBOOK_L3") == "userspace":
            return ["--userspace"]
        # Kernel L3 is the config, not a flag; (re)asserted because `reset` empties the dir.
        rc, out = self.run(d, ["set", "l3-mode", "kernel"], timeout=30)
        d.notes.append(f"set l3-mode kernel rc={rc}: {out.strip()[-300:]}")
        return []

    # --------------------------------------------------------------- the network
    def _ns_sh(self, label, *cmd, check=True):
        return sh("ip", "netns", "exec", self.ns[label], *cmd, check=check)

    def _cut(self, d, op):
        """Insert (-I) or delete (-D) the rules that cut `d` off from the other
        devices; the signaling server (the host address) stays reachable."""
        for chain, flag in (("OUTPUT", "-d"), ("INPUT", "-s")):
            self._ns_sh(d, "iptables", op, chain, flag, "10.88.0.0/24", "-j", "DROP")
            self._ns_sh(d, "iptables", op, chain, flag, HOST, "-j", "ACCEPT")

    def do_partition(self, st, d):
        self._cut(d, "-I")
        self.partitioned = d

    def do_heal(self, st):
        self._watch_heal(st)
        self._cut(self.partitioned, "-D")
        self.partitioned = None

    # ----------------------------------------------------------------- observe
    def _l3(self, a, b, names):
        if os.environ.get("RULEBOOK_L3") == "userspace":
            return self._by_name_over_proxy(a, b, names)
        """a reaches b over the kernel: the probe's body from b's overlay address."""
        addr = self._addr(b)
        if not addr:
            return False
        r = subprocess.run(self.prefix(self.devs[a]) + ["curl", "-s", "-g", "-m", "8", f"http://[{addr}]:{self.devs[b].port}/"],
                           capture_output=True, text=True)
        return r.stdout.strip() == b


    def _dns(self, a, b, names):
        """a resolves b's signed name through the daemon's responder. None
        when this lane cannot observe it: on the userspace netstack the
        responder has no route from the namespace (names_svc: nothing to
        register with the OS), and the proxy's only answer is a connection
        through a live link, which is `l3` again, not name resolution. A
        name the responder serves from memory with no link (two devices that
        met, now cut apart by a partition or by two builds) is not
        observable there, so the lane omits `dns` rather than report reach
        under its name."""
        if os.environ.get("RULEBOOK_L3") == "userspace":
            return None
        target = names.get(a, {}).get(b)
        st = self.j(self.devs[a], ["status"])
        label = (st.get("names") or {}).get("label")
        addr = self._addr(b)
        if not target or not label or not addr:
            return False
        if "." not in target:
            target = f"{target}.{label}"
        r = subprocess.run(self.prefix(self.devs[a]) + ["python3", "-c", ASK, target, RESPONDER], capture_output=True, text=True)
        return addr in r.stdout.split()


def build(kind, tunlion, py, backend_dir, service="root"):
    if kind == "netns":
        return NetnsMesh(tunlion, py, backend_dir, service)
    return LocalMesh(tunlion, py, backend_dir)
