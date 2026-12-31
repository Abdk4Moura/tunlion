"""sync.sh over stand-ins for ssh, rsync and systemd-run: how it pulls and how it ingests."""
import os
import subprocess
import tempfile
import unittest

SYNC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sync.sh")
ID = "20260101-0000-0123456789ab"


class Sync(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name
        self.bin = os.path.join(self.root, "stand-ins")
        os.makedirs(self.bin)
        self.stand_in("ssh", f"echo {ID}")
        self.stand_in("rsync", 'echo "$@" >"$LOG.rsync"; mkdir -p "${@: -1}android"')
        self.stand_in("systemd-run", 'echo "$@" >"$LOG.run"')
        self.stand_in("python3", 'echo "unconfined: $@" >"$LOG.direct"')

    def stand_in(self, name, body):
        path = os.path.join(self.bin, name)
        with open(path, "w") as f:
            f.write(f"#!/usr/bin/env bash\n{body}\n")
        os.chmod(path, 0o755)

    def run_sync(self):
        log = os.path.join(self.root, "log")
        env = {**os.environ, "PATH": self.bin + os.pathsep + os.environ["PATH"], "LOG": log,
               "REVIEW_ROOT": os.path.join(self.root, "r"), "REVIEW_USER": "uireview"}
        subprocess.run(["bash", SYNC], env=env, check=True, capture_output=True)
        read = lambda name: open(f"{log}.{name}").read().split() if os.path.exists(f"{log}.{name}") else []
        return read("rsync"), read("run"), read("direct")

    def test_the_pull_takes_plain_files_only_and_the_ingest_is_confined(self):
        rsync, run, direct = self.run_sync()
        for flag in ("-rt", "--no-links", "--no-devices", "--no-specials", "--max-size=50m"):
            self.assertIn(flag, rsync)
        self.assertNotIn("-a", rsync)
        data = os.path.join(self.root, "r", "data")
        for setting in ("User=uireview", "MemoryMax=1500M", "RuntimeMaxSec=900", "ProtectSystem=strict",
                        f"ReadWritePaths={data}", f"ReadOnlyPaths={os.path.join(self.root, 'r', 'incoming')}"):
            self.assertIn(setting, run)
        self.assertIn("ingest", run)
        self.assertEqual(direct, [])


if __name__ == "__main__":
    unittest.main()
