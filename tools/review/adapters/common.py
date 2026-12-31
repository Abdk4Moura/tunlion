"""What every tunlion capture adapter shares: build identity, owners, sources, the manifest."""
import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(HERE, "..", "core"))
from reviewcore.validate import bundle_errors  # noqa: E402


def git(*args, repo=REPO):
    return subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True, check=True).stdout.strip()


def build_info(sha="HEAD", branch=None):
    full = git("rev-parse", f"{sha}^{{commit}}")
    return {"sha": full, "branch": branch or git("rev-parse", "--abbrev-ref", "HEAD"),
            "time": git("log", "-1", "--format=%cI", full)}


def owner_of(screen_id):
    with open(os.path.join(HERE, "owners.json")) as f:
        rules = json.load(f)
    return next(tag for prefix, tag in rules if screen_id.startswith(prefix))


def source_of(needle, *paths, repo=REPO):
    """path:line of the first fixed-string match, or "" when there is none."""
    run = subprocess.run(["git", "-C", repo, "grep", "-nF", "-e", needle, "--", *paths], capture_output=True, text=True)
    if not run.stdout:
        return ""
    path, line, _ = run.stdout.split(":", 2)
    return f"{path}:{line}"


class Bundle:
    def __init__(self, out, client):
        self.out, self.client, self.screens, self.declared = out, client, [], []
        self.presentation = {}
        shutil.rmtree(out, ignore_errors=True)
        os.makedirs(out)

    def declare(self, screen_id):
        if screen_id not in self.declared:
            self.declared.append(screen_id)

    def add(self, screen_id, theme, size, source_file, state="", source="", anchors=None, title="",
            frames=(), thumb=None, **extra):
        """frames: (source file, scroll offset) of the views below the first; extra: links and
        the other optional manifest fields."""
        ext = os.path.splitext(source_file)[1]
        stem = f"{screen_id.split('/', 1)[1]}.{theme}"
        file = f"{stem}{ext}"

        def put(source_path, name):
            os.makedirs(os.path.dirname(os.path.join(self.out, name)), exist_ok=True)
            shutil.copyfile(source_path, os.path.join(self.out, name))
            return name

        put(source_file, file)
        if thumb:
            extra["thumb"] = put(thumb, f"{stem}.thumb{os.path.splitext(thumb)[1]}")
        more = [{"file": put(path, f"{stem}.{i}{ext}"), "offset": offset} for i, (path, offset) in enumerate(frames, 1)]
        self.screens.append({
            **{k: v for k, v in extra.items() if v not in (None, [], "")}, **({"frames": more} if more else {}),
            "id": screen_id, "client": self.client, "state": state, "theme": theme, "size": list(size),
            "file": file, "owner": owner_of(screen_id), "source": source,
            **({"anchors": anchors} if anchors else {}), **({"title": title[:200]} if title else {})})

    def write(self, info):
        with open(os.path.join(self.out, "manifest.json"), "w") as f:
            json.dump({"version": 2, "build": info, "screens": self.screens, "declared": self.declared,
                       **({"clients": {self.client: self.presentation}} if self.presentation else {})}, f, indent=1)
        errors = bundle_errors(self.out)
        if errors:
            raise SystemExit("invalid bundle:\n" + "\n".join(errors[:30]))
        missing = len(set(self.declared) - {s["id"] for s in self.screens})
        print(f"{self.client}: {len(self.screens)} captures, {len(self.declared)} declared, {missing} missing -> {self.out}")


def png_size(path):
    with open(path, "rb") as f:
        head = f.read(24)
    return int.from_bytes(head[16:20], "big"), int.from_bytes(head[20:24], "big")
