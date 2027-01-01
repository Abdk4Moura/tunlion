#!/usr/bin/env python3
"""Tests for scripts/fast_lane_plan.py.

The planner's one dangerous mistake is a skip that should have been a run, so
most cases here pin the fail-open rules: unknown paths, root manifests, an
empty diff and an unreadable graph all test every crate.
"""
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import fast_lane_plan as plan  # noqa: E402

ROOT = "/ws"


def pkg(name, d, deps=()):
    return {
        "id": f"{name} 0.1.0 (path+file://{ROOT}/{d})",
        "name": name,
        "manifest_path": f"{ROOT}/{d}/Cargo.toml",
        "dependencies": [{"name": x, "path": f"{ROOT}/elsewhere"} for x in deps]
        + [{"name": "serde"}],  # a registry dependency: no path, ignored
    }


# A small copy of the real shape: cli -> peerloop -> transport -> proto, with
# a leaf crate nothing depends on.
META = {
    "workspace_root": ROOT,
    "packages": [
        pkg("tunlion", "cli", ["tunlion-peerloop", "tunlion-proto"]),
        pkg("tunlion-peerloop", "crates/filament-peerloop", ["tunlion-transport"]),
        pkg("tunlion-transport", "crates/filament-transport", ["tunlion-proto"]),
        pkg("tunlion-proto", "crates/filament-proto"),
        pkg("secret-write", "crates/secret-write"),
    ],
}
META["workspace_members"] = [p["id"] for p in META["packages"]]
GRAPH = plan.members(META)
NONE_OPEN: dict = {"open": {}, "inputs": {}}


def impact(paths, reach=NONE_OPEN):
    return plan.impact(GRAPH, paths, reach)


class ImpactTests(unittest.TestCase):
    def test_leaf_change_tests_only_the_leaf(self):
        p = impact(["crates/secret-write/src/lib.rs"])
        self.assertEqual(p["scope"], "crates")
        self.assertEqual(p["packages"], ["secret-write"])

    def test_change_pulls_in_every_dependent(self):
        p = impact(["crates/filament-proto/src/wire.rs"])
        self.assertEqual(p["packages"], ["tunlion", "tunlion-peerloop", "tunlion-proto", "tunlion-transport"])

    def test_cli_change_is_cli_only(self):
        p = impact(["cli/src/main.rs"])
        self.assertEqual(p["packages"], ["tunlion"])

    def test_docs_only_selects_nothing(self):
        p = impact(["docs/contributing/ci-fast-lane.md", "README.md", "frontend/src/App.tsx"])
        self.assertEqual(p["scope"], "none")
        self.assertEqual(plan.commands(p, GRAPH), [])

    def test_compiled_in_markdown_is_not_docs(self):
        # cli/skills/**.md is include_str!'d into the binary.
        p = impact(["cli/skills/tunlion/SKILL.md"])
        self.assertEqual(p["packages"], ["tunlion"])

    def test_wasm_pake_under_frontend_fails_open(self):
        p = impact(["frontend/src/pake/pkg.js"])
        self.assertEqual(p["scope"], "all")

    def test_unknown_paths_fail_open(self):
        for path in ["Cargo.lock", "Cargo.toml", "scripts/ci_changes.py", ".github/workflows/test.yml",
                     "backend/app.py", "rust-toolchain.toml", "pake/src/lib.rs"]:
            with self.subTest(path=path):
                self.assertEqual(impact([path, "cli/src/main.rs"])["scope"], "all")

    def test_empty_diff_fails_open(self):
        self.assertEqual(impact([])["scope"], "all")
        self.assertEqual(impact(["", "  "])["scope"], "all")

    def test_no_graph_fails_open(self):
        self.assertEqual(plan.impact(None, ["crates/secret-write/src/lib.rs"], NONE_OPEN)["scope"], "all")

    def test_unknown_reach_fails_open(self):
        self.assertEqual(impact(["crates/secret-write/src/lib.rs"], None)["scope"], "all")

    def test_an_open_crate_runs_on_every_rust_change(self):
        p = impact(["crates/secret-write/src/lib.rs"], {"open": {"tunlion": "cli/src/tests.rs"}, "inputs": {}})
        self.assertIn("tunlion", p["packages"])
        self.assertIn("open crates", p["why"])

    def test_a_named_outside_file_tests_the_crate_that_reads_it(self):
        # peerloop include_str!s a CLI file: a CLI-only change must test it.
        reach = {"open": {}, "inputs": {"tunlion-peerloop": ["cli/src/cli_def.rs"]}}
        p = impact(["cli/src/cli_def.rs"], reach)
        self.assertEqual(p["packages"], ["tunlion", "tunlion-peerloop"])
        # Another CLI file does not.
        self.assertEqual(impact(["cli/src/main.rs"], reach)["packages"], ["tunlion"])

    def test_a_named_doc_is_not_skipped_as_docs(self):
        reach = {"open": {}, "inputs": {"tunlion": ["cli/docs/routing.md", "docs/guide"]}}
        self.assertEqual(impact(["docs/guide/a.md"], reach)["packages"], ["tunlion"])

    def test_docs_only_stays_empty_with_open_crates(self):
        p = impact(["docs/x.md"], {"open": {"tunlion": "f"}, "inputs": {}})
        self.assertEqual(p["scope"], "none")

    def test_scan_resolves_real_paths_and_ignores_fixtures(self):
        with tempfile.TemporaryDirectory() as d:
            for name, info in GRAPH.items():
                pathlib.Path(d, info["dir"], "src", "recv").mkdir(parents=True)
                pathlib.Path(d, info["dir"], "src", "lib.rs").write_text("pub fn f() {}\n")
            pathlib.Path(d, "cli/src/cli_def.rs").write_text("// def\n")
            pathlib.Path(d, "crates/filament-peerloop/src/recv/dispatch.rs").write_text(
                'const D: &str = include_str!("../../../../cli/src/cli_def.rs");\n'
                'let bad = Path::new("../escape"); let x = "../../etc/passwd";\n')
            pathlib.Path(d, "cli/src/lib.rs").write_text('let p = env!("CARGO_MANIFEST_DIR");\n')
            pathlib.Path(d, "crates/secret-write/src/lib.rs").write_text(
                'Command::new("sh").current_dir(&home);\n')
            r = plan.scan(GRAPH, pathlib.Path(d))
            self.assertEqual(sorted(r["open"]), ["tunlion"])
            self.assertEqual(r["inputs"], {"tunlion-peerloop": ["cli/src/cli_def.rs"]})

class FakeCiImpact:
    """The slice of scripts/ci_impact.py that impact_ci uses: the CLI is open,
    peerloop names cli/src/cli_def.rs and the CLI names README.md."""
    INPUTS = {"cli": {"cli", "README.md"}, "crates/filament-peerloop": {"crates/filament-peerloop", "cli/src/cli_def.rs"}}
    DEPS = {"cli": ["crates/filament-peerloop"], "crates/filament-peerloop": ["crates/filament-transport"],
            "crates/filament-transport": ["crates/filament-proto"]}

    @staticmethod
    def _under(path, prefix):
        return path == prefix or path.startswith(prefix.rstrip("/") + "/")

    def _confined(self, p):
        return p.startswith(("cli/", "crates/"))

    def closure(self, dirs):
        seen, todo = [], list(dirs)
        while todo:
            c = todo.pop()
            if c not in seen:
                seen.append(c)
                todo += self.DEPS.get(c, [])
        return seen

    def crate_inputs(self, c):
        return self.INPUTS.get(c, {c}), (["x"] if c == "cli" else [])

    def shard_needed(self, dirs, changed):
        ins = set()
        for c in self.closure(dirs):
            i, open_ = self.crate_inputs(c)
            if open_:
                return True, f"{c} is open (x)"
            ins |= i
        return any(self._under(p, i) for p in changed for i in ins), ""


class CiImpactTests(unittest.TestCase):
    def run_ci(self, paths):
        return plan.impact_ci(FakeCiImpact(), GRAPH, paths)

    def test_docs_only_is_none_even_with_an_open_cli(self):
        self.assertEqual(self.run_ci(["docs/a.md"])["scope"], "none")

    def test_a_named_doc_tests_the_crate_that_names_it(self):
        self.assertEqual(self.run_ci(["README.md"])["packages"], ["tunlion"])

    def test_named_cli_file_tests_peerloop(self):
        self.assertIn("tunlion-peerloop", self.run_ci(["cli/src/cli_def.rs"])["packages"])

    def test_outside_paths_fail_open(self):
        self.assertEqual(self.run_ci(["Cargo.lock", "cli/src/main.rs"])["scope"], "all")

    def test_dependency_change_tests_dependents(self):
        p = self.run_ci(["crates/filament-proto/src/lib.rs"])
        self.assertEqual(p["packages"], ["tunlion", "tunlion-peerloop", "tunlion-proto", "tunlion-transport"])


class CommandTests(unittest.TestCase):
    def names(self, paths):
        return [c["name"] for c in plan.commands(impact(paths), GRAPH)]

    def test_peerloop_change_runs_crates_cli_and_sim(self):
        self.assertEqual(self.names(["crates/filament-peerloop/src/lib.rs"]), ["crates", "cli-unit", "sim"])

    def test_cli_change_runs_only_cli_unit_tests(self):
        cmds = plan.commands(impact(["cli/src/main.rs"]), GRAPH)
        self.assertEqual([c["name"] for c in cmds], ["cli-unit"])
        # Unit tests of the binary only: cli/tests/*.rs are final-boss suites.
        self.assertIn("--bins", cmds[0]["cargo"])
        self.assertNotIn("--tests", cmds[0]["cargo"])

    def test_leaf_change_has_no_sim(self):
        self.assertEqual(self.names(["crates/secret-write/src/lib.rs"]), ["crates"])

    def test_all_scope_covers_every_member(self):
        cmds = plan.commands({"scope": "all"}, GRAPH)
        argv = cmds[0]["cargo"]
        for name in GRAPH:
            if name != "tunlion":
                self.assertIn(name, argv)
        self.assertEqual([c["name"] for c in cmds], ["crates", "cli-unit", "sim"])

    def test_sim_selects_the_sim_tests(self):
        sim = plan.commands({"scope": "all"}, GRAPH)[-1]
        self.assertIn("sim", sim["cargo"][sim["cargo"].index("--features") + 1])
        self.assertIn("dst_sim", sim["cargo"])
        self.assertIn("dst_rulebook", sim["cargo"])
        self.assertIn("dst_l3", sim["cargo"])
        self.assertNotEqual(sim["target"], "main")


class CliTests(unittest.TestCase):
    def run_cli(self, meta_text, paths):
        with tempfile.TemporaryDirectory() as d:
            m = pathlib.Path(d, "meta.json")
            m.write_text(meta_text)
            p = pathlib.Path(d, "paths.txt")
            p.write_text("\n".join(paths))
            src = pathlib.Path(d, "src")
            for info in GRAPH.values():
                pathlib.Path(src, info["dir"], "src").mkdir(parents=True)
                pathlib.Path(src, info["dir"], "src", "lib.rs").write_text("pub fn f() {}\n")
            out = subprocess.run([sys.executable, str(HERE / "fast_lane_plan.py"), "--metadata", str(m),
                                  "--paths", str(p), "--src", str(src)],
                                 check=True, capture_output=True, text=True).stdout
            return json.loads(out)

    def test_cli_plans_a_change(self):
        r = self.run_cli(json.dumps(META), ["crates/secret-write/src/lib.rs"])
        self.assertEqual(r["scope"], "crates")
        self.assertEqual(r["commands"][0]["cargo"], ["-p", "secret-write"])

    def test_without_a_source_tree_every_crate_runs(self):
        with tempfile.TemporaryDirectory() as d:
            m = pathlib.Path(d, "meta.json")
            m.write_text(json.dumps(META))
            p = pathlib.Path(d, "paths.txt")
            p.write_text("crates/secret-write/src/lib.rs")
            out = subprocess.run([sys.executable, str(HERE / "fast_lane_plan.py"), "--metadata", str(m),
                                  "--paths", str(p)], check=True, capture_output=True, text=True).stdout
            self.assertEqual(json.loads(out)["scope"], "all")

    def test_unreadable_metadata_runs_the_whole_workspace(self):
        r = self.run_cli("not json", ["crates/secret-write/src/lib.rs"])
        self.assertEqual(r["scope"], "all")
        self.assertIn("--workspace", r["commands"][0]["cargo"])


if __name__ == "__main__":
    unittest.main()
