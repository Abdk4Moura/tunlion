#!/usr/bin/env python3
"""Self-tests for scripts/ci_impact.py's open-crate detection.

The recurring trap (#1209, #1237, #1283): a test reading files inside its
own crate through env!("CARGO_MANIFEST_DIR") made ci_impact classify the
crate as open, selecting its shards on every Rust diff. A manifest-dir
read whose path literals resolve inside the crate stays closed; bare,
dynamic, or escaping uses stay open.
"""
import pathlib
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import ci_impact  # noqa: E402

CRATE = "crates/fake-view"


class ManifestDirClosedTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.addCleanup(setattr, ci_impact, "ROOT", ci_impact.ROOT)
        ci_impact.ROOT = pathlib.Path(self.tmp)
        crate = pathlib.Path(self.tmp) / CRATE
        (crate / "src").mkdir(parents=True)
        (crate / "Cargo.toml").write_text('[package]\nname = "fake-view"\n')

    def open_reasons(self, body: str) -> list[str]:
        (pathlib.Path(self.tmp) / CRATE / "src" / "lib.rs").write_text(body)
        return ci_impact.crate_inputs(CRATE)[1]

    def test_concat_suffix_inside_the_crate_stays_closed(self):
        body = 'let p = concat!(env!("CARGO_MANIFEST_DIR"), "/schema/view-model-v1.json");\n'
        self.assertEqual(self.open_reasons(body), [])

    def test_format_placeholder_suffix_inside_the_crate_stays_closed(self):
        body = 'let p = format!("{}/vectors/v.json", env!("CARGO_MANIFEST_DIR"));\n'
        self.assertEqual(self.open_reasons(body), [])

    def test_include_of_manifest_relative_path_stays_closed(self):
        body = 'const S: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/schema/x.json"));\n'
        self.assertEqual(self.open_reasons(body), [])

    def test_escaping_suffix_stays_open(self):
        body = 'let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../../cli/src/x.rs");\n'
        self.assertEqual(len(self.open_reasons(body)), 1)

    def test_sibling_crate_suffix_stays_open(self):
        body = 'let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../other/src/lib.rs");\n'
        self.assertEqual(len(self.open_reasons(body)), 1)

    def test_bare_manifest_dir_stays_open(self):
        body = 'let d = env!("CARGO_MANIFEST_DIR");\n'
        self.assertEqual(len(self.open_reasons(body)), 1)

    def test_dynamic_whole_path_stays_open(self):
        body = 'let p = format!("{}", env!("CARGO_MANIFEST_DIR"));\n'
        self.assertEqual(len(self.open_reasons(body)), 1)

    def test_other_open_constructs_still_open(self):
        body = 'let p = std::env::current_dir().unwrap();\n'
        self.assertEqual(len(self.open_reasons(body)), 1)


if __name__ == "__main__":
    unittest.main()
