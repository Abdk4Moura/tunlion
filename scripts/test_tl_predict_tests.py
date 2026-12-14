#!/usr/bin/env python3
"""Unit tests for scripts/tl-predict-tests.py."""
from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "tl_predict_tests",
    Path(__file__).resolve().parent / "tl-predict-tests.py",
)
MOD = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
sys.modules["tl_predict_tests"] = MOD
SPEC.loader.exec_module(MOD)


class PredictTests(unittest.TestCase):
    def setUp(self) -> None:
        self.graph = {
            "tunlion-access": {"dir": "crates/tunlion-access/", "deps": set()},
            "tunlion-peerloop": {"dir": "crates/filament-peerloop/", "deps": {"tunlion-access"}},
            "tunlion": {"dir": "cli/", "deps": {"tunlion-peerloop"}},
        }
        self.rev_deps = {
            "tunlion-access": {"tunlion-peerloop"},
            "tunlion-peerloop": {"tunlion"},
            "tunlion": set(),
        }

    def test_module_and_downstream_order(self) -> None:
        preds = MOD.predict(
            ["crates/tunlion-access/src/filter.rs"],
            self.graph,
            self.rev_deps,
            {"unit:tunlion-access:filter::": 2},
        )
        self.assertGreaterEqual(len(preds), 3)
        self.assertEqual(preds[0]["tl_loop"], "unit:tunlion-access:filter::")
        self.assertEqual(preds[1]["pkg"], "tunlion-access")
        downstream = {p["pkg"] for p in preds[2:]}
        self.assertIn("tunlion-peerloop", downstream)
        self.assertIn("tunlion", downstream)

    def test_peerloop_module_filter(self) -> None:
        preds = MOD.predict(
            ["crates/filament-peerloop/src/send/engine.rs"],
            self.graph,
            self.rev_deps,
            {},
        )
        self.assertEqual(preds[0]["tl_loop"], "unit:send::engine::")
        self.assertEqual(preds[0]["score"], 500)


if __name__ == "__main__":
    unittest.main()
