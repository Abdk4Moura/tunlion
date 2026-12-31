"""Boundaries of the adapters: a decision they share is written once."""
import glob
import os
import re
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


class Boundaries(unittest.TestCase):
    def test_one_place_says_whether_a_crawl_serves_a_commit(self):
        found = []
        for path in glob.glob(os.path.join(HERE, "**", "*.*"), recursive=True):
            if path.endswith((".py", ".sh")) and path != os.path.abspath(__file__):
                with open(path) as f:
                    found += [os.path.basename(path) for line in f if re.search(r""":android["'}]""", line)]
        self.assertEqual(found, ["bundle.py"])


if __name__ == "__main__":
    unittest.main()
