"""Boundaries as tests: what the core may import, and where each decision lives."""
import ast
import glob
import os
import re
import sys
import unittest

CORE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
PYTHON = sorted(glob.glob(os.path.join(CORE, "reviewcore", "*.py")))
WEB = sorted(glob.glob(os.path.join(CORE, "web", "*.js")))
# decision: the one function that holds it, and words that only it may contain.
DECISIONS = {
    "previous build": ("store.py", "previous_of", r"order\(b\) < order\("),
    "missing or removed": ("store.py", "absence", r"""["']removed["'] *$|else ["']removed["']"""),
    "approved or not": ("store.py", "approved", r"baseline\.get\("),
    "whose approval counts": ("store.py", "counts_toward_release", r"""\[["']approvers["']\]\s*and|in approvers"""),
    "who may rewrite": ("store.py", "may_change", r"""words\[["']owner["']\]|target\[["']owner["']\]"""),
    "where a comment sits": ("anchor.py", "place", r"""["']stale["']: """),
    "who the author is": ("server.py", "author_of", r"""["']Bearer """),
    "which images a capture has": ("validate.py", "files_of", r"""for \w+ in \w+\.get\("frames", \[\]\)\]$"""),
    "whether two captures look the same": ("store.py", "diff", r"differ\.compare\("),
}


def read(path):
    with open(path) as f:
        return f.read()


class Boundaries(unittest.TestCase):
    def test_the_core_imports_the_standard_library_only(self):
        allowed = set(sys.stdlib_module_names) | {"PIL"}
        for path in PYTHON:
            for node in ast.walk(ast.parse(read(path))):
                if isinstance(node, ast.Import):
                    names = [n.name for n in node.names]
                elif isinstance(node, ast.ImportFrom) and node.level == 0:
                    names = [node.module]
                else:
                    continue
                for name in names:
                    self.assertIn(name.split(".")[0], allowed, f"{path} imports {name}")

    def test_the_core_names_no_product(self):
        files = [p for p in glob.glob(os.path.join(CORE, "**", "*"), recursive=True)
                 if os.path.isfile(p) and not re.search(r"node_modules|__pycache__|package-lock", p)]
        self.assertGreater(len(files), len(PYTHON + WEB))
        # Written in two halves, so that this file does not name them either.
        words = "|".join(a + b for a, b in (("tun", "lion"), ("fila", "ment"), ("adap", "ters"), ("andr", "oid"),
                                           ("desk", "top"), ("sky", "dive"), ("do", "vm"), ("build", "-1"), ("198", r"\.19")))
        for path in files:
            with open(path, errors="ignore") as f:
                self.assertNotRegex(f.read().lower(), words, path)

    def test_each_decision_is_written_once(self):
        for decision, (module, function, words) in DECISIONS.items():
            with self.subTest(decision):
                found = []
                for path in PYTHON:
                    source = read(path)
                    spans = [(n.name, n.lineno, n.end_lineno) for n in ast.walk(ast.parse(source))
                             if isinstance(n, ast.FunctionDef)]
                    for number, line in enumerate(source.splitlines(), 1):
                        if re.search(words, line):
                            inside = [s for s in spans if s[1] <= number <= s[2]]
                            found.append((os.path.basename(path), inside[-1][0] if inside else None))
                self.assertTrue(found, f"the pattern for {decision!r} matches nothing: update this guard")
                self.assertEqual(set(found), {(module, function)})

    def test_the_page_renders_decisions_and_makes_none(self):
        self.assertTrue(WEB)
        for path in WEB:
            self.assertNotRegex(read(path), r"(?<!dataset)\.h\s*[!=]==?|baseline|approvers|\.declared", path)


if __name__ == "__main__":
    unittest.main()
