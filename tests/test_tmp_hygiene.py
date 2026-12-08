"""The tests leave nothing behind: every temporary folder is made by tests.support.tmp, which removes it by its exact path."""
import ast
import os
import re
import subprocess
import sys
import unittest

from .support import REPO, tmp

# the contract test is the family's file, copied unchanged; its own context manager removes what it makes
FAMILY_FILES = ("test_contract.py",)
SLICE = ("tests.test_store_state", "tests.test_coverage", "tests.test_intake", "tests.test_decide", "tests.test_context",
         "tests.test_cli_read", "tests.test_examples", "tests.test_mcp", "tests.test_scenarios", "tests.test_evaluate")


class Hygiene(unittest.TestCase):
    def test_no_test_makes_a_temporary_folder_except_through_the_helper(self):
        """Read as code, not as text: a name, an attribute or an import of a temporary-folder maker, or a string that is a
        place under /tmp, is a failure; a docstring or a comment that says the word is not."""
        makers = {"tempfile", "mkdtemp", "mkstemp", "TemporaryDirectory", "NamedTemporaryFile", "gettempdir", "mktemp"}
        for path in sorted((REPO / "tests").glob("*.py")):
            if path.name in FAMILY_FILES or path.name in ("support.py", "test_tmp_hygiene.py"):
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"))
            with self.subTest(path.name):
                for node in ast.walk(tree):
                    named = (node.attr if isinstance(node, ast.Attribute) else node.id if isinstance(node, ast.Name)
                             else [a.name.split(".")[0] for a in node.names] if isinstance(node, ast.Import)
                             else [node.module or ""] if isinstance(node, ast.ImportFrom) else None)
                    names = named if isinstance(named, list) else [named]
                    if makers.intersection(n for n in names if n):
                        self.fail(f"{path.name}:{node.lineno} uses a temporary-folder maker")
                    if (isinstance(node, ast.Constant) and isinstance(node.value, str)
                            and re.match(r"(/tmp|/var/tmp)/", node.value)):
                        self.fail(f"{path.name}:{node.lineno} names a place under /tmp")

    def test_no_test_deletes_anything_but_through_the_helper_and_never_by_a_wildcard(self):
        """Read as code: a removal call (rmtree, remove, unlink, rmdir) only in the helper, and there only of a bare name."""
        deleters = {"rmtree", "remove", "unlink", "rmdir", "removedirs"}
        for path in sorted((REPO / "tests").glob("*.py")):
            if path.name in FAMILY_FILES or path.name in ("test_tmp_hygiene.py", "make_examples.py"):
                continue      # make_examples replaces the shipped folder, which is not a temporary one
            tree = ast.parse(path.read_text(encoding="utf-8"))
            with self.subTest(path.name):
                for node in ast.walk(tree):
                    if isinstance(node, ast.Call):
                        fn = node.func
                        name = fn.id if isinstance(fn, ast.Name) else getattr(fn, "attr", "")
                        owner = fn.value.id if isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name) else ""
                        if name == "remove" and owner not in ("os", "shutil"):
                            continue      # a list's own remove
                        if name in deleters:
                            self.assertEqual(path.name, "support.py", f"{path.name}:{node.lineno} removes something itself")
                            self.assertIsInstance(node.args[0], ast.Name)
                    if isinstance(node, ast.Constant) and isinstance(node.value, str):
                        self.assertNotIn("rm -rf", node.value)

    def test_a_slice_of_the_suite_leaves_the_temporary_folder_empty(self):
        work = tmp(self)
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(REPO), "TMPDIR": str(work)}
        done = subprocess.run([sys.executable, "-B", "-m", "unittest", *SLICE], cwd=REPO, env=env, capture_output=True,
                              timeout=600)
        self.assertEqual(done.returncode, 0, done.stderr.decode("utf-8")[-2000:])
        self.assertEqual(os.listdir(work), [])

    def test_the_helper_removes_a_folder_when_its_test_ends(self):
        class Probe(unittest.TestCase):
            made = None

            def test_it(self):
                Probe.made = tmp(self)
                (Probe.made / "x").write_text("x", encoding="utf-8")

        result = unittest.TestResult()
        Probe("test_it").run(result)
        self.assertTrue(result.wasSuccessful())
        self.assertFalse(Probe.made.exists())


if __name__ == "__main__":
    unittest.main()
