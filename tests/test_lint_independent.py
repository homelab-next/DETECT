"""The checker shares nothing with the library: it imports the standard library only, no detectlib module, no regular
expression module, no network or process library, and runs no code from a record. The tests make temporary folders only
through tests/lintdata.py."""
import ast
import pathlib
import subprocess
import sys
import unittest

TESTS = pathlib.Path(__file__).resolve().parent
REPO = TESTS.parent
LINT = REPO / "detectlib" / "lint.py"
FORBIDDEN_LIBS = ("re", "fnmatch", "glob", "socket", "subprocess", "urllib", "http", "ftplib", "smtplib", "ssl", "asyncio",
                  "multiprocessing", "ctypes", "importlib", "runpy", "pickle", "marshal", "shelve", "tempfile", "random",
                  "time", "locale", "getpass")


def imported_roots(tree):
    roots = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots += [(a.name.split(".")[0], 0) for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            roots.append(((node.module or "").split(".")[0], node.level))
    return roots


class Independent(unittest.TestCase):
    def setUp(self):
        self.tree = ast.parse(LINT.read_text(encoding="utf-8"))

    def test_only_the_standard_library_is_imported(self):
        for name, level in imported_roots(self.tree):
            with self.subTest(name):
                self.assertEqual(level, 0, "a relative import")
                self.assertIn(name, sys.stdlib_module_names)
                self.assertNotEqual(name, "detectlib")

    def test_no_regular_expressions_no_network_no_process_no_clock(self):
        for name, _ in imported_roots(self.tree):
            self.assertNotIn(name, FORBIDDEN_LIBS)

    def test_no_import_is_hidden_and_nothing_is_evaluated(self):
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Call):
                fn = node.func
                name = fn.id if isinstance(fn, ast.Name) else getattr(fn, "attr", "")
                self.assertNotIn(name, ("__import__", "import_module", "exec", "eval", "compile", "system", "popen",
                                        "match", "fullmatch", "search", "findall", "finditer", "getattr", "setattr"))

    def test_no_regular_expression_vocabulary_is_used_on_content(self):
        # no re-style matching calls on a string by any other route: str methods only
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "re":
                self.fail("the re module is used")

    def test_it_names_no_other_module_of_the_package(self):
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                self.assertNotRegex_(node.value)

    def assertNotRegex_(self, text):
        for mod in ("store", "state", "serve", "answer", "text", "danger", "canon", "intake", "evaluate", "coverage",
                    "decide", "cli", "mcp", "catalogue", "describe", "contract", "model", "reader", "fixtures"):
            self.assertNotIn("detectlib." + mod, text)

    def test_it_runs_without_importing_any_other_module_of_the_package(self):
        code = ("import sys; import detectlib.lint; "
                "print(sorted(m for m in sys.modules if m.startswith('detectlib.') and m != 'detectlib.lint'))")
        done = subprocess.run([sys.executable, "-B", "-c", code], cwd=str(REPO), capture_output=True, timeout=60,
                              env={"PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(REPO)})
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout.decode().strip(), "[]", "importing the checker pulled in the library")

    def test_the_package_init_is_a_docstring_only(self):
        tree = ast.parse((REPO / "detectlib" / "__init__.py").read_text(encoding="utf-8"))
        self.assertEqual(len(tree.body), 1)
        self.assertIsInstance(tree.body[0], ast.Expr)

    def test_every_public_name_the_task_names_exists(self):
        from detectlib import lint
        for name in ("validate_logic", "evaluate", "derive_fixture_results", "derive_states", "derive_coverage",
                     "check_folder", "check_answer", "check_coverage", "main"):
            self.assertTrue(callable(getattr(lint, name)), name)


class TempFolderGuard(unittest.TestCase):
    """Temporary folders only through lintdata.tmp, which registers the removal of that exact path; no test deletes by a
    wildcard, a glob or a name in a shared folder."""
    MAKERS = ("mkdtemp", "mktemp", "TemporaryDirectory", "NamedTemporaryFile", "mkstemp", "gettempdir")
    DELETERS = ("rmtree", "remove", "unlink", "rmdir", "removedirs")

    def test_only_lintdata_makes_a_temp_folder(self):
        for path in sorted(TESTS.glob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    fn = node.func
                    name = fn.id if isinstance(fn, ast.Name) else getattr(fn, "attr", "")
                    if name in self.MAKERS:
                        self.assertEqual(path.name, "lintdata.py", f"{path.name} makes a temp folder itself")

    def test_lintdata_registers_cleanup_by_exact_path(self):
        tree = ast.parse((TESTS / "lintdata.py").read_text(encoding="utf-8"))
        fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "tmp")
        calls = [n for n in ast.walk(fn) if isinstance(n, ast.Call)]
        names = [getattr(c.func, "attr", getattr(c.func, "id", "")) for c in calls]
        self.assertIn("addCleanup", names)
        cleanup = next(c for c in calls if getattr(c.func, "attr", "") == "addCleanup")
        self.assertEqual(ast.unparse(cleanup.args[0]), "shutil.rmtree")
        self.assertEqual(ast.unparse(cleanup.args[1]), "path")

    def test_no_test_deletes_by_a_glob_or_a_wildcard(self):
        for path in sorted(TESTS.glob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            if path.name == "test_lint_independent.py":
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    fn = node.func
                    name = fn.id if isinstance(fn, ast.Name) else getattr(fn, "attr", "")
                    owner = fn.value.id if isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name) else ""
                    if name in self.DELETERS and (owner in ("os", "shutil") or isinstance(fn, ast.Name)):
                        self.assertEqual(path.name, "lintdata.py")
                        self.assertEqual(ast.unparse(node.args[0]) if node.args else "", "path")
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("rm -rf", text)
            self.assertNotIn("glob(", text.replace("TESTS.glob(", "").replace("test_lint_independent", ""))

    def test_no_test_reads_or_writes_the_home_folder(self):
        for path in sorted(TESTS.glob("*.py")):
            if path.name in ("test_lint_independent.py", "test_lint.py"):
                continue     # test_lint reads the home folder's NAME only, to prove the checker flags it
            self.assertNotIn("expanduser", path.read_text(encoding="utf-8"), path.name)


if __name__ == "__main__":
    unittest.main()
