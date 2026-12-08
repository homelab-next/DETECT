"""Every command the README shows runs, and says what it says it does; the README names no path of a machine; the repository
holds no private data."""
import re
import shlex
import subprocess
import unittest

from .support import REPO, run


def commands():
    text = (REPO / "README.md").read_text(encoding="utf-8")
    for block in re.findall(r"```sh\n(.*?)```", text, re.S):
        for line in block.splitlines():
            if line.startswith("detect "):
                said, _, comment = line.partition("#")
                want = re.search(r"exit (\d)", comment)
                yield shlex.split(said)[1:], int(want.group(1)) if want else 0


class Readme(unittest.TestCase):
    def test_every_command_runs_with_the_exit_it_says(self):
        found = list(commands())
        self.assertGreaterEqual(len(found), 25)
        for argv, want in found:
            with self.subTest(argv=argv):
                code, out, err = run(argv)
                self.assertEqual(code, want, err)
                self.assertNotIn("Traceback", out + err)

    def test_the_readme_holds_no_machine_path(self):
        text = (REPO / "README.md").read_text(encoding="utf-8")
        for pattern in ("/" + "home" + "/", "/" + "Users" + "/", r"/dev/shm", r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"):
            self.assertIsNone(re.search(pattern, text), pattern)

    def test_it_says_what_is_built_and_what_is_not(self):
        text = " ".join((REPO / "README.md").read_text(encoding="utf-8").split())
        for word in ("`add`", "MCP server", "reference evaluator", "Not built"):
            self.assertIn(word, text)

    def test_the_first_screen_says_what_it_is_and_is_not(self):
        first = " ".join(" ".join((REPO / "README.md").read_text(encoding="utf-8").splitlines()[:24]).split())
        for words in ("DETECT deploys nothing", "reads no live events", "Coverage counts only rules whose example events pass",
                      "not proof that a detection works on real telemetry", "`approved-stated` is a claim written in a file",
                      "usable for exercises only", "not been reviewed by a person", "Not built", "compiling rules for an engine",
                      "importing another rule format", "evaluating correlations", "regular expressions"):
            self.assertIn(words, first)

    def test_every_command_the_library_has_is_in_the_readme(self):
        from detectlib import describe
        text = (REPO / "README.md").read_text(encoding="utf-8")
        for command in describe.COMMANDS:
            self.assertIn(f"detect {command['name']}", text, command["name"])

    def test_the_design_points_file_exists_and_the_contract_is_the_familys_unchanged(self):
        self.assertIn("Design points settled while building", (REPO / "docs" / "notes.md").read_text(encoding="utf-8"))
        self.assertTrue((REPO / "docs" / "testing.md").is_file() and (REPO / "docs" / "context.md").is_file())
        self.assertTrue((REPO / "docs" / "contract.md").read_text(encoding="utf-8").startswith("# The library contract"))


class Private(unittest.TestCase):
    def files(self):
        listed = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=REPO,
                                capture_output=True, check=True).stdout.decode().split("\0")
        return [REPO / name for name in listed if name and (REPO / name).is_file()]

    def test_no_home_path_host_or_private_address_in_any_file_of_the_repository(self):
        patterns = ("/" + "home" + "/", "/" + "Users" + "/", r"[A-Za-z]:\\Users", r"\b(?:10|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}(?:\.\d{1,3}){1,2}\b",
                    r"\b127\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", r"\.local\b", r"\.internal\b", r"\.lan\b", r"BEGIN [A-Z ]*PRIVATE KEY")
        for path in self.files():
            if path.suffix in (".pyc",) or path.name == "test_docs.py":
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            for pattern in patterns:
                with self.subTest(path=str(path.relative_to(REPO)), pattern=pattern):
                    self.assertIsNone(re.search(pattern, text))

    def test_no_attribution_trailer_in_a_commit_message(self):
        out = subprocess.run(["git", "log", "--format=%B"], cwd=REPO, capture_output=True, check=True).stdout.decode()
        self.assertNotIn("Co-Authored-By", out)
        self.assertNotIn("Claude-Session", out)


if __name__ == "__main__":
    unittest.main()
