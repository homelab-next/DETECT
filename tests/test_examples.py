"""The shipped examples are made by running the library and are compared with a fresh run byte for byte; what they show."""
import unittest

from . import make_examples
from .support import CATALOGUES, EXAMPLES, INPUTS, KINDS, inproc, tmp, release


def files(root):
    return {f"{kind}/{path.name}": path.read_bytes() for kind in KINDS if (root / kind).is_dir() for path in sorted((root / kind).iterdir())}


class Examples(unittest.TestCase):
    def test_a_fresh_run_makes_the_shipped_folder_byte_for_byte(self):
        work = tmp(self)
        made = make_examples.build(work / "examples")
        self.assertEqual(files(made), files(EXAMPLES))
        self.assertGreater(len(files(EXAMPLES)), 40)

    def test_the_invented_content_holds_what_the_design_asks(self):
        code, doc, _ = inproc(["list", "--kind", "rule"])
        self.assertGreaterEqual(len({r["id"].split("@")[0] for r in doc["data"]["items"]}), 8)
        code, doc, _ = inproc(["coverage", "--sources", make_examples.INPUTS / "sources-example.json", "--as-of", "2026-06-01"])
        data = doc["data"]
        self.assertEqual([r["technique"] for r in data["counted"]], ["T1059", "T1105", "T1110"])
        reasons = {r["rule_id"]: r["reason"] for r in data["uncounted"]}
        self.assertEqual(reasons["det.example-invalid-empty@1"], "rule has invalid logic: empty any node at logic")
        self.assertEqual(reasons["det.example-over-limit@1"], "rule has over-limit logic: more than 50 children in one node")
        self.assertEqual(reasons["det.example-signer-missing@1"], "a fixture is inconclusive")
        self.assertEqual(reasons["det.example-wrong-fixture@1"], "must_fire fixture fix.example-wrong-fixture-hit@1 did not fire")
        self.assertEqual(reasons["det.example-one-sided@1"], "no must_not_fire fixture")
        self.assertEqual(reasons["det.example-network-port@1"], "not approved")         # it passes; nobody has approved it
        self.assertEqual(reasons["det.example-auth-burst@1"], "superseded by det.example-auth-burst@2")
        self.assertEqual([g["fixture_id"] for g in data["evasion_gaps"]], ["fix.example-file-drop-evasion@1"])
        self.assertEqual([a["rule_id"] for a in data["awaiting_source"]], ["det.example-dns-source@1"])
        self.assertEqual(data["generated"], "2026-06-01")

    def test_every_operator_is_used_by_a_stored_rule(self):
        import json
        seen = set()
        for path in (EXAMPLES / "rules").iterdir():
            stack = [json.loads(path.read_text())["logic"]]
            while stack:
                node = stack.pop()
                seen.add(node["op"])
                stack += node.get("children", []) + ([node["child"]] if "child" in node else [])
        self.assertTrue({"equals", "contains", "startswith", "endswith", "in", "exists", "gte", "lte", "all", "any", "not"} <= seen)

    def test_nothing_in_the_examples_is_a_product_a_command_line_or_a_real_indicator(self):
        import re
        text = "".join(p.read_text() for kind in KINDS for p in (EXAMPLES / kind).iterdir())
        for word in ("powershell", "cmd.exe", "mimikatz", "splunk", "sigma", "yara", "elastic", "sentinel", "wazuh", "crowdstrike",
                     "command_line", "curl ", "wget ", "http://", "https://"):
            self.assertNotIn(word, text.lower(), word)
        for address in re.findall(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", text):
            self.assertTrue(address.startswith(("192.0.2.", "198.51.100.", "203.0.113.")), address)

    def test_the_examples_check_clean_for_the_notes_that_matter(self):
        code, doc, _ = inproc(["list"])
        self.assertEqual(code, 0)
        self.assertFalse([n for n in doc["notes"] if n.startswith(("left out", "bad value", "missing field", "duplicate"))])

    def test_the_examples_lint_clean_with_only_the_seven_expected_notes(self):
        """exit 3 and no problem: a decision on a correlation (D12), the broken correlation (four D58 notes: a rule that is not stored,
        an entity field the rule does not read, a threshold that cannot be reached, a window out of range), the rule whose logic is
        invalid (D66) and the one over a limit (D67): each is there on purpose, as an example of what is stored and never counted."""
        from detectlib import lint
        problems, notes = lint.check_folder(EXAMPLES, [CATALOGUES / "hunt-example.json"], INPUTS / "sources-example.json", "2026-06-01")
        self.assertEqual(problems, [])
        self.assertEqual(sorted(n.split(" ", 1)[0] for n in notes), ["D12", "D58", "D58", "D58", "D58", "D66", "D67"])
        code, doc, _ = inproc(["check", "--catalogue", CATALOGUES / "hunt-example.json", "--sources", INPUTS / "sources-example.json",
                               "--as-of", "2026-06-01"])
        self.assertEqual((code, doc["data"]["problems"], doc["data"]["notes"]), (3, 0, 7))


if __name__ == "__main__":
    unittest.main()
