"""The private overlay: only detect/, added caution only, answers that used it are private."""
import json
import os
import unittest

from detectlib import context
from detectlib.canon import sha256
from .records import make, pair, put
from .support import inproc, tmp, write


def ctx_with(test, sources=None, files=None):
    ctx = tmp(test)
    base = ctx / "detect"
    base.mkdir()
    if sources is not None:
        (base / "sources.toml").write_text(sources)
    for name, body in (files or {}).items():
        write(base, name, body)
    return ctx


class Overlay(unittest.TestCase):
    def test_resolve_prefers_the_argument_then_the_environment(self):
        self.assertEqual(context.resolve("a", {"FAMILY_PRIVATE_DIR": "b"}), "a")
        self.assertEqual(context.resolve(None, {"FAMILY_PRIVATE_DIR": "b"}), "b")
        self.assertIsNone(context.resolve(None, {}))
        self.assertIsNone(context.resolve(None, {"FAMILY_PRIVATE_DIR": ""}))

    def test_no_overlay_means_not_private_for_the_shipped_examples(self):
        code, doc, _ = inproc(["list"])
        self.assertFalse(doc["private"])
        code, doc, _ = inproc(["list", "--context", ctx_with(self)])
        self.assertTrue(doc["private"])

    def test_the_sources_list_only_moves_rules_to_awaiting_source(self):
        ctx = ctx_with(self, sources='sources = ["process creation"]\n')
        code, doc, _ = inproc(["coverage", "--context", ctx])
        data = doc["data"]
        self.assertEqual(data["sources"], ["process creation"])
        self.assertEqual([r["technique"] for r in data["counted"]], ["T1059"])
        self.assertEqual({a["rule_id"] for a in data["awaiting_source"]},
                         {"det.example-auth-burst@2", "det.example-dns-source@1", "det.example-file-drop@1",
                          "det.example-network-port@1", "det.example-wrong-fixture@1"})
        self.assertTrue(doc["private"])

    def test_with_a_sources_file_too_a_source_must_be_in_both(self):
        ctx = ctx_with(self, sources='sources = ["process creation", "authentication"]\n')
        flat = write(tmp(self), "s.json", {"sources": ["process creation", "network connection"]})
        code, doc, _ = inproc(["coverage", "--context", ctx, "--sources", flat])
        self.assertEqual(doc["data"]["sources"], ["process creation"])
        self.assertTrue(any("must be in both" in n for n in doc["notes"]))

    def test_a_sources_file_that_cannot_be_read_leaves_no_source_collected_and_exit_3(self):
        for body in ("= =", "sources = 3\n", 'sources = [1]\n'):
            ctx = ctx_with(self, sources=body)
            code, doc, _ = inproc(["coverage", "--context", ctx])
            self.assertEqual(code, 3, body)
            self.assertEqual(doc["data"]["counted"], [])
            self.assertTrue(any("sources.toml" in n for n in doc["notes"]))

    def test_a_missing_private_folder_or_detect_folder_is_a_note_never_a_refusal(self):
        code, doc, _ = inproc(["list", "--context", tmp(self) / "nope"])
        self.assertEqual(code, 3)
        code, doc, _ = inproc(["list", "--context", tmp(self)])
        self.assertEqual(code, 3)
        self.assertTrue(any("no detect/ folder" in n for n in doc["notes"]))

    def test_only_the_detect_folder_is_read(self):
        ctx = tmp(self)
        (ctx / "goals").mkdir()
        (ctx / "goals" / "sources.toml").write_text('sources = []\n')
        code, doc, _ = inproc(["coverage", "--context", ctx])
        self.assertEqual(doc["data"]["sources"], [])
        self.assertEqual(len(doc["data"]["counted"]), 3)

    def test_private_records_are_merged_as_private_and_never_written_over(self):
        data, ctx = tmp(self), tmp(self)
        pair(data, "pub")
        pair(ctx / "detect", "priv", attack=["T7000"])
        code, doc, _ = inproc(["coverage", "--data", data, "--context", ctx])
        self.assertEqual([r["technique"] for r in doc["data"]["counted"]], ["T1000"])
        self.assertIn({"rule_id": "det.priv@1", "reason": "not approved"}, doc["data"]["uncounted"])   # nothing in the overlay is approved here
        self.assertTrue(doc["private"])
        code, doc, _ = inproc(["approve", "det.priv", "--by", "R", "--date", "2026-02-01", "--data", data, "--context", ctx])
        self.assertEqual((code, doc["error"]["code"]), (1, "rejected"))
        self.assertEqual(len(list((data / "decisions").iterdir())), 1)        # only the public rule's approval

    def test_a_private_fixture_can_fail_a_public_rule_and_never_supply_a_missing_kind(self):
        data, ctx = tmp(self), tmp(self)
        pair(data, "pub", quiet=False)
        put(ctx / "detect", make("fixture", "fix.private-miss", 1, rule_id="det.pub", expect="must_not_fire",
                                 event={"process": {"name": "other"}}))
        code, doc, _ = inproc(["coverage", "--data", data, "--context", ctx])
        self.assertEqual(doc["data"]["counted"], [])
        self.assertEqual(doc["data"]["uncounted"][0]["reason"], "no must_not_fire fixture")
        data2 = tmp(self)
        pair(data2, "pub")
        put(ctx / "detect", make("fixture", "fix.private-bad", 1, rule_id="det.pub", expect="must_fire", event={"x": 1}))
        code, doc, _ = inproc(["coverage", "--data", data2, "--context", ctx])
        self.assertEqual(doc["data"]["counted"], [])
        self.assertEqual(doc["data"]["uncounted"][0]["reason"], "a fixture is inconclusive")

    def test_a_private_key_the_public_folder_holds_too_leaves_both_out_with_a_note(self):
        data, ctx = tmp(self), tmp(self)
        pair(data, "same")
        pair(ctx / "detect", "same")
        code, doc, _ = inproc(["list", "--data", data, "--context", ctx])
        self.assertEqual(code, 3)
        self.assertTrue(any("duplicate id: det.same@1" in n for n in doc["notes"]))

    def test_catalogue_snapshots_in_the_overlay_serve_reference_checks_and_the_command_line_wins(self):
        body = {"schema": "library-catalogue/1", "library": "hunt", "version": "0.1.0", "vocab": {},
                "items": [{"id": "T1059.001", "sha256": sha256("one")}]}
        body["content_sha256"] = sha256(body)
        ctx = ctx_with(self, files={"catalogues/hunt.json": body})
        code, doc, _ = inproc(["get", "det.example-process-spawn", "--context", ctx])
        self.assertEqual(doc["data"]["staleness"], "stale")
        bad = ctx_with(self, files={"catalogues/hunt.json": "nope", "catalogues/bad.txt": "x"})
        code, doc, _ = inproc(["list", "--context", bad])
        self.assertEqual(code, 3)
        self.assertTrue(any("detect/catalogues/hunt.json" in n for n in doc["notes"]))
        self.assertFalse(any(str(bad) in n for n in doc["notes"]))

    def test_the_environment_names_the_private_folder(self):
        ctx = ctx_with(self, sources='sources = ["authentication"]\n')
        from .support import run_json
        code, doc, _ = run_json(["coverage"], judge=False, env={"FAMILY_PRIVATE_DIR": str(ctx)})
        self.assertEqual(doc["data"]["sources"], ["authentication"])
        self.assertTrue(doc["private"])


if __name__ == "__main__":
    unittest.main()
