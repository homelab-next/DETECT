"""The read commands over the shipped examples: describe, template, get, list, gaps, catalogue, and the command line itself."""
import json
import unittest

from .support import REPO, inproc, run, run_json, tmp


class Read(unittest.TestCase):
    def test_describe_reads_no_data_folder_and_lists_every_command_and_tool(self):
        code, doc, _ = run_json(["describe"], cwd=tmp(self))
        self.assertEqual(code, 0)
        self.assertEqual([t["name"] for t in doc["tools"]], ["detect_coverage", "detect_covered", "detect_describe", "detect_find",
                                                             "detect_gaps", "detect_get", "detect_list"])
        self.assertEqual({c["name"] for c in doc["commands"]}, {"describe", "catalogue", "get", "list", "gaps", "template", "test",
                         "coverage", "covered", "correlation-check", "check", "scenarios", "add", "approve", "reject", "request-close"})
        for schema in ("detect-rule/1", "detect-fixture/1", "detect-correlation/1", "detect-request/1", "detect-decision/1",
                       "detect-coverage/1"):
            self.assertIn(schema, doc["schemas"])
        self.assertEqual(doc["vocab"]["states"], ["draft", "approved-stated", "rejected-stated", "superseded"])
        self.assertEqual([w["word"] for w in doc["vocab"]["status"]], ["skeleton", "drafted", "reviewed", "tested"])
        self.assertEqual(doc["limits"]["logic"], {"depth": 10, "children": 50, "conditions": 200, "text": 1000, "in_entries": 200})

    def test_template_for_each_kind_reads_no_data_folder_and_the_kinds_are_added_back(self):
        for kind in ("rule", "fixture", "correlation", "request"):
            code, doc, _ = inproc(["template", kind, "--data", "/nonexistent"])
            self.assertEqual(code, 0)
            self.assertIn(f"schema = \"detect-{kind}/1\"", doc["data"]["text"])
        code, doc, _ = inproc(["template", "decision"])
        self.assertEqual((code, doc["error"]["code"]), (2, "unknown-argument"))

    def test_a_filled_template_is_added_and_counts_nothing_until_its_events_pass(self):
        root, data = tmp(self), tmp(self)
        for kind in ("rule", "fixture", "correlation", "request"):
            code, doc, _ = inproc(["template", kind])
            (root / f"{kind}.toml").write_text(doc["data"]["text"])
            code, doc, _ = inproc(["add", kind, root / f"{kind}.toml", "--data", data, "--date", "2026-03-01"])
            self.assertIn(code, (0, 3), kind)
            self.assertEqual(doc["data"]["stored"], 1)

    def test_get_sections_and_missing_sections(self):
        code, doc, _ = inproc(["get", "det.example-process-spawn", "--section", "logic"])
        self.assertTrue(doc["data"]["text"].startswith("all\n  equals process.name"))
        code, doc, _ = inproc(["get", "det.example-process-spawn", "--section", "nope"])
        self.assertEqual((code, doc["error"]["code"]), (2, "unknown-section"))
        code, doc, _ = inproc(["get", "det.example-over-limit", "--section", "logic"])
        self.assertIn("over-limit: more than 50 children in one node", doc["data"]["text"])
        self.assertEqual(doc["data"]["check"]["uncounted"], "rule has over-limit logic: more than 50 children in one node")
        code, doc, _ = inproc(["get", "fix.example-process-spawn-hit", "--section", "event"])
        self.assertIn("process.parent.name = launcher-main", doc["data"]["text"])

    def test_a_bare_id_is_the_highest_version_and_a_key_names_one(self):
        code, doc, _ = inproc(["get", "det.example-auth-burst"])
        self.assertEqual(doc["data"]["id"], "det.example-auth-burst@2")
        code, doc, _ = inproc(["get", "det.example-auth-burst@1"])
        self.assertEqual(doc["data"]["state"], "superseded")
        self.assertTrue(any("superseded: det.example-auth-burst@2 replaces" in n for n in doc["notes"]))

    def test_unknown_ids_are_exit_2_with_the_nearest_valid_ones(self):
        code, doc, _ = inproc(["get", "det.example-process-spwan"])
        self.assertEqual((code, doc["error"]["code"]), (2, "unknown-id"))
        self.assertIn("det.example-process-spawn", doc["error"]["nearest"][0])
        code, doc, _ = inproc(["get", "not a token!"])
        self.assertEqual(doc["error"]["code"], "bad-input")

    def test_list_filters(self):
        code, doc, _ = inproc(["list", "--kind", "rule", "--state", "rejected-stated"])
        self.assertEqual([r["id"] for r in doc["data"]["items"]], ["det.example-wrong-fixture@1"])
        code, doc, _ = inproc(["list", "--kind", "request", "--limit", "2"])
        self.assertEqual((len(doc["data"]["items"]), doc["data"]["more"], doc["cut"]), (2, 1, True))
        code, doc, _ = inproc(["list", "--kind", "nope"])
        self.assertEqual((code, doc["error"]["code"]), (2, "bad-input"))
        code, doc, _ = inproc(["list", "--limit", "x"])
        self.assertEqual(code, 2)
        rules = inproc(["list", "--kind", "rule"])[1]["data"]["items"]
        row = next(r for r in rules if r["id"] == "det.example-signer-missing@1")
        self.assertEqual((row["fixtures"], row["logic"], row["counts"], row["severity"]), ("fail", "valid", False, "medium"))

    def test_review_due_is_judged_only_against_an_as_of_date(self):
        data = tmp(self)
        from .records import make, put
        put(data, make("rule", "det.a", 1, review_date="2026-01-01"))
        code, doc, _ = inproc(["get", "det.a", "--data", data])
        self.assertEqual(doc["data"]["flags"], [])
        self.assertIn("review-due was not checked: no as-of date was given", doc["notes"])
        code, doc, _ = inproc(["get", "det.a", "--data", data, "--as-of", "2026-06-01"])
        self.assertEqual(doc["data"]["flags"], ["review-due"])
        self.assertIn("record det.a@1 is review-due (review_date 2026-01-01 before as-of 2026-06-01)", doc["data"]["gaps"])
        code, doc, _ = inproc(["gaps", "--data", data, "--as-of", "2026-06-01"])
        self.assertEqual(code, 0)
        code, doc, _ = inproc(["gaps", "--as-of", "June"])
        self.assertEqual(code, 2)

    def test_a_gap_alone_is_exit_0_and_the_examples_gaps_are_the_designs_words(self):
        code, doc, _ = inproc(["gaps"])
        self.assertEqual(code, 0)
        said = {g for row in doc["data"]["items"] for g in row["gaps"]}
        self.assertIn("does not count: no must_not_fire fixture", said)
        self.assertIn("request is open", said)
        self.assertIn("rule has invalid logic: empty any node at logic", said)

    def test_the_catalogue_lists_every_record_with_a_hash_and_is_the_same_bytes_twice(self):
        a = run(["catalogue", "--json"])
        b = run(["catalogue", "--json"])
        self.assertEqual(a, b)
        doc = json.loads(a[1])
        self.assertEqual(doc["schema"], "library-catalogue/1")
        ids = [i["id"] for i in doc["items"]]
        self.assertIn("det.example-process-spawn@1", ids)
        self.assertIn("DEC-0001", ids)
        self.assertEqual(a[0], 0)

    def test_a_command_line_that_cannot_be_read_is_unknown_argument_never_a_traceback(self):
        for argv in (["bogus"], ["get"], ["list", "--nope"], ["coverage", "--as-of"], []):
            code, out, err = run([*argv, "--json"])
            self.assertEqual(code, 2, argv)
            self.assertNotIn("Traceback", out + err)
        code, out, err = run(["get", "x", "--json", "--wrong"])
        self.assertEqual(json.loads(out)["error"]["code"], "unknown-argument")

    def test_the_text_forms_of_the_read_commands(self):
        for argv in (["list"], ["gaps"], ["coverage"], ["covered", "T1059"], ["test"], ["get", "det.example-file-drop"],
                     ["correlation-check", "corr.example-broken"], ["template", "rule"], ["check"], ["scenarios"], ["describe"]):
            code, out, err = run(argv)
            self.assertEqual(code, 3 if argv == ["check"] else 0, argv)       # the examples hold odd things on purpose
            self.assertNotIn("Traceback", out + err)
            self.assertTrue(out.strip())
            self.assertFalse(any(ord(c) < 32 and c not in "\n\t" for c in out))
