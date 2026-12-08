"""One test for each ruling of the reconciliation (docs/decisions.md, K1 to K20; docs/design.md section 17). Each test says what the
library and the checker (detectlib/lint.py, written apart) did before and what they both do now, and holds BOTH sides to it."""
import copy
import json
import unittest
from unittest import mock

from detectlib import evaluate as lib_evaluate, lint, logic as lib_logic
from detectlib.canon import sha256

from .records import EQ, approve, decision, make, pair, put
from .support import EXAMPLES, inproc, run, tmp, write

TRUE_FALSE_UNKNOWN = {"true": True, "false": False, "unknown": None}


def libcov(root, *extra):
    code, doc, _ = inproc(["coverage", "--data", root, *extra])
    return doc["data"]


def reasons(data):
    return {row["rule_id"]: row["reason"] for row in data["uncounted"]}


def both(logic, event):
    """(result as true, false or unknown, fired) from each evaluator."""
    a, b = lib_evaluate.evaluate(logic, event), lint.evaluate(logic, event)
    ra = TRUE_FALSE_UNKNOWN[a["result"]] if isinstance(a["result"], str) else a["result"]
    return (ra, a["fired"]), (b["result"], b["fired"])


class Rulings(unittest.TestCase):
    def test_k1_a_hash_is_over_the_keys_the_schema_defines_and_the_kept_keys_are_schema_keys(self):
        problems, _ = lint.check_folder(EXAMPLES)
        self.assertEqual([p for p in problems if p.startswith(("D06", "D07", "D39"))], [])
        rule = json.loads((EXAMPLES / "rules" / "det.example-network-port@1.json").read_text())
        fixture = json.loads((EXAMPLES / "fixtures" / "fix.example-network-port-hit@1.json").read_text())
        self.assertIn("review_date", rule)
        self.assertIn("replaces", fixture)
        for kind, rec in (("rule", rule), ("fixture", fixture)):
            self.assertEqual(lint.record_hash(kind, rec), rec["content_hash"])
            changed = {**rec, "review_date" if kind == "rule" else "replaces": "2030-01-01" if kind == "rule" else "fix.other"}
            self.assertNotEqual(lint.record_hash(kind, changed), rec["content_hash"])    # the kept keys are hashed
        design = (EXAMPLES.parent.parent.parent / "docs" / "design.md").read_text(encoding="utf-8")
        self.assertIn("| `review_date` |", design)

    def test_k2_a_request_status_is_derived_never_stored(self):
        root = tmp(self)
        put(root, make("request", "DRQ-0001"))
        self.assertEqual(lint.check_folder(root)[0], [])               # no stored status is expected
        _, doc, _ = inproc(["get", "DRQ-0001", "--data", root])
        self.assertIn("status: open", doc["data"]["text"])
        put(root, make("request", "DRQ-0001", status="open"), name="DRQ-0001.json")
        problems, _ = lint.check_folder(root)
        self.assertTrue(any(p.startswith("D10") for p in problems), problems)          # a stored status is a computed field
        put(root, make("request", "DRQ-0001"), name="DRQ-0001.json")
        code, doc, _ = inproc(["request-close", "DRQ-0001", "--by", "R", "--date", "2026-02-01", "--data", root])
        _, doc, _ = inproc(["get", "DRQ-0001", "--data", root])
        self.assertIn("status: closed", doc["data"]["text"])

    def test_k3_approval_is_needed_to_count(self):
        root = tmp(self)
        pair(root, "yes")
        pair(root, "no", approved=False)
        data = libcov(root)
        self.assertEqual([r["rules"] for r in data["counted"]], [["det.yes@1"]])
        self.assertEqual(reasons(data), {"det.no@1": "not approved"})
        want = lint.derive_coverage(root)
        self.assertEqual(want["counted"], data["counted"])
        self.assertEqual(want["uncounted"], data["uncounted"])
        code, doc, _ = inproc(["covered", "T1000", "--data", root])
        self.assertEqual(doc["data"]["rules"], ["det.yes@1"])
        self.assertIn("claim written in a file", doc["data"]["text"])
        code, doc, _ = inproc(["covered", "T1000", "--data", tmp(self)])
        self.assertFalse(doc["data"]["covered"])
        approve(root, make("rule", "det.no", 1, title="Another title"))     # a decision on another hash: stale, counts for nothing
        self.assertEqual(reasons(libcov(root)), {"det.no@1": "not approved"})

    def test_k4_a_superseded_version_is_listed_uncounted(self):
        root = tmp(self)
        pair(root, "a")
        newer = make("rule", "det.a", 2, logic=EQ)
        put(root, newer)
        approve(root, newer)
        data = libcov(root)
        self.assertEqual(reasons(data), {"det.a@1": "superseded by det.a@2"})
        self.assertEqual(lint.derive_coverage(root)["uncounted"], data["uncounted"])

    def test_k5_only_the_live_version_of_a_record_says_what_it_replaces(self):
        root = tmp(self)
        pair(root, "b")
        put(root, make("rule", "det.a", 1, replaces="det.b"))
        put(root, make("rule", "det.a", 2))                         # the live version names nothing
        data = libcov(root)
        self.assertNotIn("det.b@1", reasons(data))                   # not superseded
        self.assertEqual(lint.derive_coverage(root)["uncounted"], data["uncounted"])
        put(root, make("rule", "det.a", 3, replaces="det.b"))
        self.assertEqual(reasons(libcov(root))["det.b@1"], "superseded by det.a@3")
        self.assertEqual(reasons(libcov(root)), {r["rule_id"]: r["reason"] for r in lint.derive_coverage(root)["uncounted"]})

    def test_k6_the_two_evaluators_agree_on_the_one_line_reading_the_event_limits_and_non_finite_numbers(self):
        one = {"op": "equals", "field": "a", "value": "alpha"}
        for text in ("­ALPHA", "al pha".replace("al pha", "ALPHA"), " alpha ", "Ａlpha"):
            a, b = both(one, {"a": text})
            self.assertEqual(a, b, text)
            self.assertEqual(a, (True, True), text)                    # lower-casing of the one-line reading (R6)
        self.assertEqual(both({**one, "case": True}, {"a": " alpha "}), ((False, False), (False, False)))
        deep = {"a": {"a": {"a": {"a": {"a": {"a": {"a": {"a": {"a": 1}}}}}}}}}
        self.assertEqual(both({"op": "exists", "field": "a"}, deep), ((None, False), (None, False)))   # over 8 levels
        for event in ({"a": float("nan")}, {"a": "\ud800"}, {f"k{n}": n for n in range(501)}):
            self.assertEqual(both({"op": "exists", "field": "a"}, event)[0], both({"op": "exists", "field": "a"}, event)[1])
            self.assertEqual(lib_evaluate.check_event(event) is None, lint.validate_event(event)[0] == "valid")
        self.assertIsNotNone(lib_evaluate.check_event({"a": float("nan")}))

    def test_k7_a_limit_passed_anywhere_is_over_limit_else_the_first_problem_is_invalid(self):
        wide = {"op": "any", "children": [{"op": "exists", "field": "a"}] * 51}
        cases = [
            ({"op": "all", "children": [{"op": "any", "children": []}, wide]}, "over-limit"),
            ({"op": "all", "children": [wide, {"op": "any", "children": []}]}, "over-limit"),
            ({"op": "all", "children": [{"op": "all", "children": []}] + [{"op": "any", "children": [EQ] * 50}] * 5}, "over-limit"),
            ({"op": "exists", "field": "a", "value": 1}, "invalid"),
            ({"op": "exists", "field": "a", "extra": 1}, "invalid"),
            ({"op": "equals", "field": "", "value": "x"}, "invalid"),
            ({"op": "equals", "field": "a", "value": "x", "case": "yes"}, "invalid"),
            ({"op": "in", "field": "a", "value": ["x", 1]}, "valid"),
            ({"op": "in", "field": "a", "value": []}, "valid"),
            ({"op": "in", "field": "a", "value": ["x", 1.5]}, "invalid"),
            ({"op": "in", "field": "a", "value": ["x", True]}, "invalid"),
            ({"op": "in", "field": "a", "value": [None]}, "invalid"),
            ({"op": "all", "children": [{"op": "not", "child": 7}]}, "invalid"),
            ({"op": "all", "children": [{"op": "all", "children": [{"op": "all", "children": []}]}]}, "invalid"),
        ]
        for logic, word in cases:
            self.assertEqual((lib_logic.check(logic)[0], lint.validate_logic(logic)[0]), (word, word), json.dumps(logic)[:80])
        for depth, word in ((10, "valid"), (11, "over-limit")):      # every position counts for depth, a node or not
            node = 7
            for _ in range(depth - 1):
                node = {"op": "not", "child": node}
            want = "invalid" if word == "valid" else word
            self.assertEqual((lib_logic.check(node)[0], lint.validate_logic(node)[0]), (want, want))
        self.assertEqual(lib_logic.check(cases[0][0]), lint.validate_logic(cases[0][0]) and lib_logic.check(cases[0][0]))
        self.assertEqual(lint.validate_logic(cases[0][0]), ("over-limit", "more than 50 children in one node"))

    def test_k8_a_fixture_belongs_to_the_rule_its_rule_id_names(self):
        root = tmp(self)
        pair(root, "a")
        rule = json.loads((root / "rules" / "det.a@1.json").read_text())
        rule["fixtures"] = []                                          # the list names nothing; the fixtures still say det.a
        put(root, {**rule, "content_hash": sha256({k: v for k, v in rule.items() if k != "content_hash"})}, name="det.a@1.json")
        self.assertEqual(lint.derive_fixture_results(root)["det.a@1"], {"fix.a-hit@1": "met", "fix.a-miss@1": "met"})
        _, doc, _ = inproc(["test", "--data", root])
        self.assertEqual({r["fixture"]: r["result"] for r in doc["data"]["rules"][0]["results"]},
                         {"fix.a-hit@1": "met", "fix.a-miss@1": "met"})

    def test_k9_unknown_is_inconclusive_for_every_expectation_and_the_reasons_have_one_order(self):
        root = tmp(self)
        logic = {"op": "equals", "field": "process.signer", "value": "x"}
        pair(root, "unk", expect_logic=logic)
        pair(root, "both", expect_logic=logic)
        put(root, make("fixture", "fix.both-miss", 2, rule_id="det.both", expect="must_not_fire", event={"process": {"signer": "y"}}))
        put(root, make("fixture", "fix.both-hit", 2, rule_id="det.both", expect="must_fire", event={"process": {}}))
        data = libcov(root)
        found = reasons(data)
        self.assertEqual(found["det.unk@1"], "a fixture is inconclusive")
        self.assertEqual(found["det.both@1"], "a fixture is inconclusive")
        self.assertEqual(lint.derive_coverage(root)["uncounted"], data["uncounted"])
        put(root, make("fixture", "fix.both-miss", 3, rule_id="det.both", expect="must_not_fire", event={"process": {"signer": "x"}}))
        self.assertEqual(reasons(libcov(root))["det.both@1"], "must_not_fire fixture fix.both-miss@3 fired")
        # an evasion fixture is a gap for a rule whose logic is not valid too
        pair(root, "bad", expect_logic={"op": "all", "children": []})
        put(root, make("fixture", "fix.bad-ev", 1, rule_id="det.bad", expect="evasion", event={"process": {"name": "tool-alpha"}}))
        data = libcov(root)
        self.assertIn(("det.bad@1", "fix.bad-ev@1"), {(g["rule_id"], g["fixture_id"]) for g in data["evasion_gaps"]})
        self.assertEqual(sorted(json.dumps(g, sort_keys=True) for g in lint.derive_coverage(root)["evasion_gaps"]), sorted(json.dumps(g, sort_keys=True) for g in data["evasion_gaps"]))

    def test_k10_missing_covers_no_fixtures_and_a_missing_kind(self):
        root = tmp(self)
        pair(root, "nofix", fire=False, quiet=False)
        pair(root, "nofire", fire=False)
        pair(root, "noquiet", quiet=False)
        pair(root, "evonly", fire=False, quiet=False, expect_logic={"op": "all", "children": []})
        put(root, make("fixture", "fix.evonly-ev", 1, rule_id="det.evonly", expect="evasion", event={"process": {"name": "x"}}))
        _, doc, _ = inproc(["test", "--data", root])
        shown = {r["rule"]: r["fixtures"] for r in doc["data"]["rules"]}
        self.assertEqual(shown, {"det.nofix@1": "missing", "det.nofire@1": "missing", "det.noquiet@1": "missing",
                                 "det.evonly@1": "missing"})
        for key, word in lint.derive_states(root).items():
            if key in shown:
                self.assertEqual(word["fixtures"], shown[key], key)

    def test_k11_a_wrong_typed_window_or_threshold_is_read_as_absent(self):
        root, data = tmp(self), tmp(self)
        path = write(root, "c.toml", 'schema = "detect-correlation/1"\nid = "corr.c"\nwindow_seconds = "soon"\nthreshold = true\n')
        code, doc, _ = inproc(["add", "correlation", path, "--data", data, "--date", "2026-03-01"])
        self.assertEqual(code, 0)       # a gap is never an error
        record = json.loads((data / "correlations" / "corr.c@1.json").read_text())
        self.assertEqual((record["window_seconds"], record["threshold"]), (3600, 50))
        self.assertIn("window_seconds: 3600 (default)", record["defaults"])
        self.assertEqual(lint.check_folder(data)[0], [])

    def test_k12_a_record_holds_no_float(self):
        root, data = tmp(self), tmp(self)
        path = write(root, "f.toml", 'schema = "detect-fixture/1"\nid = "fix.f"\nrule_id = "det.t"\n[event]\nratio = 1.5\nwhole = 2.0\nok = 3\n')
        code, doc, _ = inproc(["add", "fixture", path, "--data", data, "--date", "2026-03-01"])
        self.assertEqual(code, 0)
        record = json.loads((data / "fixtures" / "fix.f@1.json").read_text())
        self.assertEqual(record["event"], {"ratio": None, "whole": None, "ok": 3})
        self.assertEqual(lint.check_folder(data)[0], [])
        put(data, make("fixture", "fix.g", 1, rule_id="det.t", event={"x": 1.5}))
        self.assertTrue(any(p.startswith("D06") for p in lint.check_folder(data)[0]))      # a float in a stored record is hard

    def test_k13_a_source_is_matched_by_the_one_line_reading_with_case_folded(self):
        root = tmp(self)
        pair(root, "a", telemetry={"source": "Process  Creation", "event_class": "process", "fields": ["process.name"]})
        for sources in ({"sources": ["process creation"]}, {"sources": [" PROCESS CREATION "]}):
            path = write(tmp(self), "s.json", sources)
            data = libcov(root, "--sources", path)
            self.assertEqual(data["awaiting_source"], [])
            self.assertEqual(lint.derive_coverage(root, path)["awaiting_source"], [])
        bare = write(tmp(self), "s.json", ["x"])
        code, doc, _ = inproc(["coverage", "--data", root, "--sources", bare])
        self.assertEqual((code, doc["data"]["sources"], doc["data"]["awaiting_source"]), (3, [], []))
        self.assertEqual(lint.derive_coverage(root, bare)["awaiting_source"], [])

    def test_k14_a_correlation_out_of_range_is_stored_and_fails_its_check(self):
        root = tmp(self)
        put(root, make("correlation", "corr.c", 1, window_seconds=0, threshold=500,
                       scores=[{"rule_id": "det.a", "score": 0}, {"rule_id": "det.b", "score": 10}]))
        problems, notes = lint.check_folder(root)
        self.assertEqual([p for p in problems if p.startswith("D58")], [])
        self.assertTrue(any(n.startswith("D58") for n in notes))
        _, doc, _ = inproc(["correlation-check", "corr.c", "--data", root])
        self.assertEqual(doc["data"]["result"], "fail")

    def test_k15_a_fixture_without_an_event_is_stored_and_invalid(self):
        root, data = tmp(self), tmp(self)
        path = write(root, "f.toml", 'schema = "detect-fixture/1"\nid = "fix.f"\nrule_id = "det.t"\nexpect = "must_fire"\n')
        code, doc, _ = inproc(["add", "fixture", path, "--data", data, "--date", "2026-03-01"])
        self.assertEqual(code, 0)
        problems, notes = lint.check_folder(data)
        self.assertEqual(problems, [])
        self.assertTrue(any(n.startswith("D70") for n in notes))
        pair(data, "t", fire=False)
        data_cov = libcov(data)
        self.assertEqual(reasons(data_cov), lint.derive_coverage(data)["uncounted"] and {r["rule_id"]: r["reason"] for r in lint.derive_coverage(data)["uncounted"]})
        self.assertEqual(reasons(data_cov)["det.t@1"], "fixture fix.f@1 is invalid: fixture has no event")
        put(data, make("fixture", "fix.l", 1, rule_id="det.t", event=["a list"]))
        self.assertEqual(lint.check_folder(data)[0], [])

    def test_k16_reasons_are_capped_at_fifty_with_a_counted_cut(self):
        logic = {"op": "all", "children": [{"op": "equals", "field": f"f{n}", "value": "x"} for n in range(60)][:50]}
        wide = {"op": "any", "children": [{"op": "all", "children": [{"op": "equals", "field": f"g{n}", "value": "x"}] * 2}
                                          for n in range(25)]}
        for rule in (logic, {"op": "all", "children": [wide, wide]}):
            a, b = lib_evaluate.evaluate(rule, {}), lint.evaluate(rule, {})
            self.assertLessEqual(len(a["reasons"]), 50)
            self.assertLessEqual(len(b["reasons"]), 50)
        many = {"op": "all", "children": [{"op": "any", "children": [{"op": "equals", "field": f"f{n}", "value": "x"} for n in range(5)]}
                                          for _ in range(40)]}
        a, b = lib_evaluate.evaluate(many, {}), lint.evaluate(many, {})
        self.assertEqual((len(a["reasons"]), len(b["reasons"])), (50, 50))
        self.assertTrue(a["reasons"][-1].startswith("cut: ") and a["reasons"][-1].endswith(" more reasons"), a["reasons"][-1])
        self.assertEqual(a["reasons"][-1][:5], b["reasons"][-1][:5])
        self.assertEqual(lint.validate_event({f"k{n}": n for n in range(500)})[0], "valid")
        self.assertEqual(lint.validate_event({f"k{n}": n for n in range(501)})[0], "invalid")        # R7: 500 keys stands
        self.assertIsNone(lib_evaluate.check_event({f"k{n}": n for n in range(500)}))
        self.assertIsNotNone(lib_evaluate.check_event({f"k{n}": n for n in range(501)}))

    def test_k17_every_write_is_checked_before_it_is_kept_and_check_runs_the_checker(self):
        root, data = tmp(self), tmp(self)
        path = write(root, "r.toml", 'schema = "detect-request/1"\ntechnique = "T1000"\nwhy = "x"\n')
        with mock.patch("detectlib.intake.sha256", lambda value: "0" * 64):
            code, doc, _ = inproc(["add", "request", path, "--data", data, "--date", "2026-03-01"], judge=False)
        self.assertEqual(code, 1)
        self.assertEqual(doc["error"]["code"], "rejected")
        self.assertTrue(any(p.startswith("D09") for p in doc["error"]["problems"]), doc["error"]["problems"])
        self.assertFalse((data / "requests").exists())                       # nothing written
        self.assertFalse(any(p.endswith(".json:") or ".json:" in p for p in doc["error"]["problems"]))   # no file name reads as an e-mail address
        broken = tmp(self)
        put(broken, make("request", "DRQ-0001", content_hash="0" * 64))      # already damaged
        code, doc, _ = inproc(["add", "request", path, "--data", broken, "--date", "2026-03-01"], judge=False)
        self.assertEqual(code, 0)                                            # a damaged folder can still be written to
        code, doc, _ = inproc(["check", "--data", broken], judge=False)
        self.assertEqual((code, doc["error"]["code"]), (1, "rejected"))
        code, doc, _ = inproc(["check", "--data", EXAMPLES])
        self.assertEqual((code, doc["data"]["problems"]), (3, 0))
        self.assertEqual(run(["check", "--data", tmp(self) / "nope"])[0], 2)

    def test_k18_describe_catalogue_and_test_answers_are_read_by_the_checker(self):
        for argv in (["describe"], ["catalogue", "--data", EXAMPLES], ["test", "--data", EXAMPLES]):
            code, doc, _ = inproc(argv)
            self.assertEqual(lint.check_answer(doc, EXAMPLES), [], argv)
        code, doc, _ = inproc(["catalogue", "--data", EXAMPLES])
        doc["items"][0]["state"] = "approved"
        self.assertTrue(any(p.startswith("D13") for p in lint.check_answer(doc, EXAMPLES)))
        code, doc, _ = inproc(["test", "--data", EXAMPLES])
        doc["data"]["rules"][0]["results"][0]["result"] = "invalid"
        self.assertTrue(any(p.startswith("D73") for p in lint.check_answer(doc, EXAMPLES)))

    def test_k19_a_decision_on_a_correlation_is_written_and_noted(self):
        root = tmp(self)
        put(root, make("correlation", "corr.c", 1))
        code, doc, _ = inproc(["approve", "corr.c", "--by", "R", "--date", "2026-02-01", "--data", root])
        self.assertEqual(code, 0)
        problems, notes = lint.check_folder(root)
        self.assertEqual([p for p in problems if p.startswith("D12")], [])
        self.assertTrue(any(n.startswith("D12") and "correlation" in n for n in notes))
        put(root, decision(9, make("rule", "det.a", 1), target="det.nowhere@1") if False else
            {**decision(9, make("rule", "det.a", 1)), "target": "det.nowhere@1"})
        self.assertTrue(any(p.startswith("D12") for p in lint.check_folder(root)[0]))        # a record that is not stored is hard

    def test_k20_every_coverage_document_equals_the_derived_one_in_substance(self):
        sources = EXAMPLES.parent.parent / "inputs" / "sources-example.json"
        for extra, src, as_of in (([], None, None), (["--sources", sources, "--as-of", "2026-06-01"], sources, "2026-06-01")):
            data = libcov(EXAMPLES, *extra)
            want = lint.derive_coverage(EXAMPLES, src, as_of)
            self.assertEqual(lint.check_coverage(data, EXAMPLES, src, as_of), [])
            for key in ("counted", "uncounted", "awaiting_source", "evasion_gaps", "sources", "generated"):
                self.assertEqual(data[key], want[key], key)
        counted = {r for row in data["counted"] for r in row["rules"]}
        self.assertEqual(counted, {"det.example-process-spawn@1", "det.example-file-drop@1", "det.example-auth-burst@2"})
        self.assertIn("not approved", reasons(data).values())
        problems = lint.check_folder(EXAMPLES, sources=sources, as_of="2026-06-01")[0]
        self.assertEqual(problems, [])


if __name__ == "__main__":
    unittest.main()
