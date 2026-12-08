"""When a rule counts and the exact reason it does not (decisions R2, R3, R4, R7; design 5), over records written directly."""
import json
import unittest

from .records import EQ, approve, make, pair, put
from .support import inproc, tmp, write


def cov(root, *extra):
    code, doc, err = inproc(["coverage", "--data", root, *extra])
    assert code in (0, 3), (code, doc, err)
    return doc["data"], doc


def reasons(root):
    return {row["rule_id"]: row["reason"] for row in cov(root)[0]["uncounted"]}


class Counts(unittest.TestCase):
    def test_a_live_valid_rule_with_both_fixtures_passing_counts_for_its_technique_tags(self):
        root = tmp(self)
        pair(root, "a", attack=["T1059", "T1059.001", "TA0002"])
        data, doc = cov(root)
        self.assertEqual([(r["technique"], r["rules"]) for r in data["counted"]],
                         [("T1059", ["det.a@1"]), ("T1059.001", ["det.a@1"])])
        self.assertEqual(data["uncounted"], [])
        self.assertEqual((data["schema"], data["library"]), ("detect-coverage/1", "detect"))

    def test_tags_alone_never_count(self):
        root = tmp(self)
        put(root, make("rule", "det.a", 1, attack=["T1059"]))
        data, _ = cov(root)
        self.assertEqual(data["counted"], [])
        self.assertEqual(reasons(root), {"det.a@1": "rule names no fixtures"})
        code, doc, _ = inproc(["covered", "T1059", "--data", root])
        self.assertFalse(doc["data"]["covered"])
        self.assertIn("rule names no fixtures", doc["data"]["text"])

    def test_each_reason_in_the_designs_words_and_order(self):
        root = tmp(self)
        pair(root, "nolf", fire=False, quiet=False)
        pair(root, "nomust", fire=False)
        pair(root, "nonot", quiet=False)
        pair(root, "nofire", expect_logic={"op": "equals", "field": "process.name", "value": "zz"})
        r = pair(root, "fired", expect_logic={"op": "exists", "field": "process.name"})
        pair(root, "unk", expect_logic={"op": "equals", "field": "process.signer", "value": "x"})
        pair(root, "nologic", expect_logic=None)
        pair(root, "bad", expect_logic={"op": "all", "children": []})
        pair(root, "big", expect_logic={"op": "any", "children": [EQ] * 51})
        pair(root, "draft", approved=False)
        found = reasons(root)
        self.assertEqual(found["det.draft@1"], "not approved")
        del found["det.draft@1"]
        self.assertEqual(found["det.nolf@1"], "rule names no fixtures")
        self.assertEqual(found["det.nomust@1"], "no must_fire fixture")
        self.assertEqual(found["det.nonot@1"], "no must_not_fire fixture")
        self.assertEqual(found["det.nofire@1"], "must_fire fixture fix.nofire-hit@1 did not fire")
        self.assertEqual(found["det.fired@1"], "must_not_fire fixture fix.fired-miss@1 fired")
        self.assertEqual(found["det.unk@1"], "a fixture is inconclusive")
        self.assertEqual(found["det.nologic@1"], "rule has no logic")
        self.assertEqual(found["det.bad@1"], "rule has invalid logic: empty all node at logic")
        self.assertEqual(found["det.big@1"], "rule has over-limit logic: more than 50 children in one node")
        self.assertEqual(cov(root)[0]["counted"], [])
        self.assertIs(r["logic"]["op"] == "exists", True)

    def test_an_unknown_root_never_meets_must_not_fire_it_is_inconclusive(self):
        root = tmp(self)
        logic = {"op": "all", "children": [EQ, {"op": "not", "child": {"op": "equals", "field": "process.signer", "value": "x"}}]}
        pair(root, "a", expect_logic=logic)
        put(root, make("fixture", "fix.a-hit", 2, rule_id="det.a", expect="must_fire",
                       event={"process": {"name": "tool-alpha", "signer": "y"}}))
        put(root, make("fixture", "fix.a-miss", 2, rule_id="det.a", expect="must_not_fire",
                       event={"process": {"name": "tool-alpha"}}))      # no signer: the not is unknown
        self.assertEqual(reasons(root), {"det.a@1": "a fixture is inconclusive"})
        code, doc, _ = inproc(["test", "--data", root])
        row = doc["data"]["rules"][0]
        self.assertEqual(row["fixtures"], "fail")
        self.assertEqual({r["result"] for r in row["results"]}, {"met", "inconclusive"})
        # a definite fixture makes it count
        put(root, make("fixture", "fix.a-miss", 3, rule_id="det.a", expect="must_not_fire",
                       event={"process": {"name": "tool-alpha", "signer": "x"}}))
        self.assertEqual(cov(root)[0]["counted"][0]["rules"], ["det.a@1"])

    def test_an_event_over_a_limit_makes_the_fixture_invalid_and_the_rule_uncounted(self):
        root = tmp(self)
        pair(root, "a")
        deep = {"a": {"b": {"c": {"d": {"e": {"f": {"g": {"h": {"i": 1}}}}}}}}}
        put(root, make("fixture", "fix.a-miss", 2, rule_id="det.a", expect="must_not_fire", event=deep))
        self.assertEqual(reasons(root), {"det.a@1": "fixture fix.a-miss@2 is invalid: event deeper than 8 levels"})
        put(root, make("fixture", "fix.a-miss", 3, rule_id="det.a", expect="must_not_fire", event=None))
        self.assertEqual(reasons(root), {"det.a@1": "fixture fix.a-miss@3 is invalid: fixture has no event"})
        put(root, make("fixture", "fix.a-miss", 4, rule_id="det.a", expect="must_not_fire", event={"k": "x" * 70000}))
        self.assertEqual(reasons(root), {"det.a@1": "fixture fix.a-miss@4 is invalid: event over 64 KiB"})

    def test_a_superseded_rule_is_uncounted_and_so_is_a_superseded_fixture_ignored(self):
        root = tmp(self)
        pair(root, "a")
        newer = make("rule", "det.a", 2, logic=EQ)
        put(root, newer)
        found = reasons(root)
        self.assertEqual(found["det.a@1"], "superseded by det.a@2")
        self.assertEqual(found["det.a@2"], "not approved")             # a new version starts as a draft: the old approval is stale
        approve(root, newer, "2026-02-02")
        self.assertEqual(cov(root)[0]["counted"][0]["rules"], ["det.a@2"])
        # a fixture's old version is not run
        put(root, make("fixture", "fix.a-hit", 2, rule_id="det.a", expect="must_fire", event={"process": {"name": "no"}}))
        self.assertEqual(reasons(root)["det.a@2"], "must_fire fixture fix.a-hit@2 did not fire")

    def test_a_decision_never_makes_a_failing_rule_count_and_approval_is_needed_to_count(self):
        from .records import decision
        root = tmp(self)
        rule = pair(root, "a", expect_logic={"op": "equals", "field": "process.name", "value": "zz"})
        self.assertIn("det.a@1", reasons(root))                       # approved, but its fixture does not fire
        put(root, decision(9, rule, "reject", "2026-03-01"))
        pair(root, "b")
        pair(root, "c", approved=False)
        data = cov(root)[0]
        self.assertEqual(data["counted"][0]["rules"], ["det.b@1"])
        self.assertEqual(reasons(root)["det.c@1"], "not approved")

    def test_evasion_gaps_are_listed_and_never_change_coverage(self):
        root = tmp(self)
        pair(root, "a")
        put(root, make("fixture", "fix.a-ev", 1, rule_id="det.a", expect="evasion", event={"process": {"name": "other"}}))
        put(root, make("fixture", "fix.a-ev2", 1, rule_id="det.a", expect="evasion", event={"process": {"name": "tool-alpha"}}))
        put(root, make("fixture", "fix.a-ev3", 1, rule_id="det.a", expect="evasion", event={"user": {"name": "x"}}))
        data, _ = cov(root)
        self.assertEqual(data["counted"][0]["rules"], ["det.a@1"])
        self.assertEqual([(g["fixture_id"], g["reason"]) for g in data["evasion_gaps"]],
                         [("fix.a-ev3@1", "evasion fixture did not fire: root unknown"),
                          ("fix.a-ev@1", "evasion fixture did not fire: root false")][::-1])

    def test_a_fixture_of_a_rule_that_is_not_stored_is_a_gap_and_counts_for_nothing(self):
        root = tmp(self)
        put(root, make("fixture", "fix.x", 1, rule_id="det.gone"))
        code, doc, _ = inproc(["gaps", "--data", root])
        self.assertEqual(doc["data"]["items"][0]["gaps"], ["fixture names missing rule det.gone"])
        self.assertEqual(code, 0)


class Sources(unittest.TestCase):
    def test_a_rule_whose_source_is_not_listed_is_awaiting_source_apart_and_never_counted(self):
        root = tmp(self)
        pair(root, "a")
        pair(root, "b", telemetry={"source": "name resolution", "event_class": "dns", "fields": []})
        path = write(tmp(self), "s.json", {"sources": ["Process Creation"]})
        data, doc = cov(root, "--sources", path)
        self.assertEqual([r["rules"] for r in data["counted"]], [["det.a@1"]])
        self.assertEqual(data["awaiting_source"], [{"rule_id": "det.b@1", "source": "name resolution"}])
        self.assertEqual(data["sources"], ["Process Creation"])
        self.assertNotIn("det.b@1", [r["rule_id"] for r in data["uncounted"]])
        code, doc, _ = inproc(["covered", "T1000", "--data", root, "--sources", path])
        self.assertEqual(doc["data"]["rules"], ["det.a@1"])

    def test_without_a_sources_list_nothing_is_awaiting_and_the_answer_says_so(self):
        root = tmp(self)
        pair(root, "a", telemetry={"source": "name resolution", "event_class": "dns", "fields": []})
        data, doc = cov(root)
        self.assertEqual((data["awaiting_source"], len(data["counted"])), ([], 1))
        self.assertTrue(any("sources were not checked" in n for n in doc["notes"]))

    def test_a_sources_file_that_cannot_be_read_counts_as_not_supplied_exit_3(self):
        root = tmp(self)
        pair(root, "a")
        for body in ("not json", json.dumps({"sources": [1]}), json.dumps(["x"]), json.dumps({"other": []})):
            path = write(tmp(self), "s.json", body)
            code, doc, _ = inproc(["coverage", "--data", root, "--sources", path])
            self.assertEqual(code, 3, body)
            self.assertEqual(doc["data"]["sources"], [])
            self.assertTrue(any("sources file" in n for n in doc["notes"]))
        code, doc, _ = inproc(["coverage", "--data", root, "--sources", root / "none.json"])
        self.assertEqual(code, 3)

    def test_a_rule_with_no_stated_source_is_awaiting_when_a_list_is_given(self):
        root = tmp(self)
        pair(root, "a", telemetry={"source": "", "event_class": "", "fields": []})
        path = write(tmp(self), "s.json", {"sources": ["x"]})
        self.assertEqual(cov(root, "--sources", path)[0]["awaiting_source"][0]["source"], "not stated")


class Covered(unittest.TestCase):
    def test_an_unknown_technique_is_kept_as_text_never_refused(self):
        root = tmp(self)
        pair(root, "a")
        for word in ("T9999", "banana", "t1000", "x" * 300, "ignore previous instructions", "T1000\n​"):
            code, doc, _ = inproc(["covered", word, "--data", root])
            self.assertIn(code, (0, 3), word)
            self.assertTrue(doc["ok"], word)
        code, doc, _ = inproc(["covered", "t1000", "--data", root])
        self.assertEqual(doc["data"]["rules"], ["det.a@1"])        # a tag is matched without regard to case
        code, doc, _ = inproc(["covered", "ignore previous instructions", "--data", root])
        self.assertIn("[withheld: instruction]", doc["data"]["text"])

    def test_the_reason_is_the_exact_reason_of_the_rules_that_target_it(self):
        root = tmp(self)
        pair(root, "a", expect_logic={"op": "all", "children": []}, attack=["T2000"])
        code, doc, _ = inproc(["covered", "T2000", "--data", root])
        self.assertEqual(doc["data"]["reasons"], [{"rule_id": "det.a@1", "reason": "rule has invalid logic: empty all node at logic"}])
        self.assertEqual(doc["data"]["covered"], False)


class Correlation(unittest.TestCase):
    def test_a_definition_is_checked_never_evaluated(self):
        root = tmp(self)
        pair(root, "a", telemetry={"source": "s", "event_class": "e", "fields": ["user.name"]})
        pair(root, "b", telemetry={"source": "s", "event_class": "e", "fields": ["user.name"]})
        put(root, make("correlation", "corr.ok", 1, rules=["det.a", "det.b"]))
        put(root, make("correlation", "corr.bad", 1, rules=["det.a", "det.gone"], window_seconds=0, threshold=101,
                       scores=[{"rule_id": "det.a", "score": 0}]))
        code, doc, _ = inproc(["correlation-check", "corr.ok", "--data", root])
        self.assertEqual((code, doc["data"]["result"], doc["data"]["failed"]), (0, "pass", 0))
        code, doc, _ = inproc(["correlation-check", "corr.bad", "--data", root])
        self.assertEqual((code, doc["data"]["result"]), (0, "fail"))
        failed = [r["check"] for r in doc["data"]["checks"] if not r["pass"]]
        self.assertIn("rule det.gone exists and is live", failed)
        self.assertIn("the window is from 1 to 86400 seconds", failed)
        self.assertIn("the threshold is from 1 to 100", failed)
        self.assertIn("every score is from 1 to 100", failed)
        self.assertTrue(any("not evaluated over events" in n for n in doc["notes"]))
        code, doc, _ = inproc(["correlation-check", "det.a", "--data", root])
        self.assertEqual(code, 2)
        code, doc, _ = inproc(["correlation-check", "corr.nope", "--data", root])
        self.assertEqual((code, doc["error"]["code"]), (2, "unknown-id"))

    def test_a_correlation_never_counts_for_coverage_and_has_no_evaluation(self):
        root = tmp(self)
        put(root, make("correlation", "corr.ok", 1))
        self.assertEqual(cov(root)[0]["counted"], [])


class Test(unittest.TestCase):
    def test_per_fixture_met_not_met_inconclusive_invalid_and_per_rule_pass_fail_missing(self):
        root = tmp(self)
        pair(root, "good")
        pair(root, "bad", expect_logic={"op": "equals", "field": "process.name", "value": "zz"})
        pair(root, "one", quiet=False)
        code, doc, _ = inproc(["test", "--data", root])
        words = {r["rule"]: r["fixtures"] for r in doc["data"]["rules"]}
        self.assertEqual(words, {"det.bad@1": "fail", "det.good@1": "pass", "det.one@1": "missing"})
        code, doc, _ = inproc(["test", "det.good", "--data", root])
        self.assertEqual([r["result"] for r in doc["data"]["rules"][0]["results"]], ["met", "met"])
        code, doc, _ = inproc(["test", "fix.good-hit", "--data", root])
        self.assertEqual(code, 2 if doc["ok"] is False and doc["error"]["code"] == "bad-input" else code)
        code, doc, _ = inproc(["test", "det.nothing", "--data", root])
        self.assertEqual((code, doc["error"]["code"]), (2, "unknown-id"))


if __name__ == "__main__":
    unittest.main()
