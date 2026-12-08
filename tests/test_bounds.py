"""The limits, held in time and in size. The worst rule and the worst event inside the limits evaluate in well under a second; one
past a limit is stored whole, never evaluated, never counted. DETECT_BOUNDS=1 prints the measured numbers."""
import json
import os
import sys
import time
import unicodedata
import unittest

from detectlib import evaluate, logic
from .records import EQ, make, pair, put
from .support import inproc, tmp, write

PRINT = bool(os.environ.get("DETECT_BOUNDS"))
BUDGET = 1.0


def timed(fn):
    start = time.monotonic()
    out = fn()
    return out, time.monotonic() - start


def say(what, seconds):
    if PRINT:
        print(f"bounds: {what}: {seconds * 1000:.1f} ms", file=sys.stderr)


class Evaluator(unittest.TestCase):
    def test_200_text_conditions_with_1000_character_values_on_a_64_kib_field(self):
        needle = "a" * 999 + "b"
        children = [{"op": "any", "children": [{"op": op, "field": "t", "value": needle}
                                                for op in ("contains", "startswith", "endswith", "equals", "in")[:4]] +
                    [{"op": "in", "field": "t", "value": [needle] * 200}]} for _ in range(40)]
        rule = {"op": "all", "children": children}
        self.assertEqual(logic.check(rule), ("valid", None))
        event = {"t": "a" * 64000}
        self.assertIsNone(evaluate.check_event(event))
        got, took = timed(lambda: evaluate.evaluate(rule, event))
        say("200 conditions x 1000-character values x one 64,000-character field", took)
        self.assertEqual(got["result"], "false")
        self.assertLess(took, BUDGET)

    def test_200_conditions_over_unicode_that_the_one_line_reading_must_normalise(self):
        text = "ﬁ①é" * 3000                 # compatibility characters: NFKC changes them
        rule = {"op": "any", "children": [{"op": "contains", "field": f"f{n % 4}", "value": "ﬁ" * 300}
                                          for n in range(50)]}
        rule = {"op": "all", "children": [rule] * 4}
        event = {f"f{n}": text[:5000] for n in range(4)}
        self.assertLess(len(json.dumps(event, ensure_ascii=False).encode("utf-8")), 64 * 1024)
        got, took = timed(lambda: evaluate.evaluate(rule, event))
        say("200 contains conditions on four NFKC-heavy fields", took)
        self.assertIn(got["result"], ("true", "false"))
        self.assertLess(took, BUDGET)

    def test_the_worst_stored_rule_is_a_1_mib_file_of_distinct_non_ascii_in_lists(self):
        entry = lambda k: ("\u00e9\ufb01" * 500)[:996] + f"{k:04d}"
        rule = {"op": "all", "children": [{"op": "in", "field": "t", "value": [entry(c * 200 + e) for e in range(200)]}
                                          for c in range(2)]}
        text = json.dumps(rule, ensure_ascii=False)
        self.assertLess(len(text.encode("utf-8")), 1 << 20)
        got, took = timed(lambda: evaluate.evaluate(rule, {"t": "\u00e9" * 20000}))
        say("a stored rule of about 1 MB of distinct values (400 entries of 1000 characters)", took)
        self.assertEqual(got["result"], "false")
        self.assertLess(took, BUDGET)

    def test_the_evaluator_alone_on_40_million_characters_of_values_is_linear_not_worse(self):
        node = {"op": "all", "children": [{"op": "any", "children": [
            {"op": "in", "field": "t", "value": [("\u00e9\ufb01" * 500)[:997] + chr(0x4e00 + (c * 50 + k) * 200 + e) + "xx"
                                                for e in range(200)]} for k in range(50)]} for c in range(4)]}
        got, took = timed(lambda: evaluate.evaluate(node, {"t": "\u00e9" * 20000}))
        say("200 conditions x 200 distinct 1000-character entries: 40 million characters (not storable: a record is at most 1 MiB)", took)
        self.assertEqual(got["result"], "false")
        self.assertLess(took, 10)

    def test_the_widest_event_and_the_deepest_tree(self):
        event = {f"k{n}": "x" for n in range(500)}
        deep = {"op": "exists", "field": "k499"}
        for _ in range(9):
            deep = {"op": "not", "child": deep}
        got, took = timed(lambda: evaluate.evaluate(deep, event))
        say("a tree of depth 10 on an event of 500 keys", took)
        self.assertEqual(got["result"], "false")
        wide = {"op": "any", "children": [{"op": "equals", "field": f"k{n}", "value": "y"} for n in range(50)]}
        wide = {"op": "all", "children": [wide] * 4}
        got, took = timed(lambda: evaluate.evaluate(wide, event))
        say("200 equals conditions on 500 keys", took)
        self.assertLess(took, BUDGET)

    def test_a_pathological_dotted_name_and_a_deep_event_are_cheap(self):
        name = ".".join(["k"] * 400)
        event = {"k": {"k": {"k": {"k": {"k": {"k": {"k": 1}}}}}}}
        got, took = timed(lambda: evaluate.evaluate({"op": "exists", "field": name}, event))
        self.assertEqual(got["result"], "false")
        self.assertLess(took, BUDGET)

    def test_the_check_of_a_huge_hostile_logic_stops_at_the_first_limit(self):
        huge = {"op": "all", "children": [{"op": "all", "children": []}] + [{"op": "any", "children": [EQ] * 50}] * 49}
        got, took = timed(lambda: logic.check(huge))
        self.assertEqual(got, ("over-limit", "more than 200 conditions in all"))      # a limit passed anywhere wins (K7)
        self.assertLess(took, BUDGET)
        chain = EQ
        for _ in range(100000):
            chain = {"op": "not", "child": chain}
        got, took = timed(lambda: logic.check(chain))
        self.assertEqual(got, ("over-limit", "depth over 10"))
        self.assertLess(took, BUDGET)
        many = {"op": "all", "children": [{"op": "all", "children": [{"op": "all", "children": [EQ] * 50}] * 50}] * 50}
        got, took = timed(lambda: logic.check(many))
        self.assertEqual(got, ("over-limit", "more than 200 conditions in all"))
        self.assertLess(took, BUDGET)


class Folders(unittest.TestCase):
    def test_a_folder_of_2000_records_is_listed_200_at_a_time_with_the_rest_counted(self):
        root = tmp(self)
        for n in range(1, 2001):
            put(root, make("request", f"DRQ-{n:04d}"))
        got, took = timed(lambda: inproc(["list", "--data", root]))
        say("list of 2000 requests", took)
        code, doc, _ = got
        self.assertEqual((len(doc["data"]["items"]), doc["data"]["more"], doc["data"]["total"], doc["cut"]), (200, 1800, 2000, True))
        got, took = timed(lambda: inproc(["gaps", "--data", root]))
        self.assertEqual((got[0], len(got[1]["data"]["items"])), (0, 200))
        self.assertLess(took, 10)

    def test_a_rule_with_500_fixtures_and_a_folder_of_300_rules_cover_quickly(self):
        root = tmp(self)
        pair(root, "big")
        for n in range(500):
            put(root, make("fixture", f"fix.big-extra{n}", 1, rule_id="det.big", expect="evasion", event={"process": {"name": "x"}}))
        for n in range(300):
            pair(root, f"r{n}", attack=[f"T{1000 + n}"])
        got, took = timed(lambda: inproc(["coverage", "--data", root]))
        say("coverage of 301 rules and 1100 fixtures", took)
        self.assertEqual((len(got[1]["data"]["counted"]), got[1]["cut"]), (200, True))
        self.assertLess(took, 20)

    def test_100_files_per_add_and_a_1_mib_record_are_read(self):
        root, data = tmp(self), tmp(self)
        files = [write(root, f"r{n:03d}.toml", f'schema = "detect-request/1"\ntechnique = "T{n}"\n') for n in range(100)]
        code, doc, _ = inproc(["add", "request", *files, "--data", data, "--date", "2026-03-01"])
        self.assertEqual((code, doc["data"]["stored"], doc["cut"]), (0, 100, False))
        big = {"schema": "detect-fixture/1", "id": "fix.big", "rule_id": "det.big", "event": {"a": "x" * 1_100_000}}
        code, doc, _ = inproc(["add", "fixture", write(root, "big.json", big), "--data", data, "--date", "2026-03-01"])
        self.assertEqual((code, doc["error"]["code"]), (2, "bad-input"))
        self.assertIn("larger than", json.dumps(doc))
        ok = {"schema": "detect-fixture/1", "id": "fix.big", "rule_id": "det.big", "event": {"a": "x" * 900_000}}
        code, doc, _ = inproc(["add", "fixture", write(root, "ok.json", ok), "--data", data, "--date", "2026-03-01"])
        self.assertEqual(code, 0)
        code, doc, _ = inproc(["test", "--data", data])
        self.assertEqual(code, 0)
        code, doc, _ = inproc(["get", "fix.big", "--data", data])
        self.assertEqual(code, 3)       # the event is shown up to its cap and the cut is counted
        self.assertTrue(doc["cut"])

    def test_the_gap_notes_and_reasons_are_capped(self):
        root, data = tmp(self), tmp(self)
        body = 'schema = "detect-rule/1"\nid = "det.k"\n' + "".join(f"k{n} = 1\n" for n in range(100))
        code, doc, _ = inproc(["add", "rule", write(root, "k.toml", body), "--data", data, "--date", "2026-03-01"])
        self.assertEqual(code, 0)
        record = json.loads((data / "rules" / "det.k@1.json").read_text())
        self.assertLessEqual(len(record["gap_notes"]), 20)


if __name__ == "__main__":
    unittest.main()
