"""The library's reference evaluator (detectlib.evaluate, detectlib.logic) and the checker's own (detectlib.lint) were written
apart. They must agree: on every shipped rule and fixture, on every scenario, and on seeded random rules and events (valid, hostile,
at the edge of every limit). The result is compared as true, false or unknown whatever each prints (ruling K6): the library prints
the texts "true", "false", "unknown", the checker True, False, None. The verdict of the validator (valid, invalid, over-limit) is
compared the same way. DETECT_TWO=N sets how many random pairs (default 4000), DETECT_TWO_START=K the first seed."""
import json
import os
import random
import unittest

from detectlib import evaluate as lib_evaluate, lint, logic as lib_logic

from . import lintdata as L
from .randomdetect import Generator
from .support import EXAMPLES, KINDS

PAIRS = int(os.environ.get("DETECT_TWO", "4000"))
START = int(os.environ.get("DETECT_TWO_START", "0"))
WORDS = {"true": True, "false": False, "unknown": None}

PATHS = ["a", "a.b", "a.b.c", "user.name", "n", "n.m", "tags", "x.y.z", "Mixed.Case", "p.q"]
TEXTS = ["Alpha", "alpha", "ALPHA", " alpha ", "al\tpha", "alpha\n", "Ａlpha", "­alpha", "café", "café",
         "İ", "i̇", "ẞ", "ss", "", "x", "5", "True", "ab", "abab", "xalphax", "a" * 30, "K", "k", "a  b", "A B", " "]
INTS = [0, 1, -1, 2, 5, 100, 2 ** 40, -(2 ** 40)]
ODD = [None, True, False, 1.5, [], ["alpha"], [1, 2], {}, {"k": 1}, [[1]]]
OPS = ["equals", "contains", "startswith", "endswith", "in", "exists", "gte", "lte"]


def norm(result):
    value = result["result"]
    return WORDS[value] if isinstance(value, str) else value


def both(logic, event):
    a, b = lib_evaluate.evaluate(logic, event), lint.evaluate(logic, event)
    return norm(a), a["fired"], norm(b), b["fired"], a, b


def verdict(logic):
    return lib_logic.check(logic)[0], lint.validate_logic(logic)[0]


class Gen:
    """Random valid rules and events: every operator, case true and false, missing fields, wrong types, nested paths, lists on
    the path, limits at the edge."""

    def __init__(self, seed):
        self.r = random.Random(seed)

    def pick(self, items):
        return items[self.r.randrange(len(items))]

    def text(self):
        return self.pick(TEXTS)

    def condition(self):
        op = self.pick(OPS)
        node = {"op": op, "field": self.pick(PATHS)}
        if op == "exists":
            pass
        elif op in ("gte", "lte"):
            node["value"] = self.pick(INTS)
        elif op == "in":
            node["value"] = [self.text() if self.r.random() < 0.6 else self.pick(INTS) for _ in range(self.pick([0, 1, 2, 4, 30]))]
        elif op == "equals":
            node["value"] = self.text() if self.r.random() < 0.7 else self.pick(INTS)
        else:
            node["value"] = self.text()
        if op in ("equals", "contains", "startswith", "endswith", "in") and self.r.random() < 0.4:
            node["case"] = self.r.random() < 0.5
        return node

    def tree(self, depth=1, max_depth=4):
        if depth >= max_depth or self.r.random() < 0.3:
            return self.condition()
        kind = self.pick(["all", "any", "not", "all", "any"])
        if kind == "not":
            return {"op": "not", "child": self.tree(depth + 1, max_depth)}
        return {"op": kind, "children": [self.tree(depth + 1, max_depth) for _ in range(self.r.randint(1, 4))]}

    def value(self, depth=0):
        k = self.r.random()
        if depth > 2 or k < 0.55:
            return self.text() if self.r.random() < 0.6 else self.pick(INTS) if self.r.random() < 0.7 else self.pick(ODD)
        if k < 0.8:
            return {p: self.value(depth + 1) for p in self.r.sample(["b", "c", "name", "m", "y", "z", "q", "k"], self.r.randint(0, 3))}
        return [self.value(depth + 1) for _ in range(self.r.randint(0, 3))]

    def event(self):
        event = {}
        for path in PATHS:
            if self.r.random() < 0.55:
                continue
            node = event
            parts = path.split(".")
            for part in parts[:-1]:
                if self.r.random() < 0.1:       # a list or a text on the path
                    node[part] = self.pick([[{"b": "alpha"}], "alpha", 7, None])
                    break
                nxt = node.get(part)
                if not isinstance(nxt, dict):
                    nxt = node[part] = {}
                node = nxt
            else:
                node[parts[-1]] = self.value()
        return event


class Shipped(unittest.TestCase):
    def test_every_shipped_rule_and_fixture_gets_one_answer_from_both(self):
        rules, fixtures = {}, []
        for path in sorted((EXAMPLES / "rules").iterdir()):
            rules[path.name] = json.loads(path.read_text())
        for path in sorted((EXAMPLES / "fixtures").iterdir()):
            fixtures.append(json.loads(path.read_text()))
        seen = 0
        for rule in rules.values():
            self.assertEqual(*verdict(rule["logic"]))
            for fixture in fixtures:           # every fixture against every rule: most are unknown or false
                a, fa, b, fb, _, _ = both(rule["logic"], fixture["event"])
                self.assertEqual((a, fa), (b, fb), (rule["id"], fixture["id"]))
                seen += 1
        self.assertGreater(seen, 200)

    def test_every_scenario_input_gets_one_answer_from_both(self):
        """Every rule and event an input file or a scenario holds, against every event of them all."""
        import tomllib
        from detectlib import scenarios
        folders = [os.path.join(scenarios.DATA, "inputs")] + [os.path.join(scenarios.ROOT, n) for n in scenarios.names()]
        logics, events = [], []
        for base in folders:
            for file in sorted(os.listdir(base)):
                if not file.endswith(".toml") or file == "scenario.toml":
                    continue
                with open(os.path.join(base, file), "rb") as handle:
                    doc = tomllib.load(handle)
                if isinstance(doc.get("logic"), dict):
                    logics.append(doc["logic"])
                if isinstance(doc.get("event"), dict):
                    events.append(doc["event"])
        self.assertGreater(len(logics), 10)
        self.assertGreater(len(events), 15)
        for logic in logics:
            self.assertEqual(*verdict(logic))
            for event in events:
                a, fa, b, fb, _, _ = both(logic, event)
                self.assertEqual((a, fa), (b, fb))

    def test_the_two_agree_on_the_hand_written_clean_folder_of_the_checker(self):
        recs = L.records()
        events = [f["event"] for f in recs["fixtures"].values()]
        for rule in recs["rules"].values():
            self.assertEqual(*verdict(rule["logic"]))
            for event in events:
                a, fa, b, fb, _, _ = both(rule["logic"], event)
                self.assertEqual((a, fa), (b, fb), rule["id"])


class Random(unittest.TestCase):
    def test_seeded_random_valid_rules_and_events_agree(self):
        results = {True: 0, False: 0, None: 0}
        for seed in range(START, START + PAIRS):
            g = Gen(seed)
            logic = g.tree(max_depth=g.pick([1, 2, 3, 4, 6]))
            for _ in range(3):
                event = g.event()
                a, fa, b, fb, ra, rb = both(logic, event)
                self.assertEqual((a, fa), (b, fb), (seed, logic, event, ra, rb))
                self.assertEqual(fa, a is True)
                results[a] += 1
        # every kind of answer was exercised
        self.assertTrue(all(n > PAIRS // 10 for n in results.values()), results)

    def test_the_reasons_are_capped_at_fifty_by_both(self):
        logic = {"op": "all", "children": [{"op": "equals", "field": f"f{n}", "value": "x"} for n in range(50)]}
        a, b = lib_evaluate.evaluate(logic, {}), lint.evaluate(logic, {})
        self.assertEqual((len(a["reasons"]), len(b["reasons"])), (50, 50))
        self.assertTrue(a["reasons"][-1].startswith("cut:") or len(a["reasons"]) == 50)

    def test_limits_at_the_edge_agree(self):
        deep = lambda n: ({"op": "exists", "field": "a"} if n == 1 else {"op": "not", "child": deep(n - 1)})
        wide = lambda n: {"op": "any", "children": [{"op": "exists", "field": "a"}] * n}
        many = lambda n: {"op": "all", "children": [wide(1)] * n}
        text = lambda n: {"op": "contains", "field": "a", "value": "x" * n}
        cases = [deep(10), deep(11), wide(50), wide(51), many(50), {"op": "all", "children": [wide(50)] * 4 + [wide(1)]},
                 {"op": "all", "children": [{"op": "all", "children": [wide(50)] * 4}, {"op": "all", "children": [wide(1)] * 2}]},
                 text(1000), text(1001), {"op": "in", "field": "a", "value": ["x"] * 200}, {"op": "in", "field": "a", "value": ["x"] * 201},
                 {"op": "in", "field": "a", "value": ["x" * 1001]}, {"op": "exists", "field": "a" * 1000},
                 {"op": "exists", "field": "a" * 1001}]
        for case in cases:
            a, b = verdict(case)
            self.assertEqual(a, b, json.dumps(case)[:80])
        self.assertEqual([verdict(c)[0] for c in cases[:4]], ["valid", "over-limit", "valid", "over-limit"])


class EventEdges(unittest.TestCase):
    def nest(self, levels, listy=False):
        value = "alpha"
        for _ in range(levels - 1):
            value = [value] if listy else {"a": value}
        return {"a": value}

    def test_events_at_the_edge_of_every_limit_agree(self):
        keys = lambda n: {"k": {f"f{i}": i for i in range(n - 1)}}      # the outer table has 1 key
        exact = lambda n: {"t": "\u00e9" * ((n - 8) // 2)}              # `{"t":""}` is 8 bytes; each letter is 2 bytes
        events = [self.nest(7), self.nest(8), self.nest(9), self.nest(8, True), self.nest(9, True), keys(500), keys(501),
                  {f"f{i}": i for i in range(500)}, {f"f{i}": i for i in range(501)}, exact(65536), exact(65538),
                  {"t": "x" * 65528}, {"t": "x" * 65529}, {"a": float("nan")}, {"a": 1.5}, {"a": "\ud800"}, {"a": {"b": float("inf")}}, {},
                  [], "text", None, 5]
        logic = {"op": "any", "children": [{"op": "exists", "field": "a"}, {"op": "exists", "field": "k"}]}
        for event in events:
            a, fa, b, fb, ra, rb = both(logic, event)
            self.assertEqual((a, fa), (b, fb), (str(event)[:60], ra, rb))
            self.assertEqual(lib_evaluate.check_event(event) is None, lint.validate_event(event)[0] == "valid", str(event)[:60])
        self.assertIsNone(lib_evaluate.check_event(self.nest(8)))
        self.assertIsNotNone(lib_evaluate.check_event(self.nest(9)))
        self.assertIsNone(lib_evaluate.check_event({f"f{i}": i for i in range(500)}))
        self.assertIsNotNone(lib_evaluate.check_event({f"f{i}": i for i in range(501)}))


class Validator(unittest.TestCase):
    def test_random_trees_at_the_edge_of_every_limit_have_one_verdict_and_one_reason_for_a_limit(self):
        rng = random.Random(7)
        seen = {"valid": 0, "invalid": 0, "over-limit": 0}
        for n in range(max(300, PAIRS // 4)):
            depth, width = rng.choice([9, 10, 11]), rng.choice([1, 49, 50, 51])
            size = rng.choice([999, 1000, 1001])
            leaf = rng.choice([
                {"op": "contains", "field": "f" * rng.choice([999, 1000, 1001]), "value": "v"},
                {"op": "contains", "field": "f", "value": "v" * size},
                {"op": "in", "field": "f", "value": ["v"] * rng.choice([199, 200, 201])},
                {"op": "in", "field": "f", "value": ["v" * size]},
                {"op": "exists", "field": "f"}])
            node = {"op": "any", "children": [leaf] * width}
            for _ in range(depth - 2):
                node = {"op": rng.choice(["not", "all"]), "child": node} if rng.random() < 0.5 else {"op": "all", "children": [node]}
            for _ in range(rng.choice([0, 0, 1, 3])):               # a fault somewhere: an empty node, a stray key, a bad type
                holder = node
                while isinstance(holder.get("children"), list) and holder["children"] and isinstance(holder["children"][0], dict) \
                        and rng.random() < 0.7:
                    holder = holder["children"][0]
                if isinstance(holder.get("children"), list):
                    holder["children"] = [dict(rng.choice([{"op": "all", "children": []}, {"op": "exists", "field": "f", "x": 1},
                                                           {"op": "gte", "field": "f", "value": "5"}]))] + holder["children"][1:]
            a, b = lib_logic.check(node), lint.validate_logic(node)
            self.assertEqual(a[0], b[0], (n, a, b))
            if a[0] == "over-limit":
                self.assertEqual(a[1], b[1], n)
            seen[a[0]] += 1
        self.assertTrue(all(v > 0 for v in seen.values()), seen)

    def test_random_hostile_logic_has_one_verdict(self):
        counts = {"valid": 0, "invalid": 0, "over-limit": 0}
        for seed in range(START, START + PAIRS):
            g = Generator(seed)
            logic = g.tree()
            a, b = verdict(logic)
            self.assertEqual(a, b, (seed, lib_logic.check(logic), lint.validate_logic(logic), json.dumps(logic)[:300]))
            counts[a] += 1
        self.assertTrue(all(n > 0 for n in counts.values()), counts)

    def test_hostile_events_have_one_verdict(self):
        for seed in range(START, START + PAIRS // 4):
            g = Generator(10_000_000 + seed)
            event = g.event() if hasattr(g, "event") else {}
            a = lib_evaluate.check_event(event)
            b = lint.validate_event(event)
            self.assertEqual(a is None, b[0] == "valid", (seed, a, b))


if __name__ == "__main__":
    unittest.main()
