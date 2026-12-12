"""The checker's own rule evaluator, written from decisions R1 to R8 and design section 2: truth tables, every operator
against every JSON type, the case rule, exact lookup, every limit at the limit and one over, and a timing bound."""
import copy
import itertools
import json
import time
import unittest

from detectlib import lint

T, F, U = True, False, None


def c(op, field, *value, **kw):
    node = {"op": op, "field": field}
    if value:
        node["value"] = value[0]
    node.update(kw)
    return node


EV = {"a": 1}
NODE = {T: c("exists", "a"), F: c("exists", "zz"), U: c("equals", "zz", "x")}


def run(logic, event):
    return lint.evaluate(logic, event)


class TruthTables(unittest.TestCase):
    def test_all_over_every_pair(self):
        def want(x, y):
            if x is F or y is F:
                return F
            if x is U or y is U:
                return U
            return T
        for x, y in itertools.product((T, F, U), repeat=2):
            with self.subTest(x=x, y=y):
                got = run({"op": "all", "children": [NODE[x], NODE[y]]}, EV)
                self.assertIs(got["result"], want(x, y))
                self.assertIs(got["fired"], want(x, y) is T)

    def test_any_over_every_pair(self):
        def want(x, y):
            if x is T or y is T:
                return T
            if x is U or y is U:
                return U
            return F
        for x, y in itertools.product((T, F, U), repeat=2):
            with self.subTest(x=x, y=y):
                got = run({"op": "any", "children": [NODE[x], NODE[y]]}, EV)
                self.assertIs(got["result"], want(x, y))
                self.assertIs(got["fired"], want(x, y) is T)

    def test_not_over_each_value(self):
        for x, want in ((T, F), (F, T), (U, U)):
            with self.subTest(x=x):
                got = run({"op": "not", "child": NODE[x]}, EV)
                self.assertIs(got["result"], want)
                self.assertIs(got["fired"], want is T)

    def test_single_child_and_three_children(self):
        for x in (T, F, U):
            self.assertIs(run({"op": "all", "children": [NODE[x]]}, EV)["result"], x)
            self.assertIs(run({"op": "any", "children": [NODE[x]]}, EV)["result"], x)
        self.assertIs(run({"op": "all", "children": [NODE[T], NODE[U], NODE[F]]}, EV)["result"], F)
        self.assertIs(run({"op": "any", "children": [NODE[F], NODE[U], NODE[T]]}, EV)["result"], T)
        self.assertIs(run({"op": "all", "children": [NODE[T], NODE[U], NODE[T]]}, EV)["result"], U)
        self.assertIs(run({"op": "any", "children": [NODE[F], NODE[U], NODE[F]]}, EV)["result"], U)

    def test_nested_not_of_not(self):
        n = {"op": "not", "child": {"op": "not", "child": NODE[U]}}
        self.assertIs(run(n, EV)["result"], U)
        n = {"op": "not", "child": {"op": "not", "child": NODE[T]}}
        self.assertIs(run(n, EV)["result"], T)

    def test_a_not_x_rule_does_not_fire_on_an_event_lacking_the_field(self):
        rule = {"op": "all", "children": [c("equals", "kind", "login"),
                                          {"op": "not", "child": c("equals", "user.role", "admin")}]}
        got = run(rule, {"kind": "login"})            # user.role is absent: unknown, must not fire
        self.assertIs(got["result"], U)
        self.assertFalse(got["fired"])
        self.assertIn("missing field: user.role", got["reasons"])
        got = run(rule, {"kind": "login", "user": {"role": "guest"}})
        self.assertIs(got["result"], T)
        self.assertTrue(got["fired"])
        got = run(rule, {"kind": "login", "user": {"role": "ADMIN"}})
        self.assertIs(got["result"], F)
        self.assertFalse(got["fired"])

    def test_fired_only_on_true(self):
        for x in (F, U):
            self.assertFalse(run(NODE[x], EV)["fired"])
        self.assertTrue(run(NODE[T], EV)["fired"])


class Operators(unittest.TestCase):
    TEXT, INT, FLOAT, BOOL, NULL, LIST, OBJ = "Abc", 5, 5.0, True, None, ["Abc"], {"x": 1}

    def table(self, node, expected):
        """expected: kind -> True/False/None, kinds: text int float bool null list obj missing."""
        values = {"text": self.TEXT, "int": self.INT, "float": self.FLOAT, "bool": self.BOOL, "null": self.NULL,
                  "list": self.LIST, "obj": self.OBJ}
        for kind, want in expected.items():
            with self.subTest(op=node["op"], kind=kind):
                event = {} if kind == "missing" else {"f": values[kind]}
                got = run(node, event)
                self.assertIs(got["result"], want)
                self.assertIs(got["fired"], want is True)
                if want is None:
                    self.assertTrue(got["reasons"])

    def unknown_but(self, **kw):
        base = {k: U for k in ("text", "int", "float", "bool", "null", "list", "obj", "missing")}
        base.update(kw)
        return base

    def test_equals_text(self):
        self.table(c("equals", "f", "abc"), self.unknown_but(text=T))
        self.table(c("equals", "f", "abd"), self.unknown_but(text=F))

    def test_equals_integer(self):
        self.table(c("equals", "f", 5), self.unknown_but(int=T))
        self.table(c("equals", "f", 6), self.unknown_but(int=F))
        self.table(c("equals", "f", 0), self.unknown_but(int=F))

    def test_contains(self):
        self.table(c("contains", "f", "B"), self.unknown_but(text=T))
        self.table(c("contains", "f", "z"), self.unknown_but(text=F))
        # a blank value is found in every text, so it is not a valid value at all (see Validity)

    def test_startswith_and_endswith(self):
        self.table(c("startswith", "f", "AB"), self.unknown_but(text=T))
        self.table(c("startswith", "f", "bc"), self.unknown_but(text=F))
        self.table(c("endswith", "f", "BC"), self.unknown_but(text=T))
        self.table(c("endswith", "f", "ab"), self.unknown_but(text=F))

    def test_in(self):
        self.table(c("in", "f", ["abc", "x"]), self.unknown_but(text=T, int=F))
        self.table(c("in", "f", ["zzz"]), self.unknown_but(text=F, int=F))
        self.table(c("in", "f", [5, 7]), self.unknown_but(int=T, text=F))
        self.table(c("in", "f", [6, "q"]), self.unknown_but(int=F, text=F))
        self.table(c("in", "f", []), self.unknown_but(int=F, text=F))

    def test_exists_is_never_unknown(self):
        allk = {k: T for k in ("text", "int", "float", "bool", "null", "list", "obj")}
        allk["missing"] = F
        self.table(c("exists", "f"), allk)
        got = run(c("exists", "f"), {"f": 0})
        self.assertIs(got["result"], T)
        got = run(c("exists", "f"), {"f": ""})
        self.assertIs(got["result"], T)
        got = run(c("exists", "f"), {"f": False})
        self.assertIs(got["result"], T)
        got = run(c("exists", "f"), {"f": []})
        self.assertIs(got["result"], T)

    def test_gte_and_lte_take_only_integers(self):
        self.table(c("gte", "f", 5), self.unknown_but(int=T))
        self.table(c("gte", "f", 6), self.unknown_but(int=F))
        self.table(c("lte", "f", 5), self.unknown_but(int=T))
        self.table(c("lte", "f", 4), self.unknown_but(int=F))
        for v, g, l in ((4, F, T), (6, T, F), (5, T, T), (-1, F, T)):
            self.assertIs(run(c("gte", "f", 5), {"f": v})["result"], g)
            self.assertIs(run(c("lte", "f", 5), {"f": v})["result"], l)

    def test_numeric_text_is_not_parsed(self):
        self.assertIs(run(c("gte", "f", 5), {"f": "7"})["result"], U)
        self.assertIs(run(c("equals", "f", 5), {"f": "5"})["result"], U)
        self.assertIs(run(c("equals", "f", "5"), {"f": 5})["result"], U)
        self.assertIs(run(c("lte", "f", 5), {"f": "3"})["result"], U)

    def test_a_bool_is_not_an_integer(self):
        self.assertIs(run(c("gte", "f", 1), {"f": True})["result"], U)
        self.assertIs(run(c("equals", "f", 1), {"f": True})["result"], U)
        self.assertIs(run(c("equals", "f", 0), {"f": False})["result"], U)
        self.assertIs(run(c("in", "f", [1]), {"f": True})["result"], U)

    def test_the_reasons_use_the_designs_wording(self):
        self.assertEqual(run(c("equals", "f", "a"), {})["reasons"], ["missing field: f"])
        got = run(c("gte", "f", 1), {"f": "x"})
        self.assertEqual(got["reasons"], ["wrong type: f expected integer"])
        got = run(c("contains", "f", "a"), {"f": 3})
        self.assertEqual(got["reasons"], ["wrong type: f expected text"])
        got = run(c("equals", "f", 3), {"f": "3"})
        self.assertEqual(got["reasons"], ["wrong type: f expected integer"])


class CaseRule(unittest.TestCase):
    def test_default_is_case_insensitive_by_simple_lower_casing(self):
        self.assertIs(run(c("equals", "f", "ABC"), {"f": "abc"})["result"], T)
        self.assertIs(run(c("equals", "f", "abc"), {"f": "ABC"})["result"], T)
        self.assertIs(run(c("contains", "f", "BC"), {"f": "aBc"})["result"], T)
        self.assertIs(run(c("startswith", "f", "AB"), {"f": "abc"})["result"], T)
        self.assertIs(run(c("endswith", "f", "BC"), {"f": "abc"})["result"], T)
        self.assertIs(run(c("in", "f", ["ABC"]), {"f": "abc"})["result"], T)
        self.assertIs(run(c("equals", "f", "ÄB"), {"f": "äb"})["result"], T)

    def test_case_true_is_exact(self):
        self.assertIs(run(c("equals", "f", "ABC", case=True), {"f": "abc"})["result"], F)
        self.assertIs(run(c("equals", "f", "abc", case=True), {"f": "abc"})["result"], T)
        self.assertIs(run(c("contains", "f", "Bc", case=True), {"f": "aBc"})["result"], T)
        self.assertIs(run(c("contains", "f", "bc", case=True), {"f": "aBc"})["result"], F)
        self.assertIs(run(c("startswith", "f", "AB", case=True), {"f": "abc"})["result"], F)
        self.assertIs(run(c("endswith", "f", "BC", case=True), {"f": "abc"})["result"], F)
        self.assertIs(run(c("in", "f", ["ABC"], case=True), {"f": "abc"})["result"], F)
        self.assertIs(run(c("in", "f", ["abc"], case=True), {"f": "abc"})["result"], T)

    def test_case_false_is_the_default(self):
        self.assertIs(run(c("equals", "f", "ABC", case=False), {"f": "abc"})["result"], T)

    def test_a_key_is_never_lower_cased(self):
        self.assertIs(run(c("equals", "Name", "x"), {"name": "x"})["result"], U)


class Lookup(unittest.TestCase):
    def test_nested_objects(self):
        ev = {"a": {"b": {"c": "deep"}}}
        self.assertIs(run(c("equals", "a.b.c", "deep"), ev)["result"], T)
        self.assertIs(run(c("exists", "a.b"), ev)["result"], T)
        self.assertIs(run(c("exists", "a.b.c.d"), ev)["result"], F)

    def test_wrong_case_of_a_key_is_missing(self):
        ev = {"Process": {"Name": "x"}}
        got = run(c("equals", "process.name", "x"), ev)
        self.assertIs(got["result"], U)
        self.assertEqual(got["reasons"], ["missing field: process.name"])
        self.assertIs(run(c("equals", "Process.name", "x"), ev)["result"], U)
        self.assertIs(run(c("equals", "Process.Name", "x"), ev)["result"], T)
        self.assertIs(run(c("exists", "process.name"), ev)["result"], F)

    def test_a_dotted_key_is_not_a_literal_key(self):
        self.assertIs(run(c("equals", "a.b", "x"), {"a.b": "x"})["result"], U)

    def test_a_list_on_the_path_is_the_wrong_type(self):
        ev = {"a": [{"b": 1}]}
        got = run(c("equals", "a.b", 1), ev)
        self.assertIs(got["result"], U)
        self.assertTrue(got["reasons"][0].startswith("wrong type: a.b"))
        self.assertIs(run(c("equals", "a.0.b", 1), ev)["result"], U)
        self.assertIs(run(c("exists", "a.b"), ev)["result"], F)
        self.assertIs(run(c("exists", "a"), ev)["result"], T)

    def test_a_non_object_on_the_path_is_the_wrong_type(self):
        for mid in ("text", 7, True, None):
            got = run(c("equals", "a.b", "x"), {"a": mid})
            self.assertIs(got["result"], U, mid)
            self.assertTrue(got["reasons"][0].startswith("wrong type: a.b"))

    def test_an_event_that_is_not_an_object_has_no_fields(self):
        for ev in (None, [], "x", 3):
            got = run(c("equals", "a", "x"), ev)
            self.assertIs(got["result"], U)
            self.assertFalse(got["fired"])

    def test_the_event_is_not_changed(self):
        ev = {"a": {"b": ["X", {"c": 1}]}, "d": "Q"}
        before = copy.deepcopy(ev)
        run({"op": "all", "children": [c("equals", "d", "q"), c("exists", "a.b")]}, ev)
        self.assertEqual(ev, before)


class Validity(unittest.TestCase):
    def valid(self, logic):
        self.assertEqual(lint.validate_logic(logic)[0], "valid", lint.validate_logic(logic))

    def invalid(self, logic, word="invalid"):
        got = lint.validate_logic(logic)
        self.assertEqual(got[0], word, (logic, got))
        self.assertTrue(isinstance(got[1], str) and got[1])
        ev = run(logic, {"f": "x", "a": 1})
        self.assertIs(ev["result"], U)
        self.assertFalse(ev["fired"])
        self.assertEqual(ev["reasons"], [got[1]])

    def test_a_good_tree_is_valid_with_an_empty_reason(self):
        self.assertEqual(lint.validate_logic(c("exists", "f")), ("valid", ""))
        self.valid({"op": "not", "child": c("equals", "f", 1)})

    def test_a_blank_text_for_a_text_operator_is_invalid(self):
        for op in ("contains", "startswith", "endswith"):
            for blank in ("", "  ", "\t\n", "\u200b"):
                with self.subTest(op=op, blank=blank):
                    self.assertEqual(lint.validate_logic(c(op, "f", blank))[0], "invalid")
                    self.assertEqual(lint.validate_logic(c(op, "f", blank, case=True))[0], "invalid")
            self.assertEqual(lint.validate_logic(c(op, "f", " a "))[0], "valid")
        self.assertEqual(lint.validate_logic(c("equals", "f", ""))[0], "valid")   # equals "" matches only an empty text

    def test_every_operator_with_its_value_is_valid(self):
        for node in (c("equals", "f", "a"), c("equals", "f", 3), c("contains", "f", "a"), c("startswith", "f", "a"),
                     c("endswith", "f", "a"), c("in", "f", ["a", 1]), c("in", "f", []), c("exists", "f"),
                     c("gte", "f", 3), c("lte", "f", -3), c("equals", "f", "a", case=True)):
            self.valid(node)

    def test_an_empty_node_is_invalid(self):
        self.invalid({"op": "all", "children": []})
        self.invalid({"op": "any", "children": []})
        self.invalid({})
        self.invalid({"op": "all", "children": [c("exists", "f"), {"op": "any", "children": []}]})

    def test_no_condition_at_all_is_invalid(self):
        for logic in (None, [], "x", 3, True):
            self.invalid(logic)

    def test_unknown_node_kind_or_operator_is_invalid(self):
        self.invalid({"op": "xor", "children": [c("exists", "f")]})
        self.invalid({"op": "matches", "field": "f", "value": "a"})
        self.invalid({"op": 5, "field": "f"})
        self.invalid({"field": "f", "value": "a"})
        self.invalid({"op": "regex", "field": "f", "value": ".*"})

    def test_a_non_text_field_name_is_invalid(self):
        for bad in (1, None, ["a"], {"a": 1}, True):
            self.invalid({"op": "exists", "field": bad})
        self.invalid({"op": "exists"})

    def test_a_value_of_the_wrong_json_type_is_invalid(self):
        bad = {"equals": [1.5, True, None, [1], {"a": 1}], "contains": [1, True, None, ["a"], 1.5],
               "startswith": [1, None], "endswith": [True, None], "in": ["a", 1, None, {"a": 1}, [True], [None], [["a"]]],
               "gte": ["1", 1.5, True, None, [1]], "lte": ["1", 1.5, False, None]}
        for op, values in bad.items():
            for v in values:
                with self.subTest(op=op, value=v):
                    self.invalid({"op": op, "field": "f", "value": v})
        self.invalid({"op": "equals", "field": "f"})
        self.invalid({"op": "gte", "field": "f"})
        self.invalid({"op": "exists", "field": "f", "value": "a"})
        self.invalid({"op": "equals", "field": "f", "value": "a", "case": "yes"})

    def test_not_and_children_shapes(self):
        self.invalid({"op": "not"})
        self.invalid({"op": "not", "child": "x"})
        self.invalid({"op": "all", "children": "x"})
        self.invalid({"op": "all", "children": ["x"]})
        self.invalid({"op": "all"})
        self.invalid({"op": "any", "children": [None]})

    def test_invalid_logic_is_never_evaluated(self):
        # a would-be true leaf beside an empty node must not fire
        got = run({"op": "any", "children": [c("exists", "f"), {"op": "all", "children": []}]}, {"f": 1})
        self.assertFalse(got["fired"])
        self.assertIs(got["result"], U)


def chain(depth, leaf=None):
    """A tree of exactly `depth` levels (a not-chain over one condition)."""
    node = leaf or c("exists", "f")
    for _ in range(depth - 1):
        node = {"op": "not", "child": node}
    return node


class Limits(unittest.TestCase):
    def over(self, logic, reason):
        got = lint.validate_logic(logic)
        self.assertEqual(got, ("over-limit", reason))
        ev = run(logic, {"f": "x"})
        self.assertIs(ev["result"], U)
        self.assertFalse(ev["fired"])
        self.assertEqual(ev["reasons"], [reason])

    def ok(self, logic):
        self.assertEqual(lint.validate_logic(logic), ("valid", ""))

    def test_depth(self):
        self.ok(chain(10))
        self.over(chain(11), "depth over 10")
        self.over(chain(5000), "depth over 10")        # nothing recurses to the bottom

    def test_depth_counts_all_and_any_levels(self):
        node = c("exists", "f")
        for i in range(9):
            node = {"op": "all" if i % 2 else "any", "children": [node]}
        self.ok(node)
        self.over({"op": "all", "children": [node]}, "depth over 10")

    def test_children_per_node(self):
        self.ok({"op": "any", "children": [c("exists", "f")] * 50})
        self.over({"op": "any", "children": [c("exists", "f")] * 51}, "more than 50 children in one node")
        self.over({"op": "all", "children": [c("exists", "f")] * 51}, "more than 50 children in one node")

    def test_total_conditions(self):
        four = [{"op": "any", "children": [c("exists", "f")] * 50} for _ in range(4)]
        self.ok({"op": "all", "children": four})
        self.over({"op": "all", "children": four + [c("exists", "f")]}, "more than 200 conditions in all")

    def test_value_length(self):
        self.ok(c("equals", "f", "a" * 1000))
        self.over(c("equals", "f", "a" * 1001), "value over 1000 characters")
        self.over(c("contains", "f", "a" * 1001), "value over 1000 characters")
        self.over(c("in", "f", ["a", "b" * 1001]), "value over 1000 characters")
        self.ok(c("in", "f", ["b" * 1000]))

    def test_field_name_length(self):
        self.ok(c("exists", "f" * 1000))
        self.over(c("exists", "f" * 1001), "field name over 1000 characters")

    def test_in_list_entries(self):
        self.ok(c("in", "f", list(range(200))))
        self.over(c("in", "f", list(range(201))), "in list over 200 entries")

    def test_nothing_is_truncated_the_whole_rule_is_refused(self):
        logic = {"op": "any", "children": [c("exists", "f")] + [c("exists", "f")] * 50}
        self.assertEqual(lint.validate_logic(logic)[0], "over-limit")
        self.assertFalse(run(logic, {"f": 1})["fired"])


class EventLimits(unittest.TestCase):
    def test_size_as_stored(self):
        base = {"k": ""}
        overhead = len(json.dumps(base, sort_keys=True, separators=(",", ":")).encode())
        ok = {"k": "a" * (65536 - overhead)}
        self.assertEqual(len(json.dumps(ok, sort_keys=True, separators=(",", ":")).encode()), 65536)
        self.assertEqual(lint.validate_event(ok), ("valid", ""))
        over = {"k": "a" * (65537 - overhead)}
        self.assertEqual(lint.validate_event(over)[0], "invalid")
        self.assertIn("64 KiB", lint.validate_event(over)[1])

    def test_depth(self):
        def deep(n):
            e = {"v": 1}
            for _ in range(n - 1):
                e = {"k": e}
            return e
        self.assertEqual(lint.validate_event(deep(8)), ("valid", ""))
        got = lint.validate_event(deep(9))
        self.assertEqual(got[0], "invalid")
        self.assertIn("deeper than 8 levels", got[1])
        self.assertEqual(lint.validate_event(deep(5000))[0], "invalid")   # no recursion to the bottom

    def test_keys(self):
        self.assertEqual(lint.validate_event({f"k{i}": 1 for i in range(500)}), ("valid", ""))
        got = lint.validate_event({f"k{i}": 1 for i in range(501)})
        self.assertEqual(got[0], "invalid")
        self.assertIn("more than 500 keys", got[1])
        nested = {"a": {f"k{i}": 1 for i in range(250)}, "b": [{f"k{i}": 1 for i in range(248)}]}
        self.assertEqual(lint.validate_event(nested), ("valid", ""))       # 2 + 250 + 248 = 500 keys
        nested["b"][0]["extra"] = 1
        self.assertEqual(lint.validate_event(nested)[0], "invalid")

    def test_an_event_that_is_not_an_object_is_invalid(self):
        for ev in (None, [], "x", 3):
            self.assertEqual(lint.validate_event(ev)[0], "invalid")


class Reasons(unittest.TestCase):
    def test_reasons_are_capped_at_50_with_a_counted_cut(self):
        four = [{"op": "any", "children": [c("equals", "zz", "x")] * 50} for _ in range(4)]
        got = run({"op": "all", "children": four}, {})
        self.assertIs(got["result"], U)
        self.assertEqual(len(got["reasons"]), 50)
        self.assertTrue(got["reasons"][-1].startswith("cut: "))
        self.assertIn("151", got["reasons"][-1])      # 200 reasons, 49 shown, 151 cut

    def test_a_short_list_is_not_cut(self):
        got = run({"op": "all", "children": [c("equals", "zz", "x"), c("exists", "a")]}, {"a": 1})
        self.assertFalse(any(r.startswith("cut:") for r in got["reasons"]))

    def test_the_deciding_condition_is_named(self):
        got = run({"op": "all", "children": [c("exists", "a"), c("equals", "b", "x")]}, {"a": 1, "b": "y"})
        self.assertIs(got["result"], F)
        self.assertTrue(any("b" in r and "equals" in r for r in got["reasons"]))

    def test_the_result_has_exactly_three_keys(self):
        self.assertEqual(sorted(run(c("exists", "a"), EV)), ["fired", "reasons", "result"])


class Timing(unittest.TestCase):
    def test_the_worst_valid_rule_against_a_large_event_is_quick(self):
        big = "a" * 60000
        event = {"f": big, "n": 5}
        needle = "a" * 999 + "b"
        four = [{"op": "any", "children": [c("contains", "f", needle)] * 50} for _ in range(4)]
        started = time.perf_counter()
        got = run({"op": "all", "children": four}, event)
        took = time.perf_counter() - started
        self.assertIs(got["result"], F)
        self.assertLess(took, 3.0)

    def test_in_lists_at_the_limit(self):
        event = {"f": "a" * 60000}
        entries = ["%s%d" % ("b" * 990, i) for i in range(200)]
        four = [{"op": "any", "children": [c("in", "f", entries)] * 50} for _ in range(4)]
        started = time.perf_counter()
        got = run({"op": "all", "children": four}, event)
        self.assertIs(got["result"], F)
        self.assertLess(time.perf_counter() - started, 3.0)

    def test_deep_tree_at_the_limit_with_a_wide_event(self):
        event = {f"k{i}": "x" * 100 for i in range(500)}
        started = time.perf_counter()
        got = run(chain(10, c("equals", "k499", "x" * 100)), event)
        self.assertIs(got["result"], F)       # an even number of nots: the leaf is true, nine nots -> false
        self.assertLess(time.perf_counter() - started, 1.0)


if __name__ == "__main__":
    unittest.main()
