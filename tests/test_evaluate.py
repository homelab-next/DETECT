"""The reference evaluator, rulings R1 to R8: the truth tables and each operator's type cases, written before the code."""
import ast
import itertools
import unittest
from pathlib import Path

from detectlib.evaluate import evaluate
from detectlib.logic import check

T = {"op": "exists", "field": "here"}                    # true on EVENT
F = {"op": "equals", "field": "name", "value": "other"}  # false on EVENT
U = {"op": "equals", "field": "absent", "value": "x"}    # unknown on EVENT (missing field)
EVENT = {"here": 1, "name": "Alpha", "n": 7, "flag": True, "ratio": 1.5, "digits": "7", "lst": [1, 2], "obj": {"k": {"z": "Deep"}}}
VALUE = {True: "true", False: "false", None: "unknown"}
NODE = {True: T, False: F, None: U}


def run(logic, event=EVENT):
    return evaluate(logic, event)


def one(op, field, value=None, event=EVENT, **more):
    cond = {"op": op, "field": field, **more}
    if op != "exists":
        cond["value"] = value
    return run(cond, event)


class Tables(unittest.TestCase):
    def test_the_leaves_are_what_the_tables_below_assume(self):
        self.assertEqual([run(T)["result"], run(F)["result"], run(U)["result"]], ["true", "false", "unknown"])

    def test_all_table_for_every_combination_of_one_to_three_children(self):
        for size in (1, 2, 3):
            for combo in itertools.product((True, False, None), repeat=size):
                want = False if False in combo else None if None in combo else True
                with self.subTest(combo=combo):
                    got = run({"op": "all", "children": [NODE[c] for c in combo]})
                    self.assertEqual(got["result"], VALUE[want])
                    self.assertIs(got["fired"], want is True)

    def test_any_table_for_every_combination_of_one_to_three_children(self):
        for size in (1, 2, 3):
            for combo in itertools.product((True, False, None), repeat=size):
                want = True if True in combo else None if None in combo else False
                with self.subTest(combo=combo):
                    got = run({"op": "any", "children": [NODE[c] for c in combo]})
                    self.assertEqual(got["result"], VALUE[want])
                    self.assertIs(got["fired"], want is True)

    def test_not_table_and_not_unknown_is_unknown(self):
        for child, want in ((T, "false"), (F, "true"), (U, "unknown")):
            got = run({"op": "not", "child": child})
            self.assertEqual(got["result"], want)
            self.assertIs(got["fired"], want == "true")

    def test_a_rule_that_says_not_x_does_not_fire_on_an_event_that_lacks_the_field(self):
        rule = {"op": "not", "child": {"op": "equals", "field": "process.name", "value": "x"}}
        got = run(rule, {"user": {"name": "u"}})
        self.assertEqual((got["result"], got["fired"]), ("unknown", False))
        self.assertIn("missing field: process.name", got["reasons"])

    def test_fired_only_on_a_true_root(self):
        self.assertIs(run(T)["fired"], True)
        self.assertIs(run(F)["fired"], False)
        self.assertIs(run(U)["fired"], False)

    def test_nested_unknown_flows_up_through_not_and_any(self):
        self.assertEqual(run({"op": "any", "children": [F, {"op": "not", "child": U}]})["result"], "unknown")
        self.assertEqual(run({"op": "any", "children": [T, {"op": "not", "child": U}]})["result"], "true")
        self.assertEqual(run({"op": "all", "children": [F, {"op": "not", "child": U}]})["result"], "false")


class Operators(unittest.TestCase):
    def r(self, *args, **kw):
        return one(*args, **kw)["result"]

    def test_equals_text_is_case_insensitive_by_default_and_exact_with_case(self):
        self.assertEqual(self.r("equals", "name", "alpha"), "true")
        self.assertEqual(self.r("equals", "name", "alpha", case=True), "false")
        self.assertEqual(self.r("equals", "name", "Alpha", case=True), "true")
        self.assertEqual(self.r("equals", "name", "beta"), "false")

    def test_equals_integer_and_the_wrong_types(self):
        self.assertEqual(self.r("equals", "n", 7), "true")
        self.assertEqual(self.r("equals", "n", 8), "false")
        # a text value against an integer field, and an integer value against a text field, are the wrong type
        self.assertEqual(self.r("equals", "n", "7"), "unknown")
        self.assertEqual(self.r("equals", "digits", 7), "unknown")
        self.assertEqual(self.r("equals", "flag", 1), "unknown")       # a boolean is not an integer
        self.assertEqual(self.r("equals", "ratio", 1), "unknown")      # a float is not an integer
        self.assertEqual(self.r("equals", "lst", "x"), "unknown")
        self.assertEqual(self.r("equals", "obj", "x"), "unknown")

    def test_contains_startswith_endswith(self):
        for op, good, bad in (("contains", "lph", "zzz"), ("startswith", "alp", "pha"), ("endswith", "pha", "alp")):
            with self.subTest(op=op):
                self.assertEqual(self.r(op, "name", good), "true")
                self.assertEqual(self.r(op, "name", bad), "false")
                self.assertEqual(self.r(op, "name", good.upper(), case=True), "false")
                self.assertEqual(self.r(op, "n", good), "unknown")            # an integer field is the wrong type
                self.assertEqual(self.r(op, "flag", good), "unknown")
                self.assertEqual(self.r(op, "absent", good), "unknown")

    def test_in_texts_and_integers(self):
        self.assertEqual(self.r("in", "name", ["x", "ALPHA"]), "true")
        self.assertEqual(self.r("in", "name", ["x", "ALPHA"], case=True), "false")
        self.assertEqual(self.r("in", "name", ["x", "y"]), "false")
        self.assertEqual(self.r("in", "n", [1, 7]), "true")
        self.assertEqual(self.r("in", "n", [1, 2]), "false")
        self.assertEqual(self.r("in", "n", ["7"]), "false")                  # a text entry never equals an integer field
        self.assertEqual(self.r("in", "flag", [1]), "unknown")
        self.assertEqual(self.r("in", "lst", [1]), "unknown")
        self.assertEqual(self.r("in", "ratio", [1]), "unknown")
        self.assertEqual(self.r("in", "absent", ["x"]), "unknown")

    def test_exists_is_never_unknown(self):
        for field in ("here", "name", "flag", "lst", "obj", "obj.k.z"):
            self.assertEqual(self.r("exists", field), "true", field)
        for field in ("absent", "obj.nope", "lst.0", "name.deeper", "obj.k.z.deeper", "Name"):
            self.assertEqual(self.r("exists", field), "false", field)
        self.assertEqual(self.r("exists", "empty", event={"empty": None}), "true")
        self.assertEqual(self.r("exists", "empty", event={"empty": ""}), "true")
        self.assertEqual(self.r("exists", "empty", event={"empty": []}), "true")
        self.assertEqual(self.r("exists", "empty", event={"empty": False}), "true")

    def test_gte_lte_take_json_integers_only(self):
        self.assertEqual(self.r("gte", "n", 7), "true")
        self.assertEqual(self.r("gte", "n", 8), "false")
        self.assertEqual(self.r("lte", "n", 7), "true")
        self.assertEqual(self.r("lte", "n", 6), "false")
        for field in ("digits", "ratio", "flag", "lst", "name", "absent"):
            self.assertEqual(self.r("gte", field, 1), "unknown", field)
            self.assertEqual(self.r("lte", field, 1), "unknown", field)

    def test_lookup_is_exact_through_nested_objects(self):
        self.assertEqual(self.r("equals", "obj.k.z", "deep"), "true")
        self.assertEqual(self.r("equals", "OBJ.k.z", "deep"), "unknown")        # keys match in case
        self.assertEqual(self.r("equals", "obj.k.z.q", "deep"), "unknown")      # a non-object on the path
        self.assertEqual(self.r("equals", "lst.0", 1), "unknown")               # a list on the path
        self.assertEqual(self.r("equals", "obj.k", "x"), "unknown")             # an object where a text is wanted
        self.assertEqual(self.r("equals", "a.b", "x", event={"a.b": "x"}), "unknown")   # a dotted key is not a name

    def test_reasons_say_what_was_unknown_and_what_decided(self):
        got = one("equals", "absent", "x")
        self.assertEqual(got["reasons"], ["missing field: absent"])
        self.assertEqual(one("gte", "name", 1)["reasons"], ["wrong type: name expected integer"])
        self.assertEqual(one("contains", "n", "x")["reasons"], ["wrong type: n expected text"])
        self.assertEqual(one("equals", "obj.k.z.q", "x")["reasons"], ["wrong type: obj.k.z.q expected object on the path"])
        self.assertEqual(one("equals", "name", "alpha")["reasons"], ["name equals: true"])
        got = run({"op": "all", "children": [T, F, U]})
        self.assertEqual(got["reasons"], ["name equals: false", "missing field: absent"])

    def test_case_insensitive_is_simple_lower_casing_after_the_one_line_reading(self):
        self.assertEqual(one("equals", "a", "x y", event={"a": "X\t​ Y"})["result"], "true")
        self.assertEqual(one("equals", "a", "ǆ", event={"a": "Ǆ"})["result"], "true")
        # not locale-aware: a dotted capital I lower-cases the Unicode way, never to a Turkish dotless i
        self.assertEqual(one("equals", "a", "ı", event={"a": "I"})["result"], "false")
        self.assertEqual(one("equals", "a", "X\tY", event={"a": "x y"}, case=True)["result"], "false")


class Invalid(unittest.TestCase):
    CASES = {
        "empty all": {"op": "all", "children": []},
        "empty any": {"op": "any", "children": []},
        "nested empty": {"op": "all", "children": [T, {"op": "any", "children": []}]},
        "no logic": {},
        "not a table": [T],
        "text": "x",
        "none": None,
        "unknown op": {"op": "matches", "field": "a", "value": "b"},
        "no op": {"field": "a", "value": "b"},
        "op not text": {"op": 3, "field": "a", "value": "b"},
        "non-text field": {"op": "equals", "field": 7, "value": "b"},
        "empty field": {"op": "equals", "field": "", "value": "b"},
        "missing field key": {"op": "equals", "value": "b"},
        "equals float": {"op": "equals", "field": "a", "value": 1.5},
        "equals bool": {"op": "equals", "field": "a", "value": True},
        "equals list": {"op": "equals", "field": "a", "value": ["x"]},
        "equals null": {"op": "equals", "field": "a", "value": None},
        "contains int": {"op": "contains", "field": "a", "value": 3},
        "gte text": {"op": "gte", "field": "a", "value": "3"},
        "gte float": {"op": "gte", "field": "a", "value": 3.0},
        "lte bool": {"op": "lte", "field": "a", "value": False},
        "in not list": {"op": "in", "field": "a", "value": "x"},
        "in float entry": {"op": "in", "field": "a", "value": [1.5]},
        "in bool entry": {"op": "in", "field": "a", "value": [True]},
        "in nested entry": {"op": "in", "field": "a", "value": [["x"]]},
        "exists with value": {"op": "exists", "field": "a", "value": "x"},
        "no value": {"op": "equals", "field": "a"},
        "case not bool": {"op": "equals", "field": "a", "value": "x", "case": "yes"},
        "children not list": {"op": "all", "children": {"op": "exists", "field": "a"}},
        "all with child": {"op": "all", "child": T},
        "not without child": {"op": "not"},
        "not with children": {"op": "not", "children": [T]},
        "not child is text": {"op": "not", "child": "x"},
        "child not a table": {"op": "any", "children": [T, 4]},
        "unknown key": {"op": "exists", "field": "a", "feild": "typo"},
        "empty contains": {"op": "contains", "field": "a", "value": ""},
        "blank startswith": {"op": "startswith", "field": "a", "value": "   "},
        "tab endswith": {"op": "endswith", "field": "a", "value": "\t\n"},
        "invisible contains": {"op": "contains", "field": "a", "value": "\u200b"},
        "blank contains case": {"op": "contains", "field": "a", "value": " ", "case": True},
    }

    def test_each_is_invalid_with_a_reason_never_evaluated_never_fired(self):
        for name, logic in self.CASES.items():
            with self.subTest(name):
                status, reason = check(logic)
                self.assertEqual(status, "invalid")
                self.assertTrue(reason and "\n" not in reason)
                got = run(logic)
                self.assertEqual((got["result"], got["fired"]), ("unknown", False))
                self.assertEqual(got["reasons"], [reason])

    def test_the_independent_checker_agrees_on_every_case(self):
        from detectlib import lint
        for name, logic in self.CASES.items():
            with self.subTest(name):
                self.assertEqual(lint.validate_logic(logic)[0], "invalid")

    def test_the_reasons_are_exact_for_the_ruled_cases(self):
        self.assertEqual(check({"op": "all", "children": []}), ("invalid", "empty all node at logic"))
        self.assertEqual(check({"op": "any", "children": [T, {"op": "all", "children": []}]}),
                         ("invalid", "empty all node at logic.children[1]"))
        self.assertEqual(check({}), ("invalid", "no condition at all"))
        self.assertEqual(check({"op": "matches", "field": "a", "value": "b"}),
                         ("invalid", "unknown node kind or operator matches at logic"))
        self.assertEqual(check({"op": "equals", "field": 3, "value": "b"}), ("invalid", "non-text field name at logic"))

    def test_a_valid_tree_is_valid_and_a_hostile_op_text_is_shown_on_one_line(self):
        self.assertEqual(check({"op": "not", "child": {"op": "any", "children": [T, F]}}), ("valid", None))
        status, reason = check({"op": "x\n" + "y" * 500, "field": "a", "value": "b"})
        self.assertEqual(status, "invalid")
        self.assertNotIn("\n", reason)
        self.assertLess(len(reason), 200)


class Limits(unittest.TestCase):
    def chain(self, depth):
        node = T
        for _ in range(depth - 1):
            node = {"op": "not", "child": node}
        return node

    def test_depth_10_is_valid_and_11_is_over_limit_and_stored_whole(self):
        self.assertEqual(check(self.chain(10)), ("valid", None))
        self.assertEqual(check(self.chain(11)), ("over-limit", "depth over 10"))
        got = run(self.chain(11))
        self.assertEqual((got["result"], got["fired"], got["reasons"]), ("unknown", False, ["depth over 10"]))

    def test_a_very_deep_tree_is_over_limit_without_recursing(self):
        node = T
        for _ in range(5000):
            node = {"op": "not", "child": node}
        self.assertEqual(check(node), ("over-limit", "depth over 10"))

    def test_children_per_node(self):
        self.assertEqual(check({"op": "any", "children": [T] * 50}), ("valid", None))
        self.assertEqual(check({"op": "any", "children": [T] * 51}), ("over-limit", "more than 50 children in one node"))

    def test_conditions_in_all(self):
        ok = {"op": "all", "children": [{"op": "any", "children": [T] * 50} for _ in range(4)]}
        self.assertEqual(check(ok), ("valid", None))
        more = {"op": "all", "children": [{"op": "any", "children": [T] * 50} for _ in range(4)] + [T]}
        self.assertEqual(check(more), ("over-limit", "more than 200 conditions in all"))
        over = {"op": "all", "children": [{"op": "any", "children": [T] * 50} for _ in range(4)] + [T, T]}
        self.assertEqual(check(over), ("over-limit", "more than 200 conditions in all"))

    def test_value_field_and_in_list_lengths(self):
        self.assertEqual(check({"op": "equals", "field": "a", "value": "x" * 1000}), ("valid", None))
        self.assertEqual(check({"op": "equals", "field": "a", "value": "x" * 1001}), ("over-limit", "value over 1000 characters"))
        self.assertEqual(check({"op": "equals", "field": "a" * 1000, "value": "x"}), ("valid", None))
        self.assertEqual(check({"op": "equals", "field": "a" * 1001, "value": "x"}), ("over-limit", "field name over 1000 characters"))
        self.assertEqual(check({"op": "in", "field": "a", "value": ["x"] * 200}), ("valid", None))
        self.assertEqual(check({"op": "in", "field": "a", "value": ["x"] * 201}), ("over-limit", "in list over 200 entries"))
        self.assertEqual(check({"op": "in", "field": "a", "value": ["x" * 1001]}), ("over-limit", "value over 1000 characters"))

    def test_nothing_is_truncated_the_logic_is_not_changed(self):
        logic = {"op": "any", "children": [T] * 51}
        before = repr(logic)
        run(logic)
        self.assertEqual(repr(logic), before)


class EventBounds(unittest.TestCase):
    def test_event_limits_make_the_evaluation_unknown_with_the_reason(self):
        deep = {"a": {"b": {"c": {"d": {"e": {"f": {"g": {"h": {"i": 1}}}}}}}}}       # nine levels
        got = run(T, deep)
        self.assertEqual((got["result"], got["fired"], got["reasons"]), ("unknown", False, ["event deeper than 8 levels"]))
        eight = {"a": {"b": {"c": {"d": {"e": {"f": {"g": {"h": 1}}}}}}}}
        self.assertEqual(run({"op": "exists", "field": "a"}, eight)["result"], "true")
        many = {f"k{n}": 1 for n in range(501)}
        self.assertEqual(run(T, many)["reasons"], ["event has more than 500 keys"])
        self.assertEqual(run({"op": "exists", "field": "k1"}, {f"k{n}": 1 for n in range(500)})["result"], "true")
        big = {"a": "x" * 70000}
        self.assertEqual(run(T, big)["reasons"], ["event over 64 KiB"])
        self.assertEqual(run(T, ["x"])["reasons"], ["event is not an object"])

    def test_a_list_counts_as_a_level_and_its_objects_count_keys(self):
        self.assertEqual(run({"op": "exists", "field": "a"}, {"a": [[[[[[[1]]]]]]]})["result"], "true")     # the table and 7 lists: 8
        self.assertEqual(run({"op": "exists", "field": "a"}, {"a": [[[[[[[[1]]]]]]]]})["result"], "unknown")  # and 8 lists: 9
        self.assertEqual(run({"op": "exists", "field": "a"}, {"a": [{"k": 1}] * 3})["result"], "true")


class Reasons(unittest.TestCase):
    def test_reasons_are_capped_at_50_with_a_counted_cut(self):
        fields = [{"op": "equals", "field": f"m{n}", "value": "x"} for n in range(50)]
        logic = {"op": "all", "children": [{"op": "all", "children": fields[:25]}, {"op": "all", "children": fields[25:]},
                                           {"op": "any", "children": fields[:20]}]}
        got = run(logic)
        self.assertEqual(got["result"], "unknown")
        self.assertEqual(len(got["reasons"]), 50)
        total = 50 + 20
        self.assertEqual(got["reasons"][-1], f"cut: {total - 49} more reasons")
        self.assertEqual(got["reasons"][0], "missing field: m0")


class Pure(unittest.TestCase):
    def test_no_regular_expression_no_eval_no_import_beyond_the_standard_library(self):
        path = Path(__file__).resolve().parent.parent / "detectlib" / "evaluate.py"
        tree = ast.parse(path.read_text(encoding="utf-8"))
        imports = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports |= {a.name.split(".")[0] for a in node.names}
            elif isinstance(node, ast.ImportFrom):
                imports.add(("." * node.level + (node.module or "")).split(".")[0] or node.module or "")
            elif isinstance(node, ast.Name) and node.id in ("eval", "exec", "compile", "__import__", "open"):
                self.fail(f"{node.id} is used")
        self.assertFalse(imports & {"re", "fnmatch", "glob", "os", "subprocess", "socket", "time", "random", "datetime"}, imports)

    def test_the_same_input_gives_the_same_answer_and_the_inputs_are_not_changed(self):
        logic = {"op": "all", "children": [T, {"op": "not", "child": F}]}
        event = {"here": 1, "name": "Alpha"}
        before = (repr(logic), repr(event))
        self.assertEqual(run(logic, event), run(logic, event))
        self.assertEqual((repr(logic), repr(event)), before)


if __name__ == "__main__":
    unittest.main()
