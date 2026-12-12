"""The rule logic: what is valid, invalid or over a limit (decisions R3, R4, R5; design 2).

A rule's `logic` is JSON of any shape (it is stored whole, whatever it is); `check` says whether it is a tree this library can
evaluate: a table of `all` or `any` (with a non-empty list `children`), `not` (with a table `child`) or a condition (`op`,
`field`, `value`, and an optional boolean `case`). The answer is one of

    ("valid", None)
    ("invalid", reason)      a shape no evaluator can read: an empty node, no condition, an unknown kind or operator, a field
                             name that is not a text, a value of a JSON type the operator does not take, a key not known
    ("over-limit", reason)   within the grammar but past a limit: depth 10, 50 children in a node, 200 conditions in all, a
                             value or a field name of 1000 characters, an `in` list of 200 entries

Nothing is ever cut to fit a limit. The tree is walked once, first to last (a node, then its children in order, no recursion).
A limit passed ANYWHERE makes the logic `over-limit` (the first limit met stops the walk); else the first problem met makes it
`invalid` (ruling K7). Every position of the tree counts for depth, whether a node is there or not; the root is level 1. A
valid tree holds at most 200 conditions and ten levels, so the walk is bounded; one that is not stops at the first problem.
"""

import unicodedata

DEPTH = 10
CHILDREN = 50
CONDITIONS = 200
TEXT = 1000
IN_ENTRIES = 200
OPERATORS = ("equals", "contains", "startswith", "endswith", "in", "exists", "gte", "lte")
NODE_KINDS = ("all", "any", "not")
CONDITION_KEYS = {"op", "field", "value", "case"}
TEXT_OPERATORS = ("contains", "startswith", "endswith")
REASON_CAP = 40


def _drop(value, categories):
    """The text without the characters of these categories that are not white space; found among the distinct characters only, so
    the work on a long text is the speed of the C library."""
    bad = {ord(c): None for c in set(value) if unicodedata.category(c) in categories and not c.isspace()}
    return value.translate(bad) if bad else value


def reading(value):
    """The one-line reading of a text: NFKC; format characters out; white space folded to one space; the other control
    characters out; stripped. Case-insensitive comparison lower-cases the reading (simple lower-casing, not locale-aware)."""
    if not value.isascii():
        value = unicodedata.normalize("NFKC", value)
    value = " ".join(_drop(value, ("Cf",)).split())
    return " ".join(_drop(value, ("Cc", "Cs")).split())


def _shown(value):
    line = reading(value) if isinstance(value, str) else repr(type(value).__name__)
    return line[:REASON_CAP]


def _is_int(value):
    return type(value) is int


def _value(op, node, path):
    """(the reason the value is wrong for the operator or None, the limit it passes or None)."""
    if op == "exists":
        return (f"exists takes no value at {path}", None) if "value" in node else (None, None)
    if "value" not in node:
        return f"{op} has no value at {path}", None
    value = node["value"]
    if op in ("gte", "lte"):
        return (None if _is_int(value) else f"{op} takes a JSON integer at {path}"), None
    if op == "in":
        if not isinstance(value, list):
            return f"in takes a list of texts or integers at {path}", None
        over = None
        if len(value) > IN_ENTRIES:
            over = "in list over 200 entries"
        elif any(isinstance(entry, str) and len(entry) > TEXT for entry in value):
            over = "value over 1000 characters"
        bad = None if all(isinstance(e, str) or _is_int(e) for e in value) else f"in takes a list of texts or integers at {path}"
        return bad, over
    if op == "equals" and not (isinstance(value, str) or _is_int(value)):
        return f"equals takes a text or an integer at {path}", None
    if op in TEXT_OPERATORS and not isinstance(value, str):
        return f"{op} takes a text at {path}", None
    if op in TEXT_OPERATORS and not reading(value):
        # a text that reads as nothing (empty, white space, invisible characters) is found in every text
        return f"{op} takes a text that is not blank at {path}", None
    return None, ("value over 1000 characters" if isinstance(value, str) and len(value) > TEXT else None)


def check(logic):
    """(status, reason): see the module's text. The first limit passed (in the order node, then children) is the answer
    `over-limit` and the walk stops; without one, the first problem is the answer `invalid`."""
    if not isinstance(logic, dict) or not logic:
        return "invalid", "no condition at all"
    stack = [(logic, 1, "logic")]
    conditions = 0
    invalid = None
    while stack:
        node, depth, path = stack.pop()
        if depth > DEPTH:
            return "over-limit", "depth over 10"
        if not isinstance(node, dict):
            invalid = invalid or f"a node that is not a table at {path}"
            continue
        op = node.get("op")
        if not isinstance(op, str):
            invalid = invalid or f"a node with no op at {path}"
            continue
        if op in ("all", "any"):
            extra = sorted(k for k in node if k not in ("op", "children"))
            if extra:
                invalid = invalid or f"unknown key {_shown(extra[0])} at {path}"
            children = node.get("children")
            if not isinstance(children, list):
                invalid = invalid or f"{op} has no list of children at {path}"
            elif not children:
                invalid = invalid or f"empty {op} node at {path}"
            elif len(children) > CHILDREN:
                return "over-limit", "more than 50 children in one node"
            else:
                for number in range(len(children) - 1, -1, -1):
                    stack.append((children[number], depth + 1, f"{path}.children[{number}]"))
        elif op == "not":
            extra = sorted(k for k in node if k not in ("op", "child"))
            if extra:
                invalid = invalid or f"unknown key {_shown(extra[0])} at {path}"
            if "child" not in node:
                invalid = invalid or f"not has no child table at {path}"
            else:
                stack.append((node["child"], depth + 1, f"{path}.child"))
        elif op in OPERATORS:
            conditions += 1
            if conditions > CONDITIONS:
                return "over-limit", "more than 200 conditions in all"
            extra = sorted(k for k in node if k not in CONDITION_KEYS)
            if extra:
                invalid = invalid or f"unknown key {_shown(extra[0])} at {path}"
            field = node.get("field")
            if not isinstance(field, str):
                invalid = invalid or f"non-text field name at {path}"
            elif len(field) > TEXT:
                return "over-limit", "field name over 1000 characters"
            elif not field:
                invalid = invalid or f"empty field name at {path}"
            if "case" in node and not isinstance(node["case"], bool):
                invalid = invalid or f"case is not true or false at {path}"
            bad, over = _value(op, node, path)
            if over:
                return "over-limit", over
            invalid = invalid or bad
        else:
            invalid = invalid or f"unknown node kind or operator {_shown(op)} at {path}"
    return ("invalid", invalid) if invalid else ("valid", None)
