"""The rule logic: what is valid, invalid or over a limit (decisions R3, R4, R5; design 2).

A rule's `logic` is JSON of any shape (it is stored whole, whatever it is); `check` says whether it is a tree this library can
evaluate: a table of `all` or `any` (with a non-empty list `children`), `not` (with a table `child`) or a condition (`op`,
`field`, `value`, and an optional boolean `case`). The answer is one of

    ("valid", None)
    ("invalid", reason)      a shape no evaluator can read: an empty node, no condition, an unknown kind or operator, a field
                             name that is not a text, a value of a JSON type the operator does not take, a key not known
    ("over-limit", reason)   within the grammar but past a limit: depth 10, 50 children in a node, 200 conditions in all, a
                             value or a field name of 1000 characters, an `in` list of 200 entries

Nothing is ever cut to fit a limit. The tree is walked once, first to last (a node, then its children in order, no recursion,
so a tree of any depth is only read as far as the first problem); the FIRST problem met decides which of the two it is. A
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
    """None where the value is right for the operator, else (status, reason)."""
    if op == "exists":
        if "value" in node:
            return "invalid", f"exists takes no value at {path}"
        return None
    if "value" not in node:
        return "invalid", f"{op} has no value at {path}"
    value = node["value"]
    if op in ("gte", "lte"):
        return None if _is_int(value) else ("invalid", f"{op} takes a JSON integer at {path}")
    if op in TEXT_OPERATORS:
        if not isinstance(value, str):
            return "invalid", f"{op} takes a text at {path}"
    elif op == "equals":
        if not (isinstance(value, str) or _is_int(value)):
            return "invalid", f"equals takes a text or an integer at {path}"
    else:  # in
        if not isinstance(value, list):
            return "invalid", f"in takes a list of texts or integers at {path}"
        if len(value) > IN_ENTRIES:
            return "over-limit", "in list over 200 entries"
        for entry in value:
            if not (isinstance(entry, str) or _is_int(entry)):
                return "invalid", f"in takes a list of texts or integers at {path}"
            if isinstance(entry, str) and len(entry) > TEXT:
                return "over-limit", "value over 1000 characters"
        return None
    if isinstance(value, str) and len(value) > TEXT:
        return "over-limit", "value over 1000 characters"
    return None


def check(logic):
    """(status, reason): see the module's text."""
    if not isinstance(logic, dict) or not logic:
        return "invalid", "no condition at all"
    stack = [(logic, 1, "logic")]
    conditions = 0
    while stack:
        node, depth, path = stack.pop()
        if depth > DEPTH:
            return "over-limit", "depth over 10"
        if not isinstance(node, dict):
            return "invalid", f"a node that is not a table at {path}"
        op = node.get("op")
        if not isinstance(op, str):
            return "invalid", f"a node with no op at {path}"
        if op in ("all", "any"):
            extra = sorted(k for k in node if k not in ("op", "children"))
            if extra:
                return "invalid", f"unknown key {_shown(extra[0])} at {path}"
            children = node.get("children")
            if not isinstance(children, list):
                return "invalid", f"{op} has no list of children at {path}"
            if not children:
                return "invalid", f"empty {op} node at {path}"
            if len(children) > CHILDREN:
                return "over-limit", "more than 50 children in one node"
            for number in range(len(children) - 1, -1, -1):
                stack.append((children[number], depth + 1, f"{path}.children[{number}]"))
        elif op == "not":
            extra = sorted(k for k in node if k not in ("op", "child"))
            if extra:
                return "invalid", f"unknown key {_shown(extra[0])} at {path}"
            if not isinstance(node.get("child"), dict):
                return "invalid", f"not has no child table at {path}"
            stack.append((node["child"], depth + 1, f"{path}.child"))
        elif op in OPERATORS:
            conditions += 1
            if conditions > CONDITIONS:
                return "over-limit", "more than 200 conditions in all"
            extra = sorted(k for k in node if k not in CONDITION_KEYS)
            if extra:
                return "invalid", f"unknown key {_shown(extra[0])} at {path}"
            field = node.get("field")
            if not isinstance(field, str):
                return "invalid", f"non-text field name at {path}"
            if not field:
                return "invalid", f"empty field name at {path}"
            if len(field) > TEXT:
                return "over-limit", "field name over 1000 characters"
            if "case" in node and not isinstance(node["case"], bool):
                return "invalid", f"case is not true or false at {path}"
            problem = _value(op, node, path)
            if problem:
                return problem
        else:
            return "invalid", f"unknown node kind or operator {_shown(op)} at {path}"
    return "valid", None
