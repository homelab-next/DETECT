"""The reference evaluator: a pure function from a rule's logic and one event to {result, fired, reasons} (decisions R1 to R8).

    evaluate(logic, event) -> {"result": "true" | "false" | "unknown", "fired": bool, "reasons": [str, ...]}

Three values. A condition is true or false only when the field is there and is of the type the operator takes; a missing
field, a field of the wrong type and a value of the wrong type are `unknown` with a reason, never `false`. `not(unknown)` is
`unknown`, so a rule that says "not X" does not fire on an event that merely lacks the field. `all` is false if any child is
false, else unknown if any child is unknown, else true; `any` is true if any child is true, else unknown if any child is
unknown, else false. A rule FIRES only when its root is true.

Field lookup is exact: a dotted name is split at `.` and followed through nested objects by keys of the same case; a list or a
non-object on the path is the wrong type. Text comparison is case-insensitive by simple lower-casing of the one-line reading of
both sides (not locale-aware) unless the condition says `case: true`, which compares the texts as they are. Values are JSON
values and are never parsed: no numeric text, no float or boolean as an integer; `gte` and `lte` take integers only; `exists`
takes no value and is the one operator that is never unknown.

Bounded. A logic that is invalid or over a limit (see `logic.check`) is not evaluated: the result is unknown with the reason. An
event is a table of at most 64 KiB (compact UTF-8 JSON), eight levels (the table is level 1; a list is a level too) and 500
keys in all; past that it is not evaluated either. The tree has at most ten levels, so the recursion
is at most ten deep. The cost is at most (conditions) x (value length + field value length): each operator reads each text a
constant number of times. There is no regular expression, no wildcard, no eval and nothing from outside the standard library.
`reasons` holds the conditions that were unknown and those that decided the root, in tree order, at most 50 entries: past that
the first 49 and a last entry `cut: N more reasons` that counts what was left out.
"""

import json

from .logic import check, reading

EVENT_BYTES = 64 * 1024
EVENT_DEPTH = 8
EVENT_KEYS = 500
REASONS = 50


def check_event(event):
    """None where the event is within its limits, else the reason it is not."""
    if not isinstance(event, dict):
        return "event is not an object"
    keys = 0
    stack = [(event, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > EVENT_DEPTH:
            return "event deeper than 8 levels"
        children = node.values() if isinstance(node, dict) else node
        if isinstance(node, dict):
            keys += len(node)
            if keys > EVENT_KEYS:
                return "event has more than 500 keys"
        for child in children:
            if isinstance(child, (dict, list)):
                stack.append((child, depth + 1))
    try:
        size = len(json.dumps(event, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8"))
    except (ValueError, TypeError, RecursionError, UnicodeEncodeError):
        return "event cannot be read as JSON"
    return "event over 64 KiB" if size > EVENT_BYTES else None


def _lookup(event, field):
    """("ok", value), ("missing", None) or ("blocked", None): a list or a non-object on the path."""
    current = event
    for key in field.split("."):
        if not isinstance(current, dict):
            return "blocked", None
        if key not in current:
            return "missing", None
        current = current[key]
    return "ok", current


def _is_int(value):
    return type(value) is int


class _Lower:
    """The lower-cased one-line reading of texts, each read once in one evaluation: the same field text is not read again for
    every condition, which keeps the cost at (conditions) x (value length + field value length)."""

    def __init__(self):
        self.cache = {}

    def __call__(self, value):
        found = self.cache.get(value)
        if found is None:
            found = self.cache[value] = reading(value).lower()
        return found


def _leaf(node, event, lower):
    """(True | False | None, the reason it is unknown or None)."""
    op, field = node["op"], node["field"]
    found, value = _lookup(event, field)
    if op == "exists":
        return found == "ok", None
    if found == "missing":
        return None, f"missing field: {field}"
    if found == "blocked":
        return None, f"wrong type: {field} expected object on the path"
    case = node.get("case") is True
    want = node["value"]
    if op in ("gte", "lte"):
        if not _is_int(value):
            return None, f"wrong type: {field} expected integer"
        return (value >= want if op == "gte" else value <= want), None
    if op == "equals":
        if isinstance(want, str):
            if not isinstance(value, str):
                return None, f"wrong type: {field} expected text"
            return (value == want if case else lower(value) == lower(want)), None
        if not _is_int(value):
            return None, f"wrong type: {field} expected integer"
        return value == want, None
    if op == "in":
        if isinstance(value, str):
            if case:
                return value in [entry for entry in want if isinstance(entry, str)], None
            mine = lower(value)
            return any(isinstance(entry, str) and lower(entry) == mine for entry in want), None
        if _is_int(value):
            return any(_is_int(entry) and entry == value for entry in want), None
        return None, f"wrong type: {field} expected text or integer"
    if not isinstance(value, str):
        return None, f"wrong type: {field} expected text"
    left, right = (value, want) if case else (lower(value), lower(want))
    if op == "contains":
        return right in left, None
    if op == "startswith":
        return left.startswith(right), None
    return left.endswith(right), None


class _Walk:
    def __init__(self, event):
        self.event, self.count, self.lower = event, 0, _Lower()

    def node(self, node):
        """(value, decided, unknowns): decided and unknowns are lists of (position of the condition, reason)."""
        op = node["op"]
        if op in ("all", "any"):
            parts = [self.node(child) for child in node["children"]]
            values = [p[0] for p in parts]
            unknowns = [u for p in parts for u in p[2]]
            first, last = (False, True) if op == "all" else (True, False)
            if first in values:
                return first, parts[values.index(first)][1], unknowns
            if None in values:
                return None, [], unknowns
            return last, [d for p in parts for d in p[1]], unknowns
        if op == "not":
            value, decided, unknowns = self.node(node["child"])
            return (None if value is None else not value), decided, unknowns
        position = self.count
        self.count += 1
        value, why = _leaf(node, self.event, self.lower)
        if value is None:
            return None, [], [(position, why)]
        return value, [(position, f"{node['field']} {op}: {'true' if value else 'false'}")], []


def evaluate(logic, event):
    """The result of a rule's logic on one event (the module's text)."""
    status, reason = check(logic)
    if status != "valid":
        return {"result": "unknown", "fired": False, "reasons": [reason]}
    problem = check_event(event)
    if problem:
        return {"result": "unknown", "fired": False, "reasons": [problem]}
    value, decided, unknowns = _Walk(event).node(logic)
    listed = [why for _, why in sorted(set(decided) | set(unknowns))]
    if len(listed) > REASONS:
        listed = listed[:REASONS - 1] + [f"cut: {len(listed) - (REASONS - 1)} more reasons"]
    return {"result": {True: "true", False: "false", None: "unknown"}[value], "fired": value is True, "reasons": listed}
