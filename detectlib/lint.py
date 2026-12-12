"""The independent checker of a DETECT data folder, with its own rule evaluator.

Written from the design (docs/design.md and its invariants D01 to D75), the decisions (docs/decisions.md, rulings R1 to R9)
and the family rulings alone. It imports the standard library only and shares nothing with the library it checks: the
canonical JSON, the hashes, the one-line reading of text, the IDs, the three-valued evaluator, the derived states and the
derived coverage are all stated again here. It matches no rule or event content with a regular expression and runs no
code from a record.

    validate_logic(logic)                       -> ("valid" | "invalid" | "over-limit", reason)
    validate_event(event)                       -> ("valid" | "invalid", reason)
    evaluate(logic, event)                      -> {"result": True | False | None, "fired": bool, "reasons": [...]}
    derive_fixture_results(path)                -> {rule key: {fixture key: met | not-met | inconclusive | invalid}}
    derive_states(path)                         -> {key: {"state": ..., "logic": ..., "fixtures": ...}}
    derive_coverage(path, sources, as_of)       -> the detect-coverage/1 document, derived
    check_folder(path, catalogues, sources, as_of) -> (problems, notes)
    check_answer(document, path, ...)           -> problems
    check_coverage(document, path, ...)         -> problems
    python3 -m detectlib.lint --data DIR [--catalogue FILE]... [--sources FILE] [--as-of D] [--json]

A problem is a break of something the decisions, the design or a family ruling say plainly. A note is a point they leave open,
an odd thing that is not forbidden, or a stale reference: nothing a person must fix. Each line starts with the invariant it
concerns (`D06`) or with `FILE`, `SCHEMA`, `NOTE`.
Exit: 0 clean, 1 a problem, 3 only notes, 2 the folder cannot be read.
"""
import argparse
import datetime
import hashlib
import json
import os
import platform
import sys
import unicodedata

# ---- the words of the design, stated again --------------------------------------------------------------------------

OPERATORS = ("equals", "contains", "startswith", "endswith", "in", "exists", "gte", "lte")
NODE_KINDS = ("all", "any", "not")
SEVERITIES = ("low", "medium", "high", "critical")
EXPECTS = ("must_fire", "must_not_fire", "evasion")
DECISION_WORDS = ("approve", "reject")
STATES = ("draft", "approved-stated", "rejected-stated", "superseded")
LOGIC_WORDS = ("valid", "invalid", "over-limit")
FIXTURE_WORDS = ("pass", "fail", "missing")
RESULT_WORDS = ("met", "not-met", "inconclusive", "invalid")
TRUST_WORDS = ("skeleton", "drafted", "reviewed", "tested")
MAX_DEPTH = 10
MAX_CHILDREN = 50
MAX_CONDITIONS = 200
MAX_VALUE = 1000
MAX_IN = 200
EVENT_BYTES = 64 * 1024
EVENT_DEPTH = 8
EVENT_KEYS = 500
REASONS_CAP = 50
TEXT_CAP = 1000
GAP_CAP = 20
ATTACK_CAP = 50
FIELDS_CAP = 100
FIXTURE_NAMES_CAP = 50
CORR_RULES_MIN, CORR_RULES_MAX = 2, 20
FILE_BYTES = 1 << 20
SNAPSHOT_ITEMS_CAP = 20000
STATED_NOTE = "stated: this decision is a claim written in a file, not an authenticated record"
STALE_NOTE = "stale: the decision was written against a different version of the record"

KINDS = (("rule", "rules", "detect-rule/1"), ("fixture", "fixtures", "detect-fixture/1"),
         ("correlation", "correlations", "detect-correlation/1"), ("request", "requests", "detect-request/1"),
         ("decision", "decisions", "detect-decision/1"))
ID_CODE = {"rule": "D01", "fixture": "D02", "correlation": "D03", "request": "D04", "decision": "D05"}
HASH_CODE = {"rule": "D06", "fixture": "D07", "correlation": "D08", "request": "D09"}

DEFINED = {
    "rule": ("schema", "id", "version", "title", "summary", "attack", "severity", "logic", "telemetry", "triage",
             "fixtures", "replaces", "review_date", "defaults", "gap_notes", "created", "content_hash",
             "references_checked", "catalogue", "item_sha256"),
    "fixture": ("schema", "id", "version", "rule_id", "expect", "reason", "event", "replaces", "defaults", "gap_notes",
                "created", "content_hash"),
    "correlation": ("schema", "id", "version", "rules", "entity_field", "window_seconds", "scores", "threshold",
                    "replaces", "defaults", "gap_notes", "created", "content_hash"),
    "request": ("schema", "id", "version", "technique", "why", "source_ref", "replaces", "defaults", "gap_notes",
                "created", "content_hash"),
    "decision": ("schema", "id", "target", "target_sha256", "decision", "by", "date", "reason"),
}
COMPUTED_KEYS = ("state", "trust_status", "logic_status", "fixtures_result", "fixtures_status", "coverage")
REQUEST_COMPUTED = ("status", "closed_by")      # a request is open or closed by its decisions: derived, never stored

GAP_TEXTS = (
    "severity not in the known list, kept as medium", "summary not stated", "title not stated",
    "rule has no ATT&CK tags", "rule has no logic", "rule has no telemetry", "telemetry source not stated",
    "telemetry event class not stated", "telemetry names no fields", "rule names no fixtures",
    "fixture states no reason", "fixture has no event", "fixture states no expect", "correlation names no rules",
    "correlation names no entity field", "correlation states no time window", "correlation names no scores",
    "correlation states no threshold", "request names no technique", "request states no reason")
DEFAULT_ROWS = ("expect: must_fire (default)", "window_seconds: 3600 (default)", "threshold: 50 (default)")


class FolderUnreadable(Exception):
    """The data folder itself cannot be read (exit 2)."""


# ---- small helpers --------------------------------------------------------------------------------------------------

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def sha(value):
    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()


def _sha_or_none(value):
    try:
        return sha(value)
    except (ValueError, TypeError, RecursionError):
        return None


def fold_line(text, cap=TEXT_CAP):
    """Family ruling 2: NFKC; format characters out; white space folded; other control characters out; stripped; cut."""
    t = unicodedata.normalize("NFKC", text)
    t = "".join(c for c in t if unicodedata.category(c) != "Cf")
    t = " ".join(t.split())
    t = "".join(c for c in t if unicodedata.category(c) not in ("Cc", "Cs"))
    t = " ".join(t.split())
    return t[:cap]


def _hidden(text):
    return any(unicodedata.category(c) in ("Cc", "Cf", "Cs") for c in text)


def _isint(x):
    return isinstance(x, int) and not isinstance(x, bool)


def _isstr(x):
    return isinstance(x, str)


def _digits(s):
    return bool(s) and all(c in "0123456789" for c in s)


def _date(x):
    if not (_isstr(x) and len(x) == 10 and x[4] == "-" and x[7] == "-" and _digits(x[:4] + x[5:7] + x[8:])):
        return False
    try:
        datetime.date.fromisoformat(x)
    except ValueError:
        return False
    return True


def _hex(x):
    return _isstr(x) and len(x) == 64 and all(c in "0123456789abcdef" for c in x)


def _hexnull(x):
    return x is None or _hex(x)


def _shown(text, n=40):
    return fold_line(str(text), n)


def _slug_ok(rest):
    low = "abcdefghijklmnopqrstuvwxyz0123456789"
    return bool(rest) and rest[0] in low and all(c in low + ".-" for c in rest)


def id_shape_ok(kind, rid):
    """D01 to D05: the shape of each kind's ID (and the contract's plain token: at most 100 characters)."""
    if not _isstr(rid) or len(rid) > 100:
        return False
    if kind == "rule":
        return rid.startswith("det.") and _slug_ok(rid[4:])
    if kind == "fixture":
        return rid.startswith("fix.") and _slug_ok(rid[4:])
    if kind == "correlation":
        return rid.startswith("corr.") and _slug_ok(rid[5:])
    if kind == "request":
        return rid.startswith("DRQ-") and len(rid) >= 8 and _digits(rid[4:])
    if kind == "decision":
        return rid.startswith("DEC-") and len(rid) >= 8 and _digits(rid[4:])
    return False


def _number(rid):
    tail = rid.rsplit("-", 1)[-1] if _isstr(rid) else ""
    return int(tail) if _digits(tail) else -1


def _token(x):
    return _isstr(x) and 2 <= len(x) <= 16 and x[0] in "abcdefghijklmnopqrstuvwxyz" and all(
        c in "abcdefghijklmnopqrstuvwxyz0123456789" for c in x)


def attack_kind(tag):
    """technique T0000 or T0000.000, tactic TA0000, group G0000, software S0000; anything else None."""
    if not _isstr(tag):
        return None
    if tag.startswith("TA") and len(tag) == 6 and _digits(tag[2:]):
        return "tactic"
    if tag.startswith("T") and ((len(tag) == 5 and _digits(tag[1:])) or (
            len(tag) == 9 and _digits(tag[1:5]) and tag[5] == "." and _digits(tag[6:]))):
        return "technique"
    if tag.startswith("G") and len(tag) == 5 and _digits(tag[1:]):
        return "group"
    if tag.startswith("S") and len(tag) == 5 and _digits(tag[1:]):
        return "software"
    return None


# ---- the rule logic: validity and limits (R3, R4; ruling K7: a limit passed anywhere is over-limit, else invalid) ---------

NODE_KEYS = {"all": ("op", "children"), "any": ("op", "children"), "not": ("op", "child")}
CONDITION_KEYS = ("op", "field", "value", "case")


def _value_problems(op, node, path):
    """(invalid reason or None, over-limit reason or None) of a condition's value. An `in` entry is a text or an integer (a float
    is not a value of the grammar: R5 numeric comparison is integers only)."""
    has = "value" in node
    if op == "exists":
        return (f"exists takes no value at {path}", None) if has else (None, None)
    if not has:
        return f"{op} has no value at {path}", None
    v = node["value"]
    if op == "in":
        if not isinstance(v, list):
            return f"in takes a list of texts or integers at {path}", None
        over = None
        if len(v) > MAX_IN:
            over = "in list over 200 entries"
        elif any(_isstr(e) and len(e) > MAX_VALUE for e in v):
            over = "value over 1000 characters"
        bad = None if all(_isstr(e) or _isint(e) for e in v) else f"in takes a list of texts or integers at {path}"
        return bad, over
    if op in ("gte", "lte"):
        return (None if _isint(v) else f"{op} takes a JSON integer at {path}"), None
    if op == "equals" and not (_isstr(v) or _isint(v)):
        return f"equals takes a text or an integer at {path}", None
    if op != "equals" and not _isstr(v):
        return f"{op} takes a text at {path}", None
    if op != "equals" and not fold_line(v, 10 ** 9):
        return f"{op} takes a text that is not blank at {path}", None
    return None, ("value over 1000 characters" if _isstr(v) and len(v) > MAX_VALUE else None)


def _word(x):
    return _shown(x, 40) if _isstr(x) else repr(type(x).__name__)


def validate_logic(logic):
    """R3, R4, ruling K7. Iterative, so no depth of tree is recursed into. A tree is walked node before children, children in
    order, and every position counts for depth, a node or not (the root is level 1). The first limit passed makes the logic
    `over-limit` and the walk stops; else the first problem met makes it `invalid`; else it is `valid`. A node holds only the keys
    of its kind; a field name is a non-empty text. The reasons are the design's wording (with a place in the tree)."""
    if not isinstance(logic, dict) or not logic:
        return "invalid", "no condition at all"
    invalid = None
    conditions = 0
    stack = [(logic, 1, "logic")]
    while stack:
        node, depth, path = stack.pop()
        if depth > MAX_DEPTH:
            return "over-limit", "depth over 10"
        if not isinstance(node, dict):
            invalid = invalid or f"a node that is not a table at {path}"
            continue
        op = node.get("op")
        if not _isstr(op):
            invalid = invalid or f"a node with no op at {path}"
            continue
        if op in NODE_KINDS:
            extra = sorted(k for k in node if k not in NODE_KEYS[op])
            if extra:
                invalid = invalid or f"unknown key {_word(extra[0])} at {path}"
            if op == "not":
                if "child" not in node:
                    invalid = invalid or f"not has no child table at {path}"
                else:
                    stack.append((node["child"], depth + 1, f"{path}.child"))
                continue
            kids = node.get("children")
            if not isinstance(kids, list):
                invalid = invalid or f"{op} has no list of children at {path}"
            elif not kids:
                invalid = invalid or f"empty {op} node at {path}"
            elif len(kids) > MAX_CHILDREN:
                return "over-limit", "more than 50 children in one node"
            else:
                for number in range(len(kids) - 1, -1, -1):
                    stack.append((kids[number], depth + 1, f"{path}.children[{number}]"))
            continue
        if op not in OPERATORS:
            invalid = invalid or f"unknown node kind or operator {_word(op)} at {path}"
            continue
        conditions += 1
        if conditions > MAX_CONDITIONS:
            return "over-limit", "more than 200 conditions in all"
        extra = sorted(k for k in node if k not in CONDITION_KEYS)
        if extra:
            invalid = invalid or f"unknown key {_word(extra[0])} at {path}"
        field = node.get("field")
        if not _isstr(field):
            invalid = invalid or f"non-text field name at {path}"
        elif len(field) > MAX_VALUE:
            return "over-limit", "field name over 1000 characters"
        elif not field:
            invalid = invalid or f"empty field name at {path}"
        if "case" in node and not isinstance(node["case"], bool):
            invalid = invalid or f"case is not true or false at {path}"
        bad, over = _value_problems(op, node, path)
        if over:
            return "over-limit", over
        invalid = invalid or bad
    if invalid:
        return "invalid", invalid
    return "valid", ""


def logic_fields(logic):
    """Every field name a (possibly broken) logic tree reads, in order of first reading."""
    out, stack, seen = [], [logic], 0
    while stack and seen < 20000:
        node = stack.pop()
        seen += 1
        if isinstance(node, dict):
            if node.get("op") in OPERATORS and _isstr(node.get("field")) and node["field"] not in out:
                out.append(node["field"])
            kids = node.get("children")
            if isinstance(kids, list):
                stack.extend(reversed(kids))
            if "child" in node:
                stack.append(node["child"])
    return out


# ---- the event: limits (R7) -----------------------------------------------------------------------------------------

def validate_event(event):
    """R7: at most 64 KiB as stored (compact canonical JSON), depth 8, 500 keys in all. Iterative."""
    if not isinstance(event, dict):
        return "invalid", "event is not an object"
    keys = 0
    stack = [(event, 1)]
    while stack:
        value, depth = stack.pop()
        if isinstance(value, (dict, list)):
            if depth > EVENT_DEPTH:
                return "invalid", "event deeper than 8 levels"
            if isinstance(value, dict):
                keys += len(value)
                if keys > EVENT_KEYS:
                    return "invalid", "event has more than 500 keys"
                stack.extend((v, depth + 1) for v in value.values())
            else:
                stack.extend((v, depth + 1) for v in value)
    try:
        size = len(json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8"))
    except (ValueError, TypeError, RecursionError, UnicodeEncodeError):
        return "invalid", "event cannot be read as JSON"
    if size > EVENT_BYTES:
        return "invalid", "event over 64 KiB"
    return "valid", ""


# ---- the evaluator (R1, R2, R5, R6, R8) -----------------------------------------------------------------------------

def _lookup(event, field):
    """R6: exact. ("ok", value) | ("missing", None) | ("type", None) for a list or a non-object on the path."""
    cur = event
    for part in field.split("."):
        if not isinstance(cur, dict):
            return "type", None
        if part not in cur:
            return "missing", None
        cur = cur[part]
    return "ok", cur


_LOWER = {}


def _fold_case(text, case):
    """R6: case-insensitive is simple lower-casing of the one-line reading (design 2.2); `case: true` compares the text as it is.
    Each text is read once in one evaluation (`evaluate` empties the cache), which keeps the cost at conditions x length."""
    if case:
        return text
    got = _LOWER.get(text)
    if got is None:
        if text.isascii() and text.isprintable() and text == " ".join(text.split()):
            got = text.lower()
        else:
            got = fold_line(text, 10 ** 9).lower()
        _LOWER[text] = got
    return got


def _condition(node, event):
    """-> (True | False | None, reason or None)."""
    op, field = node["op"], node["field"]
    state, val = _lookup(event, field)
    if op == "exists":
        return state == "ok", None
    if state == "missing":
        return None, f"missing field: {field}"

    def wrong(expected):
        return None, f"wrong type: {field} expected {expected}"
    if state == "type":
        return wrong("object on the path")
    case = node.get("case") is True
    want = node.get("value")
    if op == "equals":
        if _isstr(want):
            return (_fold_case(val, case) == _fold_case(want, case), None) if _isstr(val) else wrong("text")
        return (val == want, None) if _isint(val) else wrong("integer")
    if op in ("contains", "startswith", "endswith"):
        if not _isstr(val):
            return wrong("text")
        a, b = _fold_case(val, case), _fold_case(want, case)
        return (b in a if op == "contains" else a.startswith(b) if op == "startswith" else a.endswith(b)), None
    if op == "in":
        if _isstr(val):
            f = _fold_case(val, case)
            return any(_isstr(e) and _fold_case(e, case) == f for e in want), None
        if _isint(val):
            return any(_isint(e) and e == val for e in want), None
        return wrong("text or integer")
    if not _isint(val):
        return wrong("integer")
    return (val >= want if op == "gte" else val <= want), None


def _eval(node, event):
    """-> (result, reasons). The tree was validated first: at most 10 deep, at most 200 conditions."""
    op = node["op"]
    if op in ("all", "any"):
        kids = [_eval(k, event) for k in node["children"]]
        results = [k[0] for k in kids]
        if op == "all":
            res = False if False in results else (None if None in results else True)
        else:
            res = True if True in results else (None if None in results else False)
        keep = []
        for r, why in kids:
            if r is None or r is res:
                keep.extend(why)
        return res, keep
    if op == "not":
        r, why = _eval(node["child"], event)
        return (None if r is None else not r), why
    r, why = _condition(node, event)
    if r is None:
        return None, [why]
    return r, [f"{op} {node['field']}: {'true' if r else 'false'}"]


def evaluate(logic, event):
    """R1 to R8: three-valued, bounded, deterministic. Invalid or over-limit logic is never evaluated: the result is unknown
    with that reason. `reasons` holds each unknown condition and each that decided the result, at most 50 entries: when
    more, the first 49 and a last entry that counts the rest ("cut: N reasons not shown")."""
    word, reason = validate_logic(logic)
    if word != "valid":
        return {"result": None, "fired": False, "reasons": [reason]}
    ev_word, ev_reason = validate_event(event)       # R7, R8: an event over a limit is not evaluated either (ruling K6)
    if ev_word != "valid":
        return {"result": None, "fired": False, "reasons": [ev_reason]}
    _LOWER.clear()
    res, reasons = _eval(logic, event)
    _LOWER.clear()
    if len(reasons) > REASONS_CAP:
        reasons = reasons[:REASONS_CAP - 1] + [f"cut: {len(reasons) - REASONS_CAP + 1} more reasons"]
    return {"result": res, "fired": res is True, "reasons": reasons}


def met(expect, result):
    """R2: a fixture expectation is met only by a definite result. -> met | not-met | inconclusive."""
    if result is None:
        return "inconclusive"
    want = False if expect == "must_not_fire" else True
    return "met" if result is want else "not-met"


# ---- reading the folder ---------------------------------------------------------------------------------------------

class _Report:
    def __init__(self):
        self.problems = set()
        self.notes = set()

    def hard(self, code, where, message):
        self.problems.add(f"{code} {where}: {message}")

    def soft(self, where, message, code="NOTE"):
        self.notes.add(f"{code} {where}: {message}")


def _no_constant(text):
    raise ValueError("NaN or Infinity (not JSON)")


def _pairs(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise ValueError("a key twice: " + _shown(key))
        seen[key] = value
    return seen


def _loads(raw):
    text = raw.decode("utf-8")
    if text.startswith("﻿"):
        text = text[1:]
    return json.loads(text, object_pairs_hook=_pairs, parse_constant=_no_constant)


def _walk(value):
    """Every (path, value) leaf and every empty container, iteratively."""
    stack = [("", value)]
    while stack:
        path, cur = stack.pop()
        if isinstance(cur, dict) and cur:
            for k in sorted(cur, key=str, reverse=True):
                stack.append((f"{path}.{k}" if path else str(k), cur[k]))
        elif isinstance(cur, list) and cur:
            for i in range(len(cur) - 1, -1, -1):
                stack.append((f"{path}[{i}]", cur[i]))
        else:
            yield path, cur


class _Folder:
    """The records of a data folder, read as data. recs[kind] maps a key (`id@version`, or the id when the record holds no
    version) to (file, record); the first file by name wins and a second one is a hard problem."""

    def __init__(self, path, rep=None, view=None):
        self.path = path
        self.view = view          # {"rules/det.x@1.json": text, ...}: the folder as it would be, read instead of `path`
        self.rep = rep or _Report()
        self.recs = {k[0]: {} for k in KINDS}
        self.by_id = {k[0]: {} for k in KINDS}     # id -> {version: key}
        self.all = {}                               # key -> (kind, file, record)
        if view is not None:
            self._from_view()
            return
        try:
            if not os.path.isdir(path):
                raise FolderUnreadable("not a folder")
            os.listdir(path)
        except OSError as e:
            raise FolderUnreadable(e.__class__.__name__)
        found = False
        for kind, sub, schema in KINDS:
            base = os.path.join(path, sub)
            if os.path.islink(base) or (os.path.exists(base) and not os.path.isdir(base)):
                self.rep.hard("FILE", sub, "not a folder of records")
                continue
            if not os.path.isdir(base):
                continue
            found = True
            try:
                names = sorted(os.listdir(base))
            except OSError:
                raise FolderUnreadable(sub)
            for name in names:
                self._file(kind, sub, schema, base, name)
        if not found:
            self.rep.soft(".", "no record folder (rules, fixtures, correlations, requests, decisions) is there")

    def _from_view(self):
        found = False
        for kind, sub, schema in KINDS:
            names = sorted(k.split("/", 1)[1] for k in self.view if k.startswith(sub + "/") and k.count("/") == 1)
            found = found or bool(names)
            for name in names:
                self._file(kind, sub, schema, None, name)
        if not found:
            self.rep.soft(".", "no record folder (rules, fixtures, correlations, requests, decisions) is there")

    def _file(self, kind, sub, schema, base, name):
        file = f"{sub}/{name}"
        full = os.path.join(base, name) if base is not None else None
        if not name.endswith(".json"):
            self.rep.soft(file, "a file that is not a record name of this folder, not read")
            return
        if full is not None and (os.path.islink(full) or not os.path.isfile(full)):
            self.rep.hard("FILE", file, "not a regular file")
            return
        try:
            if full is None:
                raw = self.view[file].encode("utf-8")
                if len(raw) > FILE_BYTES:
                    self.rep.hard("FILE", file, "larger than 1 MiB")
                    return
                rec = _loads(raw)
            else:
                if os.path.getsize(full) > FILE_BYTES:
                    self.rep.hard("FILE", file, "larger than 1 MiB")
                    return
                with open(full, "rb") as fh:
                    rec = _loads(fh.read())
        except (OSError, ValueError, RecursionError, UnicodeEncodeError) as e:
            self.rep.hard("FILE", file, "unreadable: " + fold_line(e.__class__.__name__ + " " + str(e))[:120])
            return
        if not isinstance(rec, dict):
            self.rep.hard("FILE", file, "not a JSON object")
            return
        if rec.get("schema") != schema:
            self.rep.hard("SCHEMA", file, f"schema is not {schema}")
        stem = name[:-5]
        sid, _, sver = stem.partition("@")
        rid, ver = rec.get("id"), rec.get("version")
        code = ID_CODE[kind]
        if rid != sid:
            self.rep.hard(code, file, "id does not match the file name")
        elif not id_shape_ok(kind, rid):
            self.rep.hard(code, file, "id has the wrong shape")
        if "@" in stem:
            if not _digits(sver) or not _isint(ver) or int(sver) != ver:
                self.rep.hard(code, file, "file name `<id>@<version>` and the record's integer version differ")
        elif _isint(ver) or kind == "rule":
            self.rep.hard(code, file, "a versioned record is written once as `<id>@<version>`")
        if kind == "rule" and not (_isint(ver) and ver >= 1):
            self.rep.hard(code, file, "version is not an integer of 1 or more")
        elif "version" in rec and not (_isint(ver) and ver >= 1):
            self.rep.hard(code, file, "version is not an integer of 1 or more")
        key = rid if _isstr(rid) else sid
        if _isint(ver) and ver >= 1:
            key = f"{key}@{ver}"
        if key in self.recs[kind]:
            self.rep.hard("D38", file, f"duplicate id: {key} appears in two files ({self.recs[kind][key][0]})")
            return
        self.recs[kind][key] = (file, rec)
        self.all.setdefault(key, (kind, file, rec))
        vnum = ver if _isint(ver) and ver >= 1 else 0
        self.by_id[kind].setdefault(rid if _isstr(rid) else sid, {})[vnum] = key

    def keys(self, kind):
        return sorted(self.recs[kind], key=lambda k: (k.split("@")[0], _vnum(k)))

    def get(self, kind, key):
        hit = self.recs[kind].get(key)
        return hit[1] if hit else None


def _vnum(key):
    tail = key.split("@")[1] if "@" in key else ""
    return int(tail) if _digits(tail) else 0


def record_hash(kind, rec):
    """Family ruling 1: SHA-256 of the canonical JSON of every defined key except content_hash."""
    return _sha_or_none({k: rec[k] for k in DEFINED[kind] if k in rec and k != "content_hash"})


def bound_hash(kind, rec):
    """Family ruling 1: what a decision binds to: every defined key, content_hash included."""
    return _sha_or_none({k: rec[k] for k in DEFINED[kind] if k in rec})


# ---- derived: liveness, states, fixtures, coverage -------------------------------------------------------------------

def _base(ref):
    return ref.split("@")[0] if _isstr(ref) else None


class _Model:
    """Everything derived from the records alone."""

    def __init__(self, fold):
        self.fold = fold
        self.superseded = set()
        self.replaced_by = {}               # superseded key -> [the keys that replace it]: a later version first, then `replaces`
        self.live = {}                      # id -> live key (the highest version)
        for kind, _, _ in KINDS:
            for rid, versions in fold.by_id[kind].items():
                top = max(versions)
                self.live[rid] = versions[top]
                for v, key in versions.items():
                    if v != top:
                        self.superseded.add(key)
                        self.replaced_by.setdefault(key, []).append(versions[top])
        for kind, _, _ in KINDS:
            for key in fold.keys(kind):
                if kind != "request" and key != self.live.get(_base(key)):
                    continue                # only the live version of a record says what it replaces
                target = _base(fold.get(kind, key).get("replaces"))
                if target and target != key.split("@")[0] and target in fold.by_id[kind]:
                    for old in fold.by_id[kind][target].values():
                        self.superseded.add(old)
                        self.replaced_by.setdefault(old, []).append(key)
        self.decisions = {}                 # target key -> [(sort key, decision id, word)] of the non-stale ones
        self.stale = {}                     # decision id -> True
        for did in fold.keys("decision"):
            d = fold.get("decision", did)
            tgt = d.get("target")
            hit = fold.all.get(tgt) if _isstr(tgt) else None
            if not hit or hit[0] == "decision":
                continue
            if d.get("target_sha256") != bound_hash(hit[0], hit[2]):
                self.stale[did] = True
                continue
            if d.get("decision") not in DECISION_WORDS:
                continue
            when = d.get("date") if _date(d.get("date")) else ""
            self.decisions.setdefault(tgt, []).append(((when, _number(did)), did, d["decision"]))
        self._rules = {}
        self._fixture_index = None

    def state(self, key):
        if key in self.superseded:
            return "superseded"
        wins = self.decisions.get(key)
        if not wins:
            return "draft"
        return "approved-stated" if max(wins)[2] == "approve" else "rejected-stated"

    def is_live(self, key):
        return key not in self.superseded

    def all_keys(self):
        return {key for kind in ("rule", "fixture", "correlation", "request") for key in self.fold.recs[kind]}

    # fixtures
    def _index(self):
        if self._fixture_index is None:
            idx = {}
            for key in self.fold.keys("fixture"):
                file, rec = self.fold.recs["fixture"][key]
                if key in self.superseded:
                    continue
                name = file.split("/", 1)[1]
                for alias in (key, _base(key), name, name[:-5], file):
                    idx.setdefault(alias, key)
            self._fixture_index = idx
        return self._fixture_index

    def fixtures_of(self, rec):
        """-> ([(key, record)], [names with no stored fixture]) for the fixtures a rule record NAMES (its `fixtures` list)."""
        names = rec.get("fixtures") if isinstance(rec.get("fixtures"), list) else []
        got, lost, seen = [], [], set()
        for n in names:
            key = self._index().get(n) if _isstr(n) else None
            if key is None:
                lost.append(n)
            elif key not in seen:
                seen.add(key)
                got.append((key, self.fold.get("fixture", key)))
        return got, lost

    def fixtures_for(self, rec):
        """The live fixtures whose `rule_id` is this rule's id: the fixture says which rule it tests (ruling K8); the rule's own
        list of names is checked for gaps and is not what links them."""
        rid = rec.get("id")
        return [(key, self.fold.get("fixture", key)) for key in self.fold.keys("fixture")
                if key not in self.superseded and self.fold.get("fixture", key).get("rule_id") == rid]

    def rule(self, key):
        """The derived facts about one rule version."""
        if key in self._rules:
            return self._rules[key]
        rec = self.fold.get("rule", key)
        has_logic = rec.get("logic") is not None and rec.get("logic") != {}
        word, reason = validate_logic(rec.get("logic")) if has_logic else ("invalid", "no logic")
        fixtures = self.fixtures_for(rec)
        rows = []
        for fkey, frec in fixtures:
            expect = frec.get("expect") if frec.get("expect") in EXPECTS else "must_fire"
            ev_word, ev_reason = validate_event(frec["event"]) if frec.get("event") is not None else ("invalid", "fixture has no event")
            if ev_word != "valid":
                rows.append({"key": fkey, "expect": expect, "status": "invalid", "result": None, "reason": ev_reason})
            elif word != "valid":
                rows.append({"key": fkey, "expect": expect, "status": "inconclusive", "result": None,
                             "reason": "logic is not valid"})
            else:
                res = evaluate(rec["logic"], frec["event"])["result"]
                rows.append({"key": fkey, "expect": expect, "status": met(expect, res), "result": res, "reason": ""})
        rows.sort(key=lambda r: r["key"])
        fire = [r for r in rows if r["expect"] == "must_fire"]
        quiet = [r for r in rows if r["expect"] == "must_not_fire"]
        counted = fire + quiet
        # ruling K10: `fail` when a must_fire or must_not_fire fixture is not met or any fixture is invalid; else `pass` with
        # both kinds; else `missing` (no fixtures, or one of the two required kinds absent)
        if any(r["status"] != "met" for r in counted) or any(r["status"] == "invalid" for r in rows):
            fixtures_word = "fail"
        elif fire and quiet:
            fixtures_word = "pass"
        else:
            fixtures_word = "missing"
        why = None
        if not has_logic:
            why = "rule has no logic"
        elif word == "invalid":
            why = f"rule has invalid logic: {reason}"
        elif word == "over-limit":
            why = f"rule has over-limit logic: {reason}"
        elif not rows:
            why = "rule names no fixtures"
        else:
            bad = [r for r in rows if r["status"] == "invalid"]
            if bad:
                why = f"fixture {bad[0]['key']} is invalid: {bad[0]['reason']}"
            elif not fire:
                why = "no must_fire fixture"
            elif not quiet:
                why = "no must_not_fire fixture"
            else:
                for r in fire:
                    if r["status"] == "not-met":
                        why = f"must_fire fixture {r['key']} did not fire"
                        break
                else:
                    for r in quiet:
                        if r["status"] == "not-met":
                            why = f"must_not_fire fixture {r['key']} fired"
                            break
                    else:
                        if any(r["status"] == "inconclusive" for r in counted):
                            why = "a fixture is inconclusive"
        out = {"logic": word, "logic_reason": reason, "rows": rows, "fixtures": fixtures_word, "uncounted": why}
        self._rules[key] = out
        return out


def _folder_and_model(path, rep=None, view=None):
    fold = _Folder(path, rep, view)
    return fold, _Model(fold)


def derive_fixture_results(path):
    """{rule key: {fixture key: met | not-met | inconclusive | invalid}} for every stored rule version that names a stored
    fixture. A must_fire is met only by true, a must_not_fire only by a definite false, an evasion only by true."""
    fold, model = _folder_and_model(path)
    return {key: {r["key"]: r["status"] for r in model.rule(key)["rows"]}
            for key in fold.keys("rule") if model.rule(key)["rows"]}


def derive_states(path):
    """{key: {"state", ...}}: every record but a decision; a rule also carries `logic` and `fixtures`. Key is `id@version`
    (the id when the record holds no version)."""
    fold, model = _folder_and_model(path)
    out = {}
    for kind in ("rule", "fixture", "correlation", "request"):
        for key in fold.keys(kind):
            out[key] = {"state": model.state(key)}
            if kind == "rule":
                facts = model.rule(key)
                out[key]["logic"] = facts["logic"]
                out[key]["fixtures"] = facts["fixtures"]
    return out


def _read_sources(sources):
    """-> (list of texts or None, note or None). A list, a dict with `sources`, or a path to a JSON file of either."""
    if sources is None:
        return None, "sources were not supplied: no rule is awaiting-source, the telemetry sources were not checked"
    doc = sources
    if _isstr(sources) or isinstance(sources, os.PathLike):
        try:
            with open(sources, "rb") as fh:
                raw = fh.read(FILE_BYTES + 1)
            if len(raw) > FILE_BYTES:
                raise ValueError("large")
            doc = _loads(raw)
        except (OSError, ValueError, RecursionError):
            return None, "the sources file is not readable: counted as not supplied, the telemetry sources were not checked"
        if not isinstance(doc, dict):          # design 5.4: a file is `{"sources": [...]}`, a bare list is not that
            return None, "the sources file holds no sources list: counted as not supplied, the telemetry sources were not checked"
    if isinstance(doc, dict):
        doc = doc.get("sources")
    if not isinstance(doc, list) or not all(_isstr(s) for s in doc):
        return None, "the sources list is not a list of texts: counted as not supplied, the telemetry sources were not checked"
    named = list(dict.fromkeys(line for line in (fold_line(s, 200) for s in doc) if line))      # one line each, no empty, no twice
    return named[:200], None


def _tag(tag):
    """A tag as coverage reads it (ruling K16): the one-line reading, upper-cased."""
    return fold_line(tag, 100).upper() if _isstr(tag) else ""


def _fold_source(text):
    """Ruling K13: a source is matched by the one-line reading of its words with case folded (family ruling: words)."""
    return fold_line(text, 10 ** 9).lower() if _isstr(text) else ""


def _evasion_reason(row):
    """The one line a fixture of `evasion` that was not met is listed with (ruling K9)."""
    if row["status"] == "invalid":
        return "evasion fixture is invalid: " + row["reason"]
    return f"evasion fixture did not fire: root {'false' if row['result'] is False else 'unknown'}"


def _why_uncounted(model, key, facts):
    """The one reason a rule version does not count, or None where it does. Ruling K3: it counts only when it is live, its logic
    is valid, its fixtures pass AND a stated approval stands; `not approved` comes last, after every fault of the rule."""
    if key in model.superseded:
        return "superseded by " + ", ".join(model.replaced_by.get(key, ["another record"]))
    if facts["uncounted"]:
        return fold_line(facts["uncounted"], TEXT_CAP)       # shown as one line, as every text is (family ruling 2)
    if model.state(key) != "approved-stated":
        return "not approved"
    return None


def derive_coverage(path, sources=None, as_of=None):
    """The detect-coverage/1 document, derived (decisions and ruling K3: a rule counts only when it is live, its logic is valid,
    it has a must_fire and a must_not_fire fixture, every one is met, and a stated approval stands). `rules` and `rule_id` are
    rule keys `id@version`; a superseded version is listed under `uncounted`."""
    fold, model = _folder_and_model(path)
    names, note = _read_sources(sources)
    counted, uncounted, gaps, awaiting = {}, [], [], []
    for key in fold.keys("rule"):
        rec = fold.get("rule", key)
        facts = model.rule(key)
        live = model.is_live(key)
        tele = rec.get("telemetry") if isinstance(rec.get("telemetry"), dict) else {}
        src = tele.get("source") if _isstr(tele.get("source")) else ""
        if live and names is not None and _fold_source(src) not in {_fold_source(n) for n in names}:
            awaiting.append({"rule_id": key, "source": src})
            continue
        if live:
            for r in facts["rows"]:
                if r["expect"] == "evasion" and r["status"] != "met":
                    gaps.append({"rule_id": key, "fixture_id": r["key"], "reason": _evasion_reason(r)})
        why = _why_uncounted(model, key, facts)
        if why:
            uncounted.append({"rule_id": key, "reason": why})
            continue
        for tag in sorted({_tag(t) for t in rec.get("attack") if True} if isinstance(rec.get("attack"), list) else ()):
            if attack_kind(tag) == "technique":
                counted.setdefault(tag, [])
                if key not in counted[tag]:
                    counted[tag].append(key)
    doc = {"schema": "detect-coverage/1", "library": "detect", "generated": as_of,
           "counted": [{"technique": t, "rules": sorted(counted[t])} for t in sorted(counted)],
           "uncounted": uncounted, "evasion_gaps": gaps, "awaiting_source": awaiting,
           "sources": sorted(names) if names is not None else [], "notes": [note] if note else []}
    return doc


# ---- the checks over records ----------------------------------------------------------------------------------------

def _cmd_or_flag_shape(text):
    """A text shaped like a regular-expression flag or a command line (design 60: none is in public content)."""
    if not _isstr(text):
        return False
    if text.startswith("(?") and ")" in text:
        return True
    parts = text.split()
    for i, p in enumerate(parts[1:], 1):
        if len(p) >= 2 and p[0] == "-" and (p[1].isalpha() or (p[1] == "-" and len(p) > 2 and p[2].isalpha())):
            return True
    return False


def _strings(value, skip=()):
    """Every text in a value (keys of dicts too), iteratively; `skip` names top-level keys whose subtrees are left out."""
    stack = [value]
    first = True
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            yield cur
        elif isinstance(cur, dict):
            for k, v in cur.items():
                if first and k in skip:
                    continue
                yield k if isinstance(k, str) else str(k)
                stack.append(v)
            first = False
        elif isinstance(cur, list):
            stack.extend(cur)
            first = False


def _liststr(x, cap=None):
    return isinstance(x, list) and (cap is None or len(x) <= cap) and all(_isstr(i) for i in x)


def _generic(rep, kind, file, rec):
    for key in rec:
        if key in COMPUTED_KEYS or (kind == "request" and key in REQUEST_COMPUTED):
            rep.hard("D10", file, f"holds a computed field `{key}`")
        elif key not in DEFINED[kind]:
            rep.soft(file, f"unknown key `{_shown(key)}`: it changes neither hash (family ruling 1)")
    skip = {"rule": ("logic",), "fixture": ("event",)}.get(kind, ())
    for path, value in _walk({k: v for k, v in rec.items() if k not in skip}):
        if isinstance(value, float):
            rep.hard("D06", file, f"{path} is a floating-point number: it has no canonical JSON")
        elif _isstr(value):
            if _hidden(value):
                rep.hard("D34", file, f"{path} holds a tab, a newline, a control or a format character")
            elif fold_line(value, 10 ** 9) != value:
                rep.soft(file, f"{path} is not one folded line (family ruling 2)", "D19")
            if len(value) > TEXT_CAP:
                rep.hard("D18", file, f"{path} is longer than {TEXT_CAP} characters")
            if value.startswith("[withheld:"):
                rep.soft(file, f"{path} imitates the withheld placeholder (family ruling 3)", "D20")
    for k in skip:
        if k in rec:
            for path, value in _walk(rec[k]):
                if isinstance(value, float):
                    rep.hard("D06", file, f"{k}.{path} is a floating-point number: it has no canonical JSON")
                elif _isstr(value) and _hidden(value):
                    rep.soft(file, f"{k}.{path} holds a control or format character", "D34")


def _shape(rep, file, rec, spec, optional=()):
    """spec: key -> predicate. A key missing is a note (family ruling 5); a wrong type is a problem."""
    for key, ok in spec.items():
        if key not in rec:
            rep.soft(file, f"missing key `{key}`: read as its default", "D33")
        elif not ok(rec[key]):
            rep.hard("SCHEMA", file, f"`{key}` has the wrong type or shape")


def _hash_check(rep, kind, file, rec):
    code = HASH_CODE[kind]
    if "content_hash" not in rec:
        return
    if not _hex(rec["content_hash"]):
        return
    got = record_hash(kind, rec)
    if got is not None and got != rec["content_hash"]:
        rep.hard(code, file, "content_hash does not recompute from the stored defined keys (family ruling 1)")
        rep.hard("D39", file, "a hash does not recompute from the stored record")


def _gap_check(rep, file, rec, expected):
    """expected: {gap text: whether the record shows the gap}. A note when a gap is not stated or is stated but not shown."""
    notes = rec.get("gap_notes") if _liststr(rec.get("gap_notes")) else []
    named = set(notes)
    full = len(notes) >= GAP_CAP
    for n in notes:
        if len(n) > TEXT_CAP or _hidden(n):
            rep.hard("D18", file, "a gap note is not a single printable line of at most 1000 characters")
        elif n not in GAP_TEXTS and not (n.startswith("names ") and " catalogue" in n) and not n.startswith(
                ("stale:", "cut:", "wrong type: ", "required field missing: ", "id not stated", "id is not a ",
                 "a lone surrogate", "a value: ", "expect not in the known list", "library token not in",
                 "rule names missing fixture ", "fixture names missing rule ")):
            rep.soft(file, f"a gap note in wording the design does not give: {_shown(n, 60)}", "D33")
    for text, shown in expected.items():
        if shown and text not in named and not full:
            rep.soft(file, f"expected the gap note: {text}", "D33")
        if not shown and text in named:
            rep.soft(file, f"gap note says something the record does not show: {text}", "D33")


def _defaults_check(rep, file, rec, rows_ok):
    rows = rec.get("defaults") if _liststr(rec.get("defaults")) else []
    for row in rows:
        if len(row) > TEXT_CAP:
            rep.hard("D18", file, "a defaults row is longer than 1000 characters")
        if row in DEFAULT_ROWS:
            if not rows_ok.get(row, True):
                rep.soft(file, f"the defaults row `{row}` does not match the stored value", "D33")
        elif not (row.startswith("references: not checked (no catalogue for ") and row.endswith(")")):
            rep.soft(file, f"a defaults row in wording the design does not give: {_shown(row, 60)}", "D33")
    if len(rows) != len(set(rows)):
        rep.soft(file, "a defaults row twice", "D33")


def _snapshots(catalogues, rep):
    out = {}
    for n, c in enumerate(catalogues, 1):
        label = f"catalogue {n}"
        doc = c
        if not isinstance(c, dict):
            try:
                with open(c, "rb") as fh:
                    raw = fh.read(FILE_BYTES + 1)
                if len(raw) > FILE_BYTES:
                    raise ValueError("large")
                doc = _loads(raw)
            except (OSError, ValueError, TypeError, RecursionError):
                rep.soft(label, "a snapshot that is not readable: counted as not supplied")
                continue
        if (not isinstance(doc, dict) or doc.get("schema") != "library-catalogue/1" or not _token(doc.get("library"))
                or not isinstance(doc.get("items"), list)):
            rep.soft(label, "a snapshot that is not a library-catalogue/1 document: counted as not supplied")
            continue
        items = {}
        for it in doc["items"][:SNAPSHOT_ITEMS_CAP]:
            if isinstance(it, dict) and _isstr(it.get("id")):
                items[it["id"]] = it.get("sha256")
        if len(doc["items"]) > SNAPSHOT_ITEMS_CAP:
            rep.soft(label, "a snapshot longer than 20,000 items was cut")
        out.setdefault(doc["library"], {"version": doc.get("version"), "content_sha256": doc.get("content_sha256"),
                                        "items": items})
    return out


def _check_references(rep, file, rec, snaps):
    triage = rec.get("triage") if isinstance(rec.get("triage"), dict) else {}
    refs = []
    for field, token in (("hunt_refs", "hunt"), ("clear_refs", "clear")):
        for entry in triage.get(field) if _liststr(triage.get(field)) else []:
            if ":" not in entry or not entry.split(":", 1)[0] or not entry.split(":", 1)[1]:
                rep.soft(file, f"{field} entry `{_shown(entry, 50)}` is not `<token>:<id>`", "D40")
                continue
            tok, rid = entry.split(":", 1)
            if tok != token:
                rep.soft(file, f"{field} entry `{_shown(entry, 50)}` names a library other than {token}", "D40")
            refs.append((tok, rid))
    checked, cat, item = rec.get("references_checked"), rec.get("catalogue"), rec.get("item_sha256")
    if checked is True:
        if not isinstance(cat, dict) or item is None:
            rep.hard("D40", file, "references_checked is true, but there is no catalogue object or no item_sha256")
            return
        if not refs:
            rep.soft(file, "references_checked is true, but the rule holds no reference", "D40")
        lib = cat.get("library")
        snap = snaps.get(lib) if _isstr(lib) else None
        if snap is None:
            rep.soft(file, "a checked record is read without its catalogue snapshot: its staleness is not known", "D42")
            return
        same = cat.get("content_sha256") == snap["content_sha256"]
        mine = [rid for tok, rid in refs if tok == lib]
        for n, rid in enumerate(mine):
            if rid not in snap["items"]:
                if same:
                    rep.hard("D40", file, f"reference {_shown(rid, 50)} is not an item of the snapshot it names")
                else:
                    rep.soft(file, f"stale: the item is no longer in the {lib} catalogue", "D42")
            elif n == 0 and snap["items"][rid] != item:
                if same:
                    rep.hard("D40", file, "item_sha256 is not the item's sha256 in the snapshot it names")
                else:
                    rep.soft(file, "stale: the target content has changed since this record was written", "D42")
    elif checked is False:
        explains = any(isinstance(rec.get(k), list) and rec[k] for k in ("defaults", "gap_notes"))
        if cat is not None and not explains:
            rep.hard("D41", file, "references_checked is false, with a catalogue object and no row that says why")
        if item is not None:
            rep.hard("D41", file, "references_checked is false, but item_sha256 is not null")
        if refs and not explains:
            rep.soft(file, "references are not checked and no defaults row or gap note says why", "D41")


def _check_rule(rep, fold, model, key, snaps):
    file, rec = fold.recs["rule"][key]
    _generic(rep, "rule", file, rec)
    tele_ok = lambda t: (isinstance(t, dict) and all(_isstr(t.get(k)) for k in ("source", "event_class") if k in t)
                         and (("fields" not in t) or _liststr(t["fields"], FIELDS_CAP)))
    triage_ok = lambda t: t is None or (isinstance(t, dict) and all(
        (_liststr(t[k]) if k in ("hunt_refs", "clear_refs") else _isstr(t[k])) for k in t if k in (
            "meaning", "benign_lookalikes", "first_checks", "open_incident_when", "hunt_refs", "clear_refs")))
    _shape(rep, file, rec, {
        "schema": _isstr, "id": _isstr, "version": _isint, "title": _isstr, "summary": _isstr,
        "attack": lambda x: _liststr(x, ATTACK_CAP), "severity": _isstr, "telemetry": tele_ok, "triage": triage_ok,
        "fixtures": lambda x: _liststr(x, FIXTURE_NAMES_CAP), "replaces": lambda x: x is None or _isstr(x),
        "defaults": _liststr, "gap_notes": lambda x: _liststr(x, GAP_CAP), "created": _date, "content_hash": _hex})
    for k, ok in (("references_checked", lambda x: isinstance(x, bool)),
                  ("catalogue", lambda x: x is None or (isinstance(x, dict) and set(x) == {"library", "version", "content_sha256"}
                                                       and _isstr(x["library"]) and _isstr(x["version"]) and _hex(x["content_sha256"]))),
                  ("item_sha256", _hexnull)):
        if k in rec and not ok(rec[k]):
            rep.hard("SCHEMA", file, f"`{k}` has the wrong type or shape")
    for field, cap in (("attack", ATTACK_CAP), ("fixtures", FIXTURE_NAMES_CAP), ("gap_notes", GAP_CAP)):
        if isinstance(rec.get(field), list) and len(rec[field]) > cap:
            rep.hard("D37", file, f"`{field}` holds more than {cap} entries")
    if "created" in rec and not _date(rec["created"]) and _isstr(rec["created"]):
        rep.hard("D23", file, "created is not YYYY-MM-DD")
    _hash_check(rep, "rule", file, rec)
    if _isstr(rec.get("severity")) and rec["severity"] not in SEVERITIES:
        rep.soft(file, "severity is not a known word: it is read as medium", "D33")
    tags = rec.get("attack") if _liststr(rec.get("attack")) else []
    for t in tags:
        if attack_kind(t) is None:
            rep.soft(file, f"attack tag `{_shown(t, 30)}` has a shape that is not a technique, tactic, group or software ID")
    tele = rec.get("telemetry") if isinstance(rec.get("telemetry"), dict) else None
    fields = tele.get("fields") if tele is not None and _liststr(tele.get("fields")) else []
    if "logic" in rec and rec["logic"] is not None:
        for f in logic_fields(rec["logic"]):
            if f not in fields:
                rep.soft(file, f"the logic reads `{_shown(f, 50)}`, which telemetry.fields does not list", "D58")
    facts = model.rule(key)
    if facts["logic"] != "valid" and rec.get("logic") is not None:
        rep.soft(file, f"logic is {facts['logic']}: {facts['logic_reason']}: it is never evaluated and always uncounted",
                 "D66" if facts["logic"] == "invalid" else "D67")
    fixtures, lost = model.fixtures_of(rec)
    for name in lost:
        rep.soft(file, f"names the fixture {_shown(name, 50)}, which is not stored: a gap", "D33")
    for fkey, frec in fixtures:
        if _isstr(frec.get("rule_id")) and frec["rule_id"] != key.split("@")[0]:
            rep.soft(file, f"the fixture {fkey} names another rule ({_shown(frec['rule_id'], 40)})", "D33")
    _check_references(rep, file, rec, snaps)
    # a value shaped like a regular-expression flag or a command line, in a rule that requires detection
    if any(r["expect"] == "must_fire" for r in facts["rows"]) and rec.get("logic") is not None:
        for path, value in _walk(rec["logic"]):
            if path.startswith("value") or ".value" in path:
                if _cmd_or_flag_shape(value):
                    rep.soft(file, "a logic value is shaped like a regular-expression flag or a command line: nothing "
                                   "of that shape is required to be detected (public content holds none)", "D60")
    tele_gap = tele or {}
    _gap_check(rep, file, rec, {
        "rule has no ATT&CK tags": not tags, "rule has no logic": rec.get("logic") is None,
        "rule has no telemetry": tele is None,
        "telemetry source not stated": tele is not None and not tele_gap.get("source"),
        "telemetry event class not stated": tele is not None and not tele_gap.get("event_class"),
        "telemetry names no fields": tele is not None and not fields,
        "rule names no fixtures": isinstance(rec.get("fixtures"), list) and not rec["fixtures"],
        "title not stated": _isstr(rec.get("title")) and not rec["title"].strip(),
        "summary not stated": _isstr(rec.get("summary")) and not rec["summary"].strip(),
        "severity not in the known list, kept as medium": _isstr(rec.get("severity")) and rec["severity"] not in SEVERITIES})
    _defaults_check(rep, file, rec, {})


def _check_fixture(rep, fold, model, key):
    file, rec = fold.recs["fixture"][key]
    _generic(rep, "fixture", file, rec)
    _shape(rep, file, rec, {"schema": _isstr, "id": _isstr, "rule_id": _isstr, "expect": _isstr, "reason": _isstr,
                            "event": lambda x: True, "defaults": _liststr,
                            "gap_notes": lambda x: _liststr(x, GAP_CAP), "created": _date, "content_hash": _hex})
    if "created" in rec and _isstr(rec["created"]) and not _date(rec["created"]):
        rep.hard("D23", file, "created is not YYYY-MM-DD")
    _hash_check(rep, "fixture", file, rec)
    if _isstr(rec.get("expect")) and rec["expect"] not in EXPECTS:
        rep.soft(file, "expect is not a known word: it is read as must_fire", "D33")
    rid = rec.get("rule_id")
    if _isstr(rid):
        if rid not in fold.by_id["rule"]:
            rep.soft(file, f"names the rule {_shown(rid, 40)}, which is not stored: a gap", "D33")
        else:
            named = False
            for vkey in fold.by_id["rule"][rid].values():
                got, _ = model.fixtures_of(fold.get("rule", vkey))
                named = named or any(k == key for k, _ in got)
            if not named and model.is_live(key):
                rep.soft(file, f"no version of {rid} lists this fixture in its fixtures", "D33")
    if "event" in rec:
        word, reason = validate_event(rec["event"])
        if word != "valid":
            rep.soft(file, f"the fixture is invalid: {reason}: its rule is uncounted", "D70")
        strings = [s for s in _strings(rec["event"]) if _hidden(s)]
        if strings:
            rep.soft(file, "the event holds a text with a control or format character (event content is data)", "D34")
    expect = rec.get("expect") if rec.get("expect") in EXPECTS else "must_fire"
    if expect == "must_fire" and "event" in rec:
        for s in _strings(rec["event"]):
            if _cmd_or_flag_shape(s):
                rep.soft(file, "an event text is shaped like a regular-expression flag or a command line: nothing of that "
                               "shape is required to be detected (public content holds none)", "D60")
                break
    _gap_check(rep, file, rec, {"fixture states no reason": _isstr(rec.get("reason")) and not rec["reason"].strip(),
                                "fixture has no event": rec.get("event") is None and "event" in rec})
    _defaults_check(rep, file, rec, {"expect: must_fire (default)": rec.get("expect") == "must_fire"})


def _check_correlation(rep, fold, model, key):
    file, rec = fold.recs["correlation"][key]
    _generic(rep, "correlation", file, rec)
    _shape(rep, file, rec, {
        "schema": _isstr, "id": _isstr, "rules": lambda x: _liststr(x, CORR_RULES_MAX), "entity_field": _isstr,
        "window_seconds": _isint, "scores": lambda x: isinstance(x, list) and len(x) <= 20 and all(
            isinstance(s, dict) and _isstr(s.get("rule_id")) and _isint(s.get("score")) for s in x),
        "threshold": _isint, "replaces": lambda x: x is None or _isstr(x), "defaults": _liststr,
        "gap_notes": lambda x: _liststr(x, GAP_CAP), "created": _date, "content_hash": _hex})
    if "created" in rec and _isstr(rec["created"]) and not _date(rec["created"]):
        rep.hard("D23", file, "created is not YYYY-MM-DD")
    _hash_check(rep, "correlation", file, rec)
    rules = rec.get("rules") if _liststr(rec.get("rules")) else []
    if len(rules) > CORR_RULES_MAX:
        rep.hard("D37", file, "a correlation holds more than 20 rules")
    if len(rules) < CORR_RULES_MIN:
        rep.soft(file, "a correlation names fewer than 2 rules", "D58")
    if _isint(rec.get("window_seconds")) and not 1 <= rec["window_seconds"] <= 86400:
        rep.soft(file, "window_seconds is not between 1 and 86400: the correlation check fails", "D58")
    if _isint(rec.get("threshold")) and not 1 <= rec["threshold"] <= 100:
        rep.soft(file, "threshold is not between 1 and 100: the correlation check fails", "D58")
    scores = rec.get("scores") if isinstance(rec.get("scores"), list) else []
    total = 0
    for s in scores:
        if isinstance(s, dict) and _isint(s.get("score")):
            if not 1 <= s["score"] <= 100:
                rep.soft(file, "a score is not between 1 and 100: the correlation check fails", "D58")
            total += s["score"]
            if _isstr(s.get("rule_id")) and s["rule_id"] not in rules:
                rep.soft(file, f"a score names {_shown(s['rule_id'], 40)}, which is not one of the rules", "D58")
    if scores and _isint(rec.get("threshold")) and rec["threshold"] > total:
        rep.soft(file, "the threshold is more than the scores add up to: it can never be reached", "D58")
    entity = rec.get("entity_field")
    for rid in rules:
        live = model.live.get(_base(rid))
        if _base(rid) not in fold.by_id["rule"] or live is None:
            rep.soft(file, f"names the rule {_shown(rid, 40)}, which is not stored: a gap", "D58")
            continue
        if not model.is_live(live):
            rep.soft(file, f"names the rule {_shown(rid, 40)}, which is not live: a gap", "D58")
        tele = fold.get("rule", live).get("telemetry")
        fields = tele.get("fields") if isinstance(tele, dict) and _liststr(tele.get("fields")) else []
        if _isstr(entity) and entity not in fields:
            rep.soft(file, f"the entity field is not in the telemetry fields of {_shown(rid, 40)}", "D58")
    _gap_check(rep, file, rec, {"correlation names no rules": not rules,
                                "correlation names no entity field": _isstr(entity) and not entity.strip(),
                                "correlation names no scores": not scores})
    _defaults_check(rep, file, rec, {"window_seconds: 3600 (default)": rec.get("window_seconds") == 3600,
                                     "threshold: 50 (default)": rec.get("threshold") == 50})


def _check_request(rep, fold, model, key):
    file, rec = fold.recs["request"][key]
    _generic(rep, "request", file, rec)
    _shape(rep, file, rec, {"schema": _isstr, "id": _isstr, "technique": _isstr, "why": _isstr,
                            "source_ref": lambda x: x is None or _isstr(x),
                            "replaces": lambda x: x is None or _isstr(x),
                            "defaults": _liststr, "gap_notes": lambda x: _liststr(x, GAP_CAP), "created": _date,
                            "content_hash": _hex})
    if "created" in rec and _isstr(rec["created"]) and not _date(rec["created"]):
        rep.hard("D23", file, "created is not YYYY-MM-DD")
    _hash_check(rep, "request", file, rec)
    tech = rec.get("technique")
    if _isstr(tech) and tech.strip() and attack_kind(tech) != "technique":
        rep.soft(file, "technique is not shaped like an ATT&CK technique ID")
    _gap_check(rep, file, rec, {"request names no technique": _isstr(tech) and not tech.strip(),
                                "request states no reason": _isstr(rec.get("why")) and not rec["why"].strip()})
    _defaults_check(rep, file, rec, {})


def _check_decision(rep, fold, model, did):
    file, rec = fold.recs["decision"][did]
    _generic(rep, "decision", file, rec)
    _shape(rep, file, rec, {"schema": _isstr, "id": _isstr, "target": _isstr, "target_sha256": _hex,
                            "decision": lambda x: _isstr(x), "by": lambda x: _isstr(x) and bool(x.strip()),
                            "date": _date, "reason": lambda x: x is None or _isstr(x)})
    for k in ("by", "date"):
        if k not in rec or (k == "by" and _isstr(rec.get(k)) and not rec[k].strip()):
            rep.hard("D14", file, f"a decision needs `{k}`")
    if _isstr(rec.get("date")) and not _date(rec["date"]):
        rep.hard("D23", file, "date is not YYYY-MM-DD")
    word = rec.get("decision")
    if _isstr(word) and word not in DECISION_WORDS:
        rep.soft(file, "decision is not approve or reject: it counts for nothing", "D33")
    if word == "reject" and not (_isstr(rec.get("reason")) and rec["reason"].strip()):
        rep.hard("D14", file, "a rejection without a reason")
    if word == "approve" and rec.get("reason") is not None:
        rep.soft(file, "an approval holds a reason (null for approve)", "D14")
    tgt = rec.get("target")
    if _isstr(tgt):
        hit = fold.all.get(tgt)
        if hit is None or hit[0] == "decision":
            rep.hard("D12", file, f"names {_shown(tgt, 40)}, which is not a stored record (a rule version is `id@version`)")
        else:
            if rec.get("target_sha256") != bound_hash(hit[0], hit[2]):
                rep.soft(file, STALE_NOTE, "D12")
            if hit[0] not in ("rule", "request"):
                rep.soft(file, f"the target is a {hit[0]}: the decisions name a rule version or a request", "D12")


def _cycles(rep, fold):
    """Family ruling 4: a cycle in `replaces` is hard; a target that is not stored is a gap. A newer version of the same
    id is what versions are, so a `replaces` of the record's own id is not followed."""
    for kind in ("rule", "fixture", "correlation", "request"):
        nxt = {}
        for rid, versions in fold.by_id[kind].items():
            for key in versions.values():
                t = _base(fold.get(kind, key).get("replaces"))
                if t and t != rid:
                    nxt.setdefault(rid, set()).add(t)
        for rid in sorted(nxt):
            seen, stack, hit = set(), sorted(nxt[rid]), False
            while stack:
                cur = stack.pop()
                if cur == rid:
                    hit = True
                    break
                if cur not in seen:
                    seen.add(cur)
                    stack.extend(nxt.get(cur, ()))
            top = fold.by_id[kind][rid][max(fold.by_id[kind][rid])]
            if hit:
                rep.hard("D36", fold.recs[kind][top][0], "replaces makes a cycle")
            for t in sorted(nxt[rid]):
                if t not in fold.by_id[kind]:
                    rep.soft(fold.recs[kind][top][0], f"replaces {_shown(t, 40)}, which is not stored: a gap", "D36")


def check_folder(path, catalogues=(), sources=None, as_of=None, view=None):
    """Check a data folder: returns (problems, notes), each a sorted list of one-line texts. `catalogues` are
    library-catalogue/1 files (or parsed documents); with them a checked record is compared with its item. `sources` is
    a list or the path of a sources file: a rule is then checked for being awaiting-source. A folder that cannot be read
    raises FolderUnreadable. With `view` (a dict from each file's place inside the folder, `rules/det.x@1.json`, to its text) the
    folder as it would be is checked instead of `path` (the hook that checks a write before it is kept)."""
    rep = _Report()
    fold = _Folder(path, rep, view)
    model = _Model(fold)
    snaps = _snapshots(list(catalogues), rep)
    if as_of is not None and not _date(as_of):
        rep.soft("as-of", "the as-of date is not YYYY-MM-DD: nothing is judged against a date", "D23")
    for key in fold.keys("rule"):
        _check_rule(rep, fold, model, key, snaps)
    for key in fold.keys("fixture"):
        _check_fixture(rep, fold, model, key)
    for key in fold.keys("correlation"):
        _check_correlation(rep, fold, model, key)
    for key in fold.keys("request"):
        _check_request(rep, fold, model, key)
    for key in fold.keys("decision"):
        _check_decision(rep, fold, model, key)
    _cycles(rep, fold)
    _, note = _read_sources(sources) if sources is not None else (None, None)
    if note:
        rep.soft("sources", note, "D53")
    return sorted(rep.problems), sorted(rep.notes)


# ---- the checks over an answer --------------------------------------------------------------------------------------

_ERROR_CODES = ("unknown-id", "unknown-section", "unknown-kind", "bad-input", "unknown-argument", "rejected", "incomplete",
                "not-built", "too-large", "rate-limited", "internal")


def _has_clock(text):
    """A clock time: hh:mm, hh:mm:ss or an ISO date with a time."""
    n = len(text)
    for i in range(n - 4):
        if (text[i:i + 2].isdigit() and text[i + 2] == ":" and text[i + 3:i + 5].isdigit()
                and text[i].isascii() and text[i + 1].isascii() and text[i + 3].isascii() and text[i + 4].isascii()
                and (i == 0 or not text[i - 1].isdigit())):
            return True
    return False


def _word_in(name, text):
    low, name = text.lower(), name.lower()
    start = 0
    while True:
        i = low.find(name, start)
        if i < 0:
            return False
        before = low[i - 1] if i else " "
        after = low[i + len(name)] if i + len(name) < len(low) else " "
        if not (before.isalnum() or before in "_-") and not (after.isalnum() or after in "_-"):
            return True
        start = i + 1


def _dicts(value):
    stack = [value]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            yield cur
            stack.extend(cur.values())
        elif isinstance(cur, list):
            stack.extend(cur)


def _text_problems(add, document, path):
    """D21, D34, D35 over every text of a document: no traceback, no control character, no path, clock time, user or host."""
    where = [os.path.abspath(path), str(path), os.path.dirname(os.path.abspath(path)), os.getcwd(),
             os.path.expanduser("~"), "/tmp"]
    names = {x for x in (os.environ.get("USER"), os.environ.get("LOGNAME"), platform.node()) if x and len(x) >= 4}
    for t in _strings(document):
        if _hidden(t.replace("\n", " ").replace("\t", " ")):
            add("D34 a text holds a control or format character")
        if "Traceback (most recent call last)" in t:
            add("D21 a traceback is in the answer")
        if any(len(w) > 1 and w in t for w in where):
            add("D35 a text names a path")
        if _has_clock(t):
            add("D35 a text names a clock time")
        if any(_word_in(n, t) for n in names):
            add("D35 a text names the user or the host")


def _check_bare_document(document, path):
    """`catalogue --json` and `describe --json` print a bare document, not an answer (contract part 3): the shared keys, each
    item's state against the derived one (D11), the trust words (D15) and the text checks."""
    problems = []
    add = problems.append
    kind = document["schema"]
    if document.get("library") != "detect":
        add("D29 library is not detect")
    if not (_isstr(document.get("version")) and document["version"]):
        add("D29 the document has no version")
    if kind == "library-catalogue/1":
        if not _hex(document.get("content_sha256")):
            add("D29 the catalogue has no content_sha256")
        items = document.get("items")
        if not isinstance(items, list):
            add("D29 the catalogue has no items list")
            items = []
        fold, model = _folder_and_model(path)
        seen = set()
        for item in items:
            if not isinstance(item, dict) or not _isstr(item.get("id")):
                add("D29 a catalogue item has no id")
                continue
            if item["id"] in seen:
                add(f"D29 the catalogue holds {_shown(item['id'], 40)} twice")
            seen.add(item["id"])
            if not _hex(item.get("sha256")):
                add(f"D29 the item {_shown(item['id'], 40)} has no sha256")
            word = item.get("status")
            if _isstr(word) and word in ("reviewed", "tested"):
                add(f"D15 trust is shown as {word}, which no data file can make")
            elif word is not None and word not in TRUST_WORDS:
                add("D15 a trust word that is not one of skeleton, drafted, reviewed, tested")
            state = item.get("state")
            if _isstr(state) and state in ("approved", "rejected"):
                add(f"D13 the reserved word `{state}` is shown as a state (only the -stated words are built)")
            elif _isstr(state) and item["id"] in model.all_keys():
                want = model.state(item["id"])
                if want is not None and state != want:
                    add(f"D11 {_shown(item['id'], 40)} is shown as {state}, derived {want}")
    else:
        vocab = document.get("vocab")
        words = []
        if isinstance(vocab, dict) and isinstance(vocab.get("status"), list):
            words = [row.get("word") for row in vocab["status"] if isinstance(row, dict)]
        if sorted(w for w in words if _isstr(w)) != sorted(TRUST_WORDS):
            add("D15 describe does not list exactly the trust words skeleton, drafted, reviewed, tested")
    _text_problems(add, document, path)
    return sorted(set(problems))


def check_answer(document, path, catalogues=(), sources=None, as_of=None):
    """Problems in one `library-answer/1` document (a parsed object or its JSON text) against the folder it was made from.
    A folder that cannot be read raises FolderUnreadable."""
    problems = []
    add = problems.append
    if isinstance(document, (str, bytes)):
        try:
            document = _loads(document if isinstance(document, bytes) else document.encode("utf-8"))
        except (ValueError, RecursionError) as e:
            return [f"D29 the answer is not JSON: {_shown(e, 80)}"]
    if not isinstance(document, dict):
        return ["D29 the answer is not an object"]
    if document.get("schema") in ("library-catalogue/1", "library-describe/1"):
        return _check_bare_document(document, path)
    for key, ok in (("schema", lambda x: x == "library-answer/1"), ("library", lambda x: _isstr(x) and bool(x)),
                    ("version", lambda x: _isstr(x) and bool(x)), ("command", lambda x: _isstr(x) and bool(x)),
                    ("ok", lambda x: isinstance(x, bool)), ("private", lambda x: isinstance(x, bool)),
                    ("notes", lambda x: isinstance(x, list) and all(_isstr(i) for i in x)),
                    ("cut", lambda x: isinstance(x, bool))):
        if key not in document:
            add(f"D29 the envelope lacks `{key}`")
        elif not ok(document[key]):
            add(f"D29 `{key}` has the wrong type or value")
    notes = [n for n in (document.get("notes") if isinstance(document.get("notes"), list) else []) if _isstr(n)]
    data = document.get("data")
    if document.get("ok") is True:
        if not isinstance(data, dict):
            add("D29 an answer with ok true has no `data` object")
    elif document.get("ok") is False:
        err = document.get("error")
        if not isinstance(err, dict) or not _isstr(err.get("code")) or not _isstr(err.get("message")):
            add("D30 an answer with ok false has no `error` with a code and a message")
        elif err["code"] not in _ERROR_CODES:
            add(f"D30 the error code `{_shown(err['code'], 30)}` is not one of the contract's")
    more = data.get("more") if isinstance(data, dict) else None
    if document.get("cut") is True and document.get("ok") is True and not (_isint(more) and more >= 1):
        add("D31 cut is true but data.more does not count what was left out")
    if document.get("cut") is False and _isint(more) and more > 0:
        add("D37 data.more counts left-out entries but cut is false")
    if document.get("cut") is False and any(n.lower().startswith("cut:") for n in notes):
        add("D37 a note says something was cut but cut is false")
    fold, model = _folder_and_model(path)
    derived = {}
    for kind in ("rule", "fixture", "correlation", "request"):
        for key in fold.keys(kind):
            derived[key] = (kind, model.state(key))
    live_of = {rid: key for rid, key in model.live.items()}
    results = {key: {r["key"]: r["status"] for r in model.rule(key)["rows"]} for key in fold.keys("rule")}
    stated = False
    for d in _dicts(document):
        did = (d.get("id") if _isstr(d.get("id")) else d.get("rule_id") if _isstr(d.get("rule_id"))
               else d.get("rule") if _isstr(d.get("rule")) else None)
        key = did if did in derived else live_of.get(did)
        key = key if key in derived else None
        for field in ("state", "status"):
            val = d.get(field)
            if not _isstr(val):
                continue
            if val in ("approved", "rejected"):
                add(f"D13 the reserved word `{val}` is shown as a state (only the -stated words are built)")
            if val.endswith("-stated"):
                stated = True
            if key is not None and val in STATES and val != derived[key][1]:
                add(f"D11 {did} is shown as {val}, derived {derived[key][1]}")
        for field in ("trust_status", "trust"):
            tv = d.get(field)
            word = tv.get("status") if isinstance(tv, dict) else tv
            if _isstr(word) and word in ("reviewed", "tested"):
                add(f"D15 trust is shown as {word}, which no data file can make")
            elif _isstr(word) and field == "trust_status" and word not in TRUST_WORDS:
                add("D15 a trust word that is not one of skeleton, drafted, reviewed, tested")
        if key is not None and derived[key][0] == "rule":
            facts = model.rule(key)
            for field in ("logic", "logic_status"):
                if _isstr(d.get(field)) and d[field] in LOGIC_WORDS and d[field] != facts["logic"]:
                    add(f"D66 {did} shows logic {d[field]}, derived {facts['logic']}")
            if _isstr(d.get("fixtures")) and d["fixtures"] in FIXTURE_WORDS and d["fixtures"] != facts["fixtures"]:
                add(f"D56 {did} shows fixtures {d['fixtures']}, derived {facts['fixtures']}")
        if d.get("decision") in DECISION_WORDS and "target" in d:
            stated = True
    if stated and not any("stated" in n for n in notes):
        add('D13 a stated decision is shown without the word "stated" in the notes')
    if document.get("command") == "test" and isinstance(data, dict):
        # `test` answers: data.rules is a list of {rule, fixtures, results: [{fixture, result}]} (design 9.1); the older shape of
        # one rule (data.rule or data.id, data.fixtures as a list or a map) is read too
        shown_rules = []
        if isinstance(data.get("rules"), list):
            for row in data["rules"]:
                if isinstance(row, dict):
                    shown_rules.append((row.get("rule"), row.get("results")))
        else:
            shown_rules.append((data.get("rule") if _isstr(data.get("rule")) else data.get("id"), data.get("fixtures")))
        for rid, shown in shown_rules:
            key = rid if rid in results else live_of.get(rid)
            key = key if key in results else None
            if key is None:
                add("D73 a test answer names no stored rule")
                continue
            rows = {}
            if isinstance(shown, dict):
                rows = {k: (v.get("result", v.get("status")) if isinstance(v, dict) else v) for k, v in shown.items()}
            elif isinstance(shown, list):
                for item in shown:
                    if isinstance(item, dict):
                        fid = item.get("fixture_id", item.get("fixture", item.get("id")))
                        rows[fid] = item.get("result", item.get("status"))
            for fid, word in rows.items():
                if fid in results[key] and word != results[key][fid]:
                    add(f"D73 fixture {fid} is shown as {word}, derived {results[key][fid]}")
                elif fid not in results[key]:
                    add(f"D73 fixture {_shown(fid, 40)} is shown, but it is not one of the rule's stored fixtures")
            for fid in results[key]:
                if fid not in rows:
                    add(f"D73 fixture {fid} of the rule is not shown")
    _text_problems(add, document, path)
    return sorted(set(problems))


# ---- the check over a coverage document -----------------------------------------------------------------------------

_REASON_STARTS = ("no must_fire fixture", "no must_not_fire fixture", "a fixture is inconclusive", "rule has no logic",
                  "rule names no fixtures", "rule has invalid logic: ", "rule has over-limit logic: ",
                  "must_fire fixture ", "must_not_fire fixture ", "fixture ", "superseded by ", "not approved")


def check_coverage(document, path, sources=None, as_of=None):
    """Problems in one `detect-coverage/1` document against the folder: it must equal the derived coverage in substance."""
    problems = []
    add = problems.append
    if isinstance(document, (str, bytes)):
        try:
            document = _loads(document if isinstance(document, bytes) else document.encode("utf-8"))
        except (ValueError, RecursionError) as e:
            return [f"D50 the coverage document is not JSON: {_shown(e, 80)}"]
    if not isinstance(document, dict):
        return ["D50 the coverage document is not an object"]
    if document.get("schema") != "detect-coverage/1":
        add("D50 schema is not detect-coverage/1")
    if document.get("library") != "detect":
        add("D50 library is not detect")
    for field in ("counted", "uncounted", "evasion_gaps", "awaiting_source", "sources"):
        if not isinstance(document.get(field), list):
            add(f"D50 `{field}` is not a list")
    if problems:
        return sorted(set(problems))
    fold, model = _folder_and_model(path)
    want = derive_coverage(path, sources, as_of)
    by_rule = {}
    for row in want["counted"]:
        for r in row["rules"]:
            by_rule.setdefault(r, set()).add(row["technique"])
    want_uncounted = {u["rule_id"]: u["reason"] for u in want["uncounted"]}
    want_awaiting = {a["rule_id"] for a in want["awaiting_source"]}
    want_gaps = {(g["rule_id"], g["fixture_id"]) for g in want["evasion_gaps"]}
    counted_doc = {}
    for row in document["counted"]:
        if not isinstance(row, dict) or not _isstr(row.get("technique")) or not _liststr(row.get("rules")):
            add("D50 a counted row is not {technique, rules}")
            continue
        for r in row["rules"]:
            counted_doc.setdefault(r, set()).add(row["technique"])
            hit = fold.recs["rule"].get(r)
            if hit is None:
                add(f"D72 counted rule {_shown(r, 40)} is not a stored rule version")
                continue
            facts = model.rule(r)
            if not model.is_live(r):
                add(f"D51 counted rule {r} is not live")
            elif r in want_awaiting:
                add(f"D53 counted rule {r} is awaiting-source")
            elif facts["logic"] == "invalid":
                add(f"D72 counted rule {r} has invalid logic")
            elif facts["logic"] == "over-limit":
                add(f"D72 counted rule {r} has over-limit logic")
            elif facts["uncounted"]:
                add(f"D73 counted rule {r} does not count: {facts['uncounted']}")
            elif model.state(r) != "approved-stated":
                add(f"D76 counted rule {r} has no stated approval standing (it is {model.state(r)}): approval is needed to count")
            tags = [_tag(t) for t in hit[1].get("attack")] if isinstance(hit[1].get("attack"), list) else []
            if row["technique"] not in tags:
                add(f"D54 technique {_shown(row['technique'], 20)} is counted from {r}, which does not tag it")
            elif attack_kind(row["technique"]) != "technique":
                add(f"D54 {_shown(row['technique'], 20)} is not a technique ID")
    for r, techniques in by_rule.items():
        if counted_doc.get(r) != techniques:
            add(f"D50 rule {r} counts for {sorted(techniques)}, the document says {sorted(counted_doc.get(r, []))}")
    for row in document["counted"]:
        if isinstance(row, dict) and _liststr(row.get("rules")):
            if all(r in want_uncounted or r in want_awaiting or r not in by_rule for r in row["rules"]):
                add(f"D74 technique {_shown(row.get('technique'), 20)} is covered by uncounted or awaiting-source rules only")
    seen = set()
    for row in document["uncounted"]:
        if not isinstance(row, dict) or not _isstr(row.get("rule_id")):
            add("D50 an uncounted row is not {rule_id, reason}")
            continue
        rid, reason = row["rule_id"], row.get("reason")
        seen.add(rid)
        if not (_isstr(reason) and reason.strip()):
            add(f"D51 uncounted rule {_shown(rid, 40)} has no reason")
        elif not reason.startswith(_REASON_STARTS):
            add(f"D51 uncounted rule {_shown(rid, 40)} has a reason in wording the design does not give")
        if rid in by_rule:
            add(f"D50 rule {rid} is listed uncounted, but it counts")
        elif rid not in want_uncounted:
            add(f"D50 rule {_shown(rid, 40)} is listed uncounted, but it is not a stored rule that is uncounted")
        elif _isstr(reason) and reason != want_uncounted[rid] and not (
                reason.startswith("[withheld: ") and reason.endswith("]")):      # the danger screen's rows are not read (D20)
            add(f"D51 rule {rid} is uncounted for `{want_uncounted[rid]}`, the document says `{_shown(reason, 60)}`")
    for rid in want_uncounted:
        if rid not in seen:
            add(f"D51 uncounted rule {rid} is not listed with its reason")
    for rid in by_rule:
        if rid not in counted_doc:
            add(f"D50 rule {rid} counts, but the document does not count it")
    got_awaiting = {a.get("rule_id") for a in document["awaiting_source"] if isinstance(a, dict)}
    if got_awaiting != want_awaiting:
        add("D53 awaiting_source is not the set of live rules whose telemetry source is not in the sources list")
    got_gaps = {(g.get("rule_id"), g.get("fixture_id")) for g in document["evasion_gaps"] if isinstance(g, dict)}
    if got_gaps != want_gaps:
        add("D52 evasion_gaps is not the set of evasion fixtures that did not fire")
    if sorted(s for s in document["sources"] if _isstr(s)) != want["sources"]:
        add("D53 sources is not the sources list that was used")
    return sorted(set(problems))


# ---- the command line -----------------------------------------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(prog="python3 -m detectlib.lint", add_help=True,
                                     description="Check a DETECT data folder against the design's invariants.")
    parser.add_argument("--data", required=True, metavar="DIR")
    parser.add_argument("--catalogue", action="append", default=[], metavar="FILE")
    parser.add_argument("--sources", default=None, metavar="FILE")
    parser.add_argument("--as-of", default=None, metavar="D")
    parser.add_argument("--json", action="store_true")
    try:
        args = parser.parse_args(argv)
    except SystemExit as e:
        return 0 if e.code in (0, None) else 2
    if args.as_of is not None and not _date(args.as_of):
        print("the --as-of date is not YYYY-MM-DD")
        return 2
    try:
        problems, notes = check_folder(args.data, args.catalogue, args.sources, args.as_of)
    except FolderUnreadable as e:
        out = {"ok": False, "error": "the data folder cannot be read: " + str(e), "problems": [], "notes": []}
        print(json.dumps(out, sort_keys=True) if args.json else "cannot read the data folder: " + str(e))
        return 2
    if args.json:
        print(json.dumps({"ok": not problems, "problems": problems, "notes": notes}, sort_keys=True, indent=1))
    else:
        for line in problems:
            print("problem: " + line)
        for line in notes:
            print("note: " + line)
        print(f"{len(problems)} problems, {len(notes)} notes")
    return 1 if problems else (3 if notes else 0)


if __name__ == "__main__":
    sys.exit(main())
