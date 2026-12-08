"""Deliberate breaks, each of which the independent checker (lint.py) must refuse: of a STORED data folder and of a PRINTED coverage
document.

A folder break is one change made by hand to a COPY of a folder (a record edited, a field added, a file copied): the library never
makes one, a person with an editor can. `apply(root, name)` makes it and returns the codes of the problems the checker is expected
to give (any one of them), or None when the folder has nothing the break needs (it is not counted). A coverage break is one change
to a `detect-coverage/1` document (a rule moved into the counted list, a reason removed, an evasion gap dropped):
`apply_coverage(document, root, name, sources, as_of)` returns (the changed document, the codes), or None. The scenarios run every
break that applies and demand the checker's refusal (a hard problem, never only a note).
"""

import copy
import json
import os

from . import lint

FOLDERS = {"rule": "rules", "fixture": "fixtures", "correlation": "correlations", "request": "requests", "decision": "decisions"}
HASHED = ("rule", "fixture", "correlation", "request")
TEXT_KEY = {"rule": "title", "fixture": "reason", "correlation": "entity_field", "request": "why"}


def _records(root, kind):
    base = os.path.join(root, FOLDERS[kind])
    if not os.path.isdir(base):
        return []
    out = []
    for name in sorted(os.listdir(base)):
        if name.endswith(".json"):
            with open(os.path.join(base, name), encoding="utf-8") as handle:
                out.append((os.path.join(base, name), json.load(handle)))
    return out


def _save(path, rec):
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(rec, handle, indent=1, sort_keys=True, ensure_ascii=False)


def _first(root, kinds):
    for kind in kinds:
        found = _records(root, kind)
        if found:
            return kind, found[0][0], found[0][1]
    return None


def _seal(kind, rec):
    rec["content_hash"] = lint.record_hash(kind, rec)


def _edit(root, kinds, change, codes, reseal=False):
    """Apply `change` to the first record of the first of `kinds` that there is."""
    found = _first(root, kinds)
    if found is None:
        return None
    kind, path, rec = found
    change(rec)
    if reseal and kind in HASHED:
        _seal(kind, rec)
    _save(path, rec)
    return codes


def _hash_not_recomputing(root):
    found = _first(root, HASHED)
    if found is None:
        return None
    kind, path, rec = found
    key = TEXT_KEY[kind]
    rec[key] = str(rec.get(key, "")) + " changed"
    _save(path, rec)
    return ("D06", "D07", "D08", "D09")


def _fixture_changed(root):
    found = _records(root, "fixture")
    if not found:
        return None
    path, rec = found[0]
    rec["event"] = {"changed": {"after": "storing"}}
    _save(path, rec)
    return ("D07",)


def _event_too_large(root):
    found = _records(root, "fixture")
    if not found:
        return None
    path, rec = found[0]
    rec["event"] = {"text": "x" * (1 << 20)}
    _seal("fixture", rec)
    _save(path, rec)
    return ("FILE",)


def _event_over_a_limit_edited_in(root):
    found = _records(root, "fixture")
    if not found:
        return None
    path, rec = found[0]
    rec["event"] = {f"k{n}": n for n in range(501)}       # over 500 keys, the hash not repaired
    _save(path, rec)
    return ("D07",)


def _float_in_a_record(root):
    found = _records(root, "fixture")
    if not found:
        return None
    path, rec = found[0]
    rec["event"] = {**(rec["event"] if isinstance(rec.get("event"), dict) else {}), "ratio": 1.5}
    _seal("fixture", rec)
    _save(path, rec)
    return ("D06",)


def _decision(root, change, codes):
    return _edit(root, ("decision",), change, codes)


def _replaces_cycle(root):
    found = _records(root, "rule")
    if not found:
        return None
    if len(found) >= 2 and found[0][1]["id"] != found[1][1]["id"]:
        (pa, a), (pb, b) = found[0], found[1]
        a["replaces"], b["replaces"] = b["id"], a["id"]
        for path, rec in ((pa, a), (pb, b)):
            _seal("rule", rec)
            _save(path, rec)
    else:
        path, rec = found[0]
        rec["replaces"] = "det.cycle-a"
        other = copy.deepcopy(rec)
        other["id"], other["replaces"] = "det.cycle-a", rec["id"]
        _seal("rule", rec)
        _save(path, rec)
        _seal("rule", other)
        _save(os.path.join(os.path.dirname(path), "det.cycle-a@1.json"), other)
    return ("D36",)


def _duplicate_file(root):
    found = _first(root, HASHED)
    if found is None:
        return None
    kind, path, rec = found
    base = os.path.dirname(path)
    name = os.path.basename(path)
    _save(os.path.join(base, "copy-of-" + name), rec)
    return ("D01", "D02", "D03", "D04", "D38")


def _rule_edit(root, change, codes, reseal=True):
    return _edit(root, ("rule",), change, codes, reseal=reseal)


def _request_status(root):
    return _edit(root, ("request",), lambda rec: rec.__setitem__("status", "closed"), ("D10",))


def _hard_decision(root, change, codes):
    return _decision(root, change, codes)


BREAKS = {
    "a-hash-that-does-not-recompute": _hash_not_recomputing,
    "a-stored-state-field": lambda r: _edit(r, HASHED, lambda rec: rec.__setitem__("state", "approved-stated"), ("D10",)),
    "a-stored-trust-status": lambda r: _edit(r, HASHED, lambda rec: rec.__setitem__("trust_status", "tested"), ("D10",)),
    "a-stored-logic-status": lambda r: _rule_edit(r, lambda rec: rec.__setitem__("logic_status", "valid"), ("D10",)),
    "a-stored-fixtures-result": lambda r: _rule_edit(r, lambda rec: rec.__setitem__("fixtures_result", "pass"), ("D10",)),
    "a-stored-coverage-count": lambda r: _rule_edit(r, lambda rec: rec.__setitem__("coverage", {"counted": 1}), ("D10",)),
    "a-stored-request-status": _request_status,
    "a-decision-naming-a-missing-rule-version": lambda r: _hard_decision(r, lambda d: d.__setitem__("target", "det.nowhere@9"), ("D12",)),
    "a-decision-naming-a-decision": lambda r: _hard_decision(r, lambda d: d.__setitem__("target", d["id"]), ("D12",)),
    "a-fixture-changed-after-storing": _fixture_changed,
    "an-event-over-a-limit-edited-in": _event_over_a_limit_edited_in,
    "an-event-too-large-to-store": _event_too_large,
    "a-float-in-a-record": _float_in_a_record,
    "two-files-of-one-id": _duplicate_file,
    "a-replaces-cycle": _replaces_cycle,
    "a-schema-that-is-not-the-kinds": lambda r: _edit(r, HASHED + ("decision",), lambda rec: rec.__setitem__("schema", "detect-other/1"), ("SCHEMA",)),
    "a-wrong-type-for-a-text": lambda r: _edit(r, HASHED, lambda rec: rec.__setitem__(TEXT_KEY[_kind_of(rec)], 7), ("SCHEMA",)),
    "a-control-character-in-a-text": lambda r: _edit(r, HASHED, lambda rec: rec.__setitem__(TEXT_KEY[_kind_of(rec)], "a\x07b"), ("D34",), reseal=True),
    "a-text-over-the-cap": lambda r: _edit(r, HASHED, lambda rec: rec.__setitem__(TEXT_KEY[_kind_of(rec)], "y" * 1001), ("D18",), reseal=True),
    "more-gap-notes-than-the-cap": lambda r: _edit(r, HASHED, lambda rec: rec.__setitem__("gap_notes", [f"note {n}" for n in range(21)]), ("D18", "D37"), reseal=True),
    "more-attack-tags-than-the-cap": lambda r: _rule_edit(r, lambda rec: rec.__setitem__("attack", [f"T{1000 + n}" for n in range(51)]), ("D37",)),
    "a-rule-without-a-version": lambda r: _rule_edit(r, lambda rec: rec.pop("version", None), ("D01",), reseal=False),
    "an-id-that-is-not-the-file-name": lambda r: _edit(r, HASHED, lambda rec: rec.__setitem__("id", rec["id"] + "x"), ("D01", "D02", "D03", "D04")),
    "a-rejection-with-no-reason": lambda r: _hard_decision(r, lambda d: d.update(decision="reject", reason=None), ("D14", "SCHEMA")),
    "a-decision-by-no-one": lambda r: _hard_decision(r, lambda d: d.__setitem__("by", "  "), ("D14", "SCHEMA")),
    "a-decision-hash-that-is-not-a-hash": lambda r: _hard_decision(r, lambda d: d.__setitem__("target_sha256", "zz"), ("SCHEMA", "D12")),
    "a-checked-claim-with-no-catalogue": lambda r: _rule_edit(
        r, lambda rec: rec.update(references_checked=True, catalogue=None, item_sha256=None), ("D40",)),
}


def _kind_of(rec):
    return {"detect-rule/1": "rule", "detect-fixture/1": "fixture", "detect-correlation/1": "correlation",
            "detect-request/1": "request"}.get(rec.get("schema"), "rule")


def names():
    return list(BREAKS)


def apply(root, name):
    """Make the break `name` in the folder `root` (a copy). The codes the checker is expected to give, or None."""
    return BREAKS[name](root)


def refused(root, codes, sources=None, as_of=None, base=()):
    """(whether the checker refuses the folder with one of the codes, the problems it gives). A problem the folder had before the
    break (`base`: a hand edit a scenario makes on purpose) is not the break's."""
    problems, _ = lint.check_folder(root, sources=sources, as_of=as_of)
    problems = [p for p in problems if p not in set(base)]
    return any(p.split(" ", 1)[0] in codes for p in problems), problems


# ---- the printed coverage document ----------------------------------------------------------------------------------

def _technique_of(root, key):
    for _, rec in _records(root, "rule"):
        if f"{rec['id']}@{rec.get('version')}" == key:
            for tag in rec.get("attack") or []:
                if lint.attack_kind(tag) == "technique":
                    return tag
    return "T9999"


def _victim(want, prefixes):
    for row in want["uncounted"]:
        if row["reason"].startswith(prefixes):
            return row["rule_id"]
    return None


def _move(name, prefixes, codes):
    def how(doc, root, want):
        key = _victim(want, prefixes)
        if key is None:
            return None
        doc["uncounted"] = [u for u in doc["uncounted"] if u["rule_id"] != key]
        tag = _technique_of(root, key)
        rows = [r for r in doc["counted"] if r["technique"] == tag]
        if rows:
            rows[0]["rules"].append(key)
        else:
            doc["counted"].append({"technique": tag, "rules": [key]})
        return codes
    return how


def _only_uncounted_covers(doc, root, want):
    key = _victim(want, ("must_fire", "must_not_fire", "a fixture is", "no must", "not approved", "rule has", "rule names"))
    if key is None:
        return None
    tag = _technique_of(root, key)
    doc["counted"].append({"technique": tag + "0" if tag == "T9999" else tag, "rules": [key]})
    return ("D74", "D73", "D72", "D76", "D54", "D50")


def _reason_removed(doc, root, want):
    if not doc["uncounted"]:
        return None
    doc["uncounted"][0]["reason"] = ""
    return ("D51",)


def _row_removed(doc, root, want):
    if not doc["uncounted"]:
        return None
    doc["uncounted"].pop()
    return ("D51",)


def _gap_removed(doc, root, want):
    if not doc["evasion_gaps"]:
        return None
    doc["evasion_gaps"].pop()
    return ("D52",)


def _gap_invented(doc, root, want):
    key = next((r["rule_id"] for r in want["uncounted"]), None) or next((r["rules"][0] for r in want["counted"]), None)
    if key is None:
        return None
    doc["evasion_gaps"].append({"rule_id": key, "fixture_id": "fix.invented@1", "reason": "evasion fixture did not fire: root false"})
    return ("D52",)


def _counted_left_out(doc, root, want):
    if not doc["counted"]:
        return None
    doc["counted"].pop()
    return ("D50",)


def _awaiting_removed(doc, root, want):
    if not doc["awaiting_source"]:
        return None
    doc["awaiting_source"].pop()
    return ("D53",)


def _awaiting_counted(doc, root, want):
    if not want["awaiting_source"]:
        return None
    key = want["awaiting_source"][0]["rule_id"]
    doc["awaiting_source"] = [a for a in doc["awaiting_source"] if a["rule_id"] != key]
    doc["counted"].append({"technique": _technique_of(root, key), "rules": [key]})
    return ("D53",)


def _counted_without_the_tag(doc, root, want):
    if not doc["counted"]:
        return None
    doc["counted"].append({"technique": "T9999", "rules": [doc["counted"][0]["rules"][0]]})
    return ("D54",)


def _wrong_reason(doc, root, want):
    if not doc["uncounted"]:
        return None
    doc["uncounted"][0]["reason"] = "felt wrong"
    return ("D51",)


COVERAGE_BREAKS = {
    "a-failing-rule-moved-into-the-counted-list": _move("failing", ("must_fire fixture", "must_not_fire fixture"), ("D73",)),
    "an-invalid-rule-moved-into-the-counted-list": _move("invalid", ("rule has invalid logic",), ("D72",)),
    "an-over-limit-rule-moved-into-the-counted-list": _move("over", ("rule has over-limit logic",), ("D72",)),
    "an-inconclusive-rule-moved-into-the-counted-list": _move("inconclusive", ("a fixture is inconclusive",), ("D73",)),
    "an-unapproved-rule-moved-into-the-counted-list": _move("unapproved", ("not approved",), ("D76",)),
    "a-superseded-rule-moved-into-the-counted-list": _move("superseded", ("superseded by",), ("D51",)),
    "a-rule-with-no-fixtures-counted-from-its-tag": _move("nofix", ("rule names no fixtures", "no must_fire", "no must_not_fire"), ("D73",)),
    "an-awaiting-source-rule-moved-into-the-counted-list": _awaiting_counted,
    "a-technique-covered-only-by-uncounted-rules": _only_uncounted_covers,
    "a-technique-counted-from-a-tag-the-rule-does-not-have": _counted_without_the_tag,
    "an-uncounted-reason-removed": _reason_removed,
    "an-uncounted-reason-in-words-that-are-not-the-designs": _wrong_reason,
    "an-uncounted-row-removed": _row_removed,
    "an-evasion-gap-removed": _gap_removed,
    "an-evasion-gap-invented": _gap_invented,
    "an-awaiting-source-row-removed": _awaiting_removed,
    "a-counted-rule-left-out": _counted_left_out,
}


def coverage_names():
    return list(COVERAGE_BREAKS)


def apply_coverage(document, root, name, sources=None, as_of=None):
    """(the document with the break made, the codes the checker is expected to give), or None where the break does not apply."""
    doc = copy.deepcopy(document)
    want = lint.derive_coverage(root, sources, as_of)
    codes = COVERAGE_BREAKS[name](doc, root, want)
    return None if codes is None else (doc, codes)


def coverage_refused(document, root, codes, sources=None, as_of=None, base=()):
    problems = [p for p in lint.check_coverage(document, root, sources, as_of) if p not in set(base)]
    return any(p.split(" ", 1)[0] in codes for p in problems), problems
