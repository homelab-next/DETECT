"""`detect test`, `detect coverage`, `detect covered` and `detect correlation-check`: what the example events say, derived on every
call from the rules and fixtures present (design 5, 6; decisions). Nothing here is stored: no coverage value exists in a file.

`detect-coverage/1`: `counted` (per technique tag, the rules that count), `uncounted` (every other rule, with its exact reason),
`evasion_gaps`, `awaiting_source` (rules whose telemetry source is not in the sources list, listed apart and never counted),
`sources`. A rule counts only when `check.run_rule` finds no reason it does not; tags alone never count.
"""

import json
import re

from . import __version__, contract, text
from .files import Unreadable, read_file
from .model import NOTES, ROWS_CAP, SOURCES_CAP, TEXT_CAP
from .serve import Refusal, resolve

SCHEMA = "detect-coverage/1"
TECHNIQUE = re.compile(r"T[0-9]{4}(\.[0-9]{3})?")


def _no_constant(name):
    raise ValueError("a constant")


def read_sources(path):
    """(the sources, the note that says what was cut or None), or Unreadable."""
    raw = read_file(path, 1 << 20)
    try:
        document = json.loads(raw.decode("utf-8"), parse_constant=_no_constant)
    except (ValueError, RecursionError):
        raise Unreadable("is not JSON") from None
    items = document.get("sources") if isinstance(document, dict) else None
    if not isinstance(items, list) or not all(isinstance(i, str) for i in items):
        raise Unreadable('holds no "sources" list of texts')
    found = list(dict.fromkeys(text.one_line(i, 200)[0] for i in items if text.one_line(i, 200)[0]))
    note = None
    if len(found) > SOURCES_CAP:
        note = f"cut: {len(found) - SOURCES_CAP} sources were not read"
        found = found[:SOURCES_CAP]
    return found, note


def _tag(value):
    return text.one_line(value, 100)[0].upper()


def _said(value):
    return text.shown(value, TEXT_CAP)[0]


def build(lib, sources):
    """The detect-coverage/1 document. `sources` is a list of texts, or None where no list was supplied."""
    folded = None if sources is None else {text.fold(s) for s in sources}
    counted, uncounted, evasion, awaiting = {}, [], [], []
    for rule in lib.records(("rule",)):
        run = lib.run(rule)
        live = rule.key not in lib.derived.superseded
        source = rule.fields["telemetry"]["source"]
        if live and folded is not None and text.fold(source) not in folded:
            awaiting.append({"rule_id": rule.key, "source": _said(source) or "not stated"})
            continue
        if run["uncounted"] is not None:
            uncounted.append({"rule_id": rule.key, "reason": _said(run["uncounted"])})
        else:
            for tag in sorted({_tag(t) for t in rule.fields["attack"] if TECHNIQUE.fullmatch(_tag(t))}):
                counted.setdefault(tag, []).append(rule.key)
        if live:
            evasion += run["evasion_gaps"]
    return {"schema": SCHEMA, "library": "detect", "version": __version__, "generated": lib.as_of,
            "counted": [{"technique": t, "rules": counted[t]} for t in sorted(counted)],
            "uncounted": uncounted, "evasion_gaps": evasion, "awaiting_source": awaiting,
            "sources": [] if sources is None else list(sources)}


def coverage(lib, sources, notes):
    document = build(lib, sources)
    notes = list(notes) + [NOTES["counts_note"]]
    if sources is None:
        notes.append(NOTES["no_sources"])
    if lib.as_of is None:
        notes.append("generated is empty: no as-of date was given and nothing here reads a clock")
    more = 0
    for key in ("uncounted", "evasion_gaps", "awaiting_source", "counted"):
        if len(document[key]) > ROWS_CAP:
            more += len(document[key]) - ROWS_CAP
            notes.append(f"cut: {len(document[key]) - ROWS_CAP} rows of {key} are not shown")
            document[key] = document[key][:ROWS_CAP]
    return contract.answer("coverage", document, notes=lib.folder_notes() + notes, private=lib.private), lib.incomplete()


def covered(lib, technique, sources, notes):
    if not isinstance(technique, str):
        raise Refusal("bad-input", "a technique ID must be a text")
    line, was_cut = text.one_line(technique, 100)
    tag = line.upper()
    document = build(lib, sources)
    rules = []
    for row in document["counted"]:
        if row["technique"] == tag:
            rules = row["rules"]
    reasons = []
    for rule in lib.records(("rule",)):
        if tag in {_tag(t) for t in rule.fields["attack"]}:
            if rule.key in rules:
                continue
            live = rule.key not in lib.derived.superseded
            if live and sources is not None and text.fold(rule.fields["telemetry"]["source"]) not in {text.fold(s) for s in sources}:
                reasons.append({"rule_id": rule.key, "reason": "awaiting-source: telemetry source "
                                f"{_said(rule.fields['telemetry']['source']) or 'not stated'} is not in the sources list"})
            elif lib.run(rule)["uncounted"] is not None:
                reasons.append({"rule_id": rule.key, "reason": _said(lib.run(rule)["uncounted"])})
            elif tag not in {r["technique"] for r in document["counted"]}:
                reasons.append({"rule_id": rule.key, "reason": "rule does not count"})
    name = text.shown(line, 100)[0] or "(empty)"
    if rules:
        said = f"{name} is covered by: {', '.join(rules)} (approval is a claim written in a file, not an authenticated record)"
    elif reasons:
        said = f"{name} is not covered: " + "; ".join(f"{r['rule_id']}: {r['reason']}" for r in reasons[:ROWS_CAP])
    else:
        said = f"no rule targets technique {name}"
    data = {"technique": name, "covered": bool(rules), "rules": rules, "reasons": reasons[:ROWS_CAP],
            "more": max(0, len(reasons) - ROWS_CAP), "text": said}
    notes = list(notes) + [NOTES["counts_note"]]
    if was_cut:
        notes.append("cut: the technique is longer than 100 characters")
    if sources is None:
        notes.append(NOTES["no_sources"])
    return contract.answer("covered", data, notes=lib.folder_notes() + notes, private=lib.private, cut=data["more"] > 0 or was_cut), \
        lib.incomplete()


def test(lib, ident, notes):
    if ident is not None:
        records = [resolve(lib, ident)]
        if records[0].kind != "rule":
            raise Refusal("bad-input", f"{records[0].key} is a {records[0].kind}: test runs the fixtures of a rule")
    else:
        records = lib.derived.live_records("rule")
    rows = []
    for rule in records:
        run = lib.run(rule)
        rows.append({"rule": rule.key, "logic": run["logic"], "logic_reason": _said(run["logic_reason"] or "") or None,
                     "fixtures": run["fixtures_result"], "uncounted": run["uncounted"] and _said(run["uncounted"]),
                     "results": [{**r, "reasons": [_said(x) for x in r["reasons"]]} for r in run["fixtures"]]})
    shown = rows[:ROWS_CAP]
    more = len(rows) - len(shown)
    lines = []
    for row in shown:
        lines.append(f"{row['rule']}  fixtures: {row['fixtures']}  logic: {row['logic']}"
                     + (f"  does not count: {row['uncounted']}" if row["uncounted"] else "  counts"))
        lines += [f"    {r['fixture']}  {r['expect']}  {r['result']}  root {r['root']}" for r in row["results"]]
    data = {"total": len(rows), "rules": shown, "more": more, "text": "\n".join(lines)}
    notes = list(notes) + [NOTES["counts_note"]]
    return contract.answer("test", data, notes=lib.folder_notes() + notes, cut=more > 0, private=lib.private), lib.incomplete()


def correlation_check(lib, ident, notes):
    from . import check
    record = resolve(lib, ident)
    if record.kind != "correlation":
        raise Refusal("bad-input", f"{record.key} is a {record.kind}, not a correlation")
    rows = [{"check": name, "pass": ok, "said": _said(said)} for name, ok, said in check.correlation(lib.derived, record)]
    failed = [r for r in rows if not r["pass"]]
    data = {"id": record.key, "result": "fail" if failed else "pass", "checks": rows, "failed": len(failed), "more": 0,
            "text": "\n".join(f"{'pass' if r['pass'] else 'fail'}  {r['check']}: {r['said']}" for r in rows)}
    notes = list(notes) + ["a correlation is a checked definition only: it is not evaluated over events"]
    return contract.answer("correlation-check", data, notes=lib.folder_notes() + notes, private=lib.private), lib.incomplete()


def run(lib, command, snaps=None, sources=None, notes=(), id=None, technique=None, **_):
    if command == "coverage":
        return coverage(lib, sources, notes)
    if command == "covered":
        return covered(lib, technique, sources, notes)
    if command == "test":
        return test(lib, id, notes)
    return correlation_check(lib, id, notes)
