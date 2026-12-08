"""One record as it may be shown: every text from a record is read as one printable line, with limits, and then screened. The
sections of an item, its title, its status line and its safe form are made here; nothing else reads a record's text for showing.
"""

import json

from . import check as checking, text
from .model import KIND_ORDER, LIST_CAP, TEXT_CAP

TITLES = {"summary": "Summary", "logic": "Logic", "telemetry": "Telemetry", "triage": "Triage", "fixtures": "Fixtures",
          "references": "References", "gaps": "Gaps and defaults", "event": "Event", "rules": "Rules", "check": "Definition check",
          "reason": "Reason"}
SECTIONS = {
    "rule": ("summary", "logic", "telemetry", "triage", "fixtures", "references", "gaps"),
    "fixture": ("summary", "event", "gaps"),
    "correlation": ("summary", "rules", "check", "gaps"),
    "request": ("summary", "gaps"),
    "decision": ("summary", "reason"),
}
ACTION_EFFECT = "read-only"
EVENT_LINES = 500


class Shown:
    """Reads texts as lines and keeps the notes that say what was cut. A note is said once."""

    def __init__(self):
        self.notes = []

    def note(self, said):
        if said not in self.notes:
            self.notes.append(said)

    def line(self, value, label, cap=TEXT_CAP):
        line, cut, withheld = text.shown_class(value, cap)
        if cut:
            self.note(f"cut: {label} is longer than {cap} characters")
        if withheld:
            self.note(f"withheld: {label} ({withheld})")
        return line

    def lines(self, values, label, cap=TEXT_CAP):
        """The entries of a list, each one line; no more than LIST_CAP of them."""
        if len(values) > LIST_CAP:
            self.note(f"cut: {label} has {len(values)} entries; {LIST_CAP} are shown")
        return [self.line(value, label, cap) for value in values[:LIST_CAP]]

    def value(self, value, label, depth=0):
        """A field's value in a form that holds only lines, whole numbers, booleans and nothing."""
        if isinstance(value, str):
            return self.line(value, label)
        if isinstance(value, list):
            if len(value) > LIST_CAP:
                self.note(f"cut: {label} has {len(value)} entries; {LIST_CAP} are shown")
            return [self.value(inner, label, depth + 1) for inner in value[:LIST_CAP]]
        if isinstance(value, dict):
            if len(value) > 1000:
                self.note(f"cut: {label} has {len(value)} keys; 1000 are shown")
            return {self.line(key, label, 100): self.value(inner, label, depth + 1)
                    for key, inner in sorted(value.items())[:1000]}
        if isinstance(value, float):
            return self.line(repr(value), label)
        return value


def _scalar(value):
    """A JSON value as one text: a text as it is, anything else as JSON (a hash is not quoted, so it is plainly a hash)."""
    return value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, sort_keys=True)


def _yes(flag):
    return "yes" if flag else "no"


def title(record, shown):
    f = record.fields
    label = f"the title of {record.key}"
    if record.kind == "rule":
        return shown.line(f["title"], label) or "(no title)"
    if record.kind == "fixture":
        return shown.line(f["reason"], label) or "(no reason)"
    if record.kind == "correlation":
        return shown.line(f["entity_field"], label) or "(no entity field)"
    if record.kind == "request":
        return shown.line(f["technique"], label) or "(no technique)"
    return f"{f['decision'] or 'an unknown decision'} of {shown.line(f['target'], label, 100)}"


def state_of(record, derived):
    return None if record.kind == "decision" else derived.state[record.key]


def status_line(record, derived):
    word = derived.trust(record)
    state = state_of(record, derived)
    if state is not None:
        flags = derived.flags(record)
        return f"status: {word}; state: {state}" + (f"; flags: {', '.join(flags)}" if flags else "")
    return f"status: {word}; standing: {derived.standing[record.id]}"


def order(records):
    """Records of any kinds in the order rules, fixtures, correlations, requests, decisions, each by key."""
    return sorted(records, key=lambda r: (KIND_ORDER.index(r.kind), r.sort))


def render_logic(logic, shown, label):
    """The lines of a VALID logic tree: a node a line, children indented."""
    out, stack = [], [(logic, 0)]
    while stack:
        node, depth = stack.pop()
        op = node["op"]
        pad = "  " * depth
        if op in ("all", "any"):
            out.append(pad + op)
            stack.extend((child, depth + 1) for child in reversed(node["children"]))
        elif op == "not":
            out.append(pad + "not")
            stack.append((node["child"], depth + 1))
        else:
            said = f"{op} {shown.line(node['field'], label)}"
            if "value" in node:
                said += " = " + shown.line(_scalar(node["value"]), label)
            if node.get("case") is True:
                said += " (case-sensitive)"
            out.append(pad + said)
    return out


def flatten(event, shown, label):
    """`path = value` lines of an event, in key order; at most EVENT_LINES."""
    out, stack = [], [("", event)]
    while stack and len(out) <= EVENT_LINES:
        path, value = stack.pop()
        if isinstance(value, dict) and value:
            stack.extend((f"{path}.{k}" if path else k, v) for k, v in sorted(value.items(), reverse=True))
        elif isinstance(value, list) and value:
            stack.extend((f"{path}[{i}]", v) for i, v in reversed(list(enumerate(value))))
        else:
            if isinstance(value, (dict, list)):
                value = {"dict": "{}", "list": "[]"}[type(value).__name__]
            else:
                value = _scalar(value)
            out.append(f"{shown.line(path, label, 200)} = {shown.line(value, label)}")
    if len(out) > EVENT_LINES:
        shown.note(f"cut: the event of {label} has more than {EVENT_LINES} fields; {EVENT_LINES} are shown")
        out = out[:EVENT_LINES]
    return out


def sections(record, lib, shown):
    """{section name: the lines of it} for the sections the record has something under, in the order of SECTIONS."""
    f, key, derived = record.fields, record.key, lib.derived
    out = {}

    def say(name, name_key, value, cap=TEXT_CAP):
        out.setdefault(name, []).append(f"{name_key}: {shown.line(str(value), f'{name_key} of {key}', cap)}")

    def gaps():
        found, defaults = lib.gap_lines(record, shown)
        if found or defaults:
            out["gaps"] = found + [f"default: {d}" for d in defaults]

    if record.kind != "decision":
        say("summary", "state", derived.state[key])
        flags = derived.flags(record)
        if flags:
            say("summary", "flags", ", ".join(flags))
        if f["replaces"]:
            say("summary", "replaces", f["replaces"])
    if record.kind == "rule":
        run = lib.run(record)
        for name in ("version", "severity", "review_date", "created"):
            say("summary", name, f[name] if f[name] is not None else "none")
        say("summary", "logic", run["logic"] + (f" ({run['logic_reason']})" if run["logic_reason"] else ""))
        say("summary", "fixtures", run["fixtures_result"])
        say("summary", "counts", "yes" if run["uncounted"] is None else f"no: {run['uncounted']}")
        if f["attack"]:
            say("summary", "attack", ", ".join(shown.lines(f["attack"], f"attack of {key}", 100)))
        if f["logic"] is None or f["logic"] == {}:
            pass
        elif run["logic"] == "valid":
            out["logic"] = render_logic(f["logic"], shown, f"logic of {key}")
        else:
            out["logic"] = [f"{run['logic']}: {run['logic_reason']}: the logic is stored whole and is never evaluated"]
        t = f["telemetry"]
        for name in ("source", "event_class"):
            if t[name]:
                out.setdefault("telemetry", []).append(f"{name}: {shown.line(t[name], f'telemetry {name} of {key}', 100)}")
        if t["fields"]:
            out.setdefault("telemetry", []).append("fields: " + ", ".join(shown.lines(t["fields"], f"telemetry fields of {key}", 200)))
        if f["triage"]:
            for name, value in f["triage"].items():
                said = shown.lines(value, f"triage {name} of {key}") if isinstance(value, list) else [shown.line(value, f"triage {name} of {key}")]
                if any(said):
                    out.setdefault("triage", []).append(f"{name}: {'; '.join(said)}")
        for row in run["fixtures"][:LIST_CAP]:
            out.setdefault("fixtures", []).append(f"{row['fixture']}  {row['expect']}  {row['result']}  root {row['root']}")
        if f["references_checked"]:
            c = f["catalogue"]
            out["references"] = [f"catalogue: {shown.line(c['library'], f'catalogue of {key}', 100)} "
                                 f"{shown.line(c['version'], f'catalogue of {key}', 100)}",
                                 f"catalogue_sha256: {c['content_sha256']}", f"item_sha256: {f['item_sha256']}"]
        else:
            out["references"] = ["not checked: no reference of this record is shown to be an item of a catalogue"]
        gaps()
    elif record.kind == "fixture":
        say("summary", "version", f["version"])
        say("summary", "rule_id", f["rule_id"] or "none", 100)
        say("summary", "expect", f["expect"])
        say("summary", "reason", f["reason"] or "none")
        say("summary", "created", f["created"])
        if f["event"] is not None:
            out["event"] = flatten(f["event"], shown, f"the event of {key}") if isinstance(f["event"], (dict, list)) else [
                shown.line(json.dumps(f["event"]), f"the event of {key}")]
        gaps()
    elif record.kind == "correlation":
        say("summary", "version", f["version"])
        say("summary", "entity_field", f["entity_field"] or "none")
        say("summary", "window_seconds", f["window_seconds"] if f["window_seconds"] is not None else "none")
        say("summary", "threshold", f["threshold"] if f["threshold"] is not None else "none")
        say("summary", "created", f["created"])
        scored = {s["rule_id"]: s["score"] for s in f["scores"]}
        for ident in shown.lines(f["rules"], f"rules of {key}", 100):
            out.setdefault("rules", []).append(f"{ident}  score {scored.get(ident, 'none')}")
        for name, ok, said in checking.correlation(derived, record):
            out.setdefault("check", []).append(f"{'pass' if ok else 'fail'}  {name}: {shown.line(said, f'check of {key}', 100)}")
        gaps()
    elif record.kind == "request":
        for name in ("technique", "why", "created"):
            say("summary", name, f[name] or "none")
        say("summary", "source_ref", f["source_ref"] if f["source_ref"] is not None else "none")
        say("summary", "status", derived.status(record))
        closer = derived.closed_by(record)
        if closer:
            say("summary", "closed_by", closer)
        gaps()
    else:
        for name in ("target", "decision", "by", "date"):
            say("summary", name, f[name])
        say("summary", "standing", derived.standing[record.id])
        if f["reason"]:
            out["reason"] = [shown.line(f["reason"], f"reason of {key}")]
    return {name: out[name] for name in SECTIONS[record.kind] if name in out}


def safe_record(record, shown):
    """The record as a form that holds only lines, numbers and booleans."""
    fields = {key: shown.value(value, f"{key} of {record.key}") for key, value in sorted(record.fields.items())}
    fields["id"] = record.id
    return fields
