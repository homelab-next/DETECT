"""The answers: get, list, gaps, over a data folder of stored records. The command line and the MCP server both answer with
these, so a question gets one answer wherever it is asked. Nothing is written, run or fetched; state, flags, trust, the
fixtures result and staleness are derived here on every call from the records present.
"""

import difflib
import re

from . import answer as view, check as checking, contract, snapshot, state, store, text
from .canon import sha256
from .model import GAP, KIND_ORDER, KINDS, LIST_CAP, NOTE_CAP, NOTES, ROWS_CAP, STATES

QUERY_CAP = 200
QUERY_WORDS = 10
STATED_WORDS = ("approved-stated", "rejected-stated")


class Refusal(Exception):
    """What a question is answered with when it cannot be answered: a code of the contract and what would be right."""

    def __init__(self, code, message, nearest=()):
        super().__init__(message)
        self.code, self.nearest = code, list(nearest)


class Library:
    def __init__(self, folder, private, as_of=None, overlay=None):
        self.store = store.read(folder)
        self.overlay_notes = []
        if overlay is not None and overlay.used:
            overlay.merge_into(self.store)
        self.as_of = as_of
        self.derived = state.derive(self.store, as_of)
        self.private = private
        self._items, self._runs = {}, {}

    def run(self, rule):
        if rule.key not in self._runs:
            self._runs[rule.key] = checking.run_rule(self.derived, rule)
        return self._runs[rule.key]

    def gap_lines(self, record, shown):
        """(the gaps of a record, its defaults): the gaps the records present show, then the notes stored on it (screened), each
        once; the defaults rows stored on it, which are not gaps."""
        out = list(self.gaps_of(record))
        for item in shown.lines(record.fields.get("gap_notes", []), f"gap_notes of {record.key}"):
            if item not in out:
                out.append(item)
        defaults = list(dict.fromkeys(shown.lines(record.fields.get("defaults", []), f"defaults of {record.key}")))
        return out, defaults

    def gaps_of(self, record):
        """The gaps the records present show, in the design's exact wording; none for a superseded record."""
        d, f, out = self.derived, record.fields, []
        if record.key in d.superseded or record.kind == "decision":
            return out
        if record.kind == "rule":
            run = self.run(record)
            if run["logic"] != "valid" and run["uncounted"] is not None:
                out.append(GAP["logic"].format(status=run["logic"], reason=run["logic_reason"]))
            elif run["uncounted"] is not None:
                out.append(f"does not count: {run['uncounted']}")
            out += [f"evasion gap: {g['fixture_id']}: {g['reason']}" for g in run["evasion_gaps"]]
            for name in f["fixtures"]:
                if self.store.find(name) is None or self.store.find(name).kind != "fixture":
                    out.append(GAP["fixture_missing"].format(x=text.safe_id(name)))
            if self.as_of is not None and "review-due" in d.flags(record):
                out.append(GAP["review_due"].format(a=record.key, d=f["review_date"], e=self.as_of))
        elif record.kind == "fixture":
            if f["rule_id"] and not any(r.id == f["rule_id"] for r in self.store.records["rule"].values()):
                out.append(GAP["rule_missing"].format(what="fixture", x=text.safe_id(f["rule_id"])))
        elif record.kind == "correlation":
            out += [f"definition check failed: {name}" for name, ok, _ in checking.correlation(d, record) if not ok]
        elif record.kind == "request" and d.status(record) == "open":
            out.append(GAP["open_request"])
        return out

    def item(self, record):
        if record.key not in self._items:
            self._items[record.key] = Item(self, record)
        return self._items[record.key]

    def records(self, kinds=KIND_ORDER):
        return view.order(r for kind in kinds for r in self.store.records[kind].values())

    def folder_notes(self):
        notes = self.store.notes + self.derived.notes + self.overlay_notes
        if len(notes) <= NOTE_CAP:
            return notes
        return notes[:NOTE_CAP] + [f"and {len(notes) - NOTE_CAP} more notes about the data folder"]

    def incomplete(self):
        return bool(self.store.notes or self.derived.notes)


class Item:
    """A record as it is shown: its words, its sections as lines, its safe form and the notes of its cuts."""

    def __init__(self, library, record):
        derived = library.derived
        shown = view.Shown()
        self.record, self.id, self.kind, self.key = record, record.id, record.kind, record.key
        self.title = view.title(record, shown)
        self.status = derived.trust(record)
        self.state = view.state_of(record, derived)
        self.standing = derived.standing[record.id] if record.kind == "decision" else None
        self.flags = derived.flags(record) if record.kind != "decision" else []
        self.sections = view.sections(record, library, shown)
        self.gaps, self.defaults = library.gap_lines(record, shown) if record.kind != "decision" else ([], [])
        self.texts = {name: "\n".join(lines) for name, lines in self.sections.items()}
        self.fields = view.safe_record(record, shown)
        self.line = view.status_line(record, derived)
        self.notes = shown.notes
        body = {"id": self.key, "kind": self.kind, "title": self.title, "sections": self.texts, "status": self.status,
                "state": self.state, "standing": self.standing, "flags": self.flags}
        self.sha256 = sha256(body)


def nearest_ids(library, given):
    keys = library.store.keys() + sorted({r.id for r in library.records() if r.version is not None})
    return difflib.get_close_matches(given, keys, n=3, cutoff=0.5)


def _ref(value, name):
    if not isinstance(value, str) or not text.REF.fullmatch(value):
        raise Refusal("bad-input", f"{name} must be a plain token: letters, digits and . _ : @ - (at most 100)")
    return value


def _limit(value):
    if value is None:
        return ROWS_CAP
    if type(value) is not int or not 1 <= value <= ROWS_CAP:
        raise Refusal("bad-input", f"limit must be a whole number from 1 to {ROWS_CAP}")
    return value


def _query(value):
    if not isinstance(value, str) or not value.strip() or len(value) > QUERY_CAP:
        raise Refusal("bad-input", f"query must be a text of 1 to {QUERY_CAP} characters")
    words = re.findall(r"[a-z0-9]+", text.fold(value))
    if not words:
        raise Refusal("bad-input", "query holds no letter or digit")
    return sorted(set(words))[:QUERY_WORDS]


def as_of_date(value):
    """The --as-of date, or None; Refusal where it is not a real calendar date."""
    if value is None:
        return None
    if not text.is_date(value):
        raise Refusal("bad-input", "as-of must be a real calendar date written YYYY-MM-DD")
    return value


def _notes(library, extra=()):
    return library.folder_notes() + list(extra)


def _validity_note(library):
    return [] if library.as_of is not None else [NOTES["no_as_of"]]


def resolve(library, ident):
    """The record an ID or key names, or a Refusal that says what is near."""
    ident = _ref(ident, "id")
    record = library.store.find(ident)
    if record is None:
        if any(ident in found for found in library.store.duplicates.values()):
            raise Refusal("rejected", f"{ident} is in more than one file, so none is served until a person removes one")
        near = nearest_ids(library, ident)
        word = "ID" if len(near) == 1 else "IDs"
        raise Refusal("unknown-id", f"unknown ID {text.safe_id(ident)}" + (f"; nearest valid {word}: {', '.join(near)}" if near else ""),
                      near)
    return record


def _related(library, record):
    derived, rows = library.derived, []

    def add(kind, ident, word):
        row = {"id": ident, "kind": kind, "word": word}
        if row not in rows:
            rows.append(row)

    if record.kind == "rule":
        for fx in derived.live_records("fixture"):
            if fx.fields["rule_id"] == record.id:
                add("fixture", fx.key, derived.state[fx.key])
        for corr in derived.live_records("correlation"):
            if record.id in corr.fields["rules"]:
                add("correlation", corr.key, derived.state[corr.key])
    elif record.kind == "fixture":
        top = library.store.highest_of("rule", record.fields["rule_id"])
        if top is not None:
            add("rule", top.key, derived.state[top.key])
    elif record.kind == "correlation":
        for ident in record.fields["rules"]:
            top = library.store.highest_of("rule", ident) if isinstance(ident, str) else None
            if top is not None:
                add("rule", top.key, derived.state[top.key])
    elif record.kind == "decision":
        target = library.store.find(record.fields["target"])
        if target is not None and target.kind != "decision":
            add(target.kind, target.key, derived.state[target.key])
    for ident in derived.decisions_of(record.key):
        add("decision", ident, derived.standing[ident])
    return rows[:LIST_CAP]


def get(library, ident, section=None, snaps=None):
    """(the answer, whether it is served incomplete)."""
    snaps = snaps or snapshot.load([])
    record = resolve(library, ident)
    item = library.item(record)
    if section is not None:
        if not isinstance(section, str) or section not in view.SECTIONS[item.kind]:
            raise Refusal("unknown-section", f"unknown section for {record.key}; the sections of a {item.kind} are: "
                          f"{', '.join(view.SECTIONS[item.kind])}", view.SECTIONS[item.kind])
        body = item.texts.get(section, "")
        missing = [] if section in item.texts else [section]
    else:
        body = "\n\n".join(f"{view.TITLES[name]}\n" + "\n".join(f"  {line}" for line in item.sections[name])
                           for name in item.sections)
        missing = []
    derived, extra, stale = library.derived, [], False
    related = _related(library, record)
    if item.kind != "decision":
        extra += _validity_note(library) if item.kind == "rule" else []
        if item.state in STATED_WORDS:
            extra.append(NOTES["stated"])
        if derived.stale_decisions(record.key):
            extra.append(NOTES["stale"])
            stale = True
        if item.state == "superseded":
            extra.append(f"superseded: {', '.join(derived.replaced_by[record.key])} replaces this record; "
                         "a decision on it counts for nothing")
    else:
        if record.fields["decision"] in ("approve", "reject"):
            extra.append(NOTES["stated"])
        if item.standing == "stale":
            extra.append(NOTES["stale"])
            stale = True
    if any(r["word"] in STATED_WORDS for r in related) and NOTES["stated"] not in extra:
        extra.append(NOTES["stated"])
    word, said = snaps.staleness(record.fields) if item.kind == "rule" else ("not-applicable", None)
    if said:
        extra.append(said)
    stale = stale or word == "stale"
    data = {"id": item.key, "kind": item.kind, "title": item.title, "section": section, "text": body, "missing": missing,
            "state": item.state, "flags": item.flags, "standing": item.standing, "gaps": item.gaps, "defaults": item.defaults,
            "sections": list(item.sections), "related": related, "staleness": word, "sha256": item.sha256,
            "record": item.fields}
    if item.kind == "rule":
        run = library.run(record)
        data["check"] = {"logic": run["logic"], "logic_reason": run["logic_reason"], "fixtures": run["fixtures_result"],
                         "counts": run["uncounted"] is None, "uncounted": run["uncounted"]}
    if item.kind == "request":
        data["status"] = derived.status(record)
    notes = _notes(library, snaps.notes + list(dict.fromkeys(extra)) + item.notes)
    if library.private and library.overlay_notes:
        pass
    return contract.answer("get", data, trust=contract.trust(item.status, None, item.line), notes=notes,
                           private=library.private), stale or snaps.problem or library.incomplete()


def _row(item, library, matched=None):
    row = {"id": item.key, "kind": item.kind, "title": item.title, "status": item.status, "state": item.state,
           "standing": item.standing, "flags": item.flags, "gaps": item.gaps}
    if item.kind == "rule":
        run = library.run(item.record)
        row.update(severity=item.record.fields["severity"], logic=run["logic"], fixtures=run["fixtures_result"],
                   counts=run["uncounted"] is None)
    if matched is not None:
        row["matched"] = matched
    return row


def list_(library, kind=None, state_word=None, query=None, limit=None, snaps=None):
    snaps = snaps or snapshot.load([])
    if kind is not None and kind not in KIND_ORDER:
        raise Refusal("bad-input", f"kind must be one of: {', '.join(KIND_ORDER)}", KIND_ORDER)
    if state_word is not None and state_word not in STATES:
        raise Refusal("bad-input", f"state must be one of: {', '.join(STATES)}", STATES)
    words = None if query is None else _query(query)
    limit = _limit(limit)
    rows = []
    for record in library.records(KIND_ORDER if kind is None else (kind,)):
        item = library.item(record)
        if state_word is not None and item.state != state_word:
            continue
        matched = None
        if words is not None:
            hay = text.fold(f"{item.key} {item.kind} {item.title}")
            matched = [w for w in words if w in hay]
            if len(matched) != len(words):
                continue
        rows.append((item, matched))
    shown = [_row(item, library, matched) for item, matched in rows[:limit]]
    more = len(rows) - len(shown)
    notes = _notes(library, snaps.notes + [n for item, _ in rows[:limit] for n in item.notes])
    stale, unknown = False, 0
    for item, _ in rows[:limit]:
        if item.kind == "rule":
            word, said = snaps.staleness(item.record.fields)
            if word == "stale":
                notes.append(f"{item.key}: {said}")
                stale = True
            unknown += word == "not-known"
    if unknown:
        notes.append(f"staleness not known for {unknown} checked {'rule' if unknown == 1 else 'rules'}: no catalogue "
                     "snapshot was supplied for the library, so none is shown as fresh")
    if any(row["state"] in STATED_WORDS for row in shown) or any(row["kind"] == "decision" for row in shown):
        notes.append(NOTES["stated"])
    notes += _validity_note(library)
    data = {"total": len(rows), "items": shown, "more": more}
    return contract.answer("list", data, notes=list(dict.fromkeys(notes)), cut=more > 0,
                           private=library.private), stale or snaps.problem or library.incomplete()


def gap_rows(library):
    """Every live record with a gap, in the design's exact wording: the gaps are the library's product, never errors."""
    found = []
    for record in library.records(("rule", "fixture", "correlation", "request")):
        if record.key in library.derived.superseded:
            continue
        item = library.item(record)
        if item.gaps:
            found.append({"id": item.key, "kind": item.kind, "title": item.title, "state": item.state, "gaps": item.gaps})
    return found


def gaps(library, limit=None, snaps=None):
    snaps = snaps or snapshot.load([])
    limit = _limit(limit)
    found = gap_rows(library)
    shown = found[:limit]
    more = len(found) - len(shown)
    notes, stale = [], False
    shown_ids = {row["id"] for row in shown}
    for record in library.records(("rule", "fixture", "correlation", "request")):
        if record.key in shown_ids:
            notes += library.item(record).notes
            if record.kind == "rule":
                word, said = snaps.staleness(record.fields)
                if word == "stale":
                    stale = True
                    notes.append(f"{record.key}: {said}")
    data = {"total": len(found), "gaps": sum(len(row["gaps"]) for row in found), "items": shown, "more": more}
    if any(row["state"] in STATED_WORDS for row in shown):
        notes.append(NOTES["stated"])
    notes = _notes(library, snaps.notes + list(dict.fromkeys(notes)) + _validity_note(library))
    return contract.answer("gaps", data, notes=notes, cut=more > 0, private=library.private), \
        stale or snaps.problem or library.incomplete()


def run(lib, command, snaps=None, **arguments):
    """(the answer, the exit code) of a command over a library; a Refusal becomes a failure answer."""
    try:
        if command == "get":
            document, incomplete = get(lib, arguments.get("id"), arguments.get("section"), snaps)
        elif command == "list":
            document, incomplete = list_(lib, arguments.get("kind"), arguments.get("state"), arguments.get("query"),
                                         arguments.get("limit"), snaps)
        elif command == "gaps":
            document, incomplete = gaps(lib, arguments.get("limit"), snaps)
        elif command in ("test", "coverage", "covered", "correlation-check"):
            from . import coverage
            document, incomplete = coverage.run(lib, command, snaps=snaps, **arguments)
        else:
            raise ValueError(command)
    except Refusal as refusal:
        document, incomplete = contract.failure(command, refusal.code, str(refusal), nearest=refusal.nearest,
                                                private=lib.private), False
    if document["ok"] and any(n.startswith("cut:") for n in document["notes"]):
        incomplete = True        # a text or a list cut inside what is shown is left out: exit 3 (a limit of rows is not)
    return document, contract.exit_of(document, incomplete)
