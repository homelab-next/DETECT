"""Intake: `detect add rule|fixture|correlation|request FILE...` reads TOML (or JSON) files as HOSTILE input and stores each as a
record.

Nothing in a file is trusted. Each field is read by its own closed rule: a field of the wrong type, missing, odd or too long is
a gap note or a default, never a refusal and never a traceback. A file is left out only when it cannot be read as a record of
its kind: it is not valid TOML or JSON, it is not a table, or it says a `schema` that is not the kind's; and when it cannot be
read at all: it is too large, is a link or not a regular file, is not there, or is nested deeper than any reader can hold whole
(NEST_CAP). Each such file is named with its reason.

A rule's `logic` and a fixture's `event` are stored whole whatever they hold: the logic validator and the event limits judge
them on every read, and nothing is ever cut to fit a limit. A rule, fixture or correlation is stored as `<id>@<version>`: the
ID is the file's `id` (else made from the file's name, with a gap note), the version is the highest stored plus one, and a file
whose content is the highest version's own is a duplicate and is not stored again. A request is `DRQ-NNNN`, the highest number
plus one. A record is written once, whole, never over another (detectlib.write).
"""

import datetime
import math
import os
import re
import tomllib
import json

from . import checkhook, contract, snapshot, text, write
from .canon import dumps, sha256
from .files import Unreadable, read_file
from .model import (ATTACK_CAP, CORR_RULES_CAP, CORR_SCORES_CAP, DEFAULT_ROWS, DEFAULT_SEVERITY, EXPECTS, FILE_BYTES, FIXTURE_NAMES_CAP, GAP,
                    GAP_FIELD, GAP_NOTES_CAP, INPUT_KEYS, INTAKE_FILES_CAP, KINDS, NEST_CAP, NOTE_CAP, ROWS_CAP,
                    SEVERITIES, TELEMETRY_FIELDS_CAP, TEXT_CAP, VERSIONED)

UNKNOWN_SHOWN = 5
FIELD_TEXT = ("meaning", "benign_lookalikes", "first_checks", "open_incident_when")
FIELD_LIST = ("hunt_refs", "clear_refs")


def _depth(value):
    """The nesting depth of a parsed document, read without recursion."""
    deepest, stack = 0, [(value, 1)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, (dict, list)):
            deepest = max(deepest, depth)
            if deepest > NEST_CAP:
                return deepest
            stack.extend((child, depth + 1) for child in (node.values() if isinstance(node, dict) else node))
    return deepest


_SURROGATE = re.compile("[\ud800-\udfff]")


def _text(value, found):
    if _SURROGATE.search(value):
        found.append("surrogate")
        return _SURROGATE.sub("\ufffd", value)
    return value


def _plain(value, found):
    """The value as JSON holds it: a TOML date or time as its text, a number that is not finite as null, a lone surrogate (which
    no UTF-8 file can hold) as U+FFFD; `found` says which happened."""
    if isinstance(value, dict):
        return {_text(k, found): _plain(v, found) for k, v in value.items()}
    if isinstance(value, list):
        return [_plain(v, found) for v in value]
    if isinstance(value, str):
        return _text(value, found)
    if isinstance(value, (datetime.datetime, datetime.date, datetime.time)):
        return value.isoformat()
    if isinstance(value, float):
        found.append("nan" if not math.isfinite(value) else "float")      # a float has no canonical JSON (ruling K12): null
        return None
    return value


def parse(raw, kind):
    """(the table of an input file, what was changed to hold it as JSON: "nan", "surrogate"), or Unreadable (the three unreadable
    cases, and a document nested too deeply to be held)."""
    try:
        said = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise Unreadable("is not valid TOML or JSON") from None
    try:
        document = tomllib.loads(said)
    except (ValueError, RecursionError, OverflowError):
        try:
            document = json.loads(said)
        except (ValueError, RecursionError):
            raise Unreadable("is not valid TOML or JSON") from None
    if not isinstance(document, dict):
        raise Unreadable("is not a table")
    schema = document.get("schema")
    if "schema" in document and schema != KINDS[kind][1]:
        raise Unreadable(f"does not say schema = \"{KINDS[kind][1]}\"")
    if _depth(document) > NEST_CAP:
        raise Unreadable(f"is nested more than {NEST_CAP} levels deep, which cannot be held whole")
    found = []
    return _plain(document, found), set(found)


def slug_of(name):
    """A slug from a file's name: lower case, letters, digits, dots and hyphens; at most 90 characters."""
    stem = name.rsplit(".", 1)[0] if "." in name else name
    slug = re.sub(r"[^a-z0-9.\-]+", "-", text.fold(stem)).strip(".-")[:90].strip(".-")
    return slug or "unnamed"


class Reading:
    """One input table read field by field into the content fields of a record, with the gap notes, defaults and cuts."""

    def __init__(self, kind, document, stem, snaps, changed=()):
        self.kind, self.doc, self.stem = kind, document, stem
        self.gaps, self.defaults, self.cuts = [], [], []
        self.refs = (False, None, None)
        f = {}
        if "nan" in changed:
            self.gaps.append(GAP_FIELD["nan"].format(f="a value"))
        if "float" in changed:
            self.gaps.append(GAP_FIELD["float"].format(f="a value"))
        if "surrogate" in changed:
            self.gaps.append("a lone surrogate, which no UTF-8 text can hold, was read as U+FFFD")
        self.ident = self.make_id()
        if kind == "rule":
            f["title"] = self.text("title") or ""
            if not f["title"]:
                self.gaps.append(GAP["no_title"])
            f["summary"] = self.text("summary") or ""
            if not f["summary"]:
                self.gaps.append(GAP["no_summary"])
            f["attack"] = self.texts("attack", ATTACK_CAP, "tags", 100)
            if not f["attack"]:
                self.gaps.append(GAP["no_attack"])
            f["severity"] = self.severity()
            f["logic"] = self.doc.get("logic")
            if "logic" not in self.doc:
                self.gaps.append(GAP["no_logic"])
            f["telemetry"] = self.telemetry()
            f["triage"] = self.triage()
            f["fixtures"] = self.texts("fixtures", FIXTURE_NAMES_CAP, "fixture names", 100)
            if not f["fixtures"]:
                self.gaps.append(GAP["no_fixtures"])
            f["replaces"] = self.ref("replaces", "rule")
            f["review_date"] = self.date("review_date")
            self.refs = snapshot.check(snapshot.refs_of(f), snaps)[:3]
            _, _, _, gaps, defaults = snapshot.check(snapshot.refs_of(f), snaps)
            self.gaps += gaps
            self.defaults += defaults
        elif kind == "fixture":
            f["rule_id"] = self.ref("rule_id", "rule") or ""
            if not f["rule_id"] and "rule_id" not in self.doc:
                self.gaps.append(GAP["no_rule_id"])
            f["expect"] = self.expect()
            f["reason"] = self.text("reason") or ""
            if not f["reason"]:
                self.gaps.append(GAP["no_reason"])
            f["event"] = self.doc.get("event")
            if "event" not in self.doc:
                self.gaps.append(GAP["no_event"])
            f["replaces"] = self.ref("replaces", "fixture")
        elif kind == "correlation":
            f["rules"] = self.texts("rules", CORR_RULES_CAP, "rules", 100)
            if not f["rules"]:
                self.gaps.append(GAP["no_rules"])
            f["entity_field"] = self.text("entity_field") or ""
            if not f["entity_field"]:
                self.gaps.append(GAP["no_entity"])
            f["window_seconds"] = self.number("window_seconds", 3600, GAP["no_window"], DEFAULT_ROWS["window"])
            f["scores"] = self.scores()
            if not f["scores"]:
                self.gaps.append(GAP["no_scores"])
            f["threshold"] = self.number("threshold", 50, GAP["no_threshold"], DEFAULT_ROWS["threshold"])
            f["replaces"] = self.ref("replaces", "correlation")
        else:
            f["technique"] = self.text("technique") or ""
            if not f["technique"]:
                self.gaps.append(GAP["no_technique"])
            f["why"] = self.text("why") or ""
            if not f["why"]:
                self.gaps.append(GAP["no_why"])
            f["source_ref"] = self.text("source_ref")
            f["replaces"] = self.ref("replaces", "request")
        self.unknown_keys()
        self.source = f
        # what a person gave, as read: the same content again is a duplicate (the id, the version and the date are not part of it)
        self.digest = sha256(f)

    # ---- fields -----------------------------------------------------------------------------------------------------

    def make_id(self):
        if self.kind == "request":
            return None
        pattern, prefix = KINDS[self.kind][2], KINDS[self.kind][3]
        given = self.doc.get("id")
        if isinstance(given, str) and pattern.fullmatch(given) and len(given) <= 100:
            return given
        made = f"{prefix}.{slug_of(self.stem)}"
        self.gaps.append("id not stated: made from the name of the file" if "id" not in self.doc
                         else f"id is not a {prefix}.<slug> id: made from the name of the file")
        return made if pattern.fullmatch(made) else f"{prefix}.unnamed"

    def text(self, field, cap=TEXT_CAP):
        """One line of a text field; None where it is absent, not a text, or empty after the reading."""
        if field not in self.doc:
            return None
        value = self.doc[field]
        if not isinstance(value, str):
            self.gaps.append(GAP_FIELD["not_text"].format(f=field))
            return None
        line, cut = text.one_line(value, cap)
        if text.hides(value):
            self.gaps.append(GAP_FIELD["invisible"].format(f=field))
        if cut:
            self.gaps.append(GAP_FIELD["cut_text"].format(f=field))
            self.cuts.append(f"{field} is longer than {TEXT_CAP} characters")
        return line or None

    def date(self, field):
        if field not in self.doc:
            return None
        if text.is_date(self.doc[field]):
            return self.doc[field]
        self.gaps.append(GAP_FIELD["not_date"].format(f=field))
        return None

    def ref(self, field, kind):
        if field not in self.doc:
            return None
        value = self.doc[field]
        if isinstance(value, str) and KINDS[kind][2].fullmatch(value) and len(value) <= 100:
            return value
        self.gaps.append(GAP_FIELD["not_id"].format(f=field))
        return None

    def number(self, field, default, gap, row):
        if field not in self.doc:
            self.gaps.append(gap)
            self.defaults.append(row)
            return default
        if type(self.doc[field]) is int:
            return self.doc[field]
        self.gaps.append(GAP_FIELD["not_int"].format(f=field))      # read as absent: the default, with its row (ruling K11)
        self.defaults.append(row)
        return default

    def severity(self):
        given = self.text("severity")
        word = text.fold(given) if given else None
        if word in SEVERITIES:
            return word
        if given:
            self.gaps.append(GAP["severity"])
        self.defaults.append(DEFAULT_ROWS["severity"])
        return DEFAULT_SEVERITY

    def expect(self):
        given = self.text("expect")
        word = text.fold(given) if given else None
        if word in EXPECTS:
            return word
        self.gaps.append(GAP["unknown_expect"] if given else GAP["no_expect"])
        self.defaults.append(DEFAULT_ROWS["expect"])
        return "must_fire"

    def _list(self, value, field):
        if value is None:
            return []
        if not isinstance(value, list):
            self.gaps.append(GAP_FIELD["not_list"].format(f=field))
            return []
        return value

    def texts(self, field, cap, what, limit=TEXT_CAP, source=None):
        """The text entries of a list field, each one line; the entries that are not texts are left out and said; at most
        `cap` of them, the rest counted."""
        rows = self._list(self.doc.get(field) if source is None else source, field)
        kept, dropped, hid, cut = [], 0, False, False
        for entry in rows:
            if not isinstance(entry, str):
                dropped += 1
                continue
            line, was_cut = text.one_line(entry, limit)
            hid, cut = hid or text.hides(entry), cut or was_cut
            if line:
                kept.append(line)
            else:
                dropped += 1
        if dropped:
            self.gaps.append(f"{field}: {dropped} {'entry was' if dropped == 1 else 'entries were'} not usable and left out")
        if hid:
            self.gaps.append(GAP_FIELD["invisible"].format(f=field))
        if cut:
            self.gaps.append(f"cut: an entry of {field} is longer than {limit} characters")
            self.cuts.append(f"an entry of {field} is longer than {limit} characters")
        if len(kept) > cap:
            self.gaps.append(f"cut: {len(kept) - cap} {what} not stored")
            self.cuts.append(f"{len(kept) - cap} {what} not stored")
            kept = kept[:cap]
        return kept

    def telemetry(self):
        value = self.doc.get("telemetry")
        out = {"source": "", "event_class": "", "fields": []}
        if "telemetry" not in self.doc:
            self.gaps.append(GAP["no_telemetry"])
            self.gaps += [GAP["no_source"], GAP["no_class"], GAP["no_fields"]]
            return out
        if not isinstance(value, dict):
            self.gaps.append(GAP_FIELD["not_table"].format(f="telemetry"))
            self.gaps += [GAP["no_source"], GAP["no_class"], GAP["no_fields"]]
            return out
        for key, gap in (("source", GAP["no_source"]), ("event_class", GAP["no_class"])):
            given = value.get(key)
            if isinstance(given, str):
                out[key] = text.one_line(given, 200)[0]
            elif key in value:
                self.gaps.append(GAP_FIELD["not_text"].format(f=f"telemetry.{key}"))
            if not out[key]:
                self.gaps.append(gap)
        out["fields"] = self.texts("telemetry.fields", TELEMETRY_FIELDS_CAP, "fields", 1000, source=value.get("fields"))
        if not out["fields"]:
            self.gaps.append(GAP["no_fields"])
        return out

    def triage(self):
        if "triage" not in self.doc or self.doc["triage"] is None:
            return None
        value = self.doc["triage"]
        if not isinstance(value, dict):
            self.gaps.append(GAP_FIELD["not_table"].format(f="triage"))
            return None
        out = {}
        for key in FIELD_TEXT:
            given = value.get(key)
            if given is not None and not isinstance(given, str):
                self.gaps.append(GAP_FIELD["not_text"].format(f=f"triage.{key}"))
            line, cut = text.one_line(given if isinstance(given, str) else "", TEXT_CAP)
            if cut:
                self.cuts.append(f"triage.{key} is longer than {TEXT_CAP} characters")
                self.gaps.append(GAP_FIELD["cut_text"].format(f=f"triage.{key}"))
            out[key] = line
        for key in FIELD_LIST:
            out[key] = self.texts(f"triage.{key}", 50, "references", 100, source=value.get(key))
        return out

    def scores(self):
        kept, dropped = [], 0
        for row in self._list(self.doc.get("scores"), "scores"):
            if isinstance(row, dict) and isinstance(row.get("rule_id"), str) and type(row.get("score")) is int:
                kept.append({"rule_id": text.one_line(row["rule_id"], 100)[0], "score": row["score"]})
            else:
                dropped += 1
        if dropped:
            self.gaps.append(f"scores: {dropped} {'entry was' if dropped == 1 else 'entries were'} not usable and left out")
        if len(kept) > CORR_SCORES_CAP:
            self.gaps.append(f"cut: {len(kept) - CORR_SCORES_CAP} scores not stored")
            self.cuts.append(f"{len(kept) - CORR_SCORES_CAP} scores not stored")
            kept = kept[:CORR_SCORES_CAP]
        return kept

    def unknown_keys(self):
        extra = sorted(key for key in self.doc if key not in INPUT_KEYS[self.kind] and key != "version")
        if extra:
            names = ", ".join(text.one_line(key, 40)[0] for key in extra[:UNKNOWN_SHOWN])
            if len(extra) > UNKNOWN_SHOWN:
                names += f" and {len(extra) - UNKNOWN_SHOWN} more"
            self.gaps.append(f"{len(extra)} unknown {'key' if len(extra) == 1 else 'keys'} ignored: {names}")
        if "version" in self.doc:
            self.gaps.append("version is given by detect add, not by the file: ignored")

    def kept_gaps(self):
        """(the gap notes a record holds, how many were dropped by the cap)."""
        found = list(dict.fromkeys(self.gaps))
        return found[:GAP_NOTES_CAP], max(0, len(found) - GAP_NOTES_CAP)


def build(reading, ident, version, date):
    """The record: the fields as read, the notes, the hashes. The content hash is over every key but itself (family ruling 1)."""
    gaps, _ = reading.kept_gaps()
    record = {"schema": KINDS[reading.kind][1], "id": ident}
    if version is not None:
        record["version"] = version
    record.update(reading.source)
    if reading.kind == "rule":
        record["references_checked"], record["catalogue"], record["item_sha256"] = reading.refs
    record.update({"defaults": list(dict.fromkeys(reading.defaults)), "gap_notes": gaps, "created": date})
    record["content_hash"] = sha256(record)
    return record


def _name(path):
    base = os.path.basename(os.fspath(path).rstrip("/")) or "?"
    return text.shown_class(base, 100)


def _more(notes):
    if len(notes) <= NOTE_CAP:
        return notes
    return notes[:NOTE_CAP] + [f"and {len(notes) - NOTE_CAP} more notes"]


def _name_key(path):
    return os.path.basename(os.fspath(path).rstrip("/"))


def _refuse(code, message, library, problems=()):
    document = contract.failure("add", code, message, problems=list(problems)[:20], private=library.private)
    return document, contract.exit_of(document)


def run(library, root, kind, files, date, snaps):
    """(the answer, the exit code). root is the data folder to write to, or None: then nothing is written and the keys are those
    it would take."""
    command = "add"
    if kind not in INPUT_KEYS:
        return _refuse("bad-input", f"kind must be one of: {', '.join(INPUT_KEYS)}", library)
    if not text.is_date(date):
        return _refuse("bad-input", "date must be a real calendar date written YYYY-MM-DD", library)
    store, versioned = library.store, kind in VERSIONED
    if root is not None and store.duplicates[kind]:
        return _refuse("rejected", f"two files hold one {kind} ID: nothing is stored until a person removes one of them", library)
    ordered = sorted(files, key=lambda path: (_name_key(path), os.fspath(path)))
    left = max(0, len(ordered) - INTAKE_FILES_CAP)
    ordered = ordered[:INTAKE_FILES_CAP]
    seen = {}      # a versioned kind: id -> the digest of its highest version; a request: digest -> its ID
    top = dict(store.highest[kind]) if versioned else {}
    if versioned:
        for ident, version in top.items():
            record = store.get(kind, f"{ident}@{version}")
            if record is not None:
                seen[ident] = sha256(_content_of(kind, record))
    else:
        for record in store.ordered(kind):
            seen.setdefault(sha256(_content_of(kind, record)), record.id)
    number = store.numbers[kind]
    rows, notes, stored, cut_count, plan = [], [], [], 0, []
    for position, path in enumerate(ordered, 1):
        name, _, withheld = _name(path)
        if withheld:
            notes.append(f"withheld: the name of file {position} ({withheld})")
        row = {"n": position, "file": name, "result": None, "id": None, "of": None, "reason": None, "gaps": []}
        rows.append(row)
        try:
            document, changed = parse(read_file(path), kind)
            reading = Reading(kind, document, _name_key(path), snaps, changed)
            if len(dumps(build(reading, reading.ident or "x", 1, date)).encode("utf-8")) > FILE_BYTES - 1000:
                # the stored form spells every non-ASCII character as an escape and adds the notes: it can be larger than the file
                raise Unreadable("the record as it would be stored is larger than 1 MiB")
        except Unreadable as bad:
            row.update(result="unreadable", reason=str(bad))
            notes.append(f"file {position} ({name}): {bad}")
            continue
        gaps, dropped = reading.kept_gaps()
        row["gaps"] = [text.shown(g)[0] for g in gaps]
        if reading.cuts or dropped:
            cut_count += len(set(reading.cuts)) + bool(dropped)
            what = list(dict.fromkeys(reading.cuts)) + ([f"{dropped} gap notes not stored"] if dropped else [])
            notes.append(f"cut: file {position} ({name}): {', '.join(what)}")
        if versioned:
            ident = reading.ident
            if seen.get(ident) == reading.digest:
                row.update(result="duplicate", of=f"{ident}@{top[ident]}")
                notes.append(f"file {position} ({name}): duplicate: the content is that of {ident}@{top[ident]}, not stored")
                continue
            top[ident] = top.get(ident, 0) + 1
            version, key = top[ident], f"{ident}@{top[ident]}"
            seen[ident] = reading.digest
        else:
            if reading.digest in seen:
                row.update(result="duplicate", of=seen[reading.digest])
                notes.append(f"file {position} ({name}): duplicate: the content is that of {seen[reading.digest]}, not stored")
                continue
            number += 1
            ident, version, key = f"{KINDS[kind][3]}-{number:04d}", None, f"{KINDS[kind][3]}-{number:04d}"
            seen[reading.digest] = ident
        plan.append((row, reading, ident, version))
        stored.append(key)
        row.update(result="stored" if root is not None else "would-store", id=key)
    if root is not None and plan:
        planned = []
        for row, reading, ident, version in plan:
            record = build(reading, ident, version, date)
            planned.append((KINDS[kind][0], f"{row['id']}.json", dumps(record)))
        try:
            write.guard(root, planned)
        except write.Refused as refused:
            return _refuse("rejected", "the checker refuses what would be stored, so nothing was stored", library, refused.problems)
        folder, kept, bumped = None, [], {}
        for index, (row, reading, ident, version) in enumerate(plan):
            while True:
                try:
                    if folder is None:
                        folder = write.folder(root, KINDS[kind][0])
                    record = build(reading, ident, version, date)
                    name = record["id"] if version is None else f"{ident}@{version}"
                    write.once(folder, f"{name}.json", dumps(record))
                    break
                except FileExistsError:
                    # the number was taken since the folder was read: the next one is highest plus one
                    if version is None:
                        number = int(ident.rsplit("-", 1)[1]) + 1
                        ident = f"{KINDS[kind][3]}-{number:04d}"
                    else:
                        version += 1
                    row["id"] = ident if version is None else f"{ident}@{version}"
                    stored[index] = row["id"]
                except (OSError, write.FolderError):
                    return _refuse("rejected", f"{row['id']} could not be written, so nothing more was stored; records "
                                   f"stored before it are kept: {', '.join(kept) or 'none'}", library)
            kept.append(row["id"])
    readable = len([row for row in rows if row["result"] != "unreadable"])
    unreadable = len(rows) - readable
    if rows and not readable:
        problems = _more([f"file {row['n']} ({row['file']}): {row['reason']}" for row in rows])
        document = contract.failure(command, "bad-input", f"no file could be read as a {KINDS[kind][1]} record",
                                    problems=problems, private=library.private,
                                    notes=[n for n in notes if n.startswith("withheld:")])
        return document, contract.exit_of(document)
    if left:
        notes.append(f"cut: {left} files not processed")
    if root is None:
        notes.append("nothing was stored: no --data folder was given; the keys shown are those it would take")
    if not rows:
        notes.append("no file was given: nothing stored")
    duplicates = len([row for row in rows if row["result"] == "duplicate"])
    data = {"written": root is not None, "kind": kind, "stored": len(stored), "duplicates": duplicates,
            "unreadable": unreadable, "total": len(rows), "files": rows[:ROWS_CAP], "more": left + cut_count}
    data["text"] = _text_form(data)
    cut = bool(left) or cut_count > 0 or (snaps.cut and kind == "rule")
    if kind == "rule":
        notes = snaps.notes + notes           # a snapshot that could not be used is named, and the answer is incomplete
    document = contract.answer(command, data, notes=_more(notes), cut=cut, private=library.private)
    return document, contract.exit_of(document, bool(unreadable) or cut or (snaps.problem and kind == "rule"))


def _content_of(kind, record):
    """The content fields of a stored record, as a Reading holds them: what the same file read again would give."""
    f = record.fields
    from .model import INPUT_KEYS as keys
    return {key: f[key] for key in keys[kind] if key in f and key not in ("schema", "id")}


def _text_form(data):
    lines = []
    for row in data["files"]:
        lines.append(f"{row['n']}  {row['file']}  {row['result']}" + (f"  {row['id']}" if row["id"] else "")
                     + (f"  of {row['of']}" if row["of"] else "") + (f"  {row['reason']}" if row["reason"] else ""))
        lines += [f"    gap: {text.one_line(g)[0]}" for g in row["gaps"]]
    verb = "stored" if data["written"] else "would store"
    lines.append(f"{verb}: {data['stored']}; duplicates: {data['duplicates']}; unreadable: {data['unreadable']}")
    return "\n".join(lines)
