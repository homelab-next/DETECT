"""The store: the five kinds of record read from a data folder.

Nothing computed is stored and nothing in a file is trusted: a record is read field by field from a closed list, each field
with its type; a field that is missing or of the wrong type is read as its default and counted; a key that is not in the list
(a `state`, say) is reported and ignored. A file that cannot be read as a record of its kind, and every file of a record that
two files hold, is left out and counted. A folder is read, never changed; no note holds a path, only a name inside the data
folder. A record's hash (`sha256`) is over every key its schema defines, `content_hash` included (family ruling 1), so a key
added by hand changes no hash and no state. A rule, a fixture or a correlation is written as `<id>@<version>`: a change is a
new version, the highest is live.

`logic` and `event` are JSON of any shape and are kept as they are: the logic validator and the event limits judge them.
"""

import json
import os
import re

from . import text
from .canon import sha256
from .model import DEFAULT_SEVERITY, FILE_BYTES, FILES_CAP, KIND_ORDER, KINDS, NOTE_UNKNOWN, VERSIONED

HEX = re.compile(r"[0-9a-f]{64}")
DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
UNKNOWN_SHOWN = NOTE_UNKNOWN
TELEMETRY_KEYS = ("source", "event_class", "fields")
TRIAGE_TEXTS = ("meaning", "benign_lookalikes", "first_checks", "open_incident_when")
TRIAGE_LISTS = ("hunt_refs", "clear_refs")
EMPTY_TELEMETRY = {"source": "", "event_class": "", "fields": []}

COMMON = [("defaults", "list", []), ("gap_notes", "list", []), ("created", "date", ""), ("content_hash", "hex", "")]
# kind -> [(field, how it is read, default)]; every field is held by a record DETECT wrote
SPECS = {
    "rule": [
        ("version", "version", None), ("title", "text", ""), ("summary", "text", ""), ("attack", "list", []),
        ("severity", ("word", None), DEFAULT_SEVERITY), ("logic", "json", None), ("telemetry", "telemetry", EMPTY_TELEMETRY),
        ("triage", "triage", None), ("fixtures", "list", []), ("replaces", ("id?", "rule"), None),
        ("review_date", "date?", None), ("references_checked", "bool", False), ("catalogue", "catalogue", None),
        ("item_sha256", "hex?", None)] + COMMON,
    "fixture": [
        ("version", "version", None), ("rule_id", "text", ""), ("expect", ("word", None), "must_fire"), ("reason", "text", ""),
        ("event", "json", None), ("replaces", ("id?", "fixture"), None)] + COMMON,
    "correlation": [
        ("version", "version", None), ("rules", "list", []), ("entity_field", "text", ""), ("window_seconds", "int?", None),
        ("scores", "scores", []), ("threshold", "int?", None), ("replaces", ("id?", "correlation"), None)] + COMMON,
    "request": [
        ("technique", "text", ""), ("why", "text", ""), ("source_ref", "text?", None), ("replaces", ("id?", "request"), None)]
    + COMMON,
    "decision": [
        ("target", "text", ""), ("target_sha256", "hex", ""), ("decision", ("word", None), ""), ("by", "text", ""),
        ("date", "date", ""), ("reason", "text?", None)],
}
RESERVED = ("schema", "id")
OPTIONAL = {("rule", "references_checked"), ("rule", "catalogue"), ("rule", "item_sha256"), ("rule", "review_date"),
            ("rule", "triage"), ("rule", "replaces"), ("fixture", "replaces"), ("correlation", "replaces"),
            ("request", "replaces"), ("request", "source_ref"), ("decision", "reason")}


class DataFolderError(Exception):
    """The data folder itself cannot be read."""


class _Bad(Exception):
    """A file that cannot be read as a record; the message is the reason that is said."""


def _no_constant(name):
    raise _Bad("not JSON")


def _pairs(pairs):
    found = dict(pairs)
    if len(found) != len(pairs):
        raise _Bad("a key appears twice")
    return found


def _texts(value):
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def _words(kind, field):
    from .model import DECISION_WORDS, EXPECTS, SEVERITIES
    return {("rule", "severity"): SEVERITIES, ("fixture", "expect"): EXPECTS, ("decision", "decision"): DECISION_WORDS}[
        (kind, field)]


def _read(kind, field, how, value):
    """(the value as read, whether it was a good one)."""
    if isinstance(how, tuple):
        what, arg = how
        if what == "word":
            return (value, True) if isinstance(value, str) and value in _words(kind, field) else (None, False)
        pattern = KINDS[arg][2]
        return (value, True) if value is None or (isinstance(value, str) and pattern.fullmatch(value)) else (None, False)
    if how == "json":
        return value, True
    if how == "text":
        return (value, True) if isinstance(value, str) else (None, False)
    if how == "text?":
        return (value, True) if value is None or isinstance(value, str) else (None, False)
    if how == "hex":
        return (value, True) if isinstance(value, str) and HEX.fullmatch(value) else (None, False)
    if how == "hex?":
        return (value, True) if value is None or (isinstance(value, str) and HEX.fullmatch(value)) else (None, False)
    if how == "date":
        return (value, True) if text.is_date(value) else (None, False)
    if how == "date?":
        return (value, True) if value is None or text.is_date(value) else (None, False)
    if how == "bool":
        return (value, True) if isinstance(value, bool) else (None, False)
    if how == "version":
        return (value, True) if type(value) is int and value >= 1 else (None, False)
    if how == "int?":
        return (value, True) if value is None or type(value) is int else (None, False)
    if how == "list":
        return (list(value), True) if _texts(value) else (None, False)
    if how == "scores":
        ok = isinstance(value, list) and all(isinstance(r, dict) and isinstance(r.get("rule_id"), str)
                                             and type(r.get("score")) is int for r in value)
        return ([{"rule_id": r["rule_id"], "score": r["score"]} for r in value], True) if ok else (None, False)
    if how == "telemetry":
        ok = (isinstance(value, dict) and isinstance(value.get("source"), str) and isinstance(value.get("event_class"), str)
              and _texts(value.get("fields")))
        return ({"source": value["source"], "event_class": value["event_class"], "fields": list(value["fields"])},
                True) if ok else (None, False)
    if how == "triage":
        if value is None:
            return None, True
        ok = isinstance(value, dict) and all(isinstance(value.get(k), str) for k in TRIAGE_TEXTS) and all(
            _texts(value.get(k)) for k in TRIAGE_LISTS)
        return ({k: value[k] for k in (*TRIAGE_TEXTS, *TRIAGE_LISTS)}, True) if ok else (None, False)
    if how == "catalogue":
        if value is None:
            return None, True
        ok = (isinstance(value, dict) and isinstance(value.get("library"), str) and isinstance(value.get("version"), str)
              and isinstance(value.get("content_sha256"), str) and HEX.fullmatch(value["content_sha256"]))
        return ({"library": value["library"], "version": value["version"], "content_sha256": value["content_sha256"]},
                True) if ok else (None, False)
    raise ValueError(how)


class Record:
    """One stored record: the fields it is read as (never `state`, never anything unknown) and its hash."""

    def __init__(self, kind, id, version, fields, sha256, file, private=False):
        self.kind, self.id, self.version, self.fields, self.sha256, self.file = kind, id, version, fields, sha256, file
        self.private = private

    @property
    def key(self):
        """The name a record is known by: `det.slug@3` for a versioned kind, its ID otherwise."""
        return self.id if self.version is None else f"{self.id}@{self.version}"

    @property
    def number(self):
        return int(self.id.rsplit("-", 1)[1]) if self.version is None else self.version

    @property
    def sort(self):
        return (self.id, self.version or 0)


class Store:
    def __init__(self, root=None):
        self.root = root
        self.records = {kind: {} for kind in KIND_ORDER}     # kind -> key -> Record
        self.notes = []
        self.left_out = 0       # files left out: unreadable, or of a record that two files hold, or cut
        self.duplicates = {kind: set() for kind in KIND_ORDER}
        self.numbers = {kind: 0 for kind in KIND_ORDER}      # the highest number of a request or a decision
        self.highest = {kind: {} for kind in VERSIONED}      # kind -> id -> the highest version in a file name or a record

    def ordered(self, kind):
        return sorted(self.records[kind].values(), key=lambda record: record.sort)

    def get(self, kind, key):
        return self.records[kind].get(key)

    def find(self, ref):
        """The record a reference names, whatever its kind, or None: `det.x@2` exactly, `det.x` as its highest version."""
        if not isinstance(ref, str):
            return None
        for kind in KIND_ORDER:
            if ref in self.records[kind]:
                return self.records[kind][ref]
        for kind in VERSIONED:
            top = self.highest_of(kind, ref)
            if top is not None:
                return top
        return None

    def highest_of(self, kind, ident):
        found = [r for r in self.records[kind].values() if r.id == ident]
        return max(found, key=lambda r: r.version) if found else None

    def keys(self):
        return [record.key for kind in KIND_ORDER for record in self.ordered(kind)]

    def next_id(self, kind):
        return f"{KINDS[kind][3]}-{self.numbers[kind] + 1:04d}"

    def next_version(self, kind, ident):
        return self.highest[kind].get(ident, 0) + 1

    def _left_out(self, name, why, count=1):
        self.notes.append(f"left out: {name}: {why}")
        self.left_out += count


def _name(name):
    return text.shown(name, 100)[0]


def _load(path):
    """The parsed document of a file, or _Bad."""
    try:
        if os.path.getsize(path) > FILE_BYTES:
            raise _Bad("too large")
        with open(path, "rb") as handle:
            raw = handle.read(FILE_BYTES + 1)
    except OSError:
        raise _Bad("not readable") from None
    if len(raw) > FILE_BYTES:
        raise _Bad("too large")
    try:
        said = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise _Bad("not UTF-8") from None
    try:
        document = json.loads(said, object_pairs_hook=_pairs, parse_constant=_no_constant)
    except _Bad:
        raise
    except (ValueError, RecursionError):
        raise _Bad("not JSON") from None
    if not isinstance(document, dict):
        raise _Bad("not an object")
    return document


def known_keys(kind):
    return [field for field, _, _ in SPECS[kind]] + list(RESERVED)


def _record(kind, document):
    """(the ID, the version or None, the hash of the keys the schema defines) of a document, or _Bad."""
    _, schema, pattern, _, versioned = KINDS[kind]
    if document.get("schema") != schema:
        raise _Bad(f"its schema is not {schema}")
    ident = document.get("id")
    if not isinstance(ident, str) or not pattern.fullmatch(ident) or len(ident) > 100:
        raise _Bad(f"its id is not a {kind} id")
    version = None
    if versioned:
        version = document.get("version")
        if type(version) is not int or version < 1:
            raise _Bad("its version is not a whole number from 1")
    try:
        digest = sha256({key: document[key] for key in known_keys(kind) if key in document})
    except (ValueError, RecursionError):
        raise _Bad("it cannot be hashed") from None
    return ident, version, digest


def _fields(store, kind, ident, document):
    fields = {}
    label = ident      # the key: `det.x@2` for a versioned kind
    for field, how, default in SPECS[kind]:
        if field == "version" and kind in VERSIONED:
            fields[field] = document["version"]
            continue
        if field not in document:
            if (kind, field) not in OPTIONAL:
                store.notes.append(f"missing field: {field} of {label}, read as its default")
            fields[field] = _copy(default)
            continue
        value, good = _read(kind, field, how, document[field])
        if good:
            fields[field] = value
        else:
            store.notes.append(f"bad value: {field} of {label}, read as its default")
            fields[field] = _copy(default)
    if kind == "rule" and fields["references_checked"] and (fields["catalogue"] is None or fields["item_sha256"] is None):
        store.notes.append(f"bad value: references_checked of {label}, read as its default")
        fields["references_checked"] = False
    if kind != "decision" and "content_hash" in document:
        body = {key: document[key] for key in known_keys(kind) if key in document and key != "content_hash"}
        try:
            same = sha256(body) == document["content_hash"]
        except (ValueError, RecursionError):
            same = False
        if not same:
            store.notes.append(f"content_hash of {label} is not the hash of its content")
    extra = sorted(key for key in document if key not in known_keys(kind))
    if extra:
        names = ", ".join(_name(key)[:40] for key in extra[:UNKNOWN_SHOWN])
        if len(extra) > UNKNOWN_SHOWN:
            names += f" and {len(extra) - UNKNOWN_SHOWN} more"
        store.notes.append(f"{len(extra)} unknown {'key' if len(extra) == 1 else 'keys'} in {label} ignored: {names}")
    return fields


def _copy(value):
    return json.loads(json.dumps(value))


def read_into(store, root, private=False, kinds=KIND_ORDER):
    """Read the folders of root into store (a folder of the overlay is read the same way and marked private)."""
    for kind in kinds:
        folder, _, _, prefix, versioned = KINDS[kind]
        path = os.path.join(root, folder)
        if not os.path.lexists(path):
            continue
        if not os.path.isdir(path) or os.path.islink(path):
            store._left_out(folder, "not a folder")
            continue
        try:
            entries = sorted(os.scandir(path), key=lambda entry: entry.name)
        except OSError:
            store._left_out(folder, "not readable")
            continue
        found = {}
        for number, entry in enumerate(entries):
            if number >= FILES_CAP:
                store.notes.append(f"cut: {len(entries) - FILES_CAP} files not read in {folder}")
                store.left_out += len(entries) - FILES_CAP
                break
            label = f"{folder}/{_name(entry.name)}"
            if not versioned:
                stem = re.fullmatch(prefix + r"-([0-9]+)\..*", entry.name)
                if stem:
                    store.numbers[kind] = max(store.numbers[kind], int(stem.group(1)))
            if not entry.is_file(follow_symlinks=False):
                store._left_out(label, "not a regular file")
                continue
            if not entry.name.endswith(".json"):
                store._left_out(label, "not a .json file")
                continue
            try:
                document = _load(entry.path)
                ident, version, digest = _record(kind, document)
            except _Bad as bad:
                store._left_out(label, str(bad))
                continue
            if versioned:
                store.highest[kind][ident] = max(store.highest[kind].get(ident, 0), version)
            else:
                store.numbers[kind] = max(store.numbers[kind], int(ident.rsplit("-", 1)[1]))
            key = ident if version is None else f"{ident}@{version}"
            found.setdefault(key, []).append((entry.name, document, digest, ident, version))
        for key in sorted(found, key=lambda k: (k.split("@")[0], int(k.split("@")[1]) if "@" in k else 0)):
            files = found[key]
            if len(files) > 1 or key in store.records[kind]:
                count = "two" if len(files) == 2 else str(len(files))
                store.notes.append(f"duplicate id: {key} appears in {count} files")
                store.left_out += len(files)
                store.duplicates[kind].add(key)
                store.records[kind].pop(key, None)
                continue
            name, document, digest, ident, version = files[0]
            if name != f"{key}.json":
                store.notes.append(f"file name differs from its id: {key} in {folder}/{_name(name)}")
            store.records[kind][key] = Record(kind, ident, version, _fields(store, kind, key, document), digest,
                                              f"{folder}/{name}", private)


def read(root):
    """The Store of a data folder. DataFolderError where the folder itself cannot be read."""
    if not os.path.isdir(root):
        raise DataFolderError("the data folder cannot be read")
    store = Store(root)
    read_into(store, root)
    return store
