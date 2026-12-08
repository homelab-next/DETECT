"""The private overlay: the `detect/` folder of the private folder, read as HOSTILE data.

The private folder is `--context DIR`, else the folder FAMILY_PRIVATE_DIR names. Only its `detect/` subfolder is read, and only:

    detect/sources.toml             `sources = ["...", ...]`: the telemetry sources that are collected here
    detect/catalogues/<token>.json  one library's `catalogue --json` snapshot (the command line's snapshot for a library wins)
    detect/rules/, detect/fixtures/, detect/correlations/   private records, stored as in a data folder, merged as private

The overlay can only add caution. The sources list moves a rule whose source is not in it to awaiting-source (and when
`--sources` is given too, a rule must be in both). A private record is read as one more record and is marked private: a private
fixture can make a public rule fail and never supplies a fixture kind the public rule lacks; nothing in the overlay sets a
state, a trust word or a gate; a decision on a private record is written in the private folder, never here. An answer that read
the overlay is `private: true`. A link is never followed, a file larger than its limit is not read, and what is wrong is a note
that names the file inside `detect/` and never a path of the machine.
"""

import os
import re
import tomllib

from . import snapshot, store, text
from .files import Unreadable, read_file
from .model import NOTE_CAP, SOURCES_CAP

TOKEN = re.compile(r"[a-z][a-z0-9]{1,15}")
FILES_CAP = 100
SOURCES_BYTES = 64 * 1024
PRIVATE_KINDS = ("rule", "fixture", "correlation")


class Overlay:
    def __init__(self):
        self.used = False          # a private folder was named and read: the answer is private
        self.notes, self.problem = [], False
        self.snapshots = []        # (token, Snapshot, the file's name) in the order of the names
        self.paths = []            # (the library's label, the file) of the same
        self.sources = None        # None: no file; else the list of sources
        self.base = None           # the detect/ folder when there is one

    def note(self, said):
        if len(self.notes) < NOTE_CAP:
            self.notes.append(said)
        self.problem = True

    def add_snapshots(self, snaps):
        """Give a Snapshots the overlay's snapshots for the libraries the command line named none for (it wins)."""
        for token, one, name in self.snapshots:
            label = text.fold(one.library)
            if label in snaps.labels:
                continue
            snaps.labels.add(label)
            snaps.by_library[label] = one
            snaps.supplied = True
            if one.cut:
                snaps.notes.append(f"cut: context catalogues/{name}: {one.cut} item IDs were not read")
                snaps.problem = snaps.cut = True
            if one.skipped:
                snaps.notes.append(f"context catalogues/{name}: {one.skipped} items not usable and left out")
                snaps.problem = True

    def merge_into(self, target):
        """Read the private records into a Store, marked private. A key a public record holds too leaves both out, said."""
        if self.base is not None:
            store.read_into(target, self.base, private=True, kinds=PRIVATE_KINDS)


def resolve(argument, environ):
    """The private folder to read: the argument, else FAMILY_PRIVATE_DIR, else None."""
    chosen = argument if argument is not None else environ.get("FAMILY_PRIVATE_DIR")
    return chosen if isinstance(chosen, str) and chosen else None


def _name(value):
    return text.shown(value, 100)[0]


def _folder(path):
    return os.path.isdir(path) and not os.path.islink(path)


def load(folder):
    """The Overlay of a private folder (None: none was named). Nothing is refused; what cannot be read is a note."""
    overlay = Overlay()
    if folder is None:
        return overlay
    overlay.used = True
    if not os.path.isdir(folder):
        overlay.note("context: the private folder cannot be read, so nothing from it is used")
        return overlay
    base = os.path.join(folder, "detect")
    if not _folder(base):
        overlay.note("context: the private folder has no detect/ folder, so nothing from it is used")
        return overlay
    overlay.base = base
    _catalogues(overlay, os.path.join(base, "catalogues"))
    _sources(overlay, os.path.join(base, "sources.toml"))
    return overlay


def _catalogues(overlay, path):
    if not os.path.lexists(path):
        return
    if not _folder(path):
        overlay.note("context: detect/catalogues is not a folder, so no snapshot is read")
        return
    try:
        names = sorted(os.listdir(path))
    except OSError:
        overlay.note("context: detect/catalogues cannot be read")
        return
    if len(names) > FILES_CAP:
        overlay.note(f"cut: context: {len(names) - FILES_CAP} files of detect/catalogues were not read")
    seen = {}
    for name in names[:FILES_CAP]:
        token = name[:-5] if name.endswith(".json") else None
        shown = _name(name)
        if token is None or not TOKEN.fullmatch(token):
            overlay.note(f"context: detect/catalogues/{shown} is not <token>.json, so it is left out")
            continue
        try:
            one = snapshot.read(os.path.join(path, name))
        except Unreadable as bad:
            overlay.note(f"context: detect/catalogues/{shown} {bad}")
            continue
        if text.fold(one.library) != token:
            overlay.note(f"context: detect/catalogues/{shown} is a snapshot of another library than its name says, so it is "
                         "not used")
            continue
        seen[token] = (one, name)
    overlay.snapshots = [(token, one, _name(name)) for token, (one, name) in sorted(seen.items())]
    overlay.paths = [(text.fold(one.library), os.path.join(path, name)) for token, (one, name) in sorted(seen.items())]


def _sources(overlay, path):
    if not os.path.lexists(path):
        return
    try:
        document = tomllib.loads(read_file(path, SOURCES_BYTES).decode("utf-8"))
    except (Unreadable, UnicodeDecodeError, tomllib.TOMLDecodeError, RecursionError):
        overlay.sources = []
        overlay.note("context: detect/sources.toml cannot be read as TOML: no source counts as collected until it is fixed or removed")
        return
    items = document.get("sources")
    if not isinstance(items, list) or not all(isinstance(i, str) for i in items):
        overlay.sources = []
        overlay.note('context: detect/sources.toml holds no sources = ["..."] list of texts: no source counts as collected '
                     "until it is fixed or removed")
        return
    found = list(dict.fromkeys(text.one_line(i, 200)[0] for i in items if text.one_line(i, 200)[0]))
    if len(found) > SOURCES_CAP:
        overlay.note(f"cut: context: {len(found) - SOURCES_CAP} sources of detect/sources.toml were not read")
        found = found[:SOURCES_CAP]
    overlay.sources = found
