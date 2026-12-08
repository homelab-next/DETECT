"""Writing a record: once, whole, and nowhere else than under the data folder (design 1.10, G36).

A record is written to a temporary file in the same folder and then put in place under its name with a hard link, which fails
when the name is taken, so a record is never overwritten and a reader never sees half of one. A failure leaves the temporary
file removed. Nothing here reads a clock or the environment.
"""

import os
import tempfile

from . import checkhook, text
from .model import FILE_BYTES, FILES_CAP, KINDS


class FolderError(Exception):
    """The folder a record goes in cannot be used."""


class Refused(Exception):
    """The checker refuses what is about to be written; the problems are in `problems`."""

    def __init__(self, problems):
        super().__init__("the checker refuses the record")
        self.problems = problems


def view_of(root, planned):
    """The data folder as it would be with `planned` (a list of (folder name, file name, text)) in it: {place: text} for the
    regular files of the five folders."""
    found = {}
    for kind in KINDS.values():
        path = os.path.join(root, kind[0])
        if os.path.islink(path) or not os.path.isdir(path):
            continue
        try:
            names = sorted(os.listdir(path))[:FILES_CAP]
        except OSError:
            continue
        for name in names:
            full = os.path.join(path, name)
            try:
                if os.path.islink(full) or not os.path.isfile(full) or os.path.getsize(full) > FILE_BYTES:
                    continue
                with open(full, "rb") as handle:
                    found[f"{kind[0]}/{name}"] = handle.read().decode("utf-8", "replace")
            except OSError:
                continue
    for sub, name, body in planned:
        found[f"{sub}/{name}"] = body
    return found


def guard(root, planned):
    """Ask the checker about the folder as it would be after the write, once. Any problem it names refuses the write with
    Refused (nothing is written)."""
    problems = checkhook.check_before_write(view_of(root, planned), view_of(root, []))
    if problems:
        raise Refused([text.one_line(checkhook.present(str(p)), 500)[0] for p in problems])


def folder(root, name):
    """The path of root/name made ready for a record: made if it is not there; a link or a file in its place is refused."""
    path = os.path.join(root, name)
    if os.path.islink(path) or (os.path.lexists(path) and not os.path.isdir(path)):
        raise FolderError(f"{name} is not a folder of the data folder")
    try:
        os.makedirs(path, exist_ok=True)
    except OSError:
        raise FolderError(f"{name} cannot be made in the data folder") from None
    return path


def once(path, name, body):
    """Write body as path/name. FileExistsError when the name is taken (nothing is changed); OSError when it cannot be
    written (nothing is left behind)."""
    fd, partial = tempfile.mkstemp(dir=path, prefix=".part-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(body.encode("utf-8"))
            handle.flush()
            os.fsync(handle.fileno())
        final = os.path.join(path, name)
        try:
            os.link(partial, final)
        except FileExistsError:
            raise
        except OSError:
            # no hard links here: put it in place by a rename, after looking that the name is free
            if os.path.lexists(final):
                raise FileExistsError(name) from None
            os.rename(partial, final)
    finally:
        try:
            os.unlink(partial)
        except FileNotFoundError:
            pass
