"""Reading a file a person or the host named: a regular file, not a link, no larger than a limit."""

import os
import stat

from .model import FILE_BYTES


class Unreadable(Exception):
    """A file that is left out; the message is the reason that is said."""


def read_file(path, limit=FILE_BYTES):
    """The bytes of a file that is a regular file, not a link, not larger than `limit`; else Unreadable."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        raise Unreadable("is not there") from None
    except (OSError, ValueError):
        raise Unreadable("cannot be read") from None
    if stat.S_ISLNK(info.st_mode):
        raise Unreadable("is a symbolic link, which is not followed")
    if not stat.S_ISREG(info.st_mode):
        raise Unreadable("is not a regular file")
    if info.st_size > limit:
        raise Unreadable(f"is larger than {limit} bytes")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        raise Unreadable("cannot be read") from None
    try:
        # the file may have been swapped for another kind of thing since it was looked at
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise Unreadable("is not a regular file")
        with os.fdopen(fd, "rb", closefd=False) as handle:
            raw = handle.read(limit + 1)
    except OSError:
        raise Unreadable("cannot be read") from None
    finally:
        os.close(fd)
    if len(raw) > limit:
        raise Unreadable(f"is larger than {limit} bytes")
    return raw


def read_prefix(path, limit):
    """(the first `limit` bytes of a regular file that is not a link, whether there was more); else Unreadable. For a body
    file, which is cut at the cap and not refused."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        raise Unreadable("is not there") from None
    except (OSError, ValueError):
        raise Unreadable("cannot be read") from None
    if stat.S_ISLNK(info.st_mode):
        raise Unreadable("is a symbolic link, which is not followed")
    if not stat.S_ISREG(info.st_mode):
        raise Unreadable("is not a regular file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        raise Unreadable("cannot be read") from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise Unreadable("is not a regular file")
        with os.fdopen(fd, "rb", closefd=False) as handle:
            raw = handle.read(limit + 1)
    except OSError:
        raise Unreadable("cannot be read") from None
    finally:
        os.close(fd)
    return raw[:limit], len(raw) > limit
