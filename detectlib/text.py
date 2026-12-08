"""Text from anywhere is held to one printable line, with a limit, before anything else is done with it (design 9.1, 9.2).

Every text that comes from a record goes through `shown`, which ends in the danger screen (design 9.3, `detectlib.danger`): a
text that plainly is a trap is shown as `[withheld: <class>]`. The screen is for untrusted text only; the vocabulary the
library ships is pinned there and never withheld.
"""

import datetime
import hashlib
import re
import unicodedata

from . import danger
from .model import TEXT_CAP

TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,99}")
_FORM = re.compile(r"x-[0-9a-f]{16}")


def record_id(prefix):
    """The pattern of the IDs of a kind: `DOC-` and four digits or more (design 12, G01 to G05)."""
    return re.compile(prefix + r"-[0-9]{4,}")


def is_date(value):
    """A real calendar date written YYYY-MM-DD (design 12, G23)."""
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
        return False
    try:
        datetime.date.fromisoformat(value)
    except ValueError:
        return False
    return True


def _fold(value):
    return " ".join(value.split())


def one_line(value, cap=TEXT_CAP):
    """(one printable line, whether it was cut). A value that is not a text gives ("", False).

    The order: NFKC; the format characters (category Cf) out first, so a zero-width character hides nothing; white space
    (tab and line feed too) folded to one space; the other control characters and lone surrogates out; white space folded
    again, so no removal leaves two spaces; stripped; then cut at cap exactly there (a space the cut leaves at the end is
    kept). The cap is of characters of the folded line.
    """
    if not isinstance(value, str):
        return "", False
    value = unicodedata.normalize("NFKC", value)
    value = _fold("".join(c for c in value if unicodedata.category(c) != "Cf"))
    line = _fold("".join(c for c in value if unicodedata.category(c) not in ("Cc", "Cs")))
    return (line, False) if len(line) <= cap else (line[:cap], True)


def fold(value):
    """One line of lower case with nothing hidden in it, for matching and for keys: spacing and case hide nothing."""
    return one_line(value, cap=10 ** 9)[0].casefold()


def hides(value):
    """Whether the one-line reading takes something out of a text that is not white space: a format character (a zero-width
    one, say) or a control character. Such a text hides what it says."""
    if not isinstance(value, str):
        return False
    return any(unicodedata.category(c) == "Cf" or (unicodedata.category(c) in ("Cc", "Cs") and not c.isspace())
               for c in unicodedata.normalize("NFKC", value))


def screen(line, hidden=False):
    """The danger screen of design 9.3 on one line: the line, or `[withheld: <class>]`."""
    return danger.withheld(line, hidden)[0]


def shown_class(value, cap=TEXT_CAP):
    """(the text as it may be shown, whether it was cut, the class that withheld it or None): one line, cut, then screened."""
    line, cut = one_line(value, cap)
    out, cls = danger.withheld(line, hides(value))
    return out, cut, cls


def shown(value, cap=TEXT_CAP):
    """(the text as it may be shown, whether it was cut): one line, cut, then screened."""
    return shown_class(value, cap)[:2]


def safe_id(value):
    """An ID or a target of an input as part of one of ours: itself when it is plainly a token, else `x-` and the first 16
    hex digits of the SHA-256 of its text, so the same text is always the same and two texts that differ in a hidden
    character are two."""
    given = value if isinstance(value, str) else repr(value)
    if TOKEN.fullmatch(given) and not _FORM.fullmatch(given):
        return given
    return "x-" + hashlib.sha256(given.encode("utf-8", "surrogatepass")).hexdigest()[:16]
