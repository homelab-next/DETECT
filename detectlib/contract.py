"""The shared shapes of the library contract, version 1: one answer to a question (contract part 5, part 10).

A pure part: no clock, no environment, no file. Who a person is never comes from here.
"""

from . import __version__
from .model import CONTRACT, TOKEN

ANSWER = "library-answer/1"
DESCRIBE = "library-describe/1"
CATALOGUE = "library-catalogue/1"
# for showing only, never for gating
TIERS = ("none", "draft", "checked", "proven")
ACTION_EFFECTS = ("read-only", "changes", "destructive")
# error code -> exit code
ERRORS = {"unknown-id": 2, "unknown-section": 2, "unknown-platform": 2, "unknown-argument": 2, "bad-input": 2,
          "rejected": 1, "incomplete": 3, "not-built": 1, "too-large": 1, "rate-limited": 1, "internal": 1}


def _plain(value):
    """The value with no control character, and nothing that cannot be encoded."""
    if isinstance(value, str):
        return "".join(" " if c not in "\n" and (ord(c) < 32 or 127 <= ord(c) < 160 or 0xD800 <= ord(c) < 0xE000) else c
                       for c in value)
    if isinstance(value, dict):
        return {_plain(key): _plain(inner) for key, inner in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(inner) for inner in value]
    return value


def trust(status, scope=None, line=""):
    return {"status": status, "scope": scope, "line": line}


def _envelope(command, ok, private, trust, notes, cut):
    return {"schema": ANSWER, "library": TOKEN, "version": __version__, "command": command, "ok": ok,
            "private": private, "trust": _plain(trust), "notes": _plain(list(notes)), "cut": cut}


def answer(command, data, *, trust=None, notes=(), cut=False, private=False):
    cut = cut or any(n.startswith("cut:") for n in notes)    # a note that says something was cut is a cut (G31, G37)
    if cut and isinstance(data, dict) and not data.get("more"):
        # a cut is counted (G31, G37): `more` is what was left out; where a text or a list inside one record was cut, each cut
        # the notes name counts one
        data = {**data, "more": max(1, len([n for n in notes if n.startswith("cut:")]))}
    return {**_envelope(command, True, private, trust, notes, cut), "data": _plain(data)}


def add_notes(document, notes):
    """Put more notes on an answer that is ok; a note that says something was cut makes it a cut, counted (G31, G37)."""
    if not document.get("ok") or not notes:
        return document
    document["notes"] = document["notes"] + [_plain(n) for n in notes]
    cuts = len([n for n in notes if n.startswith("cut:")])
    if cuts:
        document["cut"] = True
        if isinstance(document.get("data"), dict):
            document["data"]["more"] = document["data"].get("more", 0) + cuts
    return document


def failure(command, code, message, *, problems=(), nearest=(), private=False, notes=()):
    if code not in ERRORS:
        raise ValueError(f"no error code {code!r}")
    error = _plain({"code": code, "message": message, "problems": list(problems), "nearest": list(nearest)})
    return {**_envelope(command, False, private, None, notes, False), "error": error}


def exit_of(document, incomplete=False):
    """The exit code an answer goes with: its error's, else 3 when it is served incomplete, else 0."""
    if document.get("ok") is False:
        return ERRORS[document["error"]["code"]]
    return 3 if incomplete else 0
