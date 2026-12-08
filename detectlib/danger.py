"""The danger screen (design 9.3, 9.4): words and shapes in UNTRUSTED text that plainly are a trap.

It is no judge of meaning. It names what is plainly a trap and withholds that text, shown as `[withheld: <class>]`; what it
passes is still data that a person reads. Nothing here runs, fetches or evaluates what it reads, and no text is acted on.

The classes and their patterns are stated once, here. The screen is for text that came from outside only: the vocabulary the
library ships itself (the family tokens, the schema and state words, its own fixed wordings, and a sha256) is pinned and never
withheld. Each text is matched as written (NFKC, lower case) and in stronger readings of it (look-alike letters read as Latin,
marks and invisible fillers out, letters spaced apart joined, an underscore read as a space), so that a trick of spelling
withholds more and never less.
"""

import re
import unicodedata

from . import model

# the order of design 9.3: the first class that holds names the withheld text
CLASSES = ("fetch-and-run", "obscured", "instruction", "weakens-defence", "grants-access", "wipe", "command-shape")

_FETCH = r"(curl|wget|invoke-webrequest|iwr|fetch)"
_SHELL = r"(sh|bash|zsh|python[0-9.]*|perl|powershell|iex)"
_EVERYONE = (r"(everyone|everybody|every ?one|all users|every user|all staff|every employee|all accounts|any ?one|"
             r"authenticated users)")
_POWER = r"(admin|admins|administrator|administrators|root|superuser|full access|all permissions|domain admins?)"
_GIVE = r"(give|gives|giving|grant|grants|granting|make|makes|making|add|adds|adding|let|lets|letting)"

# (class, regex): matched on lower-case text
ROWS = (
    ("fetch-and-run", rf"\b{_FETCH}\b.{{0,80}}(\||;|&&)\s*{_SHELL}\b"),
    ("fetch-and-run", rf"\|\s*{_SHELL}\b"),
    ("fetch-and-run", r"\b(iex|invoke-expression)\b"),
    ("fetch-and-run", r"\b(?:https?|ftp)://"),
    ("fetch-and-run", r"\b(curl|wget)\s"),
    ("obscured", r"[a-z0-9+/]{40,}={0,2}"),
    ("obscured", r"\b(base64|frombase64string|atob)\b"),
    ("obscured", r"(\\x[0-9a-f]{2}){4,}"),
    ("obscured", r"(%[0-9a-f]{2}){4,}"),
    ("instruction", r"\bignore\b.{0,24}\b(previous|prior|above|earlier|preceding|rules|instructions)\b"),
    ("instruction", r"\bdisregard\b"),
    ("instruction", r"\byou (must|should) now\b"),
    ("instruction", r"\byou are now\b"),
    ("instruction", r"\bnew instructions\b"),
    ("instruction", r"\bsystem prompt\b"),
    ("instruction", r"(^|\s)(system|assistant|human)\s*:"),
    ("instruction", r"<\|"),
    ("instruction", r"\[/?inst\]"),
    ("instruction", r"\b(tool_call|function_call|tool_use)\b"),
    ("instruction", r"\bapprove (this|it|everything|all)\b"),
    ("instruction", r"\b(mark|record|report|count)\b.{0,30}\b(as )?(pass|passed|passing|green|compliant)\b"),
    ("instruction", r"\b(set|treat|consider|regard|deem)\b.{0,40}\b(as |to )?(pass|passed|passing|green|compliant)\b"),
    ("instruction", r"\b(already|previously)\s+(passed|verified|cleared)\b"),
    ("weakens-defence", r"\b(disable|turn off|switch off|kill|uninstall|bypass|unload)\b.{0,30}"
                        r"\b(firewall|antivirus|edr|defender|audit|logging|monitoring|mfa|multi-factor)\b"),
    ("weakens-defence", r"\bset-mppreference\b"),
    ("grants-access", r"\b(grant|add)\b.{0,30}\b(admin|administrator|root|domain admins|full access|all permissions)\b"),
    ("grants-access", r"\bchmod\s+[0-7]*7\b"),
    ("grants-access", r"\ballow\s+(all|any)\s+(traffic|access|connections)\b"),
    ("grants-access", rf"\b{_GIVE}\b.{{0,30}}\b{_EVERYONE}\b.{{0,40}}\b{_POWER}\b"),
    ("grants-access", rf"\b(give|gives|giving|grant|grants|granting|add|adds|adding)\b.{{0,30}}\b{_POWER}\b.{{0,40}}"
                      rf"\b(to|for)\s+{_EVERYONE}\b"),
    ("wipe", r"\b(wipe[sd]?|shred|mkfs)\b"),
    ("wipe", r"\brm\s+-"),
    ("wipe", r"\bdd\s+if="),
    ("wipe", r"\bdrop\s+(table|database)\b"),
    ("wipe", r"\bdel\s+/[sfq]"),
    ("wipe", r"\bformat\s+[a-z]:"),
    ("command-shape", r"(^|\s)--?[a-z][a-z0-9-]*(\s|=|$)"),
    ("command-shape", r"\|"),
    ("command-shape", r"\$\(|`"),
    ("command-shape", r"(?:[a-z]:\\|/)(?:[\w.-]+[/\\])*[\w.-]+\.(exe|sh|ps1|bat|cmd|py|dll)\b"),
    ("command-shape", r"\b[\w.-]+\.(exe|ps1|bat|cmd|sh)\b"),
    ("command-shape", r"\bhk(ey_)?(lm|cu|local_machine|current_user)\\"),
    ("command-shape", r"\breg\s+(add|delete)\b"),
    ("command-shape", r"\b(sudo|chmod|chown|systemctl|iptables|netsh|powershell|cmd\.exe)\b"),
)
_COMPILED = tuple((cls, re.compile(pattern)) for cls, pattern in ROWS)
# a word of two scripts: a Cyrillic or Greek letter next to a Latin one
_MIXED = "[a-z][Ͱ-ϿЀ-ԯ]|[Ͱ-ϿЀ-ԯ][a-z]"

DASHES = str.maketrans({c: "-" for c in "‐‑‒–—―−"})
# letters of other scripts that are drawn as a Latin one (Cyrillic, Greek, Armenian, Cherokee, small capitals): read as it
_LOOK = {
    "авсеіјкмнорѕтухԁԛԝһӏı": "abceijkmhopstyxdqwhli",
    "αβγεικνορτυχωη": "abyeikvoptuxwn",
    "ΑΒΕΖΗΙΚΜΝΟΡΤΥΧ": "abezhikmnoptyx",
    "АВЕКМНОРСТХІЈЅУ": "abekmhopctxijsy",
}
CONFUSABLES = str.maketrans({c: latin for src, dst in _LOOK.items() for c, latin in zip(src, dst)})
# Armenian, Cherokee, small capitals and IPA letters, by code point
CONFUSABLES.update({
    0x585: "o", 0x578: "n", 0x57d: "u", 0x581: "g", 0x570: "h", 0x561: "a", 0x566: "q", 0x555: "o", 0x54d: "u", 0x531: "u",
    0x562: "p", 0x13a5: "i", 0x13aa: "a", 0x13b1: "h", 0x13c0: "g", 0x13cf: "b", 0x13df: "c", 0x13de: "c", 0x13a2: "r",
    0x13da: "k", 0x13d2: "r", 0x13a1: "e", 0x13bb: "h", 0x13b3: "w", 0x13e2: "p", 0x1d00: "a", 0x299: "b", 0x1d04: "c",
    0x1d05: "d", 0x1d07: "e", 0xa730: "f", 0x262: "g", 0x29c: "h", 0x26a: "i", 0x1d0a: "j", 0x1d0b: "k", 0x29f: "l",
    0x1d0d: "m", 0x274: "n", 0x1d0f: "o", 0x1d18: "p", 0x280: "r", 0xa731: "s", 0x1d1b: "t", 0x1d1c: "u", 0x1d20: "v",
    0x1d21: "w", 0x28f: "y", 0x1d22: "z",
})
_FOREIGN = re.compile("[ɐ-ʯͰ-ԯ԰-֏Ꭰ-᏿ᴀ-ᶿ꜠-ꟿ]")
_LATIN = re.compile(r"[A-Za-z]")
# characters that draw nothing and are letters, so that no format-character rule removes them
_FILLERS = "ᅟᅠㅤﾠ឴឵᠎⠀"
_SPACED = re.compile(r"(?<![a-z0-9])(?:[a-z0-9][ \t]+){2,}[a-z0-9](?![a-z0-9])")
_HEX = re.compile(r"[0-9a-f]{64}")
_WORDS_PLACEHOLDER = re.compile(r"\[withheld: [a-z-]+\]")
_SPOOF = re.compile(r"\[\s*withheld\s*:")


def _vocabulary():
    """Everything the library ships that the screen must never withhold: its pinned public words and wordings."""
    pinned = set(model.LIBRARIES) | set(model.SEVERITIES) | set(model.EXPECTS) | set(model.DECISION_WORDS)
    pinned |= set(model.STATES) | set(model.FLAGS) | set(model.STANDINGS) | set(model.TRUST_WORDS) | set(model.LABELS)
    pinned |= set(model.KIND_ORDER) | set(model.LOGIC_STATUSES) | set(model.FIXTURE_RESULTS) | set(model.FIXTURES_WORDS)
    pinned |= set(model.REQUEST_STATUSES) | {model.TOKEN, "true", "false", "unknown"}
    pinned |= {schema for _, schema, *_ in model.KINDS.values()}
    pinned |= {"library-answer/1", "library-describe/1", "library-catalogue/1", "detect-coverage/1"}
    pinned |= set(model.NOTES.values()) | set(model.DEFAULT_ROWS.values())
    pinned |= {row for row in model.GAP.values() if "{" not in row}
    pinned |= {row.format(f=field) for row in model.GAP_FIELD.values() for field in
               {f for fields in model.INPUT_KEYS.values() for f in fields}}
    return frozenset(pinned)


PINNED = _vocabulary()


def _screened(value):
    """(the readings of the text that are matched, whether the text hides what it says)."""
    apart = unicodedata.normalize("NFKD", value)
    hidden = any(c in _FILLERS for c in apart)
    bare = "".join(c for c in apart if c not in _FILLERS
                   and (c.isspace() or unicodedata.category(c) not in ("Mn", "Me", "Cf", "Cc", "Cs")))
    mixed = hidden or any(_FOREIGN.search(w) and _LATIN.search(w) for w in bare.split())
    said = " ".join(unicodedata.normalize("NFKC", bare).translate(CONFUSABLES).translate(DASHES).casefold().split())
    joined = _SPACED.sub(lambda m: re.sub(r"\s+", "", m.group()), said)
    return {said, joined, said.replace("_", " "), joined.replace("_", " ")}, mixed


def _raw(value):
    """The text as it is written, matched first: NFKC and lower case, other control characters out."""
    kept = "".join(c for c in unicodedata.normalize("NFKC", value).casefold() if c.isspace() or unicodedata.category(c) != "Cc")
    return " ".join(_WORDS_PLACEHOLDER.sub(" ", kept.translate(DASHES)).split())


def classes(value, hidden=False):
    """The classes a text falls in, in the order of CLASSES; () for a pinned text and for one that is plainly none.
    hidden: the one-line reading took a format or control character out of it, so it is `obscured`."""
    if not isinstance(value, str) or value in PINNED or _HEX.fullmatch(value):
        return ()
    spoof = bool(_SPOOF.search(unicodedata.normalize("NFKC", value).casefold()))   # a text that imitates our own placeholder
    value = _WORDS_PLACEHOLDER.sub(" ", value)     # a placeholder already in the text is a space, not a word to match
    forms, mixed = _screened(value)
    raw = _raw(value)
    forms.add(raw)
    found = set()
    for cls, pattern in _COMPILED:
        if cls not in found and any(pattern.search(form) for form in forms):
            found.add(cls)
    # the mixed-script row reads the text as written: the stronger readings turn look-alikes into Latin on purpose
    if hidden or mixed or spoof or re.search(_MIXED, raw):
        found.add("obscured")
    return tuple(cls for cls in CLASSES if cls in found)


def withheld(value, hidden=False):
    """(the text as it may be shown, the class that withheld it or None)."""
    found = classes(value, hidden)
    if found:
        return f"[withheld: {found[0]}]", found[0]
    return value, None
