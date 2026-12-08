"""`detect template KIND`: a commented skeleton a person fills. It reads no data folder and holds no data."""

from . import contract
from .model import INPUT_KEYS

TEMPLATES = {
    "rule": '''# detect-rule/1: a detection rule in this library's small portable logic. Fill the values; delete what does not apply.
# The version, the date written and the hashes are given by `detect add`; do not write them here.
schema = "detect-rule/1"
id = "det.example-slug"      # det. and a slug of lower-case letters, digits, dots and hyphens; a new file with this id is a new version
title = ""                   # one line, at most 1000 characters
summary = ""                 # what the rule detects
attack = ["T1000"]           # ATT&CK technique, tactic, group or software IDs: TAGS only, they never make a rule count
severity = "medium"          # low, medium, high or critical (anything else is kept as medium, with a note)
fixtures = ["fix.example-slug-hit", "fix.example-slug-miss"]   # the fixture IDs; a rule counts only with passing fixtures
replaces = ""                # det.<slug> of a rule this one replaces; delete when none
review_date = ""             # YYYY-MM-DD; delete when there is none

# The logic: a tree of all, any and not over conditions. A condition is an op (equals, contains, startswith, endswith, in,
# exists, gte, lte), a dotted field name and a JSON value: a text, a whole number, or a list for in; exists takes no value.
# Text is compared without regard to case unless case = true. No regular expressions, no wildcards. Limits: depth 10, 50
# children in a node, 200 conditions, 1000 characters in a value or a field name, 200 entries in an in list; a rule over a
# limit is stored whole and is never counted.
[logic]
op = "all"

[[logic.children]]
op = "equals"
field = "process.name"
value = "example"

[[logic.children]]
op = "not"
child = { op = "equals", field = "user.name", value = "example-user" }

[telemetry]
source = ""                  # the kind of source in generic words, for example "process creation"
event_class = ""             # the event class name
fields = ["process.name", "user.name"]   # the dotted fields the logic reads

[triage]
meaning = ""                 # what an alert of this rule means
benign_lookalikes = ""
first_checks = ""            # read-only checks first
open_incident_when = ""
hunt_refs = []               # pointers such as "hunt:T1000", never copied content
clear_refs = []
''',
    "fixture": '''# detect-fixture/1: ONE example event for a rule, in the generic event shape (nested tables of texts, whole numbers, booleans and lists).
schema = "detect-fixture/1"
id = "fix.example-slug-hit"  # fix. and a slug; a new file with this id is a new version
rule_id = "det.example-slug" # the rule this event is an example for
expect = "must_fire"         # must_fire, must_not_fire, or evasion (an event the rule should still catch)
reason = ""                  # one line: why the rule should or should not fire on this event
# the event: at most 64 KiB, 8 levels and 500 keys
[event.process]
name = "example"

[event.user]
name = "someone"
''',
    "correlation": '''# detect-correlation/1: a DEFINITION of rules that together raise a score. It is checked, never evaluated over events.
schema = "detect-correlation/1"
id = "corr.example-slug"
rules = ["det.example-slug", "det.example-other"]   # 2 to 20 rule IDs
entity_field = "user.name"   # the dotted field the rules share; it must be in each rule's telemetry fields
window_seconds = 3600        # 1 to 86400
threshold = 50               # 1 to 100

[[scores]]
rule_id = "det.example-slug"
score = 30                   # 1 to 100

[[scores]]
rule_id = "det.example-other"
score = 30
''',
    "request": '''# detect-request/1: a request for a new or changed rule.
schema = "detect-request/1"
technique = "T1000"          # the ATT&CK technique the request concerns
why = ""                     # why it was raised
source_ref = ""              # where it came from, for example "learn:PRO-0001" or "hunt:GAP-0001"; delete when none
replaces = ""                # DRQ-NNNN of the request this one replaces; delete when none
''',
}


def answer(kind, private=False):
    """(the answer, the exit code) of `template KIND`."""
    if not isinstance(kind, str) or kind not in TEMPLATES:
        document = contract.failure("template", "unknown-argument", f"kind must be one of: {', '.join(TEMPLATES)}",
                                    nearest=list(TEMPLATES), private=private)
        return document, contract.exit_of(document)
    body = TEMPLATES[kind]
    data = {"kind": kind, "keys": list(INPUT_KEYS[kind]), "text": body.rstrip("\n")}
    document = contract.answer("template", data, private=False)
    return document, contract.exit_of(document)
