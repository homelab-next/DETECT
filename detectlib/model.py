"""The constants of the design: tokens, words, caps, the five record kinds and what each stores."""

import re

TOKEN = "detect"
CONTRACT = 1

# the family tokens; one not in the list is kept as written, never refused
LIBRARIES = ("hunt", "clear", "harden", "assess", "strat2task", "path", "case", "learn", "asq", "loadout", "goals",
             "plans", "publish", "detect", "dissect")
SEVERITIES = ("low", "medium", "high", "critical")
DEFAULT_SEVERITY = "medium"
EXPECTS = ("must_fire", "must_not_fire", "evasion")
DEFAULT_EXPECT = "must_fire"
DECISION_WORDS = ("approve", "reject")
STATES = ("draft", "approved-stated", "rejected-stated", "superseded")
FLAGS = ("review-due",)
STANDINGS = ("counts", "outweighed", "stale", "superseded", "orphan", "unrecognised")
TRUST_WORDS = ("skeleton", "drafted", "reviewed", "tested")
LABELS = ("stated", "draft")
LOGIC_STATUSES = ("valid", "invalid", "over-limit")
FIXTURE_RESULTS = ("met", "not-met", "inconclusive", "invalid")
FIXTURES_WORDS = ("pass", "fail", "missing")
REQUEST_STATUSES = ("open", "closed")

TEXT_CAP = 1000
LIST_CAP = 100
ROWS_CAP = 200
NOTE_CAP = 20
FILE_BYTES = 1 << 20
SNAPSHOT_BYTES = 16 << 20
SNAPSHOT_IDS_CAP = 20_000
FILES_CAP = 10_000
INTAKE_FILES_CAP = 100
GAP_NOTES_CAP = 20
ATTACK_CAP = 50
TELEMETRY_FIELDS_CAP = 100
FIXTURE_NAMES_CAP = 50
CORR_RULES_CAP = 20
CORR_SCORES_CAP = 20
SOURCES_CAP = 200
NEST_CAP = 200          # a file nested deeper than this cannot be held whole by any reader: it is turned away
NOTE_UNKNOWN = 5

NOTES = {
    "stated": "stated: this decision is a claim written in a file, not an authenticated record",
    "stale": "stale: the decision was written against a different version of the record",
    "no_as_of": "review-due was not checked: no as-of date was given",
    "no_sources": "sources were not checked: no sources list was given, so no rule is awaiting-source",
    "counts_note": "counted means the example events pass: it is not proof that a detection works on real telemetry",
}

SLUG = r"[a-z0-9][a-z0-9.\-]{0,89}"
# kind -> (folder, schema, ID pattern, ID prefix word, versioned)
KINDS = {
    "rule": ("rules", "detect-rule/1", re.compile(r"det\." + SLUG), "det", True),
    "fixture": ("fixtures", "detect-fixture/1", re.compile(r"fix\." + SLUG), "fix", True),
    "correlation": ("correlations", "detect-correlation/1", re.compile(r"corr\." + SLUG), "corr", True),
    "request": ("requests", "detect-request/1", re.compile(r"DRQ-[0-9]{4,}"), "DRQ", False),
    "decision": ("decisions", "detect-decision/1", re.compile(r"DEC-[0-9]{4,}"), "DEC", False),
}
KIND_ORDER = ("rule", "fixture", "correlation", "request", "decision")
RECORD_KINDS = ("rule", "fixture", "correlation", "request")
VERSIONED = ("rule", "fixture", "correlation")
DECISIONS_ON = RECORD_KINDS

# the keys a person may give in an input file (everything else is an unknown key, named and ignored)
INPUT_KEYS = {
    "rule": ("schema", "id", "title", "summary", "attack", "severity", "logic", "telemetry", "triage", "fixtures", "replaces",
             "review_date"),
    "fixture": ("schema", "id", "rule_id", "expect", "reason", "event", "replaces"),
    "correlation": ("schema", "id", "rules", "entity_field", "window_seconds", "scores", "threshold", "replaces"),
    "request": ("schema", "technique", "why", "source_ref", "replaces"),
}

# the fixed wordings of the gaps: the screen never withholds these (they are ours, not input)
GAP = {
    "no_title": "title not stated", "no_summary": "summary not stated", "no_attack": "rule has no ATT&CK tags",
    "no_logic": "rule has no logic", "no_telemetry": "rule has no telemetry", "no_source": "telemetry source not stated",
    "no_class": "telemetry event class not stated", "no_fields": "telemetry names no fields",
    "no_fixtures": "rule names no fixtures", "severity": "severity not in the known list, kept as medium",
    "no_reason": "fixture states no reason", "no_event": "fixture has no event", "no_expect": "fixture states no expect",
    "no_rule_id": "fixture names no rule",
    "no_rules": "correlation names no rules", "no_entity": "correlation names no entity field",
    "no_window": "correlation states no time window", "no_scores": "correlation names no scores",
    "no_threshold": "correlation states no threshold", "no_technique": "request names no technique",
    "no_why": "request states no reason", "unknown_expect": "expect not in the known list, kept as must_fire",
    "library": "library token not in the known list, kept as written",
    "fixture_missing": "rule names missing fixture {x}", "rule_missing": "{what} names missing rule {x}",
    "fixture_other": "fixture {x} names another rule",
    "open_request": "request is open",
    "review_due": "record {a} is review-due (review_date {d} before as-of {e})",
    "dangling": "{what} names missing {kind} {x}",
    "logic": "rule has {status} logic: {reason}",
}
GAP_FIELD = {
    "missing": "required field missing: {f}",
    "not_text": "wrong type: {f} is not a text, read as missing",
    "not_list": "wrong type: {f} is not a list, read as empty",
    "not_date": "wrong type: {f} is not a date written YYYY-MM-DD, read as none",
    "not_table": "wrong type: {f} is not a table, read as missing",
    "not_int": "wrong type: {f} is not a whole number, read as missing",
    "not_id": "wrong type: {f} is not an id of this kind, read as none",
    "invisible": "{f}: invisible or control characters were removed",
    "cut_text": "cut: {f} is longer than 1000 characters",
    "nan": "{f}: a number that is not finite was read as null",
    "float": "{f}: a number that is not a whole number was read as null (a stored record holds no float)",
}
DEFAULT_ROWS = {
    "refs_unchecked": "references: not checked (no catalogue for {t})",
    "refs_many": "references: not checked (references to {n} libraries: a record holds the check of one)",
    "expect": "expect: must_fire (default)",
    "window": "window_seconds: 3600 (default)",
    "threshold": "threshold: 50 (default)",
    "severity": "severity: medium (default)",
}
REF_GAPS = {
    "none": "names no item of the {t} catalogue",
    "many": "names {n} items of the {t} catalogue: a person must choose",
}
