# DETECT

DETECT: Detection Engineering, Telemetry, Events, Correlation & Triage.

**DETECT deploys nothing, contacts no system and reads no live events.** It holds detection rules and the example events that
test them, and it says what is covered. **Coverage counts only rules whose example events pass; it is not proof that a detection
works on real telemetry.** `approved-stated` is a claim written in a file by someone who typed a name: it is not an authenticated
decision and nothing is done because of it.

**Status: usable for exercises only. It has not been reviewed by a person. Coverage is not proof that a detection works on real
telemetry.** Stages A and B of the design (`docs/design.md`) are built: the five records (rule, fixture, correlation definition, request, decision), a small portable rule logic with a pure
reference evaluator, `add` from TOML or JSON read as hostile input, `approve`, `reject` and `request-close` as stated claims, the
derived `detect-coverage/1`, reference checks against catalogue snapshots, the private overlay, the read-only MCP server and the
independent checker (`detectlib/lint.py`, written apart from the library with its own evaluator: every write is checked by it before
it is kept, and `detect check` runs it). Not built: compiling rules for an engine, importing another rule format, evaluating
correlations over events, regular expressions or wildcards, and authenticated decisions (the host's work, so `approved` and
`rejected` do not exist yet).

DETECT is the content library for detection engineering in the family. No network contact, no credentials, no change to any
system: a person or an executor installs rules elsewhere. Python 3.11 or later, standard library only. Package `detectlib`,
command `detect`, token `detect`. Real content lives in your own data folder, never in this repository, which ships invented
examples.

## Use

Every command takes `--json` (print the `library-answer/1` document), `--data DIR` (a data folder of stored records; without it the
invented examples shipped in `detectlib/data/examples` are read and a writing command is a dry run) and `--context DIR`.

From a checkout there is nothing to install: `detect` is the launcher `./detect` in the top folder (put that folder on `PATH`, or
run `./detect` or `python3 -m detectlib` in its place). Run the commands below from the top folder, since some name a path in it.

```sh
detect describe --json
detect list
detect list --kind rule --state approved-stated --json
detect list --query sign-ins
detect get det.example-process-spawn
detect get det.example-process-spawn --section logic
detect get det.example-auth-burst@1   # superseded by @2, still served
detect get fix.example-file-drop-hit --section event
detect get det.example-signer-missing   # its quiet example gives an unknown: inconclusive
detect gaps --as-of 2026-06-01
detect test
detect test det.example-wrong-fixture --json
detect coverage --as-of 2026-06-01
detect coverage --sources detectlib/data/inputs/sources-example.json --as-of 2026-06-01 --json
detect covered T1059
detect covered T1071 --sources detectlib/data/inputs/sources-example.json
detect covered T9999   # kept as text: no rule targets it
detect correlation-check corr.example-process-and-login
detect correlation-check corr.example-broken
detect check   # exit 3: the checker's notes about the invented examples (a broken correlation, an invalid rule, an over-limit one)
detect check --sources detectlib/data/inputs/sources-example.json --as-of 2026-06-01 --json   # exit 3
python3 -m detectlib.lint --data detectlib/data/examples   # exit 3, its notes on the invented examples; the checker alone: it imports nothing of the library
detect catalogue --json
detect template rule
detect add rule detectlib/data/inputs/rule-process-spawn.toml --catalogue detectlib/data/catalogues/hunt-example.json --date 2026-01-02   # a dry run: nothing is written without --data
detect add fixture detectlib/data/inputs/fix-process-spawn-hit.toml --date 2026-01-02 --json
detect approve det.example-one-sided --by "Reviewer Two" --date 2026-03-12   # a dry run
detect reject det.example-one-sided --by "Reviewer Two" --date 2026-03-12 --reason "Add a quiet example first." --json
detect reject det.example-one-sided --by "Reviewer Two" --date 2026-03-12   # exit 1: a reject needs a reason
detect request-close DRQ-0002 --by "Reviewer Two" --date 2026-03-12
detect get det.nothing-here   # exit 2: an unknown ID, with the nearest valid IDs
detect scenarios
```

Exit codes: 0 done; 3 served but incomplete (a damaged or odd data folder, a stale decision or reference, a cut, an unreadable
file); 1 refused (a reject with no reason, a decision on a replaced record, two files of one ID, a write the checker refuses); 2
input not known or unreadable (an unknown ID, a data folder that cannot be read, a command line that cannot be read). A gap is
never an error: `gaps` exits 0. A traceback never reaches standard output.

## The records

A data folder holds one JSON file for each record, written once and never edited by the library: `rules/det.<slug>@<version>.json`,
`fixtures/fix.<slug>@<version>.json`, `correlations/corr.<slug>@<version>.json`, `requests/DRQ-NNNN.json`,
`decisions/DEC-NNNN.json`. A change is a NEW version (the next number) of a rule, fixture or correlation; the highest version is live
and the earlier ones are `superseded`. A rule may also name another rule's ID in `replaces`. Nothing computed is stored: state,
flags, trust, a request's status, the fixtures result and coverage are derived on every read.

| State | What makes it |
|---|---|
| `draft` | no decision counts |
| `approved-stated`, `rejected-stated` | the winning decision (the non-stale one with the later date, then the higher number) bound to the record's current hash says so |
| `superseded` | a later version exists, or another record names it in `replaces`; a decision on it counts for nothing |

A request is `open` until a decision counts on it; `request-close` writes one. Trust words are `skeleton`, `drafted`, `reviewed`,
`tested`; nothing a file says, and no number of passing fixtures, makes a record more than `drafted`.

## The rule logic and the evaluator

A rule's `logic` is a tree of `all`, `any` and `not` over conditions. A condition is an `op` (`equals`, `contains`, `startswith`,
`endswith`, `in`, `exists`, `gte`, `lte`), a dotted `field` and a JSON `value` (a text, a whole number, a list for `in`; `exists`
takes none); text is compared without regard to case (simple lower-casing, not locale-aware) unless `case = true`. No regular
expressions, no wildcards. Evaluation has three values: a missing field or a field of the wrong type is `unknown`, never `false`,
and `not(unknown)` is `unknown`, so a rule that says "not X" does not fire on an event that merely lacks the field. A rule fires only
when its root is true. The tables, the types of each operator and the limits are in `docs/design.md` (section 2) and
`detectlib/evaluate.py`. A logic that is empty at a node, has an unknown operator or holds a value of a type the operator does not
take is `invalid`; one over a limit (depth 10, 50 children, 200 conditions, 1000 characters, 200 `in` entries) is `over-limit`. Both
are stored whole, never evaluated and never counted. Nothing is ever truncated to fit a limit.

## Coverage

A rule COUNTS only when it is live, its logic is valid, it has at least one `must_fire` and one `must_not_fire` example event, every
one of them gives the definite result it expects (`true` for `must_fire`, `false` for `must_not_fire`; an `unknown` is `inconclusive`
and does not count) AND it is `approved-stated`: approval is needed to count, and the approval is a claim written in a file by someone
who typed a name. Every rule that does not count, a passing one that nobody has approved (`not approved`) and a superseded version
(`superseded by det.x@2`) included, is listed under `uncounted` with its exact reason. An `evasion` example that does
not fire is an `evasion_gap` and changes nothing else. A rule whose telemetry source is not in the sources list (`--sources FILE`, or the
private folder's list) is `awaiting-source`: listed apart, never counted. Tags alone never count. `detect covered T` answers "is
technique T covered": the counted (approved) rules, or the exact reason there are none; a technique that is not known is kept as text.
A decision never makes a failing rule count. Passing example events are not `tested`: that word waits for an authenticated record of a run against real
telemetry.

## Add

`detect add rule|fixture|correlation|request FILE... --date D --data DIR` reads TOML (or JSON) files a person filled from
`detect template KIND` as hostile input. Only an unreadable file is turned away (not TOML or JSON, not a table, a `schema` that is not
the kind's, too large, a link, nested deeper than 200 levels, not there); every other fault is a gap note or a default stored on the record
(`gap_notes`, `defaults`). At most 100 files are read; every cut is counted (exit 3). A reference `<token>:<id>` in a rule's triage
pointers is checked against `--catalogue` snapshots (`library-catalogue/1` files): one exact match is `references_checked`, none or
several is a gap, no snapshot is a `defaults` row. Every real write is first checked by the independent checker with the folder as it
would be (`detectlib/checkhook.py`): a hard problem the write would add refuses it (exit 1, the checker's reasons, nothing written); a
folder that is already damaged can still be written to, and `detect check` says what is wrong with it. A number that is not a whole
number is stored as null with a gap note: a stored record holds no float.

## Private overlay, MCP, scenarios

See `docs/context.md` for the overlay (`detect/sources.toml`, private records, snapshots: added caution only; an answer that used it
is `private: true`). The MCP server (`python3 -m detectlib.mcp [--data DIR]`) has seven read-only tools (`detect_describe`, `detect_get`,
`detect_list`, `detect_find`, `detect_gaps`, `detect_coverage`, `detect_covered`); none records anything or takes a person's name; at
most 600 calls a minute. `detect scenarios` runs the invented end-to-end scenarios and, for each, ten or more deliberate breaks of the stored folder and of the
printed coverage document that the checker must refuse; `docs/testing.md` says how the suite is built.

## Documents

`docs/design.md` is the design, `docs/decisions.md` the decisions it rests on (they override it), `docs/outline.md` the first outline,
`docs/contract.md` the family's shared contract (copied unchanged), `docs/notes.md` the points the design left open and how they were
settled, `docs/testing.md` the tests and the measured bounds, `docs/context.md` the private overlay.

Licence: Apache-2.0.
