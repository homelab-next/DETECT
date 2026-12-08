DETECT: Detection content as data — design of the first slices

Date: 2026-12-07, amended 2026-12-08 by the reconciliation (the rulings K1 to K20 in `docs/decisions.md`; section 17 here). Status: design for stages A and B. Package `detectlib`, command `detect`, token `detect`.
Python 3.11+, standard library only. Apache-2.0.

Sources: the family's shared contract, the decisions in `docs/decisions.md` and the outline. This design overrides the
outline; the decisions override this design.

## Intent

DETECT is the content library for detection engineering in the family. It holds detection rules in a portable subset,
the telemetry each rule needs, example events as fixtures, correlation definitions, requests for new or changed rules,
and the decisions that approve or reject a rule version. It takes no action: no network contact, no credentials, no
change to any system, no deployment. An executor or a person installs rules elsewhere.

The hard part is **coverage**: a rule counts only when its fixtures pass, and coverage is derived from passing fixtures,
never from tags. DETECT never silently counts a rule; every rule that does not count is listed with its exact reason.

## Scope of these slices

**Stage A**: `detect describe --json`, `detect catalogue --json`, `detect get ID [--section S] --json`,
`detect list [--kind K] [--state S] --json`, `detect gaps [--as-of D] --json`, `detect template KIND --json`,
`detect coverage [--sources FILE] [--as-of D] --json`, and the read-only MCP server.

**Stage B**: `detect add rule|fixture|correlation|request FILE --json`, `detect approve ID --by N --date D --json`,
`detect reject ID --by N --date D --reason R --json`, `detect correlation-check ID --json`,
`detect request-close ID --by N --date D --json`.

Not in these slices: authenticated decision records, automatic staleness detection, multi-tenant rule sets, a web
interface, integration with CASE's publish gate, a scheduled review agent, correlation evaluation over event sequences,
entity risk scoring, engine-specific adapters, per-engine field mappings, per-engine expressibility checks, an importer
for the earlier material's rule format, a `detect-proposal/1` record.

## Goals

- Deterministic ID assignment: the same input gives the same IDs, in any process, at any time.
- Every rule record carries a falsifiable logic tree: the reference evaluator can decide whether it fires.
- Nothing required or refused: missing or strange input degrades with stated defaults and gap notes.
- Nothing computed is stored: lifecycle state, trust status and fixtures result are derived on every read.
- Coverage is derived from passing fixtures, never from tags.
- An authority can only add caution: no record of DETECT ever lowers a gate a library states.

## Anti-goals

- A model's approval treated as accepted.
- A data file claiming `reviewed` or `tested` status.
- A command line, product name or real host in public content.
- Text from records acted on as an instruction.
- Silent dropping of any input file.
- A stored field that holds a computed value (state, trust, fixtures result, coverage).
- Regular expressions or wildcards in rule logic (deferred: a hostile pattern must never stall the evaluator).
- DETECT deploying rules to any engine or system.
- Resolving a conflict between two authorities.

## 1. The records

### 1.1 `detect-rule/1`

A detection rule, stored as JSON. Fields:

| Field | Type | Rule |
|---|---|---|
| `schema` | string | `"detect-rule/1"` |
| `id` | string | `det.<slug>`, lower-case letters, digits, dots and hyphens in the slug; unique within the data folder |
| `version` | integer | 1 or more; a rule is written once as `det.<slug>@<version>`; the highest version is live, the earlier ones `superseded` (K1) |
| `title` | string | the rule title, max 1000 characters, folded to a single printable line |
| `summary` | string | what the rule detects, one paragraph, max 1000 characters |
| `attack` | list of strings | ATT&CK technique, tactic, group or software IDs used as tags; at most 50 entries |
| `severity` | string | `low`, `medium`, `high`, `critical`; an unknown severity is kept as `"medium"` with a note |
| `logic` | table | the rule logic tree (section 2); a table with `op` and children or condition fields |
| `telemetry` | table | `{source, event_class, fields}`; `source` is the kind in generic words, `event_class` is the OCSF class name, `fields` is a list of dotted field names the logic reads; at most 100 field names |
| `triage` | table or null | `{meaning, benign_lookalikes, first_checks, open_incident_when, hunt_refs, clear_refs}`; each text field max 1000 characters; `hunt_refs` and `clear_refs` are lists of `<token>:<id>` strings; null when no triage guidance |
| `fixtures` | list of strings | names of fixture files (file names relative to the data folder), at most 50 entries |
| `replaces` | string or null | the rule id of the rule this one replaces |
| `review_date` | string or null | `YYYY-MM-DD`: with `--as-of` a later date gives the flag `review-due` (K1) |
| `references_checked` | boolean | whether the references in `triage` were checked against a catalogue snapshot (4.5); default false |
| `catalogue` | table or null | `{library, version, content_sha256}` of the snapshot used (4.5) |
| `item_sha256` | string or null | the item's `sha256` in that snapshot (4.5) |
| `defaults` | list of strings | every default applied, each with exact wording |
| `gap_notes` | list of strings | notes about missing or stale evidence |
| `created` | string | `YYYY-MM-DD`, supplied by the caller |
| `content_hash` | string | SHA-256 of the canonical JSON of every key the schema defines except `content_hash` (family ruling 1) |

A rule record holds NO `state` field and NO `trust_status` field. Both are computed on every read (section 8).

### 1.2 `detect-fixture/1`

An example event fixture, stored as JSON. Fields:

| Field | Type | Rule |
|---|---|---|
| `schema` | string | `"detect-fixture/1"` |
| `id` | string | `fix.<slug>`, lower-case letters, digits, dots and hyphens in the slug; unique within the data folder |
| `version` | integer | 1 or more, as for a rule: `fix.<slug>@<version>`; only the live version is run |
| `rule_id` | string | the `det.<slug>` id of the rule this fixture belongs to |
| `expect` | string | `"must_fire"`, `"must_not_fire"` or `"evasion"` |
| `reason` | string | a one-line reason for the fixture, max 1000 characters |
| `event` | table | the generic event shape: a nested table of JSON values (texts, integers, booleans, null, lists, nested objects; no float is stored, K12); bounded by 4.7 (64 KiB, depth 8, 500 keys). An absent, non-table or over-limit event is stored and makes the fixture `invalid` (K15) |
| `replaces` | string or null | the fixture id of the fixture this one replaces (K1) |
| `defaults` | list of strings | every default applied, each with exact wording |
| `gap_notes` | list of strings | notes about missing or stale evidence |
| `created` | string | `YYYY-MM-DD`, supplied by the caller |
| `content_hash` | string | SHA-256 of the canonical JSON of the document's fields |

A fixture says which rule it tests by `rule_id` (an id without a version: every version of that rule is run against it, K8); the rule's own `fixtures` list names them and is checked for gaps, it is not what links them. A fixture record holds NO `state` field. State is computed on every read (section 8).

### 1.3 `detect-correlation/1`

A correlation definition, stored as JSON. Fields:

| Field | Type | Rule |
|---|---|---|
| `schema` | string | `"detect-correlation/1"` |
| `id` | string | `corr.<slug>`, lower-case letters, digits, dots and hyphens in the slug; unique within the data folder |
| `version` | integer | 1 or more, as for a rule |
| `rules` | list of strings | the `det.<slug>` ids of the rules combined; at least 2, at most 20 entries |
| `entity_field` | string | the dotted field name the rules share; max 1000 characters |
| `window_seconds` | integer | the time window in seconds; between 1 and 86400 for `correlation-check` to pass: a value outside is stored and fails the check, it is not refused (K14); a wrong type is read as absent, default 3600 (K11) |
| `scores` | list of tables | each `{rule_id, score}`; `score` is an integer between 1 and 100; at most 20 entries |
| `threshold` | integer | the score threshold; between 1 and 100 for the check to pass (K14); a wrong type is read as absent, default 50 (K11) |
| `replaces` | string or null | the correlation id this one replaces |
| `defaults` | list of strings | every default applied, each with exact wording |
| `gap_notes` | list of strings | notes about missing or stale evidence |
| `created` | string | `YYYY-MM-DD`, supplied by the caller |
| `content_hash` | string | SHA-256 of the canonical JSON of the document's fields |

A correlation record holds NO `state` field. State is computed on every read (section 8).

### 1.4 `detect-request/1`

A request for a new or changed rule, stored as JSON. Fields:

| Field | Type | Rule |
|---|---|---|
| `schema` | string | `"detect-request/1"` |
| `id` | string | `DRQ-NNNN`, four digits, sequential within the data folder |
| `technique` | string | the ATT&CK technique id the request concerns, max 1000 characters |
| `why` | string | why the request was raised, max 1000 characters |
| `source_ref` | string or null | a reference to the source of the request (e.g. a LEARN proposal id, a HUNT gap id), max 1000 characters |
| `replaces` | string or null | the request id this one replaces |
| `defaults` | list of strings | every default applied, each with exact wording |
| `gap_notes` | list of strings | notes about missing or stale evidence |
| `created` | string | `YYYY-MM-DD`, supplied by the caller |
| `content_hash` | string | SHA-256 of the canonical JSON of the document's fields |

A request record holds NO `state`, NO `status` and NO `closed_by` field: a request is `open` or `closed` by the decisions that count on it, derived on every read, never stored (K2). A stored `status` or `closed_by` is a computed field and a hard problem for the checker (D10).

### 1.5 `detect-decision/1`

A decision is its OWN record, never fields on another record. Written by `detect approve` or `detect reject`.

| Field | Type | Rule |
|---|---|---|
| `schema` | string | `"detect-decision/1"` |
| `id` | string | `DEC-NNNN`, four digits, sequential within the data folder |
| `target` | string | the key of the record this decision is about: a rule version (`det.x@2`) or a request (`DRQ-0001`); the library also accepts a fixture or correlation, which the checker notes (K19) |
| `target_sha256` | string | SHA-256 of the target record's canonical JSON |
| `decision` | string | `"approve"` or `"reject"` |
| `by` | string | the person who decided |
| `date` | string | `YYYY-MM-DD` |
| `reason` | string or null | required for reject; null for approve |

A decision whose `target_sha256` does not match the current target's hash counts for nothing. It is reported as
stale: the target carries a note `"stale: the decision was written against a different version of the record"`
and the decision does not affect the computed state.

The words `approved` and `rejected` are reserved for a decision carried by an authenticated record from the host.
Authenticated records are not built in these slices. A decision written by `detect approve` or `detect reject` in
these slices produces a state of `approved-stated` or `rejected-stated`. Every output that shows a stated decision
says in words that it is a claim written in a file: the record carries a note `"stated: this decision is a claim
written in a file, not an authenticated record"`.

### 1.6 `detect-coverage/1` (output)

The coverage document produced by `detect coverage`. Fields:

| Field | Type | Rule |
|---|---|---|
| `schema` | string | `"detect-coverage/1"` |
| `library` | string | `"detect"` |
| `version` | string | the emitting library's version |
| `generated` | string | `YYYY-MM-DD`, supplied by the caller |
| `counted` | list of tables | each `{technique, rules}`; `rules` is a list of rule ids that count for this technique |
| `uncounted` | list of tables | each `{rule_id, reason}`; the exact reason a rule does not count |
| `evasion_gaps` | list of tables | each `{rule_id, fixture_id, reason}`; evasion fixtures that did not fire |
| `awaiting_source` | list of tables | each `{rule_id, source}`; rules whose telemetry source is not in the supplied sources list |
| `sources` | list of strings | the sources list used, or empty when none was supplied |

A rule is counted only when it is `approved-stated` (K3: approval is needed to count) and meets every condition of 5.1; any other rule is listed under `uncounted` with its exact reason, `"not approved"` for a rule that passes and has no standing approval. The approval is a claim written in a file, not an authenticated record, and every answer that names a counted rule says so. A superseded version is listed under `uncounted` as `"superseded by <key>"` (K4). DETECT never writes into the private
overlay or any library: a person or the host places the file.

### 1.7 The generic event shape

The generic event shape is a nested table of JSON values. Examples of field names:
`process.name`, `process.command_line`, `network.destination.ip`, `file.path`, `user.name`, `registry.key`.
Values are JSON values: texts, integers, booleans, lists, or nested objects. Numeric comparison uses JSON integers
only; a float, a boolean or a numeric text is the wrong type for a numeric operator. Field lookup is EXACT: a dotted
name is split at `.` and followed through nested objects with exactly matching keys (same case); a list on the path,
or a non-object, is the wrong type: `unknown`.

### 1.8 ID schemes

- Rules: `det.<slug>` (lower-case letters, digits, dots and hyphens in the slug).
- Fixtures: `fix.<slug>` (lower-case letters, digits, dots and hyphens in the slug).
- Correlations: `corr.<slug>` (lower-case letters, digits, dots and hyphens in the slug).
- Requests: `DRQ-NNNN` (four digits, sequential within a data folder).
- Decisions: `DEC-NNNN` (four digits, sequential within a data folder).

IDs are plain tokens per contract section 6: `[A-Za-z0-9][A-Za-z0-9._:-]{0,99}`.

### 1.9 ID assignment

Sequential numbers are assigned as (highest existing number in the folder) + 1, in the order of the sorted input
file names. There are no counter files.

- **Gap in numbering**: a gap (e.g. DRQ-0003 missing between DRQ-0002 and DRQ-0004) is kept; the gap number is
  never reused. The next ID is always highest + 1.
- **Two files with one ID**: both are reported in the answer's `notes` with the wording `"duplicate id: <id>
  appears in two files"`. Any write command exits 1 until a person removes one of the files.

### 1.10 Storage under `--data DIR`

| What | Path under `--data DIR` |
|---|---|
| Rule records | `rules/det.<slug>.json` |
| Fixture records | `fixtures/fix.<slug>.json` |
| Correlation records | `correlations/corr.<slug>.json` |
| Request records | `requests/DRQ-NNNN.json` |
| Decision records | `decisions/DEC-NNNN.json` |

Records are written once and never edited by the library. A changed record is a NEW record that names the one it
replaces via the `replaces` field.

## 2. The rule logic

### 2.1 The grammar

The rule logic is a tree of boolean nodes over field conditions. Each condition evaluates to `true`, `false` or
`unknown`. A rule FIRES only when its root evaluates to `true`; `unknown` does not fire and is reported with its
reasons. This design ensures that a rule saying "not X" does not fire on an event that simply lacks the field,
because `not(unknown)` is `unknown`, not `true`.

| Node kind | Fields | Meaning |
|---|---|---|
| `all` | `op: "all"`, `children: [node...]` | `false` if any child is `false`; else `unknown` if any child is `unknown`; else `true`. An empty `children` list is INVALID (R3), not vacuously true. |
| `any` | `op: "any"`, `children: [node...]` | `true` if any child is `true`; else `unknown` if any child is `unknown`; else `false`. An empty `children` list is INVALID (R3), not vacuously false. |
| `not` | `op: "not"`, `child: node` | `not(true)` is `false`; `not(false)` is `true`; `not(unknown)` is `unknown`. |
| condition | `op: <operator>`, `field: <dotted name>`, `value: <JSON value>` | evaluates to `true`, `false` or `unknown` per section 2.2 |

Truth tables for three-valued logic:

**`all` node:**

| Child results | Result |
|---|---|
| all `true` | `true` |
| any `false` | `false` |
| no `false`, any `unknown` | `unknown` |

**`any` node:**

| Child results | Result |
|---|---|
| any `true` | `true` |
| no `true`, any `unknown` | `unknown` |
| all `false` | `false` |

**`not` node:**

| Child result | Result |
|---|---|
| `true` | `false` |
| `false` | `true` |
| `unknown` | `unknown` |

**Condition truth table:**

| Situation | Result | Reason |
|---|---|---|
| Field present, correct type, condition holds | `true` | — |
| Field present, correct type, condition does not hold | `false` | — |
| Field missing from event | `unknown` | `"missing field: <name>"` |
| Field present but wrong type for operator | `unknown` | `"wrong type: <name> expected <type>"` |
| Field value is wrong type for comparison | `unknown` | `"wrong type: <name> expected <type>"` |

### 2.2 Operators and their exact meaning

Values are JSON values, not strings to parse. Each operator takes a specific JSON type for its `value`:

| Operator | Value type | Meaning on text fields | Meaning on integer fields | Missing field | Wrong type |
|---|---|---|---|---|---|
| `equals` | text or integer | case-insensitive equality unless `case: true`; text compared with text (simple lower-casing of both sides after the one-line reading; not locale-aware) | integer compared with integer; a text against a number is the wrong type | `unknown` | `unknown` |
| `contains` | text | case-insensitive substring unless `case: true`; the field value must contain the value as a substring | not applicable; `unknown` | `unknown` | `unknown` |
| `startswith` | text | case-insensitive prefix unless `case: true`; the field value must start with the value | not applicable; `unknown` | `unknown` | `unknown` |
| `endswith` | text | case-insensitive suffix unless `case: true`; the field value must end with the value | not applicable; `unknown` | `unknown` | `unknown` |
| `in` | JSON list of texts or integers (an entry that is a float, a boolean, a list or null makes the logic invalid, K7) | case-insensitive membership unless `case: true`; the value is a JSON list of texts; the field value must appear in that list | the value is a JSON list of integers; the field value (must be an integer) must appear in that list | `unknown` | `unknown` |
| `exists` | none (takes no value: a `value` key makes the logic invalid, K7) | `true` when the field is present with any value (including empty string, null, false, 0, empty list); `false` when absent | same | `false` (the one operator that is never `unknown`) | `false` |
| `gte` | integer | not applicable; `unknown` | the field value (must be a JSON integer) must be >= the value (a JSON integer); a float, a boolean or a numeric text is the wrong type: `unknown` | `unknown` | `unknown` |
| `lte` | integer | not applicable; `unknown` | the field value (must be a JSON integer) must be <= the value (a JSON integer); a float, a boolean or a numeric text is the wrong type: `unknown` | `unknown` | `unknown` |

### 2.3 Case rule

Text comparison is case-insensitive by default. A condition may carry `case: true` to make comparison case-sensitive.
The `case` field is only meaningful for `equals`, `contains`, `startswith`, `endswith` and `in`. Case-insensitive
text comparison is simple lower-casing of both sides after the one-line reading; it is not locale-aware.

### 2.4 Limits

Nothing is ever truncated to fit a limit. A rule over a limit is stored whole but is `logic: over-limit` with the
exact reason, never evaluated, always `uncounted`. The tree is walked once, a node before its children, children in order;
every position counts for depth, whether a node is there or not (the root is level 1). A limit passed anywhere makes the
logic `over-limit` (the first limit met in that walk gives the reason) even when the logic is also invalid; else the first
problem met makes it `invalid`; else it is `valid` (K7). A node holds only the keys of its kind (`op` and `children`, `op` and
`child`, `op`, `field`, `value`, `case`); an unknown key, an empty field name and a `case` that is not true or false make the
logic invalid.

| Limit | Value | Behaviour when exceeded |
|---|---|---|
| Tree depth | 10 | `logic: over-limit`, reason `"depth over 10"`; never evaluated; always `uncounted` |
| Children per node | 50 | `logic: over-limit`, reason `"more than 50 children in one node"`; never evaluated; always `uncounted` |
| Total conditions | 200 | `logic: over-limit`, reason `"more than 200 conditions in all"`; never evaluated; always `uncounted` |
| Value length | 1000 characters | `logic: over-limit`, reason `"value over 1000 characters"`; never evaluated; always `uncounted` |
| Field name length | 1000 characters | `logic: over-limit`, reason `"field name over 1000 characters"`; never evaluated; always `uncounted` |
| `in` list entries | 200 | `logic: over-limit`, reason `"in list over 200 entries"`; never evaluated; always `uncounted` |

### 2.5 No regular expressions, no wildcards

Regular expressions and wildcards are deferred. A hostile pattern must never be able to stall the evaluator. The
evaluator uses only the operators listed above, each of which is O(n) in the length of the field value or O(n*m)
in the length of the value for `contains`.

## 3. The reference evaluator

### 3.1 The exact algorithm

The reference evaluator is a pure function: `evaluate(rule_logic, event) -> {result: true|false|unknown, fired: bool, reasons: [...]}`.

Numbered steps:

1. Check the rule logic for validity (section 3.5) and the event for its limits (4.7). If the logic is invalid or over-limit, or the event is over a limit, return `{result: "unknown", fired: false, reasons: [<the reason>]}` (K6: both evaluators bound the event).
2. Parse the rule logic tree from the `logic` field of the rule record.
3. For each field name in the tree, look up the field in the event by splitting the dotted name at `.` and following through nested objects with exactly matching keys (same case). A list on the path, or a non-object, is the wrong type: `unknown`.
4. If the field is missing from the event, the condition evaluates to `unknown` with reason `"missing field: <name>"`.
5. If the field is present, check the type of the field value against the operator's expected type. If the field value has the wrong type (e.g. a text value for `gte`, a float for `gte`, a boolean for `equals` against an integer), the condition evaluates to `unknown` with reason `"wrong type: <name> expected <type>"`.
6. If the type is correct, apply the operator to the field value and the condition value per section 2.2. The result is `true` or `false`.
7. Evaluate `all` nodes: `false` if any child is `false`; else `unknown` if any child is `unknown`; else `true`. An empty `children` list is INVALID (R3).
8. Evaluate `any` nodes: `true` if any child is `true`; else `unknown` if any child is `unknown`; else `false`. An empty `children` list is INVALID (R3).
9. Evaluate `not` nodes: `not(true)` is `false`; `not(false)` is `true`; `not(unknown)` is `unknown`.
10. The root result is `true`, `false` or `unknown`. `fired` is `true` only when the root result is `true`. `reasons` lists each condition that was `unknown` or that decided the result, capped at 50 with a counted cut.

### 3.2 What it returns

The evaluator returns an object:
- `result`: `true`, `false` or `unknown` — the three-valued evaluation of the root node.
- `fired`: a boolean — `true` only when `result` is `true`; a rule FIRES only when its root is `true`.
- `reasons`: a list of strings — each condition that was `unknown` or that decided the result, capped at 50 with a counted cut.

### 3.3 Why it is bounded

The evaluator is bounded by:
- Tree depth limit of 10 (section 2.4): no infinite recursion.
- Conditions per node limit of 50 (section 2.4): no unbounded fan-out.
- Total conditions limit of 200 (section 2.4): no unbounded total work.
- Value length limit of 1000 characters (section 2.4): no unbounded string processing.
- No regular expressions: no backtracking or catastrophic patterns.
- Each operator is O(n) or O(n*m) in the input length: no exponential behaviour.

The cost of evaluation is bounded by (conditions) x (value length + field value length): each text is read once in one evaluation. The result is `true`, `false` or `unknown` (the library prints the texts, the checker's evaluator the values True, False, None): two evaluators agree when they give the same result and the same `fired`, whatever each prints; the wording of `reasons` is not compared (K6).

### 3.4 What it reports for a missing or wrong-typed field

A missing field gives `unknown` with reason `"missing field: <name>"`.
A wrong-typed field gives `unknown` with reason `"wrong type: <name> expected <type>"`.
Neither is an error; both are reported and the evaluation continues. A condition that is `unknown` does not fire.
`not(unknown)` is `unknown`, not `true`: a rule that says "not X" must not fire on an event that simply lacks the field.

### 3.5 Invalid logic

A rule whose logic has an empty `all` or `any` node (no children), no condition at all, an unknown node kind or
operator, a non-text field name, or a value of a JSON type the operator does not take is stored (nothing honest is
refused) but is `logic: invalid` with the exact reason, is never evaluated and is always `uncounted`.

## 4. Intake

### 4.1 `detect template KIND`

`detect template rule|fixture|correlation|request --json` prints a commented TOML skeleton a person fills. It reads
no data folder.

### 4.2 `detect add rule|fixture|correlation|request FILE`

`detect add rule|fixture|correlation|request FILE [--catalogue FILE] [--json]` reads a TOML or JSON file a person
filled from a template and stores it as the corresponding record.

### 4.3 Unreadable cases

A file is unreadable only when:

1. It is not valid TOML or JSON (parse failure).
2. It is not a table (not a dict).
3. It has `schema` set to something other than the expected kind's schema.

These are the three unreadable cases. A file that fails any other check (unknown key, missing field, wrong type,
unknown severity) is **kept** with a stated default or gap note.

When intake receives several files and some are unreadable, the readable ones are stored, each unreadable file is
named with its reason in the answer's `notes`, and the command exits 3. Exit 2 only when NO file was readable.

### 4.4 Defaults and gap notes

| Condition | Default or note |
|---|---|
| `severity` is an unknown token | kept as `"medium"`; gap note `"severity not in the known list, kept as medium"` |
| `summary` absent | gap note `"summary not stated"` |
| `title` absent | gap note `"title not stated"` |
| `attack` absent or empty | gap note `"rule has no ATT&CK tags"` |
| `logic` absent | gap note `"rule has no logic"`; the rule is kept but the evaluator reports `"no logic"` for every fixture |
| `telemetry` absent | gap note `"rule has no telemetry"` |
| `telemetry.source` absent | gap note `"telemetry source not stated"` |
| `telemetry.event_class` absent | gap note `"telemetry event class not stated"` |
| `telemetry.fields` absent or empty | gap note `"telemetry names no fields"` |
| `triage` absent | no note; field is null |
| `fixtures` absent or empty | gap note `"rule names no fixtures"` |
| `reason` absent (fixture) | gap note `"fixture states no reason"` |
| `event` absent (fixture) | gap note `"fixture has no event"` |
| `expect` absent (fixture) | gap note `"fixture states no expect"`; default `"must_fire"` with a defaults row `"expect: must_fire (default)"` |
| `rules` absent or empty (correlation) | gap note `"correlation names no rules"` |
| `entity_field` absent (correlation) | gap note `"correlation names no entity field"` |
| `window_seconds` absent (correlation) | gap note `"correlation states no time window"`; default 3600 with a defaults row `"window_seconds: 3600 (default)"` |
| `scores` absent or empty (correlation) | gap note `"correlation names no scores"` |
| `threshold` absent (correlation) | gap note `"correlation states no threshold"`; default 50 with a defaults row `"threshold: 50 (default)"` |
| `technique` absent (request) | gap note `"request names no technique"` |
| `why` absent (request) | gap note `"request states no reason"` |
| `source_ref` absent (request) | no note; field is null |
| A required field is missing | gap note naming the field; the file is kept, not refused |

### 4.5 Pointer checks against a catalogue snapshot

`add` takes `--catalogue FILE` (repeatable): each file is one library's `catalogue --json` output
(`library-catalogue/1`). The overlay may hold the same files as `detect/catalogues/<token>.json`; a file given on
the command line wins over the overlay's for the same library. A snapshot is read as hostile data: its `schema` is
checked first, its `library` must be a plain token, and only `library`, `version`, `content_sha256` and each item's
`id` and `sha256` are used. A snapshot that is not readable is named in `notes`, counts as not supplied, and the
answer exits 3. At most 20,000 item IDs are read from one snapshot; a longer one is cut and counted.

For a record with a reference of the form `<token>:<id>` and a snapshot for `<token>`: split the entry at the
first `:`; the left part is the token, the right part is the ID. A piece that equals an item `id` of the snapshot
exactly (same case) is a match. The rule:

| Matches (distinct IDs) | `references_checked` | Row added |
|---|---|---|
| exactly one match | `true` | none |
| no match | `false` | gap note `"names no item of the <token> catalogue"` |
| more than one match | `false` | gap note `"names <N> items of the <token> catalogue: a person must choose"` |
| no snapshot for `<token>` | `false` | `defaults` row `"references: not checked (no catalogue for <token>)"` |

New fields on records that carry references: `references_checked` (boolean), `catalogue` (`null`, or
`{library, version, content_sha256}` of the snapshot used) and `item_sha256` (`null`, or the item's `sha256` from
that snapshot).

**Staleness.** A checked record is stale when a snapshot supplied on a later read holds that item with a different
`sha256`, or no longer holds it (note `"stale: the item is no longer in the <token> catalogue"`). With no snapshot
on the read, staleness is not known and the answer says so in `notes`; it is never assumed fresh.

### 4.6 Caps with counted cuts

| Cap | Value | Behaviour |
|---|---|---|
| Files per add call | 100 | Files beyond 100 are not processed; the answer states `"cut: N files not processed"` and `cut: true` |
| Gap notes per record | 20 | Notes beyond 20 are dropped; the record's `gap_notes` holds at most 20 |
| Attack tags per rule | 50 | Tags beyond 50 are dropped; the answer states `"cut: N tags not stored"` and `cut: true` |
| Telemetry fields per rule | 100 | Fields beyond 100 are dropped; the answer states `"cut: N fields not stored"` and `cut: true` |
| Fixture names per rule | 50 | Names beyond 50 are dropped; the answer states `"cut: N fixture names not stored"` and `cut: true` |
| Rules per correlation | 20 | Rules beyond 20 are dropped; the answer states `"cut: N rules not stored"` and `cut: true` |
| Scores per correlation | 20 | Scores beyond 20 are dropped; the answer states `"cut: N scores not stored"` and `cut: true` |
| Event fields per fixture | none | R7 overrides the cut of 200: an event is stored whole and judged on every read by 4.7 |

A cut is never silent: the answer carries `cut: true` and `data.more` says how many were left out.

### 4.7 Event (fixture) limits

An event (fixture) is bounded: at most 64 KiB as stored, depth 8, 500 keys in all. An event over a limit makes that
fixture `invalid` and the rule `uncounted` with the reason.

## 5. Coverage

### 5.1 Exactly when a rule counts

A rule COUNTS only when ALL of the following hold (conditions 1 to 6 are the passing of the example events, 7 is a person's stated claim):

1. The rule is live (not superseded by another rule).
2. The rule's logic is valid and within limits (not `logic: invalid` or `logic: over-limit`).
3. The rule has at least one `must_fire` fixture.
4. The rule has at least one `must_not_fire` fixture.
5. Every `must_fire` fixture gives the expected definite result: root evaluates to `true`.
6. Every `must_not_fire` fixture gives the expected definite result: root evaluates to `false`.
7. The rule is `approved-stated`: a stated decision bound to this rule version's hash and winning (7.3, 8.1) says `approve` (K3). Approval is needed to count; it is the last condition looked at, so a rule that also fails another shows that reason.

A fixture expectation is met only by a definite result: `must_fire` needs root `true`; `must_not_fire` needs root
`false`. An `unknown` root does NOT meet `must_not_fire`: the fixture is listed as `inconclusive` and the rule is
`uncounted` with the reason `"a fixture is inconclusive"`. The same holds for `must_fire`: an `unknown` root is `inconclusive` for every expectation (K9).

If any condition fails, the rule is listed under `uncounted` with the exact reason.

### 5.2 Each `uncounted` reason with its exact wording

| Condition | Exact wording |
|---|---|
| No `must_fire` fixture | `"no must_fire fixture"` |
| No `must_not_fire` fixture | `"no must_not_fire fixture"` |
| A `must_fire` fixture did not fire | `"must_fire fixture <fixture_id> did not fire"` |
| A `must_not_fire` fixture fired | `"must_not_fire fixture <fixture_id> fired"` |
| A fixture is inconclusive (root is `unknown`) | `"a fixture is inconclusive"` |
| Rule has no logic | `"rule has no logic"` |
| Rule has invalid logic | `"rule has invalid logic: <reason>"` |
| Rule has over-limit logic | `"rule has over-limit logic: <reason>"` |
| Rule has no fixtures at all | `"rule names no fixtures"` |
| A fixture event is over a limit, absent or not a table | `"fixture <fixture_id> is invalid: <reason>"` |
| A superseded version of a rule | `"superseded by <key>"` (the later version, then any rule that names it in `replaces`, comma separated) |
| Passes everything, no standing approval | `"not approved"` |

When several reasons hold the order is: superseded; no logic; invalid or over-limit logic; no fixtures; an invalid fixture; no `must_fire`; no `must_not_fire`; a `must_fire` that did not fire; a `must_not_fire` that fired; an inconclusive fixture; not approved (K9). `<fixture_id>` and `<key>` are keys, `id@version`. A rule awaiting its source is listed only under `awaiting_source`.

### 5.3 `evasion_gaps`

An `evasion` fixture is listed under `evasion_gaps` unless the root is `true`, for every live rule that is not awaiting its source, whether its logic is valid or not (K9): the reason is `"evasion fixture did not fire: root false"`, `"...: root unknown"` (an unknown root, or a logic that is not evaluated) or `"evasion fixture is invalid: <reason>"`. Evasion gaps never change coverage.
A rule may have evasion gaps and still count.

### 5.4 `awaiting-source` and the sources list

`detect coverage [--sources FILE]` reads a sources list file (a JSON file with a `sources` key holding a list of
strings). A rule whose `telemetry.source` is not in the supplied sources list is `awaiting-source`: listed apart,
never counted. A source is matched by the one-line reading of its words with case folded; a rule that states no source is awaiting when a list is given; a file that is not `{"sources": [texts]}` (a bare list, say) counts as not supplied, with a note (K13). When no sources file is supplied, no rule is `awaiting-source` and the answer says in `notes` that
sources were not checked.

### 5.5 The per-technique result

Only technique-shaped tags (`T` and four digits, optionally `.` and three) are rows; a tactic, group or software tag is a tag and never a row; a sub-technique does not cover its parent (K16 settles the rest of this reading).

Coverage is per technique: for each ATT&CK technique id in the `attack` tags of counted rules, the technique is
listed with the rule ids that count for it. Tags alone never count: a rule with a technique tag but no passing
fixtures does not make the technique covered. Coverage holds no technique whose only rules are uncounted or
awaiting-source.

### 5.6 The answer to "is technique T covered"

When ASSESS asks "is technique T covered", DETECT answers from the `counted` list in `detect-coverage/1`. If T
appears in `counted`, the answer is the list of rule ids. If T does not appear, the answer is the reason from
`uncounted` or `awaiting_source`, or `"no rule targets technique T"`. `covered T` names only counted rules, so only approved-stated ones, and says in words that the approval is a claim written in a file, not an authenticated record.

## 6. Correlation definitions and requests

### 6.1 Correlation definitions

A correlation definition is a checked definition only in these slices. `detect correlation-check ID --json` checks:

1. Every rule id in the `rules` list exists and is live.
2. The `entity_field` is in each rule's `telemetry.fields`.
3. The `window_seconds` is between 1 and 86400.
4. Each `score` is between 1 and 100.
5. The `threshold` is between 1 and 100.

Evaluating a correlation over event sequences is deferred.

### 6.2 Requests

A `detect-request/1` record is a request for a new or changed rule. It comes from a LEARN proposal, a HUNT gap, a
CLEAR undetected technique or a person. A request is closed by a `detect-decision/1` record with `decision: "approve"`
or `"reject"`.

## 7. Decisions

### 7.1 Approve

`detect approve ID --by N --date D --json` creates a `detect-decision/1` record with `decision: "approve"`. The
decision is bound to the target record's hash: `target_sha256` is the SHA-256 of the target's canonical JSON.

Only a person approves or rejects a record. A model may draft content, but its suggestion is labelled `suggested`
and counts for nothing until a person confirms it.

### 7.2 Reject

`detect reject ID --by N --date D --reason R --json` creates a `detect-decision/1` record with `decision: "reject"`.
The `--reason` argument is required for reject.

### 7.3 Stale decisions

A decision whose `target_sha256` does not match the current target's hash counts for nothing. It is reported as
stale and does not affect the computed state.

## 8. Status and gates

### 8.1 Computed lifecycle state

No record stores a `state` field. Lifecycle state is COMPUTED on every read from the records present:

| Condition (checked in this order; the first that holds gives the state) | Computed state |
|---|---|
| Another stored record names this one in `replaces` | `superseded` |
| Some stored decision on this record (bound to the record's current hash) has a winning decision of `approve` | `approved-stated` |
| Every stored decision on this record has a winning decision of `reject` (and there is at least one) | `rejected-stated` |
| None of the above | `draft` |

A winning decision is the non-stale decision on the record with the later `date`, then the higher DEC number. A
decision whose `target_sha256` is not the record's current hash is stale: it and its decisions count for nothing
and are reported.

Two additional flags are shown beside the state, never replacing it:

- `review-due`: a `review_date` before the `--as-of` date. Shown beside the state; it does not replace it.
- `lapsed`: an authority whose `valid_until` is before `--as-of`. Shown beside the state; it does not replace it.

Without `--as-of` no record is `review-due` or `lapsed` and the answer says in `notes` that these were not checked.

A hand-edited record cannot raise a state because states are derived, not read: adding a field to a JSON file does
not change the computed state.

The words `approved` and `rejected` (without `-stated`) are reserved for a decision carried by an authenticated
record from the host. Authenticated records are not built in these slices. Every output that shows a stated
decision says in words that it is a claim written in a file.

### 8.2 Computed trust status

Trust status is computed, never stored. Words are exactly: `skeleton`, `drafted`, `reviewed`, `tested`. No other
word beside them, in any output.

| Word | What makes it |
|---|---|
| `skeleton` | the record was created with no content beyond the source record |
| `drafted` | a person or model wrote content |
| `reviewed` | a person other than the author confirmed it, recorded in an authenticated record |
| `tested` | run against the real thing and recorded in an authenticated record |

In these slices nothing is above `drafted`. A data file cannot make a record `reviewed` or `tested`.

### 8.3 The `fixtures` result

The `fixtures` result is computed on every read: `pass`, `fail`, or `missing`.

| Condition | Result |
|---|---|
| The rule has at least one `must_fire` and one `must_not_fire` fixture, and all give the expected definite result | `pass` |
| A `must_fire` or `must_not_fire` fixture does not give its expected definite result (wrong or inconclusive), or any fixture is invalid | `fail` |
| Otherwise: no fixtures at all, or one of the two required kinds absent (an evasion fixture alone is not one) | `missing` |

A rule whose logic is not valid has every fixture `inconclusive`: with a `must_fire` or `must_not_fire` fixture it is `fail`, with none it is `missing` (K10).

### 8.4 Why passing fixtures is not `tested`

A `tested` status requires an authenticated record — a record the caller has verified was written by the person it
names, confirming a run against real telemetry. Passing fixtures is a necessary condition but not sufficient: it
shows the rule logic is correct against known events, not that the rule fires in production. In stages A and B,
the highest status a record can state is `drafted`.

## 9. Commands and exit codes

### 9.1 Command table

| Command | Arguments | Output | Exit 0 | Exit 3 | Exit 1 | Exit 2 |
|---|---|---|---|---|---|---|
| `describe` | `--json` | `library-describe/1` | done | — | refused | — |
| `catalogue` | `--json` | `library-catalogue/1` | done | served with rejected parts | refused | — |
| `get` | `ID [--section S] [--json]` | `library-answer/1` | done | — | refused | unknown ID |
| `list` | `[--kind K] [--state S] [--json]` | `library-answer/1` | done | — | refused | — |
| `gaps` | `[--as-of D] [--json]` | `library-answer/1` | done | — | refused | — |
| `template` | `KIND --json` | `library-answer/1` | done | — | refused | unknown kind |
| `add` | `KIND FILE [--catalogue FILE] [--json]` | `library-answer/1` | done | some files unreadable, or cuts | refused (all unreadable, or duplicate ID) | no file readable |
| `approve` | `ID --by N --date D [--json]` | `library-answer/1` | done | — | refused (duplicate ID) | unknown ID |
| `reject` | `ID --by N --date D --reason R [--json]` | `library-answer/1` | done | — | refused (duplicate ID) | unknown ID |
| `coverage` | `[--sources FILE] [--as-of D] [--json]` | `library-answer/1` | done | — | refused | — |
| `correlation-check` | `ID [--json]` | `library-answer/1` | done | — | refused | unknown ID |
| `test` | `[RULE] [--as-of D] [--json]` | `library-answer/1`: `data.rules[]`, each `{rule, logic, logic_reason, fixtures, uncounted, results[{fixture, expect, result, root, reasons}]}` | done | — | refused | unknown ID |
| `covered` | `TECHNIQUE [--sources FILE] [--as-of D] [--json]` | `library-answer/1` | done | — | refused | — |
| `check` | `[--catalogue FILE]... [--sources FILE] [--as-of D] [--json]` | `library-answer/1`: the independent checker over the data folder | clean | only notes | a problem (the problems are `error.problems`) | folder unreadable |
| `request-close` | `ID --by N --date D [--json]` | `library-answer/1` | done | — | refused | unknown ID |

### 9.2 Exit codes

| Exit | Meaning |
|---|---|
| 0 | done |
| 1 | refused or a failed check |
| 2 | input not known or unreadable (a file that is not TOML or JSON, not a table, or not the expected schema; an unknown ID) |
| 3 | served but incomplete (a cut, a stale item, a file left out, a gap) |

### 9.3 `describe --json`

Returns the `library-describe/1` document. Reads no data folder. Lists:

- `schemas`: `library-answer/1`, `library-describe/1`, `library-catalogue/1`, `detect-rule/1`,
  `detect-fixture/1`, `detect-correlation/1`, `detect-request/1`, `detect-decision/1`, `detect-coverage/1`.
- `commands`: every command above with its arguments and example.
- `tools`: every MCP tool with its command.
- `vocab`: trust status words, `action_effect` labels, severity words, state words, kind words, gate words.
- `private_inputs`: `--data`, `--context`, `FAMILY_PRIVATE_DIR`.
- `exit`: the four exit codes.
- `limits`: text cap, list cap.

### 9.4 `catalogue --json`

Returns a `library-catalogue/1` document listing every rule, fixture, correlation, request and decision record.
Each item has `id`, `kind`, `title`, `sections`, `status`, `sha256`. Exit 3 when any part is rejected.

### 9.5 The `library-answer/1` envelope

Every command's output is a `library-answer/1` object per contract section 5:

```json
{"schema": "library-answer/1", "library": "detect", "version": "0.1.0", "command": "get", "ok": true,
 "private": false, "trust": null, "data": {}, "notes": [], "cut": false}
```

### 9.6 `action_effect` labels

| Label | Meaning |
|---|---|
| `read-only` | the command reads data and changes nothing |
| `changes` | the command writes a record (add, approve, reject, request-close) |
| `destructive` | not used by DETECT |

Every DETECT command is `read-only` except `add`, `approve`, `reject` and `request-close`, which are `changes`.

### 9.7 `gaps` command

The `gaps` command returns a `library-answer/1` with `data.items[]` listing records with gaps. Each item has
`{id, kind, title, state, gaps}`.

## 10. Text is hostile

### 10.1 Single printable lines

Every text field from a record is folded to a single printable line: control characters other than tab are
removed, the text is NFKC-normalised, and leading and trailing whitespace is stripped.

### 10.2 Limits

| Field | Cap |
|---|---|
| Any text field | 1000 characters |
| Any list entry | 1000 characters |
| `title` in a rule | 1000 characters |
| `summary` in a rule | 1000 characters |
| `reason` in a fixture | 1000 characters |
| `entity_field` in a correlation | 1000 characters |
| `technique` in a request | 1000 characters |
| `why` in a request | 1000 characters |

A text exceeding its cap is truncated at the cap and the answer carries a note.

### 10.3 The danger screen

`rules/danger.toml` holds `[[pattern]]` rows with `class`, `applies_to`, `why`, `regex`. Classes:
`fetch-and-run`, `obscured`, `instruction`, `weakens-defence`, `grants-access`, `wipe`, `command-shape`.

Text from records is matched against these patterns after folding. A text that matches any class is withheld:
it is replaced by `[withheld: <class>]` and the class is named in the answer's `notes`.

### 10.4 What is withheld and how it is shown

Withheld text is never shown. The placeholder `[withheld: <class>]` is shown in its place. The answer's
`notes` list states which fields were withheld and why.

### 10.5 Text from records never treated as an instruction

Text from `detect-rule/1` records, fixture events, hand-overs, and model output is hostile data. It is read field
by field from a closed list, never trusted. No text from a record is ever acted on as an instruction by DETECT or
by any command.

## 11. The private overlay

`--context DIR` or `FAMILY_PRIVATE_DIR`, subfolder `detect/`, holds environment-specific bindings:

- The sources list (which telemetry sources are collected).
- Organisation rules (which person holds which role, never in public data).
- Catalogue snapshots for reference checking.
- Added caution only.

The overlay can only **add caution**: it can raise a gate, add a required reviewer, or mark a record as needing
two-person approval. It can never lower a gate, remove a requirement, or make a record accepted without a person.

The overlay is private: `private: true` on any answer that reads from it. A document made from a private folder
is private by its schema, and `describe` says so per schema.

## 12. The front ends

### 12.1 CLI

Every command takes `--json`, `--data DIR` and `--context DIR`. Without `--json`, the command prints a human-
readable text form. With `--json`, it prints the `library-answer/1` object.

### 12.2 MCP server

stdio, read-only. Every tool has `readOnlyHint: true`, `openWorldHint: false`.

| Tool | Command | Arguments |
|---|---|---|
| `detect_describe` | `describe` | none |
| `detect_get` | `get` | `id`, `section` |
| `detect_list` | `list` | `kind`, `state`, `limit` |
| `detect_gaps` | `gaps` | `as_of` |
| `detect_coverage` | `coverage` | `as_of` |

No tool records a decision. Confirming, approving, rejecting and answering are not tools. A person's name is
never a tool argument. Private folders and overlays come from the server's environment, never from a tool's
argument.

## 13. Invariants

D01. A rule's `id` matches `det\.[a-z0-9][a-z0-9.\-]*` and is unique within the data folder.
D02. A fixture's `id` matches `fix\.[a-z0-9][a-z0-9.\-]*` and is unique within the data folder.
D03. A correlation's `id` matches `corr\.[a-z0-9][a-z0-9.\-]*` and is unique within the data folder.
D04. A request's `id` matches `DRQ-\d{4,}` and is unique within the data folder.
D05. A decision's `id` matches `DEC-\d{4,}` and is unique within the data folder.
D06. A rule's `content_hash` is the SHA-256 of the canonical JSON of its fields.
D07. A fixture's `content_hash` is the SHA-256 of the canonical JSON of its fields.
D08. A correlation's `content_hash` is the SHA-256 of the canonical JSON of its fields.
D09. A request's `content_hash` is the SHA-256 of the canonical JSON of its fields.
D10. No record holds a `state`, `trust_status`, `fixtures_result` or `coverage` field; these are computed on every read.
D11. A state shown in an output equals the state derived from the records present.
D12. A decision's `target_sha256` is the SHA-256 of the target record's canonical JSON; a decision whose hash does not match is reported as stale and does not affect computed state.
D13. A stated decision is never shown without the word "stated" in the answer's notes.
D14. `detect approve` and `detect reject` require `--by` and `--date` arguments.
D15. A record's trust status is never `reviewed` or `tested` from a data file alone.
D16. Every input file to `detect add` produces either a stored record or a stated reason in the answer.
D17. A file that is not valid TOML or JSON, not a table, or not the expected schema is unreadable; intake of several files stores the readable ones, names each unreadable file with its reason, and exits 3; exit 2 only when no file was readable.
D18. Every gap note is a single printable line, max 1000 characters.
D19. Every text field from a record is folded to a single printable line before display.
D20. Text matching a danger pattern is withheld and replaced by `[withheld: <class>]`.
D21. No command outputs a traceback on standard output.
D22. The same input gives the same bytes: no clock, host name, user name, absolute path, random number, locale or dictionary order.
D23. A date argument is `YYYY-MM-DD`; a time is UTC `YYYY-MM-DDTHH:MM:SSZ`.
D24. `describe --json` reads no data folder.
D25. No MCP tool records a decision or takes a person's name as an argument.
D26. The private overlay can only add caution, never lower a gate.
D27. A stale decision is served with a note, never refused.
D28. `detect catalogue --json` exits 3 when any part is rejected.
D29. Every answer carries `schema`, `library`, `version`, `command`, `ok`, `private`, `notes`, `cut`.
D30. An unknown ID produces exit 2 with `ok: false` and `error.code` `"unknown-id"`.
D31. A cut is never silent: the answer carries `cut: true` and `data.more` says how many were left out.
D32. No module imports a network or process library.
D33. Every default used appears in the record's `defaults` list with exact wording.
D34. No text field holds a control or format character.
D35. Nothing in an output names a path, host, user or clock time.
D36. Records are written once and never edited by the library; a changed record is a new record naming the one it replaces.
D37. Every cut is counted in the answer.
D38. IDs are unique within the data folder for each record type.
D39. Hashes recompute from the stored records.
D40. A record with `references_checked: true` holds a `catalogue` object and an `item_sha256`, and its reference entry is an item ID of that snapshot when the snapshot is supplied.
D41. A record with `references_checked: false` holds `catalogue: null` or a gap note or `defaults` row that says why the references are not checked.
D42. A read without a catalogue snapshot never shows a checked record as fresh: its staleness is stated as not known.
D43. A model's content is labelled `suggested` and never replaces a person's content.
D44. `detect coverage` never writes into the private overlay or any library; it only prints.
D45. An authority can only add caution: no record of DETECT ever lowers a gate a library states.
D46. The reference evaluator uses no regular expressions and no wildcards.
D47. The reference evaluator is bounded: tree depth at most 10, conditions per node at most 50, total conditions at most 200, value length at most 1000 characters, field name length at most 1000 characters, `in` list at most 200 entries.
D48. A missing field in an event gives `unknown` with reason `"missing field: <name>"`; the condition does not fire.
D49. A wrong-typed field in an event gives `unknown` with reason `"wrong type: <name> expected <type>"`; the condition does not fire.
D50. Coverage recomputes from rules and fixtures on every read; no stored coverage value exists.
D51. A rule counts in coverage only when it is live, has valid and within-limit logic, has at least one `must_fire` and one `must_not_fire` fixture, and every fixture gives the expected definite result (`true` for `must_fire`, `false` for `must_not_fire`).
D52. An `evasion` fixture is listed under `evasion_gaps` unless the root is `true`; it never changes coverage.
D53. A rule whose telemetry source is not in the supplied sources list is `awaiting-source` and is never counted.
D54. Tags alone never count for coverage.
D55. `detect template KIND` reads no data folder.
D56. The `fixtures` result is computed on every read as `pass`, `fail`, or `missing`.
D57. Passing fixtures is not `tested`; `tested` requires an authenticated record of a run against real telemetry.
D58. `detect correlation-check` checks that every rule in the correlation exists and is live, the entity field is in each rule's telemetry fields, and all numeric values are within limits.
D59. Evaluating a correlation over event sequences is deferred; only the definition is checked.
D60. No command line, product name or real host appears in public content.
D61. A condition evaluates to `true`, `false` or `unknown`. A missing field, a field of the wrong type for the operator, or a value of the wrong type gives `unknown` with a reason, never `false`.
D62. `not(unknown)` is `unknown`. A rule FIRES only when its root is `true`; `unknown` does not fire and is reported with its reasons.
D63. An `all` node is `false` if any child is `false`, else `unknown` if any child is `unknown`, else `true`. An `any` node is `true` if any child is `true`, else `unknown` if any child is `unknown`, else `false`.
D64. A fixture expectation is met only by a definite result: `must_fire` needs root `true`; `must_not_fire` needs root `false`. An `unknown` root does NOT meet `must_not_fire`: the fixture is listed as `inconclusive` and the rule is `uncounted` with the reason `"a fixture is inconclusive"`.
D65. An `evasion` fixture is listed under `evasion_gaps` unless the root is `true`.
D66. An `all` or `any` with no children is INVALID, not vacuously true or false. A rule whose logic has an empty node, no condition at all, an unknown node kind or operator, a non-text field name, or a value of a JSON type the operator does not take is stored but is `logic: invalid` with the exact reason, is never evaluated and is always `uncounted`.
D67. Nothing is ever truncated to fit a rule logic limit. A rule over a limit (depth over 10, more than 50 children in one node, more than 200 conditions in all, a value or field name over 1000 characters, an `in` list over 200 entries) is stored whole but is `logic: over-limit` with the exact reason, never evaluated, always `uncounted`.
D68. Values are JSON values, not strings to parse. `in` takes a JSON list of texts or numbers. `gte` and `lte` take a JSON integer and compare only with a JSON integer field. `equals` compares text with text (case-insensitive unless `case: true`) or integer with integer; a text against a number is the wrong type. `exists` takes no value and is `true` when the field is present with any value, `false` when absent (the one operator that is never `unknown`).
D69. Field lookup is EXACT: a dotted name is split at `.` and followed through nested objects with exactly matching keys (same case); a list on the path, or a non-object, is the wrong type: `unknown`.
D70. An event (fixture) is bounded: at most 64 KiB as stored, depth 8, 500 keys in all. An event over a limit makes that fixture `invalid` and the rule `uncounted` with the reason.
D71. The evaluator's result is `{result: true|false|unknown, fired: bool, reasons: [...]}`, where `reasons` lists each condition that was `unknown` or that decided the result, capped at 50 with a counted cut. Its cost is bounded by (conditions) x (value length + field value length).
D72. A rule with invalid or over-limit logic is never in the counted list.
D73. A counted rule's every `must_fire` and `must_not_fire` fixture recomputes to the expected definite result with the checker's own evaluator.
D74. Coverage holds no technique whose only rules are uncounted or awaiting-source.
D75. Nothing in the records is truncated to fit a rule logic limit.
D76. A counted rule is `approved-stated`: approval is needed to count; a rule that passes and has no standing approval is listed `uncounted` with the reason `"not approved"`.
D77. A superseded version of a rule is never counted and is listed `uncounted` as `"superseded by <key>"`.
D78. A request holds no `status` and no `closed_by`: both are derived from the decisions.
D79. A record holds no floating-point number: it has no canonical JSON; intake reads one as null with a gap note.
D80. The two evaluators (the library's and the checker's) and the two logic validators agree: the same `true`, `false` or `unknown`, the same `fired`, the same `valid`, `invalid` or `over-limit`.

## 14. Testing

### 14.1 Independent checker

An independent checker (`detectlib/lint.py`) is written by a different author than the builder, with its own evaluator. It reads
the design and the invariants (D01–D80) and checks them over a data folder, an answer or a coverage document. It imports nothing
of the package, no regular expression module and no `re` is applied to rule or event content. The library imports it: every real
write is checked before it is kept (the hook refuses, exit 1, with the checker's reasons and writes nothing, only for a hard
problem the write would ADD), `detect check` runs it, and every `--json` answer in the tests, every coverage document the library
prints, passes through `check_answer` and `check_coverage` (`tests/test_two_evaluators.py` holds the two evaluators to one answer).

### 14.2 Leaf-mutation

For every scenario, a mutation is a single change to the input (a dropped field, a wrong type, a hostile string,
an unknown word, a duplicate ID). Each mutation must produce a specific, expected outcome (refused, degraded with
a note, cut). The mutation names the invariant it tests.

### 14.3 Independent oracle and fuzz

`tests/oracle.py` is a third statement of the state and trust properties, written by reachability over the records
alone, importing neither the package nor the checker. `tests/fuzz.py` generates input from a seed: valid records,
records with missing or wrong-type fields, hostile strings, unknown words, duplicate IDs. For each: the reader
never raises; the exit is 0, 1, 2 or 3; the oracle agrees. `DETECT_FUZZ=N` sets the count (default 300).

### 14.4 Scenarios with deliberate breaks

`data/scenarios/<name>/` holds invented scenarios. Each has input files and an `expect.toml` stating what should
happen. Scenarios include: `clear-to-detect`, `hostile-text`, `empty-intake`, `duplicate-intake`, `stale-decision`,
`missing-reason`, `over-cap`, `unknown-severity`, `duplicate-id`, `model-content`, `superseded-record`, `review-due`,
`evasion-gap`, `awaiting-source`, `coverage-recompute`, `correlation-check`, `three-valued-eval` (a condition gives
`unknown` and the rule does not fire), `empty-logic-node` (an `all` or `any` with no children is invalid),
`over-limit-logic` (a rule over a limit is stored but uncounted), `event-over-limit` (an event over a limit makes
the fixture invalid), `inconclusive-fixture` (a `must_not_fire` fixture with `unknown` root is inconclusive, not passing).

### 14.5 Bounds

Text cap: 1000 characters. List cap: 100 entries. Files per add: 100. Gap notes per record: 20. MCP text cap:
60,000 characters. MCP message cap: 1,000,000 bytes. MCP rate: 600 calls per minute.

### 14.6 Temp-folder hygiene

Tests create temporary data folders, run commands, check results, and remove the folder. No test leaves files
behind. No test reads from or writes to the user's home folder.

## 15. Risks

- **False coverage.** A rule with passing fixtures is not proof of detection in production. Coverage counts only
  rules that meet all conditions; `uncounted` rules are visible.
- **Authority drift.** An authority record says one thing, practice does another. Mitigation: review dates, computed
  state, the `gaps` command.
- **Content staleness.** Detection content changes but DETECT records are not updated. Mitigation: `replaces` field,
  gap notes, `review-due` flag.
- **Model-drafted logic.** Wrong field names or logic. Mitigation: `drafted` is a lead, never advice; person gate.
- **Telemetry gaps.** A rule with no source is `awaiting-source`; if nobody collects the data, the rule never fires.
  The gap is stated, never hidden.
- **Stale decisions.** A record is changed after a decision was written. The decision's `target_sha256` no longer
  matches; the decision counts for nothing and is reported as stale.
- **Private overlay leakage.** Role bindings or caution rules may contain sensitive information. Mitigation: the
  overlay is kept outside every repository, as the family convention requires.
- **Correlation complexity.** Combining signals across rules and time is hard to test with fixtures alone. Start
  simple, expand after real use.
- **Scope creep into deployment.** DETECT says what and why; the binding says how here; an executor installs it.

## 16. Deferred

- Authenticated decision records (the host's work; until then, decisions are `stated`).
- Automatic staleness detection.
- Multi-tenant rule sets.
- A web interface.
- Integration with CASE's publish gate.
- A scheduled review agent.
- Correlation evaluation over event sequences.
- Entity risk scoring as data.
- Engine-specific adapters and per-engine field mappings.
- Per-engine expressibility checks.
- An importer for the earlier material's rule format.
- A `detect-proposal/1` record.
- Regular expressions and wildcards in rule logic.
- Fetching a library's catalogue: these slices only read snapshot files a person or the host supplies.

## 17. Settled points

The builder made 24 design points while building and the independent checker 20 while it was written; the reconciliation folded them
into this one table. Where the texts were silent or contradicted each other the reading below is the design; `docs/decisions.md`
("Rulings of the reconciliation", K1 to K20) says who was wrong, and each ruling has a test in `tests/test_rulings.py`. The last
column names the side that had to change: L the library, C the checker, D the design text, none where both read it alike.

| Point | Settled reading | Changed |
|---|---|---|
| Versions and paths (design 1.10) | a rule, fixture or correlation is the file `<id>@<version>.json` with an integer `version` of 1 or more; the highest version is live, the earlier ones `superseded`; a record that names another id in `replaces` supersedes every version of it; only the LIVE version of a record says what it replaces; a record naming itself is a note; a cycle is a hard problem; a `replaces` naming nothing stored is a gap (family ruling 4). A bare id means its highest version. | C |
| Which fixtures run for a rule | the fixture's `rule_id` (K8); the rule's `fixtures` list names them and is checked for gaps (a name matching no stored fixture, a fixture whose `rule_id` is another rule, a live fixture no version lists: gaps and notes); a name matches by key, id, file name or `fixtures/` path | C |
| Hashes | family ruling 1 over the keys the schema defines (K1): the tables of section 1 list `version`, `review_date` (rule), `replaces` (fixture) and the reference keys; an undefined key is a note and changes neither hash | D, C |
| Request status and closure | derived, never stored (K2); `request-close` is an `approve` decision on a request; `approve` and `reject` close one too | D, C |
| Approval | needed to count (K3) | L, C, D |
| The winning decision | the non-stale one with the later `date`, then the higher DEC number; an unknown decision word counts for nothing and is noted; an invalid date sorts before every real one | D |
| Decision targets | a rule version or a request; the library accepts a fixture or a correlation too and the checker notes it (K19); a decision naming a decision or an unstored record is hard | none |
| Validity and limits | K7: a limit passed anywhere is `over-limit`, else the first problem is `invalid`; every position counts for depth; the walk is iterative and stops at the first limit | L, C |
| Operator details | `exists` takes no `value`; `case` must be true or false; an `in` list holds texts and integers, mixed is valid, empty is valid and never matches, a float, boolean, list or null entry is invalid; an integer field against a list of texts is `false`; an empty field name, a key the node does not take, a missing `value` and a value of another type are invalid | C |
| Text comparison | simple lower-casing of the one-line reading (NFKC, format characters out, white space folded, other controls out, stripped) of both sides; `case: true` compares the texts as they are; each text is read once per evaluation | C |
| Event limits | 64 KiB of compact UTF-8 JSON, depth 8 (the event is level 1, every nested table or list one more), 500 keys in all; R7 overrides the cut of 200 fields; an absent, non-table, over-limit, non-finite or lone-surrogate event is `invalid` (K15), and `evaluate` itself refuses such an event (unknown, one reason) | C, L |
| Evaluator result | `result` is true, false or unknown, `fired` only for true; the two evaluators are compared on those two, whatever each prints (K6); `reasons` lists each unknown condition and the conditions that decided, at most 50, past that the first 49 and `cut: N more reasons`; the wording of a deciding reason is not compared | none |
| Per-fixture words | `met`, `not-met`, `inconclusive`, `invalid`; an unknown root is `inconclusive` for every expectation (K9); `invalid` is an event that is absent, over a limit or not a table | L |
| The `fixtures` word | K10: `fail`, `pass` or `missing` as 8.3 says | L, C |
| The one reason | the order of 5.2; superseded versions are listed (K4); `not approved` comes last; a rule awaiting its source is only under `awaiting_source` | C, L |
| Techniques | only technique-shaped tags (`T` and four digits, optionally `.` and three), upper-cased, are rows; no roll-up of a sub-technique; `covered X` matches any tag exactly, case aside, and keeps an unknown technique as text (`(empty)` for none) | none |
| `generated`, row caps | `generated` is the `--as-of` date or null (nothing reads a clock) with a note; a list of more than 200 rows is cut and counted (`cut:`, exit stays 0 for a limit of rows) | none |
| Evasion gaps | K9 (5.3) | L |
| Correlation check | an answer (exit 0, `result: pass` or `fail`, each check listed), not exit 1; the checks of 6.1 plus 2 to 20 rules and every score naming a rule of the correlation; a window, score or threshold out of range is a failed check, never a refusal (K14); a correlation never counts for coverage | C |
| Wrong-typed numbers | a `window_seconds` or `threshold` that is not a whole number is read as absent: the default with its `defaults` row and the gap `wrong type: ... read as missing` (K11) | L |
| Intake odds | a missing or invalid id is made from the file's name with a gap note; TOML dates and times are stored as ISO text; a non-finite number and every float are stored as null with a gap note, because a record holds no float (K12); a lone surrogate becomes U+FFFD; a file nested deeper than 200 levels is unreadable | L |
| `review_date` | an optional date on a rule; with `--as-of` a later date gives `review-due` and a gap; `lapsed` has no record here and is not built | D, C |
| Exit 3 on a cut text | an answer with a `cut:` note is exit 3; a limit of rows is `cut: true` with the rest counted and stays exit 0 | none |
| The checker hook | called once per write with the folder as it would be and as it is; only the hard problems the write would add refuse it | L |
| The overlay | `detect/sources.toml`, private rules, fixtures and correlations, snapshots: added caution only; a private rule cannot be decided here, so it is `not approved` and never counts; a private fixture can only make a public rule fail; the checker does not read the overlay | L |
| The danger screen | applied to every text of a record that is shown, event and logic values included; a text such as a long run of letters is withheld as `obscured`, a 64-digit hexadecimal text is not | none |
| Sources | matched by the one-line reading with case folded (K13); a rule with no source is awaiting when a list is given; with `--sources` and a private list both given a source must be in both | C |
| Stored record size | at most 1 MiB (the family's limit) | none |
| References | a rule holds one `catalogue` and one `item_sha256`; the entries of that library are checked against its snapshot, the first against `item_sha256`; entries of another library are not checked and say why in `defaults`; a snapshot with the same content hash that lacks the item is hard, with another content hash it is stale | none |
| Design contradictions kept as notes | a stored text over its cap is hard (it should have been cut with a note); a date is not a clock time, a clock time in an answer text is hard; a float in an event is the wrong type for a numeric operator and is stored as null | none |
| Nothing flag-shaped is required to be detected | a logic value or a `must_fire` event text shaped like a regular-expression flag or a command line is a note | none |
| What the checker does not read | the danger screen's rows, the private overlay and the library's code; intake commands are not run | none |
| `describe` and `catalogue` | bare documents (`library-describe/1`, `library-catalogue/1`), not answers; the checker reads both (`check_answer`); the trust words in `describe` are exactly skeleton, drafted, reviewed, tested | none |

## Family rulings that hold here

These were settled while the sibling libraries were built and reconciled. They hold in this design wherever it is silent,
and they override it where it says otherwise.

1. **One hash rule.** A record's `content_hash` is the SHA-256 of the canonical JSON (keys sorted, separators `,` and `:`,
   UTF-8, no floating-point number) of every key the record's schema defines EXCEPT `content_hash`. A decision binds to the
   SHA-256 of the canonical JSON of every key the schema defines, `content_hash` included. A key the schema does not
   define changes neither hash and is reported as a note. No other definition is accepted by the checker.
2. **One-line text.** Before a text is stored: NFKC, format characters removed, white space (tab and newline included)
   folded to one space, other control characters removed, stripped, cut at its cap with a note. A stored one-line text that
   holds a tab, a newline, a control or a format character is a hard problem. A body file is multi-line: it is checked for
   size, encoding, its hash, and control or format characters other than newline.
3. **A text that imitates the placeholder** `[withheld: ...]` is itself withheld as `obscured`.
4. **A reference to a record that is not stored is a gap,** stated with exact wording, and the record is still stored. Only a
   cycle (in `replaces` or any parent chain) and a decision naming a record that is not stored are hard problems.
5. **An unknown word of a vocabulary is kept with the stated default and a note.** It is never a hard problem and never a
   refusal. A missing optional key reads as its default with no note.
6. **Gap notes and defaults are stored** on the record as optional `gap_notes` and `defaults` lists, so a reader of the
   record sees why something is unchecked or defaulted. Absent reads as empty.
7. **Nothing reads a clock.** A writing command takes `--date`; a read that judges dates takes `--as-of`; without `--as-of`
   nothing is judged against a date and the answer says so in `notes`.
8. **Without `--data` a writing command is a dry run** over the shipped invented examples: it prints what it would store and
   writes nothing. With `--data` the folder must already exist.
9. **Every write is checked before it is kept.** The independent checker runs over the folder as it would be; a hard problem
   the write would add refuses it (exit 1, the reasons shown, nothing written). A folder that is already damaged can still
   be written to. Records are written once, atomically, and never overwritten.
10. **Exit codes of a read.** 0 when whole; 3 when something is left out, cut, stale or the folder is damaged; a list of
    gaps alone is exit 0. A person's bad argument is exit 2. A cut note makes the answer `cut: true` and is counted.
11. **A stated decision is always shown with the word "stated"** and the sentence that it is a claim written in a file. A
    winning decision is the non-stale one with the later `date`, then the higher DEC number.
12. **The shipped examples are made by running the library** and compared byte for byte in a test; the scenarios' deliberate
    breaks are refused by the independent checker, which is the oracle of the fuzz.
13. **Sample addresses are in the documentation ranges only,** in tests as much as in data.

## Questions for the owner

Each question states the default used unless told otherwise.

1. **Should `detect add` accept a directory of TOML or JSON files as well as individual files?** Default: no,
   only individual files are accepted. A directory is an error (exit 2).
2. **Should the reference check on a record default to unchecked when no catalogue is supplied?** Default:
   yes, `references_checked` is `false` and a `defaults` row says why.
3. **Should `detect gaps` list records past their review date, lapsed authorities, or both?** Default: both.
   Records past their review date are listed as gaps; lapsed authorities are listed as gaps.
4. **Should the MCP server support a `detect_add` tool?** Default: no. Add is a CLI-only command because it writes
   records and a person should be at the keyboard.
5. **Should `detect approve` and `detect reject` be idempotent?** Default: yes. Approving an already-approved record
   exits 0 with a note; rejecting an already-rejected record exits 0 with a note.
6. **Should the `severity` field be settable after intake?** Default: no, it is set at intake. Changing it requires
   writing a new record, which is a person's action outside DETECT's commands.
7. **Should `detect coverage` include records with no decision?** Answered by the reconciliation (K3): a rule with no standing approval is listed under `uncounted` as `"not approved"` and never counts.
8. **Should `detect correlation-check` also verify that the correlation's rules have passing fixtures?** Default:
   no, it only checks that the rules exist and are live; fixture checking is the coverage command's job.
