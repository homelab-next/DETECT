# DETECT: decisions

Date: 2026-12-08. These override the outline where they differ. The design (docs/design.md) is built on them.

- Package `detectlib`, command `detect`, token `detect`. Python standard library only. Apache-2.0. The library holds and checks detection CONTENT
  and states coverage. It deploys nothing, contacts no system and reads no live events: an executor or a person installs rules elsewhere.
- Records. A record is written once as `<id>@<version>` with an integer `version`; a change is a new version; the highest is live, earlier ones
  `superseded`. `detect-rule/1` (ID `det.<slug>`): title, summary, `attack` (technique, tactic, group or software IDs: tags only), `severity`,
  `logic`, `telemetry` (the `source` kind in generic words, the event class, the fields the logic reads), `triage` (what the alert means, benign
  look-alikes, first READ-ONLY checks, when to open an incident, pointers to `hunt:<id>` and `clear:<id>` items, never copied content),
  `fixtures` (names of its fixture files). `detect-fixture/1`: one example event in the generic event shape with `expect`: `must_fire`,
  `must_not_fire` or `evasion`, and a one-line reason. `detect-correlation/1` (ID `corr.<slug>`): the rules it combines, the entity field they share,
  the time window in seconds, a score per rule and the threshold. `detect-request/1` (ID `DRQ-NNNN`): a request for a new or changed rule, from a
  LEARN proposal, a HUNT gap, a CLEAR undetected technique or a person: technique, why, source reference. `detect-decision/1` (`DEC-NNNN`): a person
  approves or rejects ONE rule version or closes a request, bound to its hash.
- The rule logic is the library's OWN small portable subset, fully defined in the design so a checker can evaluate it: a tree of `all`, `any`, `not`
  over field conditions; a condition is a dotted field name, an operator (`equals`, `contains`, `startswith`, `endswith`, `in`, `exists`, `gte`,
  `lte`) and a value; text comparison is case-insensitive unless `case: true`; NO regular expressions and no wildcards in the first slices (they
  are deferred: a hostile pattern must never be able to stall the evaluator); limits on depth, conditions and value length, each stated.
  The earlier material's rule format is NOT read by these slices: an importer is deferred.
- The library has a pure REFERENCE EVALUATOR: `evaluate(rule, event) -> fired or not, with the conditions that decided`. It runs only on fixture
  events stored in the data folder. A missing field is not a match and is reported. It is deterministic and bounded.
- Coverage is DERIVED, never typed: `detect coverage [--sources FILE] [--as-of D]` prints `detect-coverage/1`. A rule COUNTS only when it is live,
  has at least one `must_fire` and one `must_not_fire` fixture, and every one of them gives the expected result; otherwise it is listed under
  `uncounted` with the exact reason. An `evasion` fixture that does not fire is listed under `evasion_gaps` and never changes coverage. A rule whose
  telemetry source is not in the supplied sources list is `awaiting-source`: listed apart, never counted. Coverage is per technique: the rules that
  count for it. Tags alone never count.
- States, derived on every read, nothing computed stored: `draft`, `approved-stated`, `rejected-stated`, `superseded`; beside the state the derived
  check result `fixtures: pass | fail | missing`. Trust status words are only skeleton, drafted, reviewed, tested; passing fixtures is NOT `tested`
  (that word waits for an authenticated record of a run against real telemetry, not built in these slices).
- Correlation in these slices is a checked DEFINITION only (the rules exist and are live, the entity field is in each rule's telemetry fields, the
  window and scores are within limits); evaluating a correlation over event sequences is deferred.
- Intake: `detect template rule|fixture|correlation|request` prints a TOML template; `detect add FILE...` reads TOML or JSON as hostile input; only
  an unreadable file is turned away. A `<token>:<id>` pointer is checked against a catalogue snapshot with the snapshot rule of LEARN's design, section 4.6.
- Answers for the neighbours: ASSESS asks "is technique T covered" and gets the counted rules or the reason there are none; CLEAR's undetected
  techniques and LEARN's proposals come in as `detect-request/1`; PUBLISH reads `detect-coverage/1`.
- Public content: invented rules and events only; no command lines, no product or engine names, no real indicators, addresses in documentation
  ranges only. Compiling rules for a real engine, per-engine field mappings and per-engine expressibility are DEFERRED to a later stage.
- The private overlay (the family's one private repository; DETECT reads only its `detect/` subfolder): the sources list, organisation rules,
  catalogue snapshots: added caution only. Real rules live in the owner's data folder (`--data DIR`).

## Rulings made while reviewing the design draft (the design cites them as R1 to R9)

- R1: Three-valued evaluation. A condition gives `true`, `false` or `unknown`. A missing field, a field of the wrong type for the operator, or a
  value of the wrong type gives `unknown` with a reason (never `false`). `not(unknown)` is `unknown`. `all` is `false` if any child is `false`,
  else `unknown` if any child is `unknown`, else `true`. `any` is `true` if any child is `true`, else `unknown` if any child is `unknown`, else
  `false`. A rule FIRES only when its root is `true`; `unknown` does not fire and is reported with its reasons. Give the truth tables. Say why:
  a rule that says "not X" must not fire on an event that simply lacks the field.
- R2: A fixture expectation is met only by a definite result: `must_fire` needs root `true`; `must_not_fire` needs root `false` (an `unknown` root does
  NOT meet `must_not_fire`: the fixture is listed as `inconclusive` and the rule is `uncounted` with the reason `"a fixture is inconclusive"`);
  `evasion` is listed under `evasion_gaps` unless the root is `true`.
- R3: An `all` or `any` with no children is INVALID, not vacuously true or false: a rule whose logic has an empty node, no condition at all, an
  unknown node kind or operator, a non-text field name, or a value of a JSON type the operator does not take is stored (nothing honest is refused)
  but is `logic: invalid` with the exact reason, is never evaluated and is always `uncounted`.
- R4: Nothing is ever truncated to fit a limit: a rule over a limit (depth over 10, more than 50 children in one node, more than 200 conditions in
  all, a value or field name over 1000 characters, an `in` list over 200 entries) is stored whole but is `logic: over-limit` with the exact reason,
  never evaluated, always `uncounted`. Remove every "truncated" wording for rule logic.
- R5: Values are JSON values, not strings to parse: `in` takes a JSON list of texts or numbers; `gte` and `lte` take a JSON integer and compare only
  with a JSON integer field (a float, a boolean or a numeric text is the wrong type: `unknown`); `equals` compares text with text
  (case-insensitive unless `case: true`) or integer with integer, and a text against a number is the wrong type; `exists` takes no value and is
  `true` when the field is present with any value, `false` when absent (the one operator that is never `unknown`).
- R6: Field lookup is EXACT: a dotted name is split at `.` and followed through nested objects with exactly matching keys (same case); a list on the
  path, or a non-object, is the wrong type: `unknown`. Case-insensitive text comparison is simple lower-casing of both sides after the one-line
  reading; say that it is not locale-aware.
- R7: An event (fixture) is bounded too: at most 64 KiB as stored, depth 8, 500 keys in all; an event over a limit makes that fixture `invalid` and the
  rule `uncounted` with the reason.
- R8: The evaluator's result is `{result: true|false|unknown, fired: bool, reasons: [...]}`, where `reasons` lists each condition that was `unknown`
  or that decided the result, capped at 50 with a counted cut. Its cost is bounded by (conditions) x (value length + field value length): state it.
- R9: Invariants: add ones for R1 to R7 (a rule with invalid or over-limit logic is never in the counted list; a counted rule's every must_fire and
  must_not_fire fixture recomputes to the expected definite result with the checker's own evaluator; coverage holds no technique whose only rules
