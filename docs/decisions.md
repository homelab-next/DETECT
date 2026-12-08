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
  has at least one `must_fire` and one `must_not_fire` fixture, every one of them gives the expected result AND it is `approved-stated` (K3); otherwise it is listed under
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

## Rulings of the reconciliation

Made 2026-12-08 when the library (stages A and B, with its reference evaluator), the independent checker (`detectlib/lint.py`, with
its own evaluator), the shipped examples and the design were set side by side. The design is amended where these say so (section 17
is the one table of the settled points); `docs/notes.md` says who was wrong in each. Each has a test in `tests/test_rulings.py`.

- K1. A `content_hash` is the SHA-256 of the canonical JSON of every key the schema defines except itself; the keys the builder kept (`version` on rules, fixtures and correlations, `review_date` on rules, `replaces` on fixtures) are schema keys and are in the design's field tables. The checker's key lists were short of three of them; the design had left them out.
- K2. A request's status (`open` or `closed`) and the decision that closed it are derived, never stored; a stored `status` or `closed_by` on a request is a computed field and a hard problem. The design (1.4) and the checker, which expected both, were wrong.
- K3. APPROVAL IS NEEDED TO COUNT. A rule counts toward coverage only when it is live, its logic is valid, its fixtures pass AND it is `approved-stated`. A rule that passes and is not approved is listed under `uncounted` with the exact reason `"not approved"`, the last reason looked at. `covered TECHNIQUE` names only approved-stated rules and says in words that the approval is a claim written in a file. Library and checker both counted without approval and were changed, with the design (1.6, 5.1, 5.2, Q7) and the examples. A private rule cannot be decided here, so it never counts.
- K4. A superseded version is listed under `uncounted` as `"superseded by <key>"`, because "live" is a condition of counting and every rule that fails one is listed (5.1). The checker left superseded versions out and was wrong.
- K5. Only the live version of a record says what it replaces. The checker followed the `replaces` of every version and was wrong.
- K6. The two evaluators are compared as true, false or unknown, and on `fired`, whatever each prints. Both bound the event: an event over a limit gives unknown with its reason in either. The checker's evaluator did not check the event and folded case with plain `lower()` where the design says the one-line reading first (R6, 2.2): it was wrong; it also let a non-finite number pass in an event.
- K7. When a rule's logic is both invalid and over a limit, a limit passed anywhere makes it `over-limit` (the first limit met in a pre-order walk gives the reason), else the first problem makes it `invalid`. Every position of the tree counts for depth. `exists` with a `value`, a `case` that is not a boolean, a key the node does not take, an empty field name, and an `in` entry that is not a text or an integer (a float included) make the logic invalid. The library let the first problem decide, the checker let invalid win and ignored unknown keys, an empty field name and float entries: both changed.
- K8. A fixture belongs to the rule its `rule_id` names (every version of it); the rule's `fixtures` list is checked for gaps and does not link. The checker linked by the list and was wrong.
- K9. An unknown root is `inconclusive` for every expectation, so `a fixture is inconclusive` is the reason a rule with an unknown `must_fire` shows (the library said `did not fire`). The order of the reasons is: superseded, no logic, invalid or over-limit, no fixtures, an invalid fixture, no `must_fire`, no `must_not_fire`, a `must_fire` that did not fire, a `must_not_fire` that fired, an inconclusive fixture, not approved. An evasion fixture that is not met is a gap for every live rule not awaiting its source, whether its logic is valid or not (the library listed none for an invalid rule).
- K10. `fixtures: missing` covers a rule with no fixtures or lacking one of the two required kinds; `fail` is a `must_fire` or `must_not_fire` fixture not met, or any fixture invalid; else `pass`. The checker called a rule with invalid logic and only an evasion fixture `fail`.
- K11. A `window_seconds` or `threshold` that is not a whole number is read as absent: its default and its `defaults` row, with the gap `wrong type: ... read as missing`. The library stored null and the checker refused it.
- K12. A record holds no floating-point number (contract part 9): intake reads every float, finite or not, as null with a gap note. The library stored floats.
- K13. A source is matched by the one-line reading with case folded; a sources file is `{"sources": [texts]}` and a bare list counts as not supplied. The checker compared exactly and accepted a bare list.
- K14. A correlation whose window, score or threshold is out of range is stored and fails `correlation-check`: nothing honest is refused. The checker treated it as a hard problem and was wrong; it is now a note.
- K15. A fixture with no event, or an event that is not a table, is stored and `invalid` (a note), never a hard problem. The checker refused it.
- K16. R7's limit of 500 keys in an event stands (it overrides the 200 of 4.6). The reasons of an evaluation are capped at 50, past that the first 49 and `cut: N more reasons`; their wording is not compared between the evaluators. The checker's cut wording was changed to the library's.
- K17. Every real write is checked by the checker before it is kept (`detectlib/checkhook.py`): the folder as it would be is checked, and a hard problem the write would ADD refuses it (exit 1, the checker's reasons, nothing written); a damaged folder can still be written to. `detect check` runs the checker as a command (exit 0 clean, 3 notes, 1 a problem, 2 unreadable). A record's file name is shown without `.json` in the library's text, because `det.x@1.json` reads as an e-mail address.
- K18. `describe --json` and `catalogue --json` are bare documents; the checker reads both. A `test` answer is `data.rules[]` with each rule's `results[]`; the checker reads it.
- K19. A decision targets a rule version or a request; the library also writes one on a fixture or a correlation and the checker notes that. A decision on a record that is not stored is hard.
- K20. Every coverage document the library prints equals the checker's derived coverage in substance (techniques and their rules, each uncounted rule and reason, awaiting-source, evasion gaps and their reasons, sources); the shipped examples are made by running the library and check with no problem.
- Invariants D76 to D80 are added for K3, K4, K2, K12 and K6.
