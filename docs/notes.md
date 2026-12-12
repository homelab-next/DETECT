# DETECT: notes from the build

**Reconciled 2026-12-08.** The builder's 24 points and the checker's 20 below were folded into one table, `docs/design.md` section 17, after the
library and the checker were set side by side; where a point here differs from that table or from `docs/decisions.md` ("Rulings of the
reconciliation", K1 to K20) the table and the rulings hold. The last section of this file says who was wrong in each.

## Design points settled while building

Where `docs/design.md` is silent, contradicts itself or cannot be built as written, the cautious reading was built. Each point is
listed here; the design is not edited. `docs/decisions.md` (R1 to R9) overrides the design, and the family rulings at the end of the
design override the rest of it.

1. **(Overruled by K3: approval is needed to count.) Counting did not wait for an approval.** Design 1.6 says "only `approved-stated` rules are counted"; decisions.md says a rule
   counts when it is live, its logic is valid and its fixtures pass. The decisions override: the state is shown beside every counted
   and uncounted rule (`get`, `list`) and a decision never changes what counts. A reader who wants approved rules only filters
   `list --state approved-stated`.
2. **Versions.** decisions.md writes records as `<id>@<version>`; design 1.10 names files `det.<slug>.json`. Built: a rule, fixture or
   correlation is the file `det.<slug>@<n>.json` (`fix.`, `corr.` likewise); `detect add` gives it the highest stored version plus one
   (a `version` key in an input file is ignored and said); the highest version is live, the earlier ones `superseded`. A record
   is shown and decided by its key (`det.x@2`); a bare ID (`det.x`) means its highest version. A decision on a rule version
   is bound to that version's hash, so a new version starts as `draft`. Requests and decisions stay `DRQ-NNNN` and `DEC-NNNN`.
3. **Which fixtures belong to a rule.** The link is the fixture's `rule_id` (an ID without a version: every version of the rule is run
   against it). Only the live version of a fixture is run. The rule's own `fixtures` list names fixture IDs and is not what links
   them: a name that matches no stored fixture is the gap `rule names missing fixture X`; a fixture whose `rule_id` names no stored
   rule is the gap `fixture names missing rule X`.
4. **The hashes (family ruling 1).** `content_hash` is over every key the schema defines except itself; a decision binds to the hash of
   every key, `content_hash` included. Because `content_hash` covers the ID, the version and the date, the same content added twice
   is found as a duplicate by a separate in-memory digest of the content a person gave (not stored), compared with the
   highest version of the same ID (a request: with every stored request).
5. **A request's `status` and `closed_by`** are in design 1.4 but a record is written once and nothing computed is stored (D10), so
   both are derived: a request is `closed` when a decision on it counts. `request-close` is an `approve` decision on a request (with an
   optional reason); `approve` and `reject` also close one. `request-close` on anything but a request is refused.
6. **The evaluator's result.** `result` is the text `"true"`, `"false"` or `"unknown"` (JSON has no third value); `fired` is a boolean.
   `reasons` lists, in tree order, every condition that was unknown and the conditions that decided the root (for a false `all` the
   first false child's; for a true `any` the first true child's; for a true `all` or a false `any` every child's). A deciding reason
   reads `<field> <op>: true|false`. At most 50 entries: past that, the first 49 and a last `cut: N more reasons`, N counting what is
   left out. An invalid or over-limit logic, or an event over a limit, is not evaluated: the result is unknown with the one reason.
7. **What is invalid and what is over a limit.** The tree is walked once, a node before its children, children in order; the first problem
   met decides, so a rule with an empty node before a node over a limit is `invalid`, the other way round `over-limit`. Over the
   grammar of R3, built cautiously as invalid: a key a node does not take (a typo like `feild`), an empty field name, `exists` with a
   value, a `case` that is not true or false, a condition with no `value` where one is needed, `in` with an entry that is not a text
   or an integer (a float, a boolean, a list, null), a `contains`, `startswith` or `endswith` value that reads as nothing (empty,
   white space or invisible characters only: it would be found in every text). An empty `in` list is valid (it is false for any definite field). Mixed text and
   integer entries in one `in` list are valid. No `logic` at all (absent or an empty table) is `invalid` with the reason `no condition
   at all` (the uncounted reason is `rule has no logic`).
8. **The one-line reading in comparisons.** Case-insensitive comparison is simple lower-casing of the one-line reading of both sides
   (NFKC, format characters out, white space folded, control characters out, stripped). A `case: true` comparison compares the
   texts exactly as they are, with no reading: the reading is part of the case-insensitive rule of R6. Each text is read once per
   evaluation (cost: conditions times value length plus field length).
9. **Event limits (R7)** are counted this way: the table is level 1 and every nested table or list one more (so `{"a": [[x]]}` is level
   3); the keys are every key of every nested table; "64 KiB as stored" is the compact UTF-8 JSON of the event. R7 overrides design 4.6's
   cut of 200 event fields: an event is stored whole and judged on every read. A fixture with no event, or an event that is not
   a table, is `invalid` (`fixture has no event`, `event is not an object`).
10. **Fixture and rule results.** Per fixture: `must_fire` is `met` on a true root, else `not-met` (an unknown root too: it did not
    fire); `must_not_fire` is `met` on false, `not-met` on true, `inconclusive` on unknown; `evasion` is `met` on true, else `not-met`;
    an event over a limit or absent is `invalid`. A rule whose logic is not valid is never evaluated: its fixtures are `inconclusive`
    with the logic's reason. Per rule, `fixtures` is `fail` when any `must_fire` or `must_not_fire` fixture is not met, else `pass`
    when both kinds are there, else `missing` (so a rule with only a firing example is `missing`, the design being silent on it).
11. **The one reason.** A rule that does not count has one reason, the first that holds in the order: superseded, no logic, invalid or
    over-limit logic, names no fixtures, an invalid fixture, no `must_fire`, no `must_not_fire`, a `must_fire` that did not fire, a
    `must_not_fire` that fired, an inconclusive fixture. A superseded rule version is listed under `uncounted` (`superseded by
    det.x@2`) because design 5.1 makes "live" a condition of counting and says every rule that fails one is listed. A live rule whose
    source is not in the sources list is `awaiting-source` and is not also listed as uncounted. Rules are named in coverage by
    key (`det.x@2`).
12. **Techniques.** `counted` is keyed by the technique-shaped tags (`T` and four digits, optionally `.` and three) of the counted
    rules, upper-cased; a tactic, group or software tag is a tag and is not a row. `covered X` matches any tag, exactly (case aside):
    a sub-technique does not cover its parent. An empty technique is kept as text too (`(empty)`).
13. **`generated`** of `detect-coverage/1` is the `--as-of` date, or null (nothing reads a clock) with a note. A cut of a row list (more
    than 200 rows) is counted.
14. **Evasion gaps** are listed for live rules whose logic is valid only (an invalid rule is never evaluated, so nothing is said of its
    evasion examples); the reason reads `evasion fixture did not fire: root false|unknown`.
15. **The winner** (family ruling 11): the non-stale decision with the later date, then the higher number, decides the state, `approve`
    or `reject`. Design 8.1's "some decision approves" is read this way.
16. **A correlation check** is an answer (exit 0, `result: pass|fail`, each check listed), not exit 1: a failed check of a definition is
    content, not a refusal. Checks: 2 to 20 rules; each rule exists and is live; the entity field is in each rule's telemetry fields;
    window 1 to 86400; scores 1 to 100 and each naming a rule of the correlation; threshold 1 to 100. A correlation never counts for
    coverage.
17. **Intake odds.** A missing or invalid `id` is made from the file's name (`My Rule.toml` gives `det.my-rule`) with a gap note. TOML dates
    and times are stored as their ISO text, a number that is not finite as null, a lone surrogate as U+FFFD, each said. A float is stored as
    it is (the canonical JSON prints it as Python does). A file nested deeper than 200 levels cannot be held whole by any reader and is
    unreadable, with that reason; below that, any logic or event is stored whole.
18. **`review_date`.** Design 8.1 speaks of `review-due` but no record has the date: an optional `review_date` on a rule was added; with
    `--as-of` a later date gives the flag and the gap; without it the answer says it was not checked. `lapsed` has no record to apply
    to here.
19. **Exit 3 on a cut text.** Following family ruling 10, an answer that carries a `cut:` note (a long text or list inside what is shown) is
    exit 3; a limit of rows (`--limit`, 200 rows) is `cut: true` with the rest counted and stays exit 0.
20. **The checker hook** takes one argument, the folder as it would be (the brief), so a folder that is already damaged cannot be told
    from the damage a write would add by the library: the checker, when delivered, must itself report only what the write adds. Until
    then the hook returns nothing and nothing is refused. There is no `breaks` module and the scenarios do not ask a checker to refuse
    deliberate breaks: both need the checker.
21. **The overlay** (`detect/`): `sources.toml`; private records in `rules/`, `fixtures/`, `correlations/`; snapshots. With `--sources` and a
    private list both given a source must be in both. A private fixture can only make a public rule fail: it never supplies a missing
    `must_fire` or `must_not_fire` kind. A private key that a public record also holds leaves both out, with a note. A decision on a
    private record is refused here. See `docs/context.md`.
22. **The danger screen** is applied to every text from a record that is shown, event values and rule values included; a text such as a long
    run of letters is withheld as obscured, a 64-digit hexadecimal text is not. The shipped examples show none withheld.
23. **Sources** are matched by lower-casing the one-line reading of the source word (exact otherwise). A rule with no source stated is
    awaiting-source when a list is given.
24. **A stored record is at most 1 MiB** (the family's limit), so the worst stored rule holds about a million characters of values.

# DETECT: notes on the independent checker

The checker is `detectlib/lint.py`. It was written from the decisions, the design and the family rulings alone, with its own
evaluator. A hard problem is raised only where the decisions, the design or a family ruling clearly say so; everything else is
a note.

## Checker: invariants and how each is checked

Each D-number of the design (D01 to D75) is checked over the stored records, over an answer document, over a coverage document,
or is not checkable by this checker, with the reason. A line may have two kinds.

| D | checked | how |
|---|---|---|
| D01 | records | id shape by hand-written character tests (no regular expression); uniqueness by the (id, version) key |
| D02 | records | as D01 |
| D03 | records | as D01 |
| D04 | records | as D01, four digits or more |
| D05 | records | as D01, four digits or more |
| D06 | records | recomputed from the defined keys except content_hash (family ruling 1) |
| D07 | records | as D06 |
| D08 | records | as D06 |
| D09 | records | as D06 |
| D10 | records | a top-level key state, trust_status, logic_status, fixtures_result, fixtures_status or coverage is hard |
| D11 | answer | a state beside an `id` equals the derived state; a bare rule id is read as its live version |
| D12 | records and answer | a decision's target_sha256 recomputes over every defined key of the target; a mismatch is a stale note; a target not stored is hard |
| D13 | answer | a stated state or a shown decision needs the word `stated` in the notes; `approved` and `rejected` as a state are hard |
| D14 | records | the command's arguments are not seen, but the record must hold `by`, `date` and, for a reject, a reason (hard) |
| D15 | answer | trust shown as reviewed or tested is hard; in a record a trust_status key is hard (D10) |
| D16 | not checkable | intake is a command; the checker sees only what was stored, so a refused file leaves no trace |
| D17 | not checkable | intake exit codes are behaviour; the stored result (a readable file kept) is only seen as a record |
| D18 | records | a gap note holding a control character, a newline or more than 1000 characters is hard; any text over the cap is hard |
| D19 | records | a stored text that is not equal to its one-line reading is a note; with a tab, newline or control character it is hard (D34) |
| D20 | not checkable | the danger screen's rows are not read; only a text imitating the placeholder `[withheld: ...]` is noted (family ruling 3) |
| D21 | answer | a traceback in an answer text is hard |
| D22 | answer | no path, host, user or clock time is checked in a text; the checker itself is deterministic (tested); other determinism needs two runs |
| D23 | records | created, date and as-of must be real YYYY-MM-DD dates; the `Z` time form is never required by a record |
| D24 | not checkable | describe reads no folder: a behaviour of the command |
| D25 | not checkable | an MCP tool list is not a record, an answer or a coverage document |
| D26 | not checkable | the overlay is not read by the checker |
| D27 | answer and records | a stale decision is a note in the folder check; the answer check needs the stated and stale notes, never a refusal |
| D28 | not checkable | an exit code of catalogue |
| D29 | answer | every envelope key is present with its type |
| D30 | answer | an ok-false answer has an error with a code and a message and the code is one of the contract's |
| D31 | answer | cut true needs data.more of 1 or more |
| D32 | not checkable | the library's imports are not read; the checker's own are tested by an AST test |
| D33 | records | a defaults row in wording the design does not give, one that does not match the stored value, or a missing optional key, is a note |
| D34 | records and answer | a stored text with a control or format character is hard; in event content, a note |
| D35 | answer | a path, the user, the host or a clock time in an answer text is hard |
| D36 | records | an id/version in two files is hard (D38); a cycle in replaces is hard; that a file is never edited later is not seen |
| D37 | records and answer | list caps (attack 50, fixtures 50, gap notes 20) are hard; an answer with a cut note but cut false, or more>0 with cut false, is hard |
| D38 | records | a second file of one id and version is hard |
| D39 | records | as D06 for every hashed kind; decisions bind, they hold no hash |
| D40 | records | references_checked true needs catalogue and item_sha256 (hard); with a snapshot each reference of that library must be an item |
| D41 | records | references_checked false with a catalogue object or an item hash and no row that says why is hard |
| D42 | records | no snapshot: a note that staleness is not known; a snapshot that moved on: a stale note |
| D43 | not checkable | no record field says a text is model-made, so a person's text cannot be told from it |
| D44 | not checkable | a behaviour of the coverage command |
| D45 | not checkable | no overlay is read, so no gate can be seen to be lowered |
| D46 | not checkable | the library's code is not read; the checker has none and an AST test says so |
| D47 | records | a rule over a limit is `over-limit` by validate_logic: noted (D67) and never counted |
| D48 | not checkable | an evaluator behaviour; the checker's own evaluator is tested for it and a test answer's per-fixture results are compared |
| D49 | not checkable | as D48 |
| D50 | coverage document | the document equals the derived coverage in substance; nothing is stored |
| D51 | coverage document | a counted rule must be live, valid, with both kinds, every one met; every uncounted rule is listed with a design-worded reason |
| D52 | coverage document | evasion_gaps equals the evasion fixtures that did not fire |
| D53 | coverage document | awaiting_source equals the live rules whose source is not in the sources list; none is counted |
| D54 | coverage document | a technique is counted only from a rule that tags it and is a technique-shaped ID |
| D55 | not checkable | template reads no folder: a behaviour |
| D56 | answer and records | a shown `fixtures` word equals the derived one; a stored fixtures_result is hard (D10) |
| D57 | answer | tested is never shown (D15); no record can hold it |
| D58 | records | rules exist and are live (gap notes), the entity field is in each rule's telemetry fields (note), window, scores and threshold in range (hard) |
| D59 | not checkable | deferred behaviour; no record is involved |
| D60 | records | notes only: a rule or must_fire event holding a flag- or command-line-shaped text is noted as not required to be detected |
| D61 | not checkable | evaluator behaviour: tested in tests/test_lint_evaluate.py; a test answer's results are compared (D73) |
| D62 | not checkable | as D61 |
| D63 | not checkable | as D61 |
| D64 | coverage document and answer | met only by a definite result: used by the derivation; a counted rule with an inconclusive fixture is hard (D73) |
| D65 | coverage document | as D52 |
| D66 | records | an invalid rule is noted with its reason; shown `logic` words are compared in answers; counting an invalid rule is hard (D72) |
| D67 | records | as D66 for over-limit; whether text was truncated before storage cannot be seen (D75) |
| D68 | not checkable | evaluator behaviour (values are JSON values): tested; a stored value of a wrong type makes the logic invalid (D66) |
| D69 | not checkable | evaluator behaviour: tested |
| D70 | records | a fixture event over 64 KiB, depth 8 or 500 keys is noted as invalid; its rule is uncounted with the reason (derivation) |
| D71 | not checkable | evaluator behaviour: tested, including the cap of 50 reasons and the timing bound |
| D72 | coverage document | a counted rule with invalid or over-limit logic is hard |
| D73 | coverage document and answer | a counted rule's every fixture recomputes with the checker's evaluator; a test answer's per-fixture results are compared |
| D74 | coverage document | a counted technique whose rules are only uncounted or awaiting-source is hard |
| D75 | not checkable | a record cannot show that a text was cut before it was stored; only the over-limit status (D67) is seen |
| D76 | coverage document | a counted rule needs a stated approval standing (K3); `not approved` is derived and compared |
| D77 | coverage document | a superseded version is never counted and is listed `superseded by <key>` (K4) |
| D78 | records | a stored `status` or `closed_by` on a request is a computed field (hard, D10) |
| D79 | records | a float anywhere in a stored record is hard (D06) |
| D80 | not checkable by the checker alone | the two evaluators and validators agree: `tests/test_two_evaluators.py` |

Beside the invariants, the checker raises: `FILE` (a file that cannot be read, a link, a file over 1 MiB, a key twice in one
JSON object), `SCHEMA` (a wrong schema word or a field of the wrong type) and `NOTE` lines (unknown keys, odd things, gaps).
Exit: 0 clean, 1 a hard problem, 3 only notes, 2 the folder cannot be read or an argument is wrong.

## Checker: design points

Each place the design is silent or contradicts itself, and the reading taken. A reading is a hard problem only where the
decisions, the design or a family ruling plainly say so.

1. **Versions against `replaces` and storage paths.** The decisions write a record once as `<id>@<version>` with an integer
   version and make the highest live; the design stores `rules/det.<slug>.json` and uses `replaces`. Reading: a rule file is
   `rules/<id>@<version>.json` and a rule without an integer version of 1 or more is hard. Other kinds may carry a version
   (then `<id>@<version>`) or none (then `<id>`). The highest version of an id is live, the others `superseded`. `replaces`
   of ANOTHER id also supersedes every version of that id; a `replaces` of the record's own id is not followed (versions say
   it). A cycle is hard, a target not stored a gap note (family ruling 4). Keys of states and coverage are `id@version`.
2. **Fixture names.** The design says a rule names "file names relative to the data folder" and gives fixtures an `id`.
   Reading: a name matches a fixture by id, by file name, by file name without `.json`, or by `fixtures/<file name>`. A name
   with no stored fixture is a gap note; a fixture whose `rule_id` is not stored is a gap note; a fixture that no version of
   its rule lists is a note.
3. **Approval is not needed to count.** Design 1.6 says only `approved-stated` rules are counted; the decisions list the
   conditions (live, valid logic, both fixture kinds, every one met) and stop. The decisions win: a draft or rejected-stated
   rule that meets them counts, and its state is shown in states. Only live (highest-version) rules are in coverage;
   superseded versions are not listed anywhere.
4. **Decision targets.** The decisions bind a decision to ONE rule version or request; design 1.5 also lists fixtures and
   correlations. A target that is not stored is hard; a bare id of a versioned rule is not a stored record (name `id@version`);
   a target that is a fixture or correlation is a note. A decision naming a decision is hard.
5. **Request `status` and `closed_by`.** Design 1.4 stores them; the goals and D10 say nothing computed is stored. They are
   defined keys (they are hashed) and read as claims: a stored `status` that disagrees with the closure derived from decisions
   is a note, never a hard problem.
6. **Winning decision.** Design 8.1's table says "every decision ... reject" for `rejected-stated`; family ruling 11 says the
   winning decision is the non-stale one with the later `date`, then the higher DEC number. Ruling 11 is used: the winner
   decides. An unknown decision word counts for nothing (note); an invalid date sorts before every real date.
7. **Hash definition.** Family ruling 1: record hash over every DEFINED key except `content_hash`; decision binds to every
   defined key with `content_hash`. The defined keys are the design's tables plus `version` and, for a rule, the intake keys
   `references_checked`, `catalogue`, `item_sha256`. An undefined key changes neither hash and is a note. A float anywhere in a
   record is hard (it has no canonical JSON), although `evaluate` itself takes a float and calls it the wrong type.
8. **`fixtures` word.** Design 8.3 has `missing` only for no fixtures at all, and `fail` for a wrong or inconclusive result.
   A rule with fixtures but without one of the two kinds fits neither; reading: `missing`. A rule whose logic is not valid,
   or that holds an invalid fixture, with fixtures: `fail`.
9. **Counting limits.** Depth counts every node level (a `not`, an `all`, an `any`, a condition), the root being 1; depth over
   10 means 11 levels. A tree that is both invalid and over a limit is reported `invalid` (the first problem of each sort is
   found in pre-order). The walk is iterative and stops when conditions pass 200, so a hostile tree is never walked whole.
10. **Operator details the design leaves open.** `exists` takes no value: a `value` key makes the node invalid. `case` must
    be true or false when present. An `in` value is a list of texts, integers or floats (R5 says "numbers"); a float entry
    never matches. Text and integer fields are compared with the entries of their own type, so an integer field against a list
    of texts is `false`, not `unknown` (a list is mixed by nature); any other field type is `unknown`. An empty `in` list is
    valid and never matches. An empty field name is a text and valid (it looks up the key `""`). Extra keys on a node are
    ignored.
11. **Text comparison.** "Simple lower-casing after the one-line reading" is read as `str.lower()` on both sides; an
    event is data and is not folded, so a stored event holding a tab or doubled spaces is compared as it is. `case: true`
    compares exactly.
12. **Reasons.** R8 caps `reasons` at 50 "with a counted cut". Reading: at most 50 entries; when more, the first 49 and a last
    entry `cut: N reasons not shown`. A condition that is unknown gives the design's wording (`missing field: f`,
    `wrong type: f expected text|integer|text or integer|object on the path`). A condition that decided gives
    `<op> <field>: true|false`. The result has exactly the keys `result`, `fired`, `reasons`.
13. **Event limits.** "64 KiB as stored" is read as the compact canonical JSON of the event alone (UTF-8), over 65,536 bytes.
    Depth counts every object and list level (the event itself is 1); keys are counted in every object. Design 4.6 says 200
    event fields per fixture at intake; R7 says 500 keys: R7 wins here, and an event over a limit is noted `invalid` (not hard:
    the fixture is stored, its rule is uncounted with `fixture <id> is invalid: <reason>`).
14. **Unknown `expect`.** Family ruling 5: kept with the stated default. The stated default is `must_fire`, so an unknown
    word is read as `must_fire` with a note. An `evasion` fixture is met only by `true`; unknown and false both list a gap.
15. **Uncounted reasons.** The design lists reasons but not the order when several hold, and a rule has one `reason`. Order:
    no logic; invalid logic; over-limit logic; no fixtures; an invalid fixture; no `must_fire`; no `must_not_fire`; the first
    fixture (by key) that did not meet it; an inconclusive fixture. A rule awaiting its source is listed only under
    `awaiting_source`, before any other reason is looked at. A rule with no stated telemetry source is not in any sources
    list, so it is awaiting when a list is supplied. Source names are compared exactly. `check_coverage` makes a reason that
    differs from the derived one a hard problem only when it is empty or not in a design wording.
16. **Techniques.** Per-technique coverage lists only technique-shaped tags (`T1234` or `T1234.567`); a tactic, group or
    software tag is never a covered technique; there is no roll-up of a sub-technique to its parent. A tag of an unknown shape
    is a note.
17. **References.** Design 4.5 gives a rule one `catalogue` and one `item_sha256`, yet `triage` holds `hunt_refs` and
    `clear_refs` of two libraries. Reading: the catalogue object names one library; the entries of that library are checked
    against its snapshot, the first of them against `item_sha256`; entries of another library are not checked. A snapshot of
    the same `content_sha256` that lacks the item is hard; of another content hash, a stale note. `references_checked` absent
    reads as false with no note. A `hunt_refs` entry whose token is not `hunt` is a note.
18. **Design contradictions left as notes.** Design 10.2 truncates a text over its cap and 1000 characters is also a limit of
    stored text: a stored text over the cap is hard (it was to be cut at the cap with a note). D22 and D35 forbid a clock time in
    an output while D23 gives a time form: a clock time in an answer text is hard, a date is not. Design 1.2 lists no float for
    an event while R6 makes a float the wrong type: see point 7. Design 8.1's `review-due` and `lapsed` need `review_date` and
    `valid_until` fields no schema defines, so they are not checked; `--as-of` is validated and used as `generated`. Design 9
    defines no `test` command, so a `test` answer is read leniently: `data.rule` (or `id`) names a rule key and
    `data.fixtures` is a list of `{id|fixture_id, result|status}` or a map id to result, each equal to the derived word.
19. **Nothing shaped like a flag or command line is required to be detected.** A logic value or a `must_fire` event text that
    looks like a regular-expression flag (`(?`...`)`) or a command line (a later word starting with `-x` or `--x`) is a note
    that says so. It is a note because shape alone cannot prove a command line.
20. **What the checker does not read.** The danger screen, the private overlay and the library's code. Intake commands are not
    run. The folder is read as hostile data: files over 1 MiB, links, a key twice and very deep JSON are refused with a line.

# DETECT: the reconciliation, who was wrong

The two evaluators were held to one answer by `tests/test_two_evaluators.py` (every shipped rule against every example event, every
scenario input, thousands of seeded random rules and events, events and rules at the edge of every limit, hostile logic for the
verdict) and the library and the checker by passing every `--json` answer of the suite and every coverage document through the checker.
Each line is a finding and the side that changed (L library, C checker, D design).

| Ruling | Finding | Wrong |
|---|---|---|
| K1 | the checker's hash recomputation failed on every rule and fixture: it did not know `review_date` (rules) and `replaces` (fixtures), which the library keeps and the design lacked | C, D |
| K2 | the checker expected a stored request `status` and `closed_by` that design 1.4 lists and D10 forbids | C, D |
| K3 | design 1.6 said only approved rules count; decisions.md said nothing; both sides counted without approval | L, C, D |
| K4 | the library listed superseded versions as uncounted, the checker left them out | C |
| K5 | the checker followed `replaces` from superseded versions | C |
| K6 | the checker's evaluator folded case with `lower()` (the design says after the one-line reading) and did not bound the event; a NaN in an event passed its size check | C |
| K7 | invalid against over-limit: the library let the first problem decide, the checker always `invalid`; unknown node keys, empty field names and float `in` entries were ignored or valid in the checker and invalid in the library; depth of a position that is not a node differed | L, C |
| K8 | the checker linked fixtures by the rule's list, the library by the fixture's `rule_id` | C |
| K9 | an unknown `must_fire` root: `did not fire` against `inconclusive`; evasion gaps for invalid logic; the order of the reasons | L |
| K10 | the `fixtures` word for invalid logic with only an evasion fixture | C |
| K11 | a wrong-typed window or threshold: stored null against a refusal | L |
| K12 | floats were stored; the contract has no float in a hashed document | L |
| K13 | sources compared exactly in the checker; a bare list accepted as a sources file | C |
| K14 | out-of-range correlation numbers: hard in the checker, a failed check in the library | C |
| K15 | a fixture without an event: hard in the checker, stored and `invalid` in the library | C |
| K16 | the reasons cap and cut wording differed (`cut: N reasons not shown`, `cut: N more reasons`) | C |
| K17 | the hook returned nothing; the checker could not tell a write's problems from a damaged folder (its `view` and `before`) | L |
| K18 | the checker did not read `describe`, `catalogue` or the `test` answer's real shape | C |
| K19 | a decision on a correlation: the library writes it, the checker notes it; kept | none |
| K20 | the shipped examples had no approvals and the coverage documents were never compared | L |
