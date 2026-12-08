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
