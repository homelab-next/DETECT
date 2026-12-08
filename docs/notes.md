# DETECT: notes from the build

## Design points settled while building

Where `docs/design.md` is silent, contradicts itself or cannot be built as written, the cautious reading was built. Each point is
listed here; the design is not edited. `docs/decisions.md` (R1 to R9) overrides the design, and the family rulings at the end of the
design override the rest of it.

1. **Counting does not wait for an approval.** Design 1.6 says "only `approved-stated` rules are counted"; decisions.md says a rule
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
   or an integer (a float, a boolean, a list, null). An empty `in` list is valid (it is false for any definite field). Mixed text and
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
