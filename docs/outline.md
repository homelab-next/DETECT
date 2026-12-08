Date: 2026-12-07. An outline for the owner to review, not a design.

## 1. Purpose

DETECT holds detection content as data: rules in a portable rule format, the telemetry each rule needs, example events as fixtures, correlation of weak signals, and triage guidance for the alert a rule raises. It takes no action: no network contact, no credentials, no deployment. An executor or a person installs rules elsewhere.

The five words, as jobs:

- **Detection Engineering**: the rules and their lifecycle (proposed, written, tested, deployed-by-someone-else, retired).
- **Telemetry**: which data sources and fields a rule needs; a rule whose source is absent is "awaiting source", a stated gap, never silently counted.
- **Events**: the normalised event shape rules are written against, and example events as fixtures.
- **Correlation**: combining weak signals across rules, entities and time into a stronger one; risk scoring by entity.
- **Triage**: for each alert, what it means, benign look-alikes, first read-only checks, when to open a CLEAR incident, pointing at HUNT and CLEAR items by ID.

DETECT sits after HUNT in the lifecycle: HUNT finds what is not detected, DETECT writes the detection. LEARN proposals feed new detections. ASSESS asks DETECT what is covered.

## 2. What it owns (and what it does not own)

DETECT owns: rule content (one rule per file, grouped by ATT&CK tactic), fixtures (`must_fire`, `must_not_fire`, `evasion`), telemetry requirements per rule, correlation definitions, entity risk-scoring data, triage guidance per alert, coverage derived from passing fixtures, and the logical-id-to-engine-number map.

DETECT does not own: hunt plans (HUNT), incident response (CLEAR), hardening measures (HARDEN), audit checks (ASSESS), strategy content (GOALS), question registers (ASQ), agent workflows (LOADOUT), dissemination formats (PUBLISH), prioritised work plans (PLANS), or the data-source catalogue (PATH).

## 3. The objects

### 3.1 The item: a detection rule, pulled by ID

One item per logical rule id (`det:<slug>`), never by an engine's own rule number. A generated map ties the logical id to engine numbers and is checked for stability (no number shared, none reused after retirement).

Sections (each `detect get det:brute-force --section S [--platform P]`):

| section | content |
|---|---|
| `summary` | what the rule detects, one paragraph, vendor-neutral |
| `mitre` | ATT&CK technique and tactic ids the rule targets |
| `logic` | the detection logic in the portable rule format, no command lines |
| `telemetry` | data sources and event fields the rule needs; OCSF class references |
| `fixtures` | `must_fire`, `must_not_fire`, `evasion` example events in the generic event shape |
| `triage` | what the alert means, benign look-alikes, first read-only checks, when to open CLEAR |
| `correlation` | signals this rule contributes to or consumes from other rules |
| `sources` | whose public material it drew on |

Catalogue item: `kind = "rule"`, `action_effect` `read-only`, `status` per platform.

### 3.2 A second kind: a correlation definition

`kind = "correlation"`, pulled by id (`corr:<slug>`): which rules and entities it combines, the time window, the risk score it produces, and what triage guidance applies to the correlated alert.

### 3.3 Record format

`detect-rule/1` (TOML, one rule per file). `detect-correlation/1` (TOML). Both carry `schema`, `library`, `version`.

### 3.4 ID scheme

Logical ids: `det:<slug>` for rules, `corr:<slug>` for correlations. An id is matched in exactly the library's spelling; another spelling is refused with the nearest valid id as a hint.

### 3.5 Trust status

Computed from records that name a hash: `skeleton` (id and ATT&CK mapping only), `drafted` (logic and fixtures written, unchecked), `reviewed` (a person other than the author passed this hash), `tested` (compiled against a backend, all fixtures pass, coverage counted). A lifecycle state (`proposed`, `written`, `tested`, `deployed-by-someone-else`, `retired`) is a separate named field, not the trust status.

### 3.6 Three fixture kinds

Each rule carries `must_fire` (events that must trigger), `must_not_fire` (events that must not trigger), and `evasion` (events showing known bypasses). A field-mapping file translates rule field names to the generic event shape, with optional per-backend mappings.

### 3.7 Coverage

Coverage is derived only from passing fixtures, not from tags. A rule counts only when it has must-fire and must-not-fire fixtures and all pass. Failures are listed as `uncounted` with the reason. Evasion misses are listed as `evasion_gaps` and never change coverage. Coverage is per backend.

### 3.8 Per-backend expressibility

Rules compile to engine artefacts through adapters. A rule a backend cannot express is named and left out, never silently dropped. The compiled form is run against the fixtures and a divergence from the reference evaluator fails the run.

## 4. Inputs and outputs

| From | What | Record | To |
|---|---|---|---|
| HUNT | techniques with no detection, evasion gaps | `hunt gaps --json` | new rule proposals |
| LEARN | proposals for detections that should exist | `improvement/1` with `kind = detection-gap` | new or changed rules |
| CLEAR | undetected techniques in hand-over | `clear-plan/1` handover fields | detection gaps |
| ASSESS | `detect` checks asking what is covered | `assess` check id | coverage answer |
| PATH | data sources and pivots | `pivot catalogue --json` | telemetry requirements |
| ASQ | questions about missing telemetry | question answers | telemetry gap notes |
| PUBLISH | report formats | product templates | coverage summaries |

Gaps nobody produces: no library currently emits a formal "detection proposal" record; LEARN's `improvement/1` is the closest but is not detection-specific. Proposed: a `detect-proposal/1` record, not yet built.

**Working with nothing supplied:** with no HUNT gaps, DETECT starts from ATT&CK technique ids at `skeleton`. With no LEARN proposals, no new rules are triggered. With no PATH catalogue, telemetry requirements state the needed fields without naming a source.

**The one private overlay:** `--context DIR` or `FAMILY_PRIVATE_DIR`, subfolder `detect/`. Holds engine-specific bindings (how a logical id maps to a deployed rule number), deployment state, and environment-specific field mappings. Kept outside every repository.

**Migration from the earlier material:** the owner's earlier detection work already uses logical ids, three fixture kinds, coverage derived only from passing fixtures, "awaiting source" markers, and per-backend expressibility. DETECT reuses these ideas directly. What is missing there and added here: triage guidance per alert, correlation and entity risk scoring as data, links to HUNT and CLEAR items by ID, a detection proposal intake from LEARN, and telemetry requirements stated per rule in a form other libraries can read.

## 5. Boundaries with neighbouring repositories

**HUNT** plans how to find activity; DETECT writes the rules that would have shown it. HUNT's evasion gaps become DETECT's evasion fixtures. The line: HUNT says what to look for, DETECT says how to detect it.

**CLEAR** produces an incident response plan; DETECT produces the detection that should have fired. CLEAR's hand-over names undetected techniques; DETECT turns those into rules. The line: CLEAR acts on an incident, DETECT prevents the next one by detection.

**HARDEN** closes routes; DETECT watches for attempts. HARDEN's measures may reduce the techniques DETECT targets, but DETECT still needs rules for what remains. The line: HARDEN changes systems, DETECT observes events.

**ASSESS** asks whether a technique is covered; DETECT answers from tested coverage. The line: ASSESS asks, DETECT answers with fixture-derived counts.

**LEARN** emits proposals for detections that should exist; DETECT receives them as `improvement/1` records with `kind = detection-gap`. The line: LEARN proposes, DETECT writes.

**PATH** knows the data sources; DETECT states what telemetry each rule needs. The line: PATH catalogues sources, DETECT names the fields it needs from them.

**ASQ** holds questions; a question about missing telemetry is answered by DETECT's gap list. The line: ASQ asks, DETECT states gaps.

**LOADOUT** holds agent workflows; a workflow may point at a DETECT rule by ID. The line: LOADOUT holds the workflow, DETECT holds the rule.

**GOALS** holds strategy content; DETECT does not consume it directly. The line: GOALS states objectives, DETECT implements detection.

**PUBLISH** writes up coverage for an audience; DETECT provides the numbers. The line: PUBLISH formats, DETECT computes.

**PLANS** prioritises work across libraries; DETECT's gaps may become items in a PLANS collection plan. The line: PLANS prioritises, DETECT provides content.

## 6. Trust and review model

Status per rule and platform, computed from hash-named records: `skeleton` (id and ATT&CK mapping only), `drafted` (logic and fixtures written, unchecked), `reviewed` (a person other than the author passed this hash), `tested` (compiled, all fixtures pass, coverage counted). A model may only propose: model-drafted logic stays at `drafted`. A model's review never makes `reviewed`. Person-only gates: a person confirms `reviewed` and `tested`. Hostile-text rules: text from packs, models, web and hand-overs is hostile data (single printable lines, a danger screen). No command lines in public content; commands live in private bindings and approved procedures.

## 7. Risks

1. **False coverage.** A rule with passing fixtures is not proof of detection in production. Coverage counts only tested rules; `uncounted` rules are visible.
2. **Engine lock-in.** The logical id and adapter pattern prevent it, but a backend change may break expressibility. Named and left out, never silently dropped.
3. **Model-drafted logic.** Wrong field names or logic are the HUNT experience again. `drafted` is a lead, not advice.
4. **Telemetry gaps.** A rule with no source is "awaiting source"; if nobody collects the data, the rule never fires. The gap is stated, never hidden.
5. **Licence.** ATT&CK, OCSF and vendor guides each have terms; reference ids only until checked.
6. **Fixture drift.** Events that passed yesterday may not pass after a schema change. Fixtures are versioned with the rule.
7. **Correlation complexity.** Combining signals across rules and time is hard to test with fixtures alone. Start simple, expand after real use.
8. **Scope creep into deployment.** DETECT says what and why; the binding says how here; an executor installs it.

## 8. Staged build plan

| Stage | Contents | Shippable when |
|---|---|---|
| **A (first slice)** | Skeleton of every ATT&CK technique from pinned STIX; `get`, `list`, `catalogue --json`, `describe --json`, `gaps`, `check`; contract test; MCP server; logical-id map with stability check; three fixture kinds per rule; coverage derived from passing fixtures; per-backend expressibility check | A technique's rule yields a coverage count from fixtures |
| **B (first useful slice)** | Triage guidance per alert; telemetry requirements per rule in machine-readable form; "awaiting source" markers; detection proposal intake from LEARN `improvement/1`; links to HUNT and CLEAR items by ID; field-mapping file with per-backend mappings | `hunt gaps --json` round-trips into new rule proposals; a rule's telemetry names its OCSF class |
| **C (later)** | Correlation definitions; entity risk scoring as data; `detect-correlation/1`; reviewed and tested rules for the top techniques; `detect-proposal/1` record | after real use; needs design |

Deferred: correlation, entity risk scoring, deployment state tracking, engine-specific adapters beyond the reference evaluator.

## 9. Owner decisions needed

1. **Item key:** the logical id `det:<slug>` per rule, as section 3 uses throughout (recommended: it survives engine changes); ATT&CK technique ids are tags on a rule and the key for coverage, not the item key.
2. **Does DETECT compose plans** (recommended: yes, for coverage summaries and gap reports) or only serve items in stage A?
3. **Licences:** ATT&CK reference ids; OCSF class ids only, no text; vendor guides referenced by id.
4. **Gate words:** reuse the family's (`none`, `approve`, `two-person`).
5. **Package and command names:** `detect`, public library, token `detect`.
6. **Fixture format:** generic event shape in TOML (recommended: matches the portable rule format) or JSON Lines.
7. **Correlation scope in stage C:** time-window only (recommended: start simple) or entity-plus-time.
8. **Default telemetry reference:** OCSF classes (recommended: they are already referenced by HUNT) or a custom taxonomy.
