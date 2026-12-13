# DETECT

DETECT (Detection Engineering, Telemetry, Events, Correlation & Triage) is a library of detection rules and the example events
that test them, with a derived account of what is covered.

Apache-2.0. Python 3.11 or later, standard library only. Package `detectlib`, command `detect`.

**DETECT deploys nothing, contacts no system and reads no live events.** **Coverage counts only rules whose example events pass; it
is not proof that a detection works on real telemetry.** `approved-stated` is a claim written in a file by someone who typed a
name: it is not an authenticated decision and nothing is done because of it.

## Status

**Status: usable for exercises only. It has not been reviewed by a person. Coverage is not proof that a detection works on real
telemetry.** Stages A and B of the design (`docs/design.md`) are built: the five records, a small portable rule logic with a pure
reference evaluator, `add` from TOML or JSON, stated decisions, the derived `detect-coverage/1`, the private overlay, the read-only
MCP server and an independent checker that checks every write. Not built: compiling rules for an engine, importing another rule
format, evaluating correlations over events, regular expressions or wildcards, and authenticated decisions (the host's work).

Real content lives in your own data folder, never in this repository, which ships invented examples.

## Try it

From a checkout there is nothing to install: `detect` is the launcher `./detect` in the top folder (or run `python3 -m detectlib` in its place). Run the commands from there.
Without `--data`, the invented examples are read and a writing command is a dry run.

```sh
detect describe --json
detect list --kind rule --state approved-stated
detect get det.example-process-spawn
detect test
detect coverage --as-of 2026-06-01
detect covered T1059
detect check   # exit 3: the checker's notes about the invented examples
detect get det.nothing-here   # exit 2: an unknown ID, with the nearest valid IDs
```

Exit codes: 0 done; 3 served but incomplete; 1 refused; 2 input not known or unreadable. A gap is never an error.

## Commands

| Command | What it does |
|---|---|
| `describe`, `catalogue` | the library's commands; what it holds, for other libraries |
| `get`, `list`, `gaps` | read one record, search records, list what is missing |
| `template` | a TOML template for a record kind |
| `test` | run each rule's example events through the evaluator |
| `coverage`, `covered` | what is covered, or whether one technique is |
| `correlation-check` | check a correlation definition |
| `check` | the independent checker over the data folder |
| `scenarios` | the invented end-to-end runs |
| `add` | read TOML or JSON files into records |
| `approve`, `reject`, `request-close` | record a person's stated decision |

Every command above `add` only reads. A write goes only into `--data DIR`, and the checker runs over the folder first.

## What it does not do

No network contact, no credentials, no change to any system, no live events. A person or an executor installs rules elsewhere.

## Where it sits

DETECT is the content library for detection engineering in the family. See
[the family page](https://github.com/homelab-next/HUB/blob/main/docs/family.md).

## Read more

- `docs/usage.md`: every command with its options, the records, the rule logic, coverage, intake, the overlay and the MCP server
- `docs/design.md`, `docs/decisions.md`, `docs/outline.md`, `docs/notes.md`: the design, its rulings, the first outline and the settled points
- `docs/context.md`: the private overlay
- `docs/contract.md`: the family's shared library contract
- `docs/testing.md`: the tests and the measured bounds

Tests: `python3 -m unittest discover -t . -s tests`

Before a push: `tools/check` (leak scan, copies, the suite); `tools/install-prepush-hook.sh` runs it on every push.
