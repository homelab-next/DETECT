# Testing

`python3 -m unittest discover -t . -s tests` runs the whole suite (about a minute). No test leaves a temporary folder: every folder is
made by `tests/support.py`, which removes it by its exact path, and `tests/test_tmp_hygiene.py` reads the tests as code and runs a slice
with `TMPDIR` pointing at an empty folder that must be empty afterwards.

| File | What it holds |
|---|---|
| `test_evaluate.py` | written before the evaluator: the truth tables of `all`, `any`, `not` for every combination of up to three children, each operator's type cases, exact lookup, the validator's invalid and over-limit cases with their reasons, the event limits, the cap on reasons, and a check that `evaluate.py` imports nothing outside the standard library and uses no regular expression, `eval` or `exec` |
| `test_store_state.py` | versions, `replaces`, cycles, decisions (winner, stale, orphan, superseded), hand-added keys, odd folders |
| `test_coverage.py` | every reason a rule does not count, in order; evasion gaps; sources; `covered`; correlation checks; `test` |
| `test_intake.py` | TOML and JSON, the unreadable cases and their exits, every gap note and default, caps, hostile text, pointer checks and staleness |
| `test_decide.py` | approve, reject, request-close, idempotence, stale decisions, the checker hook |
| `test_context.py`, `test_mcp.py`, `test_cli_read.py` | the overlay, the seven MCP tools, the read commands and the command line |
| `test_examples.py`, `test_scenarios.py` | the shipped folder compared byte for byte with a fresh run of `tests/make_examples.py`; ten invented end-to-end scenarios |
| `test_fuzz.py`, `randomdetect.py` | the seeded fuzz (below) |
| `test_bounds.py` | the limits in time and size (below) |
| `test_contract.py`, `contract_shapes.json` | the family contract, copied unchanged except for the command name |
| `test_docs.py` | every command of the README runs with the exit it says; no machine path or private address in any file; no attribution trailer in a commit |

## Fuzz

`DETECT_FUZZ=N` sets how many seeds (default 20, about 15 seconds), `DETECT_FUZZ_START=K` the first. Each seed generates hostile and odd
rules (deep, wide, odd JSON types, huge values, homoglyph field names, unknown operators), events (deep, many keys, 200 KB values, odd
types) and arguments, adds them, runs `test`, `coverage` (with and without a sources list), `covered`, `get`, `list`, `gaps`,
`catalogue`, `approve` and `reject`, and does it all twice in two folders. It requires: no traceback and no internal fault; no exit 1
and no exit 2 for honest or merely odd input (a seed's `add` may be exit 2 only when no file at all was readable); the same bytes
stored and the same answers printed; and that the rules `coverage` counts are exactly the rules recomputed from the stored files here with
the validator and the evaluator (so never an invalid, over-limit, failing, one-sided, inconclusive or awaiting-source rule). A second test
drives 100 hostile (logic, event) pairs per seed straight through the evaluator.

With `DETECT_FUZZ=24`: 1,536 commands driven; exit 0 for 87.6% and exit 3 for 12.4%; no exit 1 or 2; no traceback.

## Bounds

The suite holds each measured case under a second (the unbounded one under ten), and `DETECT_BOUNDS=1` prints the numbers. Measured on
the build machine (WSL2, Python 3.14):

| Case | Time |
|---|---|
| 200 conditions with 1000-character values on one 64,000-character field | 7 ms |
| 200 `contains` conditions on four fields heavy in compatibility characters | 2 ms |
| a tree of depth 10 over an event of 500 keys; 200 `equals` over 500 keys | under 1 ms |
| the worst stored rule: about 1 MB of distinct non-ASCII values in `in` lists | 13 ms |
| 200 conditions with 200 distinct 1000-character `in` entries each, 40 million characters (not storable: a record is at most 1 MiB) | 1.3 s |
| checking a logic of 100,000 nested nodes, or of 125,000 conditions | well under a millisecond (stops at the first problem) |
| `list` over 2,000 requests, 200 rows shown, the rest counted | 0.4 s |
| `coverage` over 301 rules and 1,100 fixtures | 0.15 s |

The cost of an evaluation is bounded by (conditions) x (value length + field value length): each text is read once per evaluation
and every operator is then linear in it. A first version read the field again for every condition and took 47 s on the first case; the
bounds test is why it does not.
