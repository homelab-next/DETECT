# The private overlay

`--context DIR`, or the folder `FAMILY_PRIVATE_DIR` names, is the family's one private folder. DETECT reads only its `detect/` subfolder
and only these, all read as hostile data (a link is never followed, a file over its limit is not read, a note names the file inside
`detect/` and never a path of the machine):

| File | What it adds |
|---|---|
| `detect/sources.toml` | `sources = ["process creation", ...]`: the telemetry sources collected here. A rule whose source is not in the list is `awaiting-source`. With `--sources FILE` too, a source must be in both. A list that cannot be read leaves no source collected (nothing counts) until it is fixed. |
| `detect/catalogues/<token>.json` | one library's `catalogue --json` snapshot for reference checks and staleness; one on the command line for the same library wins |
| `detect/rules/`, `detect/fixtures/`, `detect/correlations/` | private records stored as in a data folder, merged as private |

The overlay can only add caution. It moves rules to awaiting-source and never back; a private fixture can make a public rule fail and
never supplies a fixture kind the rule lacks; nothing in it sets a state, a trust word or a gate; a private record cannot be decided
here, so a private rule is listed `not approved` and never counts (approval is needed to count). An answer that read it is `private: true`, and so is every answer over a `--data` folder. The MCP server takes the folder from
its environment, never from a tool's argument. Real rules, organisation rules and snapshots live there, never in this repository.
