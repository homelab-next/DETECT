"""What DETECT emits, as library-describe/1: its schemas, commands, tools and words. It reads no data folder, so it is public and
the same wherever it is asked.

Only the commands that are built are listed: the contract test runs every example. `tools` lists the seven tools of the read-only
MCP server.
"""

from . import __version__, contract
from .answer import SECTIONS
from .model import (CONTRACT, DECISION_WORDS, EXPECTS, FIXTURE_RESULTS, FIXTURES_WORDS, FLAGS, KIND_ORDER, LIBRARIES, LIST_CAP,
                    LOGIC_STATUSES, REQUEST_STATUSES, ROWS_CAP, SEVERITIES, STANDINGS, STATES, TEXT_CAP, TOKEN)

STATUS = (
    ("skeleton", "none", "a record that holds none of its content: nothing beyond an ID and a date"),
    ("drafted", "draft", "a person or a model wrote content; nobody else has confirmed it; passing fixtures do not make it more"),
    ("reviewed", "checked", "a person other than the author confirmed it, in an authenticated record from the host"),
    ("tested", "proven", "run against real telemetry and recorded in an authenticated record from the host"),
)

SCHEMAS = {
    contract.CATALOGUE: {"private": True, "hash": {"field": "content_sha256", "without": ["content_sha256", "taken"]}},
    contract.DESCRIBE: {"private": False, "hash": None},
    contract.ANSWER: {"private": False, "hash": None, "maps": ["trust.status", "data.items[].status"]},
    "detect-rule/1": {"private": True, "form": "json", "hash": None},
    "detect-fixture/1": {"private": True, "form": "json", "hash": None},
    "detect-correlation/1": {"private": True, "form": "json", "hash": None},
    "detect-request/1": {"private": True, "form": "json", "hash": None},
    "detect-decision/1": {"private": True, "form": "json", "hash": None},
    "detect-coverage/1": {"private": True, "form": "json", "hash": None, "carried_in": "data of library-answer/1"},
}

COMMANDS = (
    {"name": "describe", "emits": contract.DESCRIBE, "arguments": [], "action_effect": "read-only",
     "example": ["describe", "--json"]},
    {"name": "catalogue", "emits": contract.CATALOGUE, "arguments": [], "action_effect": "read-only",
     "example": ["catalogue", "--json"]},
    {"name": "get", "emits": contract.ANSWER, "arguments": ["id", "section", "as-of", "catalogue"],
     "action_effect": "read-only", "example": ["get", "det.example-process-spawn@1", "--json"],
     "unknown": ["get", "det.nothing-here", "--json"]},
    {"name": "list", "emits": contract.ANSWER, "arguments": ["kind", "state", "query", "limit", "as-of", "catalogue"],
     "action_effect": "read-only", "example": ["list", "--kind", "rule", "--json"]},
    {"name": "gaps", "emits": contract.ANSWER, "arguments": ["limit", "as-of", "catalogue"], "action_effect": "read-only",
     "example": ["gaps", "--as-of", "2026-06-01", "--json"]},
    {"name": "template", "emits": contract.ANSWER, "arguments": ["kind"], "action_effect": "read-only",
     "example": ["template", "rule", "--json"]},
    {"name": "test", "emits": contract.ANSWER, "arguments": ["rule"], "action_effect": "read-only",
     "example": ["test", "--json"]},
    {"name": "coverage", "emits": contract.ANSWER, "arguments": ["sources", "as-of"], "action_effect": "read-only",
     "example": ["coverage", "--as-of", "2026-06-01", "--json"]},
    {"name": "covered", "emits": contract.ANSWER, "arguments": ["technique", "sources", "as-of"], "action_effect": "read-only",
     "example": ["covered", "T1000", "--json"]},
    {"name": "correlation-check", "emits": contract.ANSWER, "arguments": ["id"], "action_effect": "read-only",
     "example": ["correlation-check", "corr.example-process-and-login@1", "--json"],
     "unknown": ["correlation-check", "corr.nothing-here", "--json"]},
    {"name": "check", "emits": contract.ANSWER, "arguments": ["catalogue", "sources", "as-of"], "action_effect": "read-only",
     "example": ["check", "--as-of", "2026-06-01", "--json"]},
    {"name": "scenarios", "emits": contract.ANSWER, "arguments": [], "action_effect": "read-only",
     "example": ["scenarios", "--json"]},
    # without --data these write nothing: they say what they would do (the example reads the shipped examples)
    {"name": "add", "emits": contract.ANSWER, "arguments": ["kind", "files", "date", "catalogue"],
     "action_effect": "changes", "example": ["add", "rule", "--date", "2026-01-02", "--json"]},
    # a decision is a claim written in a file: `approved-stated` / `rejected-stated`; no MCP tool writes one
    {"name": "approve", "emits": contract.ANSWER, "arguments": ["id", "by", "date"], "action_effect": "changes",
     "example": ["approve", "det.example-process-spawn@1", "--by", "Reviewer Two", "--date", "2026-03-12", "--json"]},
    {"name": "reject", "emits": contract.ANSWER, "arguments": ["id", "by", "date", "reason"], "action_effect": "changes",
     "example": ["reject", "det.example-process-spawn@1", "--by", "Reviewer Two", "--date", "2026-03-12", "--reason",
                 "The logic is too broad.", "--json"]},
    {"name": "request-close", "emits": contract.ANSWER, "arguments": ["id", "by", "date", "reason"],
     "action_effect": "changes",
     "example": ["request-close", "DRQ-0001", "--by", "Reviewer Two", "--date", "2026-03-12", "--json"]},
)

# the MCP server's tools, each with the command it answers as (a find is a list with a query)
TOOLS = (("coverage", "coverage"), ("covered", "covered"), ("describe", "describe"), ("find", "list"), ("gaps", "gaps"),
         ("get", "get"), ("list", "list"))


def build():
    return {
        "schema": contract.DESCRIBE, "contract": CONTRACT,
        "library": TOKEN, "version": __version__,
        "title": "Detection content as data: rules, example events, correlation definitions, requests and derived coverage",
        "schemas": {name: dict(rule) for name, rule in SCHEMAS.items()},
        "commands": [dict(command) for command in COMMANDS],
        "tools": [{"name": f"{TOKEN}_{name}", "command": command} for name, command in TOOLS],
        "vocab": {
            "status": [{"word": word, "tier": tier, "means": means} for word, tier, means in STATUS],
            "status_scope": None,
            "states": list(STATES),
            "flags": list(FLAGS),
            "standings": list(STANDINGS),
            "severities": list(SEVERITIES),
            "expects": list(EXPECTS),
            "logic": list(LOGIC_STATUSES),
            "fixture_results": list(FIXTURE_RESULTS),
            "fixtures": list(FIXTURES_WORDS),
            "request_statuses": list(REQUEST_STATUSES),
            "sections": {kind: list(names) for kind, names in SECTIONS.items()},
            "kinds": list(KIND_ORDER),
            "decision_words": list(DECISION_WORDS),
            "action_effect": ["read-only", "changes"],
            "libraries": list(LIBRARIES),
        },
        "common_arguments": ["json", "data", "context"],
        "private_inputs": ["--data", "--context", "FAMILY_PRIVATE_DIR"],
        "overlay": {"folder": "detect",
                    "files": ["detect/sources.toml", "detect/catalogues/<token>.json", "detect/rules/", "detect/fixtures/",
                              "detect/correlations/"],
                    "adds": "caution only: a sources list that can only move rules to awaiting-source, snapshots to compare "
                            "with, private records read as private",
                    "private": True},
        "exit": {"0": "done", "1": "refused or a failed check", "2": "input it does not know or cannot read",
                 "3": "served, incomplete"},
        "limits": {"text": TEXT_CAP, "list": LIST_CAP, "rows": ROWS_CAP, "mcp_text": 60_000, "files_per_add": 100,
                   "gap_notes": 20, "snapshot_items": 20_000, "record_bytes": 1 << 20,
                   "logic": {"depth": 10, "children": 50, "conditions": 200, "text": 1000, "in_entries": 200},
                   "event": {"bytes": 65536, "depth": 8, "keys": 500}, "reasons": 50},
    }
