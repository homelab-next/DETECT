"""Records written straight into a data folder (not through `add`), with their hashes, for the tests that need an odd folder."""
import json
from pathlib import Path

from detectlib.canon import sha256

EQ = {"op": "equals", "field": "process.name", "value": "tool-alpha"}


def make(kind, ident, version=None, **over):
    """A stored record of the kind with every key its schema defines and a content hash that recomputes."""
    schema = {"rule": "detect-rule/1", "fixture": "detect-fixture/1", "correlation": "detect-correlation/1",
              "request": "detect-request/1", "decision": "detect-decision/1"}[kind]
    base = {"rule": {"title": "A rule", "summary": "It detects.", "attack": ["T1000"], "severity": "medium", "logic": EQ,
                     "telemetry": {"source": "process creation", "event_class": "process", "fields": ["process.name"]},
                     "triage": None, "fixtures": [], "replaces": None, "review_date": None, "references_checked": False,
                     "catalogue": None, "item_sha256": None},
            "fixture": {"rule_id": "det.a", "expect": "must_fire", "reason": "why", "event": {"process": {"name": "tool-alpha"}},
                        "replaces": None},
            "correlation": {"rules": ["det.a", "det.b"], "entity_field": "user.name", "window_seconds": 60,
                            "scores": [{"rule_id": "det.a", "score": 10}, {"rule_id": "det.b", "score": 10}],
                            "threshold": 10, "replaces": None},
            "request": {"technique": "T1000", "why": "because", "source_ref": None, "replaces": None}}.get(kind, {})
    record = {"schema": schema, "id": ident}
    if version is not None:
        record["version"] = version
    record.update(base)
    if kind != "decision":
        record.update({"defaults": [], "gap_notes": [], "created": "2026-01-01"})
    record.update(over)
    if kind != "decision" and "content_hash" not in over:
        record["content_hash"] = sha256(record)
    return record


FOLDERS = {"rule": "rules", "fixture": "fixtures", "correlation": "correlations", "request": "requests", "decision": "decisions"}


def put(root, record, name=None):
    kind = next(k for k, v in {"rule": "detect-rule/1", "fixture": "detect-fixture/1", "correlation": "detect-correlation/1",
                               "request": "detect-request/1", "decision": "detect-decision/1"}.items()
                if v == record["schema"])
    key = record["id"] if "version" not in record else f"{record['id']}@{record['version']}"
    path = Path(root) / FOLDERS[kind] / (name or f"{key}.json")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(record, indent=1, sort_keys=True), encoding="utf-8")
    return path


def decision(number, rec, decision="approve", date="2026-02-01", **over):
    target = rec
    """A decision on a stored record dict (bound to its hash, content_hash included)."""
    body = {"schema": "detect-decision/1", "id": f"DEC-{number:04d}", "target": target["id"] + (
        f"@{target['version']}" if "version" in target else ""), "target_sha256": sha256(target), "decision": decision,
        "by": "Reviewer", "date": date, "reason": None if decision == "approve" else "no"}
    body.update(over)
    return body


def approve(root, rule, date="2026-02-01"):
    """A stated approval of the stored rule version (the next free DEC number); a rule counts only with one (ruling K3)."""
    folder = Path(root) / "decisions"
    number = len(list(folder.glob("DEC-*.json"))) + 1 if folder.is_dir() else 1
    return put(root, decision(number, rule, date=date))


def pair(root, slug, expect_logic=EQ, version=1, fire=True, quiet=True, approved=True, **over):
    """A rule `det.<slug>` with a must_fire and a must_not_fire fixture, written, and (unless `approved` is false) approved.
    Returns the rule record."""
    rid = f"det.{slug}"
    rule = make("rule", rid, version, logic=expect_logic, **over)
    put(root, rule)
    if approved:
        approve(root, rule)
    if fire:
        put(root, make("fixture", f"fix.{slug}-hit", 1, rule_id=rid, expect="must_fire", event={"process": {"name": "tool-alpha"}}))
    if quiet:
        put(root, make("fixture", f"fix.{slug}-miss", 1, rule_id=rid, expect="must_not_fire", event={"process": {"name": "tool-zeta"}}))
    return rule
