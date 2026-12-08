"""A clean data folder built by hand from the design, for the checker's tests. It calls no detectlib module: the hashes and the
record keys are stated again here, so it and the checker are two readings of the design. Every rule, event and name is
invented; addresses, where one appears, are in the documentation ranges.

`records()` returns {"rules": {file name: record}, "fixtures": ..., "correlations": ..., "requests": ..., "decisions": ...};
`write(folder, records)` stores them as the design's paths say; `clean(folder)` writes the clean folder; `snapshot()` is a
library-catalogue/1 document; `SOURCES` is the sources list the clean folder is written against; `tmp(test)` is the ONE place
a test makes a temporary folder: it registers the removal of that exact path."""
import copy
import hashlib
import json
import os
import shutil
import tempfile


def tmp(test):
    """A new, empty temporary folder for one test; removed by its exact path when the test ends."""
    base = "/dev/shm" if os.path.isdir("/dev/shm") and os.access("/dev/shm", os.W_OK) else None
    path = tempfile.mkdtemp(prefix="detect-lint-", dir=base)
    test.addCleanup(shutil.rmtree, path)
    return path


def canon(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def sha(value):
    return hashlib.sha256(canon(value).encode("utf-8")).hexdigest()


DEFINED = {
    "rule": ("schema", "id", "version", "title", "summary", "attack", "severity", "logic", "telemetry", "triage",
             "fixtures", "replaces", "defaults", "gap_notes", "created", "content_hash", "references_checked",
             "catalogue", "item_sha256"),
    "fixture": ("schema", "id", "rule_id", "expect", "reason", "event", "defaults", "gap_notes", "created", "content_hash"),
    "correlation": ("schema", "id", "rules", "entity_field", "window_seconds", "scores", "threshold", "replaces",
                    "defaults", "gap_notes", "created", "content_hash"),
    "request": ("schema", "id", "technique", "why", "source_ref", "status", "closed_by", "replaces", "defaults",
                "gap_notes", "created", "content_hash"),
}
SCHEMA = {"rule": "detect-rule/1", "fixture": "detect-fixture/1", "correlation": "detect-correlation/1",
          "request": "detect-request/1", "decision": "detect-decision/1"}
SOURCES = ["authentication events", "file events", "service events", "email events"]


def seal(kind, rec):
    """Set content_hash: the SHA-256 of every defined key except content_hash (family ruling 1)."""
    rec["content_hash"] = sha({k: rec[k] for k in DEFINED[kind] if k in rec and k != "content_hash"})
    return rec


def bound(kind, rec):
    """What a decision binds to: every defined key, content_hash included."""
    return sha({k: rec[k] for k in DEFINED[kind] if k in rec})


# ---- the logic trees ------------------------------------------------------------------------------------------------

def cond(op, field, *value, **extra):
    node = {"op": op, "field": field}
    if value:
        node["value"] = value[0]
    node.update(extra)
    return node


def all_of(*kids):
    return {"op": "all", "children": list(kids)}


def any_of(*kids):
    return {"op": "any", "children": list(kids)}


def not_(kid):
    return {"op": "not", "child": kid}


def deep(levels):
    node = cond("exists", "event.kind")
    for _ in range(levels - 1):
        node = not_(node)
    return node


# ---- the records ----------------------------------------------------------------------------------------------------

def rule(slug, version, logic, fixtures, attack, fields, source, *, title=None, summary=None, severity="medium",
         triage=None, gaps=(), defaults=(), extra=None):
    rec = {"schema": "detect-rule/1", "id": f"det.{slug}", "version": version, "title": title or f"Rule {slug}",
           "summary": summary or f"Looks for the behaviour called {slug}.", "attack": list(attack), "severity": severity,
           "logic": logic,
           "telemetry": {"source": source, "event_class": "Generic Activity", "fields": list(fields)},
           "triage": triage, "fixtures": list(fixtures), "replaces": None, "defaults": list(defaults),
           "gap_notes": list(gaps), "created": "2026-02-01"}
    rec.update(extra or {})
    return seal("rule", rec)


def fixture(slug, rule_slug, expect, event, reason):
    rec = {"schema": "detect-fixture/1", "id": f"fix.{slug}", "rule_id": f"det.{rule_slug}", "expect": expect,
           "reason": reason, "event": event, "defaults": [], "gap_notes": [], "created": "2026-02-01"}
    return seal("fixture", rec)


def decision(n, target_kind, target, word, *, by="Reviewer One", date="2026-03-01", reason=None):
    return {"schema": "detect-decision/1", "id": f"DEC-{n:04d}", "target": _key(target), "target_sha256": bound(target_kind, target),
            "decision": word, "by": by, "date": date, "reason": reason}


def _key(rec):
    return f"{rec['id']}@{rec['version']}" if "version" in rec else rec["id"]


def snapshot(item_sha=None):
    return {"schema": "library-catalogue/1", "library": "hunt", "version": "0.1.0", "content_sha256": sha("snapshot of hunt"),
            "vocab": {}, "items": [
                {"id": "T1543.003", "kind": "technique", "title": "Service", "sections": [], "status": None,
                 "sha256": item_sha or sha("item T1543.003")},
                {"id": "T1110", "kind": "technique", "title": "Guessing", "sections": [], "status": None,
                 "sha256": sha("item T1110")}]}


def records():
    snap = snapshot()
    cat = {"library": "hunt", "version": "0.1.0", "content_sha256": snap["content_sha256"]}
    item = snap["items"][0]["sha256"]
    login_fields = ["event.kind", "event.outcome", "auth.attempts", "user.name"]
    login = lambda n: all_of(cond("equals", "event.kind", "authentication"), cond("equals", "event.outcome", "failure"),
                             cond("gte", "auth.attempts", n))
    fixed = ["fix.failed-burst", "fix.failed-few", "fix.failed-upper-case"]
    r1a = rule("many-failed-logins", 1, login(3), fixed, ["T1110", "TA0006"], login_fields, "authentication events",
               severity="high")
    r1b = rule("many-failed-logins", 2, login(5), fixed, ["T1110", "TA0006"], login_fields, "authentication events",
               severity="high")
    r2 = rule("archive-in-temp", 1,
              all_of(cond("startswith", "file.path", "/srv/scratch/"), cond("endswith", "file.name", ".bundle"),
                     cond("contains", "file.path", "staging"), cond("exists", "file.owner")),
              ["fix.archive-fire", "fix.archive-quiet", "fix.archive-renamed"], ["T1074", "TA0009"],
              ["file.path", "file.name", "file.owner", "user.name"], "file events",
              triage={"meaning": "A bundle was written in a staging area.", "benign_lookalikes": "A planned backup job.",
                      "first_checks": "Read the owner and the folder.", "open_incident_when": "The owner is unexpected.",
                      "hunt_refs": [], "clear_refs": ["clear:CLR-0001"]},
              defaults=["references: not checked (no catalogue for clear)"],
              extra={"references_checked": False, "catalogue": None, "item_sha256": None})
    r3 = rule("rare-service-start", 1,
              all_of(cond("in", "service.name", ["svc-alpha", "svc-beta"]), cond("lte", "service.start_count", 2),
                     not_(cond("equals", "service.publisher", "example-vendor")),
                     cond("equals", "service.channel", "Stable", case=True)),
              ["fix.service-fire", "fix.service-quiet"], ["T1543", "T1078", "TA0003"],
              ["service.name", "service.start_count", "service.publisher", "service.channel"], "service events",
              severity="low",
              triage={"meaning": "A rarely started service ran.", "benign_lookalikes": "A new release.",
                      "first_checks": "Read the publisher.", "open_incident_when": "Nobody expected it.",
                      "hunt_refs": ["hunt:T1543.003"], "clear_refs": []},
              extra={"references_checked": True, "catalogue": cat, "item_sha256": item})
    r4 = rule("invalid-empty-any", 1, {"op": "any", "children": []}, ["fix.empty-fire", "fix.empty-quiet"], ["T1059"],
              ["event.kind"], "authentication events")
    r5 = rule("over-depth", 1, deep(11), ["fix.depth-fire", "fix.depth-quiet"], ["T1112"], ["event.kind"],
              "authentication events")
    r6 = rule("failing-rule", 1, cond("equals", "user.name", "user-three"), ["fix.failing-fire", "fix.failing-quiet"],
              ["T1078"], ["user.name"], "authentication events")
    r7 = rule("no-quiet-fixture", 1, cond("contains", "share.name", "admin"), ["fix.noquiet-fire"], ["T1021"],
              ["share.name"], "file events")
    r8 = rule("inconclusive", 1, all_of(cond("equals", "host.zone", "edge"), not_(cond("equals", "user.role", "admin"))),
              ["fix.inconclusive-fire", "fix.inconclusive-quiet"], ["T1566"], ["host.zone", "user.role"], "email events")
    r9 = rule("awaiting", 1, cond("contains", "dns.query.name", "example.test"), ["fix.awaiting-fire", "fix.awaiting-quiet"],
              ["T1071"], ["dns.query.name"], "name resolution events")
    r10 = rule("no-fixtures", 1, cond("exists", "file.hash"), [], ["T1105"], ["file.hash"], "file events",
               gaps=["rule names no fixtures"])
    rules = [r1a, r1b, r2, r3, r4, r5, r6, r7, r8, r9, r10]
    fx = [
        fixture("failed-burst", "many-failed-logins", "must_fire",
                {"event": {"kind": "authentication", "outcome": "failure"}, "auth": {"attempts": 9},
                 "user": {"name": "user-one"}}, "Nine failures in a row."),
        fixture("failed-few", "many-failed-logins", "must_not_fire",
                {"event": {"kind": "authentication", "outcome": "failure"}, "auth": {"attempts": 2},
                 "user": {"name": "user-one"}}, "Two failures are normal."),
        fixture("failed-upper-case", "many-failed-logins", "evasion",
                {"event": {"kind": "AUTHENTICATION", "outcome": "Failure"}, "auth": {"attempts": 5},
                 "user": {"name": "user-one"}}, "Capital letters change nothing."),
        fixture("archive-fire", "archive-in-temp", "must_fire",
                {"file": {"path": "/srv/scratch/staging/a.bundle", "name": "a.bundle", "owner": "user-two"},
                 "user": {"name": "user-two"}}, "A bundle in a staging folder."),
        fixture("archive-quiet", "archive-in-temp", "must_not_fire",
                {"file": {"path": "/srv/other/a.bundle", "name": "a.bundle", "owner": "user-two"},
                 "user": {"name": "user-two"}}, "Another folder."),
        fixture("archive-renamed", "archive-in-temp", "evasion",
                {"file": {"path": "/srv/scratch/staging/a.pack", "name": "a.pack", "owner": "user-two"},
                 "user": {"name": "user-two"}}, "A renamed bundle slips past."),
        fixture("service-fire", "rare-service-start", "must_fire",
                {"service": {"name": "SVC-ALPHA", "start_count": 1, "publisher": "unknown-vendor", "channel": "Stable"}},
                "A rare start by an unknown publisher."),
        fixture("service-quiet", "rare-service-start", "must_not_fire",
                {"service": {"name": "svc-beta", "start_count": 1, "publisher": "Example-Vendor", "channel": "Stable"}},
                "The known publisher."),
        fixture("empty-fire", "invalid-empty-any", "must_fire", {"event": {"kind": "any"}}, "Would fire."),
        fixture("empty-quiet", "invalid-empty-any", "must_not_fire", {"event": {"kind": "none"}}, "Would not."),
        fixture("depth-fire", "over-depth", "must_fire", {"event": {"kind": "any"}}, "Would fire."),
        fixture("depth-quiet", "over-depth", "must_not_fire", {"other": 1}, "Would not."),
        fixture("failing-fire", "failing-rule", "must_fire", {"user": {"name": "user-four"}}, "The name is another."),
        fixture("failing-quiet", "failing-rule", "must_not_fire", {"user": {"name": "user-four"}}, "Not that user."),
        fixture("noquiet-fire", "no-quiet-fixture", "must_fire", {"share": {"name": "admin-share"}}, "An admin share."),
        fixture("inconclusive-fire", "inconclusive", "must_fire", {"host": {"zone": "edge"}, "user": {"role": "guest"}},
                "A guest on the edge."),
        fixture("inconclusive-quiet", "inconclusive", "must_not_fire", {"host": {"zone": "edge"}},
                "No role is given: the rule cannot say."),
        fixture("awaiting-fire", "awaiting", "must_fire", {"dns": {"query": {"name": "a.example.test"}}}, "A lookup."),
        fixture("awaiting-quiet", "awaiting", "must_not_fire", {"dns": {"query": {"name": "a.example.org"}}}, "Another."),
    ]
    corr = seal("correlation", {
        "schema": "detect-correlation/1", "id": "corr.login-then-archive",
        "rules": ["det.many-failed-logins", "det.archive-in-temp"], "entity_field": "user.name", "window_seconds": 600,
        "scores": [{"rule_id": "det.many-failed-logins", "score": 40}, {"rule_id": "det.archive-in-temp", "score": 40}],
        "threshold": 70, "replaces": None, "defaults": [], "gap_notes": [], "created": "2026-02-02"})
    req1 = seal("request", {"schema": "detect-request/1", "id": "DRQ-0001", "technique": "T1021",
                            "why": "No rule covers remote sessions.", "source_ref": "clear:UND-0001", "status": "closed",
                            "closed_by": "DEC-0005", "replaces": None, "defaults": [], "gap_notes": [],
                            "created": "2026-02-03"})
    req2 = seal("request", {"schema": "detect-request/1", "id": "DRQ-0002", "technique": "T1566",
                            "why": "A person asked for mail coverage.", "source_ref": None, "status": "open",
                            "closed_by": None, "replaces": None, "defaults": [], "gap_notes": [], "created": "2026-02-04"})
    decisions = [
        decision(1, "rule", r1b, "approve", date="2026-03-01"),
        decision(2, "rule", r6, "reject", date="2026-03-02", reason="The must_fire fixture does not fire."),
        decision(3, "rule", r2, "reject", date="2026-03-03", reason="Wait for a second look."),
        decision(4, "rule", r2, "approve", date="2026-03-04"),
        decision(5, "request", req1, "approve", date="2026-03-10"),
    ]
    return {"rules": {f"{r['id']}@{r['version']}.json": r for r in rules},
            "fixtures": {f"{r['id']}.json": r for r in fx},
            "correlations": {f"{corr['id']}.json": corr},
            "requests": {f"{req1['id']}.json": req1, f"{req2['id']}.json": req2},
            "decisions": {f"{d['id']}.json": d for d in decisions}}


def write(folder, recs):
    for sub, items in recs.items():
        os.makedirs(os.path.join(folder, sub), exist_ok=True)
        for name, rec in items.items():
            with open(os.path.join(folder, sub, name), "w", encoding="utf-8") as fh:
                json.dump(rec, fh, indent=1, sort_keys=True, ensure_ascii=False)


def clean(folder):
    recs = records()
    write(folder, recs)
    return recs


def write_snapshot(path, doc=None):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc or snapshot(), fh, sort_keys=True)


def write_sources(path, sources=None):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"sources": list(SOURCES if sources is None else sources)}, fh)


def mutated(recs, sub, name, change):
    """A deep copy of the records with `change(record)` applied to one of them (hashes are NOT resealed)."""
    out = copy.deepcopy(recs)
    change(out[sub][name])
    return out


def resealed(recs, sub, name, change, kind):
    """As `mutated`, with the record's content_hash recomputed, so only the content differs."""
    out = copy.deepcopy(recs)
    change(out[sub][name])
    seal(kind, out[sub][name])
    return out
