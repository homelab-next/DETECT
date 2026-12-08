"""What the example events say about a rule, and whether it counts: derived on every call from the records present.

A rule's fixtures are the live fixtures whose `rule_id` is the rule's ID. Each is run through the reference evaluator
(`detectlib.evaluate`): `met` when the result is the definite one its `expect` wants (`must_fire` needs root true,
`must_not_fire` needs root false, `evasion` is met when the rule fires), `not-met` when it is the other definite result,
`inconclusive` when the root is unknown (whatever the expectation: ruling K9), `invalid` when its event is over a limit or absent. A rule whose logic is not valid is never evaluated: every fixture is `inconclusive` with the reason.

A rule COUNTS only when it is live, its logic is valid, it has a `must_fire` and a `must_not_fire` fixture, every one of its
`must_fire` and `must_not_fire` fixtures is met AND a stated approval stands (ruling K3: `not approved` is the last reason). Otherwise it has ONE exact reason (`uncounted`), the first of the list in
`reason`. An evasion fixture that is not met is an evasion gap and changes nothing else.
"""

from . import text
from .evaluate import check_event, evaluate
from .logic import check as check_logic

NO_LOGIC = "rule has no logic"


def _row(fixture, logic_status, logic, rule_logic_reason):
    f = fixture.fields
    row = {"fixture": fixture.key, "expect": f["expect"], "result": "invalid", "root": None, "reasons": []}
    event = f["event"]
    if event is None:
        row["reasons"] = ["fixture has no event"]
        return row
    problem = check_event(event)
    if problem:
        row["reasons"] = [problem]
        return row
    if logic_status != "valid":
        row.update(result="inconclusive", root="unknown", reasons=[rule_logic_reason])
        return row
    got = evaluate(logic, event)
    root = got["result"]
    row["root"], row["reasons"] = root, got["reasons"]
    want = "false" if f["expect"] == "must_not_fire" else "true"
    row["result"] = "inconclusive" if root == "unknown" else "met" if root == want else "not-met"     # ruling K9
    return row


def fixtures_of(derived, rule):
    """The live fixtures that name this rule's ID, in order."""
    return [fx for fx in derived.live_records("fixture") if fx.fields["rule_id"] == rule.id]


def run_rule(derived, rule):
    """{rule, logic, logic_reason, fixtures: [row], fixtures_result, uncounted, evasion_gaps}: see the module's text."""
    logic = rule.fields["logic"]
    if logic is None or logic == {}:
        status, why = "invalid", "no logic"
    else:
        status, why = check_logic(logic)
    own = fixtures_of(derived, rule)
    rows = [_row(fx, status, logic, why) for fx in own]
    # a private fixture may make a public rule fail and never makes it count: it cannot supply a missing kind
    satisfying = [row for row, fx in zip(rows, own) if rule.private or not fx.private]
    kinds = {row["expect"] for row in satisfying}
    wrong = [r for r in rows if r["expect"] != "evasion" and r["result"] != "met"] + [r for r in rows if r["result"] == "invalid"]
    if wrong:
        word = "fail"
    elif {"must_fire", "must_not_fire"} <= kinds:
        word = "pass"
    else:
        word = "missing"
    gaps = []
    for row in rows:
        if row["expect"] == "evasion" and row["result"] != "met":
            said = (f"evasion fixture is invalid: {row['reasons'][0]}" if row["result"] == "invalid"
                    else f"evasion fixture did not fire: root {row['root']}")
            gaps.append({"rule_id": rule.key, "fixture_id": row["fixture"], "reason": said})
    return {"rule": rule.key, "logic": status, "logic_reason": why, "fixtures": rows, "fixtures_result": word,
            "uncounted": _reason(derived, rule, status, why, rows, kinds), "evasion_gaps": gaps}


def _reason(derived, rule, status, why, rows, kinds):
    """The one exact reason a rule does not count, or None where it counts."""
    if rule.key in derived.superseded:
        return f"superseded by {', '.join(derived.replaced_by.get(rule.key, ['another record']))}"
    if rule.fields["logic"] is None or rule.fields["logic"] == {}:
        return NO_LOGIC
    if status != "valid":
        return f"rule has {status} logic: {why}"
    if not rows:
        return "rule names no fixtures"
    for row in rows:
        if row["result"] == "invalid":
            return f"fixture {row['fixture']} is invalid: {row['reasons'][0]}"
    if "must_fire" not in kinds:
        return "no must_fire fixture"
    if "must_not_fire" not in kinds:
        return "no must_not_fire fixture"
    for row in rows:
        if row["expect"] == "must_fire" and row["result"] == "not-met":
            return f"must_fire fixture {row['fixture']} did not fire"
    for row in rows:
        if row["expect"] == "must_not_fire" and row["result"] == "not-met":
            return f"must_not_fire fixture {row['fixture']} fired"
    if any(row["expect"] != "evasion" and row["result"] == "inconclusive" for row in rows):
        return "a fixture is inconclusive"
    if derived.state.get(rule.key) != "approved-stated":
        return "not approved"
    return None


def correlation(derived, corr):
    """The checks of a correlation definition (decisions: a checked DEFINITION only): [(check, passed, said)]."""
    f, store = corr.fields, derived.store
    out = []
    rules = f["rules"]
    out.append(("at least 2 and at most 20 rules", 2 <= len(rules) <= 20, f"{len(rules)} rules"))
    for ident in rules:
        found = store.highest_of("rule", ident) if isinstance(ident, str) else None
        if found is None:
            out.append((f"rule {text.safe_id(ident)} exists and is live", False, "no such rule is stored"))
            continue
        live = derived.live(found)
        out.append((f"rule {ident} exists and is live", live, "live" if live else "superseded"))
        has = f["entity_field"] in found.fields["telemetry"]["fields"]
        out.append((f"the entity field is in the telemetry fields of {ident}", bool(f["entity_field"]) and has,
                    "named" if has else "not named"))
    window = f["window_seconds"]
    out.append(("the window is from 1 to 86400 seconds", window is not None and 1 <= window <= 86400, f"{window}"))
    scores = f["scores"]
    out.append(("every score is from 1 to 100", bool(scores) and all(1 <= s["score"] <= 100 for s in scores),
                f"{len(scores)} scores"))
    out.append(("every score names a rule of the correlation", all(s["rule_id"] in rules for s in scores),
                "named" if all(s["rule_id"] in rules for s in scores) else "a score names another rule"))
    threshold = f["threshold"]
    out.append(("the threshold is from 1 to 100", threshold is not None and 1 <= threshold <= 100, f"{threshold}"))
    return out
