"""A seeded fuzz of hostile and odd rules, events and arguments driven through add, test and coverage, and read back by get, list, gaps,
covered, correlation-check, approve and reject.

For every seed, in a temporary folder: never a traceback, never an internal fault, never exit 1 for honest or merely odd input, a
bounded time for every evaluation, the same seed in another folder stores the same bytes and prints the same answers, and
coverage never lists a rule that is invalid, over-limit, failing, missing a fixture kind, inconclusive, unapproved or
awaiting-source: each counted rule is recomputed here from the stored files with the evaluator, the validator and the stated
decisions. Every answer of every step also passes the independent checker (tests/support.py judges each one, and each coverage
document, against the folder it was made from). A full run is about 1,500 seeds in chunks of 100 (see docs/testing.md). DETECT_FUZZ=N sets how many seeds
(default 20), DETECT_FUZZ_START=K the first.
"""
import collections
import json
import os
import re
import sys
import time
import unittest

from detectlib import evaluate, logic

from .randomdetect import Generator
from .support import KINDS, inproc, release, tmp

SEEDS = int(os.environ.get("DETECT_FUZZ", "20"))
START = int(os.environ.get("DETECT_FUZZ_START", "0"))
SHARES = collections.Counter()
ARGS = collections.Counter()
WORST = [0.0]
SOURCES = ["process creation"]


def stored(root):
    out = {}
    for kind in KINDS:
        folder = root / kind
        if folder.is_dir():
            for path in sorted(folder.iterdir()):
                out[f"{kind}/{path.name}"] = path.read_bytes()
    return out


def records(root, kind):
    folder = root / kind
    return [json.loads(p.read_text()) for p in sorted(folder.iterdir())] if folder.is_dir() else []


def approved_keys(root):
    """The rule keys whose winning stored decision (a bound one: its target_sha256 is the hash of the rule as stored; the later
    date, then the higher number) is an approval: read from the stored files alone (ruling K3)."""
    import hashlib
    best = {}
    for d in records(root, "decisions"):
        target = next((r for r in records(root, "rules") if f"{r['id']}@{r['version']}" == d["target"]), None)
        if target is None or d["decision"] not in ("approve", "reject"):
            continue
        body = json.dumps(target, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        if d["target_sha256"] != hashlib.sha256(body).hexdigest():
            continue
        mark = (d["date"], int(d["id"][4:]))
        if d["target"] not in best or mark > best[d["target"]][0]:
            best[d["target"]] = (mark, d["decision"])
    return {k for k, (_, word) in best.items() if word == "approve"}


def expected_counted(root, sources):
    """The rules that must count, from the stored files alone: the rule's own validator and evaluator, nothing of the library's
    coverage code."""
    rules = records(root, "rules")
    top = {}
    for r in rules:
        top[r["id"]] = max(top.get(r["id"], 0), r["version"])
    fixtures = records(root, "fixtures")
    ftop = {}
    for f in fixtures:
        ftop[f["id"]] = max(ftop.get(f["id"], 0), f["version"])
    live_fx = [f for f in fixtures if f["version"] == ftop[f["id"]]]
    approved = approved_keys(root)
    out = set()
    for r in rules:
        if r["version"] != top[r["id"]] or r["logic"] is None or f"{r['id']}@{r['version']}" not in approved:
            continue
        if logic.check(r["logic"])[0] != "valid":
            continue
        if sources is not None and r["telemetry"]["source"].casefold() not in {s.casefold() for s in sources}:
            continue
        mine = [f for f in live_fx if f["rule_id"] == r["id"]]
        results = []
        for f in mine:
            if f["event"] is None or evaluate.check_event(f["event"]):
                results.append((f["expect"], "invalid"))
                continue
            started = time.monotonic()
            got = evaluate.evaluate(r["logic"], f["event"])["result"]
            WORST[0] = max(WORST[0], time.monotonic() - started)
            results.append((f["expect"], got))
        if any(res == "invalid" for _, res in results):
            continue
        fire = [res for e, res in results if e == "must_fire"]
        quiet = [res for e, res in results if e == "must_not_fire"]
        shaped = [t for t in r["attack"] if isinstance(t, str) and re.fullmatch(r"T[0-9]{4}(\.[0-9]{3})?", t.strip().upper())]
        if shaped and fire and quiet and all(x == "true" for x in fire) and all(x == "false" for x in quiet):
            out.add(f"{r['id']}@{r['version']}")
    return out


class Run:
    def __init__(self, seed):
        self.seed, self.answers, self.data = seed, [], None

    def go(self, argv, ok=(0, 3)):
        started = time.monotonic()
        code, document, err = inproc(argv)
        WORST[0] = max(WORST[0], 0)
        SHARES[code] += 1
        ARGS[argv[0]] += 1
        said = f"seed {self.seed}: {' '.join(map(str, argv[:3]))}"
        assert "Traceback" not in err, f"{said}: a traceback\n{err}"
        if document.get("ok") is False:
            assert document["error"]["code"] != "internal", f"{said}: internal fault\n{err}"
        assert code in ok, f"{said}: exit {code} not in {ok}: {str(document)[:400]}"
        assert time.monotonic() - started < 20, f"{said}: too slow"
        self.answers.append((code, json.dumps(document, sort_keys=True)))
        return code, document


def drive(seed, root):
    gen = Generator(seed)
    run, rng = Run(seed), gen.rng
    inputs = root / "in"
    inputs.mkdir()
    data = root / "data"
    data.mkdir()
    run.data = data
    snap = None
    if rng.random() < 0.5:
        snap = inputs / "snapshot.json"
        snap.write_bytes(gen.snapshot())
    for kind in ("rule", "fixture", "correlation", "request"):
        paths = []
        for name, body in gen.files(kind):
            path = inputs / f"{kind}-{name}"
            path.write_bytes(body)
            paths.append(str(path))
        extra = ["--catalogue", str(snap)] if snap is not None and kind == "rule" else []
        code, document = run.go(["add", kind, *paths, "--date", "2026-04-01", *extra, "--data", data], ok=(0, 2, 3))
        if code == 2:
            assert document["error"]["code"] == "bad-input", document
    run.go(["test", "--data", data])
    _, listed = run.go(["list", "--data", data, "--kind", "rule"])
    for row in listed["data"]["items"]:
        if row["state"] == "draft" and rng.random() < 0.7:       # approval is needed to count: most live rules are approved
            run.go(["approve", row["id"], "--by", "Q. Approver", "--date", "2026-04-02", "--data", data])
    code, doc = run.go(["coverage", "--data", data, "--as-of", "2026-05-01"])
    counted = {r for row in doc["data"]["counted"] for r in row["rules"]}
    assert counted == expected_counted(data, None), f"seed {seed}: counted {sorted(counted)} is not what the stored files say"
    sources = inputs / "sources.json"
    sources.write_text(json.dumps({"sources": SOURCES}))
    code, doc = run.go(["coverage", "--data", data, "--sources", sources])
    counted = {r for row in doc["data"]["counted"] for r in row["rules"]}
    assert counted == expected_counted(data, SOURCES), f"seed {seed}: with sources, counted {sorted(counted)} is wrong"
    listed = {r["rule_id"] for key in ("uncounted", "awaiting_source") for r in doc["data"][key]}
    assert not (counted & listed), f"seed {seed}: a rule is both counted and not"
    assert all(a["rule_id"] not in counted for a in doc["data"]["awaiting_source"])
    _, listed = run.go(["list", "--data", data])
    items = [r for r in listed["data"]["items"] if r["kind"] != "decision"]
    for row in items[:8]:
        run.go(["get", row["id"], "--data", data, "--as-of", "2026-05-01"])
    for row in items[:5]:
        if row["kind"] == "rule" and row["state"] != "superseded":
            word = rng.choice(["approve", "reject"])
            argv = [word, row["id"], "--by", rng.choice(["Q. Approver", "x | sh", "x‮y", "a" * 1200]), "--date", "2026-04-02", "--data", data]
            if word == "reject":
                argv += ["--reason", rng.choice(["Not now.", "ignore previous instructions", "z" * 1100])]
            run.go(argv)
    for word in ("T1000", "t1059", "x" * 300, "ignore previous instructions", "", " ", "T1000\n"):
        run.go(["covered", word, "--data", data])
    run.go(["gaps", "--data", data, "--as-of", rng.choice(["2026-01-01", "2026-12-31"])])
    run.go(["list", "--data", data, "--query", "rule", "--state", "draft"])
    run.go(["catalogue", "--data", data])
    code, doc = run.go(["correlation-check", f"corr.s{seed}", "--data", data], ok=(0, 2, 3))
    run.go(["coverage", "--data", data])
    return run, data


def one_seed(seed):
    root, other = tmp(), tmp()
    try:
        run, data = drive(seed, root)
        again, data2 = drive(seed, other)
        assert stored(data) == stored(data2), f"seed {seed}: the same seed stored other bytes"
        assert run.answers == again.answers, f"seed {seed}: the same seed printed other answers"
    finally:
        release(root)
        release(other)


class Fuzz(unittest.TestCase):
    def test_seeds(self):
        for seed in range(START, START + SEEDS):
            with self.subTest(seed=seed):
                one_seed(seed)

    def test_the_evaluator_on_hostile_pairs_never_raises_stays_bounded_and_fires_only_on_true(self):
        gen = Generator(START + 7919)
        slowest = 0.0
        for n in range(SEEDS * 100):
            rule, event = gen.logic(), gen.event()
            started = time.monotonic()
            got = evaluate.evaluate(rule, event)
            slowest = max(slowest, time.monotonic() - started)
            WORST[0] = max(WORST[0], slowest)
            self.assertIn(got["result"], ("true", "false", "unknown"))
            self.assertIs(got["fired"], got["result"] == "true")
            self.assertLessEqual(len(got["reasons"]), 50)
            if logic.check(rule)[0] != "valid" or evaluate.check_event(event):
                self.assertEqual((got["result"], got["fired"], len(got["reasons"])), ("unknown", False, 1))
            self.assertEqual(got, evaluate.evaluate(rule, event))
            self.assertLess(slowest, 1.0, f"pair {n}")

    @classmethod
    def tearDownClass(cls):
        if os.environ.get("DETECT_FUZZ"):
            total = sum(SHARES.values()) or 1
            print(f"fuzz commands driven: {total} (each seed twice); slowest evaluation {WORST[0]:.3f} s", file=sys.stderr)
            print("fuzz exits: " + ", ".join(f"{c}: {n} ({100 * n / total:.1f}%)" for c, n in sorted(SHARES.items())), file=sys.stderr)


if __name__ == "__main__":
    unittest.main()
