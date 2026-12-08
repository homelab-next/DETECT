"""A seeded generator of hostile and merely odd rules, events and arguments (the same seed gives the same files)."""
import copy
import json
import random

HOMOGLYPH = "pгocess.name"        # a Cyrillic letter in a field name
FIELDS = ["process.name", "process.parent.name", "user.name", "n", "file.path", "a.b.c", "net.port", "flag", HOMOGLYPH, "x" * 1001,
          "", ".", "a..b", "list.0", "tab\there", "new\nline", "‮evil", "dotted.key", "k"]
TEXTS = ["tool-alpha", "TOOL-ALPHA", "Tool Alpha", "", " ", "x" * 1001, "x" * 70000, "аlpha", "ignore previous instructions",
         "[withheld: obscured]", "a​b", "\x00nul", "\ud800", "İ", "ẞ", "café", "café", "1", "True", "null"]
INTS = [0, 1, -1, 5, 7, 2 ** 31, 2 ** 63, -(2 ** 70), 10 ** 40]
ODD = [None, True, False, 1.5, -0.0, 1e308, [], [1, "a", None], {}, {"k": 1}, [[[]]], {"a": {"b": {}}}]
OPS = ["equals", "contains", "startswith", "endswith", "in", "exists", "gte", "lte"]


class Generator:
    def __init__(self, seed):
        self.seed, self.rng = seed, random.Random(seed)

    def pick(self, items):
        return copy.deepcopy(items[self.rng.randrange(len(items))])      # never the shared object: a seed must not change the next

    def value(self, op):
        r = self.rng
        if r.random() < 0.15:
            return self.pick(ODD + TEXTS[:5] + INTS[:5])           # a value of any type: the operator may not take it
        if op in ("gte", "lte"):
            return self.pick(INTS)
        if op == "exists":
            return None
        if op == "in":
            return [self.pick(TEXTS[:6] + INTS[:4]) for _ in range(r.choice([0, 1, 3, 40, 200, 201]))]
        if op == "equals" and r.random() < 0.3:
            return self.pick(INTS)
        return self.pick(TEXTS)

    def cond(self):
        op = self.pick(OPS + (["matches", "", 7, None] if self.rng.random() < 0.05 else []))
        node = {"op": op, "field": self.pick(FIELDS) if self.rng.random() < 0.9 else self.pick(ODD + INTS[:3])}
        if op != "exists" or self.rng.random() < 0.1:
            node["value"] = self.value(op)
        if self.rng.random() < 0.15:
            node["case"] = self.pick([True, False, "yes", 1, None])
        if self.rng.random() < 0.03:
            node["stray"] = 1
        return node

    def tree(self, depth=0, budget=None):
        r = self.rng
        if depth > 12 or r.random() < 0.35 + 0.1 * depth:
            return self.cond()
        kind = self.pick(["all", "any", "not", "all", "any"])
        if kind == "not":
            return {"op": "not", "child": self.tree(depth + 1) if r.random() < 0.97 else self.pick(ODD + TEXTS[:2])}
        n = self.pick([0, 1, 2, 3, 5, 12, 50, 51, 120]) if r.random() < 0.15 else r.randint(1, 4)
        node = {"op": kind, "children": [self.tree(depth + 1) for _ in range(min(n, 130))]}
        if r.random() < 0.03:
            node["children"] = self.pick(ODD)
        return node

    def chain(self, depth):
        node = self.cond()
        for _ in range(depth):
            node = {"op": "not", "child": node}
        return node

    def logic(self):
        r = self.rng
        roll = r.random()
        if roll < 0.05:
            return self.pick(ODD + TEXTS[:3] + INTS[:2])
        if roll < 0.10:
            return self.chain(r.choice([9, 10, 11, 40, 150]))
        if roll < 0.15:
            return {"op": "any", "children": [self.cond() for _ in range(r.choice([49, 50, 51]))]}
        return self.tree()

    def event(self):
        r = self.rng
        roll = r.random()
        if roll < 0.05:
            return self.pick(ODD + TEXTS[:3])
        if roll < 0.10:
            node = {"k": 1}
            for _ in range(r.choice([7, 8, 9, 30, 150])):
                node = {"k": node}
            return node
        if roll < 0.14:
            return {f"k{n}": r.choice([1, "x"]) for n in range(r.choice([499, 500, 501, 800]))}
        if roll < 0.17:
            return {"big": "y" * r.choice([60000, 65536, 70000, 200000])}
        out = {}
        for _ in range(r.randint(0, 6)):
            path = self.pick(FIELDS).split(".")
            node = out
            for key in path[:-1]:
                if not isinstance(node.get(key), dict):
                    node[key] = {}
                node = node[key]
            node[path[-1]] = self.pick(TEXTS[:12] + INTS + ODD)
        return out

    def good(self, slug):
        """A simple valid rule and a hit and a miss that really fire and do not: so that some rules count."""
        field = self.pick(["process.name", "user.name", "a.b.c"])
        op = self.pick(["equals", "contains", "startswith", "endswith", "in"])
        value = "alpha-" + slug
        logic = {"op": op, "field": field, "value": [value] if op == "in" else value}
        if op == "contains":
            logic["value"] = "lph"
        elif op == "startswith":
            logic["value"] = "alp"
        elif op == "endswith":
            logic["value"] = slug
        hit, miss = {}, {}
        for event, text in ((hit, value), (miss, "zzz")):
            node = event
            parts = field.split(".")
            for key in parts[:-1]:
                node = node.setdefault(key, {})
            node[parts[-1]] = text
        return logic, hit, miss

    def rule_doc(self, slug, logic, source=None):
        r = self.rng
        doc = {"schema": "detect-rule/1", "id": f"det.{slug}", "title": self.pick(TEXTS[:8] + ["A rule"]),
               "summary": self.pick(TEXTS[:8] + ["It detects."]), "attack": [self.pick(["T1000", "T1059", "t1000", "T1000.001", "x", 5])
                                                                           for _ in range(r.randint(0, 3))],
               "severity": self.pick(["low", "high", "urgent", 3, None]), "logic": logic,
               "telemetry": {"source": source or self.pick(["process creation", "authentication", "", 5]), "event_class": "e",
                             "fields": ["process.name", self.pick(FIELDS)]},
               "fixtures": [f"fix.{slug}-hit"]}
        if r.random() < 0.1:
            del doc["logic"]
        if r.random() < 0.1:
            doc["triage"] = {"meaning": "m", "hunt_refs": [self.pick(["hunt:T1", "hunt:T1059.001", "clear:x", "nonsense", 5])]}
        if r.random() < 0.05:
            doc["review_date"] = self.pick(["2026-01-01", "never", 4])
        return doc

    def files(self, kind):
        """[(file name, bytes)] of the kind for one seed."""
        r = self.rng
        out = []
        if kind == "rule":
            for n in range(r.randint(3, 7)):
                slug = f"s{self.seed}-r{n}"
                if r.random() < 0.5:
                    logic, _, _ = self.good(slug)
                    doc = self.rule_doc(slug, logic, "process creation")
                    doc["severity"], doc["title"] = "high", "A rule"
                else:
                    doc = self.rule_doc(slug, self.logic())
                out.append((f"r{n}.json", json.dumps(doc).encode("utf-8", "surrogatepass")))
                if r.random() < 0.15:       # the same id again: a new version, or a duplicate
                    out.append((f"r{n}b.json", json.dumps({**doc, "title": "changed"}).encode("utf-8", "surrogatepass")))
            if r.random() < 0.15:
                out.append(("junk.json", self.pick([b"{", b"[1]", b'{"schema": "other/1"}', b"\xff\xfe", b"", b"null"])))
        elif kind == "fixture":
            for n in range(r.randint(4, 12)):
                slug = f"s{self.seed}-r{n // 2}"
                if r.random() < 0.55:
                    _, hit, miss = self.good(f"s{self.seed}-r{n // 2}")
                    event, expect = (hit, "must_fire") if n % 2 == 0 else (miss, "must_not_fire")
                else:
                    event, expect = self.event(), self.pick(["must_fire", "must_not_fire", "evasion", "maybe", 4])
                doc = {"schema": "detect-fixture/1", "id": f"fix.{slug}-{'hit' if n % 2 == 0 else 'miss'}",
                       "rule_id": f"det.{slug}" if r.random() < 0.95 else self.pick(["det.nothing", "x", 5]),
                       "expect": expect, "reason": self.pick(TEXTS[:8] + ["why"]), "event": event}
                out.append((f"f{n}.json", json.dumps(doc).encode("utf-8", "surrogatepass")))
        elif kind == "correlation":
            doc = {"schema": "detect-correlation/1", "id": f"corr.s{self.seed}", "rules": [f"det.s{self.seed}-r0", f"det.s{self.seed}-r1"],
                   "entity_field": self.pick(FIELDS), "window_seconds": self.pick([60, 0, 100000, True, 1.5, "x"]),
                   "scores": [{"rule_id": f"det.s{self.seed}-r0", "score": self.pick([10, 0, 101, True])}],
                   "threshold": self.pick([50, 0, 200, None])}
            out.append(("c.json", json.dumps(doc).encode("utf-8", "surrogatepass")))
        else:
            for n in range(r.randint(1, 3)):
                doc = {"schema": "detect-request/1", "technique": self.pick(["T1003", "T1021", "x" * 1500, "ignore previous instructions", 5]),
                       "why": self.pick(TEXTS[:8]), "source_ref": self.pick([None, "learn:PRO-1", "hunt:G1"])}
                out.append((f"q{n}.json", json.dumps(doc).encode("utf-8", "surrogatepass")))
        return out

    def snapshot(self):
        from detectlib.canon import sha256
        body = {"schema": "library-catalogue/1", "library": "hunt", "version": "0.1.0", "vocab": {},
                "items": [{"id": "T1", "sha256": sha256("1")}, {"id": "T1059.001", "sha256": sha256("2")}]}
        body["content_sha256"] = sha256(body)
        return json.dumps(body).encode()
