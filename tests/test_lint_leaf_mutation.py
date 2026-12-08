"""Every leaf of every record of the clean folder, changed, mistyped and deleted one at a time, must be refused, noted,
change a derived result (state, fixture result, coverage), or sit on the short allow-list below with its reason."""
import copy
import json
import os
import unittest

from detectlib import lint
from . import lintdata as L


def leaves(value, path=()):
    """Every path to a leaf: a scalar, an empty container, or any entry (a key or a list item) that can be deleted."""
    if isinstance(value, dict) and value:
        for k in sorted(value):
            yield from leaves(value[k], path + (k,))
    elif isinstance(value, list) and value:
        for i in range(len(value)):
            yield from leaves(value[i], path + (i,))
    else:
        yield path


def get(rec, path):
    for p in path:
        rec = rec[p]
    return rec


def new_value(old):
    if isinstance(old, bool):
        return not old
    if isinstance(old, int):
        return old + 1
    if isinstance(old, str):
        return old + "~"
    if old is None:
        return "x"
    return ["x"] if isinstance(old, dict) else {"x": 1}


def wrong_type(old):
    if isinstance(old, str):
        return 7
    if isinstance(old, bool):
        return "true"
    if isinstance(old, int):
        return "1"
    if old is None:
        return 5
    return "x"


def apply(rec, path, how):
    parent = get(rec, path[:-1])
    last = path[-1]
    if how == "delete":
        del parent[last]
        return
    old = parent[last]
    parent[last] = new_value(old) if how == "change" else wrong_type(old)


# The allow-list: a decision's free text. No other record repeats a person's name or reason, and neither is bound by a hash.
def allowed(sub, path, how, rec):
    pat = ".".join("*" if isinstance(p, int) else p for p in path)
    if sub == "decisions" and pat in ("by", "reason") and how == "change":
        return "a person's name or free reason: no other record says what it was"
    return None


class LeafMutation(unittest.TestCase):
    def signature(self, folder, snap, src):
        return (lint.derive_states(folder), lint.derive_fixture_results(folder), lint.derive_coverage(folder, src))

    def test_every_leaf_is_covered_or_allow_listed(self):
        work = L.tmp(self)
        folder = os.path.join(work, "f")
        recs = L.clean(folder)
        snap, src = os.path.join(work, "s.json"), os.path.join(work, "src.json")
        L.write_snapshot(snap)
        L.write_sources(src)
        base = lint.check_folder(folder, [snap], src)
        self.assertEqual(base[0], [])
        sig = self.signature(folder, snap, src)
        missed, tried, used = [], 0, {}
        for sub, items in recs.items():
            for name, rec in items.items():
                target = os.path.join(folder, sub, name)
                for path in leaves(rec):
                    for how in ("change", "type", "delete"):
                        mutant = copy.deepcopy(rec)
                        try:
                            apply(mutant, path, how)
                        except (KeyError, IndexError, TypeError):
                            continue
                        with open(target, "w", encoding="utf-8") as fh:
                            json.dump(mutant, fh, sort_keys=True)
                        tried += 1
                        if lint.check_folder(folder, [snap], src) != base:
                            continue
                        if self.signature(folder, snap, src) != sig:
                            continue
                        why = allowed(sub, path, how, rec)
                        if why:
                            used[why] = used.get(why, 0) + 1
                        else:
                            missed.append((sub, name, ".".join(map(str, path)), how))
                with open(target, "w", encoding="utf-8") as fh:
                    json.dump(rec, fh, sort_keys=True)
        self.assertGreater(tried, 1000)
        self.assertEqual(missed, [])
        self.assertLessEqual(len(used), 3, "the allow-list is short")

    def test_every_leaf_of_a_record_is_checked_even_with_the_hash_resealed(self):
        """A mutation that also repairs the hash is the harder one: the content itself must still be read. Each such leaf
        must be refused, noted, or change a derived result; the rest are listed as what only the hash guards."""
        work = L.tmp(self)
        folder = os.path.join(work, "f")
        recs = L.clean(folder)
        snap, src = os.path.join(work, "s.json"), os.path.join(work, "src.json")
        L.write_snapshot(snap)
        L.write_sources(src)
        base = lint.check_folder(folder, [snap], src)
        sig = self.signature(folder, snap, src)
        unguarded = {}
        kinds = {"rules": "rule", "fixtures": "fixture", "correlations": "correlation", "requests": "request"}
        for sub, items in recs.items():
            if sub not in kinds:
                continue
            for name, rec in items.items():
                target = os.path.join(folder, sub, name)
                for path in leaves(rec):
                    if path[0] in ("content_hash", "schema", "id", "version"):
                        continue
                    for how in ("change", "type", "delete"):
                        mutant = copy.deepcopy(rec)
                        try:
                            apply(mutant, path, how)
                        except (KeyError, IndexError, TypeError):
                            continue
                        L.seal(kinds[sub], mutant)
                        with open(target, "w", encoding="utf-8") as fh:
                            json.dump(mutant, fh, sort_keys=True)
                        if lint.check_folder(folder, [snap], src) == base and self.signature(folder, snap, src) == sig:
                            unguarded.setdefault(sub + "." + str(path[0]), 0)
                            unguarded[sub + "." + str(path[0])] += 1
                with open(target, "w", encoding="utf-8") as fh:
                    json.dump(rec, fh, sort_keys=True)
        # free texts and tags that no other record repeats cannot be told from the original once the hash is repaired; a name in
        # a rule's `fixtures` that another version of the rule repeats is informational (ruling K8: the fixture's rule_id links)
        allowed_keys = {"correlations.scores", "correlations.threshold", "correlations.window_seconds", "fixtures.event",
                        "fixtures.reason", "rules.fixtures", "requests.source_ref", "requests.why", "rules.attack", "rules.catalogue",
                        "rules.logic", "rules.references_checked", "rules.summary", "rules.telemetry", "rules.title",
                        "rules.triage"}
        self.assertEqual(sorted(set(unguarded) - allowed_keys), [])

    def test_the_allow_list_entries_really_are_undetectable(self):
        work = L.tmp(self)
        folder = os.path.join(work, "f")
        recs = L.clean(folder)
        snap, src = os.path.join(work, "s.json"), os.path.join(work, "src.json")
        L.write_snapshot(snap)
        L.write_sources(src)
        base = lint.check_folder(folder, [snap], src)
        rec = recs["decisions"]["DEC-0002.json"]
        for field in ("by", "reason"):
            with open(os.path.join(folder, "decisions", "DEC-0002.json"), "w", encoding="utf-8") as fh:
                json.dump(dict(rec, **{field: rec[field] + "~"}), fh)
            self.assertEqual(lint.check_folder(folder, [snap], src), base, field)


if __name__ == "__main__":
    unittest.main()
