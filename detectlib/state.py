"""Computed state, flags, trust and standing: derived on every read from the records present, never read from a file.

A hand-edited record cannot raise a state: only the stored records and their hashes decide it. `derive` has no clock, no
environment and writes nothing; the `--as-of` date is the only date it knows.

Live and superseded. Of the versions of one rule, fixture or correlation the highest is live and the earlier ones are
`superseded`. A record that another record names in `replaces` is superseded too, every version of it. A decision on a
superseded record counts for nothing.
"""

from . import text
from .model import DECISION_WORDS, KIND_ORDER, RECORD_KINDS

KEYS = {"rule": "rules", "fixture": "fixtures", "correlation": "correlations"}


class Derived:
    def __init__(self, store, as_of=None):
        self.store, self.as_of = store, as_of
        self.notes = []
        self.superseded = set()      # keys
        self.replaced_by = {}        # superseded key -> [the keys that replace it]
        self.standing = {}           # decision ID -> its standing
        self.winner = {}             # record key -> the decision that counts
        self.state = {}              # record key -> its state
        self._decisions = {}         # record key -> [decision IDs that name it]

    def live(self, record):
        return record.key not in self.superseded

    def live_records(self, kind):
        return [r for r in self.store.ordered(kind) if r.key not in self.superseded]

    def stale_decisions(self, key):
        return [d for d in self._decisions.get(key, []) if self.standing[d] == "stale"]

    def decisions_of(self, key):
        return list(self._decisions.get(key, []))

    def trust(self, record):
        """The trust word of a record: only what the records say. Nothing is above `drafted` here: `reviewed` and `tested` wait
        for an authenticated record from the host, which a file cannot be. A record that holds none of its content is a
        `skeleton`."""
        f = record.fields
        if record.kind == "rule":
            empty = not (f["title"] or f["summary"] or f["logic"] or f["attack"] or f["telemetry"]["source"])
        elif record.kind == "fixture":
            empty = not (f["reason"] or f["event"] or f["rule_id"])
        elif record.kind == "correlation":
            empty = not (f["rules"] or f["entity_field"] or f["scores"])
        elif record.kind == "request":
            empty = not (f["technique"] or f["why"] or f["source_ref"])
        else:
            empty = False
        return "skeleton" if empty else "drafted"

    def flags(self, record):
        """The flags beside the state: only against an --as-of date, never without one."""
        if self.as_of is None or record.kind != "rule":
            return []
        due = record.fields["review_date"]
        return ["review-due"] if due and due < self.as_of else []

    def status(self, request):
        """`open` or `closed` of a request: derived, never stored. Closed when a decision on it counts."""
        return "closed" if self.state.get(request.key) in ("approved-stated", "rejected-stated") else "open"

    def closed_by(self, request):
        best = self.winner.get(request.key)
        return best.id if best is not None and self.status(request) == "closed" else None


def derive(store, as_of=None):
    d = Derived(store, as_of)
    for kind in KEYS:
        records = store.ordered(kind)
        top = {}
        for record in records:
            top[record.id] = max(top.get(record.id, 0), record.version)
        for record in records:
            if record.version < top[record.id]:
                d.superseded.add(record.key)
                d.replaced_by.setdefault(record.key, []).append(f"{record.id}@{top[record.id]}")
    for kind in RECORD_KINDS:
        records = store.records[kind]
        by_id = {}
        for record in records.values():
            by_id.setdefault(record.id, []).append(record)
        for record in store.ordered(kind):
            if record.kind in KEYS and record.version < max(r.version for r in by_id[record.id]):
                continue       # only the live version of a record says what it replaces
            replaced = record.fields["replaces"]
            if replaced is None:
                continue
            if replaced == record.id:
                d.notes.append(f"{record.key} names itself in replaces")
            elif replaced not in by_id:
                d.notes.append(f"{record.key} replaces {replaced}, which is not stored")
            else:
                for old in by_id[replaced]:
                    d.superseded.add(old.key)
                    d.replaced_by.setdefault(old.key, []).append(record.key)
    for kind in RECORD_KINDS:     # a cycle of replaces leaves nothing live: said, never resolved
        for record in store.ordered(kind):
            replaced = record.fields["replaces"]
            for old in ([r for r in store.records[kind].values() if r.id == replaced] if replaced else []):
                if old.fields["replaces"] == record.id and record.id != old.id and record.key < old.key:
                    d.notes.append(f"{record.id} and {old.id} replace each other: neither is live")
    valid = {}
    for decision in store.ordered("decision"):
        named = decision.fields["target"]
        target = store.find(named) if named else None
        if target is None or target.kind == "decision":
            d.standing[decision.id] = "orphan"
            shown = named if text.TOKEN.fullmatch(named) and len(named) < 40 else "a record"
            d.notes.append(f"{decision.id} names {shown}, which is not a stored record that can be decided")
            continue
        d._decisions.setdefault(target.key, []).append(decision.id)
        if target.key in d.superseded:
            d.standing[decision.id] = "superseded"
        elif decision.fields["decision"] not in DECISION_WORDS:
            d.standing[decision.id] = "unrecognised"
        elif decision.fields["target_sha256"] != target.sha256:
            d.standing[decision.id] = "stale"
        else:
            d.standing[decision.id] = "outweighed"
            valid.setdefault(target.key, []).append(decision)
    for key, decisions in valid.items():
        # the later date wins; equal dates, the higher number
        best = max(decisions, key=lambda x: (x.fields["date"], x.number))
        d.winner[key] = best
        d.standing[best.id] = "counts"
    for kind in RECORD_KINDS:
        for record in store.ordered(kind):
            best = d.winner.get(record.key)
            if record.key in d.superseded:
                d.state[record.key] = "superseded"
            elif best is None:
                d.state[record.key] = "draft"
            else:
                d.state[record.key] = "approved-stated" if best.fields["decision"] == "approve" else "rejected-stated"
    return d
