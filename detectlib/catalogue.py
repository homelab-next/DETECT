"""DETECT's records as a library-catalogue/1 snapshot, for another library to match against: one item per stored record, with
its title, its sections, its trust word and a hash of what is shown. Nothing in it comes from the clock or the machine: the same
data folder gives the same bytes.
"""

from . import __version__, answer as view, contract
from .canon import sha256


def build(library):
    """(the snapshot, whether the folder held anything odd)."""
    items = []
    for record in library.records():
        item = library.item(record)
        row = {"id": item.key, "kind": item.kind, "title": item.title, "sections": list(item.sections),
               "status": item.status, "state": item.state, "action_effect": view.ACTION_EFFECT, "sha256": item.sha256}
        if item.standing is not None:
            row["standing"] = item.standing
        items.append(row)
    found = {"schema": contract.CATALOGUE, "library": "detect", "version": __version__, "items": items, "vocab": {}}
    found["content_sha256"] = sha256(found)
    return found, library.incomplete()
