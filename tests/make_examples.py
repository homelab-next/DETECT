"""Make the shipped example folder (detectlib/data/examples) BY RUNNING THE LIBRARY: nothing in it is hand-written.

    python3 -m tests.make_examples DEST      make the folder at DEST (a new or empty folder)
    python3 -m tests.make_examples --ship    replace the shipped folder with a fresh one

The inputs are the invented files under detectlib/data/inputs. The sequence is the one a person would type: the rules (one of
them twice, so it has two versions), their example events, two correlation definitions, three requests, then the decisions.
A test makes the folder again and compares it with the shipped one byte for byte.
"""

import shutil
import sys

from .support import CATALOGUES, EXAMPLES, INPUTS, KINDS, release, run, tmp


def files(prefix):
    return sorted(INPUTS.glob(f"{prefix}-*.toml"))


def steps():
    hunt = CATALOGUES / "hunt-example.json"
    out = [["add", "rule", *files("rule"), "--catalogue", hunt, "--date", "2026-01-10"],
           ["add", "fixture", *files("fix"), "--date", "2026-01-12"],
           ["add", "correlation", *files("corr"), "--date", "2026-01-15"],
           ["add", "request", *files("req"), "--date", "2026-01-20"]]
    who = ["--by", "Reviewer One"]
    out += [["approve", "det.example-process-spawn@1", *who, "--date", "2026-02-01"],
            ["approve", "det.example-auth-burst", *who, "--date", "2026-02-02"],
            ["approve", "det.example-network-port@1", *who, "--date", "2026-02-03"],
            ["approve", "det.example-file-drop@1", *who, "--date", "2026-02-04"],
            ["reject", "det.example-wrong-fixture@1", *who, "--date", "2026-02-05", "--reason",
             "The example event for the rule is wrong: fix it first."],
            ["approve", "corr.example-process-and-login@1", *who, "--date", "2026-02-06"],
            ["request-close", "DRQ-0001", *who, "--date", "2026-02-10"]]
    return out


def build(dest):
    """Make the folder at dest; every command must exit 0 or 3 (a note), else RuntimeError names it."""
    from pathlib import Path
    dest = Path(dest)
    dest.mkdir(exist_ok=True)
    for argv in steps():
        code, out, err = run([*argv, "--data", dest])
        if code not in (0, 3):
            raise RuntimeError(f"{argv[0]} exited {code}: {out[:300]} {err[:300]}")
    return dest


def main(argv):
    if argv == ["--ship"]:
        work = tmp()
        try:
            made = build(work / "examples")
            for kind in KINDS:
                shutil.rmtree(EXAMPLES / kind, ignore_errors=True)
                shutil.copytree(made / kind, EXAMPLES / kind)
        finally:
            release(work)
        return 0
    if len(argv) == 1 and not argv[0].startswith("-"):
        build(argv[0])
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
