"""Helpers of the tests: temporary folders that are removed by their exact path, and a fresh process of the command."""

import atexit
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
EXAMPLES = REPO / "detectlib" / "data" / "examples"
INPUTS = REPO / "detectlib" / "data" / "inputs"
CATALOGUES = REPO / "detectlib" / "data" / "catalogues"
KINDS = ("rules", "fixtures", "correlations", "requests", "decisions")
_made = []


def place():
    """Where the test folders go: the folder TMPDIR names, else /dev/shm, else the default place."""
    return os.environ.get("TMPDIR") or ("/dev/shm" if os.path.isdir("/dev/shm") else None)


def tmp(test=None):
    """A new folder; removed by its exact path when `test` ends (else at the end of the process)."""
    path = Path(tempfile.mkdtemp(dir=place()))
    _made.append(path)
    if test is not None:
        test.addCleanup(release, path)
    return path


def release(path):
    shutil.rmtree(path, ignore_errors=True)
    if path in _made:
        _made.remove(path)


atexit.register(lambda: [release(path) for path in list(_made)])


def write(folder, name, value):
    """A file `name` (a path under folder) holding the bytes or text given, or value as JSON."""
    path = Path(folder) / name
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(value, bytes):
        path.write_bytes(value)
    elif isinstance(value, str):
        path.write_text(value, encoding="utf-8")
    else:
        path.write_text(json.dumps(value, indent=1, sort_keys=True), encoding="utf-8")
    return path


def _option(argv, name):
    argv = [str(a) for a in argv]
    return argv[argv.index(name) + 1] if name in argv and argv.index(name) + 1 < len(argv) else None


JUDGED = ("get", "list", "gaps", "catalogue", "test", "coverage", "covered", "correlation-check", "check", "add", "approve",
          "reject", "request-close")


def same_in_substance(shown, want):
    """What differs between a coverage document the library printed and the one the checker derives: the techniques and their rules,
    every uncounted rule with its reason, the awaiting-source rules, the evasion gaps with their reasons, the sources, the date."""
    out = []
    for key in ("counted", "generated"):
        if shown.get(key) != want.get(key):
            out.append(f"{key} is not the derived one")
    for key, fields in (("uncounted", ("rule_id", "reason")), ("awaiting_source", ("rule_id",)),
                        ("evasion_gaps", ("rule_id", "fixture_id", "reason"))):
        rows = lambda doc: sorted(tuple(r[f] for f in fields) for r in doc[key])
        got = rows(shown)
        if key == "uncounted":       # the danger screen may withhold a reason: it is then shown as a placeholder
            got = [(rid, reason if not reason.startswith("[withheld: ") else dict(rows(want)).get(rid)) for rid, reason in got]
        if got != rows(want):
            out.append(f"{key} is not the derived one")
    if sorted(shown["sources"]) != sorted(want["sources"]):
        out.append("sources is not the derived one")
    return out


def judged(argv, document):
    """The checker's verdict on an answer: every `--json` answer a test gets goes through lint.check_answer, and a coverage
    document through lint.check_coverage too, against the folder it was made from, so the library and the checker cannot
    drift apart. The folder is the one --data names, else the shipped examples; a write without --data is a dry run and is not
    judged; a read that used the private folder (--context) is not judged, the checker does not read the overlay."""
    from detectlib import lint
    argv = [str(a) for a in argv]
    command = argv[0] if argv else ""
    if command not in JUDGED or "--context" in argv:
        return []
    if command in ("add", "approve", "reject", "request-close") and "--data" not in argv:
        return []
    folder = _option(argv, "--data") or str(EXAMPLES)
    as_of, sources = _option(argv, "--as-of"), _option(argv, "--sources")
    cats = [a for i, a in enumerate(argv) if i and argv[i - 1] == "--catalogue"]
    try:
        problems = lint.check_answer(document, folder, cats, sources, as_of)
        if command == "coverage" and document.get("ok") and not document.get("cut"):      # a cut document shows part of it
            problems += lint.check_coverage(document["data"], folder, sources, as_of)
            problems += same_in_substance(document["data"], lint.derive_coverage(folder, sources, as_of))
    except (lint.FolderUnreadable, ValueError):
        return []
    return problems


def inproc(argv, judge=True):
    """(exit code, the parsed answer, standard error) of a command run in this process (much faster than a fresh one). The
    command is given --json; the answer is judged by the checker (`judge=False` for a folder a test has damaged on purpose)."""
    import io
    from unittest import mock
    from detectlib import cli
    out, err = io.TextIOWrapper(io.BytesIO(), encoding="utf-8"), io.StringIO()
    with mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
        code = cli.main([*map(str, argv), "--json"])
    out.flush()
    raw = out.buffer.getvalue().decode("utf-8")
    document = json.loads(raw)
    if judge and document.get("ok") is not None:
        found = judged(argv, document)
        assert not found, f"the checker judges the answer to {' '.join(map(str, argv[:2]))}: {found[:3]}"
    return code, document, err.getvalue()


def examples_copy(test):
    """A copy of the shipped examples in a temporary folder that is removed when the test ends."""
    root = tmp(test)
    for kind in KINDS:
        if (EXAMPLES / kind).is_dir():
            shutil.copytree(EXAMPLES / kind, root / kind)
    return root


def run(argv, env=None, cwd=None):
    """(exit code, stdout, stderr) of a fresh process of the command."""
    base = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(REPO)}
    done = subprocess.run([sys.executable, "-B", "-m", "detectlib", *map(str, argv)], capture_output=True,
                          env={**base, **(env or {})}, cwd=cwd or REPO, timeout=300)
    return done.returncode, done.stdout.decode("utf-8"), done.stderr.decode("utf-8")


def run_json(argv, judge=True, **kw):
    """(exit code, the parsed answer, standard error) of a fresh process of the command, given --json."""
    code, out, err = run([*argv, "--json"], **kw)
    document = json.loads(out)
    if judge and document.get("ok") is not None and document.get("schema") == "library-answer/1":
        found = judged([str(a) for a in argv], document)
        assert not found, f"the checker judges the answer to {' '.join(map(str, argv[:2]))}: {found[:3]}"
    return code, document, err
