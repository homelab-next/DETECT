"""The detect command: describe the library, list what it holds, get one record or one part of it, list the gaps, write the
catalogue, print a template, store records from files (add), state a person's decision on one (approve, reject, request-close),
run every fixture through the evaluator (test), print the derived coverage (coverage, covered, correlation-check) and run the
invented scenarios.

With --json a command prints one library-answer/1 (or the catalogue or describe document) and nothing else; a command line that
cannot be read is then answered with the error unknown-argument. Without --json it prints a text form. Only add, approve, reject
and request-close write, and only their own records under --data; nothing is run, deployed or fetched. The library takes no
action.

Exit 0 done; 3 served with something left out or odd; 1 refused or a failed check; 2 input it does not know or cannot read.
"""

import argparse
import os
import sys
import traceback

from . import catalogue, checkcmd, context, contract, coverage, decide, describe, intake, serve, snapshot, store, template
from .canon import dumps
from .files import Unreadable
from .model import TOKEN

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "examples")
COMMANDS = ("describe", "catalogue", "get", "list", "gaps", "template", "add", "approve", "reject", "request-close", "test",
            "coverage", "covered", "correlation-check", "check", "scenarios")


class Unreadable_(Exception):
    pass


class Parser(argparse.ArgumentParser):
    def __init__(self, **kw):
        super().__init__(allow_abbrev=False, **kw)

    def error(self, message):
        raise Unreadable_(message)


def parser():
    top = Parser(prog=TOKEN, description="Detection content as data: records, example events and derived coverage; nothing here acts.")
    common = Parser(add_help=False)
    common.add_argument("--json", action="store_true", help="print the library-answer/1 document")
    common.add_argument("--data", help="a data folder of stored records; without it the invented examples are read")
    common.add_argument("--context", help="the private folder; only its detect/ folder is read (else FAMILY_PRIVATE_DIR)")
    snaps = Parser(add_help=False)
    snaps.add_argument("--catalogue", action="append", default=[], metavar="FILE",
                       help="one library's catalogue --json output (library-catalogue/1); repeatable")
    asof = Parser(add_help=False)
    asof.add_argument("--as-of", dest="as_of", metavar="D", help="YYYY-MM-DD: review-due is checked against it and coverage is dated "
                      "with it (nothing reads a clock)")
    src = Parser(add_help=False)
    src.add_argument("--sources", metavar="FILE", help='a JSON file {"sources": ["..."]}: the telemetry sources that are collected')
    sub = top.add_subparsers(dest="command", parser_class=Parser, required=True)
    sub.add_parser("describe", parents=[common], help="what the library emits")
    sub.add_parser("catalogue", parents=[common], help="the records as a library-catalogue/1 document")
    one = sub.add_parser("get", parents=[common, snaps, asof], help="one record, or one section of it")
    one.add_argument("id")
    one.add_argument("--section")
    many = sub.add_parser("list", parents=[common, snaps, asof], help="the records")
    many.add_argument("--kind")
    many.add_argument("--state")
    many.add_argument("--query")
    many.add_argument("--limit")
    gap = sub.add_parser("gaps", parents=[common, snaps, asof], help="every gap: what is missing, failing or open")
    gap.add_argument("--limit")
    tpl = sub.add_parser("template", parents=[common], help="a commented skeleton to fill (reads no data folder)")
    tpl.add_argument("kind")
    only = Parser(add_help=False)
    only.add_argument("--json", action="store_true", help="print the library-answer/1 document")
    sub.add_parser("scenarios", parents=[only], help="run the invented end-to-end scenarios")
    tst = sub.add_parser("test", parents=[common, asof], help="run every fixture of the live rules through the evaluator")
    tst.add_argument("rule", nargs="?")
    sub.add_parser("coverage", parents=[common, asof, src], help="the derived detect-coverage/1")
    cov = sub.add_parser("covered", parents=[common, asof, src], help="is a technique covered: the counted rules or the reason")
    cov.add_argument("technique")
    sub.add_parser("check", parents=[common, snaps, asof, src],
                   help="the independent checker over the data folder: exit 0 clean, 3 notes, 1 a problem, 2 unreadable")
    cc = sub.add_parser("correlation-check", parents=[common], help="check a correlation definition")
    cc.add_argument("id")
    add = sub.add_parser("add", parents=[common, snaps], help="store records from TOML or JSON files (needs --data to store)")
    add.add_argument("kind")
    add.add_argument("files", nargs="*", metavar="FILE")
    add.add_argument("--date", required=True, help="YYYY-MM-DD: nothing here reads a clock")
    for word in ("approve", "reject", "request-close"):
        dec = sub.add_parser(word, parents=[common], help=f"write a stated {word} decision on a record (needs --data)")
        dec.add_argument("id")
        dec.add_argument("--by", required=True, help="who decides: a typed name proves nothing, so it is only stated")
        dec.add_argument("--date", required=True, help="YYYY-MM-DD: nothing here reads a clock")
        if word != "approve":
            dec.add_argument("--reason", help="why (required for reject: a reject without one is refused)")
    return top


def _limit(value):
    if value is None:
        return None
    return int(value) if value.isascii() and value.isdigit() else value


def text_of(document):
    """An answer as the text form: the status line first, then the notes, then what it says."""
    data = document["data"]
    head = document["trust"]["line"] if document.get("trust") else "status: none"
    out = [head] + [f"note: {note}" for note in document["notes"]]
    if "text" in data:
        out.append(data["text"])
    elif data.get("schema") == coverage.SCHEMA:
        out += [f"counted  {row['technique']}  {', '.join(row['rules'])}" for row in data["counted"]]
        out += [f"uncounted  {row['rule_id']}  {row['reason']}" for row in data["uncounted"]]
        out += [f"evasion gap  {row['rule_id']}  {row['fixture_id']}  {row['reason']}" for row in data["evasion_gaps"]]
        out += [f"awaiting-source  {row['rule_id']}  {row['source']}" for row in data["awaiting_source"]]
    elif "items" in data and document["command"] == "gaps":
        out += [f"{row['id']}  {row['title']}: {'; '.join(row['gaps'])}" for row in data["items"]]
        out.append(f"total: {data['total']}" + (f", {data['more']} more not shown" if data["more"] else ""))
    elif "items" in data:
        out += [f"{row['id']}  {row['kind']}  {row['state'] or row['standing']}  {row['status']}  {row['title']}"
                for row in data["items"]]
        out.append(f"total: {data['total']}" + (f", {data['more']} more not shown" if data["more"] else ""))
    return "\n".join(out) + "\n"


def _emit(out):
    sys.stdout.flush()
    sys.stdout.buffer.write(out.encode("utf-8"))
    sys.stdout.buffer.flush()


def _fail(command, code, message, as_json, private=False, nearest=()):
    document = contract.failure(command, code, message, nearest=nearest, private=private)
    if as_json:
        _emit(dumps(document))
    else:
        print(f"detect: {message}", file=sys.stderr)
    return contract.exit_of(document)


def _print(document, code, as_json):
    if as_json:
        _emit(dumps(document))
    elif document["ok"]:
        _emit(text_of(document))
    else:
        for said in [document["error"]["message"], *document["error"]["problems"]]:
            print(f"detect: {said}", file=sys.stderr)
    return code


def sources_of(path, overlay):
    """(the sources list or None, the notes about it, whether something was wrong): the file the command line names and the
    private folder's list; where both are given a source must be in both (the overlay only adds caution)."""
    given, notes, problem = None, [], False
    if path is not None:
        try:
            given, cut = coverage.read_sources(path)
            if cut:
                notes.append(cut)
                problem = True
        except Unreadable as bad:
            notes.append(f"sources file {bad}: it counts as not supplied")
            problem = True
    held = overlay.sources
    if given is not None and held is not None:
        keep = {s.casefold() for s in held}
        notes.append("the sources list of the private folder and the sources file were both used: a source must be in both")
        return [s for s in given if s.casefold() in keep], notes, problem
    return (held if given is None else given), notes, problem


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    as_json = "--json" in argv
    try:
        args = parser().parse_args(argv)
    except Unreadable_:
        made_out = next((word for word in argv if word in COMMANDS), "unknown")
        return _fail(made_out, "unknown-argument", "the command line cannot be read: see detect --help", as_json)
    except SystemExit as stop:      # --help
        return stop.code or 0
    command, as_json = args.command, args.json
    try:
        if command == "describe":
            _emit(dumps(describe.build()) if as_json else _describe_text(describe.build()))
            return 0
        if command == "template":
            document, code = template.answer(args.kind)
            return _print(document, code, as_json)
        if command == "scenarios":
            from . import scenarios
            document, code = scenarios.answer(scenarios.run_all())
            return _print(document, code, as_json)
        overlay = context.load(context.resolve(args.context, os.environ))
        private = args.data is not None or overlay.used
        try:
            as_of = serve.as_of_date(getattr(args, "as_of", None))
        except serve.Refusal as refusal:
            return _fail(command, refusal.code, str(refusal), as_json, private)
        try:
            library = serve.Library(args.data if args.data is not None else DATA, private, as_of, overlay)
        except store.DataFolderError as error:
            return _fail(command, "bad-input", str(error), as_json, private)
        extra = list(overlay.notes)
        if command == "catalogue":
            document, incomplete = catalogue.build(library)
            _emit(dumps(document) if as_json else "".join(f"{row['id']}  {row['kind']}  {row['status']}  {row['title']}\n"
                                                          for row in document["items"]))
            for note in library.folder_notes() + extra:
                print(f"detect: note: {note}", file=sys.stderr)
            return 3 if incomplete or overlay.problem else 0
        if command == "check":
            document, code = checkcmd.run(library.store.root, list(args.catalogue), args.sources, as_of, private)
            return _print(document, code, as_json)
        snaps = snapshot.load(getattr(args, "catalogue", []) or [])
        overlay.add_snapshots(snaps)
        problem = False
        if command in ("add", "approve", "reject", "request-close"):
            if command == "add":
                document, code = intake.run(library, args.data, args.kind, args.files, args.date, snaps)
            else:
                document, code = decide.run(library, args.data, command, args.id, args.by, args.date,
                                            getattr(args, "reason", None))
        else:
            arguments = {"id": getattr(args, "id", None) or getattr(args, "rule", None), "section": getattr(args, "section", None),
                         "kind": getattr(args, "kind", None), "state": getattr(args, "state", None),
                         "query": getattr(args, "query", None), "limit": _limit(getattr(args, "limit", None)),
                         "technique": getattr(args, "technique", None)}
            if command in ("coverage", "covered", "test"):
                arguments["sources"], arguments["notes"], problem = sources_of(getattr(args, "sources", None), overlay)
            document, code = serve.run(library, command, snaps=snaps, **arguments)
            code = 3 if code == 0 and problem and document["ok"] else code
        if document["ok"]:
            contract.add_notes(document, extra)
            code = 3 if code == 0 and overlay.problem else code
        return _print(document, code, as_json)
    except BrokenPipeError:
        return 0
    except Exception:
        # whatever it is, no traceback reaches standard output: the detail is on standard error only
        traceback.print_exc(file=sys.stderr)
        return _fail(command, "internal", "an internal fault; the detail is on standard error", as_json)


def _describe_text(found):
    lines = [f"{found['library']} {found['version']}: {found['title']}", "commands:"]
    lines += [f"  {' '.join(command['example'])}" for command in found["commands"]]
    return "\n".join(lines) + "\n"
