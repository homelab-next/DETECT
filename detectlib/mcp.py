"""The read-only MCP server of the DETECT library: stdio, JSON-RPC 2.0, one JSON object per line.

    python3 -m detectlib.mcp [--data DIR]

stdout holds protocol only; everything else goes to stderr. No input makes it crash; it exits 0 when stdin closes.
"""

import argparse
import json
import os
import sys
import time
import traceback
from collections import deque

from . import __version__, context, contract, coverage as covering, describe, serve, snapshot, text as text_mod
from .canon import dumps
from .model import TOKEN

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "examples")

MESSAGE_CAP = 1_000_000
TEXT_CAP = 60_000
ERROR_CAP = 600
RATE_CALLS = 600      # design 13.5: tool calls in any one minute; the next is refused as rate-limited until the minute has passed
RATE_SECONDS = 60

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
NO_METHOD = -32601
INVALID_PARAMS = -32602
INTERNAL = -32603

SERVER = {"name": "detect", "version": __version__}
PROTOCOL = "2025-11-25"


def log(text):
    print(f"detect-mcp: {text}", file=sys.stderr, flush=True)


def clean(text, cap):
    """Text as it may be sent: printable, no control characters, no longer than cap."""
    said = "".join(c if c.isprintable() and c not in "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069" else " " for c in text[:cap + 1])
    if len(text) <= cap:
        return said
    return said[:cap]


def _one_line(text):
    """Collapse text to a single line, replacing newlines and other control chars with spaces."""
    return "".join(c if c.isprintable() and c not in "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069" else " " for c in text)


class ToolError(Exception):
    def __init__(self, code, message, nearest=()):
        super().__init__(message)
        self.code = code
        self.nearest = list(nearest)


class ProtocolError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def _tool(name, description, properties, required=None):
    schema = {"type": "object", "properties": properties, "additionalProperties": False}
    if required:
        schema["required"] = list(required)
    return {
        "name": name,
        "description": description,
        "inputSchema": schema,
        "annotations": {"readOnlyHint": True, "openWorldHint": False},
    }


AS_OF = {"type": "string", "description": "YYYY-MM-DD: review-due is checked against it and coverage is dated with it"}
TOOL_LIST = [
    _tool("detect_describe", "What this library emits: its schemas, tools, status words and sections, as library-describe/1.", {}),
    _tool("detect_find", "Records matching a free-text query, ranked by keyword match.",
          {"query": {"type": "string", "description": "words to look for", "maxLength": 200},
           "limit": {"type": "integer", "description": "at most this many results", "minimum": 1, "maximum": 200}},
          required=["query"]),
    _tool("detect_gaps", "Every gap: rules that do not count and why, evasion gaps, failing correlation definitions, open requests.",
          {"as_of": AS_OF}),
    _tool("detect_get", "One record by ID (det.slug, det.slug@2, fix.slug, corr.slug, DRQ-0001, DEC-0001), or one section of it.",
          {"id": {"type": "string", "description": "a record ID or key"},
           "section": {"type": "string", "description": "one section of the record"}, "as_of": AS_OF}, required=["id"]),
    _tool("detect_list", "Records matching every filter given.",
          {"kind": {"type": "string", "description": "filter by kind: rule, fixture, correlation, request, decision"},
           "state": {"type": "string", "description": "filter by state"},
           "limit": {"type": "integer", "description": "at most this many results", "minimum": 1, "maximum": 200},
           "as_of": AS_OF}),
    _tool("detect_coverage", "The derived detect-coverage/1: the rules that count per technique tag, the rules that do not and "
          "why, evasion gaps, rules awaiting a source. A rule counts only when its example events pass: this is not proof that a "
          "detection works on real telemetry.", {"as_of": AS_OF}),
    _tool("detect_covered", "Is a technique covered: the counted rules, or the exact reason there are none.",
          {"technique": {"type": "string", "description": "an ATT&CK technique ID; kept as text, never refused", "maxLength": 200},
           "as_of": AS_OF}, required=["technique"]),
]
TOOL_LIST.sort(key=lambda t: t["name"])
TOOL_NAMES = {t["name"] for t in TOOL_LIST}
TOOL_ARGS = {t["name"]: set(t["inputSchema"]["properties"]) for t in TOOL_LIST}


def _validate_string(arguments, name, required=False, max_len=200):
    value = arguments.get(name)
    if value is None:
        if required:
            raise ToolError("bad-input", f"{name} is required")
        return None
    if not isinstance(value, str):
        raise ToolError("bad-input", f"{name} must be a string")
    if not value:
        raise ToolError("bad-input", f"{name} must not be empty")
    if len(value) > max_len:
        raise ToolError("bad-input", f"{name} must be at most {max_len} characters")
    return value


def _validate_date(arguments):
    value = _validate_string(arguments, "as_of", max_len=10)
    if value is not None and not text_mod.is_date(value):
        raise ToolError("bad-input", "as_of must be a real calendar date written YYYY-MM-DD")
    return value


def _validate_limit(arguments):
    value = arguments.get("limit")
    if value is None:
        return None
    if type(value) is not int or not 1 <= value <= 200:
        raise ToolError("bad-input", "limit must be a whole number from 1 to 200")
    return value


def _check_unknown_args(name, arguments):
    unknown = set(arguments) - TOOL_ARGS[name]
    if unknown:
        raise ToolError("unknown-argument", f"unknown argument: {sorted(unknown)[0]}")


def _text_of(document):
    """The text form of an answer: the trust line first, then notes, then content."""
    if not document.get("ok", True):
        err = document.get("error", {})
        return clean(err.get("message", "error"), ERROR_CAP)
    data = document.get("data", {})
    head = document["trust"]["line"] if document.get("trust") else "status: none"
    out = [head]
    for note in document.get("notes", []):
        out.append(f"note: {note}")
    if "text" in data:
        out.append(data["text"])
    elif data.get("schema") == covering.SCHEMA:
        out += [f"counted  {row['technique']}  {', '.join(row['rules'])}" for row in data["counted"]]
        out += [f"uncounted  {row['rule_id']}  {row['reason']}" for row in data["uncounted"]]
        out += [f"evasion gap  {row['rule_id']}  {row['fixture_id']}  {row['reason']}" for row in data["evasion_gaps"]]
        out += [f"awaiting-source  {row['rule_id']}  {row['source']}" for row in data["awaiting_source"]]
    elif "items" in data:
        if document.get("command") == "gaps":
            for row in data["items"]:
                out.append(f"{row['id']}  {row['title']}: {'; '.join(row['gaps'])}")
        else:
            for row in data["items"]:
                out.append(f"{row['id']}  {row['kind']}  {row['state'] or row['standing']}  {row['status']}  {row['title']}")
        more = data.get("more", 0)
        out.append(f"total: {data['total']}" + (f", {more} more not shown" if more else ""))
    return "\n".join(clean(line, TEXT_CAP) for line in out)


class Server:
    def __init__(self, data_dir=None, clock=time.monotonic, rate=RATE_CALLS):
        # the one place a clock is read: the rate of calls (never a date a record or an answer holds)
        self.clock, self.rate, self._calls = clock, rate, deque()
        self.data_dir = data_dir
        # the private folder comes from the server's environment, never from a tool's argument (design 11.2)
        self.overlay = context.load(context.resolve(None, os.environ))
        self.private = data_dir is not None or self.overlay.used
        self._library_error = None

    def _get_library(self, as_of=None):
        if self._library_error is not None:
            raise self._library_error
        try:
            return serve.Library(self.data_dir or DATA, self.private, as_of, self.overlay)
        except Exception as e:
            self._library_error = e
            raise

    def answer(self, line):
        """The reply to one line, or None for what gets none."""
        try:
            message = json.loads(line.decode("utf-8"))
        except (ValueError, RecursionError, UnicodeDecodeError):
            return _error(None, PARSE_ERROR, "the line is not valid JSON")
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return _error(None, INVALID_REQUEST, "not a JSON-RPC 2.0 message")
        if "method" not in message:
            return None  # a response to something we did not ask
        number = message.get("id")
        method = message.get("method")
        if not isinstance(method, str):
            return _error(number, INVALID_REQUEST, "method must be a string")
        if "id" not in message:
            return None  # a notification is never answered
        try:
            params = message.get("params", {})
            if not isinstance(params, dict):
                raise ProtocolError(INVALID_PARAMS, "params must be an object")
            return {"jsonrpc": "2.0", "id": number, "result": self._dispatch(method, params)}
        except ProtocolError as e:
            return _error(number, e.code, str(e))
        except Exception:
            log(traceback.format_exc())
            return _error(number, INTERNAL, "internal error")

    def _dispatch(self, method, params):
        if method == "initialize":
            return self._initialize(params)
        if method == "tools/list":
            return {"tools": TOOL_LIST}
        if method == "tools/call":
            return self._call(params)
        raise ProtocolError(NO_METHOD, f"unknown method: {method}")

    def _initialize(self, params):
        return {
            "protocolVersion": PROTOCOL,
            "capabilities": {"tools": {}},
            "serverInfo": SERVER,
        }

    def _call(self, params):
        name = params.get("name")
        arguments = params.get("arguments", {})
        if not isinstance(name, str) or name not in TOOL_NAMES:
            raise ProtocolError(INVALID_PARAMS, f"unknown tool: {_one_line(str(name))}")
        if not isinstance(arguments, dict):
            raise ProtocolError(INVALID_PARAMS, "arguments must be an object")
        now = self.clock()
        while self._calls and now - self._calls[0] >= RATE_SECONDS:
            self._calls.popleft()
        if len(self._calls) >= self.rate:
            said = f"rate-limited: more than {self.rate} tool calls in a minute; try again later"
            return {"content": [{"type": "text", "text": said}], "isError": True,
                    "structuredContent": contract.failure(_command_for(name), "rate-limited", said, private=self.private)}
        self._calls.append(now)
        try:
            _check_unknown_args(name, arguments)
            structured = self._run_tool(name, arguments)
            text = _text_of(structured)
            is_error = not structured.get("ok", True)
            return {
                "content": [{"type": "text", "text": text}],
                "structuredContent": structured,
                "isError": is_error,
            }
        except ToolError as e:
            structured = contract.failure(
                _command_for(name), e.code, clean(str(e), ERROR_CAP), nearest=e.nearest, private=self.private
            )
            return {
                "content": [{"type": "text", "text": clean(str(e), ERROR_CAP)}],
                "structuredContent": structured,
                "isError": True,
            }
        except Exception as e:
            if self._library_error is not e:
                log(traceback.format_exc())
            if self._library_error is e:
                structured = contract.failure(
                    _command_for(name), "bad-input", clean(str(e), ERROR_CAP), private=self.private
                )
                return {
                    "content": [{"type": "text", "text": clean(str(e), ERROR_CAP)}],
                    "structuredContent": structured,
                    "isError": True,
                }
            structured = contract.failure(
                _command_for(name), "internal", "an internal fault", private=self.private
            )
            return {
                "content": [{"type": "text", "text": "an internal fault"}],
                "structuredContent": structured,
                "isError": True,
            }

    def _serve(self, lib, command, /, **arguments):
        """An answer of the library, with the snapshots and the notes of the private folder when the environment names one."""
        snaps = snapshot.load([])
        self.overlay.add_snapshots(snaps)
        document, _ = serve.run(lib, command, snaps=snaps, **arguments)
        return contract.add_notes(document, self.overlay.notes)

    def _sources(self):
        """The sources list of the private folder, from the server's environment: a tool never names one."""
        return self.overlay.sources

    def _run_tool(self, name, arguments):
        if name == "detect_describe":
            return describe.build()
        as_of = _validate_date(arguments) if "as_of" in TOOL_ARGS[name] else None
        library = self._get_library(as_of)
        if name == "detect_get":
            ident = _validate_string(arguments, "id", required=True, max_len=100)
            section = _validate_string(arguments, "section")
            return self._serve(library, "get", id=ident, section=section)
        if name == "detect_list":
            kind = _validate_string(arguments, "kind")
            state = _validate_string(arguments, "state")
            limit = _validate_limit(arguments)
            return self._serve(library, "list", kind=kind, state=state, limit=limit)
        if name == "detect_find":
            query = _validate_string(arguments, "query", required=True, max_len=200)
            limit = _validate_limit(arguments)
            return self._serve(library, "list", query=query, limit=limit)
        if name == "detect_gaps":
            return self._serve(library, "gaps")
        if name == "detect_coverage":
            return self._serve(library, "coverage", sources=self._sources())
        if name == "detect_covered":
            technique = _validate_string(arguments, "technique", required=True, max_len=200)
            return self._serve(library, "covered", technique=technique, sources=self._sources())
        raise ToolError("internal", "unknown tool")


def _command_for(name):
    mapping = {"detect_describe": "describe", "detect_get": "get", "detect_list": "list", "detect_find": "list",
               "detect_gaps": "gaps", "detect_coverage": "coverage", "detect_covered": "covered"}
    return mapping.get(name, "unknown")


def _error(number, code, message, data=None):
    error = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": number, "error": error}


def serve_loop(server, source, sink):
    """Answer each line of source on sink until source ends."""
    while True:
        line = source.readline(MESSAGE_CAP + 1)
        if not line:
            return
        if len(line) > MESSAGE_CAP:
            while not line.endswith(b"\n"):
                chunk = source.readline(1)
                if not chunk or chunk == b"\n":
                    break
            reply = _error(None, INVALID_REQUEST, f"the message is longer than {MESSAGE_CAP} bytes")
        elif not line.strip():
            continue
        else:
            reply = server.answer(line)
        if reply is not None:
            sink.write(json.dumps(reply, separators=(",", ":")).encode("ascii") + b"\n")
            sink.flush()


def main(argv=None):
    parser = argparse.ArgumentParser(prog="detect-mcp", description="The DETECT library as an MCP server over stdio.")
    parser.add_argument("--data", help="a data folder other than the package's")
    args = parser.parse_args(argv)
    sys.stdout.flush()
    sink = os.fdopen(os.dup(sys.stdout.fileno()), "wb")
    os.dup2(sys.stderr.fileno(), sys.stdout.fileno())
    sys.stdout = sys.stderr
    server = Server(args.data)
    try:
        serve_loop(server, sys.stdin.buffer, sink)
        sink.close()
    except (BrokenPipeError, KeyboardInterrupt):
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
