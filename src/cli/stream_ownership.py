"""Bounded same-file caller/helper ownership for Node file streams."""

import ast
from pathlib import Path
import re
import time
from .ownership_syntax import OwnershipSyntax, query_syntax, span, contains, field

MAX_SOURCE = 64_000
MAX_OUTPUT = 2_000_000
MAX_NODES = 2048
FUNCTIONS = (
    "function_declaration",
    "function_expression",
    "arrow_function",
    "method_definition",
)


def _syntax(source, command, deadline):
    probe = {
        "all": [
            {"pattern": "$STREAM.pipe($DEST)"},
            {
                "inside": {
                    "kind": "function_declaration",
                    "has": {"field": "name", "pattern": "$HELPER"},
                    "stopBy": {"any": [{"kind": k} for k in FUNCTIONS]},
                }
            },
            {
                "inside": {
                    "kind": "program",
                    "has": {"pattern": "$HELPER($ARG1, $ARG2)", "stopBy": "end"},
                    "stopBy": "end",
                }
            },
        ]
    }
    return query_syntax(
        source, command, deadline, probe, max_output=MAX_OUTPUT, max_nodes=MAX_NODES
    )


class Ownership(OwnershipSyntax):
    def acquisition(self, call):
        # Explicit fd/fs/autoClose options can transfer ownership or replace the
        # provider. Admit only a path and an optional literal highWaterMark.
        args = self.args(call)
        if args is None or not 1 <= len(args) <= 2:
            return False
        path = args[0]
        if self.identifier(path) is None:
            try:
                if not isinstance(ast.literal_eval(path["text"]), str):
                    return False
            except (SyntaxError, ValueError):
                return False
        if len(args) == 1:
            return True
        # The object and its numeric value must be native expression nodes;
        # this spelling check only limits supported options, not AST discovery.
        text = self.code(*span(args[1])).strip()
        return (
            re.fullmatch(rb"\{\s*highWaterMark\s*:\s*[1-9][0-9]*\s*,?\s*\}", text)
            is not None
        )

    def listener(self, call, source, dest):
        """Return close ownership, False for a known non-owner, or None for unknown."""
        member = self.member(call)
        args = self.args(call)
        if (
            not member
            or member[0] not in (source, dest)
            or member[1] not in ("on", "once")
            or args is None
            or len(args) != 2
        ):
            return None
        try:
            event = ast.literal_eval(args[0]["text"])
        except (SyntaxError, ValueError):
            return None
        callback = next(
            (
                r
                for role in ("lambda", "function-expr")
                for r in self.rows.get(role, [])
                if span(r) == span(args[1])
            ),
            None,
        )
        if callback is None or event not in ("close", "error"):
            return None
        if any(
            span(r) == span(callback) for r in self.rows.get("named-function-expr", [])
        ):
            return None
        # Named callback parameters can shadow the captured resource or response.
        if any(
            contains(callback, r)
            for role in ("param", "optional", "bareparam")
            for r in self.rows.get(role, [])
        ):
            return None
        body = field(callback, "body")
        if span(body) in {span(r) for r in self.rows.get("block", [])}:
            statements = self.statements(body)
            if statements is None or len(statements) != 1:
                return None
            destroy = self.call_statement(statements[0])
        else:
            destroy = next(
                (r for r in self.rows.get("call", []) if span(r) == span(body)), None
            )
        if (
            destroy is None
            or self.member(destroy) not in ((source, "destroy"), (dest, "destroy"))
            or self.args(destroy) != []
        ):
            return None
        return (
            event == "close"
            and member[0] == dest
            and self.member(destroy) == (source, "destroy")
        )

    def helper(self, function):
        params = self.params(function)
        if len(params) != 2 or params[1] not in ("res", "response"):
            return None
        source, dest = params
        statements = self.statements(field(function, "body"))
        if not statements:
            return None
        owned = False
        pipe = None
        for statement in statements:
            call = self.call_statement(statement)
            if call is None:
                return None
            if self.member(call) == (source, "pipe"):
                args = self.args(call)
                if (
                    pipe
                    or args is None
                    or len(args) != 1
                    or self.identifier(args[0]) != dest
                ):
                    return None
                pipe = call
            else:
                value = self.listener(call, source, dest)
                if value is None or pipe is not None:
                    return None
                owned |= value
        return (owned, pipe) if pipe else None

    def findings(self, path, document):
        if any(
            "\\" in r["text"] or r["text"] == "eval" for r in self.rows.get("id", [])
        ):
            return []
        functions = self.rows.get("fn", [])
        providers = self.imported_names(("fs", "node:fs"), "createReadStream")
        findings = []
        if not providers:
            return []
        for helper in functions:
            self.check_deadline()
            # A unique spelling is insufficient for lexical resolution. Only
            # module declarations can be reached from every admitted caller.
            if any(contains(block, helper) for block in self.rows.get("block", [])):
                continue
            name = field(helper, "name")["text"]
            if self.bindings(name) != [("fn", span(helper))]:
                continue
            verdict = self.helper(helper)
            if verdict is None or verdict[0]:
                continue
            for caller in functions:
                self.check_deadline()
                if caller is helper:
                    continue
                if any(contains(block, caller) for block in self.rows.get("block", [])):
                    continue
                statements = self.statements(field(caller, "body"))
                if not statements or len(statements) < 2:
                    continue
                first = statements[0]
                if span(first) not in {span(r) for r in self.rows.get("const", [])}:
                    continue
                declarations = [
                    r for r in self.rows.get("decl", []) if contains(first, r)
                ]
                if len(declarations) != 1:
                    continue
                declaration = declarations[0]
                resource = self.identifier(field(declaration, "name"))
                creation = next(
                    (
                        r
                        for r in self.rows.get("call", [])
                        if span(r) == span(field(declaration, "value"))
                    ),
                    None,
                )
                if (
                    not resource
                    or creation is None
                    or self.identifier(field(creation, "function")) not in providers
                    or resource in self.params(caller)
                    or not self.acquisition(creation)
                ):
                    continue
                handoff = self.call_statement(statements[-1])
                if (
                    handoff is None
                    or self.identifier(field(handoff, "function")) != name
                ):
                    continue
                args = self.args(handoff)
                if (
                    args is None
                    or len(args) != 2
                    or self.identifier(args[0]) != resource
                ):
                    continue
                destination = self.identifier(args[1])
                if (
                    not destination
                    or destination == resource
                    or not self.destination_parameter(caller, destination)
                ):
                    continue
                owned = False
                unknown = False
                for statement in statements[1:-1]:
                    call = self.call_statement(statement)
                    value = self.listener(call, resource, destination) if call else None
                    if value is None:
                        unknown = True
                        break
                    owned |= value
                if owned or unknown:
                    continue
                # Refuse direct mutation of the proven callable bindings.
                names = providers | {name}
                if any(
                    any(
                        contains(write, r) and r["text"] in names
                        for r in self.rows.get("id", [])
                    )
                    for write in self.rows.get("write", [])
                ):
                    continue
                findings.append(
                    dict(
                        handoff,
                        file=str(path),
                        ruleId=document["id"],
                        severity="error",
                        message="Node file stream reaches a local pipe helper without supported caller/helper close teardown.",
                        verification={
                            "stage": "same-file-stream-ownership",
                            "helper": name,
                            "helperLine": verdict[1]["range"]["start"]["line"] + 1,
                            "acquisitionLine": first["range"]["start"]["line"] + 1,
                            "hops": 1,
                        },
                    )
                )
        return findings


def analyze_file(path, command, document, timeout, *, syntax_source=None):
    path = Path(path)
    raw = path.read_bytes()
    if (
        path.suffix != ".ts"
        or len(raw) > MAX_SOURCE
        or b"createReadStream" not in raw
        or b"pipe" not in raw
    ):
        return []
    source = syntax_source if syntax_source is not None else raw
    deadline = time.monotonic() + min(timeout, 15)
    rows = _syntax(source, command, deadline)
    result = Ownership(source, rows, deadline).findings(path, document) if rows else []
    if time.monotonic() > deadline:
        raise TimeoutError("Stream ownership deadline exceeded")
    if path.read_bytes() != raw:
        raise OSError("Source changed during stream ownership analysis")
    return result
