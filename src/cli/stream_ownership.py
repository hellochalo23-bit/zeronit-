"""Bounded native-AST caller/helper ownership for Node file streams.

Only direct same-file calls and known acquisition/listener/handoff statements
are admitted. Unsupported control flow remains outside this extension.
"""

import ast
import json
from pathlib import Path
import re
import subprocess
import tempfile
import time

from .resource_budget import native_directory, run_native

MAX_SOURCE = 64_000
MAX_OUTPUT = 2_000_000
MAX_NODES = 2048
FUNCTIONS = (
    "function_declaration",
    "function_expression",
    "arrow_function",
    "method_definition",
)


def span(row):
    value = row["range"]["byteOffset"]
    return value["start"], value["end"]


def contains(outer, inner):
    a, b = span(outer)
    c, d = span(inner)
    return a <= c and d <= b


def field(row, name):
    return row["metaVariables"]["single"][name.upper()]


def _native(source, command, rules, deadline):
    with (
        native_directory(prefix="zeronit-owner-") as directory,
        tempfile.TemporaryFile() as output,
    ):
        config = Path(directory) / "proof.yml"
        config.write_text(
            "\n---\n".join(
                json.dumps(
                    dict(id=name, language="typescript", severity="hint", rule=rule)
                )
                for name, rule in rules
            ),
            encoding="utf8",
        )
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Stream ownership deadline exceeded")
        result = run_native(
            [
                *command,
                "scan",
                "--rule",
                str(config),
                "--stdin",
                "--json=stream",
                "--threads",
                "1",
            ],
            input=source,
            stdout=output,
            stderr=subprocess.PIPE,
            timeout=remaining,
        )
        if (
            result.returncode not in (0, 1)
            or result.stderr
            or result.returncode == 1
            and output.tell() == 0
        ):
            raise ValueError("Stream ownership native query incomplete")
        if output.tell() > MAX_OUTPUT:
            raise ValueError("Stream ownership AST output budget exceeded")
        output.seek(0)
        rows = []
        for line in output:
            row = json.loads(line)
            if (
                not isinstance(row, dict)
                or not {"ruleId", "range", "text"} <= row.keys()
            ):
                raise ValueError("Malformed stream ownership AST response")
            if row["ruleId"] == "error":
                raise ValueError("Stream ownership source syntax incomplete")
            rows.append(row)
            if len(rows) > MAX_NODES:
                raise ValueError("Stream ownership AST node budget exceeded")
        return rows


def _fields(kind, *names):
    return {
        "all": [
            {"kind": kind},
            *[
                {"has": {"field": name, "pattern": "$" + name.upper()}}
                for name in names
            ],
        ]
    }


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
    if not _native(source, command, [("handoff-probe", probe)], deadline):
        return []
    rules = []
    for role, kind, names in (
        ("fn", "function_declaration", ("name", "parameters", "body")),
        ("call", "call_expression", ("function", "arguments")),
        ("decl", "variable_declarator", ("name", "value")),
        ("param", "required_parameter", ("pattern",)),
        ("typedparam", "required_parameter", ("pattern", "type")),
        ("optional", "optional_parameter", ("pattern",)),
        ("lambda", "arrow_function", ("body",)),
        ("function-expr", "function_expression", ("body",)),
        ("named-function-expr", "function_expression", ("name",)),
        ("bareparam", "arrow_function", ("parameter",)),
        ("member", "member_expression", ("object", "property")),
        ("import", "import_statement", ("source",)),
        ("import-clause", "import_clause", ()),
        ("specifier", "import_specifier", ("name",)),
        ("alias", "import_specifier", ("alias",)),
        ("catch", "catch_clause", ("parameter",)),
        ("class", "class_declaration", ("name",)),
    ):
        rules.append((role, _fields(kind, *names)))
    statements = (
        "lexical_declaration",
        "variable_declaration",
        "expression_statement",
        "return_statement",
        "throw_statement",
        "if_statement",
        "try_statement",
        "for_statement",
        "for_in_statement",
        "while_statement",
        "do_statement",
        "switch_statement",
        "function_declaration",
    )
    expressions = (
        "identifier",
        "string",
        "number",
        "call_expression",
        "member_expression",
        "arrow_function",
        "function_expression",
        "parenthesized_expression",
        "object",
        "array",
        "await_expression",
    )
    rules.extend(
        [
            ("stmt", {"any": [{"kind": k} for k in statements]}),
            ("expr", {"any": [{"kind": k} for k in expressions]}),
            ("block", {"kind": "statement_block"}),
            ("id", {"kind": "identifier"}),
            ("comment", {"kind": "comment"}),
            ("error", {"kind": "ERROR"}),
            ("const", {"pattern": "const $NAME = $VALUE;"}),
            (
                "write",
                {
                    "any": [
                        {"kind": "assignment_expression"},
                        {"kind": "augmented_assignment_expression"},
                        {"kind": "update_expression"},
                    ]
                },
            ),
        ]
    )
    rows = _native(source, command, rules, deadline)
    if not rows:
        raise ValueError("Missing stream ownership AST response after positive probe")
    return rows


class Ownership:
    def __init__(self, source, rows, deadline):
        self.source = source
        self.rows = {}
        self.deadline = deadline
        for row in rows:
            self.rows.setdefault(row["ruleId"], []).append(row)
        self.ids = {span(row) for row in self.rows.get("id", [])}
        self.comments = self.rows.get("comment", [])

    def check_deadline(self):
        if time.monotonic() >= self.deadline:
            raise TimeoutError("Stream ownership deadline exceeded")

    def code(self, start, end):
        text = bytearray(self.source[start:end])
        for comment in self.comments:
            a, b = span(comment)
            if start <= a and b <= end:
                text[a - start : b - start] = b" " * (b - a)
        return bytes(text)

    def identifier(self, row):
        return row["text"] if span(row) in self.ids else None

    def member(self, call):
        function = field(call, "function")
        member = next(
            (r for r in self.rows.get("member", []) if span(r) == span(function)), None
        )
        if member is None:
            return None
        obj = self.identifier(field(member, "object"))
        return (obj, field(member, "property")["text"]) if obj else None

    def args(self, call):
        self.check_deadline()
        arguments = field(call, "arguments")
        a, b = span(arguments)
        candidates = {
            span(r): r
            for r in self.rows.get("expr", [])
            if a < r["range"]["byteOffset"]["start"]
            and r["range"]["byteOffset"]["end"] < b
        }
        selected = []
        for key, row in sorted(
            candidates.items(), key=lambda pair: (pair[0][0], -pair[0][1])
        ):
            if not any(contains(parent, row) for parent in selected):
                selected.append(row)
        cursor = a + 1
        for index, row in enumerate(selected):
            x, y = span(row)
            gap = self.code(cursor, x).strip()
            if gap != (b"," if index else b""):
                return None
            cursor = y
        if self.code(cursor, b - 1).strip() not in (b"", b","):
            return None
        return selected

    def statements(self, block):
        self.check_deadline()
        candidates = []
        for row in self.rows.get("stmt", []):
            if not contains(block, row):
                continue
            parents = [b for b in self.rows.get("block", []) if contains(b, row)]
            if parents and span(
                min(parents, key=lambda b: span(b)[1] - span(b)[0])
            ) == span(block):
                candidates.append(row)
        selected = []
        for row in sorted(candidates, key=lambda r: (span(r)[0], -span(r)[1])):
            if not any(contains(parent, row) for parent in selected):
                selected.append(row)
        a, b = span(block)
        cursor = a + 1
        for row in selected:
            x, y = span(row)
            if self.code(cursor, x).strip():
                return None
            cursor = y
        return selected if not self.code(cursor, b - 1).strip() else None

    def call_statement(self, statement):
        calls = [r for r in self.rows.get("call", []) if contains(statement, r)]
        if not calls:
            return None
        call = max(calls, key=lambda r: span(r)[1] - span(r)[0])
        a, b = span(statement)
        x, y = span(call)
        return (
            call
            if self.code(a, x).strip() in (b"", b"await")
            and self.code(y, b).strip() in (b"", b";")
            else None
        )

    def bindings(self, name):
        self.check_deadline()
        found = []
        for role, key in (
            ("fn", "name"),
            ("decl", "name"),
            ("param", "pattern"),
            ("optional", "pattern"),
            ("bareparam", "parameter"),
            ("catch", "parameter"),
            ("class", "name"),
        ):
            for row in self.rows.get(role, []):
                target = field(row, key)
                if target["text"] == name or any(
                    contains(target, r) and r["text"] == name
                    for r in self.rows.get("id", [])
                ):
                    found.append((role, span(row)))
        for spec in self.rows.get("specifier", []):
            alias = next(
                (r for r in self.rows.get("alias", []) if span(r) == span(spec)), None
            )
            target = field(alias, "alias") if alias else field(spec, "name")
            if target["text"] == name:
                found.append(("import", span(spec)))
        # Default and namespace imports also introduce lexical bindings. They
        # are unsupported providers, but must still prevent an ambiguous proof.
        for clause in self.rows.get("import-clause", []):
            for row in self.rows.get("id", []):
                if (
                    contains(clause, row)
                    and row["text"] == name
                    and not any(
                        contains(spec, row) for spec in self.rows.get("specifier", [])
                    )
                ):
                    found.append(("other-import", span(row)))
        return found

    def imported_names(self, modules, export, *, allow_type=False):
        providers = set()
        for spec in self.rows.get("specifier", []):
            if field(spec, "name")["text"] != export:
                continue
            imports = [r for r in self.rows.get("import", []) if contains(r, spec)]
            if len(imports) != 1:
                continue
            imported = imports[0]
            if any(contains(block, imported) for block in self.rows.get("block", [])):
                continue
            try:
                module = ast.literal_eval(field(imported, "source")["text"])
            except (SyntaxError, ValueError):
                continue
            prefix = self.code(span(imported)[0], span(spec)[0]).split(b"{", 1)[0]
            spec_code = self.code(*span(spec)).strip()
            if module not in modules or (
                not allow_type
                and (re.search(rb"\btype\b", prefix) or re.match(rb"type\b", spec_code))
            ):
                continue
            alias = next(
                (r for r in self.rows.get("alias", []) if span(r) == span(spec)), None
            )
            local = field(alias, "alias")["text"] if alias else export
            if self.bindings(local) == [("import", span(spec))]:
                providers.add(local)
        return providers

    def destination_parameter(self, caller, name):
        types = self.imported_names(
            ("stream", "node:stream"), "Writable", allow_type=True
        )
        types |= self.imported_names(
            ("http", "node:http"), "ServerResponse", allow_type=True
        )
        parameters = field(caller, "parameters")
        for row in self.rows.get("typedparam", []):
            if (
                contains(parameters, row)
                and self.identifier(field(row, "pattern")) == name
            ):
                annotation = self.code(*span(field(row, "type"))).strip()
                return any(
                    re.fullmatch(rb":\s*" + re.escape(t.encode("utf8")), annotation)
                    for t in types
                )
        return False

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

    def params(self, function):
        parameters = field(function, "parameters")
        rows = sorted(
            [
                r
                for role in ("param", "optional")
                for r in self.rows.get(role, [])
                if contains(parameters, r)
            ],
            key=lambda r: span(r)[0],
        )
        names = [self.identifier(field(r, "pattern")) for r in rows]
        return names if all(names) and len(set(names)) == len(names) else []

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
