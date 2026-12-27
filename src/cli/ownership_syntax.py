"""Bounded native-AST syntax shared by Node resource-ownership stages."""

import ast
from contextlib import ExitStack
from functools import partial
import json
from pathlib import Path
import re
import subprocess
import tempfile
import time
from .resource_budget import native_directory, run_native, NativeOutputLimitError
from .ownership_index import RowIndex, span
from .ownership_transport import RecordPacker

FUNCTIONS = (
    "function_declaration",
    "function_expression",
    "arrow_function",
    "method_definition",
)


def contains(outer, inner):
    a, b = span(outer)
    c, d = span(inner)
    return a <= c and d <= b


def field(row, name):
    return row["metaVariables"]["single"][name.upper()]


def _check_deadline(deadline):
    if time.monotonic() >= deadline:
        raise TimeoutError("Node ownership deadline exceeded")


def _native(source, command, rules, deadline, max_output, max_nodes):
    # Finish native children before retaining decoded rows in the CLI's shared
    # memory job. Independent rules may be retried separately; the source is
    # always whole, so module-wide ambiguity and mutation evidence stays visible.
    with ExitStack() as stack:
        directory = stack.enter_context(native_directory(prefix="zeronit-owner-"))
        config = Path(directory) / "proof.yml"
        outputs = []
        total = 0

        def collect(batch):
            nonlocal total
            output = stack.enter_context(tempfile.TemporaryFile())
            config.write_text(
                "\n---\n".join(
                    json.dumps(dict(id=name, language="typescript", severity="hint", rule=rule))
                    for name, rule in batch
                ),
                encoding="utf8",
            )
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Node ownership deadline exceeded")
            try:
                result = run_native(
                    [*command, "scan", "--rule", str(config), "--stdin",
                     "--json=stream", "--threads", "1"],
                    input=source,
                    stdout=output,
                    stderr=subprocess.PIPE,
                    timeout=remaining,
                    output_limit=min(max_output, 16_000_000),
                )
                if (result.returncode not in (0, 1) or result.stderr
                    or result.returncode == 1 and output.tell() == 0):
                    raise NativeOutputLimitError("Node ownership native query incomplete")
            except NativeOutputLimitError:
                output.close()
                if len(batch) == 1:
                    raise
                middle = len(batch) // 2
                collect(batch[:middle])
                collect(batch[middle:])
                return
            total += output.tell()
            if total > max_output:
                raise ValueError("Node ownership AST output budget exceeded")
            output.seek(0)
            outputs.append(output)

        collect(rules)
        packer = RecordPacker(source)
        rows = []
        roles = {name for name, _ in rules}
        for output in outputs:
            for line in output:
                if len(rows) % 128 == 0:
                    _check_deadline(deadline)
                row = json.loads(line)
                if (not isinstance(row, dict) or not {"ruleId", "range", "text"} <= row.keys()
                    or row["ruleId"] not in roles):
                    raise ValueError("Malformed Node ownership AST response")
                if row["ruleId"] == "error":
                    raise ValueError("Node ownership source syntax incomplete")
                if len(rows) >= max_nodes:
                    raise ValueError("Node ownership AST node budget exceeded")
                rows.append(packer.pack(row))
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


def query_syntax(
    source, command, deadline, probe, *, max_output, max_nodes, extra_rules=()
):
    if not _native(
        source, command, [("handoff-probe", probe)], deadline, max_output, max_nodes
    ):
        return []
    rules = []
    for role, kind, names in (
        ("fn", "function_declaration", ("name", "parameters", "body")),
        ("call", "call_expression", ("function", "arguments")),
        ("decl", "variable_declarator", ("name", "value")),
        ("new", "new_expression", ("constructor", "arguments")),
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
            ("export", {"kind": "export_statement"}),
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
    rules.extend(extra_rules)
    rows = _native(source, command, rules, deadline, max_output, max_nodes)
    if not rows:
        raise ValueError("Missing Node ownership AST response after positive probe")
    return rows


class OwnershipSyntax:
    def __init__(self, source, rows, deadline):
        self.source = source
        self.rows = {}
        self.deadline = deadline
        for row in rows:
            self.rows.setdefault(row["ruleId"], []).append(row)
        self.ids = {span(row) for row in self.rows.get("id", [])}
        self._indexes = {}
        self._bindings = None
        self._imports = {}
        self._statements = {}
        self._candidates = {}

    def index(self, role):
        self.check_deadline()
        if role not in self._indexes:
            # Capture the fixed deadline rather than a bound owner method, so
            # file/source indexes are released promptly without a reference cycle.
            self._indexes[role] = RowIndex(
                self.rows.get(role, []), partial(_check_deadline, self.deadline)
            )
        return self._indexes[role]

    def at(self, role, row, *, last=False):
        index = self.index(role)
        return (index.last if last else index.first).get(span(row))

    def within(self, role, row, *, strict=False):
        return self.index(role).within(*span(row), strict=strict)

    def enclosing(self, role, row):
        return self.index(role).enclosing(*span(row))

    def module_level(self, row):
        return not self.enclosing("block", row)

    def helper_candidates(self, methods):
        self.check_deadline()
        key = ("members", tuple(methods))
        if key not in self._candidates:
            possible = set()
            for call in self.rows.get("call", []):
                self.check_deadline()
                member = self.at("member", field(call, "function"))
                if member and field(member, "property")["text"] in methods:
                    possible.update(span(fn) for fn in self.enclosing("fn", call))
            self._candidates[key] = tuple(
                fn for fn in self.rows.get("fn", []) if span(fn) in possible
            )
        return self._candidates[key]

    def calling_functions(self, name):
        self.check_deadline()
        key = ("callers", name)
        if key not in self._candidates:
            possible = set()
            for call in self.rows.get("call", []):
                self.check_deadline()
                if self.identifier(field(call, "function")) == name:
                    possible.update(span(fn) for fn in self.enclosing("fn", call))
            self._candidates[key] = tuple(
                fn for fn in self.rows.get("fn", []) if span(fn) in possible
            )
        return self._candidates[key]

    def check_deadline(self):
        _check_deadline(self.deadline)

    def code(self, start, end):
        text = bytearray(self.source[start:end])
        for comment in self.index("comment").within(start, end):
            a, b = span(comment)
            if start <= a and b <= end:
                text[a - start : b - start] = b" " * (b - a)
        return bytes(text)

    def identifier(self, row):
        return row["text"] if span(row) in self.ids else None

    def member(self, call):
        function = field(call, "function")
        member = self.at("member", function)
        if member is None:
            return None
        obj = self.identifier(field(member, "object"))
        return (obj, field(member, "property")["text"]) if obj else None

    def args(self, call):
        self.check_deadline()
        arguments = field(call, "arguments")
        a, b = span(arguments)
        candidates = {span(r): r for r in self.within("expr", arguments, strict=True)}
        selected = []
        furthest = -1
        for key, row in sorted(
            candidates.items(), key=lambda pair: (pair[0][0], -pair[0][1])
        ):
            if span(row)[1] > furthest:
                selected.append(row)
                furthest = span(row)[1]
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
        position = span(block)
        if position in self._statements:
            cached = self._statements[position]
            return list(cached) if cached is not None else None
        candidates = []
        for row in self.within("stmt", block):
            parents = self.enclosing("block", row)
            if parents and span(
                min(parents, key=lambda b: span(b)[1] - span(b)[0])
            ) == span(block):
                candidates.append(row)
        selected = []
        furthest = -1
        for row in sorted(candidates, key=lambda r: (span(r)[0], -span(r)[1])):
            if span(row)[1] > furthest:
                selected.append(row)
                furthest = span(row)[1]
        a, b = span(block)
        cursor = a + 1
        for row in selected:
            x, y = span(row)
            if self.code(cursor, x).strip():
                self._statements[position] = None
                return None
            cursor = y
        result = selected if not self.code(cursor, b - 1).strip() else None
        self._statements[position] = tuple(result) if result is not None else None
        return result

    def call_statement(self, statement):
        calls = self.within("call", statement)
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
        if self._bindings is None:
            self._build_bindings()
        return list(self._bindings.get(name, ()))

    def _build_bindings(self):
        found = {}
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
                self.check_deadline()
                target = field(row, key)
                names = {
                    target["text"],
                    *(r["text"] for r in self.within("id", target)),
                }
                for name in names:
                    found.setdefault(name, []).append((role, span(row)))
        for spec in self.rows.get("specifier", []):
            alias = self.at("alias", spec)
            target = field(alias, "alias") if alias else field(spec, "name")
            found.setdefault(target["text"], []).append(("import", span(spec)))
        # Default and namespace imports also introduce lexical bindings. They
        # are unsupported providers, but must still prevent an ambiguous proof.
        for clause in self.rows.get("import-clause", []):
            for row in self.within("id", clause):
                if not self.enclosing("specifier", row):
                    found.setdefault(row["text"], []).append(
                        ("other-import", span(row))
                    )
        self._bindings = found

    def imported_names(self, modules, export, *, allow_type=False):
        self.check_deadline()
        key = (tuple(modules), export, allow_type)
        if key in self._imports:
            return set(self._imports[key])
        providers = set()
        for spec in self.rows.get("specifier", []):
            if field(spec, "name")["text"] != export:
                continue
            imports = self.enclosing("import", spec)
            if len(imports) != 1:
                continue
            imported = imports[0]
            if not self.module_level(imported):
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
            alias = self.at("alias", spec)
            local = field(alias, "alias")["text"] if alias else export
            if self.bindings(local) == [("import", span(spec))]:
                providers.add(local)
        self._imports[key] = frozenset(providers)
        return providers

    def destination_parameter(self, caller, name):
        types = self.imported_names(
            ("stream", "node:stream"), "Writable", allow_type=True
        )
        types |= self.imported_names(
            ("http", "node:http"), "ServerResponse", allow_type=True
        )
        parameters = field(caller, "parameters")
        for row in self.within("typedparam", parameters):
            if self.identifier(field(row, "pattern")) == name:
                annotation = self.code(*span(field(row, "type"))).strip()
                return any(
                    re.fullmatch(rb":\s*" + re.escape(t.encode("utf8")), annotation)
                    for t in types
                )
        return False

    def params(self, function):
        parameters = field(function, "parameters")
        rows = sorted(
            [
                r
                for role in ("param", "optional")
                for r in self.within(role, parameters)
            ],
            key=lambda r: span(r)[0],
        )
        names = [self.identifier(field(r, "pattern")) for r in rows]
        return names if all(names) and len(set(names)) == len(names) else []
