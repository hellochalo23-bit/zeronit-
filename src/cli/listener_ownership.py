"""Additive one-hop listener ownership for private module-level Node emitters.

Only complete supported helper/caller bodies are admitted. Unsupported shapes
remain outside this extension; operational failures propagate to the scanner.
"""

import ast
from pathlib import Path
import time

from .ownership_syntax import OwnershipSyntax, query_syntax, span, contains, field

MAX_SOURCE = 64_000
MAX_OUTPUT = 2_000_000
MAX_NODES = 2048


def _syntax(source, command, deadline):
    from .listener_flow import FLOW_RULES

    probe = {
        "all": [
            {"pattern": "const $PRIVATE = new $CTOR();"},
            {"not": {"inside": {"kind": "statement_block", "stopBy": "end"}}},
            {"not": {"inside": {"kind": "export_statement", "stopBy": "end"}}},
            {
                "inside": {
                    "kind": "program",
                    "stopBy": "end",
                    "has": {
                        "all": [
                            {"kind": "import_statement"},
                            {
                                "has": {
                                    "field": "source",
                                    "regex": r"""^['"](?:node:)?events['"]$""",
                                }
                            },
                            {
                                "has": {
                                    "all": [
                                        {"kind": "import_specifier"},
                                        {
                                            "has": {
                                                "field": "name",
                                                "regex": "^EventEmitter$",
                                            }
                                        },
                                        {
                                            "any": [
                                                {
                                                    "has": {
                                                        "field": "alias",
                                                        "pattern": "$CTOR",
                                                    }
                                                },
                                                {
                                                    "all": [
                                                        {
                                                            "not": {
                                                                "has": {
                                                                    "field": "alias",
                                                                    "regex": ".",
                                                                }
                                                            }
                                                        },
                                                        {
                                                            "has": {
                                                                "field": "name",
                                                                "pattern": "$CTOR",
                                                            }
                                                        },
                                                    ]
                                                },
                                            ]
                                        },
                                    ],
                                    "stopBy": "end",
                                }
                            },
                        ],
                        "stopBy": "end",
                    },
                }
            },
        ]
    }
    # Parameter-based exception analysis has a separate explicit lifetime-intent
    # gate. It must not require a private constructor in this same source file.
    parameter_probe = {
        "all": [
            {"pattern": "const $DISPOSE = $HELPER($HUB, $SINK);"},
            {"inside": {"kind": "function_declaration", "stopBy": "end"}},
            {
                "inside": {
                    "kind": "program",
                    "stopBy": "end",
                    "has": {
                        "all": [
                            {"kind": "import_statement"},
                            {
                                "has": {
                                    "field": "source",
                                    "regex": r"""^['"](?:node:)?events['"]$""",
                                }
                            },
                            {
                                "has": {
                                    "kind": "import_specifier",
                                    "has": {"field": "name", "regex": "^EventEmitter$"},
                                    "stopBy": "end",
                                }
                            },
                        ],
                        "stopBy": "end",
                    },
                }
            },
        ]
    }
    return query_syntax(
        source,
        command,
        deadline,
        {"any": [probe, parameter_probe]},
        max_output=MAX_OUTPUT,
        max_nodes=MAX_NODES,
        extra_rules=FLOW_RULES,
    )


class ListenerOwnership(OwnershipSyntax):
    def module_level(self, row):
        return not any(contains(block, row) for block in self.rows.get("block", []))

    def const_declaration(self, statement):
        if span(statement) not in {span(r) for r in self.rows.get("const", [])}:
            return None
        declarations = [r for r in self.rows.get("decl", []) if contains(statement, r)]
        return declarations[0] if len(declarations) == 1 else None

    def expression_statement(self, statement, keyword):
        a, b = span(statement)
        candidates = [
            r
            for role in ("expr", "new", "flow-literal")
            for r in self.rows.get(role, [])
            if contains(statement, r)
        ]
        if not candidates:
            return None
        value = max(candidates, key=lambda r: span(r)[1] - span(r)[0])
        x, y = span(value)
        return (
            value
            if self.code(a, x).strip() == keyword
            and self.code(y, b).strip() in (b"", b";")
            else None
        )

    def callback_call(self, value):
        callback = next(
            (
                r
                for role in ("lambda", "function-expr")
                for r in self.rows.get(role, [])
                if span(r) == span(value)
            ),
            None,
        )
        if callback is None or any(
            contains(callback, r)
            for role in ("param", "optional", "bareparam", "named-function-expr")
            for r in self.rows.get(role, [])
        ):
            return None
        body = field(callback, "body")
        if any(span(body) == span(r) for r in self.rows.get("block", [])):
            statements = self.statements(body)
            return (
                self.call_statement(statements[0])
                if statements is not None and len(statements) == 1
                else None
            )
        return next(
            (r for r in self.rows.get("call", []) if span(r) == span(body)), None
        )

    def removal(self, call, emitter, event, handler):
        if call is None or self.member(call) not in (
            (emitter, "off"),
            (emitter, "removeListener"),
        ):
            return False
        args = self.args(call)
        if args is None or len(args) != 2 or self.identifier(args[1]) != handler:
            return False
        try:
            return ast.literal_eval(args[0]["text"]) == event
        except (ValueError, SyntaxError):
            return False

    def caller_owner(self, call, response, detach):
        """True=exact disposer, False=known non-owner, None=unsupported."""
        if call is None:
            return None
        member = self.member(call)
        args = self.args(call)
        if member == (response, "end") and args == []:
            return False
        if (
            member not in ((response, "on"), (response, "once"))
            or args is None
            or len(args) != 2
            or args[0]["text"] not in ('"close"', "'close'")
        ):
            return None
        if detach and self.identifier(args[1]) == detach:
            return True
        callback_call = self.callback_call(args[1])
        if (
            detach
            and callback_call
            and self.identifier(field(callback_call, "function")) == detach
            and self.args(callback_call) == []
        ):
            return True
        callback = next(
            (r for r in self.rows.get("lambda", []) if span(r) == span(args[1])), None
        )
        if callback and not any(
            contains(callback, r)
            for role in ("param", "bareparam")
            for r in self.rows.get(role, [])
        ):
            body = field(callback, "body")
            if (
                any(span(body) == span(b) for b in self.rows.get("block", []))
                and self.statements(body) == []
            ):
                return False
        return None

    def shared_emitters(self, helper, *, allow_emit=False):
        constructors = self.imported_names(("events", "node:events"), "EventEmitter")
        trusted = set()
        for provider in constructors:
            self.check_deadline()
            allowed = {
                span(field(row, "constructor"))
                for row in self.rows.get("new", [])
                if self.identifier(field(row, "constructor")) == provider
            }
            for spec in self.rows.get("specifier", []):
                alias = next(
                    (r for r in self.rows.get("alias", []) if span(r) == span(spec)),
                    None,
                )
                target = field(alias, "alias") if alias else field(spec, "name")
                if target["text"] == provider:
                    allowed.add(span(target))
            if not any(
                row["text"] == provider and span(row) not in allowed
                for row in self.rows.get("id", [])
            ):
                trusted.add(provider)
        constructors = trusted
        found = []
        for declaration in self.rows.get("decl", []):
            self.check_deadline()
            name = self.identifier(field(declaration, "name"))
            if (
                not name
                or not self.module_level(declaration)
                or self.bindings(name) != [("decl", span(declaration))]
            ):
                continue
            if any(
                contains(export, declaration) for export in self.rows.get("export", [])
            ):
                continue
            statements = [
                r for r in self.rows.get("const", []) if contains(r, declaration)
            ]
            if len(statements) != 1 or self.const_declaration(statements[0]) is None:
                continue
            creation = next(
                (
                    r
                    for r in self.rows.get("new", [])
                    if span(r) == span(field(declaration, "value"))
                ),
                None,
            )
            if (
                creation is None
                or self.identifier(field(creation, "constructor")) not in constructors
            ):
                continue
            if self.code(*span(field(creation, "arguments"))).strip() != b"()":
                continue
            # A private singleton must not escape through aliases or opaque
            # consumers. Admit only direct first-argument handoffs to this helper.
            allowed = {span(field(declaration, "name"))}
            for call in self.rows.get("call", []):
                if self.identifier(field(call, "function")) == helper:
                    args = self.args(call)
                    if args and self.identifier(args[0]) == name:
                        allowed.add(span(args[0]))
                elif allow_emit and self.member(call) == (name, "emit"):
                    args = self.args(call)
                    if args:
                        member = next(
                            r
                            for r in self.rows.get("member", [])
                            if span(r) == span(field(call, "function"))
                        )
                        allowed.add(span(field(member, "object")))
            if any(
                r["text"] == name and span(r) not in allowed
                for r in self.rows.get("id", [])
            ):
                continue
            found.append((name, declaration))
        return found

    def helper(self, function):
        if (
            self.code(span(function)[0], span(field(function, "name"))[0]).strip()
            != b"function"
        ):
            return None  # An async factory returns a Promise, not a callable disposer.
        parameters = self.params(function)
        if len(parameters) not in (2, 3):
            return None
        emitter = parameters[0]
        statements = self.statements(field(function, "body"))
        if not statements or len(statements) not in (2, 3):
            return None
        declaration = self.const_declaration(statements[0])
        if declaration is None:
            return None
        handler = self.identifier(field(declaration, "name"))
        callback = field(declaration, "value")
        if not handler or self.bindings(handler) != [("decl", span(declaration))]:
            return None
        if not any(span(callback) == span(r) for r in self.rows.get("lambda", [])):
            return None
        # Self-removing callbacks, escaped emitter references and dynamic code
        # need a different lifetime model. Do not speculate about them.
        if any(
            contains(callback, r) and r["text"] in (emitter, handler)
            for r in self.rows.get("id", [])
        ):
            return None
        registration = self.call_statement(statements[1])
        if registration is None or self.member(registration) not in (
            (emitter, "on"),
            (emitter, "addListener"),
        ):
            return None
        args = self.args(registration)
        if args is None or len(args) != 2 or self.identifier(args[1]) != handler:
            return None
        try:
            event = ast.literal_eval(args[0]["text"])
        except (ValueError, SyntaxError):
            return None
        if not isinstance(event, str):
            return None
        if len(statements) == 2:
            return parameters, registration, False
        returned = self.expression_statement(statements[2], b"return")
        if returned and self.removal(
            self.callback_call(returned), emitter, event, handler
        ):
            return parameters, registration, True
        # Helper-owned close cleanup remains silent. An unknown third statement
        # also leaves the helper outside this extension; neither proves a leak.
        return None

    def findings(self, path, document):
        if any(
            "\\" in r["text"] or r["text"] == "eval" for r in self.rows.get("id", [])
        ):
            return []
        functions = self.rows.get("fn", [])
        result = []
        for helper in functions:
            self.check_deadline()
            name = field(helper, "name")["text"]
            if not self.module_level(helper) or self.bindings(name) != [
                ("fn", span(helper))
            ]:
                continue
            contract = self.helper(helper)
            if contract is None:
                continue
            parameters, registration, returns_disposer = contract
            for emitter, acquisition in self.shared_emitters(name):
                for caller in functions:
                    self.check_deadline()
                    if caller is helper or not self.module_level(caller):
                        continue
                    responses = [
                        p
                        for p in self.params(caller)
                        if self.destination_parameter(caller, p)
                    ]
                    if len(responses) != 1:
                        continue
                    statements = self.statements(field(caller, "body"))
                    if not statements or len(statements) not in (1, 2):
                        continue
                    declaration = self.const_declaration(statements[0])
                    if declaration:
                        handoff = next(
                            (
                                r
                                for r in self.rows.get("call", [])
                                if span(r) == span(field(declaration, "value"))
                            ),
                            None,
                        )
                    else:
                        handoff = self.call_statement(statements[0])
                    if (
                        handoff is None
                        or self.identifier(field(handoff, "function")) != name
                    ):
                        continue
                    args = self.args(handoff)
                    if (
                        args is None
                        or len(args) != len(parameters)
                        or self.identifier(args[0]) != emitter
                    ):
                        continue
                    if any(self.identifier(arg) is None for arg in args):
                        continue
                    if len(statements) == 2:
                        detach = (
                            self.identifier(field(declaration, "name"))
                            if declaration and returns_disposer
                            else None
                        )
                        close = self.call_statement(statements[1])
                        owned = self.caller_owner(close, responses[0], detach)
                        if owned is None or owned:
                            continue
                    if declaration and not returns_disposer:
                        continue
                    names = {emitter, name} | self.imported_names(
                        ("events", "node:events"), "EventEmitter"
                    )
                    if any(
                        any(
                            contains(write, r) and r["text"] in names
                            for r in self.rows.get("id", [])
                        )
                        for write in self.rows.get("write", [])
                    ):
                        continue
                    result.append(
                        dict(
                            handoff,
                            file=str(path),
                            ruleId=document["id"],
                            severity="warning",
                            message="Shared Node emitter listener has no supported per-caller cleanup owner.",
                            verification={
                                "stage": "same-file-listener-ownership",
                                "helper": name,
                                "registrationLine": registration["range"]["start"][
                                    "line"
                                ]
                                + 1,
                                "emitterLine": acquisition["range"]["start"]["line"]
                                + 1,
                                "hops": 1,
                            },
                        )
                    )
        return result


def analyze_file(path, command, document, timeout, *, syntax_source=None):
    path = Path(path)
    raw = path.read_bytes()
    if path.suffix != ".ts" or len(raw) > MAX_SOURCE or b"EventEmitter" not in raw:
        return []
    source = syntax_source if syntax_source is not None else raw
    deadline = time.monotonic() + min(timeout, 15)
    rows = _syntax(source, command, deadline)
    result = []
    if rows:
        syntax = ListenerOwnership(source, rows, deadline)
        result = syntax.findings(path, document)
        from .listener_flow import DisposerFlow

        result.extend(DisposerFlow(syntax).findings(path, document))
    if time.monotonic() > deadline:
        raise TimeoutError("Listener ownership deadline exceeded")
    if path.read_bytes() != raw:
        raise OSError("Source changed during listener ownership analysis")
    return result
