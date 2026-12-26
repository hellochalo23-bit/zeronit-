"""Path-sensitive local listener-disposer analysis using bounded native AST rows.

Only concrete abrupt exits are promoted. Unknown consumers/unsupported syntax do
not certify safety, and hypothetical external exceptions are not findings.
"""

import ast
from dataclasses import dataclass, replace

from .ownership_syntax import _fields, span, field, contains

MAX_PATHS = 512
MAX_DEPTH = 32


def diagnostic_rule(document, verification):
    """Describe the caller exit rather than the catalog's inline idiom."""
    result = dict(document)
    result["causalWhy"] = (
        f"The caller can leave at line {verification['exitLine']} "
        f"({verification['exitKind']}) before invoking the disposer returned by "
        f"{verification['helper']}. Repeated calls can retain listeners under "
        "the ordinary Node EventEmitter contract. This is a bounded same-file lead."
    )
    result["prescribedFix"] = dict(
        document.get("prescribedFix", {}),
        after=(
            "const dispose = subscribe(bus, sink);\ntry {\n  await performWork();\n}"
            " finally {\n  dispose();\n}"
        ),
    )
    result["guardrails"] = dict(
        document.get("guardrails", {}),
        verificationDirective=(
            "Exercise successful, throwing and early-return calls; verify that listener "
            "counts return to baseline and required callbacks still execute. Preserve "
            "any intentional transfer of disposer ownership."
        ),
    )
    return result


FLOW_RULES = [
    ("flow-if", _fields("if_statement", "condition", "consequence")),
    ("flow-else", _fields("if_statement", "alternative")),
    ("flow-try", _fields("try_statement", "body")),
    ("flow-handler", _fields("try_statement", "handler")),
    ("flow-finalizer", _fields("try_statement", "finalizer")),
    ("flow-catch-body", _fields("catch_clause", "body")),
    ("flow-finally-body", _fields("finally_clause", "body")),
    ("flow-throw", {"kind": "throw_statement"}),
    ("flow-method", {"kind": "method_definition"}),
    ("flow-return", {"kind": "return_statement"}),
    ("flow-truth", {"any": [{"kind": "true"}, {"kind": "false"}]}),
    (
        "flow-literal",
        {
            "any": [
                {"kind": kind} for kind in ("string", "number", "true", "false", "null")
            ]
        },
    ),
    ("flow-paren", {"kind": "parenthesized_expression"}),
    ("flow-unary", _fields("unary_expression", "argument")),
    (
        "flow-flag",
        {
            "any": [
                {"pattern": "let $FLAG = true;"},
                {"pattern": "let $FLAG: boolean = true;"},
            ]
        },
    ),
    (
        "flow-guard",
        {
            "any": [
                {
                    "pattern": "() => { if (!$FLAG) return; $FLAG = false; $HUB.off($EVENT, $HANDLER); }"
                },
                {
                    "pattern": "() => { if (!$FLAG) return; $FLAG = false; $HUB.removeListener($EVENT, $HANDLER); }"
                },
            ]
        },
    ),
]


@dataclass(frozen=True)
class State:
    live: bool = True
    owner: bool = False
    mode: str = "normal"
    choices: tuple = ()
    witness: tuple | None = None  # line, byte offset, kind
    uncertain: bool = False


class DisposerFlow:
    def __init__(self, syntax):
        self.s = syntax
        self.roles = {
            role: {span(row): row for row in rows} for role, rows in syntax.rows.items()
        }

    def role(self, name, row):
        return self.roles.get(name, {}).get(span(row))

    def bounded(self, states):
        self.s.check_deadline()
        result = set(states)
        if len(result) > MAX_PATHS:
            raise ValueError("Listener control-flow path budget exceeded")
        return result

    def unknown(self, state):
        return {replace(state, mode="unknown", witness=None)}

    def mentions(self, row, name):
        return any(
            contains(row, value) and value["text"] == name
            for value in self.s.rows.get("id", [])
        )

    def local_bindings(self, function, name):
        a, b = span(function)
        return [
            (kind, position)
            for kind, position in self.s.bindings(name)
            if a <= position[0] and position[1] <= b
        ]

    def helper(self, function):
        if (
            self.s.code(span(function)[0], span(field(function, "name"))[0]).strip()
            != b"function"
        ):
            return None
        basic = self.s.helper(function)
        if basic and basic[2]:
            first = self.s.statements(field(function, "body"))[0]
            declaration = self.s.const_declaration(first)
            return (
                basic
                if declaration
                and self.data_callback(
                    function, field(declaration, "value"), basic[0][1]
                )
                else None
            )
        parameters = self.s.params(function)
        statements = self.s.statements(field(function, "body"))
        if len(parameters) != 2 or not statements or len(statements) != 4:
            return None
        callback = self.s.const_declaration(statements[0])
        if callback is None or not self.role("flow-flag", statements[1]):
            return None
        handler = self.s.identifier(field(callback, "name"))
        if not handler or self.s.bindings(handler) != [("decl", span(callback))]:
            return None
        callback_value = field(callback, "value")
        if not self.role("lambda", callback_value):
            return None
        if not self.data_callback(function, callback_value, parameters[1]):
            return None
        flag_decl = [
            r for r in self.s.rows.get("decl", []) if contains(statements[1], r)
        ]
        if len(flag_decl) != 1:
            return None
        flag = self.s.identifier(field(flag_decl[0], "name"))
        if not flag or self.s.bindings(flag) != [("decl", span(flag_decl[0]))]:
            return None
        if any(
            self.mentions(callback_value, name)
            for name in (flag, handler, parameters[0])
        ):
            return None
        registration = self.s.call_statement(statements[2])
        if registration is None or self.s.member(registration) not in (
            (parameters[0], "on"),
            (parameters[0], "addListener"),
        ):
            return None
        arguments = self.s.args(registration)
        if (
            arguments is None
            or len(arguments) != 2
            or self.s.identifier(arguments[1]) != handler
        ):
            return None
        try:
            event = ast.literal_eval(arguments[0]["text"])
        except (SyntaxError, ValueError):
            return None
        returned = self.s.expression_statement(statements[3], b"return")
        guard = self.role("flow-guard", returned) if returned else None
        if not guard or not isinstance(event, str):
            return None
        captured = guard["metaVariables"]["single"]
        try:
            same = (
                self.s.identifier(captured["FLAG"]) == flag
                and self.s.identifier(captured["HUB"]) == parameters[0]
                and self.s.identifier(captured["HANDLER"]) == handler
                and ast.literal_eval(captured["EVENT"]["text"]) == event
            )
        except (SyntaxError, ValueError, KeyError):
            return None
        return (parameters, registration, True) if same else None

    def data_callback(self, function, callback, sink):
        """A known array append cannot hide an opaque cleanup side effect."""
        parameters = field(function, "parameters")
        arrays = [
            row
            for row in self.s.rows.get("typedparam", [])
            if contains(parameters, row)
            and self.s.identifier(field(row, "pattern")) == sink
            and self.s.code(*span(field(row, "type"))).replace(b" ", b"").strip()
            == b":string[]"
        ]
        if len(arrays) != 1:
            return False
        arrow = self.role("lambda", callback)
        if arrow is None:
            return False
        body = field(arrow, "body")
        if self.role("block", body):
            statements = self.s.statements(body)
            if not statements or len(statements) != 1:
                return False
            append = self.s.call_statement(statements[0])
        else:
            append = self.role("call", body)
        if append is None or self.s.member(append) != (sink, "push"):
            return False
        values = self.s.args(append)
        if values is None or len(values) != 1:
            return False
        value = values[0]
        conversion = self.role("call", value)
        if conversion:
            if self.s.identifier(field(conversion, "function")) != "String":
                return False
            converted = self.s.args(conversion)
            if converted is None or len(converted) != 1:
                return False
            value = converted[0]
        if not (self.s.identifier(value) or self.role("flow-literal", value)):
            return False  # Property reads/constructions can hide cleanup effects.
        for call in self.s.rows.get("call", []):
            if not contains(callback, call):
                continue
            if self.s.member(call) == (sink, "push"):
                continue
            if (
                self.s.identifier(field(call, "function")) == "String"
                and not self.s.bindings("String")
                and not any(
                    self.mentions(write, "String")
                    for write in self.s.rows.get("write", [])
                )
            ):
                continue
            return False
        return True

    def typed_emitter(self, caller, name):
        names = self.s.imported_names(
            ("node:events", "events"), "EventEmitter", allow_type=True
        )
        # Visible value-level escapes/prototype/subclass uses cannot be treated
        # as the ordinary imported Node contract for a supplied parameter.
        for provider in tuple(names):
            allowed = {
                span(field(row, "constructor"))
                for row in self.s.rows.get("new", [])
                if self.s.identifier(field(row, "constructor")) == provider
            }
            for spec in self.s.rows.get("specifier", []):
                alias = self.role("alias", spec)
                target = field(alias, "alias") if alias else field(spec, "name")
                if target["text"] == provider:
                    allowed.add(span(target))
            if any(
                row["text"] == provider and span(row) not in allowed
                for row in self.s.rows.get("id", [])
            ):
                names.remove(provider)
        parameters = field(caller, "parameters")
        for row in self.s.rows.get("typedparam", []):
            if (
                not contains(parameters, row)
                or self.s.identifier(field(row, "pattern")) != name
            ):
                continue
            annotation = self.s.code(*span(field(row, "type"))).strip()
            if (
                annotation[:1] == b":"
                and annotation[1:].strip().decode("utf8") in names
            ):
                return self.local_bindings(caller, name) == [("param", span(row))]
        return False

    def unwrap(self, row):
        while self.role("flow-paren", row):
            candidates = [
                r
                for role in ("expr", "flow-truth", "flow-unary")
                for r in self.s.rows.get(role, [])
                if contains(row, r) and span(r) != span(row)
            ]
            if not candidates:
                break
            child = max(candidates, key=lambda r: span(r)[1] - span(r)[0])
            a, b = span(row)
            x, y = span(child)
            if self.s.code(a, x).strip() != b"(" or self.s.code(y, b).strip() != b")":
                break
            row = child
        return row

    def branch(self, condition, state):
        value = self.unwrap(condition)
        if self.role("flow-truth", value):
            return [(state, value["text"] == "true")]
        unary = self.role("flow-unary", value)
        if unary:
            argument = field(unary, "argument")
            a, b = span(unary)
            x, y = span(argument)
            if self.s.code(a, x).strip() == b"!" and not self.s.code(y, b).strip():
                branches = self.branch(argument, state)
                return (
                    [(s, not truth) for s, truth in branches]
                    if branches is not None
                    else None
                )
            return None
        name = self.s.identifier(value)
        if name not in self.booleans:
            return None
        choices = dict(state.choices)
        if name in choices:
            return [(state, choices[name])]
        return [
            (
                replace(state, choices=tuple(sorted((*state.choices, (name, truth))))),
                truth,
            )
            for truth in (False, True)
        ]

    def exit(self, state, node, mode, kind=None, *, uncertain=False):
        return replace(
            state,
            mode=mode,
            witness=(node["range"]["start"]["line"] + 1, span(node)[0], kind or mode),
            uncertain=state.uncertain or uncertain,
        )

    def pure_value(self, value):
        value = self.unwrap(value)
        if (
            self.role("flow-literal", value)
            or self.s.identifier(value) in self.value_names
        ):
            return True
        creation = self.role("new", value)
        if (
            creation
            and self.s.identifier(field(creation, "constructor")) == "Error"
            and not self.s.bindings("Error")
            and not any(
                self.mentions(write, "Error") for write in self.s.rows.get("write", [])
            )
        ):
            args = self.s.args(creation)
            return (
                args is not None
                and len(args) <= 1
                and all(self.role("flow-literal", arg) for arg in args)
            )
        return False

    def always_throws(self, call, *, awaited):
        name = self.s.identifier(field(call, "function"))
        if not name or self.s.args(call) != []:
            return False
        for fn in self.s.rows.get("fn", []):
            if (
                field(fn, "name")["text"] != name
                or not self.s.module_level(fn)
                or self.s.bindings(name) != [("fn", span(fn))]
                or self.s.params(fn)
            ):
                continue
            prefix = self.s.code(span(fn)[0], span(field(fn, "name"))[0]).strip()
            if prefix != b"function" and not (prefix == b"async function" and awaited):
                continue
            if any(
                self.mentions(write, name) for write in self.s.rows.get("write", [])
            ):
                continue
            statements = self.s.statements(field(fn, "body"))
            if (
                statements
                and len(statements) == 1
                and self.role("flow-throw", statements[0])
            ):
                value = self.s.expression_statement(statements[0], b"throw")
                return value is not None and self.pure_value(value)
        return False

    def block(self, block, states, depth):
        statements = self.s.statements(block)
        if statements is None:
            return {
                replace(s, mode="unknown", witness=None) if s.mode == "normal" else s
                for s in states
            }
        return self.sequence(statements, states, depth)

    def sequence(self, statements, states, depth):
        for statement in statements:
            states = self.bounded(
                out
                for state in states
                for out in (
                    self.node(statement, state, depth + 1)
                    if state.mode == "normal"
                    else {state}
                )
            )
        return states

    def node(self, node, state, depth):
        self.s.check_deadline()
        if depth > MAX_DEPTH:
            raise ValueError("Listener control-flow depth budget exceeded")
        if self.role("block", node):
            return self.block(node, {state}, depth)
        conditional = self.role("flow-if", node)
        if conditional:
            branches = self.branch(field(conditional, "condition"), state)
            if branches is None:
                return self.unknown(state)
            result = set()
            for current, truth in branches:
                if truth:
                    result.update(
                        self.node(field(conditional, "consequence"), current, depth + 1)
                    )
                else:
                    alternative = self.role("flow-else", node)
                    if not alternative:
                        result.add(current)
                        continue
                    wrapper = field(alternative, "alternative")
                    children = [
                        r
                        for role in ("stmt", "block")
                        for r in self.s.rows.get(role, [])
                        if contains(wrapper, r) and span(r) != span(wrapper)
                    ]
                    if not children:
                        result.update(self.unknown(current))
                        continue
                    child = max(children, key=lambda r: span(r)[1] - span(r)[0])
                    if (
                        self.s.code(span(wrapper)[0], span(child)[0]).strip() != b"else"
                        or self.s.code(span(child)[1], span(wrapper)[1]).strip()
                    ):
                        result.update(self.unknown(current))
                    else:
                        result.update(self.node(child, current, depth + 1))
            return self.bounded(result)
        trial = self.role("flow-try", node)
        if trial:
            states = self.block(field(trial, "body"), {state}, depth + 1)
            handler = self.role("flow-handler", node)
            if handler:
                caught = self.role("flow-catch-body", field(handler, "handler"))
                states = self.bounded(
                    out
                    for s in states
                    for out in (
                        self.block(
                            field(caught, "body"),
                            {replace(s, mode="normal", witness=None)},
                            depth + 1,
                        )
                        if s.mode == "throw" and caught
                        else {s}
                    )
                )
            finalizer = self.role("flow-finalizer", node)
            if not finalizer:
                return states
            final = self.role("flow-finally-body", field(finalizer, "finalizer"))
            if final is None:
                return {replace(s, mode="unknown", witness=None) for s in states}
            result = set()
            for pending in states:
                if pending.mode == "unknown":
                    result.add(pending)
                    continue
                start = replace(pending, mode="normal", witness=None)
                for ended in self.block(field(final, "body"), {start}, depth + 1):
                    result.add(
                        replace(ended, mode=pending.mode, witness=pending.witness)
                        if ended.mode == "normal"
                        else ended
                    )
            return self.bounded(result)
        if self.role("flow-throw", node):
            value = self.s.expression_statement(node, b"throw")
            return (
                {self.exit(state, node, "throw")}
                if value
                and self.pure_value(value)
                and not self.mentions(node, self.receipt)
                else self.unknown(state)
            )
        if self.role("flow-return", node):
            value = self.s.expression_statement(node, b"return")
            if value and self.s.identifier(value) == self.receipt:
                return {self.exit(state, node, "return", "transfer")}
            if self.mentions(node, self.receipt):
                return self.unknown(state)
            if value is not None and not self.pure_value(value):
                return self.unknown(state)
            return {self.exit(state, node, "return")}
        call = self.s.call_statement(node)
        if call:
            arguments = self.s.args(call)
            if (
                self.s.identifier(field(call, "function")) == self.receipt
                and arguments == []
            ):
                return {replace(state, live=False)}
            if self.response:
                owned = self.s.caller_owner(call, self.response, self.receipt)
                if owned is True:
                    return {replace(state, owner=True)}
            if self.mentions(node, self.receipt):
                return self.unknown(state)
            if self.always_throws(
                call,
                awaited=self.s.code(span(node)[0], span(call)[0]).strip() == b"await",
            ):
                return {self.exit(state, node, "throw", "local-throw-call")}
            if (
                self.s.member(call) == ("Promise", "resolve")
                and arguments == []
                and not self.s.bindings("Promise")
                and not any(
                    self.mentions(write, "Promise")
                    for write in self.s.rows.get("write", [])
                )
            ):
                return {state}
            if (
                self.s.member(call) == (self.emitter, "emit")
                and arguments
                and all(self.role("flow-literal", argument) for argument in arguments)
            ):
                return {
                    state,
                    self.exit(state, node, "throw", "potential-throw", uncertain=True),
                }
            # Normal completion can reach later concrete exits; a hypothetical
            # exception must never become an independently verified bug lead.
            return {
                replace(state, uncertain=True),
                self.exit(state, node, "throw", "potential-throw", uncertain=True),
            }
        if not any(
            contains(node, r) for r in self.s.rows.get("call", [])
        ) and not self.mentions(node, self.receipt):
            # Admit only simple literal local declarations; unsupported control
            # flow or writes cannot be treated as an inert expression.
            declaration = self.s.const_declaration(node)
            if declaration and field(declaration, "value")["text"] in (
                "true",
                "false",
                "0",
                "1",
            ):
                return {state}
        return self.unknown(state)

    def findings(self, path, document):
        if any(
            "\\" in row["text"] or row["text"] == "eval"
            for row in self.s.rows.get("id", [])
        ):
            return []
        result = []
        functions = self.s.rows.get("fn", [])
        for helper in functions:
            self.s.check_deadline()
            name = field(helper, "name")["text"]
            if not self.s.module_level(helper) or self.s.bindings(name) != [
                ("fn", span(helper))
            ]:
                continue
            if any(
                self.mentions(write, name) for write in self.s.rows.get("write", [])
            ):
                continue
            contract = self.helper(helper)
            if contract is None or len(contract[0]) != 2:
                continue
            shared = dict(self.s.shared_emitters(name, allow_emit=True))
            for caller in functions:
                if caller is helper or not self.s.module_level(caller):
                    continue
                statements = self.s.statements(field(caller, "body"))
                if not statements or len(statements) < 2:
                    continue
                declaration = self.s.const_declaration(statements[0])
                if declaration is None:
                    continue
                handoff = self.role("call", field(declaration, "value"))
                if (
                    handoff is None
                    or self.s.identifier(field(handoff, "function")) != name
                ):
                    continue
                arguments = self.s.args(handoff)
                if (
                    arguments is None
                    or len(arguments) != 2
                    or any(self.s.identifier(a) is None for a in arguments)
                ):
                    continue
                emitter = self.s.identifier(arguments[0])
                if emitter not in shared and not self.typed_emitter(caller, emitter):
                    continue
                self.emitter = emitter
                self.receipt = self.s.identifier(field(declaration, "name"))
                if not self.receipt or self.local_bindings(caller, self.receipt) != [
                    ("decl", span(declaration))
                ]:
                    continue
                names = {self.receipt, emitter, name}
                if any(
                    any(
                        contains(write, r) and r["text"] in names
                        for r in self.s.rows.get("id", [])
                    )
                    for write in self.s.rows.get("write", [])
                    if contains(caller, write)
                ):
                    continue
                # A supplied emitter needs explicit finite-lifetime intent: the
                # caller actually invokes this exact disposer on some path.
                intent = any(
                    contains(caller, call)
                    and self.s.identifier(field(call, "function")) == self.receipt
                    and self.s.args(call) == []
                    and not any(
                        span(fn) != span(caller) and contains(fn, call)
                        for role in ("fn", "lambda", "function-expr", "flow-method")
                        for fn in self.s.rows.get(role, [])
                    )
                    for call in self.s.rows.get("call", [])
                )
                if not intent:
                    continue
                self.booleans = set()
                self.value_names = set(self.s.params(caller))
                for caught in self.s.rows.get("catch", []):
                    if contains(caller, caught):
                        value_name = self.s.identifier(field(caught, "parameter"))
                        if value_name:
                            self.value_names.add(value_name)
                for parameter in self.s.rows.get("typedparam", []):
                    if contains(field(caller, "parameters"), parameter):
                        text = self.s.code(*span(field(parameter, "type"))).strip()
                        local = self.s.identifier(field(parameter, "pattern"))
                        if (
                            text[:1] == b":"
                            and text[1:].strip() == b"boolean"
                            and self.local_bindings(caller, local)
                            == [("param", span(parameter))]
                        ):
                            self.booleans.add(local)
                if any(
                    contains(caller, write)
                    and any(self.mentions(write, boolean) for boolean in self.booleans)
                    for write in self.s.rows.get("write", [])
                ):
                    continue
                responses = [
                    p
                    for p in self.s.params(caller)
                    if self.s.destination_parameter(caller, p)
                ]
                self.response = responses[0] if len(responses) == 1 else None
                states = self.sequence(statements[1:], {State()}, 0)
                body = field(caller, "body")
                states = {
                    (
                        replace(
                            s,
                            mode="return",
                            witness=(
                                body["range"]["end"]["line"] + 1,
                                span(body)[1] - 1,
                                "fallthrough",
                            ),
                        )
                        if s.mode == "normal"
                        else s
                    )
                    for s in states
                }
                bad = [
                    s
                    for s in states
                    if s.live
                    and not s.owner
                    and not s.uncertain
                    and s.mode in ("throw", "return")
                    and s.witness
                    and s.witness[2] != "transfer"
                ]
                if not bad:
                    continue
                witness = min(
                    (s.witness for s in bad), key=lambda value: (value[1], value[2])
                )
                result.append(
                    dict(
                        handoff,
                        file=str(path),
                        ruleId=document["id"],
                        severity="warning",
                        message="A concrete caller exit bypasses this listener disposer.",
                        verification={
                            "stage": "same-file-listener-exception",
                            "helper": name,
                            "hops": 1,
                            "registrationLine": contract[1]["range"]["start"]["line"]
                            + 1,
                            "exitLine": witness[0],
                            "exitKind": witness[2],
                            "provider": (
                                "private-node-constructor"
                                if emitter in shared
                                else "imported-node-parameter-contract"
                            ),
                        },
                    )
                )
        return result
