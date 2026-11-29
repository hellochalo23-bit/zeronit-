"""Bounded, deterministic pre-release exception analysis. Unknown calls stay silent.

Whitelist entries are explicit trust policy, not proofs of runtime non-throwing.
The private candidate gate preserves the public catalog and native Class A rules.
"""
from __future__ import annotations

import ast
import builtins
from fnmatch import fnmatchcase
from hashlib import sha256
from pathlib import Path
import time

import yaml

from .exception_syntax import (
    Node, FUNCTIONS, callee, dependency_path, enclosing, expression_name, python_tree, typescript_tree,
)

SAFE_CALL_RECEIVERS = frozenset({'logger', 'logging', 'console', 'metrics', 'statsd', 'tracer',
    'trace', 'telemetry', 'audit', 'span', 'timer'})
SAFE_CLEANUPS = frozenset({'cursor.close', 'stmt.close'})
MAX_FILE_BYTES = 1_000_000
MAX_LOCAL_DEPTH = 2
MAX_IMPORT_HOPS = 1
NORMAL = {'normal'}
UNCONTAINED = 'uncontained-call'


def is_direct_throw_or_raise(statement_node_or_ast):
    return isinstance(statement_node_or_ast, ast.Raise) or getattr(statement_node_or_ast, 'kind', '') == 'throw_statement'


def is_statement_whitelisted(statement, safe_cleanups=(), imports=None):
    name = callee(statement) if isinstance(statement, Node) else None
    return is_name_whitelisted(name, safe_cleanups, imports)


def is_name_whitelisted(name, safe_cleanups=(), imports=None):
    if not name:
        return False
    if name in SAFE_CLEANUPS:
        return True
    parts = name.split('.')
    receiver = parts[0]
    if len(parts) > 1 and (receiver in SAFE_CALL_RECEIVERS or receiver.endswith(('Logger', 'Telemetry', 'Metrics', 'Stats'))):
        return True
    symbols = [name]
    if imports:
        symbols.extend(package for binding, package in imports.items()
                       if name == binding or name.startswith(binding + '.'))
    return any(fnmatchcase(symbol, pattern) for symbol in symbols for pattern in safe_cleanups)


class Inspector:
    def __init__(self, root, language, safe_cleanups=(), *, path=None, command=None,
                 timeout=60, import_hops=MAX_IMPORT_HOPS):
        self.root, self.language = root, language
        self.safe_cleanups = safe_cleanups
        self.nodes = [root, *root.walk()]
        self.by_ast = {id(n.data['ast']): n for n in self.nodes if 'ast' in n.data}
        self.imports = {}
        self.scoped_imports = {}
        self.imported_symbols = {}
        self.path = path
        self.command = command
        self.timeout = timeout
        self.import_hops = import_hops
        self.parent_sources = {}
        self.imported_paths = set()
        if language == 'python':
            for n in self.nodes:
                value = n.data.get('ast')
                if not isinstance(value, (ast.ImportFrom, ast.Import)):
                    continue
                scope = enclosing(n, FUNCTIONS | {'class_declaration', 'program'})
                bindings = self.imports if scope is root else self.scoped_imports.setdefault(scope, {})
                if isinstance(value, ast.ImportFrom):
                    for alias in value.names:
                        if alias.name != '*':
                            bindings[alias.asname or alias.name] = '.' * value.level + (value.module or '')
                            if scope is root and value.level and value.module:
                                self.imported_symbols[alias.asname or alias.name] = (bindings[alias.asname or alias.name],
                                                                                  alias.name)
                else:
                    for alias in value.names:
                        bindings[alias.asname or alias.name] = alias.name
        else:
            for n in self.nodes:
                if n.kind != 'import_statement':
                    continue
                source = n.child('string')
                clause = n.child('import_clause')
                if source is None or clause is None:
                    continue
                package = source.text[1:-1]
                default = clause.child('identifier')
                if default:
                    self.imports[default.text] = package
                    self.imported_symbols[default.text] = (package, 'default')
                for binding in clause.walk():
                    if binding.kind in ('import_specifier', 'namespace_import'):
                        names = [child.text for child in binding.children if child.kind == 'identifier']
                        if names:
                            self.imports[names[-1]] = package
                            if binding.kind == 'import_specifier':
                                self.imported_symbols[names[-1]] = (package, names[0])

    def py(self, value):
        return self.by_ast.get(id(value))

    def parameter_binds(self, scope, name):
        value = scope.data.get('ast')
        if isinstance(value, (ast.FunctionDef, ast.AsyncFunctionDef)):
            args = value.args
            return any(arg is not None and arg.arg == name for arg in
                       (*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg))
        params = scope.child('formal_parameters')
        if params:
            return any(n.kind == 'identifier' and n.text == name for n in params.walk())
        if scope.kind == 'arrow_function':
            parameter = scope.child('identifier')
            return parameter is not None and parameter.text == name and parameter is scope.children[0]
        return False

    def imports_at(self, call, name):
        if not self.imports and not self.scoped_imports:
            return {}
        receiver = name.split('.', 1)[0]
        scope = enclosing(call, FUNCTIONS | {'program'})
        while scope:
            if self.parameter_binds(scope, receiver):
                return {}
            bindings = self.imports if scope is self.root else self.scoped_imports.get(scope, {})
            if any(key.split('.', 1)[0] == receiver for key in bindings):
                return bindings
            for node in self.nodes:
                if enclosing(node, FUNCTIONS | {'class_declaration', 'program'}) is not scope:
                    continue
                value = node.data.get('ast')
                if isinstance(value, ast.Name) and isinstance(value.ctx, ast.Store) and value.id == receiver:
                    return {}
                if node.kind == 'variable_declarator' and self.visible_at(node, call):
                    binding = node.child('identifier')
                    if binding and binding.text == receiver:
                        return {}
            scope = enclosing(scope, FUNCTIONS | {'program'})
        return {}

    def statements(self, node):
        if node is None:
            return []
        value = node.data.get('ast')
        if value is not None:
            return [self.py(n) for n in getattr(value, 'body', []) if self.py(n)]
        if node.kind in FUNCTIONS:
            node = node.child('statement_block')
        return node.children if node else []

    def function_name(self, node):
        value = node.data.get('ast')
        if isinstance(value, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return value.name
        if node.kind == 'arrow_function' or node.kind == 'function_expression':
            parent = enclosing(node, {'variable_declarator'})
            return next((n.text for n in parent.children if n.kind == 'identifier'), None) if parent else None
        return next((n.text for n in node.children if n.kind in ('identifier', 'property_identifier')), None)

    def visible_at(self, binding, call):
        if self.language == 'python':
            return True
        declaration = binding if binding.kind in ('lexical_declaration', 'variable_declaration') else enclosing(
            binding, {'lexical_declaration', 'variable_declaration'})
        if declaration and declaration.kind == 'variable_declaration':
            return True  # var has function scope.
        block = enclosing(declaration or binding, {'statement_block', 'program'})
        return block is None or block.start <= call.start < block.end

    def class_method(self, cls, name):
        options = []
        for node in cls.walk():
            if enclosing(node, {'class_declaration'}) is not cls:
                continue
            if self.language == 'python':
                if isinstance(node.data.get('ast'), (ast.FunctionDef, ast.AsyncFunctionDef)) and node.parent is cls:
                    if self.function_name(node) == name:
                        options.append(node)
            elif node.kind == 'method_definition' and node.parent is cls.child('class_body'):
                identifier = node.child('property_identifier')
                modifiers = node.text.encode('utf-8')[:identifier.start - node.start].split() if identifier else ()
                if identifier and identifier.text == name and b'static' not in modifiers:
                    options.append(node)
        return options

    def local_parent_source(self, specifier):
        if self.language == 'python':
            level = len(specifier) - len(specifier.lstrip('.'))
            if not level:
                return None
            module = specifier[level:].split('.')
            base = self.path.parent.joinpath(*(['..'] * (level - 1)), *module)
            candidates = [base.with_suffix('.py'), base / '__init__.py']
        else:
            if not specifier.startswith(('./', '../')):
                return None
            base = self.path.parent / specifier
            extensions = ('.ts', '.tsx', '.js', '.jsx', '.mts', '.cts', '.mjs', '.cjs')
            if base.suffix in extensions:
                candidates = [base]
                if base.suffix in ('.js', '.jsx', '.mjs', '.cjs'):
                    candidates.append(base.with_suffix({'.js': '.ts', '.jsx': '.tsx', '.mjs': '.mts', '.cjs': '.cts'}[base.suffix]))
            else:
                candidates = [base.with_name(base.name + ext) for ext in extensions]
                candidates += [base / ('index' + ext) for ext in extensions]
        for candidate in candidates:
            if dependency_path(candidate):
                return None
            if candidate.is_file():
                return candidate.resolve()
        return None

    def resolve_inherited(self, cls, name):
        if not self.path or not self.import_hops:
            return None
        if self.language == 'python':
            bases = cls.data['ast'].bases
            base = bases[0].id if len(bases) == 1 and isinstance(bases[0], ast.Name) else None
        else:
            body = cls.child('class_body')
            for field in body.children if body else ():
                identifier = field.child('property_identifier')
                if field.kind == 'public_field_definition' and identifier and identifier.text == name:
                    return None
            heritage = cls.child('class_heritage')
            extends = heritage.child('extends_clause') if heritage else None
            identifier = extends.child('identifier') if extends else None
            base = identifier.text if identifier else None
        if base not in self.imported_symbols or base not in self.imports_at(cls, base):
            return None
        specifier, exported = self.imported_symbols[base]
        path = self.local_parent_source(specifier)
        if path is None or path == self.path:
            return None
        if path not in self.parent_sources:
            try:
                self.parent_sources[path] = _inspector(
                    path, self.language, self.command, timeout=self.timeout, import_hops=self.import_hops - 1,
                )[0]
            except (OSError, ValueError, SyntaxError):
                self.parent_sources[path] = None
        parent = self.parent_sources[path]
        if parent is None:
            return None
        options = []
        for node in parent.nodes:
            if node.kind != 'class_declaration':
                continue
            if self.language == 'python':
                matches = node.parent is parent.root and node.data['ast'].name == exported
            else:
                export = node.parent
                if not export or export.kind != 'export_statement' or export.parent is not parent.root:
                    continue
                default = export.text.split(None, 2)[:2] == ['export', 'default']
                identifier = node.child('type_identifier')
                matches = (exported == 'default' if default else identifier and identifier.text == exported)
            if matches:
                options.extend(parent.class_method(node, name))
        if len(options) != 1:
            return None
        self.imported_paths.add(path)
        return parent, options[0]

    def resolve(self, call, name):
        if name.startswith(('this.', 'self.')):
            if self.import_hops == 0 or name.count('.') != 1:
                # A method read from a parent file can dispatch to a child override.
                return None
            cls = enclosing(call, {'class_declaration'})
            if not cls:
                return None
            method = name.split('.')[-1]
            options = self.class_method(cls, method)
            if options:
                return (self, options[0]) if len(options) == 1 else None
            return self.resolve_inherited(cls, method)
        if '.' in name:
            return None
        scope = call.parent
        while scope:
            choices = [n for n in self.nodes if n.kind in FUNCTIONS and self.function_name(n) == name and
                       n.start >= scope.start and n.end <= scope.end and
                       enclosing(n, FUNCTIONS | {'program', 'class_declaration'}) is scope and self.visible_at(n, call)]
            # Function declarations are children of statement blocks in TypeScript;
            # compare the nearest enclosing function/program rather than block text.
            if scope.kind in FUNCTIONS | {'program'}:
                if self.parameter_binds(scope, name):
                    return None
                # A local value/import/assignment shadows a same-named outer
                # declaration. Do not guess which callable a value contains.
                for binding in self.nodes:
                    if enclosing(binding, FUNCTIONS | {'program', 'class_declaration'}) is not scope:
                        continue
                    if not self.visible_at(binding, call):
                        continue
                    item = binding.data.get('ast')
                    if isinstance(item, ast.Name) and isinstance(item.ctx, ast.Store) and item.id == name:
                        return None
                    if isinstance(item, (ast.Import, ast.ImportFrom)) and any(
                            (a.asname or a.name.split('.')[0]) == name for a in item.names):
                        return None
                    if binding.kind == 'variable_declarator' and binding.child('identifier') and binding.child('identifier').text == name:
                        if not any(binding.start <= c.start and c.end <= binding.end for c in choices):
                            return None
                if len(choices) == 1:
                    return self, choices[0]
                if len(choices) > 1:
                    return None
            scope = scope.parent
        return None

    def raised_types(self, statements, depth=0):
        """Bounded exception names, used only to prove Python handler coverage."""
        names = set()
        for statement in statements:
            if statement is None:
                continue
            for node in [statement, *statement.walk(stop_functions=True)]:
                if node.kind in FUNCTIONS:
                    continue
                value = node.data.get('ast')
                if isinstance(value, ast.Raise):
                    exc = value.exc.func if isinstance(value.exc, ast.Call) else value.exc
                    names.add(exc.id if isinstance(exc, ast.Name) else '?')
                elif isinstance(value, ast.Call):
                    target = self.resolve(node, callee(node) or '')
                    if target and depth < MAX_LOCAL_DEPTH:
                        owner, method = target
                        names |= owner.raised_types(owner.statements(method), depth + 1)
        return names

    def handler_covers(self, handler, raised):
        value = handler.data.get('ast')
        if value.type is None:
            return True
        kinds = value.type.elts if isinstance(value.type, ast.Tuple) else [value.type]
        names = {n.id for n in kinds if isinstance(n, ast.Name)}
        if 'BaseException' in names:
            return True
        if not raised or '?' in raised:
            return False
        for name in raised:
            exc = getattr(builtins, name, None)
            if not isinstance(exc, type) or not issubclass(exc, BaseException):
                return False
            if not any(isinstance(getattr(builtins, n, None), type) and
                       issubclass(exc, getattr(builtins, n)) for n in names):
                return False
        return True

    def sequence(self, statements, depth=0):
        outcomes = {'normal'}
        for statement in statements:
            if statement is None or 'normal' not in outcomes:
                break
            current = self.effect(statement, depth)
            outcomes = (outcomes - {'normal'}) | current
        return outcomes

    def call_effect(self, node, depth, awaited=False):
        if node is None:
            return {'normal', 'unknown'}
        value = node.data.get('ast')
        arguments = ([self.py(arg) for arg in value.args] + [self.py(kw.value) for kw in value.keywords]
                     if isinstance(value, ast.Call) else self.statements(node.child('arguments')))
        argument_effect = self.sequence(arguments, depth)
        if 'normal' not in argument_effect:
            return argument_effect
        return (argument_effect - NORMAL) | self.invoke(node, depth, awaited)

    def invoke(self, node, depth, awaited):
        name = callee(node)
        if name in ('process.exit', 'process.abort', 'sys.exit', 'os._exit'):
            return {'exit'}
        if self.language != 'python' and name == 'Promise.reject':
            return {'throw'} if awaited else NORMAL
        if name and is_statement_whitelisted(node, self.safe_cleanups):
            return NORMAL
        # Promise.catch handles rejection only. A synchronous base-call throw still
        # occurs before .catch is reached; a rejecting handler can escape an await.
        if self.language != 'python' and name is None:
            member = node.child('member_expression')
            if member and any(n.kind == 'property_identifier' and n.text == 'catch' for n in member.children):
                base = member.child('call_expression')
                if base is None:
                    return {'normal', 'unknown', UNCONTAINED}
                # Argument failures happen before the Promise catch is attached.
                base_arguments = self.sequence(self.statements(base.child('arguments')), depth)
                if 'normal' not in base_arguments:
                    return base_arguments
                base_effect = self.invoke(base, depth, awaited=True)
                base_name = callee(base)
                target = self.resolve(base, base_name) if base_name else None
                if target and not target[1].data.get('async') and 'throw' in base_effect:
                    return (base_arguments - NORMAL) | base_effect
                if not base_effect & {'throw', 'unknown'}:
                    return (base_arguments - NORMAL) | base_effect
                arguments = node.child('arguments')
                handler = arguments.children[0] if arguments and arguments.children else None
                handler_name = expression_name(handler)
                resolved = (self, handler) if handler and handler.kind in FUNCTIONS else (
                    self.resolve(node, handler_name) if handler_name else None)
                trusted_handler = handler_name and is_name_whitelisted(
                    handler_name, self.safe_cleanups, self.imports_at(node, handler_name))
                if trusted_handler:
                    handled = NORMAL
                elif not resolved or depth >= MAX_LOCAL_DEPTH:
                    if awaited and arguments and not arguments.children:
                        return (base_arguments - NORMAL) | base_effect
                    return (base_arguments - NORMAL) | (base_effect & {'exit'}) | {'normal', 'unknown', UNCONTAINED}
                elif resolved[1].kind == 'arrow_function' and not resolved[1].child('statement_block'):
                    owner, callback = resolved
                    body = callback.children[-1:]
                    if body and body[0].kind == 'call_expression' and callee(body[0]) == 'Promise.reject':
                        handled = owner.call_effect(body[0], depth + 1, awaited=True)
                    else:
                        handled = owner.sequence(body, depth + 1)
                else:
                    owner, callback = resolved
                    handled = owner.sequence(owner.statements(callback), depth + 1)
                effects = (base_arguments - NORMAL) | (base_effect & {'exit'})
                if handled & {'throw', 'return', 'return-rejection', 'exit', UNCONTAINED}:
                    effects.add(UNCONTAINED)
                if awaited:
                    effects |= handled - {'return', 'return-rejection'}
                    if 'return-rejection' in handled:
                        effects.add('throw')
                    if 'return' in handled:
                        effects.add('normal')
                else:
                    effects.add('normal')
                return effects
        if depth >= MAX_LOCAL_DEPTH:
            return {'normal', 'unknown'}
        target = self.resolve(node, name) if name else None
        if target is None:
            if name and self.safe_cleanups and is_statement_whitelisted(
                    node, self.safe_cleanups, self.imports_at(node, name)):
                return NORMAL
            return {'normal', 'unknown', UNCONTAINED}
        owner, target = target
        asynchronous = isinstance(target.data.get('ast'), ast.AsyncFunctionDef) or target.data.get('async', False)
        if asynchronous and not awaited:
            return NORMAL
        effect = owner.sequence(owner.statements(target), depth + 1)
        if 'return-rejection' in effect:
            effect = (effect - {'return-rejection'}) | ({'throw'} if awaited else NORMAL)
        return (effect - {'return'}) | ({'normal'} if 'return' in effect else set())

    def effect(self, node, depth=0):
        if is_direct_throw_or_raise(node):
            return {'throw'}
        if node.kind == 'return_statement':
            # Expressions can themselves throw before a return completes.
            effects = self.sequence(node.children, depth)
            call = node.child('call_expression')
            returned = 'return-rejection' if (self.language != 'python' and call
                                              and callee(call) == 'Promise.reject') else 'return'
            return (effects - {'normal'}) | {returned}
        if node.kind in ('break_statement', 'continue_statement', 'Break', 'Continue'):
            return {node.kind.split('_')[0].lower()}
        if node.kind in ('for_statement', 'for_in_statement', 'while_statement', 'do_statement', 'switch_statement', 'For', 'AsyncFor', 'While', 'Match'):
            # Loop iterations/switch fallthrough are outside the bounded straight
            # line proof. In particular, a loop-local break is not a finally exit.
            return {'normal', 'unknown'}
        if node.kind in FUNCTIONS or node.kind == 'class_declaration':
            return NORMAL  # Defining a helper does not execute its body.
        if node.kind == 'call_expression':
            return self.call_effect(node, depth)
        if node.kind == 'await_expression':
            call = next((n for n in node.children if n.kind == 'call_expression'), None)
            return self.call_effect(call, depth, awaited=True) if call else self.sequence(node.children, depth)
        value = node.data.get('ast')
        if node.kind == 'try_statement':
            if isinstance(value, ast.Try):
                body = [self.py(n) for n in value.body]
                handlers = [self.py(n) for n in value.handlers]
                final = [self.py(n) for n in value.finalbody]
            else:
                body = self.statements(node.child('statement_block'))
                handler = node.child('catch_clause')
                handlers = [handler] if handler else []
                final_clause = node.child('finally_clause')
                final = self.statements(final_clause.child('statement_block')) if final_clause else []
            effects = self.sequence(body, depth)
            if handlers and ('throw' in effects or 'unknown' in effects):
                handled = set()
                for handler in handlers:
                    handled |= self.sequence(self.statements(handler) if self.language == 'python'
                                             else self.statements(handler.child('statement_block')), depth)
                covered = self.language != 'python' or any(
                    self.handler_covers(h, self.raised_types(body, depth)) for h in handlers)
                # Broad Python handlers contain ordinary library exceptions.
                broad_handler = self.language != 'python' or any(
                    self.handler_covers(h, {'Exception'}) for h in handlers)
                if broad_handler:
                    effects -= {UNCONTAINED}
                effects = (effects - ({'throw'} if covered else set())) | handled
            if final:
                finishing = self.sequence(final, depth)
                effects = ((effects if 'normal' in finishing else set()) | (finishing - {'normal'}))
            return effects
        if node.kind == 'if_statement':
            if isinstance(value, ast.If):
                tested = self.effect(self.py(value.test), depth)
                if 'normal' not in tested:
                    return tested
                if isinstance(value.test, ast.Constant) and isinstance(value.test.value, bool):
                    return (tested - {'normal'}) | self.sequence([self.py(n) for n in (value.body if value.test.value else value.orelse)], depth)
                return (tested - {'normal'}) | self.sequence([self.py(n) for n in value.body], depth) | self.sequence([self.py(n) for n in value.orelse], depth)
            blocks = [n for n in node.children if n.kind == 'statement_block' or n.kind.endswith('_statement')]
            condition = node.child('parenthesized_expression')
            tested = self.effect(condition, depth) if condition else NORMAL
            if 'normal' not in tested:
                return tested
            if condition and any(n.kind == 'false' for n in condition.children):
                blocks = blocks[1:]
            outcomes = {'normal'} | (tested - {'normal'})
            for block in blocks:
                outcomes |= self.effect(block, depth)
            return outcomes
        return self.sequence(node.children, depth)

    def release(self, statement, client, pool):
        if statement.kind not in ('expression_statement', 'await_expression', 'call_expression'):
            return False
        calls = [n for n in [statement, *statement.walk(stop_functions=True)] if n.kind == 'call_expression']
        for call in calls:
            name = callee(call)
            if self.language != 'python' and name == client + '.release':
                return True
            if self.language == 'python' and name in (pool + '.putconn', pool + '.release'):
                value = call.data['ast']
                if value.args and isinstance(value.args[0], ast.Name) and value.args[0].id == client:
                    return True
        return False

    def before_release(self, statements, client, pool):
        for index, statement in enumerate(statements):
            if self.release(statement, client, pool):
                return self.sequence(statements[:index]), index
            if statement.kind == 'try_statement':
                value = statement.data.get('ast')
                if isinstance(value, ast.Try):
                    final = [self.py(n) for n in value.finalbody]
                else:
                    clause = statement.child('finally_clause')
                    final = self.statements(clause.child('statement_block')) if clause else []
                nested = self.before_release(final, client, pool)
                if nested is not None:
                    # Earlier work inside this try cannot bypass its finally.
                    return self.sequence(statements[:index]) | nested[0], None
        return None

    def fix_span(self, statements, index, client, pool):
        # Keep later statements and release arguments out of the new lexical scope.
        if index is None or index == 0 or index != len(statements) - 1:
            return None
        release = statements[index]
        call = release
        while call.kind in ('expression_statement', 'await_expression') and len(call.children) == 1:
            call = call.children[0]
        if call.kind != 'call_expression':
            return None
        name = callee(call)
        if self.language == 'python':
            value = call.data['ast']
            if name not in (pool + '.putconn', pool + '.release') or len(value.args) != 1 or value.keywords:
                return None
            first, last = statements[0].data['ast'], release.data['ast']
            if first.lineno >= last.lineno or first.col_offset != last.col_offset:
                return None
            # Reindentation must preserve multiline literal contents.
            for node in self.nodes:
                literal = node.data.get('ast')
                if statements[0].start <= node.start < release.end and (
                    isinstance(literal, ast.JoinedStr) or
                    isinstance(literal, ast.Constant) and isinstance(literal.value, (str, bytes))
                ) and literal.lineno != literal.end_lineno:
                    return None
        else:
            arguments = call.child('arguments')
            if name != client + '.release' or arguments is None or arguments.text[1:-1].strip():
                return None
        return [statements[0].start, release.start, release.end]

    def candidates(self, native_candidates=()):
        if self.language == 'python':
            for node in self.nodes:
                assignment = node.data.get('ast')
                if not isinstance(assignment, (ast.Assign, ast.AnnAssign)):
                    continue
                rhs = assignment.value
                awaited = isinstance(rhs, ast.Await)
                if awaited:
                    rhs = rhs.value
                if not isinstance(rhs, ast.Call) or not isinstance(rhs.func, ast.Attribute):
                    continue
                if not (rhs.func.attr == 'getconn' or (awaited and rhs.func.attr == 'acquire')):
                    continue
                target = assignment.targets[0] if isinstance(assignment, ast.Assign) else assignment.target
                if isinstance(target, (ast.Tuple, ast.List)):
                    target = target.elts[0]
                if not isinstance(target, ast.Name):
                    continue
                pool_node = self.py(rhs.func.value)
                pool = expression_name(pool_node)
                if pool:
                    yield node, target.id, pool, None
        else:
            for match in native_candidates:
                captures = match.get('metaVariables', {}).get('single', {})
                client = captures.get('CLIENT', {}).get('text')
                pool = captures.get('POOL', {}).get('text')
                offset = match['range']['byteOffset']
                candidates = [n for n in self.nodes if n.start == offset['start'] and n.end == offset['end']]
                node = next((n for n in candidates if n.kind in ('lexical_declaration', 'variable_declaration')), candidates[0] if candidates else None)
                if node and client and pool:
                    yield node, client, pool, match

    def reviews(self, native_candidates=()):
        findings = []
        for checkout, client, pool, match in self.candidates(native_candidates):
            owner = enclosing(checkout, FUNCTIONS)
            if owner is None:
                continue
            if self.language == 'python':
                parent = checkout.parent
                parent_ast = parent.data.get('ast') if parent else None
                statements = []
                if parent_ast:
                    for _, items in ast.iter_fields(parent_ast):
                        if isinstance(items, list) and checkout.data['ast'] in items:
                            statements = [self.py(n) for n in items if self.py(n)]
                            break
            else:
                block = enclosing(checkout, {'statement_block'})
                statements = self.statements(block)
            # Python assignments are statement nodes; TS lexical declarations end at
            # their semicolon. Only the immediately following try is a candidate.
            following = [n for n in statements if n.start >= checkout.end and n is not checkout]
            if not following or following[0].kind != 'try_statement':
                continue
            try_node = following[0]
            py_try = try_node.data.get('ast')
            if isinstance(py_try, ast.Try):
                final = [self.py(n) for n in py_try.finalbody]
            else:
                clause = try_node.child('finally_clause')
                final = self.statements(clause.child('statement_block')) if clause else []
            release = self.before_release(final, client, pool)
            if release is None:
                continue
            effects, index = release
            fix = self.fix_span(final, index, client, pool) if 'throw' in effects and 'exit' not in effects else None
            findings.append((checkout, match, effects, fix))
        return findings


def _safe_cleanups(path):
    # Configuration lookup visits ancestors only; it never resolves imports or
    # traverses dependency directories. Malformed config is an operational error.
    for parent in [path.parent, *path.parent.parents]:
        config = parent / '.zeronit.yaml'
        if config.is_file():
            resolved_config = config.resolve()
            if resolved_config.parent != parent.resolve() or dependency_path(resolved_config):
                raise ValueError('.zeronit.yaml must resolve to a file in its ancestor directory')
            parsed = yaml.safe_load(resolved_config.read_text(encoding='utf8'))
            if parsed is None:
                return []
            for key in ('rules', 'leak-1-connection-pool'):
                if not isinstance(parsed, dict):
                    raise ValueError('Expected a mapping in .zeronit.yaml configuration')
                parsed = parsed.get(key, {})
            if not isinstance(parsed, dict):
                raise ValueError('Expected a mapping for rules.leak-1-connection-pool')
            values = parsed.get('safe_cleanups', [])
            if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
                raise ValueError('rules.leak-1-connection-pool.safe_cleanups must be a list of strings')
            return values
    return []


def inspect_local_function_throws(file_path, func_name, language, command=None):
    inspector = _inspector(Path(file_path), language, command)[0]
    choices = [n for n in inspector.nodes if n.kind in FUNCTIONS and inspector.function_name(n) == func_name]
    return len(choices) == 1 and 'throw' in inspector.sequence(inspector.statements(choices[0]))


def inspect_class_method_throws(file_path, class_name, method_name, language, command=None):
    inspector = _inspector(Path(file_path), language, command)[0]
    for node in inspector.nodes:
        if node.kind != 'class_declaration':
            continue
        value = node.data.get('ast')
        name = value.name if isinstance(value, ast.ClassDef) else next((n.text for n in node.children if n.kind in ('identifier', 'type_identifier')), None)
        if name == class_name:
            methods = [n for n in node.walk() if n.kind in FUNCTIONS and enclosing(n, {'class_declaration'}) is node and inspector.function_name(n) == method_name]
            return len(methods) == 1 and 'throw' in inspector.sequence(inspector.statements(methods[0]))
    return False


def _inspector(path, language, command, candidate_rule=None, timeout=60, *, import_hops=MAX_IMPORT_HOPS, raw=None):
    if dependency_path(path):
        raise ValueError('Class B source must be outside node_modules')
    if raw is None:
        with path.open('rb') as handle:
            raw = handle.read(MAX_FILE_BYTES + 1)
    if len(raw) > MAX_FILE_BYTES:
        raise ValueError('Class B file limit exceeded (1 MB); analysis incomplete')
    source = raw.decode('utf-8-sig')
    if language == 'python':
        root, candidates = python_tree(source), []
    else:
        if not command:
            raise ValueError('TypeScript inspection requires the resolved ast-grep command')
        root, candidates = typescript_tree(source, command, candidate_rule, timeout)
    return Inspector(root, language, _safe_cleanups(path), path=path, command=command,
                     timeout=timeout, import_hops=import_hops), candidates, source


def analyze_file(path, language, command, rule_doc, timeout=60, *, strict_defensive_policy=False, syntax_source=None):
    path = Path(path)
    if dependency_path(path):
        return [], set()
    raw = path.read_bytes()
    if b'finally' not in raw or not any(token in raw for token in (b'release', b'putconn')):
        return [], set()
    start = time.perf_counter()
    bom = 3 if raw.startswith(b'\xef\xbb\xbf') else 0
    candidate = rule_doc['matcher']['rule']['all'][0]
    inspector, candidates, _ = _inspector(path, language, command, candidate, timeout, raw=syntax_source if syntax_source is not None else raw)
    findings, reviewed_spans = [], set()
    for node, native, effects, fix_span in inspector.reviews(candidates):
        reasons = sorted(effects & {'throw', 'return', 'return-rejection', 'exit', 'break', 'continue'})
        policy_warning = strict_defensive_policy and UNCONTAINED in effects and not reasons
        # The consumer-file verdict replaces only this checkout's native result.
        reviewed_spans.add((node.start+bom, node.end+bom, rule_doc['id']))
        if not reasons and not policy_warning:
            continue
        if native:
            match = dict(native)
        else:
            value = node.data['ast']
            match = {'text': node.text, 'range': {'byteOffset': {'start': node.start, 'end': node.end},
                'start': {'line': value.lineno - 1, 'column': value.col_offset},
                'end': {'line': value.end_lineno - 1, 'column': value.end_col_offset}}}
        match.update(file=str(path), ruleId=rule_doc['id'], severity='warning' if policy_warning else 'error',
                     message=('Uncontained external or unresolved cleanup call before connection release.'
                              if policy_warning else
                              'Cleanup can complete abruptly before the checked-out connection is released.'),
                     verification={'stage': 'strict-defensive-policy' if policy_warning else 'class-b-local-exception',
                                   'abrupt': reasons,
                                   'singleFile': not inspector.imported_paths,
                                   'localParents': sorted(map(str, inspector.imported_paths)),
                                   'wallMs': (time.perf_counter() - start) * 1000})
        if fix_span and 'throw' in reasons and 'exit' not in reasons:
            bom = 3 if raw.startswith(b'\xef\xbb\xbf') else 0
            match['verification']['fix'] = {
                'language': language, 'span': [offset + bom for offset in fix_span],
                'sourceSha256': sha256(raw).hexdigest(),
            }
        if bom:
            def shift(value):
                if isinstance(value,dict):
                    offsets=value.get('range',{}).get('byteOffset')
                    if offsets:
                        offsets['start']+=bom;offsets['end']+=bom
                    for item in value.values():shift(item)
                elif isinstance(value,list):
                    for item in value:shift(item)
            shift(match)
        findings.append(match)
    return findings, reviewed_spans


def verify_file(path, language, command, rule_doc, timeout=60):
    return analyze_file(path, language, command, rule_doc, timeout)[0]


def diagnostic_rule(rule_doc, *, policy_warning=False):
    """Specialize the diagnostic without mutating the public catalog document."""
    result = dict(rule_doc)
    result['severity'] = 'CRITICAL'
    result['causalWhy'] = ('A locally observed abrupt completion before release can bypass the lease return. '
        'Repeated requests can exhaust a finite connection pool. Analysis is limited to the consumer source '
        'and one explicitly imported local parent per inherited lookup.')
    result['prescribedFix'] = dict(rule_doc.get('prescribedFix', {}))
    if rule_doc['language'] == 'python':
        result['prescribedFix']['after'] = ('conn = pool.getconn()\ntry:\n    use(conn)\nfinally:\n'
            '    try:\n        cleanup()\n    finally:\n        pool.putconn(conn)\n')
    else:
        result['prescribedFix']['after'] = ('const client = await pool.connect();\ntry {\n  use(client);\n} finally {\n'
            '  try { cleanup(); } finally { client.release(); }\n}\n')
    result['guardrails'] = dict(rule_doc.get('guardrails', {}))
    result['guardrails']['verificationDirective'] = ('Preserve required cleanup and error propagation; ensure release '
        'runs even when earlier cleanup throws (for example, nested try/finally). Exercise cleanup failure and verify pool reuse.')
    if policy_warning:
        result['severity'] = 'WARNING'
        result['category'] = 'DEFENSIVE_POLICY'
        result['founderImpact'] = 'An uncontained cleanup call can interrupt the lease return if it fails.'
        result['causalWhy'] = ('The consumer file does not establish containment for this call under strict policy. '
                               'Its runtime behavior is unknown to the scanner.')
    return result
