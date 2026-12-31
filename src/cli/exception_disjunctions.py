"""Bounded builtin identity proof for the added LOGIC-5 ValueError/IndexError pair."""
from __future__ import annotations

import ast
from copy import deepcopy
from pathlib import Path
import symtable
import textwrap
import time

from .source_guards import MAX_SOURCE_BYTES
from .filesystem_boundary import checked_target


NAMES = {'ValueError', 'IndexError'}
SCOPES = (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
DYNAMIC = {'exec', 'eval', 'globals', 'locals', 'vars', '__import__'}


class _Proof:
    def __init__(self, path, deadline):
        self.deadline = deadline
        self.check_time()
        with checked_target(Path(path)).open('rb') as handle:
            raw = handle.read(MAX_SOURCE_BYTES + 1)
        if len(raw) > MAX_SOURCE_BYTES:
            raise ValueError('source byte budget exceeded')
        self.source = raw.decode('utf-8-sig')
        self.check_time()
        self.tree = ast.parse(self.source)
        self.parents = {}
        self.nodes = []
        for node in ast.walk(self.tree):
            self.check_time()
            self.nodes.append(node)
            self.parents.update((child, node) for child in ast.iter_child_nodes(node))
        self.check_time()
        self.tables = {self.tree: symtable.symtable(self.source, str(path), 'exec')}
        self.check_time()

    def check_time(self):
        if time.perf_counter() > self.deadline:
            raise TimeoutError('builtin identity deadline exceeded')

    def owner(self, node):
        node = self.parents.get(node)
        while node is not None and not isinstance(node, SCOPES):
            node = self.parents.get(node)
        return node

    def table(self, owner):
        if owner not in self.tables:
            parent = self.table(self.owner(owner))
            name = owner.name if hasattr(owner, 'name') else 'lambda'
            kind = 'class' if isinstance(owner, ast.ClassDef) else 'function'
            candidates = [child for child in parent.get_children()
                          if child.get_name() == name and child.get_lineno() == owner.lineno
                          and child.get_type() == kind]
            if len(candidates) != 1:
                raise ValueError('ambiguous lexical symbol table')
            self.tables[owner] = candidates[0]
        return self.tables[owner]

    def builtin(self, name, owner):
        self.check_time()
        if isinstance(owner, ast.ClassDef):
            raise ValueError('class-body exception lookup is outside the proof')
        table = self.table(owner)
        symbol = table.lookup(name) if name in table.get_identifiers() else None
        if owner is self.tree:
            if symbol is not None and (symbol.is_local() or symbol.is_imported()
                                       or symbol.is_assigned() or symbol.is_annotated()):
                raise ValueError(f'{name} has a module binding')
            return
        if symbol is not None and symbol.is_global():
            self.builtin(name, self.tree)
        elif symbol is not None and symbol.is_local():
            raise ValueError(f'{name} has a lexical binding')
        else:
            parent = self.owner(owner)
            while isinstance(parent, ast.ClassDef):
                parent = self.owner(parent)
            self.builtin(name, parent)

    def environment(self):
        roots = {'builtins', '__builtins__'}
        system_roots, import_roots = {'sys'}, {'importlib'}
        for node in self.nodes:
            self.check_time()
            if isinstance(node, ast.Import):
                roots.update(alias.asname or alias.name for alias in node.names
                             if alias.name == 'builtins')
                system_roots.update(alias.asname or alias.name for alias in node.names if alias.name == 'sys')
                import_roots.update(alias.asname or alias.name for alias in node.names if alias.name == 'importlib')
            if (isinstance(node, ast.ImportFrom) and
                    ((node.module == 'sys' and any(a.name == 'modules' for a in node.names)) or
                     (node.module == 'importlib' and any(a.name == 'import_module' for a in node.names)))):
                raise ValueError('dynamic module namespace accessor is imported')
            if isinstance(node, ast.ImportFrom) and any(a.name == '*' for a in node.names):
                raise ValueError('wildcard import makes builtin identity unverified')
            if (isinstance(node, ast.ImportFrom) and node.module == 'builtins'
                    and any(a.name in DYNAMIC | {'__dict__'} for a in node.names)):
                raise ValueError('builtin namespace accessor is imported')
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in DYNAMIC:
                raise ValueError('dynamic namespace makes builtin identity unverified')
        for node in self.nodes:
            self.check_time()
            if (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
                    and ((node.value.id in system_roots and node.attr == 'modules') or
                         (node.value.id in import_roots and node.attr == 'import_module'))):
                raise ValueError('dynamic module namespace is exposed')
            if isinstance(node, ast.Name):
                if node.id in system_roots | import_roots and isinstance(node.ctx, ast.Load):
                    parent = self.parents.get(node)
                    forbidden = {'modules', 'import_module', '__dict__'}
                    if not (isinstance(parent, ast.Attribute) and parent.value is node
                            and isinstance(parent.ctx, ast.Load) and parent.attr not in forbidden):
                        raise ValueError('system module namespace is exposed or modified')
                if node.id == '__builtins__' and isinstance(node.ctx, (ast.Store, ast.Del)):
                    raise ValueError('builtin namespace is replaced')
                if node.id in DYNAMIC and isinstance(node.ctx, ast.Load):
                    raise ValueError('dynamic namespace accessor is exposed')
                if node.id in roots and isinstance(node.ctx, ast.Load):
                    parent = self.parents.get(node)
                    if not (isinstance(parent, ast.Attribute) and parent.value is node
                            and isinstance(parent.ctx, ast.Load) and parent.attr in NAMES):
                        raise ValueError('builtin namespace is exposed or modified')
            if (isinstance(node, ast.Attribute) and node.attr in NAMES
                    and isinstance(node.ctx, (ast.Store, ast.Del))
                    and isinstance(node.value, ast.Name) and node.value.id in roots):
                raise ValueError('builtin exception attribute is modified')
            if isinstance(node, ast.Subscript) and isinstance(node.ctx, (ast.Store, ast.Del)):
                base = node.value
                if isinstance(base, ast.Attribute) and base.attr == '__dict__':
                    base = base.value
                if isinstance(base, ast.Name) and base.id in roots:
                    raise ValueError('builtin namespace dictionary is modified')
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                    and node.func.id in {'setattr', 'delattr'} and node.args
                    and isinstance(node.args[0], ast.Name) and node.args[0].id in roots):
                raise ValueError('builtin provider attributes may be modified')
            if isinstance(node, ast.Global):
                table = self.table(self.owner(node))
                for name in NAMES.intersection(node.names):
                    symbol = table.lookup(name)
                    if symbol.is_assigned() or symbol.is_imported():
                        raise ValueError(f'{name} has a global write')

    def verify(self, match):
        start = match['range']['start']
        nodes = [n for n in self.nodes if isinstance(n, ast.Try)
                 and n.lineno == start['line'] + 1 and n.col_offset == start['column']]
        if len(nodes) != 1:
            raise ValueError('native try range has no unique Python AST node')
        node = nodes[0]
        expressions = [handler.type for handler in node.handlers
                       if isinstance(handler.type, ast.BoolOp) and isinstance(handler.type.op, ast.Or)
                       and len(handler.type.values) == 2
                       and all(isinstance(value, ast.Name) for value in handler.type.values)
                       and {value.id for value in handler.type.values} == NAMES]
        if not expressions:
            return None
        if len(node.handlers) != 1:
            raise ValueError('multiple handlers are outside the added pair proof')
        expression = expressions[0]
        prefix = self.source.splitlines()[start['line']].encode('utf-8')[:start['column']].decode('utf-8')
        parsed = ast.parse(textwrap.dedent(prefix + match['text']))
        if len(parsed.body) != 1 or ast.dump(parsed.body[0]) != ast.dump(node):
            raise ValueError('native candidate and Python AST differ')
        self.environment()
        owner = self.owner(node)
        for name in NAMES:
            self.builtin(name, owner)
        return {'stage': 'python-exception-disjunction',
                'mechanism': 'boolean-exception-class-selection',
                'providers': ['builtins.ValueError', 'builtins.IndexError'],
                'exceptionOrder': [value.id for value in expression.values]}


def filter_candidates(matches, timeout):
    deadline = time.perf_counter() + timeout
    cache, failed, output, errors = {}, set(), [], []
    for match in matches:
        marker = match.get('metaVariables', {}).get('single', {}).get('INDEX_EXCEPTION')
        if match.get('ruleId') != 'logic-5-python' or marker is None:
            output.append(match)
            continue
        path = match['file']
        if time.perf_counter() > deadline:
            message = 'builtin identity deadline exceeded for remaining candidates'
            if message not in errors:
                errors.append(message)
            continue
        if path in failed:
            continue
        try:
            if path not in cache:
                try:
                    cache[path] = _Proof(path, deadline)
                except (OSError, UnicodeError, SyntaxError, ValueError, KeyError,
                        RecursionError, MemoryError, TimeoutError):
                    failed.add(path)
                    raise
            verification = cache[path].verify(match)
            if verification is not None:
                output.append(dict(match, verification=verification))
        except (OSError, UnicodeError, SyntaxError, ValueError, KeyError,
                RecursionError, MemoryError, TimeoutError) as exc:
            message = f'{path}: {exc}'
            if message not in errors:
                errors.append(message)
    return output, errors


def diagnostic_rule(document, metadata):
    result = deepcopy(document)
    first, second = metadata['exceptionOrder']
    result['causalWhy'] = (f'Under ordinary builtin exception classes, {first} or {second} '
                           f'evaluates to {first}. {second} is not handled by this clause; '
                           'the intended fallback can be bypassed.')
    result['prescribedFix'] = {'before': f'except {first} or {second}:',
                              'after': f'except ({first}, {second}):'}
    result['guardrails']['scope'] = ('Manual handler-expression repair only. Preserve the handler '
                                    'body and surrounding control flow; no automatic rewrite. '
                                    'Builtin identity is bounded to visible lexical bindings; '
                                    'external monkey patches and whole-program reachability are not proven.')
    return result
