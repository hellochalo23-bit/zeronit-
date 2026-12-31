"""Bounded Python AST/symtable proof for subprocess.Popen PIPE + wait() deadlocks.

Detects calls to `.wait()` on genuine stdlib `subprocess.Popen` handles where
`stdout` or `stderr` may be `subprocess.PIPE` without draining those streams
before/concurrently or calling `communicate()`.

Supports two generic ownership shapes without app-specific names:
1. Form A (same-function): `Popen(..., stdout/stderr=PIPE | **cfg)` followed
   by `.wait()` (or non-reassigned alias `.wait()`).
2. Form B (same-class): one method constructs `Popen(..., **conf.prop)` or
   explicit `stdout/stderr` (tracing config class properties/helpers in the same
   module for `PIPE`), stores the handle in a `self.<container>` attribute/dict/
   registration call, and another method in the same class retrieves/accepts that
   handle from the container and calls `.wait()` without pre-wait/concurrent drain
   or `communicate()`.

Raw native rule matches are dropped by the scanner; only findings verified here
are emitted.
"""
from __future__ import annotations

import ast
from copy import deepcopy
from pathlib import Path
import symtable
import time
import warnings

from .filesystem_boundary import checked_target
from .ownership_limits import MAX_SOURCE

RULE_ID = 'ca-6-subprocess-pipe-deadlock-python'
SCOPES = (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
DYNAMIC_CALLS = frozenset({'eval', 'exec', 'globals', 'locals', '__import__'})
DRAIN_METHODS = frozenset({'read', 'readline', 'readlines', 'read1', 'readinto', 'close'})
CONCURRENT_READERS = frozenset({'Thread', 'ThreadPoolExecutor', 'select', 'DefaultSelector', 'poll', 'epoll', 'kqueue', 'copyfileobj'})
TIMEOUT_EXC_NAMES = frozenset({'TimeoutExpired', 'Exception', 'BaseException'})
STORE_CONTAINER_METHODS = frozenset({'register', 'append', 'add', 'extend', 'insert', 'setdefault', 'update'})
LOOKUP_CONTAINER_METHODS = frozenset({'get', 'pop'})
MAX_TRACE_DEPTH = 10


def _check_deadline(deadline: float) -> None:
    if time.monotonic() >= deadline:
        raise TimeoutError('subprocess pipe-deadlock verification deadline exceeded')


def _dict_str_value(d: ast.Dict, key: str) -> ast.expr | None:
    val: ast.expr | None = None
    for k, v in zip(d.keys, d.values):
        if isinstance(k, ast.Constant) and isinstance(k.value, str) and k.value == key:
            val = v
    return val


def _extract_attr_chain(node: ast.expr) -> tuple[str, ...] | None:
    parts: list[str] = []
    cur: ast.expr = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        parts.reverse()
        return tuple(parts)
    return None


def _is_self_attr(node: ast.expr) -> str | None:
    if (
        isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id == 'self'
    ):
        return node.attr
    return None


def _stmt_start_pos(node: ast.AST) -> tuple[int, int]:
    return (getattr(node, 'lineno', 0), getattr(node, 'col_offset', 0))


def _stmt_end_pos(node: ast.AST) -> tuple[int, int]:
    return (getattr(node, 'end_lineno', getattr(node, 'lineno', 0)), getattr(node, 'end_col_offset', getattr(node, 'col_offset', 0)))


def _is_before(a: ast.AST, b: ast.AST) -> bool:
    return _stmt_end_pos(a) <= _stmt_start_pos(b)


def _node_contains(outer: ast.AST, inner: ast.AST) -> bool:
    return _stmt_start_pos(outer) <= _stmt_start_pos(inner) and _stmt_end_pos(inner) <= _stmt_end_pos(outer)


def _scope_nodes(scope: ast.AST):
    """Yield AST nodes belonging directly to `scope`, without descending into nested def/class/lambda."""
    children = getattr(scope, 'body', [])
    if not isinstance(children, list):
        children = [children]
    pending = list(children)
    while pending:
        node = pending.pop()
        yield node
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            pending.extend(ast.iter_child_nodes(node))


class _SubprocessProof:
    def __init__(self, path: Path, raw: bytes, deadline: float):
        self.path = path
        self.raw = raw
        self.deadline = deadline
        self.source = raw.decode('utf-8-sig')
        _check_deadline(deadline)
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', SyntaxWarning)
            self.tree = ast.parse(self.source, filename=str(path))
        self.parents: dict[ast.AST, ast.AST] = {}
        self.nodes: list[ast.AST] = []
        for node in ast.walk(self.tree):
            _check_deadline(deadline)
            self.nodes.append(node)
            for child in ast.iter_child_nodes(node):
                self.parents[child] = node
        self.tables: dict[ast.AST, symtable.SymbolTable] = {
            self.tree: symtable.symtable(self.source, str(path), 'exec')
        }
        self.classes: dict[str, ast.ClassDef] = {}
        self.module_funcs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
        for stmt in self.tree.body:
            if isinstance(stmt, ast.ClassDef):
                self.classes[stmt.name] = stmt
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.module_funcs[stmt.name] = stmt

        self._extract_imports()

    def _extract_imports(self) -> None:
        self.subprocess_modules: set[str] = set()
        self.unknown_subprocess_modules: set[str] = set()
        self.popen_names: set[str] = set()
        self.unknown_popen_names: set[str] = set()
        self.pipe_names: set[str] = set()
        self.unknown_pipe_names: set[str] = set()
        self.stdout_names: set[str] = set()
        self.devnull_names: set[str] = set()
        self.timeout_exc_names: set[str] = set()
        self.sys_aliases: set[str] = set()
        self.importlib_aliases: set[str] = set()
        self.has_wildcard_import = False
        self.dynamic_imports: list[str] = []

        for node in self.tree.body:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    local = alias.asname or alias.name.split('.')[0]
                    if alias.name == 'subprocess':
                        self.subprocess_modules.add(local)
                    elif alias.name != 'subprocess' and local == 'subprocess':
                        self.unknown_subprocess_modules.add(local)
                    elif alias.name == 'sys':
                        self.sys_aliases.add(local)
                    elif alias.name == 'importlib':
                        self.importlib_aliases.add(local)
            elif isinstance(node, ast.ImportFrom):
                if any(a.name == '*' for a in node.names):
                    self.has_wildcard_import = True
                if node.level == 0 and node.module == 'subprocess':
                    for alias in node.names:
                        local = alias.asname or alias.name
                        if alias.name == 'Popen':
                            self.popen_names.add(local)
                        elif alias.name == 'PIPE':
                            self.pipe_names.add(local)
                        elif alias.name == 'STDOUT':
                            self.stdout_names.add(local)
                        elif alias.name == 'DEVNULL':
                            self.devnull_names.add(local)
                        elif alias.name == 'TimeoutExpired':
                            self.timeout_exc_names.add(local)
                elif node.level != 0 or node.module != 'subprocess':
                    for alias in node.names:
                        local = alias.asname or alias.name
                        if alias.name == 'Popen' and (node.module or '').endswith('subprocess'):
                            self.unknown_popen_names.add(local)
                        elif alias.name == 'Popen' and node.module not in ('asyncio', 'asyncio.subprocess'):
                            self.unknown_popen_names.add(local)
                        elif alias.name == 'PIPE' and (node.module or '').endswith('subprocess'):
                            self.unknown_pipe_names.add(local)
                        elif node.module == 'sys' and alias.name == 'modules':
                            self.dynamic_imports.append('sys.modules')
                        elif node.module == 'importlib' and alias.name == 'import_module':
                            self.dynamic_imports.append('importlib.import_module')
                        elif node.module == 'builtins' and alias.name in DYNAMIC_CALLS:
                            self.dynamic_imports.append(f'builtins.{alias.name}')

        # Also catch imports inside functions/classes for dynamic/unknown detection
        for node in self.nodes:
            if node in self.tree.body:
                continue
            if isinstance(node, ast.ImportFrom):
                if any(a.name == '*' for a in node.names):
                    self.has_wildcard_import = True
                if node.level == 0 and node.module == 'subprocess':
                    for alias in node.names:
                        local = alias.asname or alias.name
                        if alias.name == 'Popen':
                            self.popen_names.add(local)
                        elif alias.name == 'PIPE':
                            self.pipe_names.add(local)
                elif node.level != 0 or node.module != 'subprocess':
                    for alias in node.names:
                        local = alias.asname or alias.name
                        if alias.name == 'Popen' and node.module not in ('asyncio', 'asyncio.subprocess'):
                            self.unknown_popen_names.add(local)
                        elif alias.name == 'PIPE' and (node.module or '').endswith('subprocess'):
                            self.unknown_pipe_names.add(local)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    local = alias.asname or alias.name.split('.')[0]
                    if alias.name != 'subprocess' and local == 'subprocess':
                        self.unknown_subprocess_modules.add(local)

    def _owner_scope(self, node: ast.AST) -> ast.AST:
        cur = self.parents.get(node)
        while cur is not None and not isinstance(cur, SCOPES):
            cur = self.parents.get(cur)
        return cur if cur is not None else self.tree

    def _table(self, scope: ast.AST) -> symtable.SymbolTable:
        if scope not in self.tables:
            parent_scope = self._owner_scope(scope)
            parent_table = self._table(parent_scope)
            name = getattr(scope, 'name', 'lambda')
            kind = 'class' if isinstance(scope, ast.ClassDef) else 'function'
            matches = [
                c for c in parent_table.get_children()
                if c.get_name() == name and c.get_lineno() == scope.lineno and c.get_type() == kind
            ]
            if len(matches) != 1:
                raise ValueError('ambiguous lexical symbol table')
            self.tables[scope] = matches[0]
        return self.tables[scope]

    def _is_shadowed_in_scope(self, name: str, scope: ast.AST) -> bool:
        """Return True if `name` is rebound locally/parameter-wise inside `scope` (above module level)."""
        cur: ast.AST | None = scope
        while cur is not None and cur is not self.tree:
            if isinstance(cur, ast.ClassDef):
                cur = self._owner_scope(cur)
                continue
            tbl = self._table(cur)
            if name in tbl.get_identifiers():
                sym = tbl.lookup(name)
                if sym.is_parameter() or sym.is_assigned() or sym.is_imported():
                    return True
            cur = self._owner_scope(cur)
        # Check module-level re-assignment after import (e.g. `subprocess.PIPE = -1` handled separately, `PIPE = -1`)
        mod_tbl = self._table(self.tree)
        if name in mod_tbl.get_identifiers():
            sym = mod_tbl.lookup(name)
            if sym.is_assigned() and not sym.is_imported():
                return True
        return False

    def _check_environment_and_mutations(self, used_subprocess_roots: set[str], used_popen: set[str], used_pipe: set[str]) -> None:
        if self.has_wildcard_import:
            raise ValueError('wildcard import makes subprocess identity unverified')
        if self.dynamic_imports:
            raise ValueError(f'dynamic import {self.dynamic_imports[0]} makes subprocess identity unverified')
        for node in self.nodes:
            _check_deadline(self.deadline)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in DYNAMIC_CALLS:
                raise ValueError(f'dynamic {node.func.id}() makes subprocess identity unverified')
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                if node.value.id in self.sys_aliases and node.attr == 'modules':
                    raise ValueError('sys.modules access makes subprocess identity unverified')
                if node.value.id in self.importlib_aliases and node.attr == 'import_module':
                    raise ValueError('importlib.import_module makes subprocess identity unverified')
                if (
                    node.value.id in used_subprocess_roots
                    and node.attr in ('Popen', 'PIPE', 'STDOUT', 'DEVNULL')
                    and isinstance(node.ctx, (ast.Store, ast.Del))
                ):
                    raise ValueError(f'subprocess.{node.attr} is visibly modified')
                if (
                    node.value.id in used_subprocess_roots
                    and node.attr == '__dict__'
                    and isinstance(self.parents.get(node), ast.Subscript)
                ):
                    raise ValueError('subprocess.__dict__ is visibly accessed')
            if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
                if node.id in used_popen or node.id in used_pipe:
                    parent = self.parents.get(node)
                    # Allow the single import itself; flag any Store/Del assignment
                    if not isinstance(parent, (ast.Import, ast.ImportFrom)):
                        raise ValueError(f'subprocess binding {node.id!r} is reassigned')
                if node.id in used_subprocess_roots:
                    parent = self.parents.get(node)
                    if not isinstance(parent, (ast.Import, ast.ImportFrom)):
                        raise ValueError(f'subprocess module binding {node.id!r} is reassigned')
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id in ('setattr', 'delattr')
                and node.args
                and isinstance(node.args[0], ast.Name)
                and node.args[0].id in used_subprocess_roots
            ):
                raise ValueError('subprocess provider attributes may be modified via setattr/delattr')

    def _is_popen_call(self, node: ast.expr) -> tuple[bool, bool, str | None]:
        """Return (is_popen, is_unknown_external, root_symbol)."""
        if not isinstance(node, ast.Call):
            return False, False, None
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr == 'Popen' and isinstance(func.value, ast.Name):
            root = func.value.id
            if root in self.subprocess_modules:
                return True, False, root
            if root in self.unknown_subprocess_modules:
                return False, True, root
        elif isinstance(func, ast.Name):
            if func.id in self.popen_names:
                return True, False, func.id
            if func.id in self.unknown_popen_names:
                return False, True, func.id
        return False, False, None

    def _is_pipe_expr(self, expr: ast.expr) -> tuple[bool, bool, str | None]:
        """Return (is_stdlib_pipe, is_unknown_external_pipe, symbol)."""
        if isinstance(expr, ast.Attribute) and expr.attr == 'PIPE' and isinstance(expr.value, ast.Name):
            if expr.value.id in self.subprocess_modules:
                return True, False, expr.value.id
            if expr.value.id in self.unknown_subprocess_modules:
                return False, True, expr.value.id
        if isinstance(expr, ast.Name):
            if expr.id in self.pipe_names:
                return True, False, expr.id
            if expr.id in self.unknown_pipe_names:
                return False, True, expr.id
        return False, False, None

    def _is_stdout_redirect_expr(self, expr: ast.expr) -> bool:
        if isinstance(expr, ast.Attribute) and expr.attr == 'STDOUT' and isinstance(expr.value, ast.Name):
            return expr.value.id in self.subprocess_modules
        if isinstance(expr, ast.Name):
            return expr.id in self.stdout_names
        return False

    def _is_non_pipe_literal(self, expr: ast.expr) -> bool:
        if isinstance(expr, ast.Constant) and expr.value is None:
            return True
        if isinstance(expr, ast.Attribute) and expr.attr == 'DEVNULL' and isinstance(expr.value, ast.Name):
            return expr.value.id in self.subprocess_modules
        if isinstance(expr, ast.Name) and expr.id in self.devnull_names:
            return True
        if isinstance(expr, ast.Call):
            if isinstance(expr.func, ast.Name) and expr.func.id in ('open', 'TemporaryFile', 'NamedTemporaryFile'):
                return True
        return False

    def _trace_expr_may_pipe(
        self,
        expr: ast.expr | None,
        owner_class: ast.ClassDef | None,
        owner_func: ast.FunctionDef | ast.AsyncFunctionDef | None,
        visited: frozenset[tuple[str, ...]],
        depth: int,
        pipe_syms: set[str],
        unknown_pipes: set[str],
    ) -> bool:
        if expr is None or depth > MAX_TRACE_DEPTH:
            return False
        _check_deadline(self.deadline)
        is_p, is_up, sym = self._is_pipe_expr(expr)
        if is_up:
            if sym:
                unknown_pipes.add(sym)
            return False
        if is_p:
            if sym:
                pipe_syms.add(sym)
            return True
        if self._is_non_pipe_literal(expr) or self._is_stdout_redirect_expr(expr):
            return False
        if isinstance(expr, ast.IfExp):
            return (
                self._trace_expr_may_pipe(expr.body, owner_class, owner_func, visited, depth + 1, pipe_syms, unknown_pipes)
                or self._trace_expr_may_pipe(expr.orelse, owner_class, owner_func, visited, depth + 1, pipe_syms, unknown_pipes)
            )
        if isinstance(expr, ast.BoolOp):
            return any(
                self._trace_expr_may_pipe(v, owner_class, owner_func, visited, depth + 1, pipe_syms, unknown_pipes)
                for v in expr.values
            )
        if isinstance(expr, ast.Call):
            # Method call `self.<method>(...)` inside `owner_class`
            if owner_class is not None:
                m_name = _is_self_attr(expr.func)
                if m_name is not None:
                    key = ('method', owner_class.name, m_name)
                    if key in visited:
                        return False
                    for item in owner_class.body:
                        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name == m_name:
                            return self._func_may_return_pipe(item, owner_class, visited | {key}, depth + 1, pipe_syms, unknown_pipes)
            # Same-module function call
            if isinstance(expr.func, ast.Name) and expr.func.id in self.module_funcs:
                key = ('func', expr.func.id)
                if key in visited:
                    return False
                return self._func_may_return_pipe(self.module_funcs[expr.func.id], None, visited | {key}, depth + 1, pipe_syms, unknown_pipes)
            return False
        # Attribute access `self.<attr>` on `owner_class` or `<local_cfg>.<attr>` on a same-module class instance
        if isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name):
            if expr.value.id == 'self' and owner_class is not None:
                key = ('attr', owner_class.name, expr.attr)
                if key in visited:
                    return False
                return self._class_attr_may_pipe(owner_class, expr.attr, visited | {key}, depth + 1, pipe_syms, unknown_pipes)
            if owner_func is not None:
                target_cls = self._find_local_class_instance(expr.value.id, owner_func)
                if target_cls is not None:
                    key = ('attr', target_cls.name, expr.attr)
                    if key in visited:
                        return False
                    return self._class_attr_may_pipe(target_cls, expr.attr, visited | {key}, depth + 1, pipe_syms, unknown_pipes)
        # Local variable inside `owner_func`
        if isinstance(expr, ast.Name) and owner_func is not None:
            key = ('var', getattr(owner_func, 'name', ''), expr.id)
            if key in visited:
                return False
            for node in _scope_nodes(owner_func):
                if isinstance(node, ast.Assign):
                    for t in node.targets:
                        if isinstance(t, ast.Name) and t.id == expr.id:
                            if self._trace_expr_may_pipe(node.value, owner_class, owner_func, visited | {key}, depth + 1, pipe_syms, unknown_pipes):
                                return True
                elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == expr.id and node.value is not None:
                    if self._trace_expr_may_pipe(node.value, owner_class, owner_func, visited | {key}, depth + 1, pipe_syms, unknown_pipes):
                        return True
        return False

    def _func_may_return_pipe(
        self,
        func: ast.FunctionDef | ast.AsyncFunctionDef,
        owner_class: ast.ClassDef | None,
        visited: frozenset[tuple[str, ...]],
        depth: int,
        pipe_syms: set[str],
        unknown_pipes: set[str],
    ) -> bool:
        if depth > MAX_TRACE_DEPTH:
            return False
        for node in _scope_nodes(func):
            if isinstance(node, ast.Return) and node.value is not None:
                if self._trace_expr_may_pipe(node.value, owner_class, func, visited, depth + 1, pipe_syms, unknown_pipes):
                    return True
        return False

    def _class_attr_may_pipe(
        self,
        cls: ast.ClassDef,
        attr: str,
        visited: frozenset[tuple[str, ...]],
        depth: int,
        pipe_syms: set[str],
        unknown_pipes: set[str],
    ) -> bool:
        if depth > MAX_TRACE_DEPTH:
            return False
        for item in cls.body:
            if not isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for node in _scope_nodes(item):
                if isinstance(node, ast.Assign):
                    for t in node.targets:
                        if _is_self_attr(t) == attr:
                            if self._trace_expr_may_pipe(node.value, cls, item, visited, depth + 1, pipe_syms, unknown_pipes):
                                return True
                elif isinstance(node, ast.AnnAssign) and _is_self_attr(node.target) == attr and node.value is not None:
                    if self._trace_expr_may_pipe(node.value, cls, item, visited, depth + 1, pipe_syms, unknown_pipes):
                        return True
        return False

    def _resolve_dict_pipe_flags(
        self,
        dict_expr: ast.expr,
        owner_class: ast.ClassDef | None,
        owner_func: ast.FunctionDef | ast.AsyncFunctionDef | None,
        depth: int,
        pipe_syms: set[str],
        unknown_pipes: set[str],
    ) -> tuple[bool, bool]:
        """Return (stdout_may_pipe, stderr_may_pipe) for a dict literal / local dict var / property returning a dict."""
        if depth > MAX_TRACE_DEPTH:
            return False, False
        _check_deadline(self.deadline)
        out_p = False
        err_p = False

        if isinstance(dict_expr, ast.Dict):
            out_val = _dict_str_value(dict_expr, 'stdout')
            err_val = _dict_str_value(dict_expr, 'stderr')
            if out_val is not None:
                out_p = self._trace_expr_may_pipe(out_val, owner_class, owner_func, frozenset(), depth + 1, pipe_syms, unknown_pipes)
            if err_val is not None:
                err_p = self._trace_expr_may_pipe(err_val, owner_class, owner_func, frozenset(), depth + 1, pipe_syms, unknown_pipes)
            return out_p, err_p

        if isinstance(dict_expr, ast.Call):
            # `dict(stdout=..., stderr=...)`
            if isinstance(dict_expr.func, ast.Name) and dict_expr.func.id == 'dict':
                for kw in dict_expr.keywords:
                    if kw.arg == 'stdout':
                        out_p = self._trace_expr_may_pipe(kw.value, owner_class, owner_func, frozenset(), depth + 1, pipe_syms, unknown_pipes)
                    elif kw.arg == 'stderr':
                        err_p = self._trace_expr_may_pipe(kw.value, owner_class, owner_func, frozenset(), depth + 1, pipe_syms, unknown_pipes)
                return out_p, err_p
            # Method call on `self` returning dict
            if owner_class is not None:
                m_name = _is_self_attr(dict_expr.func)
                if m_name is not None:
                    return self._method_dict_pipe_flags(owner_class, m_name, depth + 1, pipe_syms, unknown_pipes)
            # Method call on local config instance `conf.build_config()`
            if isinstance(dict_expr.func, ast.Attribute) and isinstance(dict_expr.func.value, ast.Name) and owner_func is not None:
                target_cls = self._find_local_class_instance(dict_expr.func.value.id, owner_func)
                if target_cls is not None:
                    return self._method_dict_pipe_flags(target_cls, dict_expr.func.attr, depth + 1, pipe_syms, unknown_pipes)
            return False, False

        if isinstance(dict_expr, ast.Attribute) and isinstance(dict_expr.value, ast.Name):
            if dict_expr.value.id == 'self' and owner_class is not None:
                return self._method_dict_pipe_flags(owner_class, dict_expr.attr, depth + 1, pipe_syms, unknown_pipes)
            if owner_func is not None:
                target_cls = self._find_local_class_instance(dict_expr.value.id, owner_func)
                if target_cls is not None:
                    return self._method_dict_pipe_flags(target_cls, dict_expr.attr, depth + 1, pipe_syms, unknown_pipes)
            return False, False

        if isinstance(dict_expr, ast.Name) and owner_func is not None:
            name = dict_expr.id
            for node in _scope_nodes(owner_func):
                if isinstance(node, ast.Assign):
                    for t in node.targets:
                        if isinstance(t, ast.Name) and t.id == name:
                            o, e = self._resolve_dict_pipe_flags(node.value, owner_class, owner_func, depth + 1, pipe_syms, unknown_pipes)
                            out_p = out_p or o
                            err_p = err_p or e
                        elif (
                            isinstance(t, ast.Subscript)
                            and isinstance(t.value, ast.Name)
                            and t.value.id == name
                            and isinstance(t.slice, ast.Constant)
                            and isinstance(t.slice.value, str)
                        ):
                            if t.slice.value == 'stdout':
                                out_p = out_p or self._trace_expr_may_pipe(node.value, owner_class, owner_func, frozenset(), depth + 1, pipe_syms, unknown_pipes)
                            elif t.slice.value == 'stderr':
                                err_p = err_p or self._trace_expr_may_pipe(node.value, owner_class, owner_func, frozenset(), depth + 1, pipe_syms, unknown_pipes)
            return out_p, err_p

        return False, False

    def _method_dict_pipe_flags(
        self,
        cls: ast.ClassDef,
        method_name: str,
        depth: int,
        pipe_syms: set[str],
        unknown_pipes: set[str],
    ) -> tuple[bool, bool]:
        out_p = False
        err_p = False
        for item in cls.body:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name == method_name:
                for node in _scope_nodes(item):
                    if isinstance(node, ast.Return) and node.value is not None:
                        o, e = self._resolve_dict_pipe_flags(node.value, cls, item, depth + 1, pipe_syms, unknown_pipes)
                        out_p = out_p or o
                        err_p = err_p or e
        return out_p, err_p

    def _find_local_class_instance(self, var_name: str, owner_func: ast.FunctionDef | ast.AsyncFunctionDef) -> ast.ClassDef | None:
        for node in _scope_nodes(owner_func):
            if isinstance(node, ast.Assign):
                if any(isinstance(t, ast.Name) and t.id == var_name for t in node.targets):
                    if isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Name):
                        cls = self.classes.get(node.value.func.id)
                        if cls is not None:
                            return cls
        return None

    def _popen_pipe_flags(
        self,
        call: ast.Call,
        owner_class: ast.ClassDef | None,
        owner_func: ast.FunctionDef | ast.AsyncFunctionDef | None,
    ) -> tuple[bool, bool, set[str], set[str]]:
        """Return (stdout_may_pipe, stderr_may_pipe, pipe_syms, unknown_pipes)."""
        out_p = False
        err_p = False
        pipe_syms: set[str] = set()
        unknown_pipes: set[str] = set()
        for kw in call.keywords:
            if kw.arg == 'stdout':
                out_p = out_p or self._trace_expr_may_pipe(kw.value, owner_class, owner_func, frozenset(), 0, pipe_syms, unknown_pipes)
            elif kw.arg == 'stderr':
                err_p = err_p or self._trace_expr_may_pipe(kw.value, owner_class, owner_func, frozenset(), 0, pipe_syms, unknown_pipes)
            elif kw.arg is None:
                o, e = self._resolve_dict_pipe_flags(kw.value, owner_class, owner_func, 0, pipe_syms, unknown_pipes)
                out_p = out_p or o
                err_p = err_p or e
        return out_p, err_p, pipe_syms, unknown_pipes

    def _wait_is_protected(
        self,
        wait_call: ast.Call,
        wait_stmt: ast.AST,
        owner_scope: ast.AST,
        proc_names: set[str],
        need_stdout: bool,
        need_stderr: bool,
    ) -> bool:
        """Check communicate(), try/except TimeoutExpired+communicate(), pre-wait drain/close, or concurrent reader."""
        has_timeout_kw = any(kw.arg == 'timeout' for kw in wait_call.keywords) or len(wait_call.args) >= 1

        # 1. Enclosing `try ... except TimeoutExpired/Exception: proc.communicate()` (only when timeout given)
        if has_timeout_kw:
            cur = self.parents.get(wait_call)
            while cur is not None and cur is not owner_scope:
                if isinstance(cur, ast.Try):
                    for handler in cur.handlers:
                        if handler.type is None:
                            exc_match = True
                        elif isinstance(handler.type, ast.Name):
                            exc_match = handler.type.id in TIMEOUT_EXC_NAMES or handler.type.id in self.timeout_exc_names
                        elif isinstance(handler.type, ast.Attribute) and handler.type.attr in TIMEOUT_EXC_NAMES:
                            exc_match = True
                        elif isinstance(handler.type, ast.Tuple):
                            exc_match = any(
                                (isinstance(e, ast.Name) and (e.id in TIMEOUT_EXC_NAMES or e.id in self.timeout_exc_names))
                                or (isinstance(e, ast.Attribute) and e.attr in TIMEOUT_EXC_NAMES)
                                for e in handler.type.elts
                            )
                        else:
                            exc_match = False
                        if exc_match:
                            for sub in ast.walk(ast.Module(body=handler.body, type_ignores=[])):
                                if (
                                    isinstance(sub, ast.Call)
                                    and isinstance(sub.func, ast.Attribute)
                                    and sub.func.attr == 'communicate'
                                    and isinstance(sub.func.value, ast.Name)
                                    and sub.func.value.id in proc_names
                                ):
                                    return True
                cur = self.parents.get(cur)

        # Gather local aliases of `<proc>.stdout` and `<proc>.stderr`, plus executor/selector instances
        out_aliases: set[str] = set()
        err_aliases: set[str] = set()
        executor_vars: set[str] = set()
        selector_vars: set[str] = set()
        for node in _scope_nodes(owner_scope):
            if isinstance(node, ast.Assign):
                if isinstance(node.value, ast.Attribute) and isinstance(node.value.value, ast.Name):
                    if node.value.value.id in proc_names:
                        for t in node.targets:
                            if isinstance(t, ast.Name):
                                if node.value.attr == 'stdout':
                                    out_aliases.add(t.id)
                                elif node.value.attr == 'stderr':
                                    err_aliases.add(t.id)
                elif isinstance(node.value, ast.Call):
                    ctor = (
                        node.value.func.id if isinstance(node.value.func, ast.Name)
                        else node.value.func.attr if isinstance(node.value.func, ast.Attribute)
                        else None
                    )
                    if ctor == 'ThreadPoolExecutor':
                        for t in node.targets:
                            if isinstance(t, ast.Name):
                                executor_vars.add(t.id)
                    elif ctor in ('DefaultSelector', 'SelectSelector', 'PollSelector', 'EpollSelector', 'KqueueSelector'):
                        for t in node.targets:
                            if isinstance(t, ast.Name):
                                selector_vars.add(t.id)
            elif isinstance(node, ast.With):
                for item in node.items:
                    if isinstance(item.context_expr, ast.Call) and isinstance(item.optional_vars, ast.Name):
                        ctor = (
                            item.context_expr.func.id if isinstance(item.context_expr.func, ast.Name)
                            else item.context_expr.func.attr if isinstance(item.context_expr.func, ast.Attribute)
                            else None
                        )
                        if ctor == 'ThreadPoolExecutor':
                            executor_vars.add(item.optional_vars.id)
                        elif ctor in ('DefaultSelector', 'SelectSelector', 'PollSelector', 'EpollSelector', 'KqueueSelector'):
                            selector_vars.add(item.optional_vars.id)

        def _refs_stream(expr: ast.expr, stream: str) -> bool:
            if isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name):
                if expr.value.id in proc_names and expr.attr == stream:
                    return True
            if isinstance(expr, ast.Name):
                if stream == 'stdout' and expr.id in out_aliases:
                    return True
                if stream == 'stderr' and expr.id in err_aliases:
                    return True
            return False

        def _refs_proc_or_stream(expr: ast.expr) -> bool:
            if isinstance(expr, ast.Name) and expr.id in proc_names:
                return True
            return _refs_stream(expr, 'stdout') or _refs_stream(expr, 'stderr')

        out_drained = not need_stdout
        err_drained = not need_stderr
        concurrent_drain = False
        has_communicate = False

        for node in _scope_nodes(owner_scope):
            # Ignore statements strictly AFTER wait_call (post-wait draining does not prevent deadlock!)
            if _stmt_start_pos(node) >= _stmt_end_pos(wait_call):
                continue

            if isinstance(node, ast.Call):
                # `proc.communicate(...)` before wait
                if (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr == 'communicate'
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id in proc_names
                ):
                    has_communicate = True
                # Direct drain/close: `proc.stdout.read()` / `out.close()`
                if isinstance(node.func, ast.Attribute) and node.func.attr in DRAIN_METHODS:
                    if _refs_stream(node.func.value, 'stdout'):
                        out_drained = True
                    if _refs_stream(node.func.value, 'stderr'):
                        err_drained = True
                # Concurrent readers: `Thread(target=..., args=(proc.stdout,))`, `select(...)`, `copyfileobj(...)`
                callee_name = (
                    node.func.id if isinstance(node.func, ast.Name)
                    else node.func.attr if isinstance(node.func, ast.Attribute)
                    else None
                )
                if callee_name in CONCURRENT_READERS:
                    all_sub = [*node.args, *(kw.value for kw in node.keywords)]
                    for arg in all_sub:
                        for sub in ast.walk(arg):
                            if isinstance(sub, ast.expr) and _refs_proc_or_stream(sub):
                                if callee_name == 'copyfileobj':
                                    if _refs_stream(sub, 'stdout'):
                                        out_drained = True
                                    if _refs_stream(sub, 'stderr'):
                                        err_drained = True
                                else:
                                    concurrent_drain = True
                # `pool.submit(proc.stdout.read)` / `sel.register(proc.stdout, ...)`
                if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                    recv_name = node.func.value.id
                    if (
                        (recv_name in executor_vars and node.func.attr == 'submit')
                        or (recv_name in selector_vars and node.func.attr == 'register')
                    ):
                        all_sub = [*node.args, *(kw.value for kw in node.keywords)]
                        for arg in all_sub:
                            for sub in ast.walk(arg):
                                if isinstance(sub, ast.expr) and _refs_proc_or_stream(sub):
                                    concurrent_drain = True
            elif isinstance(node, (ast.For, ast.AsyncFor)):
                if _refs_stream(node.iter, 'stdout'):
                    out_drained = True
                if _refs_stream(node.iter, 'stderr'):
                    err_drained = True

        if has_communicate or concurrent_drain:
            return True
        if out_drained and err_drained:
            return True

        # Check enclosing `if`/`with` selector patterns or `Thread` started referencing a local helper closure
        for node in _scope_nodes(owner_scope):
            if _stmt_start_pos(node) >= _stmt_end_pos(wait_call):
                continue
            if isinstance(node, ast.Call):
                callee_name = (
                    node.func.id if isinstance(node.func, ast.Name)
                    else node.func.attr if isinstance(node.func, ast.Attribute)
                    else None
                )
                if callee_name in ('Thread', 'ThreadPoolExecutor'):
                    # Check if a nested function target closes over `proc_names`
                    for kw in node.keywords:
                        if kw.arg == 'target' and isinstance(kw.value, ast.Name):
                            if self._nested_fn_reads_proc(owner_scope, kw.value.id, proc_names):
                                return True
                    if node.args and isinstance(node.args[0], ast.Name):
                        if self._nested_fn_reads_proc(owner_scope, node.args[0].id, proc_names):
                            return True
        return False

    def _nested_fn_reads_proc(self, owner_scope: ast.AST, fn_name: str, proc_names: set[str]) -> bool:
        for node in _scope_nodes(owner_scope):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == fn_name:
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Attribute) and sub.attr in ('stdout', 'stderr'):
                        if isinstance(sub.value, ast.Name) and sub.value.id in proc_names:
                            return True
        return False

    def _direct_stmt_owner(self, node: ast.AST) -> ast.AST:
        cur = node
        while cur in self.parents:
            p = self.parents[cur]
            if isinstance(p, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Module, ast.ClassDef)):
                return cur
            cur = p
        return cur

    def _collect_bindings_for_popen(
        self,
        scope: ast.AST,
        owner_class: ast.ClassDef | None,
        owner_func: ast.FunctionDef | ast.AsyncFunctionDef | None,
    ) -> list[dict]:
        """Collect all Popen(...) assignments in `scope` with pipe status and alias tracking."""
        entries: list[dict] = []
        for node in _scope_nodes(scope):
            if not isinstance(node, ast.Call):
                continue
            is_popen, is_unknown, root_sym = self._is_popen_call(node)
            if is_unknown:
                # Only treat as incomplete if paired with PIPE and wait in this scope/class
                entries.append({
                    'call': node, 'var': None, 'unknown': True, 'root_sym': root_sym,
                    'out_pipe': False, 'err_pipe': False, 'pipe_syms': set(), 'unknown_pipes': set(),
                    'pos': _stmt_start_pos(node), 'end': _stmt_end_pos(node),
                })
                continue
            if not is_popen:
                continue
            out_p, err_p, pipe_syms, unknown_pipes = self._popen_pipe_flags(node, owner_class, owner_func)
            var_name: str | None = None
            attr_name: str | None = None
            parent = self.parents.get(node)
            if isinstance(parent, ast.Assign) and len(parent.targets) == 1:
                t = parent.targets[0]
                if isinstance(t, ast.Name):
                    var_name = t.id
                else:
                    attr_name = _is_self_attr(t)
            elif isinstance(parent, ast.AnnAssign) and parent.value is node:
                if isinstance(parent.target, ast.Name):
                    var_name = parent.target.id
                else:
                    attr_name = _is_self_attr(parent.target)
            entries.append({
                'call': node, 'var': var_name, 'attr': attr_name, 'unknown': False, 'root_sym': root_sym,
                'out_pipe': out_p, 'err_pipe': err_p, 'pipe_syms': pipe_syms, 'unknown_pipes': unknown_pipes,
                'pos': _stmt_start_pos(node), 'end': _stmt_end_pos(node),
            })
        return entries

    def _alias_and_reassignment_map(
        self,
        scope: ast.AST,
        base_var: str,
        after_pos: tuple[int, int],
        before_pos: tuple[int, int],
    ) -> tuple[set[str], bool]:
        """Return (alias_names_including_base, base_reassigned_before_wait)."""
        names = {base_var}
        base_reassigned = False
        stmts = [n for n in _scope_nodes(scope) if isinstance(n, (ast.Assign, ast.AnnAssign))]
        stmts.sort(key=_stmt_start_pos)
        for st in stmts:
            pos = _stmt_start_pos(st)
            if not (after_pos < pos < before_pos):
                continue
            if isinstance(st, ast.Assign):
                targets = [t.id for t in st.targets if isinstance(t, ast.Name)]
                if isinstance(st.value, ast.Name) and st.value.id in names:
                    names.update(targets)
                else:
                    for t in targets:
                        if t == base_var:
                            base_reassigned = True
                        elif t in names:
                            names.discard(t)
            elif isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name) and st.value is not None:
                if isinstance(st.value, ast.Name) and st.value.id in names:
                    names.add(st.target.id)
                elif st.target.id == base_var:
                    base_reassigned = True
                elif st.target.id in names:
                    names.discard(st.target.id)
        return names, base_reassigned

    def _validate_candidate_env(self, scope: ast.AST, root_sym: str | None, pipe_syms: set[str], unknown_pipes: set[str]) -> None:
        if unknown_pipes:
            raise ValueError('subprocess PIPE provider import is unverified')
        used_sub: set[str] = set()
        used_popen: set[str] = set()
        used_pipe: set[str] = set()
        if root_sym:
            if self._is_shadowed_in_scope(root_sym, scope):
                raise ValueError(f'subprocess binding {root_sym!r} is shadowed in scope')
            if root_sym in self.subprocess_modules:
                used_sub.add(root_sym)
            elif root_sym in self.popen_names:
                used_popen.add(root_sym)
        for ps in pipe_syms:
            if self._is_shadowed_in_scope(ps, scope):
                raise ValueError(f'subprocess PIPE binding {ps!r} is shadowed in scope')
            if ps in self.subprocess_modules:
                used_sub.add(ps)
            elif ps in self.pipe_names:
                used_pipe.add(ps)
        self._check_environment_and_mutations(used_sub, used_popen, used_pipe)

    def _analyze_same_scope(
        self,
        scope: ast.AST,
        owner_class: ast.ClassDef | None,
        owner_func: ast.FunctionDef | ast.AsyncFunctionDef | None,
        findings: list[dict],
        seen_waits: set[tuple[int, int]],
    ) -> None:
        entries = self._collect_bindings_for_popen(scope, owner_class, owner_func)
        if not entries:
            return
        wait_calls = [
            n for n in _scope_nodes(scope)
            if isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute)
            and n.func.attr == 'wait'
            and not n.func.value.__class__ is ast.Constant
        ]
        if not wait_calls:
            return

        # Track unknown external Popen calls paired with wait() -> incomplete
        for entry in entries:
            if entry['unknown']:
                raise ValueError(f"subprocess provider {entry['root_sym']!r} is unverified")

        for wait_call in wait_calls:
            wpos = _stmt_start_pos(wait_call)
            if wpos in seen_waits:
                continue
            recv = wait_call.func.value  # type: ignore[attr-defined]
            if isinstance(recv, ast.Name):
                for entry in entries:
                    if not (entry['out_pipe'] or entry['err_pipe']):
                        continue
                    if entry['var'] is None or entry['end'] > wpos:
                        continue
                    aliases, reassigned = self._alias_and_reassignment_map(scope, entry['var'], entry['pos'], wpos)
                    if reassigned or recv.id not in aliases:
                        continue
                    self._validate_candidate_env(scope, entry['root_sym'], entry['pipe_syms'], entry['unknown_pipes'])
                    if self._wait_is_protected(wait_call, self._direct_stmt_owner(wait_call), scope, aliases, entry['out_pipe'], entry['err_pipe']):
                        continue
                    seen_waits.add(wpos)
                    findings.append(self._make_finding(wait_call, 'same-function-popen-wait', entry['out_pipe'], entry['err_pipe']))
                    break
            elif _is_self_attr(recv) is not None:
                attr = _is_self_attr(recv)
                for entry in entries:
                    if not (entry['out_pipe'] or entry['err_pipe']):
                        continue
                    if entry.get('attr') != attr or entry['end'] > wpos:
                        continue
                    self._validate_candidate_env(scope, entry['root_sym'], entry['pipe_syms'], entry['unknown_pipes'])
                    # Check protect on self.<attr> (not alias-mapped)
                    if self._wait_is_protected(wait_call, self._direct_stmt_owner(wait_call), scope, {f'self.{attr}'}, entry['out_pipe'], entry['err_pipe']):
                        continue
                    seen_waits.add(wpos)
                    findings.append(self._make_finding(wait_call, 'same-function-popen-wait', entry['out_pipe'], entry['err_pipe']))
                    break

    def _analyze_class(self, cls: ast.ClassDef, findings: list[dict], seen_waits: set[tuple[int, int]]) -> None:
        # Step 1: discover all Popen(..., PIPE) handles stored into `self.<container>` across methods
        stored: list[dict] = []
        for item in cls.body:
            if not isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            entries = self._collect_bindings_for_popen(item, cls, item)
            for entry in entries:
                if entry['unknown']:
                    # Only raise if class actually waits on something later
                    stored.append({'unknown': True, 'root_sym': entry['root_sym'], 'method': item})
                    continue
                if not (entry['out_pipe'] or entry['err_pipe']):
                    continue
                var_name = entry['var']
                direct_attr = entry.get('attr')
                key_containers: set[str] = set()
                val_containers: set[str] = set()
                direct_attrs: set[str] = set()
                if direct_attr is not None:
                    direct_attrs.add(direct_attr)
                if var_name is not None:
                    for node in _scope_nodes(item):
                        if _stmt_start_pos(node) <= entry['pos']:
                            continue
                        if isinstance(node, ast.Assign):
                            for t in node.targets:
                                # `self._results[proc] = ...`
                                if isinstance(t, ast.Subscript):
                                    c_attr = _is_self_attr(t.value)
                                    if c_attr is not None:
                                        if isinstance(t.slice, ast.Name) and t.slice.id == var_name:
                                            key_containers.add(c_attr)
                                        if isinstance(node.value, ast.Name) and node.value.id == var_name:
                                            val_containers.add(c_attr)
                                # `self._proc = proc`
                                c_attr = _is_self_attr(t)
                                if c_attr is not None and isinstance(node.value, ast.Name) and node.value.id == var_name:
                                    direct_attrs.add(c_attr)
                        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                            # `self._processes.register(proc, ...)` / `self._procs.append(proc)`
                            c_attr = _is_self_attr(node.func.value)
                            if c_attr is not None and node.func.attr in STORE_CONTAINER_METHODS:
                                if any(isinstance(a, ast.Name) and a.id == var_name for a in node.args):
                                    val_containers.add(c_attr)
                if key_containers or val_containers or direct_attrs:
                    stored.append({
                        'unknown': False,
                        'method': item,
                        'root_sym': entry['root_sym'],
                        'out_pipe': entry['out_pipe'],
                        'err_pipe': entry['err_pipe'],
                        'pipe_syms': entry['pipe_syms'],
                        'unknown_pipes': entry['unknown_pipes'],
                        'key_containers': key_containers,
                        'val_containers': val_containers,
                        'direct_attrs': direct_attrs,
                    })

        if not stored:
            return

        # Step 2: check every method in `cls` for `.wait()` on a handle linked to a stored container
        all_key_c: set[str] = set()
        all_val_c: set[str] = set()
        all_direct: set[str] = set()
        for s in stored:
            if not s['unknown']:
                all_key_c.update(s['key_containers'])
                all_val_c.update(s['val_containers'])
                all_direct.update(s['direct_attrs'])

        for method in cls.body:
            if not isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            wait_calls = [
                n for n in _scope_nodes(method)
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == 'wait'
            ]
            if not wait_calls:
                continue

            for s in stored:
                if s['unknown']:
                    raise ValueError(f"subprocess provider {s['root_sym']!r} is unverified")

            # Find variable names proven to come from stored containers in this method
            linked_vars: set[str] = set()
            for node in _scope_nodes(method):
                # `self._results[proc]` / `self._results.get(proc)` / `self._results.pop(proc)`
                if isinstance(node, ast.Subscript):
                    c_attr = _is_self_attr(node.value)
                    if c_attr in all_key_c and isinstance(node.slice, ast.Name):
                        linked_vars.add(node.slice.id)
                elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                    c_attr = _is_self_attr(node.func.value)
                    if c_attr in all_key_c and node.func.attr in LOOKUP_CONTAINER_METHODS and node.args and isinstance(node.args[0], ast.Name):
                        linked_vars.add(node.args[0].id)
                # `proc = self._procs[key]` / `proc = self._proc` / `proc = self._procs.pop()`
                if isinstance(node, ast.Assign):
                    rhs = node.value
                    is_from_val = False
                    if isinstance(rhs, ast.Subscript) and _is_self_attr(rhs.value) in all_val_c:
                        is_from_val = True
                    elif isinstance(rhs, ast.Call) and isinstance(rhs.func, ast.Attribute):
                        if _is_self_attr(rhs.func.value) in all_val_c and rhs.func.attr in LOOKUP_CONTAINER_METHODS:
                            is_from_val = True
                    elif _is_self_attr(rhs) in all_direct:
                        is_from_val = True
                    if is_from_val:
                        for t in node.targets:
                            if isinstance(t, ast.Name):
                                linked_vars.add(t.id)
                elif isinstance(node, ast.For) and _is_self_attr(node.iter) in all_val_c and isinstance(node.target, ast.Name):
                    linked_vars.add(node.target.id)

            for wait_call in wait_calls:
                wpos = _stmt_start_pos(wait_call)
                if wpos in seen_waits:
                    continue
                recv = wait_call.func.value  # type: ignore[attr-defined]
                matched_recv = False
                proc_names: set[str] = set()
                if isinstance(recv, ast.Name) and recv.id in linked_vars:
                    # Ensure recv was not reassigned to an unrelated expression before wait_call
                    if not self._var_reassigned_unrelated(method, recv.id, wpos, all_val_c, all_direct):
                        matched_recv = True
                        proc_names = {recv.id}
                elif _is_self_attr(recv) in all_direct:
                    matched_recv = True
                    proc_names = {f'self.{_is_self_attr(recv)}'}
                if not matched_recv:
                    continue

                # Determine aggregate pipe risk & validate env for every matching stored source
                need_out = any(s['out_pipe'] for s in stored if not s['unknown'])
                need_err = any(s['err_pipe'] for s in stored if not s['unknown'])
                for s in stored:
                    if not s['unknown']:
                        self._validate_candidate_env(s['method'], s['root_sym'], s['pipe_syms'], s['unknown_pipes'])
                if self._wait_is_protected(wait_call, self._direct_stmt_owner(wait_call), method, proc_names, need_out, need_err):
                    continue
                seen_waits.add(wpos)
                findings.append(self._make_finding(wait_call, 'same-class-popen-wait', need_out, need_err))

    def _var_reassigned_unrelated(
        self,
        method: ast.FunctionDef | ast.AsyncFunctionDef,
        name: str,
        before_pos: tuple[int, int],
        val_containers: set[str],
        direct_attrs: set[str],
    ) -> bool:
        for node in _scope_nodes(method):
            if _stmt_start_pos(node) >= before_pos:
                continue
            if isinstance(node, ast.Assign):
                if any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
                    rhs = node.value
                    if isinstance(rhs, ast.Subscript) and _is_self_attr(rhs.value) in val_containers:
                        continue
                    if isinstance(rhs, ast.Call) and isinstance(rhs.func, ast.Attribute) and _is_self_attr(rhs.func.value) in val_containers and rhs.func.attr in LOOKUP_CONTAINER_METHODS:
                        continue
                    if _is_self_attr(rhs) in direct_attrs:
                        continue
                    return True
        return False

    def _make_finding(self, wait_call: ast.Call, form: str, out_pipe: bool, err_pipe: bool) -> dict:
        streams = []
        if out_pipe:
            streams.append('stdout')
        if err_pipe:
            streams.append('stderr')
        start_line = wait_call.lineno - 1
        start_col = wait_call.col_offset
        end_line = (wait_call.end_lineno or wait_call.lineno) - 1
        end_col = wait_call.end_col_offset if wait_call.end_col_offset is not None else start_col + 4
        lines = self.source.splitlines()
        line_text = lines[start_line] if 0 <= start_line < len(lines) else ''
        return {
            'ruleId': RULE_ID,
            'file': str(self.path),
            'severity': 'error',
            'text': ast.get_source_segment(self.source, wait_call) or line_text.strip(),
            'lines': line_text,
            'range': {
                'start': {'line': start_line, 'column': start_col},
                'end': {'line': end_line, 'column': end_col},
            },
            'verification': {
                'stage': 'python-subprocess-pipe-deadlock',
                'ownershipForm': form,
                'pipedStreams': streams,
                'providers': ['subprocess.Popen', 'subprocess.PIPE'],
            },
        }

    def findings(self) -> list[dict]:
        # Fast exit if no subprocess/Popen reference exists in the file
        if not (self.subprocess_modules or self.unknown_subprocess_modules or self.popen_names or self.unknown_popen_names):
            return []
        findings: list[dict] = []
        seen_waits: set[tuple[int, int]] = set()

        # Module-level Popen + wait
        self._analyze_same_scope(self.tree, None, None, findings, seen_waits)
        # Class methods (Form A first, then Form B cross-method)
        for node in self.nodes:
            _check_deadline(self.deadline)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                owner = self._owner_scope(node)
                owner_cls = owner if isinstance(owner, ast.ClassDef) else None
                self._analyze_same_scope(node, owner_cls, node, findings, seen_waits)
        for cls in self.classes.values():
            _check_deadline(self.deadline)
            self._analyze_class(cls, findings, seen_waits)
        return findings


def analyze_file(path: Path, document: dict, timeout: float) -> list[dict]:
    """Run bounded Python subprocess.Popen PIPE + wait() deadlock proof on one file."""
    deadline = time.monotonic() + timeout
    target = checked_target(path)
    raw = target.read_bytes()
    if len(raw) > MAX_SOURCE:
        raise ValueError('subprocess pipe-deadlock source exceeds verification bound')
    if b'Popen' not in raw or b'.wait' not in raw:
        return []
    proof = _SubprocessProof(target, raw, deadline)
    found = proof.findings()
    if target.read_bytes() != raw:
        raise ValueError('subprocess pipe-deadlock source changed during verification')
    _check_deadline(deadline)
    for item in found:
        item['message'] = document.get('founderImpact', 'Subprocess PIPE wait() deadlock')
    return found


def diagnostic_rule(document: dict, verification: dict) -> dict:
    result = deepcopy(document)
    streams = ', '.join(verification.get('pipedStreams') or ['stdout/stderr'])
    result['causalWhy'] = (
        f'Calling `.wait()` on a stdlib `subprocess.Popen` handle whose `{streams}` '
        'stream may be connected to `subprocess.PIPE` deadlocks when the child writes '
        'more than the OS pipe buffer (~4-64 KB). The child blocks writing to the full '
        'pipe while the parent blocks in `.wait()`. Reading streams after `.wait()` '
        'cannot break the deadlock.'
    )
    result['prescribedFix'] = {
        'guidance': (
            'Replace `.wait()` with `.communicate()` (or drain all potentially-PIPE '
            'streams concurrently using threads/`selectors`, or redirect `stdout`/`stderr` '
            'to files/`subprocess.DEVNULL` when not needed). Note: if callers can close '
            'PIPE streams before waiting, set closed streams to `None` before calling '
            '`.communicate()` (see CPython issue #131064). Preserve return-code, timeout, '
            'and stream-handling contracts. No automatic replacement is supplied.'
        )
    }
    return result
