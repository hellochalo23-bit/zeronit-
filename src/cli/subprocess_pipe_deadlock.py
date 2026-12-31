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
import math
from pathlib import Path
import symtable
import time
import warnings

from .filesystem_boundary import checked_target
from .ownership_limits import MAX_SOURCE

RULE_ID = 'ca-6-subprocess-pipe-deadlock-python'
SCOPES = (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
DYNAMIC_CALLS = frozenset({'eval', 'exec', 'globals', 'locals', '__import__'})
TIMEOUT_EXC_NAMES = frozenset({'TimeoutExpired', 'Exception', 'BaseException'})
STORE_CONTAINER_METHODS = frozenset({'register', 'append', 'add', 'extend', 'insert', 'setdefault', 'update'})
LOOKUP_CONTAINER_METHODS = frozenset({'get', 'pop'})
MAX_TRACE_DEPTH = 10


class IncompleteSubprocessAnalysis(ValueError):
    """Candidate-local uncertainty with findings verified against unchanged source."""

    def __init__(self, reasons: list[str], findings: list[dict]):
        super().__init__('; '.join(reasons))
        self.findings = findings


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


def _proc_ref(node: ast.expr) -> tuple[str, str] | None:
    if isinstance(node, ast.Name):
        return ('name', node.id)
    attr = _is_self_attr(node)
    if attr is not None:
        return ('self', attr)
    return None


def _assign_pairs(stmt: ast.Assign | ast.AnnAssign) -> list[tuple[ast.expr, ast.expr | None]]:
    pairs: list[tuple[ast.expr, ast.expr | None]] = []
    if isinstance(stmt, ast.AnnAssign):
        if stmt.value is not None:
            pairs.append((stmt.target, stmt.value))
        return pairs
    for target in stmt.targets:
        if isinstance(target, (ast.Tuple, ast.List)):
            if isinstance(stmt.value, (ast.Tuple, ast.List)) and len(target.elts) == len(stmt.value.elts):
                pairs.extend(zip(target.elts, stmt.value.elts))
            else:
                for elt in ast.walk(target):
                    if isinstance(elt, (ast.Name, ast.Attribute)):
                        pairs.append((elt, None))
        else:
            pairs.append((target, stmt.value))
    return pairs


def _is_nonfinite_timeout_expr(expr: ast.expr) -> bool:
    """Return True for recognizable non-finite float/math timeout expressions."""
    if (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Name)
        and expr.func.id == 'float'
        and len(expr.args) == 1
        and not expr.keywords
        and isinstance(expr.args[0], ast.Constant)
        and isinstance(expr.args[0].value, str)
    ):
        try:
            value = float(expr.args[0].value)
        except ValueError:
            return False
        return not math.isfinite(value) or value < 0
    if (
        isinstance(expr, ast.Attribute)
        and expr.attr in ('inf', 'nan')
        and isinstance(expr.value, ast.Name)
        and expr.value.id == 'math'
    ):
        return True
    return False


def _concurrent_import_chains(stmt: ast.AST, kind: str) -> list[tuple[str, ...]]:
    """Return exact call chains bound by `stmt` to stdlib Thread or ThreadPoolExecutor."""
    chains: list[tuple[str, ...]] = []
    if isinstance(stmt, ast.Import):
        for alias in stmt.names:
            if kind == 'Thread' and alias.name == 'threading':
                chains.append((alias.asname or 'threading', 'Thread'))
            elif kind == 'ThreadPoolExecutor' and alias.name == 'concurrent.futures':
                if alias.asname:
                    chains.append((alias.asname, 'ThreadPoolExecutor'))
                else:
                    chains.append(('concurrent', 'futures', 'ThreadPoolExecutor'))
    elif isinstance(stmt, ast.ImportFrom) and stmt.level == 0:
        if kind == 'Thread' and stmt.module == 'threading':
            for alias in stmt.names:
                if alias.name == 'Thread':
                    chains.append((alias.asname or 'Thread',))
        elif kind == 'ThreadPoolExecutor' and stmt.module == 'concurrent':
            for alias in stmt.names:
                if alias.name == 'futures':
                    chains.append((alias.asname or 'futures', 'ThreadPoolExecutor'))
        elif kind == 'ThreadPoolExecutor' and stmt.module == 'concurrent.futures':
            for alias in stmt.names:
                if alias.name == 'ThreadPoolExecutor':
                    chains.append((alias.asname or 'ThreadPoolExecutor',))
    return chains


def _import_binds_root(stmt: ast.AST, root: str) -> bool:
    if isinstance(stmt, ast.Import):
        return any((a.asname or a.name.split('.')[0]) == root for a in stmt.names)
    if isinstance(stmt, ast.ImportFrom):
        return any((a.asname or a.name) == root for a in stmt.names)
    return False


def _is_non_import_binding(node: ast.AST, name: str) -> bool:
    if isinstance(node, ast.Name) and node.id == name and isinstance(node.ctx, (ast.Store, ast.Del)):
        return True
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name == name:
        return True
    if isinstance(node, ast.ExceptHandler) and node.name == name:
        return True
    return False


def _is_compatible_import_binding(stmt: ast.AST, root: str, chain: tuple[str, ...], kind: str) -> bool:
    if chain in _concurrent_import_chains(stmt, kind):
        return True
    # Allow sibling `import concurrent.other` alongside `import concurrent.futures`.
    if isinstance(stmt, ast.Import) and root == 'concurrent' and len(chain) == 3 and chain[:2] == ('concurrent', 'futures'):
        return all(
            a.name.startswith('concurrent.') and a.asname is None
            for a in stmt.names
            if (a.asname or a.name.split('.')[0]) == root
        )
    return False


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
        self.incomplete_reasons: set[str] = set()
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

    def _guaranteed_before(self, node: ast.AST, scope: ast.AST, wait: ast.AST | None) -> bool:
        """Only effects on every path reaching wait can certify protection.

        A call's textual position alone says nothing about conditional execution.
        Loops are handled separately by the bounded EOF-drain recognizer.
        """
        if wait is not None and not _is_before(node, wait) and not (
            isinstance(node, ast.With) and _node_contains(node, wait)
        ):
            return False
        child = node
        parent = self.parents.get(child)
        while parent is not None and parent is not scope:
            if isinstance(parent, (ast.BoolOp, ast.IfExp, ast.comprehension, *SCOPES)):
                return False
            if isinstance(parent, (ast.For, ast.AsyncFor, ast.While, ast.Try, ast.ExceptHandler, ast.Match)):
                if wait is None or not _node_contains(parent, wait):
                    return False
            if isinstance(parent, ast.If):
                node_branch = 'body' if child in parent.body else 'orelse' if child in parent.orelse else 'test'
                if isinstance(parent.test, ast.Constant):
                    taken = 'body' if bool(parent.test.value) else 'orelse'
                    if node_branch not in (taken, 'test'):
                        return False
                elif wait is None:
                    return False
                else:
                    branch = getattr(parent, node_branch, [])
                    if node_branch != 'test' and not any(_node_contains(stmt, wait) for stmt in branch):
                        # A single unconditional effect in BOTH arms also
                        # dominates a later wait (read and close are equivalent
                        # for the purpose of removing pipe backpressure).
                        def effect(statements):
                            if len(statements) != 1 or not isinstance(statements[0], (ast.Expr, ast.Assign)):
                                return None
                            call = statements[0].value
                            if not isinstance(call, ast.Call) or not isinstance(call.func, ast.Attribute):
                                return None
                            if call.func.attr == 'communicate':
                                kind = 'communicate'
                            elif self._complete_read(call):
                                kind = 'drain'
                            else:
                                return None
                            return kind, ast.dump(call.func.value)

                        left, right = effect(parent.body), effect(parent.orelse)
                        if left is None or left != right:
                            return False
            child, parent = parent, self.parents.get(parent)
        return parent is scope

    @staticmethod
    def _complete_read(call: ast.Call) -> bool:
        if not isinstance(call.func, ast.Attribute):
            return False
        if call.func.attr == 'close':
            return not call.args and not call.keywords
        if call.func.attr not in ('read', 'readlines'):
            return False
        if not call.args and not call.keywords:
            return True
        values = list(call.args) + [kw.value for kw in call.keywords if kw.arg in ('size', 'hint')]
        if len(values) != 1 or len(call.args) + len(call.keywords) != 1:
            return False
        try:
            value = ast.literal_eval(values[0])
        except (ValueError, TypeError):
            return False
        return type(value) is int and value < 0

    def _is_statically_unreachable(self, node: ast.AST, scope: ast.AST) -> bool:
        """Return True when `node` lies strictly inside a provably dead constant branch."""
        child = node
        parent = self.parents.get(child)
        while parent is not None and parent is not scope:
            if isinstance(parent, ast.If) and isinstance(parent.test, ast.Constant):
                taken = 'body' if bool(parent.test.value) else 'orelse'
                node_branch = 'body' if child in parent.body else 'orelse' if child in parent.orelse else 'test'
                if node_branch != 'test' and node_branch != taken:
                    return True
            elif isinstance(parent, ast.While) and isinstance(parent.test, ast.Constant) and not bool(parent.test.value):
                if child in parent.body:
                    return True
            child, parent = parent, self.parents.get(parent)
        return False

    def _timeout_bindings(self, scope: ast.AST, name: str) -> list[tuple[ast.AST, ast.expr | None]]:
        """Inventory writes, including bindings without Assign syntax.

        Only ordinary assignments have a value we model. Loop/with targets,
        imports, captures, definitions and named expressions invalidate it.
        """
        events: dict[ast.AST, ast.expr | None] = {}
        nodes = list(_scope_nodes(scope))
        # Definitions bind their names, but their defaults/decorators also run
        # in the enclosing scope and can contain assignment expressions.
        for node in tuple(nodes):
            headers = []
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                headers += list(node.args.defaults) + [value for value in node.args.kw_defaults if value is not None]
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                headers += node.decorator_list
            if isinstance(node, ast.ClassDef):
                headers += node.bases + [keyword.value for keyword in node.keywords]
            for header in headers:
                nodes.extend(ast.walk(header))
        for node in nodes:
            _check_deadline(self.deadline)
            if self._is_statically_unreachable(node, scope):
                continue
            if isinstance(node, ast.Name) and node.id == name and isinstance(node.ctx, (ast.Store, ast.Del)):
                site = self.parents.get(node)
                while site is not None and not isinstance(site, ast.stmt):
                    site = self.parents.get(site)
                if site is None:
                    continue
                value = None
                if isinstance(site, (ast.Assign, ast.AnnAssign)):
                    value = next((rhs for target, rhs in _assign_pairs(site) if target is node), None)
                events[site] = value
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name == name:
                events[node] = None
            elif isinstance(node, (ast.Import, ast.ImportFrom)) and _import_binds_root(node, name):
                events[node] = None
            elif isinstance(node, ast.ExceptHandler) and node.name == name:
                events[node] = None
            elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name == name:
                events[node] = None
            elif isinstance(node, ast.MatchMapping) and node.rest == name:
                events[node] = None
        return sorted(events.items(), key=lambda event: _stmt_start_pos(event[0]))

    def _classify_timeout_expr(
        self,
        expr: ast.expr,
        scope: ast.AST,
        before_node: ast.AST,
        visited: frozenset[str] = frozenset(),
        *,
        module_constant: bool = False,
    ) -> str:
        """Classify a timeout expression as 'finite', 'unbounded', or 'unresolved'."""
        try:
            value = ast.literal_eval(expr)
        except (ValueError, TypeError):
            pass
        else:
            if value is None or type(value) is bool:
                return 'unbounded'
            if type(value) in (int, float):
                return 'finite' if math.isfinite(value) and value >= 0 else 'unbounded'
            return 'unbounded'

        if _is_nonfinite_timeout_expr(expr):
            return 'unbounded'

        if not isinstance(expr, ast.Name):
            return 'unresolved'

        name = expr.id
        if name in visited:
            return 'unresolved'

        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            params = {a.arg for a in ast.walk(scope.args) if isinstance(a, ast.arg)}
            if name in params:
                return 'unresolved'
            symbol = self._table(scope).lookup(name)
            if symbol.is_free() or symbol.is_nonlocal():
                return 'unresolved'
            if any(isinstance(node, ast.Nonlocal) and name in node.names and _node_contains(scope, node) for node in self.nodes):
                return 'unresolved'

        before_pos = _stmt_start_pos(before_node)
        state = 'missing'
        bound_expr: ast.expr | None = None
        bound_stmt: ast.AST | None = None
        bindings = self._timeout_bindings(scope, name)
        # A function reads module globals at invocation, not at its source line.
        # Without interprocedural execution-order proof, only an invariant name
        # may supply a module constant; later/conditional writes invalidate it.
        if module_constant and len(bindings) != 1:
            return 'unresolved'
        for st, rhs in bindings:
            if _stmt_start_pos(st) >= before_pos:
                continue
            if self._guaranteed_before(st, scope, before_node) and rhs is not None:
                state, bound_expr, bound_stmt = 'bound', rhs, st
            else:
                state, bound_expr, bound_stmt = 'unresolved', None, None

        if state == 'bound' and bound_expr is not None and bound_stmt is not None:
            return self._classify_timeout_expr(bound_expr, scope, bound_stmt, visited | {name}, module_constant=module_constant)
        if state == 'unresolved':
            return 'unresolved'

        # Fall back to module-level constant if not locally bound or mutated via global.
        if scope is not self.tree:
            local_bound = any(_is_non_import_binding(n, name) for n in _scope_nodes(scope))
            global_mut = any(
                isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef))
                and any(isinstance(n, ast.Global) and name in n.names for n in _scope_nodes(fn))
                for fn in self.nodes
            )
            if not local_bound and not global_mut:
                return self._classify_timeout_expr(expr, self.tree, before_node, visited, module_constant=True)
        return 'unresolved'

    def _classify_wait_timeout(self, wait_call: ast.Call, owner_scope: ast.AST) -> str:
        """Return 'finite', 'unbounded', or 'unresolved' for `wait(...)`'s timeout argument."""
        if any(kw.arg is None for kw in wait_call.keywords):
            return 'unresolved'
        if len(wait_call.args) > 1:
            return 'unresolved'
        kw_timeouts = [kw.value for kw in wait_call.keywords if kw.arg == 'timeout']
        if len(kw_timeouts) > 1 or (wait_call.args and kw_timeouts):
            return 'unresolved'
        expr = wait_call.args[0] if wait_call.args else (kw_timeouts[0] if kw_timeouts else None)
        if expr is None:
            return 'unbounded'
        return self._classify_timeout_expr(expr, owner_scope, wait_call)

    def _is_stdlib_concurrent_call(self, call: ast.Call, kind: str, owner_scope: ast.AST) -> bool:
        """Return True only when `call` resolves to unmodified stdlib Thread/ThreadPoolExecutor."""
        chain = _extract_attr_chain(call.func)
        if chain is None:
            return False
        root = chain[0]
        if self.has_wildcard_import or self.dynamic_imports:
            return False

        # Resolve `root` lexically from `owner_scope` upward (skipping ClassDef scopes).
        resolved = False
        enclosing_scopes: list[ast.AST] = []
        cur: ast.AST | None = owner_scope
        while cur is not None:
            if isinstance(cur, ast.ClassDef):
                cur = self._owner_scope(cur)
                continue
            enclosing_scopes.append(cur)
            if cur is self.tree:
                scope_stmts = list(_scope_nodes(self.tree))
                if any(_is_non_import_binding(n, root) for n in scope_stmts):
                    return False
                binding_imports = [
                    n for n in scope_stmts
                    if isinstance(n, (ast.Import, ast.ImportFrom)) and _import_binds_root(n, root)
                ]
                if not binding_imports:
                    return False
                if any(not _is_compatible_import_binding(n, root, chain, kind) for n in binding_imports):
                    return False
                if not any(
                    chain in _concurrent_import_chains(n, kind) and self._guaranteed_before(n, self.tree, call)
                    for n in binding_imports
                ):
                    return False
                resolved = True
                break
            try:
                tbl = self._table(cur)
            except ValueError:
                return False
            if root in tbl.get_identifiers():
                sym = tbl.lookup(root)
                if sym.is_parameter() or sym.is_assigned() or sym.is_imported():
                    scope_stmts = list(_scope_nodes(cur))
                    if any(_is_non_import_binding(n, root) for n in scope_stmts) or sym.is_parameter():
                        return False
                    binding_imports = [
                        n for n in scope_stmts
                        if isinstance(n, (ast.Import, ast.ImportFrom)) and _import_binds_root(n, root)
                    ]
                    if not binding_imports:
                        return False
                    if any(not _is_compatible_import_binding(n, root, chain, kind) for n in binding_imports):
                        return False
                    if not any(
                        chain in _concurrent_import_chains(n, kind) and self._guaranteed_before(n, cur, call)
                        for n in binding_imports
                    ):
                        return False
                    resolved = True
                    break
            cur = self._owner_scope(cur)

        if not resolved:
            return False

        # Reject dynamic environments and visible mutations in module/enclosing/global-mutating scopes.
        checked_scopes = list(enclosing_scopes)
        if self.tree not in checked_scopes:
            checked_scopes.append(self.tree)
        for node in self.nodes:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node not in checked_scopes:
                if any(isinstance(n, ast.Global) and root in n.names for n in _scope_nodes(node)):
                    checked_scopes.append(node)

        related_chains: set[tuple[str, ...]] = {chain}
        for scope in checked_scopes:
            for node in _scope_nodes(scope):
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    related_chains.update(_concurrent_import_chains(node, kind))

        for scope in checked_scopes:
            for node in _scope_nodes(scope):
                _check_deadline(self.deadline)
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in DYNAMIC_CALLS:
                    return False
                if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                    if node.value.id in self.sys_aliases and node.attr == 'modules':
                        return False
                    if node.value.id in self.importlib_aliases and node.attr == 'import_module':
                        return False
                    if node.value.id == root and node.attr == '__dict__' and isinstance(self.parents.get(node), ast.Subscript):
                        return False
                if isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)):
                    attr_chain = _extract_attr_chain(node)
                    if attr_chain is not None and len(attr_chain) >= 2:
                        for target_chain in related_chains:
                            prefix_len = min(len(attr_chain), len(target_chain))
                            if attr_chain[:prefix_len] == target_chain[:prefix_len]:
                                return False
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Name)
                    and node.func.id in ('setattr', 'delattr')
                    and node.args
                ):
                    arg_chain = _extract_attr_chain(node.args[0])
                    if arg_chain is not None:
                        for target_chain in related_chains:
                            prefix_len = min(len(arg_chain), len(target_chain))
                            if arg_chain[:prefix_len] == target_chain[:prefix_len]:
                                return False
                if isinstance(node, ast.Name) and node.id == root and isinstance(node.ctx, (ast.Store, ast.Del)):
                    parent = self.parents.get(node)
                    if not isinstance(parent, (ast.Import, ast.ImportFrom)):
                        return False
        return True

    def _wait_is_protected(
        self,
        wait_call: ast.Call,
        wait_stmt: ast.AST,
        owner_scope: ast.AST,
        initial_proc_refs: set[tuple[str, str]],
        need_stdout: bool,
        need_stderr: bool,
        *,
        after_pos: tuple[int, int] | None = None,
    ) -> bool | None:
        """Check communicate(), finite-timeout TimeoutExpired+communicate(), pre-wait drain/close, or concurrent reader."""
        nodes = sorted(_scope_nodes(owner_scope), key=_stmt_start_pos)
        wait_pos = _stmt_start_pos(wait_call)
        must_proc_refs: set[tuple[str, str]] = set(initial_proc_refs)
        aliases: dict[tuple[str, str], str] = {}
        threads: dict[tuple[str, str], set[str]] = {}
        executors: set[tuple[str, str]] = set()
        drained: set[str] = set()
        required = {stream for stream, needed in (('stdout', need_stdout), ('stderr', need_stderr)) if needed}

        def stream(expr):
            if isinstance(expr, ast.Attribute) and expr.attr in ('stdout', 'stderr'):
                r_ref = _proc_ref(expr.value)
                if r_ref is not None and r_ref in must_proc_refs:
                    return expr.attr
            expr_ref = _proc_ref(expr)
            return aliases.get(expr_ref) if expr_ref is not None else None

        def reader(target, args=(), keywords=()):
            if isinstance(target, ast.Attribute) and self._complete_read(
                ast.Call(func=target, args=list(args), keywords=list(keywords))
            ):
                found = stream(target.value)
                return {found} if found else set()
            return set()

        for node in nodes:
            _check_deadline(self.deadline)
            npos = _stmt_start_pos(node)
            if after_pos is not None and npos < after_pos:
                continue
            if npos >= wait_pos:
                continue
            if self._is_statically_unreachable(node, owner_scope):
                continue
            guaranteed = self._guaranteed_before(node, owner_scope, wait_call)
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                prev_must = set(must_proc_refs)
                for target, rhs in _assign_pairs(node):
                    if isinstance(target, ast.Attribute) and isinstance(target.value, (ast.Name, ast.Attribute)):
                        owner_ref = _proc_ref(target.value)
                        if owner_ref is not None:
                            if target.attr == 'start':
                                threads.pop(owner_ref, None)
                            elif target.attr == 'submit':
                                executors.discard(owner_ref)
                    t_ref = _proc_ref(target)
                    if t_ref is None:
                        continue
                    aliases.pop(t_ref, None)
                    threads.pop(t_ref, None)
                    executors.discard(t_ref)
                    if guaranteed and rhs is not None:
                        r_ref = _proc_ref(rhs)
                        if r_ref is not None and r_ref in prev_must:
                            must_proc_refs.add(t_ref)
                        else:
                            must_proc_refs.discard(t_ref)
                        found = stream(rhs)
                        if found:
                            aliases[t_ref] = found
                        if isinstance(rhs, ast.Call):
                            if self._is_stdlib_concurrent_call(rhs, 'Thread', owner_scope):
                                target_fn = next((kw.value for kw in rhs.keywords if kw.arg == 'target'), None)
                                args = next((kw.value for kw in rhs.keywords if kw.arg == 'args'), ast.Tuple(elts=[]))
                                kwargs = next((kw.value for kw in rhs.keywords if kw.arg == 'kwargs'), ast.Dict(keys=[], values=[]))
                                if (isinstance(args, (ast.Tuple, ast.List)) and isinstance(kwargs, ast.Dict)
                                        and all(isinstance(key, ast.Constant) and isinstance(key.value, str) for key in kwargs.keys)):
                                    keywords = [ast.keyword(arg=key.value, value=value) for key, value in zip(kwargs.keys, kwargs.values)]
                                    threads[t_ref] = reader(target_fn, args.elts, keywords)
                            elif self._is_stdlib_concurrent_call(rhs, 'ThreadPoolExecutor', owner_scope):
                                executors.add(t_ref)
                    else:
                        must_proc_refs.discard(t_ref)
            elif isinstance(node, ast.Delete):
                for target in node.targets:
                    t_ref = _proc_ref(target)
                    if t_ref is not None:
                        must_proc_refs.discard(t_ref)
                        aliases.pop(t_ref, None)
                        threads.pop(t_ref, None)
                        executors.discard(t_ref)
            elif isinstance(node, ast.With) and guaranteed:
                for item in node.items:
                    if isinstance(item.context_expr, ast.Call) and item.optional_vars is not None:
                        v_ref = _proc_ref(item.optional_vars)
                        if v_ref is not None and self._is_stdlib_concurrent_call(item.context_expr, 'ThreadPoolExecutor', owner_scope):
                            executors.add(v_ref)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and guaranteed:
                recv = node.func.value
                recv_ref = _proc_ref(recv)
                if node.func.attr == 'communicate' and recv_ref is not None and recv_ref in must_proc_refs:
                    return True
                if self._complete_read(node):
                    found = stream(recv)
                    if found:
                        drained.add(found)
                if recv_ref is not None:
                    if node.func.attr == 'start':
                        drained.update(threads.get(recv_ref, set()))
                    elif node.func.attr == 'submit' and recv_ref in executors and len(node.args) == 1 and not node.keywords:
                        drained.update(reader(node.args[0]))
            elif isinstance(node, (ast.For, ast.While)) and guaranteed:
                drained.update(self._eof_loop_streams(node, stream))

        if required <= drained:
            return True

        # Enclosing `try ... except TimeoutExpired/Exception: proc.communicate()`
        # protects only with a proven finite timeout; unresolved timeouts produce
        # explicit incomplete status rather than false outage or false safety.
        timeout_state = self._classify_wait_timeout(wait_call, owner_scope)
        if timeout_state in ('finite', 'unresolved'):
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
                        if not exc_match:
                            continue
                        handler_refs = set(must_proc_refs)
                        handler_nodes = sorted(_scope_nodes(handler), key=_stmt_start_pos)
                        for sub in handler_nodes:
                            _check_deadline(self.deadline)
                            if self._is_statically_unreachable(sub, handler):
                                continue
                            if isinstance(sub, (ast.Assign, ast.AnnAssign)):
                                prev_h = set(handler_refs)
                                h_guar = self._guaranteed_before(sub, handler, None)
                                for target, rhs in _assign_pairs(sub):
                                    t_ref = _proc_ref(target)
                                    if t_ref is None:
                                        continue
                                    if h_guar and rhs is not None:
                                        r_ref = _proc_ref(rhs)
                                        if r_ref is not None and r_ref in prev_h:
                                            handler_refs.add(t_ref)
                                        else:
                                            handler_refs.discard(t_ref)
                                    else:
                                        handler_refs.discard(t_ref)
                            elif isinstance(sub, ast.Delete):
                                for target in sub.targets:
                                    t_ref = _proc_ref(target)
                                    if t_ref is not None:
                                        handler_refs.discard(t_ref)
                            elif (
                                isinstance(sub, ast.Call)
                                and isinstance(sub.func, ast.Attribute)
                                and sub.func.attr == 'communicate'
                                and _proc_ref(sub.func.value) in handler_refs
                                and self._guaranteed_before(sub, handler, None)
                            ):
                                if timeout_state == 'unresolved':
                                    self.incomplete_reasons.add('subprocess wait() timeout cannot be proven finite')
                                    return None
                                return True
                cur = self.parents.get(cur)

        return False

    def _eof_loop_streams(self, loop: ast.For | ast.While, stream) -> set[str]:
        """Recognize complete iteration and the two bounded selector EOF idioms.

        Registration/readiness is not consumption; bounded reads only count in
        a loop whose sole exit is EOF. Unknown loop bodies remain unproven.
        """
        if loop.orelse:
            return set()
        if isinstance(loop, ast.For):
            found = stream(loop.iter)
            if found and all(isinstance(stmt, ast.Pass) for stmt in loop.body):
                return {found}
            return set()
        if isinstance(loop.test, ast.Call) and isinstance(loop.test.func, ast.Attribute):
            if loop.test.func.attr == 'readline' and not loop.test.args and not loop.test.keywords:
                found = stream(loop.test.func.value)
                if found and all(isinstance(stmt, ast.Pass) for stmt in loop.body):
                    return {found}
        # Canonical select loop: read until the EOF test, with no other exit.
        if isinstance(loop.test, ast.Constant) and loop.test.value is True and len(loop.body) == 2:
            ready, consume = loop.body
            if (isinstance(ready, ast.Assign) and isinstance(ready.value, ast.Call)
                    and isinstance(ready.value.func, ast.Attribute) and ready.value.func.attr == 'select'
                    and ready.value.args and isinstance(ready.value.args[0], ast.List)
                    and len(ready.value.args[0].elts) == 1 and isinstance(consume, ast.If)
                    and not consume.orelse and len(consume.body) == 2):
                read, stop = consume.body
                if (isinstance(read, ast.Assign) and len(read.targets) == 1 and isinstance(read.targets[0], ast.Name)
                        and isinstance(read.value, ast.Call) and isinstance(read.value.func, ast.Attribute)
                        and read.value.func.attr == 'read' and isinstance(stop, ast.If) and not stop.orelse
                        and isinstance(stop.test, ast.UnaryOp) and isinstance(stop.test.op, ast.Not)
                        and isinstance(stop.test.operand, ast.Name) and stop.test.operand.id == read.targets[0].id
                        and len(stop.body) == 1 and isinstance(stop.body[0], ast.Break)):
                    found = stream(read.value.func.value)
                    if found and stream(ready.value.args[0].elts[0]) == found:
                        return {found}
        # Selector map loop: consume each selected stream and unregister at EOF.
        if (isinstance(loop.test, ast.Call) and isinstance(loop.test.func, ast.Attribute)
                and loop.test.func.attr == 'get_map' and isinstance(loop.test.func.value, ast.Name)
                and len(loop.body) == 1 and isinstance(loop.body[0], ast.For)):
            selector = loop.test.func.value.id
            inner = loop.body[0]
            if (isinstance(inner.iter, ast.Call) and isinstance(inner.iter.func, ast.Attribute)
                    and isinstance(inner.iter.func.value, ast.Name) and inner.iter.func.value.id == selector
                    and inner.iter.func.attr == 'select' and len(inner.body) == 1
                    and isinstance(inner.target, ast.Tuple) and isinstance(inner.target.elts[0], ast.Name)):
                check = inner.body[0]
                key = inner.target.elts[0].id
                def fileobj(expr):
                    return (isinstance(expr, ast.Attribute) and expr.attr == 'fileobj'
                            and isinstance(expr.value, ast.Name) and expr.value.id == key)
                if (isinstance(check, ast.If) and not check.orelse and isinstance(check.test, ast.UnaryOp)
                        and isinstance(check.test.op, ast.Not) and isinstance(check.test.operand, ast.Call)
                        and isinstance(check.test.operand.func, ast.Attribute) and check.test.operand.func.attr == 'read'
                        and fileobj(check.test.operand.func.value) and len(check.body) == 1
                        and isinstance(check.body[0], ast.Expr) and isinstance(check.body[0].value, ast.Call)):
                    unregister = check.body[0].value
                    if (isinstance(unregister.func, ast.Attribute) and unregister.func.attr == 'unregister'
                            and isinstance(unregister.func.value, ast.Name) and unregister.func.value.id == selector
                            and len(unregister.args) == 1 and fileobj(unregister.args[0])):
                        # Only registrations guaranteed before this complete loop participate.
                        found = set()
                        scope = self._owner_scope(loop)
                        for prior in _scope_nodes(scope):
                            if (isinstance(prior, ast.Call) and self._guaranteed_before(prior, scope, loop)
                                    and isinstance(prior.func, ast.Attribute) and prior.func.attr == 'register'
                                    and isinstance(prior.func.value, ast.Name) and prior.func.value.id == selector
                                    and prior.args and stream(prior.args[0])):
                                found.add(stream(prior.args[0]))
                        return found
        return set()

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

    def _live_resource_refs(
        self,
        scope: ast.AST,
        base_ref: tuple[str, str],
        after_pos: tuple[int, int],
        wait_call: ast.Call,
    ) -> set[tuple[str, str]]:
        """Track bindings that may still reference the Popen handle created at `after_pos`."""
        live = {base_ref}
        before_pos = _stmt_start_pos(wait_call)
        stmts = [n for n in _scope_nodes(scope) if isinstance(n, (ast.Assign, ast.AnnAssign, ast.Delete))]
        stmts.sort(key=_stmt_start_pos)
        for st in stmts:
            pos = _stmt_start_pos(st)
            if not (after_pos <= pos < before_pos):
                continue
            if self._is_statically_unreachable(st, scope):
                continue
            guaranteed = self._guaranteed_before(st, scope, wait_call)
            if isinstance(st, ast.Delete):
                if guaranteed:
                    for target in st.targets:
                        t_ref = _proc_ref(target)
                        if t_ref is not None:
                            live.discard(t_ref)
                continue
            prev_live = set(live)
            for target, rhs in _assign_pairs(st):
                t_ref = _proc_ref(target)
                if t_ref is None:
                    continue
                r_ref = _proc_ref(rhs) if rhs is not None else None
                if r_ref is not None and r_ref in prev_live:
                    live.add(t_ref)
                elif guaranteed:
                    live.discard(t_ref)
        return live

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
            recv_ref = _proc_ref(recv)
            if recv_ref is None:
                continue
            for entry in entries:
                if not (entry['out_pipe'] or entry['err_pipe']):
                    continue
                if entry['end'] > wpos:
                    continue
                if entry['var'] is not None:
                    base_ref = ('name', entry['var'])
                elif entry.get('attr') is not None:
                    base_ref = ('self', entry['attr'])
                else:
                    continue
                live_refs = self._live_resource_refs(scope, base_ref, entry['end'], wait_call)
                if recv_ref not in live_refs:
                    continue
                self._validate_candidate_env(scope, entry['root_sym'], entry['pipe_syms'], entry['unknown_pipes'])
                if self._wait_is_protected(
                    wait_call,
                    self._direct_stmt_owner(wait_call),
                    scope,
                    {base_ref},
                    entry['out_pipe'],
                    entry['err_pipe'],
                    after_pos=entry['end'],
                ) is not False:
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
                proc_refs: set[tuple[str, str]] = set()
                matching_stored: list[dict] = []
                if isinstance(recv, ast.Name) and recv.id in linked_vars:
                    # Ensure recv was not reassigned to an unrelated expression before wait_call
                    if not self._ref_reassigned_unrelated(method, ('name', recv.id), wpos, all_val_c, all_direct):
                        matched_recv = True
                        proc_refs = {('name', recv.id)}
                        matching_stored = [s for s in stored if not s['unknown']]
                else:
                    attr = _is_self_attr(recv)
                    if attr is not None and attr in all_direct:
                        if not self._ref_reassigned_unrelated(method, ('self', attr), wpos, all_val_c, all_direct):
                            matched_recv = True
                            proc_refs = {('self', attr)}
                            matching_stored = [s for s in stored if not s['unknown'] and attr in s['direct_attrs']]
                if not matched_recv or not matching_stored:
                    continue

                # Determine aggregate pipe risk & validate env for matching stored sources
                need_out = any(s['out_pipe'] for s in matching_stored)
                need_err = any(s['err_pipe'] for s in matching_stored)
                for s in matching_stored:
                    self._validate_candidate_env(s['method'], s['root_sym'], s['pipe_syms'], s['unknown_pipes'])
                if self._wait_is_protected(wait_call, self._direct_stmt_owner(wait_call), method, proc_refs, need_out, need_err) is not False:
                    continue
                seen_waits.add(wpos)
                findings.append(self._make_finding(wait_call, 'same-class-popen-wait', need_out, need_err))

    def _ref_reassigned_unrelated(
        self,
        method: ast.FunctionDef | ast.AsyncFunctionDef,
        target_ref: tuple[str, str],
        before_pos: tuple[int, int],
        val_containers: set[str],
        direct_attrs: set[str],
    ) -> bool:
        for node in _scope_nodes(method):
            if _stmt_start_pos(node) >= before_pos:
                continue
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                for target, rhs in _assign_pairs(node):
                    if _proc_ref(target) != target_ref or rhs is None:
                        continue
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
    if proof.incomplete_reasons:
        raise IncompleteSubprocessAnalysis(sorted(proof.incomplete_reasons), found)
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
