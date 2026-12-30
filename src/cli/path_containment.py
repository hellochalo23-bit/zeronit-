"""Bounded Python AST proof for os.path.commonprefix path-containment bypasses.

This module inspects Python syntax without importing scanned code. Existing
learned-path-traversal-python sink matches (open, send_file, Path) do not enter
this proof.
"""
from __future__ import annotations

import ast
from pathlib import Path
import time
import warnings

from .filesystem_boundary import checked_target
from .ownership_limits import MAX_SOURCE

RULE = 'learned-path-traversal-python'
STDLIB_PATH_MODULES = frozenset({'os.path', 'posixpath', 'ntpath'})
PATH_NORMALIZERS = frozenset({'abspath', 'realpath', 'normpath'})
DYNAMIC_CALLS = frozenset({'eval', 'exec', 'globals', 'locals', 'setattr'})
COMP_NODES = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)


def _line_starts(source: bytes) -> list[int]:
    bom = 3 if source.startswith(b'\xef\xbb\xbf') else 0
    starts = [bom]
    offset = bom
    for line in source[bom:].splitlines(keepends=True):
        offset += len(line)
        starts.append(offset)
    return starts


def _node_span(node: ast.AST, starts: list[int]) -> tuple[int, int] | None:
    lineno = getattr(node, 'lineno', None)
    col = getattr(node, 'col_offset', None)
    end_lineno = getattr(node, 'end_lineno', None)
    end_col = getattr(node, 'end_col_offset', None)
    if None in (lineno, col, end_lineno, end_col):
        return None
    return (starts[lineno - 1] + col, starts[end_lineno - 1] + end_col)


def _node_start(node: ast.AST) -> tuple[int, int]:
    return (getattr(node, 'lineno', 0), getattr(node, 'col_offset', 0))


def _node_end(node: ast.AST) -> tuple[int, int]:
    return (
        getattr(node, 'end_lineno', getattr(node, 'lineno', 0)),
        getattr(node, 'end_col_offset', getattr(node, 'col_offset', 0)),
    )


def _scope_nodes(scope: ast.AST):
    """Walk a scope in deterministic forward order without entering nested scopes."""
    body = getattr(scope, 'body', None)
    if isinstance(body, list):
        queue = list(body)
    elif isinstance(body, ast.AST):
        queue = [body]
    else:
        return
    index = 0
    while index < len(queue):
        node = queue[index]
        index += 1
        yield node
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            queue.extend(ast.iter_child_nodes(node))


def _param_names(scope: ast.AST) -> set[str]:
    args = getattr(scope, 'args', None)
    if not isinstance(args, ast.arguments):
        return set()
    return {a.arg for a in ast.walk(args) if isinstance(a, ast.arg)}


def _bindings(scope: ast.AST, name: str) -> list[ast.AST]:
    result: list[ast.AST] = []
    for node in _scope_nodes(scope):
        if isinstance(node, ast.Name) and node.id == name and isinstance(node.ctx, (ast.Store, ast.Del)):
            result.append(node)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name == name:
            result.append(node)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                bound = alias.asname or alias.name.split('.')[0]
                if bound == name:
                    result.append(node)
        elif isinstance(node, ast.ExceptHandler) and node.name == name:
            result.append(node)
        elif isinstance(node, ast.MatchAs) and node.name == name:
            result.append(node)
        elif isinstance(node, ast.MatchStar) and node.name == name:
            result.append(node)
        elif isinstance(node, ast.MatchMapping) and node.rest == name:
            result.append(node)
    return result


def _same_operand(left: ast.AST, right: ast.AST) -> bool:
    if isinstance(left, ast.Name) and isinstance(right, ast.Name):
        return left.id == right.id
    if isinstance(left, ast.Constant) and isinstance(right, ast.Constant):
        return isinstance(left.value, str) and isinstance(right.value, str) and left.value == right.value
    return False


def _is_sep_literal(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value in ('/', '\\')


def _is_trailing_sep_literal(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and bool(node.value)
        and (node.value.endswith('/') or node.value.endswith('\\'))
    )


def _is_nonroot_path_literal(node: ast.AST) -> bool:
    if not (isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value):
        return False
    value = node.value
    if value.endswith('/') or value.endswith('\\'):
        return False
    # Require an absolute filesystem path literal (POSIX /... or Windows C:\... / C:/...)
    # so non-path strings like MIME types ("text/plain") stay quiet.
    if value.startswith('/'):
        return True
    if len(value) >= 3 and value[0].isalpha() and value[1] == ':' and value[2] in ('/', '\\'):
        return True
    return False


def _always_exits(stmts: list[ast.stmt]) -> bool:
    for stmt in stmts:
        if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
            return True
        if isinstance(stmt, ast.If) and stmt.orelse and _always_exits(stmt.body) and _always_exits(stmt.orelse):
            return True
    return False


def _import_canonical_target(node: ast.AST, name: str) -> tuple[str, str] | None:
    """Return a canonical stdlib import identity for `name`, or None if non-import/non-stdlib."""
    if isinstance(node, ast.Import):
        alias = next((a for a in node.names if (a.asname or a.name.split('.')[0]) == name), None)
        if alias is None:
            return None
        if alias.name in ('os', 'os.path') and alias.asname is None:
            return ('import', 'os')
        if alias.name == 'os.path' and alias.asname == name:
            return ('import', 'os.path')
        if alias.name in ('os', 'posixpath', 'ntpath', 'pathlib'):
            return ('import', alias.name)
        return None
    if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
        alias = next((a for a in node.names if (a.asname or a.name) == name), None)
        if alias is None:
            return None
        if node.module in ('os', 'os.path', 'posixpath', 'ntpath', 'pathlib'):
            return ('from', f'{node.module}.{alias.name}')
    return None


def _comp_bound_names(node: ast.AST) -> set[str]:
    names: set[str] = set()
    for gen in getattr(node, 'generators', ()):
        for child in ast.walk(gen.target):
            if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Store):
                names.add(child.id)
    return names


class PathContainmentProof:
    def __init__(self, path: Path, source: bytes, deadline: float):
        self.path = path
        self.source = source
        self.deadline = deadline
        self.starts = _line_starts(source)
        text = source.decode('utf-8-sig')
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', SyntaxWarning)
            self.tree = ast.parse(text)
        self.parents = {
            child: node
            for node in ast.walk(self.tree)
            for child in ast.iter_child_nodes(node)
        }

    def _enclosing_owner(self, node: ast.AST) -> ast.AST:
        cur = self.parents.get(node)
        while cur is not None:
            if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda, ast.Module)):
                return cur
            cur = self.parents.get(cur)
        return self.tree

    def _enclosing_scopes(self, scope: ast.AST) -> list[ast.AST]:
        """Return lexical enclosing scopes (excluding ClassDef for nested functions/lambdas)."""
        in_function = isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda))
        scopes = []
        cur = self.parents.get(scope)
        while cur is not None:
            if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                scopes.append(cur)
                in_function = True
            elif isinstance(cur, ast.ClassDef) and not in_function:
                scopes.append(cur)
            cur = self.parents.get(cur)
        return scopes

    def _enclosing_comp_names(self, node: ast.AST, owner: ast.AST) -> set[str]:
        bound: set[str] = set()
        cur = self.parents.get(node)
        while cur is not None and cur is not owner:
            if isinstance(cur, COMP_NODES):
                bound.update(_comp_bound_names(cur))
            cur = self.parents.get(cur)
        return bound

    def _check_dynamic_environment(self, owner: ast.AST) -> None:
        for node in _scope_nodes(self.tree):
            if isinstance(node, ast.ImportFrom) and any(a.name == '*' for a in node.names):
                raise ValueError('dynamic wildcard import in module')
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in DYNAMIC_CALLS:
                raise ValueError('dynamic module path-containment environment')
        if owner is not self.tree:
            for node in _scope_nodes(owner):
                if isinstance(node, (ast.Global, ast.Nonlocal)):
                    raise ValueError('dynamic path-containment binding environment')
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in DYNAMIC_CALLS:
                    raise ValueError('dynamic path-containment environment')

    def _module_stdlib_path_aliases(self) -> set[str]:
        """Collect all module-level aliases pointing to os, os.path, posixpath, ntpath."""
        aliases: set[str] = set()
        for node in _scope_nodes(self.tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in ('os', 'os.path', 'posixpath', 'ntpath'):
                        aliases.add(alias.asname or alias.name.split('.')[0])
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module == 'os':
                for alias in node.names:
                    if alias.name == 'path':
                        aliases.add(alias.asname or 'path')
        return aliases

    def _has_attr_mutation(self, root_name: str, attrs: tuple[str, ...]) -> bool:
        """Scan the entire module AST for attribute writes/dels affecting stdlib path providers."""
        watched_roots = self._module_stdlib_path_aliases() | {root_name}
        watched_attrs = set(attrs) | {'path'}
        for node in ast.walk(self.tree):
            if not isinstance(node, ast.Attribute) or not isinstance(node.ctx, (ast.Store, ast.Del)):
                continue
            chain = []
            cur: ast.AST = node
            while isinstance(cur, ast.Attribute):
                chain.append(cur.attr)
                cur = cur.value
            if isinstance(cur, ast.Name) and cur.id in watched_roots:
                chain.reverse()
                if chain and chain[-1] in watched_attrs:
                    return True
        return False

    def _resolve_binding_list(self, bindings: list[ast.AST], name: str, scope_label: str) -> ast.AST:
        if len(bindings) == 1:
            return bindings[0]
        targets = {_import_canonical_target(b, name) for b in bindings}
        if len(targets) == 1 and None not in targets:
            return bindings[0]
        raise ValueError(f'path symbol {name!r} has ambiguous {scope_label} bindings')

    def _binding_for_symbol(self, name: str, owner: ast.AST, node: ast.AST | None = None) -> tuple[str, ast.AST | None]:
        """Resolve a symbol's binding across comprehensions/enclosing/local/module scopes."""
        if node is not None and name in self._enclosing_comp_names(node, owner):
            return ('comp', owner)
        for enc in self._enclosing_scopes(owner):
            if name in _param_names(enc) or _bindings(enc, name):
                raise ValueError(f'path symbol {name!r} has an enclosing lexical binding')
        if owner is not self.tree:
            if name in _param_names(owner):
                return ('param', owner)
            local = _bindings(owner, name)
            if local:
                return ('local', self._resolve_binding_list(local, name, 'local'))
        mod = _bindings(self.tree, name)
        if not mod:
            return ('missing', None)
        return ('module', self._resolve_binding_list(mod, name, 'module'))

    def _is_local_class_instance(self, name: str, owner: ast.AST) -> bool:
        """Recognize `g = LocalClass()` where `LocalClass` is defined in this module/scope."""
        local_classes = {
            n.name for scope in (self.tree, owner)
            for n in _scope_nodes(scope)
            if isinstance(n, ast.ClassDef)
        }
        if not local_classes:
            return False
        assigns = [
            n for n in _scope_nodes(owner)
            if isinstance(n, ast.Assign)
            and len(n.targets) == 1
            and isinstance(n.targets[0], ast.Name)
            and n.targets[0].id == name
        ]
        if len(assigns) == 1 and isinstance(assigns[0].value, ast.Call):
            callee = assigns[0].value.func
            if isinstance(callee, ast.Name) and callee.id in local_classes:
                return True
        return False

    def _is_definitely_local_call(self, call: ast.Call, owner: ast.AST) -> bool:
        """Detect locally defined custom functions/classes/methods before dynamic-env checks."""
        func = call.func
        if isinstance(func, ast.Name):
            try:
                kind, binding = self._binding_for_symbol(func.id, owner, call)
            except ValueError:
                return False
            return kind in ('local', 'module') and isinstance(
                binding, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
            )
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            root = func.value.id
            if root in ('self', 'cls'):
                return True
            try:
                kind, binding = self._binding_for_symbol(root, owner, call)
            except ValueError:
                return False
            if kind in ('local', 'module') and isinstance(
                binding, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
            ):
                return True
            if kind == 'local' and self._is_local_class_instance(root, owner):
                return True
            if kind == 'module' and self._is_local_class_instance(root, self.tree):
                return True
        if (
            isinstance(func, ast.Attribute)
            and isinstance(func.value, ast.Attribute)
            and isinstance(func.value.value, ast.Name)
            and func.value.value.id in ('self', 'cls')
        ):
            return True
        return False

    def _resolve_stdlib_path_call(self, call: ast.Call, owner: ast.AST, *, strict: bool) -> tuple[str, str] | None:
        """Resolve a call to (stdlib_module, func_name) or ('local', name), or None/ValueError."""
        func = call.func
        # Form 1: <root>.path.<attr>(...)
        if (
            isinstance(func, ast.Attribute)
            and isinstance(func.value, ast.Attribute)
            and func.value.attr == 'path'
            and isinstance(func.value.value, ast.Name)
        ):
            root = func.value.value.id
            attr = func.attr
            if root in ('self', 'cls'):
                return ('local', attr)
            kind, binding = self._binding_for_symbol(root, owner, call)
            if kind in ('local', 'module') and isinstance(binding, ast.ClassDef):
                return ('local', attr)
            if kind in ('local', 'module') and isinstance(binding, ast.Import):
                alias = next((a for a in binding.names if (a.asname or a.name.split('.')[0]) == root), None)
                if alias is not None and alias.name in ('os', 'os.path'):
                    if self._has_attr_mutation(root, ('path', attr)):
                        if strict:
                            raise ValueError('path provider attribute is visibly modified')
                        return None
                    return ('os.path', attr)
            if strict:
                raise ValueError('path provider binding is unverified')
            return None

        # Form 2: <mod>.<attr>(...)
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            root = func.value.id
            attr = func.attr
            if root in ('self', 'cls'):
                return ('local', attr)
            kind, binding = self._binding_for_symbol(root, owner, call)
            if kind in ('local', 'module') and isinstance(
                binding, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
            ):
                return ('local', attr)
            if kind == 'local' and self._is_local_class_instance(root, owner):
                return ('local', attr)
            if kind == 'module' and self._is_local_class_instance(root, self.tree):
                return ('local', attr)
            if kind in ('local', 'module') and isinstance(binding, ast.Import):
                alias = next((a for a in binding.names if (a.asname or a.name.split('.')[0]) == root), None)
                if alias is not None:
                    if alias.name in ('posixpath', 'ntpath') and (alias.asname == root or alias.asname is None):
                        if self._has_attr_mutation(root, (attr,)):
                            if strict:
                                raise ValueError('path provider attribute is visibly modified')
                            return None
                        return (alias.name, attr)
                    if alias.name == 'os.path' and alias.asname == root:
                        if self._has_attr_mutation(root, (attr,)):
                            if strict:
                                raise ValueError('path provider attribute is visibly modified')
                            return None
                        return ('os.path', attr)
            if kind in ('local', 'module') and isinstance(binding, ast.ImportFrom):
                if binding.level == 0 and binding.module == 'os':
                    alias = next((a for a in binding.names if (a.asname or a.name) == root), None)
                    if alias is not None and alias.name == 'path':
                        if self._has_attr_mutation(root, (attr,)):
                            if strict:
                                raise ValueError('path provider attribute is visibly modified')
                            return None
                        return ('os.path', attr)
            if strict:
                raise ValueError('path provider binding is unverified')
            return None

        # Form 3: <name>(...)
        if isinstance(func, ast.Name):
            name = func.id
            kind, binding = self._binding_for_symbol(name, owner, call)
            if kind in ('local', 'module') and isinstance(
                binding, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
            ):
                return ('local', name)
            if kind in ('local', 'module') and isinstance(binding, ast.ImportFrom):
                if binding.level == 0 and binding.module in STDLIB_PATH_MODULES:
                    alias = next((a for a in binding.names if (a.asname or a.name) == name), None)
                    if alias is not None:
                        return (binding.module, alias.name)
            if strict:
                raise ValueError('path provider import is unverified')
            return None

        if strict:
            raise ValueError('unsupported path provider expression')
        return None

    def _is_sep_expr(self, expr: ast.AST, owner: ast.AST) -> bool:
        if _is_sep_literal(expr):
            return True
        # <os>.path.sep / <os>.path.altsep
        if (
            isinstance(expr, ast.Attribute)
            and expr.attr in ('sep', 'altsep')
            and isinstance(expr.value, ast.Attribute)
            and expr.value.attr == 'path'
            and isinstance(expr.value.value, ast.Name)
        ):
            root = expr.value.value.id
            try:
                kind, binding = self._binding_for_symbol(root, owner, expr)
            except ValueError:
                return False
            if kind in ('local', 'module') and isinstance(binding, ast.Import):
                alias = next((a for a in binding.names if (a.asname or a.name.split('.')[0]) == root), None)
                if alias is not None and alias.name in ('os', 'os.path'):
                    return True
            return False
        # <os|path|posixpath|ntpath>.sep / altsep
        if isinstance(expr, ast.Attribute) and expr.attr in ('sep', 'altsep') and isinstance(expr.value, ast.Name):
            root = expr.value.id
            try:
                kind, binding = self._binding_for_symbol(root, owner, expr)
            except ValueError:
                return False
            if kind in ('local', 'module') and isinstance(binding, ast.Import):
                alias = next((a for a in binding.names if (a.asname or a.name.split('.')[0]) == root), None)
                if alias is not None and alias.name in ('os', 'os.path', 'posixpath', 'ntpath'):
                    return True
            if kind in ('local', 'module') and isinstance(binding, ast.ImportFrom):
                if binding.level == 0 and binding.module == 'os':
                    alias = next((a for a in binding.names if (a.asname or a.name) == root), None)
                    if alias is not None and alias.name == 'path':
                        return True
            return False
        # from os|os.path|posixpath|ntpath import sep [as ...]
        if isinstance(expr, ast.Name):
            try:
                kind, binding = self._binding_for_symbol(expr.id, owner, expr)
            except ValueError:
                return False
            if kind in ('local', 'module') and isinstance(binding, ast.ImportFrom):
                if binding.level == 0 and binding.module in ('os', 'os.path', 'posixpath', 'ntpath'):
                    alias = next((a for a in binding.names if (a.asname or a.name) == expr.id), None)
                    if alias is not None and alias.name in ('sep', 'altsep'):
                        return True
        return False

    def _is_sep_terminated_expr(self, expr: ast.AST, owner: ast.AST) -> bool:
        if _is_trailing_sep_literal(expr):
            return True
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
            if self._is_sep_expr(expr.right, owner) or _is_trailing_sep_literal(expr.right):
                return True
        if isinstance(expr, ast.JoinedStr) and expr.values:
            last = expr.values[-1]
            if isinstance(last, ast.Constant) and _is_trailing_sep_literal(last):
                return True
            if isinstance(last, ast.FormattedValue) and self._is_sep_expr(last.value, owner):
                return True
        if isinstance(expr, ast.Call):
            try:
                resolved = self._resolve_stdlib_path_call(expr, owner, strict=False)
            except ValueError:
                resolved = None
            if resolved and resolved[0] in STDLIB_PATH_MODULES:
                if resolved[1] == 'join' and expr.args:
                    last = expr.args[-1]
                    if self._is_sep_expr(last, owner) or self._is_sep_terminated_expr(last, owner):
                        return True
                    if len(expr.args) >= 2 and isinstance(last, ast.Constant) and last.value == '':
                        return True
                elif resolved[1] == 'normcase' and len(expr.args) == 1 and not expr.keywords:
                    return self._is_sep_terminated_expr(expr.args[0], owner)
        return False

    def _is_pathlib_resolve(self, expr: ast.AST, owner: ast.AST) -> bool:
        """Recognize str(Path(...).resolve()) or os.fspath(Path(...).resolve())."""
        if not (isinstance(expr, ast.Call) and len(expr.args) == 1 and not expr.keywords):
            return False
        inner = None
        if isinstance(expr.func, ast.Name) and expr.func.id == 'str':
            try:
                kind, _ = self._binding_for_symbol('str', owner, expr)
            except ValueError:
                return False
            if kind == 'missing':
                inner = expr.args[0]
        elif isinstance(expr.func, ast.Name):
            try:
                kind, binding = self._binding_for_symbol(expr.func.id, owner, expr)
            except ValueError:
                return False
            if kind in ('local', 'module') and isinstance(binding, ast.ImportFrom):
                if binding.level == 0 and binding.module == 'os':
                    alias = next((a for a in binding.names if (a.asname or a.name) == expr.func.id), None)
                    if alias is not None and alias.name == 'fspath':
                        inner = expr.args[0]
        elif (
            isinstance(expr.func, ast.Attribute)
            and expr.func.attr == 'fspath'
            and isinstance(expr.func.value, ast.Name)
        ):
            root = expr.func.value.id
            try:
                kind, binding = self._binding_for_symbol(root, owner, expr)
            except ValueError:
                return False
            if kind in ('local', 'module') and isinstance(binding, ast.Import):
                alias = next((a for a in binding.names if (a.asname or a.name.split('.')[0]) == root), None)
                if alias is not None and alias.name in ('os', 'os.path') and (alias.name == 'os' or alias.asname is None):
                    inner = expr.args[0]
        if inner is None:
            return False
        if not (isinstance(inner, ast.Call) and isinstance(inner.func, ast.Attribute) and inner.func.attr == 'resolve'):
            return False
        target = inner.func.value
        if isinstance(target, ast.Call):
            if isinstance(target.func, ast.Name):
                try:
                    kind, binding = self._binding_for_symbol(target.func.id, owner, target)
                except ValueError:
                    return False
                if kind in ('local', 'module') and isinstance(binding, ast.ImportFrom):
                    if binding.level == 0 and binding.module == 'pathlib':
                        alias = next((a for a in binding.names if (a.asname or a.name) == target.func.id), None)
                        return alias is not None and alias.name in ('Path', 'PosixPath', 'WindowsPath')
            elif isinstance(target.func, ast.Attribute) and isinstance(target.func.value, ast.Name):
                if target.func.attr in ('Path', 'PosixPath', 'WindowsPath'):
                    root = target.func.value.id
                    try:
                        kind, binding = self._binding_for_symbol(root, owner, target)
                    except ValueError:
                        return False
                    if kind in ('local', 'module') and isinstance(binding, ast.Import):
                        alias = next((a for a in binding.names if (a.asname or a.name.split('.')[0]) == root), None)
                        return alias is not None and alias.name == 'pathlib'
        return False

    def _is_nonsep_os_const(self, expr: ast.AST, owner: ast.AST) -> bool:
        if isinstance(expr, ast.Name):
            try:
                kind, binding = self._binding_for_symbol(expr.id, owner, expr)
            except ValueError:
                return False
            if kind in ('local', 'module') and isinstance(binding, ast.ImportFrom):
                if binding.level == 0 and binding.module in ('os', 'os.path', 'posixpath', 'ntpath'):
                    alias = next((a for a in binding.names if (a.asname or a.name) == expr.id), None)
                    return alias is not None and alias.name in ('curdir', 'extsep')
        return False

    def _classify_value_expr(self, expr: ast.AST, owner: ast.AST) -> str:
        """Classify a direct expression: 'sep-terminated' | 'stripped-path' | 'joined-path' | 'other'."""
        if self._is_sep_terminated_expr(expr, owner):
            return 'sep-terminated'
        if _is_nonroot_path_literal(expr):
            return 'stripped-path'
        if self._is_pathlib_resolve(expr, owner):
            return 'stripped-path'
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
            if self._classify_value_expr(expr.left, owner) == 'stripped-path':
                if isinstance(expr.right, ast.Constant) and isinstance(expr.right.value, str) and not (
                    expr.right.value.endswith('/') or expr.right.value.endswith('\\')
                ):
                    return 'stripped-path'
                if self._is_nonsep_os_const(expr.right, owner):
                    return 'stripped-path'
        if isinstance(expr, ast.Call):
            try:
                resolved = self._resolve_stdlib_path_call(expr, owner, strict=False)
            except ValueError:
                resolved = None
            if resolved and resolved[0] in STDLIB_PATH_MODULES:
                if resolved[1] in PATH_NORMALIZERS:
                    return 'stripped-path'
                if resolved[1] == 'normcase' and len(expr.args) == 1 and not expr.keywords:
                    return self._classify_value_expr(expr.args[0], owner)
                if resolved[1] == 'join' and expr.args and not any(isinstance(a, ast.Starred) for a in expr.args):
                    last = expr.args[-1]
                    if (
                        isinstance(last, ast.Constant)
                        and isinstance(last.value, str)
                        and last.value
                        and not last.value.endswith('/')
                        and not last.value.endswith('\\')
                    ):
                        return 'stripped-path'
                    return 'joined-path'
        return 'other'

    def _is_not_endswith_sep(self, test: ast.AST, var_name: str, owner: ast.AST) -> bool:
        if not (isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not)):
            return False
        call = test.operand
        if not (
            isinstance(call, ast.Call)
            and isinstance(call.func, ast.Attribute)
            and call.func.attr == 'endswith'
            and isinstance(call.func.value, ast.Name)
            and call.func.value.id == var_name
            and len(call.args) == 1
        ):
            return False
        arg = call.args[0]
        return self._is_sep_expr(arg, owner) or (
            isinstance(arg, ast.Tuple) and any(self._is_sep_expr(e, owner) for e in arg.elts)
        )

    def _stmt_chain(self, node: ast.AST, owner: ast.AST) -> list[tuple[ast.AST, str, list[ast.stmt], ast.stmt]]:
        """Return [(parent_node, field_name, block_stmts, containing_stmt), ...] outer to inner."""
        chain: list[tuple[ast.AST, str, list[ast.stmt], ast.stmt]] = []
        cur = node
        while cur is not None and cur is not owner:
            parent = self.parents.get(cur)
            if parent is None:
                break
            if isinstance(cur, ast.stmt):
                for field in ('body', 'orelse', 'finalbody'):
                    stmts = getattr(parent, field, None)
                    if isinstance(stmts, list) and cur in stmts:
                        chain.append((parent, field, stmts, cur))
                        break
            cur = parent
        chain.reverse()
        return chain

    def _header_writes_name(self, stmt: ast.AST, name: str) -> bool:
        if isinstance(stmt, (ast.For, ast.AsyncFor)):
            return self._expr_writes_name(stmt.target, name)
        if isinstance(stmt, (ast.With, ast.AsyncWith)):
            return any(
                item.optional_vars is not None and self._expr_writes_name(item.optional_vars, name)
                for item in stmt.items
            )
        if isinstance(stmt, ast.ExceptHandler):
            return stmt.name == name
        if isinstance(stmt, (ast.If, ast.While)):
            return self._expr_writes_name(stmt.test, name)
        if isinstance(stmt, ast.match_case):
            return self._expr_writes_name(stmt.pattern, name) or (
                stmt.guard is not None and self._expr_writes_name(stmt.guard, name)
            )
        return False

    @staticmethod
    def _expr_writes_name(expr: ast.AST, name: str) -> bool:
        for child in ast.walk(expr):
            if isinstance(child, ast.Name) and child.id == name and isinstance(child.ctx, (ast.Store, ast.Del)):
                return True
            if isinstance(child, ast.MatchAs) and child.name == name:
                return True
            if isinstance(child, ast.MatchStar) and child.name == name:
                return True
            if isinstance(child, ast.MatchMapping) and child.rest == name:
                return True
        return False

    def _classify_operand(self, expr: ast.AST, call: ast.Call, owner: ast.AST) -> str:
        """Classify a commonprefix operand at `call` within `owner`."""
        direct = self._classify_value_expr(expr, owner)
        if direct != 'other':
            return direct
        if not isinstance(expr, ast.Name):
            return 'unknown'

        name = expr.id
        # If bound by a surrounding comprehension or lambda parameter, never inherit outer state.
        if name in self._enclosing_comp_names(call, owner):
            return 'unknown'
        if isinstance(owner, ast.Lambda) and name in _param_names(owner):
            return 'param-unmodified'

        state = 'param-unmodified' if name in _param_names(owner) else 'unknown'
        for parent, field, stmts, active_stmt in self._stmt_chain(call, owner):
            # Apply statements in Try.body before Try.orelse; invalidate on Try.finalbody if Try writes `name`.
            if isinstance(parent, ast.Try) or (hasattr(ast, 'TryStar') and isinstance(parent, ast.TryStar)):
                if field == 'orelse':
                    for s in parent.body:
                        state = self._apply_stmt_to_var(s, name, state, owner)
                elif field == 'finalbody':
                    if self._writes_name(parent.body, name) or any(
                        h.name == name or self._writes_name(h.body, name) for h in parent.handlers
                    ) or self._writes_name(parent.orelse, name):
                        state = 'reassigned-unknown'
            # Apply statement header bindings (for target, with as, except as, walrus in test, match case).
            if self._header_writes_name(parent, name):
                state = 'reassigned-unknown'
            # Apply preceding sibling statements in this block.
            active_idx = stmts.index(active_stmt)
            for stmt in stmts[:active_idx]:
                state = self._apply_stmt_to_var(stmt, name, state, owner)
            # Loop back-edge guard: if an enclosing loop mutates `name` after active_stmt, stay conservative.
            if isinstance(parent, (ast.For, ast.AsyncFor, ast.While)) and field == 'body':
                if self._writes_name(stmts[active_idx + 1:], name) or self._writes_name(parent.orelse, name):
                    state = 'reassigned-unknown'
        return state

    def _apply_stmt_to_var(self, stmt: ast.stmt, name: str, state: str, owner: ast.AST) -> str:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name) and stmt.targets[0].id == name:
            if (
                isinstance(stmt.value, ast.Call)
                and len(stmt.value.args) == 1
                and not stmt.value.keywords
                and isinstance(stmt.value.args[0], ast.Name)
                and stmt.value.args[0].id == name
            ):
                try:
                    resolved = self._resolve_stdlib_path_call(stmt.value, owner, strict=False)
                except ValueError:
                    resolved = None
                if resolved and resolved[0] in STDLIB_PATH_MODULES and resolved[1] == 'normcase':
                    return state
            cls = self._classify_value_expr(stmt.value, owner)
            if cls in ('sep-terminated', 'stripped-path', 'joined-path'):
                return cls
            return 'reassigned-unknown'
        if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.target.id == name and stmt.value is not None:
            cls = self._classify_value_expr(stmt.value, owner)
            if cls in ('sep-terminated', 'stripped-path', 'joined-path'):
                return cls
            return 'reassigned-unknown'
        if isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Name) and stmt.target.id == name:
            if isinstance(stmt.op, ast.Add) and self._is_sep_expr(stmt.value, owner):
                return 'sep-terminated'
            return 'reassigned-unknown'
        if isinstance(stmt, ast.If):
            if self._is_not_endswith_sep(stmt.test, name, owner):
                # Case A: early-exit guard (`if not base.endswith(os.sep): return/raise`)
                if _always_exits(stmt.body):
                    if not stmt.orelse:
                        return 'sep-terminated'
                    e_state = 'sep-terminated'
                    for s in stmt.orelse:
                        e_state = self._apply_stmt_to_var(s, name, e_state, owner)
                    return e_state
                # Case B: separator-appending guard — evaluate ALL statements in body and orelse!
                b_state = state
                for s in stmt.body:
                    b_state = self._apply_stmt_to_var(s, name, b_state, owner)
                e_state = 'sep-terminated'
                for s in stmt.orelse:
                    e_state = self._apply_stmt_to_var(s, name, e_state, owner)
                if b_state == 'sep-terminated' and e_state == 'sep-terminated':
                    return 'sep-terminated'
                if b_state == 'stripped-path' and e_state == 'stripped-path':
                    return 'stripped-path'
                return 'reassigned-unknown'
            body_touched = self._writes_name(stmt.body, name)
            else_touched = self._writes_name(stmt.orelse, name)
            if body_touched and else_touched:
                b_state = state
                for s in stmt.body:
                    b_state = self._apply_stmt_to_var(s, name, b_state, owner)
                e_state = state
                for s in stmt.orelse:
                    e_state = self._apply_stmt_to_var(s, name, e_state, owner)
                if b_state == e_state and b_state in ('sep-terminated', 'stripped-path', 'joined-path'):
                    return b_state
                return 'reassigned-unknown'
            if body_touched or else_touched:
                return 'reassigned-unknown'
            return state
        if self._writes_name([stmt], name):
            return 'reassigned-unknown'
        return state

    @staticmethod
    def _writes_name(stmts: list[ast.stmt], name: str) -> bool:
        pending: list[ast.AST] = list(stmts)
        while pending:
            node = pending.pop()
            if isinstance(node, ast.Name) and node.id == name and isinstance(node.ctx, (ast.Store, ast.Del)):
                return True
            if isinstance(node, ast.ExceptHandler) and node.name == name:
                return True
            if isinstance(node, ast.MatchAs) and node.name == name:
                return True
            if isinstance(node, ast.MatchStar) and node.name == name:
                return True
            if isinstance(node, ast.MatchMapping) and node.rest == name:
                return True
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                pending.extend(ast.iter_child_nodes(node))
        return False

    def _mutated_between(self, owner: ast.AST, name: str, start_pos: tuple[int, int], end_pos: tuple[int, int]) -> bool:
        for node in _scope_nodes(owner):
            is_write = (
                (isinstance(node, ast.Name) and node.id == name and isinstance(node.ctx, (ast.Store, ast.Del)))
                or (isinstance(node, ast.ExceptHandler) and node.name == name)
                or (isinstance(node, ast.MatchAs) and node.name == name)
                or (isinstance(node, ast.MatchStar) and node.name == name)
                or (isinstance(node, ast.MatchMapping) and node.rest == name)
            )
            if is_write:
                pos = _node_start(node)
                if start_pos < pos < end_pos:
                    return True
        return False

    def _extract_containment_candidates(self, call: ast.Call, owner: ast.AST):
        """Return list of (base_expr, other_expr, compare_node, assign_stmt, ambiguous_err) in forward order."""
        # Support positional `commonprefix([a, b])` or keyword `commonprefix(m=[a, b])`
        if len(call.args) == 1 and not call.keywords:
            container = call.args[0]
        elif not call.args and len(call.keywords) == 1 and call.keywords[0].arg == 'm':
            container = call.keywords[0].value
        else:
            return []
        if not isinstance(container, (ast.List, ast.Tuple)) or len(container.elts) != 2:
            return []
        e0, e1 = container.elts
        if isinstance(e0, ast.Starred) or isinstance(e1, ast.Starred):
            return []
        if ast.dump(e0) == ast.dump(e1):
            return []

        # Form 1: direct comparison: commonprefix([a, b]) == a / != a
        parent = self.parents.get(call)
        if isinstance(parent, ast.Compare) and len(parent.ops) == 1 and isinstance(parent.ops[0], (ast.Eq, ast.NotEq)):
            if parent.left is call:
                other_side = parent.comparators[0]
            elif parent.comparators[0] is call:
                other_side = parent.left
            else:
                other_side = None
            if other_side is not None:
                if _same_operand(other_side, e0):
                    return [(e0, e1, parent, None, None)]
                if _same_operand(other_side, e1):
                    return [(e1, e0, parent, None, None)]

        # Form 2: assigned single local variable compared later in scope (including same-line `;`)
        var_name = None
        if (
            isinstance(parent, ast.Assign)
            and parent.value is call
            and len(parent.targets) == 1
            and isinstance(parent.targets[0], ast.Name)
        ):
            var_name = parent.targets[0].id
        elif (
            isinstance(parent, ast.AnnAssign)
            and parent.value is call
            and isinstance(parent.target, ast.Name)
        ):
            var_name = parent.target.id

        if var_name is None:
            return []

        call_end = _node_end(parent)
        matches = []
        for node in sorted(
            (n for n in _scope_nodes(owner) if isinstance(n, ast.Compare)),
            key=_node_start,
        ):
            if len(node.ops) != 1 or not isinstance(node.ops[0], (ast.Eq, ast.NotEq)):
                continue
            if _node_start(node) <= call_end:
                continue
            left, right = node.left, node.comparators[0]
            other_side = None
            if isinstance(left, ast.Name) and left.id == var_name:
                other_side = right
            elif isinstance(right, ast.Name) and right.id == var_name:
                other_side = left
            if other_side is None:
                continue
            if _same_operand(other_side, e0):
                matches.append((e0, e1, node))
            elif _same_operand(other_side, e1):
                matches.append((e1, e0, node))

        if not matches:
            return []

        rebound_var = len(_bindings(owner, var_name)) != 1
        results = []
        for base_expr, other_expr, cmp_node in matches:
            err = None
            if rebound_var:
                err = 'commonprefix result variable has ambiguous or rebound identity'
            elif isinstance(base_expr, ast.Name) and self._mutated_between(
                owner, base_expr.id, call_end, _node_start(cmp_node)
            ):
                err = 'base path binding changed between commonprefix and comparison'
            results.append((base_expr, other_expr, cmp_node, parent, err))
        return results

    def prove(self, call: ast.Call) -> str | None:
        owner = self._enclosing_owner(call)
        candidates = self._extract_containment_candidates(call, owner)
        if not candidates:
            return None

        # Locally defined custom functions/classes/methods stay quiet even in dynamic/rebound scopes.
        if self._is_definitely_local_call(call, owner):
            return None

        # Check dynamic environment before attributing any stdlib containment candidate.
        self._check_dynamic_environment(owner)

        resolved = self._resolve_stdlib_path_call(call, owner, strict=True)
        if resolved is None or resolved[0] == 'local':
            return None
        module_name, func_name = resolved
        if module_name not in STDLIB_PATH_MODULES or func_name != 'commonprefix':
            raise ValueError('path containment provider is unsupported')

        deferred_error = None
        for base_expr, other_expr, _cmp_node, _assign_stmt, err in candidates:
            if err is not None:
                if deferred_error is None:
                    deferred_error = err
                continue
            base_cls = self._classify_operand(base_expr, call, owner)
            if base_cls in ('sep-terminated', 'reassigned-unknown'):
                continue
            other_cls = self._classify_operand(other_expr, call, owner)

            if base_cls == 'stripped-path':
                return f'{module_name}.commonprefix'
            if base_cls == 'param-unmodified' and other_cls in ('stripped-path', 'joined-path'):
                return f'{module_name}.commonprefix'

        if deferred_error is not None:
            raise ValueError(deferred_error)
        return None

    def verify(self) -> None:
        if self.path.read_bytes() != self.source:
            raise ValueError('path containment source changed during verification')
        if time.monotonic() >= self.deadline:
            raise TimeoutError('path containment verification deadline exceeded')


def _is_commonprefix_candidate(match: dict) -> bool:
    if match.get('ruleId') != RULE:
        return False
    meta = match.get('metaVariables', {})
    return (
        'CP_ARGS' in meta.get('multi', {})
        or 'CP_MOD' in meta.get('single', {})
        or 'CP_ITEMS' in meta.get('single', {})
    )


def filter_candidates(matches: list[dict], timeout: float) -> tuple[list[dict], list[str]]:
    """Filter only added commonprefix candidates; retain independent findings on error."""
    deadline = time.monotonic() + timeout
    proofs: dict[Path, PathContainmentProof] = {}
    result: list[dict] = []
    errors: list[str] = []
    for match in matches:
        if not _is_commonprefix_candidate(match):
            result.append(match)
            continue
        try:
            if time.monotonic() >= deadline:
                raise TimeoutError('path containment verification deadline exceeded')
            path = checked_target(Path(match['file']))
            if path not in proofs:
                source = path.read_bytes()
                if len(source) > MAX_SOURCE:
                    raise ValueError('path containment source exceeds verification bound')
                proofs[path] = PathContainmentProof(path, source, deadline)
            proof = proofs[path]
            offsets = match['range']['byteOffset']
            if proof.source[offsets['start']:offsets['end']].decode('utf8') != match['text']:
                raise ValueError('path containment candidate changed after native matching')
            target_span = (offsets['start'], offsets['end'])
            calls = [
                n for n in ast.walk(proof.tree)
                if isinstance(n, ast.Call) and _node_span(n, proof.starts) == target_span
            ]
            if len(calls) != 1:
                raise ValueError('path containment candidate syntax does not identify one call')
            provider = proof.prove(calls[0])
            proof.verify()
            if provider is not None:
                match['verification'] = {
                    'stage': 'python-commonprefix-containment',
                    'provider': provider,
                    'mechanism': 'sibling-prefix-path-containment',
                }
                result.append(match)
        except (OSError, ValueError, SyntaxError, TimeoutError) as error:
            errors.append(f"{match['file']}:{match['range']['start']['line'] + 1}: {error}")
    return result, errors


def diagnostic_rule(document: dict, verification: dict) -> dict:
    result = dict(document)
    provider = verification.get('provider', 'os.path.commonprefix')
    result['causalWhy'] = (
        f'{provider}() compares strings character-by-character rather than by '
        'directory component. A sibling path sharing the base directory prefix '
        '(for example, /base_sibling/file against /base) matches the prefix '
        'comparison and bypasses directory containment.'
    )
    result['prescribedFix'] = {
        'guidance': (
            'Replace os.path.commonprefix([base, target]) with '
            'os.path.commonpath([base, target]) (handling ValueError when paths '
            'span different drives or mix absolute and relative paths) or use '
            'Path(target).resolve().is_relative_to(Path(base).resolve()). '
            'Preserve symlink-resolution, error-type and platform contracts. '
            'No automatic replacement is supplied.'
        )
    }
    return result
