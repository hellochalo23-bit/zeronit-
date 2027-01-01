"""Bounded Python AST proof for safe PyYAML loader subclasses and aliases.

Filters false positives from `learned-unsafe-deserialization-python` ONLY when
a `yaml.load`/`yaml.load_all` call passes a `Loader` argument that is proven to
resolve to an unmodified PyYAML safe base (`SafeLoader`, `CSafeLoader`,
`BaseLoader`, `CBaseLoader`) or a same-file subclass thereof with either no
extra constructors or strictly validated mapping-delegation constructors.

All `pickle.load`/`pickle.loads` findings and all unproven, unsafe, shadowed,
mutated, or dynamic `yaml.load*` findings are retained. Operational failures
(oversized source, source change during verification, deadline expiry) retain
the candidate and report explicit incomplete status.
"""
from __future__ import annotations

import ast
from pathlib import Path
import time
import warnings

from .filesystem_boundary import checked_target
from .ownership_limits import MAX_SOURCE

RULE = 'learned-unsafe-deserialization-python'
SAFE_YAML_BASES = frozenset({'SafeLoader', 'CSafeLoader', 'BaseLoader', 'CBaseLoader'})
YAML_MAPPING_TAG = 'tag:yaml.org,2002:map'
DYNAMIC_CALLS = frozenset({'eval', 'exec', 'globals', 'locals', '__import__'})
SAFE_CALLBACK_BUILTINS = frozenset({
    'set', 'list', 'dict', 'tuple', 'frozenset', 'len', 'str', 'repr',
    'isinstance', 'type', 'bool', 'int', 'float',
    'ValueError', 'KeyError', 'TypeError', 'RuntimeError',
})
SAFE_LOADER_READ_METHODS = frozenset({
    'construct_object', 'construct_scalar', 'construct_sequence', 'flatten_mapping',
})
SAFE_CONTAINER_METHODS = frozenset({'add', 'append'})
SCOPES = (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
MAX_INHERITANCE_DEPTH = 4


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


def _node_pos(node: ast.AST) -> tuple[int, int]:
    return (getattr(node, 'lineno', 0), getattr(node, 'col_offset', 0))


def _attr_chain(node: ast.AST) -> tuple[str, ...] | None:
    parts: list[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        parts.reverse()
        return tuple(parts)
    return None


def _scope_nodes(scope: ast.AST):
    body = getattr(scope, 'body', None)
    if isinstance(body, list):
        pending = list(body)
    elif isinstance(body, ast.AST):
        pending = [body]
    else:
        return
    idx = 0
    while idx < len(pending):
        node = pending[idx]
        idx += 1
        yield node
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            pending.extend(ast.iter_child_nodes(node))


def _param_names(scope: ast.AST) -> set[str]:
    args = getattr(scope, 'args', None)
    if not isinstance(args, ast.arguments):
        return set()
    return {a.arg for a in ast.walk(args) if isinstance(a, ast.arg)}


def _bindings(scope: ast.AST, name: str) -> list[ast.AST]:
    out: list[ast.AST] = []
    for node in _scope_nodes(scope):
        if isinstance(node, ast.Name) and node.id == name and isinstance(node.ctx, (ast.Store, ast.Del)):
            out.append(node)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name == name:
            out.append(node)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                if (alias.asname or alias.name.split('.')[0]) == name:
                    out.append(node)
        elif isinstance(node, ast.ExceptHandler) and node.name == name:
            out.append(node)
    return out


class YamlLoaderProof:
    def __init__(self, path: Path, source: bytes, deadline: float):
        self.path = path
        self.source = source
        self.deadline = deadline
        self.starts = _line_starts(source)
        text = source.decode('utf-8-sig')
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', SyntaxWarning)
            self.tree = ast.parse(text, filename=str(path))
        self.parents: dict[ast.AST, ast.AST] = {}
        for node in ast.walk(self.tree):
            if time.monotonic() >= deadline:
                raise TimeoutError('yaml loader verification deadline exceeded')
            for child in ast.iter_child_nodes(node):
                self.parents[child] = node

    def _enclosing_owner(self, node: ast.AST) -> ast.AST:
        cur = self.parents.get(node)
        while cur is not None:
            if isinstance(cur, SCOPES):
                return cur
            cur = self.parents.get(cur)
        return self.tree

    def _lexical_chain(self, scope: ast.AST) -> list[ast.AST]:
        """Return lexical scopes from `scope` outward (skipping ClassDef for nested functions)."""
        chain: list[ast.AST] = []
        in_fn = isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda))
        cur: ast.AST | None = scope
        while cur is not None:
            if isinstance(cur, ast.ClassDef) and in_fn:
                cur = self.parents.get(cur)
                continue
            if isinstance(cur, SCOPES):
                chain.append(cur)
                if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                    in_fn = True
            cur = self.parents.get(cur)
        return chain

    def _is_dynamic_or_mutated_env(self, owner: ast.AST) -> bool:
        scopes = self._lexical_chain(owner)
        if self.tree not in scopes:
            scopes.append(self.tree)
        sys_aliases: set[str] = set()
        importlib_aliases: set[str] = set()
        for node in _scope_nodes(self.tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    local = a.asname or a.name.split('.')[0]
                    if a.name == 'sys':
                        sys_aliases.add(local)
                    elif a.name == 'importlib':
                        importlib_aliases.add(local)
            elif isinstance(node, ast.ImportFrom):
                if any(a.name == '*' for a in node.names):
                    return True
                if node.module == 'sys' and any(a.name == 'modules' for a in node.names):
                    return True
                if node.module == 'importlib' and any(a.name == 'import_module' for a in node.names):
                    return True
        for scope in scopes:
            for node in _scope_nodes(scope):
                if isinstance(node, ast.ImportFrom) and any(a.name == '*' for a in node.names):
                    return True
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in DYNAMIC_CALLS:
                    return True
                if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                    if node.value.id in sys_aliases and node.attr == 'modules':
                        return True
                    if node.value.id in importlib_aliases and node.attr == 'import_module':
                        return True
        return False

    def _resolve_single_binding(self, name: str, scope: ast.AST) -> tuple[ast.AST, ast.AST] | None:
        """Resolve `name` lexically to (defining_scope, single_binding_node), or None if ambiguous/missing."""
        for cur in self._lexical_chain(scope):
            if cur is not self.tree and name in _param_names(cur):
                return None
            found = _bindings(cur, name)
            if not found:
                continue
            if len(found) != 1:
                return None
            # Reject global/nonlocal rebinding in other scopes for module-level names.
            if cur is self.tree:
                for fn in ast.walk(self.tree):
                    if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        if any(isinstance(n, ast.Global) and name in n.names for n in _scope_nodes(fn)):
                            return None
            return cur, found[0]
        return None

    def _has_yaml_provider_mutation(self, chain: tuple[str, ...]) -> bool:
        """Return True if any prefix/child attribute of a PyYAML provider chain is written/deleted or registered on."""
        root = chain[0]
        mutator_methods = ('add_constructor', 'add_multi_constructor', 'add_implicit_resolver', 'add_path_resolver')
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)):
                ac = _attr_chain(node)
                if ac is not None and ac[0] == root:
                    plen = min(len(ac), len(chain))
                    if ac[:plen] == chain[:plen]:
                        return True
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in mutator_methods
            ):
                ac = _attr_chain(node.func.value)
                if ac is not None and ac[0] == root:
                    plen = min(len(ac), len(chain))
                    if ac[:plen] == chain[:plen]:
                        return True
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id in ('setattr', 'delattr')
                and node.args
            ):
                ac = _attr_chain(node.args[0])
                if ac is not None and ac[0] == root:
                    return True
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == root and node.attr == '__dict__':
                return True
        return False

    def _is_genuine_yaml_module(self, name: str, scope: ast.AST) -> bool:
        resolved = self._resolve_single_binding(name, scope)
        if resolved is None:
            return False
        _, node = resolved
        if isinstance(node, ast.Import):
            alias = next((a for a in node.names if (a.asname or a.name.split('.')[0]) == name), None)
            if alias is not None and alias.name == 'yaml':
                return not self._has_yaml_provider_mutation((name,))
        return False

    def _is_genuine_safe_base(self, expr: ast.AST, scope: ast.AST) -> bool:
        chain = _attr_chain(expr)
        if chain is None:
            return False
        if len(chain) == 2 and chain[1] in SAFE_YAML_BASES:
            if not self._is_genuine_yaml_module(chain[0], scope):
                return False
            return not self._has_yaml_provider_mutation(chain)
        if len(chain) == 1:
            resolved = self._resolve_single_binding(chain[0], scope)
            if resolved is None:
                return False
            _, node = resolved
            if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module == 'yaml':
                alias = next((a for a in node.names if (a.asname or a.name) == chain[0]), None)
                if alias is not None and alias.name in SAFE_YAML_BASES:
                    return not self._has_yaml_provider_mutation(chain)
        return False

    def _is_genuine_mapping_tag(self, expr: ast.AST, scope: ast.AST) -> bool:
        if isinstance(expr, ast.Constant) and expr.value == YAML_MAPPING_TAG:
            return True
        chain = _attr_chain(expr)
        if chain is None:
            return False
        if len(chain) == 4 and chain[1:] == ('resolver', 'BaseResolver', 'DEFAULT_MAPPING_TAG'):
            return self._is_genuine_yaml_module(chain[0], scope) and not self._has_yaml_provider_mutation(chain)
        if len(chain) == 2 and chain[1] == 'DEFAULT_MAPPING_TAG':
            resolved = self._resolve_single_binding(chain[0], scope)
            if resolved is None:
                return False
            _, node = resolved
            if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module == 'yaml.resolver':
                alias = next((a for a in node.names if (a.asname or a.name) == chain[0]), None)
                if alias is not None and alias.name == 'BaseResolver':
                    return not self._has_yaml_provider_mutation(chain)
        return False

    def _is_safe_construct_mapping_return(
        self,
        ret_expr: ast.AST,
        loader_param: str,
        node_param: str,
        deep_param: str | None,
        cb_scope: ast.FunctionDef,
    ) -> bool:
        if not isinstance(ret_expr, ast.Call):
            return False
        if not isinstance(ret_expr.func, ast.Attribute) or ret_expr.func.attr != 'construct_mapping':
            return False
        if not self._is_genuine_safe_base(ret_expr.func.value, cb_scope):
            return False
        if len(ret_expr.args) < 2 or len(ret_expr.args) > 3:
            return False
        if not (isinstance(ret_expr.args[0], ast.Name) and ret_expr.args[0].id == loader_param):
            return False
        if not (isinstance(ret_expr.args[1], ast.Name) and ret_expr.args[1].id == node_param):
            return False
        if len(ret_expr.args) == 3:
            arg2 = ret_expr.args[2]
            if not (
                (isinstance(arg2, ast.Constant) and isinstance(arg2.value, bool))
                or (deep_param is not None and isinstance(arg2, ast.Name) and arg2.id == deep_param)
            ):
                return False
        for kw in ret_expr.keywords:
            if kw.arg != 'deep':
                return False
            if not (
                (isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, bool))
                or (deep_param is not None and isinstance(kw.value, ast.Name) and kw.value.id == deep_param)
            ):
                return False
        return True

    def _is_safe_callback_call(
        self,
        call: ast.Call,
        loader_param: str,
        local_vars: set[str],
        cb_scope: ast.FunctionDef,
    ) -> bool:
        if isinstance(call.func, ast.Name):
            name = call.func.id
            if name in SAFE_CALLBACK_BUILTINS and self._resolve_single_binding(name, cb_scope) is None:
                return True
            return False
        if isinstance(call.func, ast.Attribute):
            recv = call.func.value
            attr = call.func.attr
            if isinstance(recv, ast.Name) and recv.id == loader_param and attr in SAFE_LOADER_READ_METHODS:
                return True
            if isinstance(recv, ast.Name) and recv.id in local_vars and attr in SAFE_CONTAINER_METHODS:
                return True
            if self._is_genuine_safe_base(recv, cb_scope) and attr in SAFE_LOADER_READ_METHODS | {'construct_mapping'}:
                return True
            chain = _attr_chain(call.func)
            if chain is not None and len(chain) >= 2 and self._is_genuine_yaml_module(chain[0], cb_scope):
                if chain[-1] in ('ConstructorError', 'YAMLError', 'MarkedYAMLError'):
                    return True
        return False

    def _is_safe_mapping_callback(self, cb_expr: ast.AST, scope: ast.AST) -> bool:
        if not isinstance(cb_expr, ast.Name):
            return False
        resolved = self._resolve_single_binding(cb_expr.id, scope)
        if resolved is None:
            return False
        _, fn = resolved
        if not isinstance(fn, ast.FunctionDef) or fn.decorator_list:
            return False
        if fn.args.vararg or fn.args.kwarg or fn.args.kwonlyargs:
            return False
        pos_args = [*fn.args.posonlyargs, *fn.args.args]
        if len(pos_args) not in (2, 3):
            return False
        loader_param = pos_args[0].arg
        node_param = pos_args[1].arg
        deep_param = pos_args[2].arg if len(pos_args) == 3 else None

        local_vars: set[str] = set()
        return_count = 0
        for node in _scope_nodes(fn):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                return False
            if isinstance(node, (ast.Global, ast.Nonlocal, ast.Import, ast.ImportFrom, ast.Delete, ast.Await, ast.Yield, ast.YieldFrom)):
                return False
            if isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)):
                return False
            if isinstance(node, ast.Subscript) and isinstance(node.ctx, (ast.Store, ast.Del)):
                return False
            if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
                if node.id in (loader_param, node_param, deep_param):
                    return False
                local_vars.add(node.id)
            if isinstance(node, ast.Return):
                return_count += 1
                if node.value is None or not self._is_safe_construct_mapping_return(
                    node.value, loader_param, node_param, deep_param, fn
                ):
                    return False
            elif isinstance(node, ast.Call):
                parent = self.parents.get(node)
                if isinstance(parent, ast.Return) and parent.value is node:
                    continue
                if not self._is_safe_callback_call(node, loader_param, local_vars, fn):
                    return False
        return return_count >= 1

    def _is_safe_loader_class(self, cls_name: str, def_scope: ast.AST, cls_node: ast.ClassDef, depth: int) -> bool:
        if depth > MAX_INHERITANCE_DEPTH:
            return False
        if cls_node.decorator_list or cls_node.keywords or len(cls_node.bases) != 1:
            return False
        # Body must contain only pass and/or docstring.
        for stmt in cls_node.body:
            if isinstance(stmt, ast.Pass):
                continue
            if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                continue
            return False

        # Base must be genuine PyYAML SafeLoader/CSafeLoader/BaseLoader/CBaseLoader or verified same-file safe subclass.
        base = cls_node.bases[0]
        if not self._is_genuine_safe_base(base, def_scope):
            if not isinstance(base, ast.Name) or base.id == cls_name:
                return False
            resolved_base = self._resolve_single_binding(base.id, def_scope)
            if resolved_base is None:
                return False
            b_scope, b_node = resolved_base
            if not isinstance(b_node, ast.ClassDef):
                return False
            if b_scope is def_scope and _node_pos(b_node) >= _node_pos(cls_node):
                return False
            if not self._is_safe_loader_class(base.id, b_scope, b_node, depth + 1):
                return False

        # Audit every reference to `cls_name` in `def_scope` (and module/functions if module-level).
        search_nodes = list(ast.walk(self.tree)) if def_scope is self.tree else list(_scope_nodes(def_scope))
        for node in search_nodes:
            if isinstance(node, ast.Name) and node.id == cls_name and isinstance(node.ctx, ast.Load):
                parent = self.parents.get(node)
                # Allowed: Loader=Cls or 2nd positional arg to genuine yaml.load / yaml.load_all
                if isinstance(parent, ast.keyword) and parent.arg == 'Loader' and parent.value is node:
                    call = self.parents.get(parent)
                    if (
                        isinstance(call, ast.Call)
                        and isinstance(call.func, ast.Attribute)
                        and call.func.attr in ('load', 'load_all')
                        and isinstance(call.func.value, ast.Name)
                        and self._is_genuine_yaml_module(call.func.value.id, self._enclosing_owner(call))
                    ):
                        continue
                if isinstance(parent, ast.Call) and len(parent.args) >= 2 and parent.args[1] is node:
                    if (
                        isinstance(parent.func, ast.Attribute)
                        and parent.func.attr in ('load', 'load_all')
                        and isinstance(parent.func.value, ast.Name)
                        and self._is_genuine_yaml_module(parent.func.value.id, self._enclosing_owner(parent))
                    ):
                        continue
                # Allowed: base class of another same-file ClassDef (checked if that subclass is used)
                if isinstance(parent, ast.ClassDef) and node in parent.bases:
                    continue
                # Allowed: Cls.add_constructor(DEFAULT_MAPPING_TAG, safe_callback)
                if isinstance(parent, ast.Attribute) and parent.value is node and parent.attr == 'add_constructor':
                    call = self.parents.get(parent)
                    if (
                        isinstance(call, ast.Call)
                        and call.func is parent
                        and len(call.args) == 2
                        and not call.keywords
                        and not any(isinstance(a, ast.Starred) for a in call.args)
                        and self._is_genuine_mapping_tag(call.args[0], self._enclosing_owner(call))
                        and self._is_safe_mapping_callback(call.args[1], self._enclosing_owner(call))
                    ):
                        continue
                # Any other reference (add_multi_constructor, attr write, escape to unknown helper, etc.) fails closed.
                return False
        return True

    def is_safe_call(self, call: ast.Call) -> bool:
        """Return True ONLY when `call` is proven to be a safe yaml.load/yaml.load_all invocation."""
        if not (isinstance(call.func, ast.Attribute) and call.func.attr in ('load', 'load_all')):
            return False
        if not isinstance(call.func.value, ast.Name):
            return False
        if any(kw.arg is None for kw in call.keywords) or any(isinstance(a, ast.Starred) for a in call.args):
            return False

        loader_kws = [kw.value for kw in call.keywords if kw.arg == 'Loader']
        if len(loader_kws) > 1:
            return False
        if loader_kws and len(call.args) >= 2:
            return False
        if loader_kws:
            loader_expr = loader_kws[0]
        elif len(call.args) == 2:
            loader_expr = call.args[1]
        else:
            return False

        owner = self._enclosing_owner(call)
        if self._is_dynamic_or_mutated_env(owner):
            return False
        if not self._is_genuine_yaml_module(call.func.value.id, owner):
            return False

        # Direct safe base (e.g. yaml.SafeLoader, SafeLoader alias)
        if self._is_genuine_safe_base(loader_expr, owner):
            return True

        if not isinstance(loader_expr, ast.Name):
            return False

        resolved = self._resolve_single_binding(loader_expr.id, owner)
        if resolved is None:
            return False
        def_scope, def_node = resolved

        # Alias assignment: MY_LOADER = yaml.SafeLoader
        if isinstance(def_node, ast.Name) and isinstance(def_node.ctx, ast.Store):
            assign = self.parents.get(def_node)
            if isinstance(assign, ast.Assign) and len(assign.targets) == 1 and assign.targets[0] is def_node:
                if def_scope is owner and _node_pos(assign) >= _node_pos(call):
                    return False
                if self._is_genuine_safe_base(assign.value, def_scope):
                    return not self._has_yaml_provider_mutation((loader_expr.id,))
            elif isinstance(assign, ast.AnnAssign) and assign.target is def_node and assign.value is not None:
                if def_scope is owner and _node_pos(assign) >= _node_pos(call):
                    return False
                if self._is_genuine_safe_base(assign.value, def_scope):
                    return not self._has_yaml_provider_mutation((loader_expr.id,))
            return False

        # Same-file safe subclass
        if isinstance(def_node, ast.ClassDef):
            if def_scope is owner and _node_pos(def_node) >= _node_pos(call):
                return False
            # Ensure class is directly in def_scope body (not conditionally defined in a sibling branch).
            if def_node not in getattr(def_scope, 'body', []):
                return False
            return self._is_safe_loader_class(loader_expr.id, def_scope, def_node, 0)

        return False

    def verify(self) -> None:
        if self.path.read_bytes() != self.source:
            raise ValueError('yaml loader source changed during verification')
        if time.monotonic() >= self.deadline:
            raise TimeoutError('yaml loader verification deadline exceeded')


def _is_yaml_load_candidate(match: dict) -> bool:
    if match.get('ruleId') != RULE:
        return False
    text = match.get('text', '')
    return text.startswith('yaml.load(') or text.startswith('yaml.load_all(')


def filter_candidates(matches: list[dict], timeout: float) -> tuple[list[dict], list[str]]:
    """Drop proven-safe PyYAML loader false positives; retain all other candidates and errors."""
    deadline = time.monotonic() + timeout
    proofs: dict[Path, YamlLoaderProof] = {}
    result: list[dict] = []
    errors: list[str] = []
    for match in matches:
        if not _is_yaml_load_candidate(match):
            result.append(match)
            continue
        try:
            if time.monotonic() >= deadline:
                raise TimeoutError('yaml loader verification deadline exceeded')
            path = checked_target(Path(match['file']))
            if path not in proofs:
                source = path.read_bytes()
                if len(source) > MAX_SOURCE:
                    raise ValueError('yaml loader source exceeds verification bound')
                proofs[path] = YamlLoaderProof(path, source, deadline)
            proof = proofs[path]
            offsets = match['range']['byteOffset']
            if proof.source[offsets['start']:offsets['end']].decode('utf8') != match['text']:
                raise ValueError('yaml loader candidate changed after native matching')
            target_span = (offsets['start'], offsets['end'])
            calls = [
                n for n in ast.walk(proof.tree)
                if isinstance(n, ast.Call) and _node_span(n, proof.starts) == target_span
            ]
            if len(calls) != 1:
                raise ValueError('yaml loader candidate syntax does not identify one call')
            is_safe = proof.is_safe_call(calls[0])
            proof.verify()
            if not is_safe:
                result.append(match)
        except (OSError, ValueError, SyntaxError, TimeoutError) as error:
            # Fail closed: retain candidate and report explicit incomplete status.
            result.append(match)
            errors.append(f"{match['file']}:{match['range']['start']['line'] + 1}: {error}")
    return result, errors
