"""Bounded Python AST + symtable proof for stdlib re.sub/re.subn/re.split positional flags."""

from __future__ import annotations

import ast
import copy
import re as stdlib_re
import symtable
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .ownership_limits import MAX_SOURCE

RULE_ID = "logic-7-re-positional-flags-python"
STAGE_ID = "python-re-positional-flags"

_FLAG_CANONICAL: dict[str, str] = {
    "A": "ASCII",
    "ASCII": "ASCII",
    "DEBUG": "DEBUG",
    "I": "IGNORECASE",
    "IGNORECASE": "IGNORECASE",
    "L": "LOCALE",
    "LOCALE": "LOCALE",
    "M": "MULTILINE",
    "MULTILINE": "MULTILINE",
    "NOFLAG": "NOFLAG",
    "S": "DOTALL",
    "DOTALL": "DOTALL",
    "U": "UNICODE",
    "UNICODE": "UNICODE",
    "X": "VERBOSE",
    "VERBOSE": "VERBOSE",
}
_FLAG_MASKS = {name: int(getattr(stdlib_re, name)) for name in set(_FLAG_CANONICAL.values())}

# function_name -> (qualified_name, param_name, positional_index)
_TARGET_SPECS: dict[str, tuple[str, str, int]] = {
    "sub": ("re.sub", "count", 3),
    "subn": ("re.subn", "count", 3),
    "split": ("re.split", "maxsplit", 2),
}

_DYNAMIC_BUILTINS = frozenset({"exec", "eval", "globals", "locals", "vars", "__import__"})
_ATTR_MUTATORS = frozenset({"setattr", "delattr"})
_DICT_MUTATORS = frozenset({"pop", "update", "clear", "setdefault", "popitem"})


class IncompleteRePositionalFlagsAnalysis(RuntimeError):
    """Raised when a candidate re positional-flags call cannot be safely proved."""

    def __init__(self, message: str, *, findings: list[dict[str, Any]] | None = None,
                 source_changed: bool = False) -> None:
        super().__init__(message)
        self.findings: list[dict[str, Any]] = list(findings or [])
        self.source_changed = source_changed


@dataclass(frozen=True)
class _Binding:
    # kind in:
    #   re_module | re_func | re_flag | re_regexflag | zero_int
    #   sys_module | sys_modules | builtins_module
    #   non_re | unbound_local | ambiguous_provider | ambiguous_flag
    kind: str
    value: Any = None
    bitmask: int | None = None


def _is_zero_int(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and type(node.value) is int and node.value == 0


def _const_bool(node: ast.AST) -> bool | None:
    if isinstance(node, ast.Constant):
        if isinstance(node.value, (bool, int, str, bytes, type(None))):
            return bool(node.value)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        inner = _const_bool(node.operand)
        if inner is not None:
            return not inner
    return None


def _is_type_checking_guard(node: ast.AST) -> bool:
    if isinstance(node, ast.Name) and node.id == "TYPE_CHECKING":
        return True
    if isinstance(node, ast.Attribute) and node.attr == "TYPE_CHECKING":
        return True
    return False


def _always_terminates(stmts: list[ast.stmt]) -> bool:
    for stmt in stmts:
        if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
            return True
        if isinstance(stmt, ast.If):
            cond = _const_bool(stmt.test)
            if cond is True:
                if _always_terminates(stmt.body):
                    return True
            elif cond is False:
                if stmt.orelse and _always_terminates(stmt.orelse):
                    return True
            else:
                if stmt.orelse and _always_terminates(stmt.body) and _always_terminates(stmt.orelse):
                    return True
        elif isinstance(stmt, ast.Try) or (hasattr(ast, "TryStar") and isinstance(stmt, ast.TryStar)):
            if stmt.finalbody and _always_terminates(stmt.finalbody):
                return True
            body_term = _always_terminates(stmt.body) or (bool(stmt.orelse) and _always_terminates(stmt.orelse))
            if body_term and stmt.handlers and all(_always_terminates(h.body) for h in stmt.handlers):
                return True
    return False


def _merge_binding(a: _Binding | None, b: _Binding | None) -> _Binding | None:
    if a == b:
        return a
    if a is None:
        return b
    if b is None:
        return a
    if a.kind == "deleted_local":
        return b if b.kind in ("non_re", "zero_int", "deleted_local") else _merge_binding(_Binding("non_re"), b)
    if b.kind == "deleted_local":
        return a if a.kind in ("non_re", "zero_int", "deleted_local") else _merge_binding(a, _Binding("non_re"))
    if a.kind == "unbound_local":
        return b
    if b.kind == "unbound_local":
        return a
    kinds = {a.kind, b.kind}
    if "ambiguous_provider" in kinds:
        return _Binding("ambiguous_provider")
    if "ambiguous_flag" in kinds:
        return _Binding("ambiguous_flag")
    if a.kind == "re_flag" and b.kind == "re_flag":
        mask = a.bitmask if a.bitmask == b.bitmask else None
        return _Binding("re_flag", frozenset(a.value) | frozenset(b.value), mask)
    if kinds == {"re_flag", "zero_int"}:
        flag_b = a if a.kind == "re_flag" else b
        return _Binding("re_flag", flag_b.value, 0 if flag_b.bitmask == 0 else None)
    if "re_flag" in kinds:
        return _Binding("ambiguous_flag")
    if kinds & {"re_module", "re_func", "re_regexflag"}:
        return _Binding("ambiguous_provider")
    return _Binding("non_re")


def _merge_scopes(
    scopes: list[dict[str, _Binding]],
    outer_lookup: Any = None,
    *,
    promote_outer_on_unbound: bool = False,
) -> dict[str, _Binding]:
    if not scopes:
        return {}
    if len(scopes) == 1:
        return dict(scopes[0])
    keys: set[str] = set()
    for sc in scopes:
        keys.update(sc.keys())
    merged: dict[str, _Binding] = {}
    for k in keys:
        fallback = outer_lookup(k) if outer_lookup is not None else None
        vals = [sc.get(k, fallback) for sc in scopes]
        # If a name was conditionally assigned in one branch while still unbound_local in another,
        # and an outer scope holds a stdlib re provider/flag of the same name, treat as ambiguous.
        if (
            promote_outer_on_unbound
            and fallback is not None
            and fallback.kind in ("re_module", "re_func", "re_regexflag")
            and any(v is not None and v.kind == "unbound_local" for v in vals)
            and any(v is not None and v.kind != "unbound_local" for v in vals)
        ):
            vals = [fallback if (v is not None and v.kind == "unbound_local") else v for v in vals]
        cur: _Binding | None = vals[0]
        for v in vals[1:]:
            cur = _merge_binding(cur, v)
        if cur is not None:
            merged[k] = cur
    return merged


def _collect_target_names(target: ast.AST) -> list[str]:
    names: list[str] = []
    if isinstance(target, ast.Name):
        names.append(target.id)
    elif isinstance(target, (ast.Tuple, ast.List)):
        for elt in target.elts:
            names.extend(_collect_target_names(elt))
    elif isinstance(target, ast.Starred):
        names.extend(_collect_target_names(target.value))
    return names


def _collect_pattern_names(pattern: ast.pattern) -> list[str]:
    names: list[str] = []
    if isinstance(pattern, ast.MatchAs):
        if pattern.name:
            names.append(pattern.name)
        if pattern.pattern is not None:
            names.extend(_collect_pattern_names(pattern.pattern))
    elif isinstance(pattern, ast.MatchStar):
        if pattern.name:
            names.append(pattern.name)
    elif isinstance(pattern, ast.MatchSequence):
        for p in pattern.patterns:
            names.extend(_collect_pattern_names(p))
    elif isinstance(pattern, ast.MatchMapping):
        for p in pattern.patterns:
            names.extend(_collect_pattern_names(p))
        if pattern.rest:
            names.append(pattern.rest)
    elif isinstance(pattern, ast.MatchClass):
        for p in pattern.patterns:
            names.extend(_collect_pattern_names(p))
        for p in pattern.kwd_patterns:
            names.extend(_collect_pattern_names(p))
    elif isinstance(pattern, ast.MatchOr):
        for p in pattern.patterns:
            names.extend(_collect_pattern_names(p))
    return names


def _index_symtables(root: symtable.SymbolTable) -> dict[tuple[str, int], symtable.SymbolTable]:
    table_map: dict[tuple[str, int], symtable.SymbolTable] = {}

    def _visit(tbl: symtable.SymbolTable) -> None:
        table_map[(tbl.get_name(), tbl.get_lineno())] = tbl
        for child in tbl.get_children():
            _visit(child)

    _visit(root)
    return table_map


def _collect_global_nonlocal_mutations(stmts: list[ast.stmt]) -> tuple[set[str], set[str]]:
    """Collect names declared global or nonlocal and mutated in nested functions."""
    globals_written: set[str] = set()
    nonlocals_written: set[str] = set()

    def _scan_fn(fn: ast.FunctionDef | ast.AsyncFunctionDef, *, is_direct_child: bool) -> None:
        declared_global: set[str] = set()
        declared_nonlocal: set[str] = set()
        written: set[str] = set()

        def _expression_writes(node: ast.AST) -> None:
            # Bindings in expressions/loop/with/handler/pattern targets are writes too.
            # Nested function bodies and comprehension iteration targets own their scopes.
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                _expression_writes(node.args)
                for dec in getattr(node, "decorator_list", []):
                    _expression_writes(dec)
                returns = getattr(node, "returns", None)
                if returns is not None:
                    _expression_writes(returns)
                return
            if isinstance(node, ast.ClassDef):
                for child in [*node.bases, *node.keywords, *node.decorator_list]:
                    _expression_writes(child)
                return
            if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                for gen in node.generators:
                    for child in [gen.iter, *gen.ifs]:
                        _expression_writes(child)
                for field_name in ("elt", "key", "value"):
                    child = getattr(node, field_name, None)
                    if child is not None:
                        _expression_writes(child)
                return
            if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
                written.add(node.id)
            if isinstance(node, ast.ExceptHandler) and node.name:
                written.add(node.name)
            if isinstance(node, ast.pattern):
                written.update(_collect_pattern_names(node))
            for child in ast.iter_child_nodes(node):
                _expression_writes(child)

        def _walk_stmts(body: list[ast.stmt]) -> None:
            for st in body:
                _expression_writes(st)
                if isinstance(st, ast.Global):
                    declared_global.update(st.names)
                elif isinstance(st, ast.Nonlocal):
                    declared_nonlocal.update(st.names)
                elif isinstance(st, ast.Assign):
                    for t in st.targets:
                        written.update(_collect_target_names(t))
                elif isinstance(st, ast.AnnAssign) and st.value is not None:
                    written.update(_collect_target_names(st.target))
                elif isinstance(st, ast.AugAssign):
                    written.update(_collect_target_names(st.target))
                elif isinstance(st, ast.Delete):
                    for t in st.targets:
                        written.update(_collect_target_names(t))
                elif isinstance(st, ast.Import):
                    for a in st.names:
                        written.add(a.asname or a.name.split(".")[0])
                elif isinstance(st, ast.ImportFrom):
                    for a in st.names:
                        if a.name != "*":
                            written.add(a.asname or a.name)
                elif isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    written.add(st.name)
                    _scan_fn(st, is_direct_child=False)
                elif isinstance(st, ast.ClassDef):
                    written.add(st.name)
                    _walk_stmts(st.body)
                else:
                    for attr in ("body", "orelse", "finalbody"):
                        sub = getattr(st, attr, None)
                        if isinstance(sub, list):
                            _walk_stmts(sub)
                    handlers = getattr(st, "handlers", None)
                    if isinstance(handlers, list):
                        for h in handlers:
                            _walk_stmts(h.body)
                    cases = getattr(st, "cases", None)
                    if isinstance(cases, list):
                        for c in cases:
                            _walk_stmts(c.body)

        _walk_stmts(fn.body)
        globals_written.update(declared_global & written)
        if is_direct_child:
            nonlocals_written.update(declared_nonlocal & written)

    def _walk_outer(body: list[ast.stmt]) -> None:
        for st in body:
            if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
                _scan_fn(st, is_direct_child=True)
            elif isinstance(st, ast.ClassDef):
                _walk_outer(st.body)
            else:
                for attr in ("body", "orelse", "finalbody"):
                    sub = getattr(st, attr, None)
                    if isinstance(sub, list):
                        _walk_outer(sub)
                handlers = getattr(st, "handlers", None)
                if isinstance(handlers, list):
                    for h in handlers:
                        _walk_outer(h.body)
                cases = getattr(st, "cases", None)
                if isinstance(cases, list):
                    for c in cases:
                        _walk_outer(c.body)

    _walk_outer(stmts)
    return globals_written, nonlocals_written


@dataclass
class _AnalyzerState:
    source: str
    lines: list[str]
    file_path: str
    deadline: float
    findings: list[dict[str, Any]] = field(default_factory=list)
    incomplete_reasons: list[str] = field(default_factory=list)
    dynamic_hazards: list[str] = field(default_factory=list)
    re_mutations: list[str] = field(default_factory=list)
    wildcard_re: bool = False
    wildcard_other: bool = False
    has_candidate_call: bool = False
    seen_call_keys: set[tuple[int, int, str]] = field(default_factory=set)

    def check_deadline(self) -> None:
        if time.perf_counter() >= self.deadline:
            raise IncompleteRePositionalFlagsAnalysis(
                "Analysis timeout exhausted during Python re positional-flags verification",
                # Full-file mutation/namespace checks have not finished. These
                # provisional findings cannot yet be promoted as verified.
                findings=[],
            )


class _ScopeAnalyzer:
    def __init__(self, state: _AnalyzerState, sym_root: symtable.SymbolTable) -> None:
        self.state = state
        self.sym_tables = _index_symtables(sym_root)
        self.value_snapshots: dict[ast.AST, _Binding] = {}

    def _flag_value(self, node: ast.AST, env_stack: list[dict[str, _Binding]]) -> int | None:
        """Evaluate only proven stdlib flag algebra, never analyzed application code."""
        binding = self.value_snapshots.get(node)
        if binding is None and isinstance(node, ast.Name):
            binding = self._lookup(node.id, env_stack)
        if binding is not None:
            if binding.kind == "zero_int":
                return 0
            if binding.kind == "re_flag" and binding.bitmask is not None:
                return stdlib_re.RegexFlag(binding.bitmask)
            return None
        if _is_zero_int(node):
            return 0
        if isinstance(node, ast.Attribute):
            status, flags = self._resolve_flag_expr(node, env_stack)
            if status == "flag" and len(flags) == 1:
                return stdlib_re.RegexFlag(_FLAG_MASKS[next(iter(flags))])
        elif isinstance(node, ast.NamedExpr):
            return self._flag_value(node.value, env_stack)
        elif isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Invert):
            value = self._flag_value(node.operand, env_stack)
            return None if value is None else ~value
        elif isinstance(node, ast.BinOp):
            left = self._flag_value(node.left, env_stack)
            right = self._flag_value(node.right, env_stack)
            if left is not None and right is not None:
                if isinstance(node.op, ast.BitOr):
                    return left | right
                if isinstance(node.op, ast.BitAnd):
                    return left & right
                if isinstance(node.op, ast.BitXor):
                    return left ^ right
        elif isinstance(node, ast.IfExp):
            truth = _const_bool(node.test)
            if truth is not None:
                return self._flag_value(node.body if truth else node.orelse, env_stack)
            left = self._flag_value(node.body, env_stack)
            right = self._flag_value(node.orelse, env_stack)
            if type(left) is type(right) and left == right:
                return left
        return None

    def _lookup(self, name: str, env_stack: list[dict[str, _Binding]]) -> _Binding | None:
        for env in reversed(env_stack):
            if name in env:
                return env[name]
        return None

    def _is_shadowed_builtin(self, name: str, env_stack: list[dict[str, _Binding]]) -> bool:
        b = self._lookup(name, env_stack)
        return b is not None and b.kind not in ("unbound_local", "unresolved_name")

    def _resolve_flag_expr(
        self, node: ast.AST, env_stack: list[dict[str, _Binding]]
    ) -> tuple[str, frozenset[str]]:
        """Return (status, canonical_flags) where status in:
        'flag', 'zero', 'non_flag', 'ambiguous', 'unresolved_name'.
        """
        snapshot = self.value_snapshots.get(node)
        if snapshot is not None:
            if snapshot.kind == "re_flag":
                return ("flag", frozenset(snapshot.value))
            if snapshot.kind == "zero_int":
                return ("zero", frozenset())
            if snapshot.kind in ("ambiguous_flag", "ambiguous_provider"):
                return ("ambiguous", frozenset())
            if snapshot.kind == "unresolved_name":
                return ("unresolved_name", frozenset())
            return ("non_flag", frozenset())
        if isinstance(node, ast.NamedExpr):
            return self._resolve_flag_expr(node.value, env_stack)
        if _is_zero_int(node):
            return ("zero", frozenset())
        if isinstance(node, ast.Name):
            b = self._lookup(node.id, env_stack)
            if b is None or b.kind == "unresolved_name":
                return ("unresolved_name", frozenset())
            if b.kind == "re_flag":
                return ("flag", frozenset(b.value))
            if b.kind == "zero_int":
                return ("zero", frozenset())
            if b.kind == "ambiguous_flag":
                return ("ambiguous", frozenset())
            return ("non_flag", frozenset())
        if isinstance(node, ast.Attribute):
            if isinstance(node.value, ast.Name):
                base = self._lookup(node.value.id, env_stack)
                if base is not None:
                    if base.kind in ("re_module", "re_regexflag"):
                        canon = _FLAG_CANONICAL.get(node.attr)
                        if canon is not None:
                            return ("flag", frozenset({canon}))
                        return ("non_flag", frozenset())
                    if base.kind == "ambiguous_provider" and node.attr in _FLAG_CANONICAL:
                        return ("ambiguous", frozenset())
                    return ("non_flag", frozenset())
            if isinstance(node.value, ast.Attribute) and node.value.attr == "RegexFlag":
                if isinstance(node.value.value, ast.Name):
                    base = self._lookup(node.value.value.id, env_stack)
                    if base is not None and base.kind == "re_module":
                        canon = _FLAG_CANONICAL.get(node.attr)
                        if canon is not None:
                            return ("flag", frozenset({canon}))
                    if base is not None and base.kind == "ambiguous_provider" and node.attr in _FLAG_CANONICAL:
                        return ("ambiguous", frozenset())
            return ("non_flag", frozenset())
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Invert):
            st, flags = self._resolve_flag_expr(node.operand, env_stack)
            if st in ("flag", "ambiguous", "unresolved_name"):
                return (st, flags)
            return ("non_flag", frozenset())
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.BitOr, ast.BitAnd, ast.BitXor)):
            ls, lf = self._resolve_flag_expr(node.left, env_stack)
            rs, rf = self._resolve_flag_expr(node.right, env_stack)
            if isinstance(node.op, ast.BitAnd) and (ls == "zero" or rs == "zero"):
                return ("zero", lf | rf)
            if "ambiguous" in (ls, rs):
                return ("ambiguous", lf | rf)
            if ls == "flag" and rs in ("flag", "zero"):
                return ("flag", lf | rf)
            if rs == "flag" and ls in ("flag", "zero"):
                return ("flag", lf | rf)
            if ls == "zero" and rs == "zero":
                return ("zero", frozenset())
            if "flag" in (ls, rs):
                return ("ambiguous", lf | rf)
            if "unresolved_name" in (ls, rs):
                return ("unresolved_name", frozenset())
            return ("non_flag", frozenset())
        if isinstance(node, ast.IfExp):
            cond_val = _const_bool(node.test)
            if cond_val is True:
                return self._resolve_flag_expr(node.body, env_stack)
            if cond_val is False:
                return self._resolve_flag_expr(node.orelse, env_stack)
            bs, bf = self._resolve_flag_expr(node.body, env_stack)
            es, ef = self._resolve_flag_expr(node.orelse, env_stack)
            if ((bs == "flag" and es == "zero" and self._flag_value(node.body, env_stack) == 0)
                    or (es == "flag" and bs == "zero" and self._flag_value(node.orelse, env_stack) == 0)):
                # The value is zero but flag-vs-int provenance is conditional.
                # Do not promote this unsupported mixed-type alias as an outage.
                return ("ambiguous", bf | ef)
            if "ambiguous" in (bs, es):
                return ("ambiguous", bf | ef)
            if bs == "flag" and es in ("flag", "zero"):
                return ("flag", bf | ef)
            if es == "flag" and bs in ("flag", "zero"):
                return ("flag", bf | ef)
            if "flag" in (bs, es):
                return ("ambiguous", bf | ef)
            if "unresolved_name" in (bs, es):
                return ("unresolved_name", frozenset())
            if bs == "zero" and es == "zero":
                return ("zero", frozenset())
            return ("non_flag", frozenset())
        return ("non_flag", frozenset())

    def _contains_visible_flag(self, node: ast.AST, env_stack: list[dict[str, _Binding]]) -> bool:
        st, _ = self._resolve_flag_expr(node, env_stack)
        if st in ("flag", "ambiguous"):
            return True
        if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
            return any(self._contains_visible_flag(elt, env_stack) for elt in node.elts)
        return False

    def _resolve_value_binding(self, node: ast.AST, env_stack: list[dict[str, _Binding]]) -> _Binding:
        if node in self.value_snapshots:
            return self.value_snapshots[node]
        if _is_zero_int(node):
            return _Binding("zero_int")
        if isinstance(node, ast.Name):
            b = self._lookup(node.id, env_stack)
            if b is None:
                return _Binding("unresolved_name")
            if b.kind != "unbound_local":
                return b
            return _Binding("non_re")
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            base = self._lookup(node.value.id, env_stack)
            if base is not None:
                if base.kind == "re_module":
                    if node.attr in _TARGET_SPECS:
                        return _Binding("re_func", node.attr)
                    if node.attr == "RegexFlag":
                        return _Binding("re_regexflag")
                    canon = _FLAG_CANONICAL.get(node.attr)
                    if canon is not None:
                        return _Binding("re_flag", frozenset({canon}), _FLAG_MASKS[canon])
                elif base.kind == "re_regexflag":
                    canon = _FLAG_CANONICAL.get(node.attr)
                    if canon is not None:
                        return _Binding("re_flag", frozenset({canon}), _FLAG_MASKS[canon])
                elif base.kind == "sys_module" and node.attr == "modules":
                    return _Binding("sys_modules")
                elif base.kind == "ambiguous_provider":
                    if node.attr in _TARGET_SPECS or node.attr == "RegexFlag":
                        return _Binding("ambiguous_provider")
                    if node.attr in _FLAG_CANONICAL:
                        return _Binding("ambiguous_flag")
        st, flags = self._resolve_flag_expr(node, env_stack)
        if st == "flag":
            mask = self._flag_value(node, env_stack)
            return _Binding("re_flag", flags, None if mask is None else int(mask))
        if st == "ambiguous":
            return _Binding("ambiguous_flag")
        if st == "unresolved_name":
            return _Binding("unresolved_name")
        if st == "zero":
            mask = self._flag_value(node, env_stack)
            if isinstance(mask, stdlib_re.RegexFlag):
                return _Binding("re_flag", flags, int(mask))
            return _Binding("zero_int")
        return _Binding("non_re")

    def _resolve_callee(
        self, func: ast.AST, env_stack: list[dict[str, _Binding]]
    ) -> tuple[str, str | None]:
        """Return (status, target_func_key) where status in:
        're_target', 'ambiguous', 'unresolved_target', 'non_re'.
        """
        if isinstance(func, ast.Name):
            b = self._lookup(func.id, env_stack)
            if b is not None and b.kind == "unresolved_name":
                b = None
            if b is not None:
                if b.kind == "re_func" and b.value in _TARGET_SPECS:
                    return ("re_target", b.value)
                if b.kind == "ambiguous_provider":
                    return ("ambiguous", func.id if func.id in _TARGET_SPECS else None)
                return ("non_re", None)
            if func.id in _TARGET_SPECS:
                return ("unresolved_target", func.id)
            return ("non_re", None)
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            base = self._lookup(func.value.id, env_stack)
            if base is not None:
                if base.kind == "re_module" and func.attr in _TARGET_SPECS:
                    return ("re_target", func.attr)
                if base.kind == "ambiguous_provider" and func.attr in _TARGET_SPECS:
                    return ("ambiguous", func.attr)
                return ("non_re", None)
            return ("non_re", None)
        return ("non_re", None)

    def _is_sys_modules_expr(self, node: ast.AST, env_stack: list[dict[str, _Binding]]) -> bool:
        b = self._resolve_value_binding(node, env_stack)
        return b.kind == "sys_modules"

    def _is_re_dict_expr(self, node: ast.AST, env_stack: list[dict[str, _Binding]]) -> bool:
        if isinstance(node, ast.Attribute) and node.attr == "__dict__":
            base = self._resolve_value_binding(node.value, env_stack)
            return base.kind in ("re_module", "re_regexflag")
        return False

    def _check_attr_mutation_target(self, target: ast.AST, env_stack: list[dict[str, _Binding]]) -> None:
        if isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._check_attr_mutation_target(elt, env_stack)
            return
        if isinstance(target, ast.Starred):
            self._check_attr_mutation_target(target.value, env_stack)
            return
        if isinstance(target, ast.Attribute):
            base = self._resolve_value_binding(target.value, env_stack)
            if base.kind in ("re_module", "re_regexflag"):
                self.state.re_mutations.append(
                    f"visible mutation of stdlib re attribute `.{target.attr}` at line {target.lineno}"
                )
        elif isinstance(target, ast.Subscript):
            if self._is_sys_modules_expr(target.value, env_stack):
                self.state.dynamic_hazards.append(f"sys.modules mutation at line {target.lineno}")
            elif self._is_re_dict_expr(target.value, env_stack):
                self.state.re_mutations.append(f"re.__dict__ mutation at line {target.lineno}")

    def _check_dynamic_call(self, call: ast.Call, env_stack: list[dict[str, _Binding]]) -> None:
        builtin_name: str | None = None
        if isinstance(call.func, ast.Name) and not self._is_shadowed_builtin(call.func.id, env_stack):
            builtin_name = call.func.id
        elif isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name):
            base = self._lookup(call.func.value.id, env_stack)
            if base is not None and base.kind == "builtins_module":
                builtin_name = call.func.attr

        if builtin_name in _DYNAMIC_BUILTINS:
            self.state.dynamic_hazards.append(f"dynamic builtin `{builtin_name}()` at line {call.lineno}")
            return

        if builtin_name in _ATTR_MUTATORS and call.args:
            first_binding = self._resolve_value_binding(call.args[0], env_stack)
            if first_binding.kind in ("re_module", "re_regexflag"):
                self.state.dynamic_hazards.append(
                    f"`{builtin_name}()` mutating stdlib re binding at line {call.lineno}"
                )
            elif first_binding.kind == "sys_modules":
                self.state.dynamic_hazards.append(
                    f"`{builtin_name}()` on sys.modules at line {call.lineno}"
                )
            return

        if isinstance(call.func, ast.Attribute) and call.func.attr in _DICT_MUTATORS:
            if self._is_sys_modules_expr(call.func.value, env_stack):
                self.state.dynamic_hazards.append(
                    f"sys.modules.{call.func.attr}() mutation at line {call.lineno}"
                )
            elif self._is_re_dict_expr(call.func.value, env_stack):
                self.state.re_mutations.append(
                    f"re.__dict__.{call.func.attr}() mutation at line {call.lineno}"
                )

    def _inspect_call(self, call: ast.Call, env_stack: list[dict[str, _Binding]],
                      callee: tuple[str, str | None]) -> None:
        self.state.check_deadline()
        callee_status, target_key = callee
        if callee_status == "non_re":
            return

        if callee_status == "ambiguous":
            self.state.has_candidate_call = True
            self.state.incomplete_reasons.append(
                f"ambiguous conditional rebinding of regex provider at line {call.lineno}"
            )
            return

        if callee_status == "unresolved_target":
            if self.state.wildcard_re or self.state.wildcard_other:
                _, _, pos_idx = _TARGET_SPECS[target_key]  # type: ignore[index]
                if len(call.args) > pos_idx or any(isinstance(a, ast.Starred) for a in call.args):
                    self.state.has_candidate_call = True
                    self.state.incomplete_reasons.append(
                        f"unresolved `{target_key}()` under wildcard import at line {call.lineno}"
                    )
            return

        qual_name, param_name, pos_idx = _TARGET_SPECS[target_key]  # type: ignore[index]
        self.state.has_candidate_call = True

        starred_before_or_at = any(
            isinstance(arg, ast.Starred) for arg in call.args[: pos_idx + 1]
        )
        if starred_before_or_at:
            has_visible_flag = False
            for arg in call.args:
                expr = arg.value if isinstance(arg, ast.Starred) else arg
                if self._contains_visible_flag(expr, env_stack):
                    has_visible_flag = True
                    break
            if has_visible_flag:
                self.state.incomplete_reasons.append(
                    f"star-unpacked positional arguments with visible re flag in `{qual_name}()` at line {call.lineno}"
                )
            return

        if len(call.args) <= pos_idx:
            return

        target_arg = call.args[pos_idx]
        flag_status, canonical_flags = self._resolve_flag_expr(target_arg, env_stack)
        if flag_status == "flag":
            if self._flag_value(target_arg, env_stack) != 0:
                self._record_finding(call, qual_name, param_name, pos_idx, canonical_flags)
        elif flag_status == "ambiguous":
            self.state.incomplete_reasons.append(
                f"ambiguous conditional flag/count expression in `{qual_name}()` at line {call.lineno}"
            )
        elif flag_status == "unresolved_name" and (self.state.wildcard_re or self.state.wildcard_other):
            self.state.incomplete_reasons.append(
                f"unresolved positional `{param_name}` identifier in `{qual_name}()` under wildcard import at line {call.lineno}"
            )

    def _record_finding(
        self,
        call: ast.Call,
        qual_name: str,
        param_name: str,
        pos_idx: int,
        canonical_flags: frozenset[str],
    ) -> None:
        start_line = call.lineno - 1
        start_col = call.col_offset
        end_line = (getattr(call, "end_lineno", None) or call.lineno) - 1
        end_col = getattr(call, "end_col_offset", None) or (start_col + 1)
        key = (start_line, start_col, qual_name)
        if key in self.state.seen_call_keys:
            return
        self.state.seen_call_keys.add(key)

        snippet = ast.get_source_segment(self.state.source, call)
        if not snippet:
            snippet = self.state.lines[start_line] if 0 <= start_line < len(self.state.lines) else ""
        sorted_flags = sorted(canonical_flags)

        self.state.findings.append(
            {
                "ruleId": RULE_ID,
                "file": self.state.file_path,
                "range": {
                    "start": {"line": start_line, "column": start_col},
                    "end": {"line": end_line, "column": end_col},
                },
                "lines": snippet,
                "verification": {
                    "stage": STAGE_ID,
                    "function": qual_name,
                    "parameter": param_name,
                    "positionalIndex": pos_idx,
                    "flags": sorted_flags,
                },
            }
        )

    def _walk_expr(
        self,
        node: ast.AST | None,
        env_stack: list[dict[str, _Binding]],
        *,
        walrus_env: dict[str, _Binding] | None = None,
    ) -> None:
        if node is None:
            return
        self.value_snapshots.pop(node, None)
        self._walk_expr_node(node, env_stack, walrus_env=walrus_env)
        self.value_snapshots[node] = self._resolve_value_binding(node, env_stack)

    def _walk_expr_node(
        self,
        node: ast.AST | None,
        env_stack: list[dict[str, _Binding]],
        *,
        walrus_env: dict[str, _Binding] | None = None,
    ) -> None:
        if node is None:
            return
        self.state.check_deadline()
        target_walrus = walrus_env if walrus_env is not None else env_stack[-1]
        if isinstance(node, ast.Call):
            self._walk_expr(node.func, env_stack, walrus_env=target_walrus)
            self._check_dynamic_call(node, env_stack)
            callee = self._resolve_callee(node.func, env_stack)
            for arg in node.args:
                self._walk_expr(arg, env_stack, walrus_env=target_walrus)
            for kw in node.keywords:
                self._walk_expr(kw.value, env_stack, walrus_env=target_walrus)
            self._inspect_call(node, env_stack, callee)
            return
        if isinstance(node, ast.BoolOp):
            skipped = []
            for index, value in enumerate(node.values):
                self._walk_expr(value, env_stack, walrus_env=target_walrus)
                truth = _const_bool(value)
                if ((isinstance(node.op, ast.And) and truth is False) or
                        (isinstance(node.op, ast.Or) and truth is True)):
                    break
                if truth is None and index + 1 < len(node.values):
                    skipped.append(dict(target_walrus))
            if skipped:
                merged = _merge_scopes([*skipped, dict(target_walrus)])
                target_walrus.clear()
                target_walrus.update(merged)
            return
        if isinstance(node, ast.Lambda):
            lambda_env: dict[str, _Binding] = {}
            for default in list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None]:
                self._walk_expr(default, env_stack, walrus_env=target_walrus)
            for arg in (
                list(node.args.posonlyargs)
                + list(node.args.args)
                + list(node.args.kwonlyargs)
                + ([node.args.vararg] if node.args.vararg else [])
                + ([node.args.kwarg] if node.args.kwarg else [])
            ):
                lambda_env[arg.arg] = _Binding("non_re")
            self._walk_expr(node.body, env_stack + [lambda_env], walrus_env=lambda_env)
            return
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            comp_env: dict[str, _Binding] = {}
            cur_stack = env_stack + [comp_env]
            for gen in node.generators:
                self._walk_expr(gen.iter, cur_stack, walrus_env=target_walrus)
                for name in _collect_target_names(gen.target):
                    comp_env[name] = _Binding("non_re")
                for if_clause in gen.ifs:
                    self._walk_expr(if_clause, cur_stack, walrus_env=target_walrus)
            if isinstance(node, ast.DictComp):
                self._walk_expr(node.key, cur_stack, walrus_env=target_walrus)
                self._walk_expr(node.value, cur_stack, walrus_env=target_walrus)
            else:
                self._walk_expr(node.elt, cur_stack, walrus_env=target_walrus)
            return
        if isinstance(node, ast.NamedExpr):
            self._walk_expr(node.value, env_stack, walrus_env=target_walrus)
            target_walrus[node.target.id] = self._resolve_value_binding(node.value, env_stack)
            return
        if isinstance(node, ast.IfExp):
            self._walk_expr(node.test, env_stack, walrus_env=target_walrus)
            cond_val = _const_bool(node.test)
            if cond_val is True:
                self._walk_expr(node.body, env_stack, walrus_env=target_walrus)
            elif cond_val is False:
                self._walk_expr(node.orelse, env_stack, walrus_env=target_walrus)
            else:
                before = dict(target_walrus)
                self._walk_expr(node.body, env_stack, walrus_env=target_walrus)
                body_env = dict(target_walrus)
                target_walrus.clear()
                target_walrus.update(before)
                self._walk_expr(node.orelse, env_stack, walrus_env=target_walrus)
                merged = _merge_scopes([body_env, dict(target_walrus)])
                target_walrus.clear()
                target_walrus.update(merged)
            return
        for child in ast.iter_child_nodes(node):
            self._walk_expr(child, env_stack, walrus_env=target_walrus)

    def _walk_target_subexprs(self, target: ast.AST, env_stack: list[dict[str, _Binding]]) -> None:
        if isinstance(target, (ast.Attribute, ast.Subscript)):
            self._walk_expr(target, env_stack)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._walk_target_subexprs(elt, env_stack)
        elif isinstance(target, ast.Starred):
            self._walk_target_subexprs(target.value, env_stack)

    def _seed_function_env(
        self,
        fn: ast.FunctionDef | ast.AsyncFunctionDef,
        module_env: dict[str, _Binding],
    ) -> dict[str, _Binding]:
        fn_env: dict[str, _Binding] = {}
        param_names: set[str] = set()
        for arg in (
            list(fn.args.posonlyargs)
            + list(fn.args.args)
            + list(fn.args.kwonlyargs)
            + ([fn.args.vararg] if fn.args.vararg else [])
            + ([fn.args.kwarg] if fn.args.kwarg else [])
        ):
            param_names.add(arg.arg)
            fn_env[arg.arg] = _Binding("non_re")

        tbl = self.sym_tables.get((fn.name, fn.lineno))
        if tbl is not None:
            for sym in tbl.get_symbols():
                name = sym.get_name()
                if name in param_names:
                    continue
                if sym.is_global():
                    fn_env[name] = module_env.get(name, _Binding("unresolved_name"))
                    continue
                if sym.is_local() and not sym.is_global() and not sym.is_declared_global():
                    fn_env[name] = _Binding("unbound_local")
        return fn_env

    def _walk_body(
        self,
        stmts: list[ast.stmt],
        env_stack: list[dict[str, _Binding]],
        *,
        is_class_body: bool = False,
        is_module_body: bool = False,
        deferred_fns: list[tuple[ast.FunctionDef | ast.AsyncFunctionDef, bool]] | None = None,
        module_history: dict[str, _Binding] | None = None,
    ) -> None:
        cur_env = env_stack[-1]
        local_deferred: list[tuple[ast.FunctionDef | ast.AsyncFunctionDef, bool]] = (
            deferred_fns if deferred_fns is not None else []
        )
        own_deferred = deferred_fns is None

        def _record_module_binding(name: str, binding: _Binding) -> None:
            if module_history is not None:
                prev = module_history.get(name)
                merged = binding if prev is None else (_merge_binding(prev, binding) or binding)
                module_history[name] = merged
                if prev is not None and merged.kind in ("ambiguous_provider", "ambiguous_flag"):
                    cur_env[name] = merged

        for stmt in stmts:
            self.state.check_deadline()
            if isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    bound_name = alias.asname or alias.name.split(".")[0]
                    if alias.name == "re":
                        b = _Binding("re_module")
                    elif alias.name == "importlib" or alias.name.startswith("importlib."):
                        self.state.dynamic_hazards.append(f"`import {alias.name}` at line {stmt.lineno}")
                        b = _Binding("non_re")
                    elif alias.name == "sys":
                        b = _Binding("sys_module")
                    elif alias.name == "builtins":
                        b = _Binding("builtins_module")
                    else:
                        b = _Binding("non_re")
                    cur_env[bound_name] = b
                    if is_module_body:
                        _record_module_binding(bound_name, b)
            elif isinstance(stmt, ast.ImportFrom):
                if stmt.level == 0 and stmt.module == "re":
                    for alias in stmt.names:
                        if alias.name == "*":
                            self.state.wildcard_re = True
                            continue
                        bound_name = alias.asname or alias.name
                        if alias.name in _TARGET_SPECS:
                            b = _Binding("re_func", alias.name)
                        elif alias.name == "RegexFlag":
                            b = _Binding("re_regexflag")
                        elif alias.name in _FLAG_CANONICAL:
                            canon = _FLAG_CANONICAL[alias.name]
                            b = _Binding("re_flag", frozenset({canon}), _FLAG_MASKS[canon])
                        else:
                            b = _Binding("non_re")
                        cur_env[bound_name] = b
                        if is_module_body:
                            _record_module_binding(bound_name, b)
                elif stmt.level == 0 and (stmt.module == "importlib" or (stmt.module or "").startswith("importlib.")):
                    self.state.dynamic_hazards.append(f"`from {stmt.module} import ...` at line {stmt.lineno}")
                    for alias in stmt.names:
                        if alias.name != "*":
                            bound_name = alias.asname or alias.name
                            b = _Binding("non_re")
                            cur_env[bound_name] = b
                            if is_module_body:
                                _record_module_binding(bound_name, b)
                else:
                    for alias in stmt.names:
                        if alias.name == "*":
                            self.state.wildcard_other = True
                        else:
                            bound_name = alias.asname or alias.name
                            if stmt.level == 0 and stmt.module == "sys" and alias.name == "modules":
                                b = _Binding("sys_modules")
                            else:
                                b = _Binding("non_re")
                            cur_env[bound_name] = b
                            if is_module_body:
                                _record_module_binding(bound_name, b)
            elif isinstance(stmt, ast.Assign):
                self._walk_expr(stmt.value, env_stack)
                val_binding = self._resolve_value_binding(stmt.value, env_stack)
                for target in stmt.targets:
                    self._check_attr_mutation_target(target, env_stack)
                    if isinstance(target, ast.Name):
                        cur_env[target.id] = val_binding
                        if is_module_body:
                            _record_module_binding(target.id, val_binding)
                    else:
                        for name in _collect_target_names(target):
                            cur_env[name] = _Binding("non_re")
                            if is_module_body:
                                _record_module_binding(name, _Binding("non_re"))
                        self._walk_target_subexprs(target, env_stack)
            elif isinstance(stmt, ast.AnnAssign):
                if stmt.value is not None:
                    self._walk_expr(stmt.value, env_stack)
                    val_binding = self._resolve_value_binding(stmt.value, env_stack)
                    self._check_attr_mutation_target(stmt.target, env_stack)
                    if isinstance(stmt.target, ast.Name):
                        cur_env[stmt.target.id] = val_binding
                        if is_module_body:
                            _record_module_binding(stmt.target.id, val_binding)
                    else:
                        for name in _collect_target_names(stmt.target):
                            cur_env[name] = _Binding("non_re")
                            if is_module_body:
                                _record_module_binding(name, _Binding("non_re"))
                        self._walk_target_subexprs(stmt.target, env_stack)
                else:
                    self._walk_target_subexprs(stmt.target, env_stack)
            elif isinstance(stmt, ast.AugAssign):
                prev = self._lookup(stmt.target.id, env_stack) if isinstance(stmt.target, ast.Name) else None
                self._walk_expr(stmt.value, env_stack)
                self._check_attr_mutation_target(stmt.target, env_stack)
                self._walk_target_subexprs(stmt.target, env_stack)
                if isinstance(stmt.target, ast.Name):
                    val_st, val_flags = self._resolve_flag_expr(stmt.value, env_stack)
                    if isinstance(stmt.op, ast.BitAnd):
                        if (prev is not None and prev.kind == "zero_int") or val_st == "zero":
                            new_b = _Binding("zero_int")
                        elif prev is not None and prev.kind == "re_flag" and val_st == "flag":
                            new_b = _Binding("re_flag", frozenset(prev.value) | val_flags)
                        elif (prev is not None and prev.kind == "re_flag") or val_st in ("flag", "ambiguous"):
                            new_b = _Binding("ambiguous_flag")
                        else:
                            new_b = _Binding("non_re")
                    elif isinstance(stmt.op, (ast.BitOr, ast.BitXor)):
                        if prev is not None and prev.kind == "zero_int" and val_st == "flag":
                            new_b = _Binding("re_flag", val_flags)
                        elif prev is not None and prev.kind == "re_flag" and val_st in ("flag", "zero"):
                            new_b = _Binding("re_flag", frozenset(prev.value) | val_flags)
                        elif prev is not None and prev.kind in ("re_flag", "zero_int") and val_st == "ambiguous":
                            new_b = _Binding("ambiguous_flag")
                        elif (prev is not None and prev.kind == "re_flag") or val_st in ("flag", "ambiguous"):
                            new_b = _Binding("ambiguous_flag")
                        else:
                            new_b = _Binding("non_re")
                    else:
                        new_b = _Binding("non_re")
                    left = (stdlib_re.RegexFlag(prev.bitmask)
                            if prev is not None and prev.kind == "re_flag" and prev.bitmask is not None
                            else 0 if prev is not None and prev.kind == "zero_int" else None)
                    right = self._flag_value(stmt.value, env_stack)
                    if new_b.kind == "re_flag" and left is not None and right is not None:
                        mask = (left | right if isinstance(stmt.op, ast.BitOr) else
                                left ^ right if isinstance(stmt.op, ast.BitXor) else left & right)
                        new_b = _Binding("re_flag", new_b.value, int(mask))
                    cur_env[stmt.target.id] = new_b
                    if is_module_body:
                        _record_module_binding(stmt.target.id, new_b)
            elif isinstance(stmt, ast.Delete):
                for target in stmt.targets:
                    self._check_attr_mutation_target(target, env_stack)
                    self._walk_target_subexprs(target, env_stack)
                    if isinstance(target, ast.Name):
                        if is_module_body:
                            cur_env.pop(target.id, None)
                            _record_module_binding(target.id, _Binding("non_re"))
                        else:
                            cur_env[target.id] = _Binding("deleted_local")
            elif isinstance(stmt, ast.Expr):
                self._walk_expr(stmt.value, env_stack)
            elif isinstance(stmt, ast.Return):
                self._walk_expr(stmt.value, env_stack)
            elif isinstance(stmt, ast.Raise):
                self._walk_expr(stmt.exc, env_stack)
                self._walk_expr(stmt.cause, env_stack)
            elif isinstance(stmt, ast.Assert):
                self._walk_expr(stmt.test, env_stack)
                self._walk_expr(stmt.msg, env_stack)
            elif isinstance(stmt, ast.If):
                if _is_type_checking_guard(stmt.test):
                    if stmt.orelse:
                        self._walk_body(
                            stmt.orelse,
                            env_stack,
                            is_class_body=is_class_body,
                            is_module_body=is_module_body,
                            deferred_fns=local_deferred,
                            module_history=module_history,
                        )
                    continue
                self._walk_expr(stmt.test, env_stack)
                cond_val = _const_bool(stmt.test)
                if cond_val is True:
                    self._walk_body(
                        stmt.body,
                        env_stack,
                        is_class_body=is_class_body,
                        is_module_body=is_module_body,
                        deferred_fns=local_deferred,
                        module_history=module_history,
                    )
                elif cond_val is False:
                    if stmt.orelse:
                        self._walk_body(
                            stmt.orelse,
                            env_stack,
                            is_class_body=is_class_body,
                            is_module_body=is_module_body,
                            deferred_fns=local_deferred,
                            module_history=module_history,
                        )
                else:
                    env_true = dict(cur_env)
                    self._walk_body(
                        stmt.body,
                        env_stack[:-1] + [env_true],
                        is_class_body=is_class_body,
                        is_module_body=is_module_body,
                        deferred_fns=local_deferred,
                        module_history=module_history,
                    )
                    env_false = dict(cur_env)
                    if stmt.orelse:
                        self._walk_body(
                            stmt.orelse,
                            env_stack[:-1] + [env_false],
                            is_class_body=is_class_body,
                            is_module_body=is_module_body,
                            deferred_fns=local_deferred,
                            module_history=module_history,
                        )
                    true_term = _always_terminates(stmt.body)
                    false_term = bool(stmt.orelse) and _always_terminates(stmt.orelse)
                    if true_term and not false_term:
                        merged = env_false
                    elif false_term and not true_term:
                        merged = env_true
                    else:
                        merged = _merge_scopes(
                            [env_true, env_false],
                            outer_lookup=lambda name: self._lookup(name, env_stack[:-1]),
                            promote_outer_on_unbound=True,
                        )
                    cur_env.clear()
                    cur_env.update(merged)
            elif isinstance(stmt, (ast.For, ast.AsyncFor)):
                self._walk_expr(stmt.iter, env_stack)
                self._check_attr_mutation_target(stmt.target, env_stack)
                env_loop = dict(cur_env)
                for name in _collect_target_names(stmt.target):
                    env_loop[name] = _Binding("non_re")
                self._walk_body(
                    stmt.body,
                    env_stack[:-1] + [env_loop],
                    is_class_body=is_class_body,
                    is_module_body=is_module_body,
                    deferred_fns=local_deferred,
                    module_history=module_history,
                )
                env_iter2 = _merge_scopes(
                    [dict(cur_env), env_loop],
                    outer_lookup=lambda name: self._lookup(name, env_stack[:-1]),
                )
                if env_iter2 != cur_env:
                    env_loop2 = dict(env_iter2)
                    for name in _collect_target_names(stmt.target):
                        env_loop2[name] = _Binding("non_re")
                    self._walk_body(
                        stmt.body,
                        env_stack[:-1] + [env_loop2],
                        is_class_body=is_class_body,
                        is_module_body=is_module_body,
                        deferred_fns=local_deferred,
                        module_history=module_history,
                    )
                    env_iter2 = _merge_scopes(
                        [env_iter2, env_loop2],
                        outer_lookup=lambda name: self._lookup(name, env_stack[:-1]),
                    )
                if stmt.orelse:
                    self._walk_body(
                        stmt.orelse,
                        env_stack[:-1] + [env_iter2],
                        is_class_body=is_class_body,
                        is_module_body=is_module_body,
                        deferred_fns=local_deferred,
                        module_history=module_history,
                    )
                cur_env.clear()
                cur_env.update(env_iter2)
            elif isinstance(stmt, ast.While):
                self._walk_expr(stmt.test, env_stack)
                cond_val = _const_bool(stmt.test)
                if cond_val is False:
                    if stmt.orelse:
                        self._walk_body(
                            stmt.orelse,
                            env_stack,
                            is_class_body=is_class_body,
                            is_module_body=is_module_body,
                            deferred_fns=local_deferred,
                            module_history=module_history,
                        )
                    continue
                env_loop = dict(cur_env)
                self._walk_body(
                    stmt.body,
                    env_stack[:-1] + [env_loop],
                    is_class_body=is_class_body,
                    is_module_body=is_module_body,
                    deferred_fns=local_deferred,
                    module_history=module_history,
                )
                env_iter2 = _merge_scopes(
                    [dict(cur_env), env_loop],
                    outer_lookup=lambda name: self._lookup(name, env_stack[:-1]),
                )
                if env_iter2 != cur_env:
                    env_loop2 = dict(env_iter2)
                    self._walk_body(
                        stmt.body,
                        env_stack[:-1] + [env_loop2],
                        is_class_body=is_class_body,
                        is_module_body=is_module_body,
                        deferred_fns=local_deferred,
                        module_history=module_history,
                    )
                    env_iter2 = _merge_scopes(
                        [env_iter2, env_loop2],
                        outer_lookup=lambda name: self._lookup(name, env_stack[:-1]),
                    )
                if stmt.orelse:
                    self._walk_body(
                        stmt.orelse,
                        env_stack[:-1] + [env_iter2],
                        is_class_body=is_class_body,
                        is_module_body=is_module_body,
                        deferred_fns=local_deferred,
                        module_history=module_history,
                    )
                cur_env.clear()
                cur_env.update(env_iter2)
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                for item in stmt.items:
                    self._walk_expr(item.context_expr, env_stack)
                    if item.optional_vars is not None:
                        self._check_attr_mutation_target(item.optional_vars, env_stack)
                        for name in _collect_target_names(item.optional_vars):
                            cur_env[name] = _Binding("non_re")
                            if is_module_body:
                                _record_module_binding(name, _Binding("non_re"))
                self._walk_body(
                    stmt.body,
                    env_stack,
                    is_class_body=is_class_body,
                    is_module_body=is_module_body,
                    deferred_fns=local_deferred,
                    module_history=module_history,
                )
            elif isinstance(stmt, ast.Try) or (hasattr(ast, "TryStar") and isinstance(stmt, ast.TryStar)):
                env_try = dict(cur_env)
                self._walk_body(
                    stmt.body,
                    env_stack[:-1] + [env_try],
                    is_class_body=is_class_body,
                    is_module_body=is_module_body,
                    deferred_fns=local_deferred,
                    module_history=module_history,
                )
                env_handler_base = _merge_scopes(
                    [dict(cur_env), env_try],
                    outer_lookup=lambda name: self._lookup(name, env_stack[:-1]),
                )
                if stmt.orelse:
                    self._walk_body(
                        stmt.orelse,
                        env_stack[:-1] + [env_try],
                        is_class_body=is_class_body,
                        is_module_body=is_module_body,
                        deferred_fns=local_deferred,
                        module_history=module_history,
                    )
                branch_envs = [env_try]
                for handler in stmt.handlers:
                    self._walk_expr(handler.type, env_stack)
                    env_h = dict(env_handler_base)
                    if handler.name:
                        env_h[handler.name] = _Binding("non_re")
                    self._walk_body(
                        handler.body,
                        env_stack[:-1] + [env_h],
                        is_class_body=is_class_body,
                        is_module_body=is_module_body,
                        deferred_fns=local_deferred,
                        module_history=module_history,
                    )
                    branch_envs.append(env_h)
                merged = _merge_scopes(
                    branch_envs,
                    outer_lookup=lambda name: self._lookup(name, env_stack[:-1]),
                )
                cur_env.clear()
                cur_env.update(merged)
                if stmt.finalbody:
                    self._walk_body(
                        stmt.finalbody,
                        env_stack,
                        is_class_body=is_class_body,
                        is_module_body=is_module_body,
                        deferred_fns=local_deferred,
                        module_history=module_history,
                    )
            elif hasattr(ast, "Match") and isinstance(stmt, ast.Match):
                self._walk_expr(stmt.subject, env_stack)
                branch_envs = []
                for case in stmt.cases:
                    env_c = dict(cur_env)
                    for name in _collect_pattern_names(case.pattern):
                        env_c[name] = _Binding("non_re")
                    if case.guard is not None:
                        self._walk_expr(case.guard, env_stack[:-1] + [env_c])
                    self._walk_body(
                        case.body,
                        env_stack[:-1] + [env_c],
                        is_class_body=is_class_body,
                        is_module_body=is_module_body,
                        deferred_fns=local_deferred,
                        module_history=module_history,
                    )
                    branch_envs.append(env_c)
                if branch_envs:
                    merged = _merge_scopes(
                        [dict(cur_env)] + branch_envs,
                        outer_lookup=lambda name: self._lookup(name, env_stack[:-1]),
                    )
                    cur_env.clear()
                    cur_env.update(merged)
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for dec in stmt.decorator_list:
                    self._walk_expr(dec, env_stack)
                for default in list(stmt.args.defaults) + [d for d in stmt.args.kw_defaults if d is not None]:
                    self._walk_expr(default, env_stack)
                cur_env[stmt.name] = _Binding("non_re")
                if is_module_body:
                    _record_module_binding(stmt.name, _Binding("non_re"))
                _, nested_nonlocals = _collect_global_nonlocal_mutations([stmt])
                for nl_name in nested_nonlocals:
                    if nl_name in cur_env:
                        cur_env[nl_name] = _merge_binding(cur_env[nl_name], _Binding("non_re")) or _Binding("non_re")
                local_deferred.append((stmt, is_class_body))
            elif isinstance(stmt, ast.ClassDef):
                for dec in stmt.decorator_list:
                    self._walk_expr(dec, env_stack)
                for base in stmt.bases:
                    self._walk_expr(base, env_stack)
                for kw in stmt.keywords:
                    self._walk_expr(kw.value, env_stack)
                cur_env[stmt.name] = _Binding("non_re")
                if is_module_body:
                    _record_module_binding(stmt.name, _Binding("non_re"))
                cls_env: dict[str, _Binding] = {}
                self._walk_body(
                    stmt.body,
                    env_stack + [cls_env],
                    is_class_body=True,
                    is_module_body=False,
                    deferred_fns=local_deferred,
                    module_history=module_history,
                )

        if own_deferred and local_deferred:
            # Build effective enclosing environment for deferred functions:
            # For module scope, merge all module-level historical bindings so late definitions
            # are visible and post-def rebindings become conservatively ambiguous.
            effective_env = dict(cur_env)
            if is_module_body and module_history is not None:
                for name, hist_b in module_history.items():
                    current = effective_env.get(name)
                    if (hist_b.kind == "re_flag" and hist_b.bitmask is None and current is not None
                            and (current.kind == "zero_int" or
                                 (current.kind == "re_flag" and current.bitmask == 0))):
                        # Old nonzero global values cannot establish misuse for
                        # deferred calls whose final value is known to be zero.
                        effective_env[name] = _Binding("ambiguous_flag")
                        continue
                    if name in effective_env:
                        effective_env[name] = _merge_binding(effective_env[name], hist_b) or hist_b
                    else:
                        effective_env[name] = hist_b
            base_stack = env_stack[:-1] + [effective_env]
            for fn_node, _was_class_method in local_deferred:
                fn_env = self._seed_function_env(fn_node, base_stack[0])
                _, nonlocal_mutated = _collect_global_nonlocal_mutations(fn_node.body)
                # Class-body variables are not added to base_stack because class methods
                # are deferred to the enclosing non-class scope.
                self._walk_body(
                    fn_node.body,
                    base_stack + [fn_env],
                    is_class_body=False,
                    is_module_body=False,
                )
                if nonlocal_mutated:
                    for name in nonlocal_mutated:
                        if name in cur_env:
                            cur_env[name] = _merge_binding(cur_env[name], _Binding("non_re")) or _Binding("non_re")


def analyze_file(path: Path, document: dict[str, Any], timeout: float) -> list[dict[str, Any]]:
    """Analyze a single Python file for stdlib re positional-flag defects."""
    _ = document
    deadline = time.perf_counter() + max(0.1, float(timeout))
    raw = path.read_bytes()
    if len(raw) > MAX_SOURCE:
        raise IncompleteRePositionalFlagsAnalysis(
            f"Source exceeds {MAX_SOURCE} bytes; Python re positional-flags analysis incomplete"
        )
    try:
        source = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise IncompleteRePositionalFlagsAnalysis(f"UTF-8 decode error: {exc}") from exc

    try:
        tree = ast.parse(source, filename=str(path))
        sym_root = symtable.symtable(source, str(path), "exec")
    except (SyntaxError, ValueError, RecursionError) as exc:
        raise IncompleteRePositionalFlagsAnalysis(f"Python AST/symtable parse failed: {exc}") from exc

    state = _AnalyzerState(
        source=source,
        lines=source.splitlines(),
        file_path=str(path),
        deadline=deadline,
    )
    analyzer = _ScopeAnalyzer(state, sym_root)
    globals_mutated, _ = _collect_global_nonlocal_mutations(tree.body)
    module_env: dict[str, _Binding] = {}
    module_history: dict[str, _Binding] = {name: _Binding("non_re") for name in globals_mutated}

    # Pre-seed module_history for global-mutated names so any module binding of those names
    # immediately becomes conservatively ambiguous without tainting unrelated verified findings.
    analyzer._walk_body(
        tree.body,
        [module_env],
        is_class_body=False,
        is_module_body=True,
        module_history=module_history,
    )

    if path.read_bytes() != raw:
        raise IncompleteRePositionalFlagsAnalysis(
            "Source changed during Python re positional-flags verification", source_changed=True)

    incomplete_reasons = list(state.incomplete_reasons)
    module_tainted = False
    if state.has_candidate_call:
        if state.dynamic_hazards or state.re_mutations:
            module_tainted = True
        incomplete_reasons.extend(state.dynamic_hazards)
        incomplete_reasons.extend(state.re_mutations)

    if incomplete_reasons:
        unique_reasons = list(dict.fromkeys(incomplete_reasons))
        promoted_findings = [] if module_tainted else state.findings
        raise IncompleteRePositionalFlagsAnalysis(
            "; ".join(unique_reasons),
            findings=promoted_findings,
        )

    return state.findings


def diagnostic_rule(rule_doc: dict[str, Any], verification: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of the rule document enriched with concrete call details."""
    doc = copy.deepcopy(rule_doc)
    func = verification.get("function", "re.sub")
    param = verification.get("parameter", "count")
    flags = verification.get("flags") or []
    flag_list = ", ".join(flags) if flags else "re.RegexFlag"
    doc["causalWhy"] = (
        f"This call passes stdlib regex flags ({flag_list}) "
        f"as the positional `{param}` argument to `{func}()`. Python interprets that "
        f"positional argument as the maximum replacement/split count rather than `flags`, "
        f"silently running with `flags=0` and truncating work after the flag's integer bitmask."
    )
    return doc
