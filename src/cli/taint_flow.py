"""Deterministic cross-function taint and execution-ordered guard flow analyzer.

Zero LLM calls, zero background daemons, strict hop/file/cycle bounds.
Provides:
  1. `analyze_match_flow`: execution-ordered pre-sink guard verification
     (`GUARDED_SAFE` | `TAINTED_UNGUARDED` | `UNRESOLVED`), rejecting
     post-sink guards, unchecked predicate returns, and swallowed try/catch guards.
  2. `scan_multi_hop_taint`: bounded 1-2 hop Source -> Builder Helper -> Verified Sink
     taint scanner catching hidden SQLi, SSRF, and CMDi that syntax-only rules miss.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path
import re

from .semantic_grounding import (
    STATUS_NON_SINK,
    STATUS_UNRESOLVED,
    STATUS_VERIFIED_SINK,
    _build_js_env,
    _build_python_env,
    _mask_js_strings_keep_lines,
    _py_find_enclosing_nodes,
    _unwrap_local_symbol,
    get_sink_expectation,
    resolve_match_grounding,
)
from .symbol_graph import (
    AliasResolver,
    DiskBackend,
    GitBackend,
    _strip_js_comments_keep_lines,
    safe_rel_path,
)

FLOW_GUARDED_SAFE = 'GUARDED_SAFE'
FLOW_TAINTED_UNGUARDED = 'TAINTED_UNGUARDED'
FLOW_UNRESOLVED = 'UNRESOLVED'

MAX_FLOW_HOPS = 2
MAX_LOCAL_HOPS = 4
MAX_TAINT_LEADS_PER_FILE = 10

_UNTRUSTED_JS_RE = re.compile(
    r'\b(?:req|request)\s*\.\s*(?:query|body|params|headers|cookies)\b'
    r'|\bformData\s*\.\s*get\s*\('
    r'|\bsearchParams\s*\.\s*get\s*\('
    r'|\bctx\s*\.\s*(?:query|params|request\.body)\b'
)

_UNTRUSTED_PY_ATTRS = frozenset({'args', 'GET', 'POST', 'query_params', 'params', 'form', 'json', 'data', 'headers'})
_UNTRUSTED_PY_BASES = frozenset({'request', 'req'})

_AUTH_GUARD_NAME_RE = re.compile(
    r'(?:require|assert|ensure|verify|check|enforce)[A-Z_a-z0-9]*(?:Auth|Admin|User|Session|Role|Perm|Access|Owner|Tenant)'
    r'|(?:get|current)(?:Server)?(?:Session|User|Auth)',
    re.IGNORECASE,
)
_SSRF_GUARD_NAME_RE = re.compile(
    r'(?:validate|assert|check|verify|ensure|is)[A-Z_a-z0-9]*(?:Public|Safe|Allowed)?(?:Url|Uri|Host|Endpoint|Target)',
    re.IGNORECASE,
)
_ALLOWLIST_GUARD_NAME_RE = re.compile(
    r'(?:assert|validate|ensure|check|sanitize|allow|whitelist|is)[A-Z_a-z0-9]*(?:Col|Column|Field|Ident|Identifier|Key|Sort|Order|Table|Safe|Allowed|Cmd|Arg)',
    re.IGNORECASE,
)


@dataclass(frozen=True)
class FlowResult:
    """Deterministic flow verdict for a single sink or AST match."""

    flow_status: str  # GUARDED_SAFE | TAINTED_UNGUARDED | UNRESOLVED
    flow_reason: str
    flow_trace: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            'flow_status': self.flow_status,
            'flow_reason': self.flow_reason[:120],
            'flow_trace': [t[:100] for t in self.flow_trace[:6]],
        }


def _rule_flow_family(rule_id: str) -> str:
    rid = (rule_id or '').strip().lower()
    if rid.startswith('frame-1-server-action-auth'):
        return 'AUTH_GUARD'
    if rid.startswith('sec-1-sql-injection') or rid.startswith('learned-orm-unsafe-raw') or rid == 'flow-sqli-multi-hop':
        return 'SQL_INJECTION'
    if rid.startswith('sec-2-ssrf-dynamic-url') or rid == 'flow-ssrf-multi-hop':
        return 'SSRF'
    if rid.startswith('sec-4-command-injection') or rid == 'flow-cmdi-multi-hop':
        return 'COMMAND_INJECTION'
    if rid.startswith('learned-path-traversal') or rid == 'flow-path-traversal-multi-hop':
        return 'PATH_TRAVERSAL'
    return 'GENERIC'


# ---------------------------------------------------------------------------
# Helper Body Inspection (Throwing vs Predicate, Guard Logic, Interpolation)
# ---------------------------------------------------------------------------

def _extract_js_function_body(scrubbed: str, func_name: str) -> tuple[list[str], str, int] | None:
    """Return (param_names, body_text, start_line) for a JS/TS function/arrow named func_name."""
    m = re.search(
        rf'(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s*\*?\s+{re.escape(func_name)}\s*(?:<[^>\n]*>)?\s*\(([^)\n]*)\)\s*(?::\s*[^\{{\n]+)?\s*\{{',
        scrubbed,
    )
    is_arrow_expr = False
    if not m:
        m = re.search(
            rf'(?:export\s+)?(?:const|let|var)\s+{re.escape(func_name)}\s*=\s*(?:async\s+)?(?:<[^>\n]*>)?\s*\(([^)\n]*)\)\s*(?::\s*[^=\n]+)?\s*=>\s*(\{{|[^\n;]+)',
            scrubbed,
        )
        if m and m.group(2) != '{':
            is_arrow_expr = True
    if not m:
        return None
    start_line = scrubbed[:m.start()].count('\n') + 1
    raw_params = m.group(1) or ''
    params: list[str] = []
    for p in raw_params.split(','):
        pm = re.match(r'^\s*(?:\.\.\.\s*)?([A-Za-z_$][\w$]*)', p)
        if pm:
            params.append(pm.group(1))
    if is_arrow_expr:
        return params, 'return ' + m.group(2).strip() + ';', start_line

    body_start = m.end()
    masked = _mask_js_strings_keep_lines(scrubbed)
    depth = 1
    body_end = body_start
    for idx in range(body_start, min(len(masked), body_start + 10000)):
        ch = masked[idx]
        if ch == '{':
            depth += 1
        elif ch == '}':
            depth -= 1
            if depth == 0:
                body_end = idx
                break
    return params, scrubbed[body_start:body_end], start_line


def _extract_py_function_node(text: str, func_name: str) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return None
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == func_name:
            return node
    return None


def _js_body_has_unswallowed_throw(body: str) -> bool:
    """Return True if JS/TS body contains throw or redirect(...) outside a swallowed catch."""
    masked = _mask_js_strings_keep_lines(body)
    return bool(re.search(r'\bthrow\b|\bredirect\s*\(|\bforbidden\s*\(|\bunauthorized\s*\(', masked))


def _py_node_has_raise(func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    return any(isinstance(n, ast.Raise) for n in ast.walk(func_node))


def _js_helper_guard_kind(
    target_rel: str,
    func_name: str,
    family: str,
    resolver: AliasResolver,
    backend: DiskBackend | GitBackend,
    depth: int = 0,
    visited: set[tuple[str, str]] | None = None,
) -> str:
    """Return 'THROWING_GUARD' | 'PREDICATE_GUARD' | 'NONE' for a JS/TS guard helper."""
    seen = set() if visited is None else visited
    key = (target_rel.casefold(), func_name)
    if depth >= MAX_FLOW_HOPS or key in seen:
        return 'NONE'
    text = backend.read_source(target_rel)
    if not text:
        return 'NONE'
    scrubbed = _strip_js_comments_keep_lines(text)
    extracted = _extract_js_function_body(scrubbed, func_name)
    if not extracted:
        return 'NONE'
    _, body, _ = extracted
    body_low = body.lower()

    has_throw = _js_body_has_unswallowed_throw(body)
    has_return = bool(re.search(r'\breturn\b', body))

    if family == 'AUTH_GUARD':
        has_check = bool(re.search(
            r'\b(?:session|user|auth|role|admin|permission|currentuser|getsession|token|unauthorized|forbidden)\b',
            body_low,
        ))
        if has_check:
            if has_throw:
                return 'THROWING_GUARD'
            if has_return:
                return 'PREDICATE_GUARD'
    elif family == 'SSRF':
        has_strong_ssrf = bool(re.search(
            r'\b(?:isprivate|isloopback|islinklocal|ipaddr|net\.isip|127\.0\.0\.1|169\.254|localhost|allowed_?hosts|allowlist|whitelist)\b',
            body_low,
        )) or bool(re.search(
            r'!\s*[a-z_$][\w$.]*(?:allowed|allowlist|whitelist)[\w$]*\s*\.\s*(?:has|includes)\s*\(',
            body_low,
        ))
        has_fixed_origin_prefix = bool(re.search(
            r'\.startswith\s*\(\s*[\'"`]https?://[a-z0-9.-]+/',
            body_low,
        ))
        if has_strong_ssrf and has_throw:
            return 'THROWING_GUARD'
        if (has_strong_ssrf or has_fixed_origin_prefix) and has_return and not has_throw:
            return 'PREDICATE_GUARD'
    elif family in ('SQL_INJECTION', 'COMMAND_INJECTION'):
        has_positive_throw_guard = bool(re.search(
            r'!\s*[A-Za-z_$][\w$.]*\.(?:has|includes)\s*\('
            r'|!\s*/\^[^/\n]+\$/[a-z]*\.test\s*\('
            r'|\breturn\s+(?:Number|parseInt|parseFloat|BigInt)\s*\('
            r'|!\s*Number\.(?:isFinite|isInteger)\s*\(',
            body,
        ))
        has_positive_pred_guard = bool(re.search(
            r'\breturn\s+[A-Za-z_$][\w$.]*(?:allowed|allowlist|whitelist)[\w$]*\.(?:has|includes)\s*\('
            r'|\breturn\s+/\^[^/\n]+\$/[a-z]*\.test\s*\(',
            body,
            re.IGNORECASE,
        ))
        if has_positive_throw_guard and has_throw:
            return 'THROWING_GUARD'
        if (has_positive_pred_guard or has_positive_throw_guard) and has_return and not has_throw:
            return 'PREDICATE_GUARD'
    elif family == 'PATH_TRAVERSAL':
        has_resolve_prefix = bool(
            re.search(r'\bpath\.(?:posix\.)?resolve\s*\(', body_low)
            and re.search(r'\.startswith\s*\(', body_low)
        )
        has_relative_prefix = bool(
            re.search(r'\bpath\.(?:posix\.)?relative\s*\(', body_low)
            and re.search(r'\.startswith\s*\(', body_low)
        )
        if has_resolve_prefix or has_relative_prefix:
            if has_throw:
                return 'THROWING_GUARD'
            if has_return:
                return 'PREDICATE_GUARD'

    # Check 1-hop delegation to another imported/local guard helper
    env, _, _ = _build_js_env(target_rel, text, len(text.splitlines()) + 1, resolver, backend)
    for m_call in re.finditer(r'\b([A-Za-z_$][\w$]*)\s*\(', _mask_js_strings_keep_lines(body)):
        callee = m_call.group(1)
        if callee == func_name:
            continue
        origin = env.get(callee)
        if origin and origin.kind == 'local' and origin.symbol:
            sub = _js_helper_guard_kind(origin.module, origin.symbol, family, resolver, backend, depth + 1, seen | {key})
            if sub != 'NONE':
                return sub
    return 'NONE'


def _py_helper_guard_kind(
    target_rel: str,
    func_name: str,
    family: str,
    resolver: AliasResolver,
    backend: DiskBackend | GitBackend,
    depth: int = 0,
    visited: set[tuple[str, str]] | None = None,
) -> str:
    """Return 'THROWING_GUARD' | 'PREDICATE_GUARD' | 'NONE' for a Python guard helper."""
    seen = set() if visited is None else visited
    key = (target_rel.casefold(), func_name)
    if depth >= MAX_FLOW_HOPS or key in seen:
        return 'NONE'
    text = backend.read_source(target_rel)
    if not text:
        return 'NONE'
    fnode = _extract_py_function_node(text, func_name)
    if fnode is None:
        return 'NONE'
    src_seg = ast.get_source_segment(text, fnode) or ''
    seg_low = src_seg.lower()

    has_check = False
    if family == 'SSRF':
        has_check = bool(re.search(
            r'\b(?:ipaddress|is_global|is_private|is_loopback|is_link_local|is_multicast|is_reserved|allowed_hosts|allowlist|whitelist|127\.0\.0\.1|169\.254|::1)\b'
            r'|\bhostname\s+not\s+in\s+[a-z_]*allow',
            seg_low,
        ))
    elif family in ('SQL_INJECTION', 'COMMAND_INJECTION'):
        has_check = bool(re.search(
            r'\bnot\s+in\s+'
            r'|\bre\.(?:fullmatch|match)\s*\(\s*r?[\'"]\^'
            r'|\breturn\s+(?:int|float)\s*\(',
            seg_low,
        ))
    elif family == 'AUTH_GUARD':
        has_check = bool(re.search(r'\b(?:session|user|admin|role|auth|permission)\b', seg_low))
    elif family == 'PATH_TRAVERSAL':
        has_check = bool(
            (
                '.resolve(' in seg_low
                or 'os.path.realpath(' in seg_low
                or 'os.path.abspath(' in seg_low
            )
            and (
                '.is_relative_to(' in seg_low
                or 'commonpath(' in seg_low
                or '.startswith(' in seg_low
            )
        )

    if has_check:
        if _py_node_has_raise(fnode):
            return 'THROWING_GUARD'
        if any(isinstance(n, ast.Return) for n in ast.walk(fnode)):
            return 'PREDICATE_GUARD'
    return 'NONE'


def _js_helper_interpolates_param(
    target_rel: str,
    func_name: str,
    arg_index: int,
    resolver: AliasResolver,
    backend: DiskBackend | GitBackend,
    depth: int = 0,
    visited: set[tuple[str, str]] | None = None,
    family: str = 'GENERIC',
) -> tuple[bool, list[str]]:
    """Return (True, trace_entries) if JS/TS helper returns interpolated/concatenated param without throwing guard."""
    seen = set() if visited is None else visited
    key = (target_rel.casefold(), func_name)
    if depth >= MAX_FLOW_HOPS or key in seen:
        return False, []
    text = backend.read_source(target_rel)
    if not text:
        return False, []
    scrubbed = _strip_js_comments_keep_lines(text)
    extracted = _extract_js_function_body(scrubbed, func_name)
    if not extracted:
        return False, []
    params, body, start_line = extracted
    if arg_index >= len(params):
        return False, []
    pname = params[arg_index]

    # If helper itself enforces a throwing allowlist/SSRF/containment guard on pname, do NOT treat as unsafe builder
    if _js_body_has_unswallowed_throw(body) and (
        re.search(
            r'\.(?:has|includes)\s*\(|\b(?:allowed|allowlist|ipaddress|isprivate)\b|\^\s*\[',
            body,
            re.IGNORECASE,
        )
        or (
            family == 'PATH_TRAVERSAL'
            and re.search(r'\bpath\.(?:posix\.)?(?:resolve|relative)\s*\(', body)
            and re.search(r'\.startsWith\s*\(', body)
        )
    ):
        return False, []

    def _strip_js_basename_calls(expr: str) -> str:
        """Remove `path.basename(...)` / `path.posix.basename(...)` invocations with balanced parens."""
        out = expr
        while True:
            m_b = re.search(r'\bpath\.(?:posix\.)?basename\s*\(', out)
            if not m_b:
                return out
            depth = 0
            end_idx = len(out)
            for idx in range(m_b.end() - 1, len(out)):
                if out[idx] == '(':
                    depth += 1
                elif out[idx] == ')':
                    depth -= 1
                    if depth == 0:
                        end_idx = idx + 1
                        break
            out = out[:m_b.start()] + out[end_idx:]

    def _is_unsafe_path_op(expr: str, tv: str) -> bool:
        if family != 'PATH_TRAVERSAL':
            return False
        stripped_expr = _strip_js_basename_calls(expr)
        return bool(re.search(rf'\bpath\.(?:posix\.)?(?:join|resolve)\s*\([^;\n]*\b{re.escape(tv)}\b', stripped_expr))

    # Check direct template literal interpolation, concatenation, or unsafe path.join/resolve involving pname
    tainted_vars = {pname}
    built_vars: set[str] = set()
    for m_a in re.finditer(r'\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([^;\n]+)', body):
        var_n, rhs = m_a.group(1), m_a.group(2)
        rhs_check = _strip_js_basename_calls(rhs) if family == 'PATH_TRAVERSAL' else rhs
        if any(re.search(rf'\b{re.escape(tv)}\b', rhs_check) for tv in tainted_vars):
            if re.search(r'\b(?:Number|parseInt|parseFloat|BigInt)\s*\(', rhs_check):
                continue
            tainted_vars.add(var_n)
            if (
                '`' in rhs_check and '${' in rhs_check
                or '+' in rhs_check
                or any(_is_unsafe_path_op(rhs, tv) for tv in tainted_vars)
            ):
                built_vars.add(var_n)

    for m_ret in re.finditer(r'\breturn\s+([^;\n]+)', body):
        ret_expr = m_ret.group(1).strip()
        ret_line = start_line + body[:m_ret.start()].count('\n')
        ret_check = _strip_js_basename_calls(ret_expr) if family == 'PATH_TRAVERSAL' else ret_expr
        if any(
            re.search(rf'`[^`]*\$\{{[^}}]*\b{re.escape(tv)}\b[^}}]*\}}[^`]*`', ret_check)
            for tv in tainted_vars
        ):
            return True, [f'{target_rel}:{ret_line} (template interpolation in {func_name})']
        if any(
            re.search(rf'''(?:['"][^'"]*['"]\s*\+\s*[^;]*\b{re.escape(tv)}\b|\b{re.escape(tv)}\b[^;]*\+\s*['"])''', ret_check)
            for tv in tainted_vars
        ):
            return True, [f'{target_rel}:{ret_line} (string concatenation in {func_name})']
        if any(_is_unsafe_path_op(ret_expr, tv) for tv in tainted_vars):
            return True, [f'{target_rel}:{ret_line} (path join/resolve without containment in {func_name})']
        # Check if ret_expr is a tainted variable built via template/concat/path op
        if ret_expr in built_vars:
            return True, [f'{target_rel}:{ret_line} (built path/query return in {func_name})']
    return False, []


def _py_helper_interpolates_param(
    target_rel: str,
    func_name: str,
    arg_index: int,
    resolver: AliasResolver,
    backend: DiskBackend | GitBackend,
    depth: int = 0,
    visited: set[tuple[str, str]] | None = None,
    family: str = 'GENERIC',
) -> tuple[bool, list[str]]:
    """Return (True, trace_entries) if Python helper returns f-string/concat/%/.format/path-join of param."""
    seen = set() if visited is None else visited
    key = (target_rel.casefold(), func_name)
    if depth >= MAX_FLOW_HOPS or key in seen:
        return False, []
    text = backend.read_source(target_rel)
    if not text:
        return False, []
    if family == 'PATH_TRAVERSAL' and _py_helper_guard_kind(target_rel, func_name, 'PATH_TRAVERSAL', resolver, backend, depth, seen) == 'THROWING_GUARD':
        return False, []
    fnode = _extract_py_function_node(text, func_name)
    if fnode is None:
        return False, []
    args = [*fnode.args.posonlyargs, *fnode.args.args]
    if arg_index >= len(args):
        return False, []
    pname = args[arg_index].arg

    include_path_ops = (family == 'PATH_TRAVERSAL')
    tainted = {pname}
    interpolated = set()
    for stmt in fnode.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            tgt = stmt.targets[0].id
            if family == 'PATH_TRAVERSAL' and _py_is_safe_path_expr(stmt.value):
                continue
            if _py_expr_is_interpolated_with(stmt.value, tainted, include_path_ops=include_path_ops):
                tainted.add(tgt)
                interpolated.add(tgt)
            elif _py_expr_uses_any(stmt.value, tainted) and not _py_is_safe_coercion(stmt.value):
                tainted.add(tgt)
        elif isinstance(stmt, ast.Return) and stmt.value is not None:
            if family == 'PATH_TRAVERSAL' and _py_is_safe_path_expr(stmt.value):
                continue
            if _py_expr_is_interpolated_with(stmt.value, tainted, include_path_ops=include_path_ops) or (
                isinstance(stmt.value, ast.Name) and stmt.value.id in interpolated
            ):
                return True, [f'{target_rel}:{stmt.lineno} (path/string builder in {func_name})']
    return False, []


def _py_expr_uses_any(node: ast.AST | None, names: set[str], *, skip_safe_path: bool = False) -> bool:
    if node is None:
        return False
    if skip_safe_path and _py_is_safe_path_expr(node):
        return False
    if isinstance(node, ast.Name) and node.id in names:
        return True
    return any(_py_expr_uses_any(child, names, skip_safe_path=skip_safe_path) for child in ast.iter_child_nodes(node))


def _py_is_safe_coercion(node: ast.AST | None) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in {'int', 'float', 'bool'}
    )


def _py_is_safe_path_expr(node: ast.AST | None) -> bool:
    """Return True if Python AST expression is os.path.basename / secure_filename / Path(...).name."""
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Attribute) and node.func.attr == 'basename':
            return True
        if isinstance(node.func, ast.Name) and node.func.id in {'basename', 'secure_filename'}:
            return True
    if isinstance(node, ast.Attribute) and node.attr == 'name' and isinstance(node.value, ast.Call):
        return isinstance(node.value.func, ast.Name) and node.value.func.id == 'Path'
    return False


def _py_expr_is_interpolated_with(
    node: ast.AST | None,
    tainted: set[str],
    *,
    include_path_ops: bool = False,
) -> bool:
    if node is None:
        return False
    if isinstance(node, ast.JoinedStr):
        return any(
            isinstance(v, ast.FormattedValue) and _py_expr_uses_any(v.value, tainted, skip_safe_path=include_path_ops)
            for v in node.values
        )
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return _py_expr_uses_any(node, tainted, skip_safe_path=include_path_ops)
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == 'format'
        and _py_expr_uses_any(node, tainted, skip_safe_path=include_path_ops)
    ):
        return True
    if include_path_ops:
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div) and _py_expr_uses_any(node, tainted, skip_safe_path=True):
            return True
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in {'join', 'abspath', 'normpath'}
            and _py_expr_uses_any(node, tainted, skip_safe_path=True)
        ):
            return True
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == 'Path'
            and _py_expr_uses_any(node, tainted, skip_safe_path=True)
        ):
            return True
    return False


# ---------------------------------------------------------------------------
# JS/TS Enclosing Function Extraction & Swallowed Try/Catch Detection
# ---------------------------------------------------------------------------

def _js_enclosing_function_lines(scrubbed: str, target_line: int) -> tuple[int, int, set[str]]:
    """Return (start_line, end_line, param_names) of the innermost JS/TS function containing target_line."""
    masked = _mask_js_strings_keep_lines(scrubbed)
    lines = masked.splitlines()
    if not lines:
        return 1, 1, set()
    # Track function-like opening braces on a stack
    fn_stack: list[tuple[int, int, set[str]]] = []  # (brace_depth, start_line, params)
    brace_depth = 0
    pending_fn: tuple[int, set[str]] | None = None
    best: tuple[int, int, set[str]] = (1, len(lines), set())

    for ln_no, bline in enumerate(lines, start=1):
        m_fn = re.search(r'\bfunction\s*\*?(?:\s+[A-Za-z_$][\w$]*)?\s*(?:<[^>\n]*>)?\s*\(([^()\n]*)\)', bline)
        m_arr = re.search(r'\(([^()\n]*)\)\s*(?::\s*[^=\{\n]+)?\s*=>', bline) if not m_fn else None
        m_meth = None
        if not m_fn and not m_arr:
            m_meth = re.match(
                r'^\s*(?:(?:public|private|protected|static|readonly|async)\s+)*'
                r'([A-Za-z_$][\w$]*)\s*(?:<[^>\n]*>)?\s*\(([^()\n]*)\)\s*(?::\s*[^\{\n]+)?\s*\{',
                bline,
            )
            if m_meth and m_meth.group(1) in {'if', 'for', 'while', 'switch', 'catch', 'with'}:
                m_meth = None
        if m_fn or m_arr or m_meth:
            raw_p = (m_fn.group(1) if m_fn else (m_arr.group(1) if m_arr else m_meth.group(2))) or ''
            pnames = set()
            for item in raw_p.split(','):
                pm = re.match(r'^\s*(?:(?:public|private|protected|readonly)\s+)*(?:\.\.\.\s*)?([A-Za-z_$][\w$]*)', item)
                if pm:
                    pnames.add(pm.group(1))
            pending_fn = (ln_no, pnames)

        for ch in bline:
            if ch == '{':
                brace_depth += 1
                if pending_fn is not None:
                    fn_stack.append((brace_depth, pending_fn[0], pending_fn[1]))
                    pending_fn = None
            elif ch == '}':
                if fn_stack and fn_stack[-1][0] == brace_depth:
                    _, s_ln, pnames = fn_stack.pop()
                    if s_ln <= target_line <= ln_no:
                        if (ln_no - s_ln) <= (best[1] - best[0]):
                            best = (s_ln, ln_no, pnames)
                brace_depth = max(0, brace_depth - 1)

    for _, s_ln, pnames in reversed(fn_stack):
        if s_ln <= target_line:
            best = (s_ln, len(lines), pnames)
            break
    return best


def _js_swallowed_try_line_ranges(scrubbed: str, start_line: int, end_line: int) -> list[tuple[int, int]]:
    """Return 1-based (try_start, try_end) line ranges whose catch block does not rethrow/return/redirect."""
    masked_lines = _mask_js_strings_keep_lines(scrubbed).splitlines()
    sub = '\n'.join(masked_lines[max(0, start_line - 1):min(len(masked_lines), end_line)])
    ranges: list[tuple[int, int]] = []
    for m_try in re.finditer(r'\btry\s*\{', sub):
        t_open = m_try.end() - 1
        depth = 0
        t_close = -1
        for i in range(t_open, len(sub)):
            if sub[i] == '{':
                depth += 1
            elif sub[i] == '}':
                depth -= 1
                if depth == 0:
                    t_close = i
                    break
        if t_close == -1:
            continue
        after = sub[t_close + 1:]
        m_catch = re.match(r'\s*catch\s*(?:\([^)]*\))?\s*\{', after)
        if not m_catch:
            continue
        c_open = t_close + 1 + m_catch.end() - 1
        depth = 0
        c_close = -1
        for i in range(c_open, len(sub)):
            if sub[i] == '{':
                depth += 1
            elif sub[i] == '}':
                depth -= 1
                if depth == 0:
                    c_close = i
                    break
        if c_close == -1:
            continue
        catch_body = sub[c_open + 1:c_close]
        if not re.search(r'\b(?:throw|return|redirect)\b', catch_body):
            ts = start_line + sub[:m_try.start()].count('\n')
            te = start_line + sub[:t_close].count('\n')
            ranges.append((ts, te))
    return ranges


def _line_in_ranges(ln: int, ranges: list[tuple[int, int]]) -> bool:
    return any(a <= ln <= b for a, b in ranges)


def _py_swallowed_try_line_ranges(func_node: ast.AST) -> list[tuple[int, int]]:
    ranges: list[tuple[int, int]] = []
    for node in ast.walk(func_node):
        if isinstance(node, ast.Try):
            for h in node.handlers:
                exits = any(isinstance(n, (ast.Raise, ast.Return)) for n in ast.walk(h))
                if not exits and node.body:
                    ts = node.lineno
                    te = getattr(node.body[-1], 'end_lineno', ts) or ts
                    ranges.append((ts, te))
                    break
    return ranges


# ---------------------------------------------------------------------------
# Pre-Sink Guard & Execution-Order Verifier (`analyze_match_flow`)
# ---------------------------------------------------------------------------

def _js_call_is_checked_branch(line_text: str, callee: str) -> bool:
    """Return True if `if (!callee(...))` or `if (!await callee(...))` appears with throw/return/redirect."""
    return bool(re.search(
        rf'\bif\s*\(\s*!\s*(?:await\s+)?{re.escape(callee)}\s*\(',
        line_text,
    ))


def _js_block_exits_early(lines: list[str], if_idx: int) -> bool:
    window = '\n'.join(lines[if_idx:min(len(lines), if_idx + 4)])
    return bool(re.search(r'\b(?:throw|return|redirect)\b', window))


def _js_line_unconditional_map(
    masked_lines: list[str],
    fn_start: int,
    fn_end: int,
    swallowed_ranges: list[tuple[int, int]],
) -> dict[int, bool]:
    """Map each line number in [fn_start, fn_end] to True iff at unconditional function/non-swallowed-try level."""
    flags: dict[int, bool] = {}
    stack: list[str] = []
    fn_opened = False
    prev_nonempty = ''
    for ln_no in range(fn_start, fn_end + 1):
        b_ln = masked_lines[ln_no - 1] if 0 <= ln_no - 1 < len(masked_lines) else ''
        flags[ln_no] = fn_opened and ('cond' not in stack)
        for idx, ch in enumerate(b_ln):
            if ch == '{':
                if not fn_opened:
                    fn_opened = True
                    stack.append('fn')
                else:
                    prefix = b_ln[:idx].strip() or prev_nonempty
                    if re.search(r'\btry\s*$', prefix) and not _line_in_ranges(ln_no, swallowed_ranges):
                        stack.append('try_unswallowed')
                    else:
                        stack.append('cond')
            elif ch == '}':
                if stack:
                    stack.pop()
        if b_ln.strip():
            prev_nonempty = b_ln.strip()
    return flags


def _js_is_conditional_prefix(b_ln: str) -> bool:
    return bool(re.match(r'^\s*(?:if|else\s+if|else|for|while|switch|catch)\b', b_ln))


def _analyze_js_match_flow(
    rel_path: str,
    sink_line: int,
    family: str,
    matched_text: str,
    text: str,
    resolver: AliasResolver,
    backend: DiskBackend | GitBackend,
) -> FlowResult:
    scrubbed = _strip_js_comments_keep_lines(text)
    all_lines = scrubbed.splitlines()
    masked_lines = _mask_js_strings_keep_lines(scrubbed).splitlines()
    fn_start, fn_end, _ = _js_enclosing_function_lines(scrubbed, sink_line)
    swallowed_ranges = _js_swallowed_try_line_ranges(scrubbed, fn_start, fn_end)
    uncond_map = _js_line_unconditional_map(masked_lines, fn_start, fn_end, swallowed_ranges)
    env, _, _ = _build_js_env(rel_path, text, sink_line, resolver, backend)

    # 1. AUTH_GUARD (frame-1-server-action-auth)
    if family == 'AUTH_GUARD':
        saw_post_sink = False
        saw_swallowed = False
        saw_unchecked = False

        # Scan all lines in function to distinguish pre-sink vs post-sink vs swallowed vs unchecked
        pre_session_vars: set[str] = set()
        for ln_no in range(fn_start, fn_end + 1):
            b_ln = masked_lines[ln_no - 1] if ln_no - 1 < len(masked_lines) else ''
            in_swallowed = _line_in_ranges(ln_no, swallowed_ranges)
            is_uncond = uncond_map.get(ln_no, False)
            is_cond_stmt = _js_is_conditional_prefix(b_ln)

            # Inline session assignment + early exit check (must be unconditional)
            if ln_no < sink_line and not in_swallowed and is_uncond:
                if not is_cond_stmt:
                    m_sess = re.search(
                        r'\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?(?:getServerSession|getSession|auth|currentUser)\s*\(',
                        b_ln,
                    )
                    if m_sess:
                        pre_session_vars.add(m_sess.group(1))
                for sv in pre_session_vars:
                    if re.search(rf'\bif\s*\([^)]*!\s*{re.escape(sv)}\b', b_ln) and _js_block_exits_early(masked_lines, ln_no - 1):
                        return FlowResult(
                            FLOW_GUARDED_SAFE,
                            f'Session check on {sv} enforces early exit before mutation',
                            (f'{rel_path}:{ln_no} (auth session guard)', f'{rel_path}:{sink_line} (mutation)'),
                        )

            for m_call in re.finditer(r'\b([A-Za-z_$][\w$]*)\s*\(', b_ln):
                callee = m_call.group(1)
                if not _AUTH_GUARD_NAME_RE.search(callee):
                    continue
                origin = env.get(callee)
                g_kind = 'NONE'
                trace_hop = ''
                if origin and origin.kind == 'local' and origin.symbol:
                    g_kind = _js_helper_guard_kind(origin.module, origin.symbol, 'AUTH_GUARD', resolver, backend)
                    trace_hop = f'{origin.module}#{origin.symbol}'
                elif re.match(r'^(?:require|assert|ensure|enforce)', callee, re.IGNORECASE):
                    # External/unresolvable requireAuth helper name - only inspect if local; stay conservative
                    g_kind = 'NONE'

                if g_kind == 'NONE':
                    continue
                if ln_no >= sink_line:
                    saw_post_sink = True
                    continue
                if in_swallowed:
                    saw_swallowed = True
                    continue
                if g_kind == 'THROWING_GUARD':
                    if is_uncond and not is_cond_stmt:
                        return FlowResult(
                            FLOW_GUARDED_SAFE,
                            f'Throwing auth guard {callee} executes before mutation',
                            (f'{rel_path}:{ln_no} ({callee})', f'{trace_hop} (throws on unauthorized)', f'{rel_path}:{sink_line} (mutation)'),
                        )
                    continue
                if g_kind == 'PREDICATE_GUARD':
                    if is_uncond and _js_call_is_checked_branch(b_ln, callee) and _js_block_exits_early(masked_lines, ln_no - 1):
                        return FlowResult(
                            FLOW_GUARDED_SAFE,
                            f'Checked auth predicate {callee} exits before mutation',
                            (f'{rel_path}:{ln_no} (if !{callee})', f'{rel_path}:{sink_line} (mutation)'),
                        )
                    if not _js_call_is_checked_branch(b_ln, callee):
                        saw_unchecked = True

        if saw_post_sink:
            return FlowResult(FLOW_TAINTED_UNGUARDED, 'POST_SINK_GUARD: auth guard runs after mutation', (f'{rel_path}:{sink_line} (mutation before guard)',))
        if saw_swallowed:
            return FlowResult(FLOW_TAINTED_UNGUARDED, 'SWALLOWED_GUARD: auth guard exception swallowed by try/catch', (f'{rel_path}:{sink_line} (mutation after swallowed guard)',))
        if saw_unchecked:
            return FlowResult(FLOW_TAINTED_UNGUARDED, 'UNCHECKED_GUARD_RETURN: auth predicate return ignored', (f'{rel_path}:{sink_line} (unchecked auth predicate)',))
        return FlowResult(FLOW_UNRESOLVED, 'No provable pre-sink auth guard found', ())

    # 2. SQL_INJECTION / COMMAND_INJECTION / SSRF / PATH_TRAVERSAL
    sink_text = matched_text or (all_lines[sink_line - 1] if 1 <= sink_line <= len(all_lines) else '')
    arg_vars = _js_extract_sink_arg_vars(sink_text, family)
    if not arg_vars:
        return FlowResult(FLOW_UNRESOLVED, 'No dynamic argument identifiers extracted at sink', ())

    # Check each dynamic variable for pre-sink guard / coercion / allowlist / containment check
    safe_reasons: list[str] = []
    broken_reason: str | None = None
    unresolved_reason: str | None = None
    for var in sorted(arg_vars):
        status, reason = _js_check_var_guarded(
            rel_path, var, sink_line, fn_start, fn_end, family, all_lines, masked_lines,
            swallowed_ranges, uncond_map, env, resolver, backend,
        )
        if status == FLOW_GUARDED_SAFE:
            safe_reasons.append(reason)
        elif status == FLOW_TAINTED_UNGUARDED and broken_reason is None:
            broken_reason = reason
        elif status == FLOW_UNRESOLVED and unresolved_reason is None:
            unresolved_reason = f'Argument {var} lacks provable pre-sink guard'

    if broken_reason:
        return FlowResult(FLOW_TAINTED_UNGUARDED, broken_reason, (f'{rel_path}:{sink_line} ({broken_reason})',))
    if unresolved_reason:
        return FlowResult(FLOW_UNRESOLVED, unresolved_reason, ())
    if safe_reasons:
        return FlowResult(FLOW_GUARDED_SAFE, '; '.join(safe_reasons)[:120], (f'{rel_path}:{sink_line} (pre-sink guarded)',))
    return FlowResult(FLOW_UNRESOLVED, 'Argument flow unresolved', ())


def _js_extract_sink_arg_vars(sink_text: str, family: str = 'GENERIC') -> set[str]:
    """Extract dynamic identifier names passed inside a JS/TS sink call (and sendFile root option)."""
    m = re.search(r'\((.*)\)', sink_text, re.DOTALL)
    if not m:
        return set()
    args_str = m.group(1).strip()
    top_args: list[str] = []
    depth = 0
    cur: list[str] = []
    for ch in args_str:
        if ch in '([{':
            depth += 1
        elif ch in ')]}':
            depth = max(0, depth - 1)
        if ch == ',' and depth == 0:
            top_args.append(''.join(cur).strip())
            cur = []
            continue
        cur.append(ch)
    if cur:
        top_args.append(''.join(cur).strip())

    target_exprs = [top_args[0]] if top_args and top_args[0] else []
    if family == 'PATH_TRAVERSAL' and len(top_args) >= 2 and re.search(r'\bsendFile\s*\(', sink_text):
        m_root = re.search(r'\broot\s*:\s*([^,}]+)', top_args[1])
        if m_root and m_root.group(1).strip():
            target_exprs.append(m_root.group(1).strip())
        elif re.search(r'(?:\{|,)\s*root\s*(?:,|})', top_args[1]):
            target_exprs.append('root')
    if not target_exprs:
        return set()

    skip_idents = {
        'true', 'false', 'null', 'undefined', 'await', 'new', 'typeof',
        'Number', 'parseInt', 'parseFloat', 'String', '__dirname', '__filename', 'path', 'process',
    }
    vars_found: set[str] = set()
    for expr in target_exprs:
        for tm in re.finditer(r'\$\{([^}]+)\}', expr):
            for im in re.finditer(r'\b([A-Za-z_$][\w$]*)\b', tm.group(1)):
                ident = im.group(1)
                if ident not in skip_idents:
                    vars_found.add(ident)
        no_str = _mask_js_strings_keep_lines(expr)
        for im in re.finditer(r'\b([A-Za-z_$][\w$]*)\b', no_str):
            ident = im.group(1)
            if ident not in skip_idents:
                vars_found.add(ident)
    return vars_found


def _js_eval_rhs_safe(
    var: str,
    rhs: str,
    family: str,
    env: dict,
    resolver: AliasResolver,
    backend: DiskBackend | GitBackend,
) -> str | None:
    """Return safety reason if JS/TS RHS is a provably safe value for `var`, else None."""
    rhs_s = rhs.strip()
    if family in ('SQL_INJECTION', 'COMMAND_INJECTION'):
        if re.match(r'^(?:Number|parseInt|parseFloat|BigInt)\s*\(', rhs_s):
            return f'{var} coerced via numeric constructor'
        if re.match(r'^[A-Z][A-Z0-9_]*\s*\[', rhs_s):
            return f'{var} selected from constant allowlist map'
    if family == 'PATH_TRAVERSAL':
        if re.search(r'\bpath\.(?:posix\.)?basename\s*\(', rhs_s):
            return f'{var} sanitized via path.basename'
    m_hcall = re.match(r'^(?:await\s+)?([A-Za-z_$][\w$]*)\s*\(', rhs_s)
    if m_hcall:
        helper_name = m_hcall.group(1)
        origin = env.get(helper_name)
        if origin and origin.kind == 'local' and origin.symbol:
            g_kind = _js_helper_guard_kind(origin.module, origin.symbol, family, resolver, backend)
            if g_kind == 'THROWING_GUARD':
                return f'{var} validated by throwing helper {helper_name}'
    return None


def _js_check_var_guarded(
    rel_path: str,
    var: str,
    sink_line: int,
    fn_start: int,
    fn_end: int,
    family: str,
    all_lines: list[str],
    masked_lines: list[str],
    swallowed_ranges: list[tuple[int, int]],
    uncond_map: dict[int, bool],
    env: dict,
    resolver: AliasResolver,
    backend: DiskBackend | GitBackend,
) -> tuple[str, str]:
    """Check if JS/TS variable `var` is provably safe on all paths before `sink_line`."""
    saw_post_sink = False
    saw_unchecked = False
    saw_swallowed = False
    var_safe_reason: str | None = None
    resolved_via_path_resolve = False
    rel_check_vars: set[str] = set()

    # Inline coercion / basename on the sink line itself
    sink_raw = all_lines[sink_line - 1] if 1 <= sink_line <= len(all_lines) else ''
    if family in ('SQL_INJECTION', 'COMMAND_INJECTION') and re.search(
        rf'\b(?:Number|parseInt|parseFloat|BigInt)\s*\(\s*{re.escape(var)}\b',
        sink_raw,
    ):
        return FLOW_GUARDED_SAFE, f'Numeric coercion on {var}'
    if family == 'PATH_TRAVERSAL' and re.search(
        rf'\bpath\.(?:posix\.)?basename\s*\(\s*{re.escape(var)}\b',
        sink_raw,
    ):
        return FLOW_GUARDED_SAFE, f'Basename sanitization on {var}'

    decl_re = re.compile(rf'\b(?:const|let|var)\s+{re.escape(var)}\s*(?::[^=;\n]+)?=\s*([^;\n]+)')
    reasgn_re = re.compile(rf'(?<![.\w$]){re.escape(var)}\s*(\+=|-=|\*=|(?<![=!<>])=(?![=>]))\s*([^;\n]+)')
    rel_decl_re = re.compile(
        rf'\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=;\n]+)?=\s*path\.(?:posix\.)?relative\s*\([^,;\n]+,\s*{re.escape(var)}\s*\)'
    )

    for ln_no in range(fn_start, fn_end + 1):
        raw_ln = all_lines[ln_no - 1] if ln_no - 1 < len(all_lines) else ''
        b_ln = masked_lines[ln_no - 1] if ln_no - 1 < len(masked_lines) else ''
        in_swallowed = _line_in_ranges(ln_no, swallowed_ranges)
        is_uncond = uncond_map.get(ln_no, False)
        is_cond_stmt = _js_is_conditional_prefix(b_ln)

        # 1. Declarations / reassignments / augmentations to `var` before sink_line
        if ln_no < sink_line:
            m_decl = decl_re.search(raw_ln)
            if m_decl:
                rhs = m_decl.group(1)
                rhs_safe = _js_eval_rhs_safe(var, rhs, family, env, resolver, backend)
                if rhs_safe and is_uncond and not is_cond_stmt and not in_swallowed:
                    var_safe_reason = rhs_safe
                    resolved_via_path_resolve = False
                else:
                    var_safe_reason = None
                    resolved_via_path_resolve = (
                        family == 'PATH_TRAVERSAL'
                        and is_uncond and not is_cond_stmt and not in_swallowed
                        and bool(re.search(r'\bpath\.(?:posix\.)?resolve\s*\(', rhs))
                    )
                rel_check_vars.clear()
            else:
                m_re = reasgn_re.search(raw_ln)
                if m_re:
                    op, rhs = m_re.group(1), m_re.group(2)
                    if op != '=':
                        var_safe_reason = None
                        resolved_via_path_resolve = False
                    else:
                        rhs_safe = _js_eval_rhs_safe(var, rhs, family, env, resolver, backend)
                        if rhs_safe and is_uncond and not is_cond_stmt and not in_swallowed:
                            var_safe_reason = rhs_safe
                            resolved_via_path_resolve = False
                        else:
                            var_safe_reason = None
                            resolved_via_path_resolve = (
                                family == 'PATH_TRAVERSAL'
                                and is_uncond and not is_cond_stmt and not in_swallowed
                                and bool(re.search(r'\bpath\.(?:posix\.)?resolve\s*\(', rhs))
                            )
                    rel_check_vars.clear()
            if family == 'PATH_TRAVERSAL' and is_uncond and not is_cond_stmt and not in_swallowed:
                m_rel = rel_decl_re.search(raw_ln)
                if m_rel:
                    rel_check_vars.add(m_rel.group(1))

        # 2. Pre-sink unconditional inline allowlist / regex / SSRF / path-containment guard on `var`
        if ln_no < sink_line and not in_swallowed and is_uncond:
            if family in ('SQL_INJECTION', 'COMMAND_INJECTION'):
                if re.search(rf'\bif\s*\(\s*![A-Za-z_$][\w$]*\.(?:has|includes)\s*\(\s*{re.escape(var)}\s*\)', b_ln):
                    if _js_block_exits_early(masked_lines, ln_no - 1):
                        var_safe_reason = f'Allowlist guard on {var} before sink'
                if re.search(rf'\bif\s*\(\s*!/\^[^/\n]+\$/[a-z]*\.test\s*\(\s*{re.escape(var)}\s*\)', raw_ln):
                    if _js_block_exits_early(masked_lines, ln_no - 1):
                        var_safe_reason = f'Anchored regex guard on {var} before sink'
            elif family == 'SSRF':
                if re.search(r'\b(?:ALLOWED_HOSTS|isPrivate|isLoopback)\b', b_ln) and _js_block_exits_early(masked_lines, ln_no - 1):
                    var_safe_reason = f'SSRF host/IP guard on {var} before sink'
            elif family == 'PATH_TRAVERSAL':
                if resolved_via_path_resolve and re.search(
                    rf'\bif\s*\([^)]*!\s*{re.escape(var)}\.startsWith\s*\(', b_ln
                ) and _js_block_exits_early(masked_lines, ln_no - 1):
                    var_safe_reason = f'Canonical path.resolve + startsWith guard on {var} before sink'
                elif any(
                    re.search(rf'\bif\s*\([^)]*\b{re.escape(rv)}\.startsWith\s*\(', b_ln)
                    for rv in rel_check_vars
                ) and _js_block_exits_early(masked_lines, ln_no - 1):
                    var_safe_reason = f'path.relative containment guard on {var} before sink'
                elif re.search(
                    rf'\bif\s*\([^)]*\bpath\.(?:posix\.)?relative\s*\([^,)]+,\s*{re.escape(var)}\s*\)\.startsWith\s*\(',
                    b_ln,
                ) and _js_block_exits_early(masked_lines, ln_no - 1):
                    var_safe_reason = f'Inline path.relative containment guard on {var} before sink'

        # 3. Guard helper call taking `var` in any argument position
        for m_call in re.finditer(r'\b([A-Za-z_$][\w$]*)\s*\(([^()\n]*)\)', b_ln):
            callee, call_args = m_call.group(1), m_call.group(2)
            if not re.search(rf'\b{re.escape(var)}\b', call_args):
                continue
            origin = env.get(callee)
            if not (origin and origin.kind == 'local' and origin.symbol):
                continue
            g_kind = _js_helper_guard_kind(origin.module, origin.symbol, family, resolver, backend)
            if g_kind == 'NONE':
                continue
            if ln_no >= sink_line:
                saw_post_sink = True
                continue
            if in_swallowed:
                saw_swallowed = True
                continue
            if g_kind == 'THROWING_GUARD':
                if is_uncond and not is_cond_stmt:
                    var_safe_reason = f'Throwing guard {callee}({var}) before sink'
                continue
            if g_kind == 'PREDICATE_GUARD':
                if is_uncond and _js_call_is_checked_branch(b_ln, callee) and _js_block_exits_early(masked_lines, ln_no - 1):
                    var_safe_reason = f'Checked predicate {callee}({var}) before sink'
                elif not _js_call_is_checked_branch(b_ln, callee):
                    saw_unchecked = True

    if var_safe_reason is not None:
        return FLOW_GUARDED_SAFE, var_safe_reason
    if saw_post_sink:
        return FLOW_TAINTED_UNGUARDED, f'POST_SINK_GUARD: guard on {var} runs after sink'
    if saw_swallowed:
        return FLOW_TAINTED_UNGUARDED, f'SWALLOWED_GUARD: guard on {var} swallowed by try/catch'
    if saw_unchecked:
        return FLOW_TAINTED_UNGUARDED, f'UNCHECKED_GUARD_RETURN: predicate return for {var} ignored'
    return FLOW_UNRESOLVED, ''


def _py_call_name(call: ast.Call) -> str:
    if isinstance(call.func, ast.Attribute):
        return call.func.attr
    if isinstance(call.func, ast.Name):
        return call.func.id
    return ''


def _analyze_py_match_flow(
    rel_path: str,
    sink_line: int,
    rule_id: str,
    family: str,
    matched_text: str,
    text: str,
    resolver: AliasResolver,
    backend: DiskBackend | GitBackend,
) -> FlowResult:
    tree, env, _, _ = _build_python_env(rel_path, text, sink_line, resolver, backend)
    if tree is None:
        return FlowResult(FLOW_UNRESOLVED, 'Python source parse failed', ())
    chain = _py_find_enclosing_nodes(tree, sink_line)
    scope = chain[-1]
    swallowed_ranges = _py_swallowed_try_line_ranges(scope)

    # Locate the outer sink Call AST node at sink_line (never overwritten by nested arg calls like int(lim))
    exp = get_sink_expectation(rule_id)
    expected_methods = set(exp.preferred_methods) if exp else set()
    expected_methods |= {
        'execute', 'executemany', 'get', 'post', 'request', 'urlopen',
        'system', 'run', 'call', 'Popen', 'check_output', 'check_call',
        'open', 'send_file', 'read_text', 'read_bytes', 'write_text', 'write_bytes',
    }
    sink_call: ast.Call | None = None
    best_score: tuple[int, int, int, int, int, int] | None = None
    for node in ast.walk(scope):
        if isinstance(node, ast.Call):
            st = getattr(node, 'lineno', 0)
            en = getattr(node, 'end_lineno', st) or st
            if st <= sink_line <= en:
                cname = _py_call_name(node)
                col_span = (getattr(node, 'end_col_offset', 0) or 0) - (getattr(node, 'col_offset', 0) or 0)
                score = (
                    1 if cname in expected_methods else 0,
                    1 if (cname and cname in matched_text) else 0,
                    1 if st == sink_line else 0,
                    en - st,
                    col_span,
                    -abs(st - sink_line),
                )
                if best_score is None or score > best_score:
                    best_score = score
                    sink_call = node
    if sink_call is None:
        return FlowResult(FLOW_UNRESOLVED, 'Sink call arguments not found', ())

    first_arg: ast.expr | None = sink_call.args[0] if sink_call.args else None
    if (
        first_arg is None
        and isinstance(sink_call.func, ast.Attribute)
        and sink_call.func.attr in {'read_text', 'read_bytes', 'write_text', 'write_bytes'}
        and isinstance(sink_call.func.value, ast.Call)
        and sink_call.func.value.args
    ):
        first_arg = sink_call.func.value.args[0]
    if first_arg is None:
        return FlowResult(FLOW_UNRESOLVED, 'Sink call arguments not found', ())

    if family == 'PATH_TRAVERSAL' and _py_is_safe_path_expr(first_arg):
        return FlowResult(FLOW_GUARDED_SAFE, 'Path argument sanitized via basename/secure_filename', (f'{rel_path}:{sink_line} (basename guard)',))

    # Collect dynamic variable names in first_arg
    arg_vars: set[str] = set()
    if isinstance(first_arg, ast.Name):
        arg_vars.add(first_arg.id)
    elif isinstance(first_arg, ast.JoinedStr):
        for v in first_arg.values:
            if isinstance(v, ast.FormattedValue):
                if _py_is_safe_coercion(v.value) or (family == 'PATH_TRAVERSAL' and _py_is_safe_path_expr(v.value)):
                    continue
                for n in ast.walk(v.value):
                    if isinstance(n, ast.Name):
                        arg_vars.add(n.id)
    else:
        for n in ast.walk(first_arg):
            if isinstance(n, ast.Name):
                arg_vars.add(n.id)

    if not arg_vars:
        # e.g. f"SELECT * FROM t WHERE id = {int(user_id)}" had only safe coercions!
        if isinstance(first_arg, ast.JoinedStr):
            return FlowResult(FLOW_GUARDED_SAFE, 'All interpolated expressions are numeric coercions', (f'{rel_path}:{sink_line} (numeric coercion)',))
        return FlowResult(FLOW_UNRESOLVED, 'No dynamic variables in sink argument', ())

    # Check each variable against statements in scope
    safe_reasons: list[str] = []
    broken_reason: str | None = None
    unresolved_reason: str | None = None
    for var in sorted(arg_vars):
        status, reason = _py_check_var_guarded(
            rel_path, var, sink_line, family, scope, swallowed_ranges, env, resolver, backend,
        )
        if status == FLOW_GUARDED_SAFE:
            safe_reasons.append(reason)
        elif status == FLOW_TAINTED_UNGUARDED and broken_reason is None:
            broken_reason = reason
        elif status == FLOW_UNRESOLVED and unresolved_reason is None:
            unresolved_reason = f'Python argument {var} lacks provable pre-sink guard'

    if broken_reason:
        return FlowResult(FLOW_TAINTED_UNGUARDED, broken_reason, (f'{rel_path}:{sink_line} ({broken_reason})',))
    if unresolved_reason:
        return FlowResult(FLOW_UNRESOLVED, unresolved_reason, ())
    if safe_reasons:
        return FlowResult(FLOW_GUARDED_SAFE, '; '.join(safe_reasons)[:120], (f'{rel_path}:{sink_line} (pre-sink guarded)',))
    return FlowResult(FLOW_UNRESOLVED, 'Python flow unresolved', ())


def _py_eval_rhs_safe(
    var: str,
    value: ast.expr,
    family: str,
    env: dict,
    resolver: AliasResolver,
    backend: DiskBackend | GitBackend,
) -> str | None:
    if family in ('SQL_INJECTION', 'COMMAND_INJECTION') and _py_is_safe_coercion(value):
        return f'{var} coerced via int/float before sink'
    if family in ('SQL_INJECTION', 'COMMAND_INJECTION') and isinstance(value, ast.Subscript):
        if isinstance(value.value, ast.Name) and value.value.id.isupper():
            return f'{var} mapped via constant allowlist {value.value.id}'
    if family == 'PATH_TRAVERSAL' and _py_is_safe_path_expr(value):
        return f'{var} sanitized via basename/secure_filename'
    if isinstance(value, ast.Call) and isinstance(value.func, ast.Name):
        hname = value.func.id
        origin = env.get(hname)
        if origin and origin.kind == 'local' and origin.symbol:
            if _py_helper_guard_kind(origin.module, origin.symbol, family, resolver, backend) == 'THROWING_GUARD':
                return f'{var} validated by raising helper {hname}'
    return None


def _py_iter_unconditional_stmts(
    body: list[ast.stmt] | tuple[ast.stmt, ...],
    swallowed_ranges: list[tuple[int, int]],
    sink_line: int,
) -> list[ast.stmt]:
    """Return direct sequential statements in `body` and non-swallowed `try`/`with` blocks before `sink_line`."""
    out: list[ast.stmt] = []
    for stmt in body:
        sline = getattr(stmt, 'lineno', 0)
        if sline >= sink_line:
            continue
        if isinstance(stmt, (ast.With, ast.AsyncWith)):
            out.extend(_py_iter_unconditional_stmts(stmt.body, swallowed_ranges, sink_line))
        elif isinstance(stmt, ast.Try):
            if not _line_in_ranges(sline, swallowed_ranges):
                out.extend(_py_iter_unconditional_stmts(stmt.body, swallowed_ranges, sink_line))
        else:
            out.append(stmt)
    return out


def _py_branch_may_retaint(
    stmt: ast.stmt,
    var: str,
    family: str,
    env: dict,
    resolver: AliasResolver,
    backend: DiskBackend | GitBackend,
) -> bool:
    """Return True if a conditional/loop block contains an unsafe reassignment/augmentation to `var`."""
    for node in ast.walk(stmt):
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name) and t.id == var:
                    if _py_eval_rhs_safe(var, node.value, family, env, resolver, backend) is None:
                        return True
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == var and node.value is not None:
            if _py_eval_rhs_safe(var, node.value, family, env, resolver, backend) is None:
                return True
        elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name) and node.target.id == var:
            return True
    return False


def _py_check_var_guarded(
    rel_path: str,
    var: str,
    sink_line: int,
    family: str,
    scope: ast.AST,
    swallowed_ranges: list[tuple[int, int]],
    env: dict,
    resolver: AliasResolver,
    backend: DiskBackend | GitBackend,
) -> tuple[str, str]:
    saw_post_sink = False
    saw_unchecked = False
    saw_swallowed = False
    var_safe_reason: str | None = None
    var_is_canonical = False

    def _is_py_canonical_call(expr: ast.AST) -> bool:
        return any(
            isinstance(n, ast.Call)
            and (
                (isinstance(n.func, ast.Attribute) and n.func.attr in {'resolve', 'realpath', 'abspath'})
                or (isinstance(n.func, ast.Name) and n.func.id in {'realpath', 'abspath'})
            )
            for n in ast.walk(expr)
        )

    body = list(getattr(scope, 'body', ()))

    # 1. Scan unconditional pre-sink statements strictly in execution order
    for stmt in _py_iter_unconditional_stmts(body, swallowed_ranges, sink_line):
        sline = getattr(stmt, 'lineno', 0)
        if _line_in_ranges(sline, swallowed_ranges):
            continue

        # Assignment / AnnAssign / AugAssign to `var`
        if isinstance(stmt, ast.Assign) and any(isinstance(t, ast.Name) and t.id == var for t in stmt.targets):
            var_safe_reason = _py_eval_rhs_safe(var, stmt.value, family, env, resolver, backend)
            var_is_canonical = (family == 'PATH_TRAVERSAL' and var_safe_reason is None and _is_py_canonical_call(stmt.value))
            continue
        if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.target.id == var and stmt.value is not None:
            var_safe_reason = _py_eval_rhs_safe(var, stmt.value, family, env, resolver, backend)
            var_is_canonical = (family == 'PATH_TRAVERSAL' and var_safe_reason is None and _is_py_canonical_call(stmt.value))
            continue
        if isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Name) and stmt.target.id == var:
            var_safe_reason = None
            var_is_canonical = False
            continue

        # Conditional/loop block: check top-level `if <abort>: raise/return`, and also check for branch re-taint
        if isinstance(stmt, ast.If):
            exits = any(isinstance(n, (ast.Raise, ast.Return)) for n in stmt.body)
            matched_guard = False
            if exits:
                test = stmt.test
                # `if var not in ALLOWED:`
                if (
                    family in ('SQL_INJECTION', 'COMMAND_INJECTION')
                    and isinstance(test, ast.Compare)
                    and isinstance(test.left, ast.Name)
                    and test.left.id == var
                    and any(isinstance(op, ast.NotIn) for op in test.ops)
                ):
                    var_safe_reason = f'Allowlist membership check on {var} before sink'
                    matched_guard = True
                # `if not re.fullmatch(r'^[...]$', var):`
                elif (
                    family in ('SQL_INJECTION', 'COMMAND_INJECTION')
                    and isinstance(test, ast.UnaryOp)
                    and isinstance(test.op, ast.Not)
                    and isinstance(test.operand, ast.Call)
                    and isinstance(test.operand.func, ast.Attribute)
                    and test.operand.func.attr in {'fullmatch', 'match'}
                    and _py_expr_uses_any(test.operand, {var})
                ):
                    var_safe_reason = f'Regex guard on {var} before sink'
                    matched_guard = True
                # `if not ipaddress.ip_address(...).is_global:`
                elif family == 'SSRF' and any(
                    isinstance(n, ast.Attribute) and n.attr in {'is_global', 'is_private', 'is_loopback'}
                    for n in ast.walk(test)
                ):
                    var_safe_reason = 'SSRF ipaddress guard before sink'
                    matched_guard = True
                elif family == 'PATH_TRAVERSAL' and _py_expr_uses_any(test, {var}) and (
                    any(isinstance(n, ast.Attribute) and n.attr == 'is_relative_to' for n in ast.walk(test))
                    or (
                        (var_is_canonical or _is_py_canonical_call(test))
                        and any(
                            (isinstance(n, ast.Attribute) and n.attr in {'commonpath', 'startswith'})
                            or (isinstance(n, ast.Name) and n.id == 'commonpath')
                            for n in ast.walk(test)
                        )
                    )
                ):
                    var_safe_reason = f'Path containment check on {var} before sink'
                    matched_guard = True
                # `if not is_allowed_url(var): raise/return`
                elif (
                    isinstance(test, ast.UnaryOp)
                    and isinstance(test.op, ast.Not)
                    and isinstance(test.operand, ast.Call)
                    and isinstance(test.operand.func, ast.Name)
                    and _py_expr_uses_any(test.operand, {var})
                ):
                    callee = test.operand.func.id
                    origin = env.get(callee)
                    if origin and origin.kind == 'local' and origin.symbol:
                        if _py_helper_guard_kind(origin.module, origin.symbol, family, resolver, backend) in ('THROWING_GUARD', 'PREDICATE_GUARD'):
                            var_safe_reason = f'Checked predicate {callee}({var}) before sink'
                            matched_guard = True
            if not matched_guard and _py_branch_may_retaint(stmt, var, family, env, resolver, backend):
                var_safe_reason = None
            continue

        if isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
            if _py_branch_may_retaint(stmt, var, family, env, resolver, backend):
                var_safe_reason = None
            continue

        # Direct unconditional bare expression call `validate_public_url(var)`
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call) and isinstance(stmt.value.func, ast.Name):
            callee = stmt.value.func.id
            if not _py_expr_uses_any(stmt.value, {var}):
                continue
            origin = env.get(callee)
            if not (origin and origin.kind == 'local' and origin.symbol):
                continue
            g_kind = _py_helper_guard_kind(origin.module, origin.symbol, family, resolver, backend)
            if g_kind == 'THROWING_GUARD':
                var_safe_reason = f'Raising guard {callee}({var}) before sink'
            elif g_kind == 'PREDICATE_GUARD':
                saw_unchecked = True

    # 2. Check for swallowed try/except guards and post-sink guards across scope
    for node in ast.walk(scope):
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Name):
            callee = node.value.func.id
            if not _py_expr_uses_any(node.value, {var}):
                continue
            origin = env.get(callee)
            if not (origin and origin.kind == 'local' and origin.symbol):
                continue
            g_kind = _py_helper_guard_kind(origin.module, origin.symbol, family, resolver, backend)
            if g_kind == 'NONE':
                continue
            nline = getattr(node, 'lineno', 0)
            if nline >= sink_line:
                saw_post_sink = True
            elif _line_in_ranges(nline, swallowed_ranges):
                saw_swallowed = True
            elif g_kind == 'PREDICATE_GUARD':
                saw_unchecked = True

    if var_safe_reason is not None:
        return FLOW_GUARDED_SAFE, var_safe_reason
    if saw_post_sink:
        return FLOW_TAINTED_UNGUARDED, f'POST_SINK_GUARD: guard on {var} runs after sink'
    if saw_swallowed:
        return FLOW_TAINTED_UNGUARDED, f'SWALLOWED_GUARD: guard on {var} swallowed by try/except'
    if saw_unchecked:
        return FLOW_TAINTED_UNGUARDED, f'UNCHECKED_GUARD_RETURN: predicate {var} return ignored'
    return FLOW_UNRESOLVED, ''


def analyze_match_flow(
    rel_path: str,
    line: int,
    rule_id: str,
    matched_text: str,
    backend: DiskBackend | GitBackend,
    *,
    source_text: str | None = None,
    resolver: AliasResolver | None = None,
) -> FlowResult:
    """Verify execution-ordered pre-sink guards and flow for an AST match."""
    family = _rule_flow_family(rule_id)
    if family == 'GENERIC':
        return FlowResult(FLOW_UNRESOLVED, 'Rule family outside flow analysis', ())
    safe = safe_rel_path(rel_path)
    if not safe:
        return FlowResult(FLOW_UNRESOLVED, 'Unsafe relative file path', ())
    text = source_text if source_text is not None else backend.read_source(safe)
    if not text:
        return FlowResult(FLOW_UNRESOLVED, 'Source unavailable for flow analysis', ())
    active_resolver = resolver or AliasResolver(backend)
    ext = Path(safe).suffix.lower()
    if ext == '.py':
        return _analyze_py_match_flow(safe, line, rule_id, family, matched_text, text, active_resolver, backend)
    if ext in ('.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '.cts'):
        return _analyze_js_match_flow(safe, line, family, matched_text, text, active_resolver, backend)
    return FlowResult(FLOW_UNRESOLVED, f'Unsupported extension {ext}', ())


# ---------------------------------------------------------------------------
# Multi-Hop Source-to-Sink Taint Scanner (`scan_multi_hop_taint`)
# ---------------------------------------------------------------------------

def _scan_js_multi_hop_file(
    rel_path: str,
    text: str,
    resolver: AliasResolver,
    backend: DiskBackend | GitBackend,
    existing_coords: set[tuple[str, int]],
) -> list[dict]:
    scrubbed = _strip_js_comments_keep_lines(text)
    all_lines = scrubbed.splitlines()
    masked_lines = _mask_js_strings_keep_lines(scrubbed).splitlines()
    leads: list[dict] = []

    sink_patterns = (
        ('flow-sqli-multi-hop', 'sec-1-sql-injection-typescript',
         re.compile(r'\b([A-Za-z_$][\w$.]*)\s*\.\s*(query|execute|raw|\$queryRawUnsafe)\s*\(\s*([A-Za-z_$][\w$]*)\s*(?:,|\))')),
        ('flow-ssrf-multi-hop', 'sec-2-ssrf-dynamic-url-typescript',
         re.compile(r'\b(?:(axios|http|https)\s*\.\s*(get|post|request)|(fetch))\s*\(\s*([A-Za-z_$][\w$]*)\s*(?:,|\))')),
        ('flow-cmdi-multi-hop', 'sec-4-command-injection-javascript',
         re.compile(r'\b(?:([A-Za-z_$][\w$.]*)\s*\.\s*(exec|execSync)|(exec|execSync))\s*\(\s*([A-Za-z_$][\w$]*)\s*(?:,|\))')),
        ('flow-path-traversal-multi-hop', 'learned-path-traversal-typescript',
         re.compile(r'\b([A-Za-z_$][\w$.]*)\s*\.\s*(readFile|readFileSync|writeFile|writeFileSync|sendFile)\s*\(\s*([A-Za-z_$][\w$]*)\s*(?:,|\))')),
        ('flow-path-traversal-multi-hop', 'learned-path-traversal-typescript',
         re.compile(r'\b(res)\s*\.\s*(sendFile)\s*\([^;\n]+,\s*\{\s*(?:root\s*:\s*([A-Za-z_$][\w$]*)|(root))\s*[,}]')),
        ('flow-path-traversal-multi-hop', 'learned-path-traversal-typescript',
         re.compile(r'(?<!\.)\b(readFile|readFileSync|writeFile|writeFileSync)\s*\(\s*([A-Za-z_$][\w$]*)\s*(?:,|\))')),
    )

    for ln_no, raw_ln in enumerate(all_lines, start=1):
        if len(leads) >= MAX_TAINT_LEADS_PER_FILE:
            break
        if (rel_path.casefold(), ln_no) in existing_coords:
            continue
        b_ln = masked_lines[ln_no - 1]
        for flow_rule, ground_rule, pat in sink_patterns:
            m = pat.search(b_ln)
            if not m:
                continue
            arg_var = next((g for g in reversed(m.groups()) if g), '')
            if not arg_var:
                continue
            family = _rule_flow_family(flow_rule)
            fn_start, fn_end, fn_params = _js_enclosing_function_lines(scrubbed, ln_no)
            env, _, _ = _build_js_env(rel_path, text, ln_no, resolver, backend)

            # Ground receiver first: NEVER emit on NON_SINK_RECEIVER or unverified custom objects
            gr = resolve_match_grounding(rel_path, ln_no, ground_rule, raw_ln.strip(), backend, source_text=text, resolver=resolver)
            is_express_res = (
                family == 'PATH_TRAVERSAL'
                and m.group(1) == 'res'
                and 'sendFile' in m.group(0)
                and gr.grounding_status == STATUS_UNRESOLVED
                and ('req' in fn_params or any(o.module == 'express' for o in env.values()))
            )
            if gr.grounding_status != STATUS_VERIFIED_SINK and not is_express_res:
                continue

            # Trace `arg_var` backwards inside enclosing function
            trace = _trace_js_var_to_tainted_builder(
                rel_path, arg_var, ln_no, fn_start, fn_params, all_lines, env, resolver, backend, family=family,
            )
            if not trace:
                continue
            # Ensure no valid pre-sink guard neutralizes `arg_var`
            flow_check = _analyze_js_match_flow(rel_path, ln_no, family, raw_ln.strip(), text, resolver, backend)
            if flow_check.flow_status == FLOW_GUARDED_SAFE:
                continue

            origin_label = gr.receiver_origin or ('express:Response' if is_express_res else 'sink')
            full_trace = [*trace, f'{rel_path}:{ln_no} ({raw_ln.strip()[:60]})']
            leads.append({
                'ruleId': flow_rule,
                'severity': 'CRITICAL',
                'file': rel_path,
                'line': ln_no,
                'matched_text': re.sub(r'\s+', ' ', raw_ln.strip())[:240],
                'rule_summary': f'Multi-hop untrusted input reaches verified sink via helper ({origin_label})',
                'grounding_status': STATUS_VERIFIED_SINK if gr.grounding_status == STATUS_VERIFIED_SINK else STATUS_UNRESOLVED,
                'receiver_origin': origin_label[:80],
                'flow_status': FLOW_TAINTED_UNGUARDED,
                'flow_trace': full_trace[:6],
                'match': {
                    'range': {'start': {'line': ln_no - 1}, 'end': {'line': ln_no - 1}},
                    'text': raw_ln.strip()[:240],
                    'message': f'Multi-hop tainted argument reaches {origin_label}',
                },
            })
            existing_coords.add((rel_path.casefold(), ln_no))
            break
    return leads


def _trace_js_var_to_tainted_builder(
    rel_path: str,
    target_var: str,
    sink_line: int,
    fn_start: int,
    fn_params: set[str],
    all_lines: list[str],
    env: dict,
    resolver: AliasResolver,
    backend: DiskBackend | GitBackend,
    *,
    family: str = 'GENERIC',
) -> list[str] | None:
    """Trace `target_var` backwards through local vars & 1-2 hop builders to an untrusted source."""
    assigns: dict[str, tuple[int, str]] = {}
    for ln_no in range(fn_start, sink_line):
        m_a = re.search(r'\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=;\n]+)?=\s*([^;\n]+)', all_lines[ln_no - 1])
        if m_a:
            assigns[m_a.group(1)] = (ln_no, m_a.group(2).strip())

    def _is_untrusted(expr: str, hops: int = 0) -> tuple[bool, str | None]:
        if hops > MAX_LOCAL_HOPS:
            return False, None
        clean_expr = expr
        if family == 'PATH_TRAVERSAL':
            if re.search(r'\bpath\.(?:posix\.)?basename\s*\(', expr.strip()) and not re.search(
                r'\bpath\.(?:posix\.)?(?:join|resolve)\s*\(', expr
            ):
                return False, None
            clean_expr = re.sub(r'\bpath\.(?:posix\.)?basename\s*\([^()]*\)', '', expr)
        m_src = _UNTRUSTED_JS_RE.search(clean_expr)
        if m_src:
            return True, m_src.group(0)
        ident_m = re.match(r'^([A-Za-z_$][\w$]*)$', expr.strip())
        if ident_m:
            name = ident_m.group(1)
            if name in assigns:
                a_ln, a_rhs = assigns[name]
                ok, desc = _is_untrusted(a_rhs, hops + 1)
                if ok:
                    return True, f'{rel_path}:{a_ln} ({desc})'
            if family != 'PATH_TRAVERSAL' and name in fn_params:
                return True, f'{rel_path}:{fn_start} (param {name})'
        # For `path.join('/dir', rawVar)` trace identifier args
        if family == 'PATH_TRAVERSAL':
            for im in re.finditer(r'\b([A-Za-z_$][\w$]*)\b', clean_expr):
                nm = im.group(1)
                if nm in assigns:
                    a_ln, a_rhs = assigns[nm]
                    ok, desc = _is_untrusted(a_rhs, hops + 1)
                    if ok:
                        return True, f'{rel_path}:{a_ln} ({desc})'
        return False, None

    cur = target_var
    for _ in range(MAX_LOCAL_HOPS):
        if cur not in assigns:
            return None
        a_ln, rhs = assigns[cur]
        if family == 'PATH_TRAVERSAL' and re.search(r'^\s*path\.(?:posix\.)?basename\s*\(', rhs):
            return None
        # Helper call: `const q = buildSearchSql(req.query.name)`
        m_call = re.match(r'^(?:await\s+)?([A-Za-z_$][\w$]*)\s*\(([^)\n]*)\)', rhs)
        if m_call:
            callee, raw_args = m_call.group(1), m_call.group(2)
            origin = env.get(callee)
            if origin and origin.kind == 'local' and origin.symbol:
                call_args = [a.strip() for a in raw_args.split(',') if a.strip()]
                for idx, carg in enumerate(call_args):
                    tainted, src_desc = _is_untrusted(carg)
                    if not tainted:
                        continue
                    interp, helper_trace = _js_helper_interpolates_param(
                        origin.module, origin.symbol, idx, resolver, backend, family=family,
                    )
                    if interp:
                        src_entry = src_desc if (src_desc and ':' in src_desc) else f'{rel_path}:{a_ln} ({src_desc})'
                        return [src_entry, *helper_trace]
            return None

        # Local template/concatenation: `const q = \`SELECT ... ${term}\``
        if '`' in rhs and '${' in rhs:
            for tm in re.finditer(r'\$\{([^}]+)\}', rhs):
                tainted, src_desc = _is_untrusted(tm.group(1).strip())
                if tainted:
                    return [f'{rel_path}:{a_ln} ({src_desc})', f'{rel_path}:{a_ln} (template interpolation)']
            return None

        # Local path.join / path.resolve / string concatenation for PATH_TRAVERSAL
        if family == 'PATH_TRAVERSAL' and (
            re.search(r'\bpath\.(?:posix\.)?(?:join|resolve)\s*\(', rhs)
            or '+' in rhs
        ):
            tainted, src_desc = _is_untrusted(rhs)
            if tainted:
                return [f'{rel_path}:{a_ln} ({src_desc})', f'{rel_path}:{a_ln} (unvalidated path builder)']
            return None

        # Multi-hop request input alias (e.g. `const raw = req.query.dir; const dir = raw; res.sendFile(..., { root: dir })`)
        if family == 'PATH_TRAVERSAL':
            tainted, src_desc = _is_untrusted(rhs)
            if tainted:
                src_entry = src_desc if (src_desc and ':' in src_desc) else f'{rel_path}:{a_ln} ({src_desc})'
                return [src_entry, f'{rel_path}:{a_ln} (tainted assignment to {cur})']

        # Simple variable alias
        m_alias = re.match(r'^([A-Za-z_$][\w$]*)$', rhs)
        if m_alias:
            cur = m_alias.group(1)
            continue
        return None
    return None


def _scan_py_multi_hop_file(
    rel_path: str,
    text: str,
    resolver: AliasResolver,
    backend: DiskBackend | GitBackend,
    existing_coords: set[tuple[str, int]],
) -> list[dict]:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []
    lines = text.splitlines()
    leads: list[dict] = []

    for node in ast.walk(tree):
        if len(leads) >= MAX_TAINT_LEADS_PER_FILE:
            break
        if not isinstance(node, ast.Call):
            continue
        sink_line = getattr(node, 'lineno', 0)
        if not sink_line or (rel_path.casefold(), sink_line) in existing_coords:
            continue

        flow_rule: str | None = None
        ground_rule: str | None = None
        target_var: str | None = None

        if node.args and isinstance(node.args[0], ast.Name):
            target_var = node.args[0].id
            if isinstance(node.func, ast.Attribute):
                attr = node.func.attr
                if attr in {'execute', 'executemany'}:
                    flow_rule, ground_rule = 'flow-sqli-multi-hop', 'sec-1-sql-injection-python'
                elif attr in {'get', 'post', 'request', 'urlopen'}:
                    flow_rule, ground_rule = 'flow-ssrf-multi-hop', 'sec-2-ssrf-dynamic-url-python'
                elif attr in {'system'}:
                    flow_rule, ground_rule = 'flow-cmdi-multi-hop', 'sec-4-command-injection-python'
                elif attr in {'run', 'call', 'Popen', 'check_output', 'check_call'}:
                    has_shell_true = any(
                        kw.arg == 'shell' and isinstance(kw.value, ast.Constant) and kw.value.value is True
                        for kw in node.keywords
                    )
                    if has_shell_true:
                        flow_rule, ground_rule = 'flow-cmdi-multi-hop', 'sec-4-command-injection-python'
                elif attr == 'send_file':
                    flow_rule, ground_rule = 'flow-path-traversal-multi-hop', 'learned-path-traversal-python'
            elif isinstance(node.func, ast.Name):
                if node.func.id == 'urlopen':
                    flow_rule, ground_rule = 'flow-ssrf-multi-hop', 'sec-2-ssrf-dynamic-url-python'
                elif node.func.id in {'open', 'send_file'}:
                    flow_rule, ground_rule = 'flow-path-traversal-multi-hop', 'learned-path-traversal-python'
        elif (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in {'read_text', 'read_bytes', 'write_text', 'write_bytes'}
            and isinstance(node.func.value, ast.Call)
            and isinstance(node.func.value.func, ast.Name)
            and node.func.value.func.id == 'Path'
            and node.func.value.args
            and isinstance(node.func.value.args[0], ast.Name)
        ):
            target_var = node.func.value.args[0].id
            flow_rule, ground_rule = 'flow-path-traversal-multi-hop', 'learned-path-traversal-python'

        if not flow_rule or not ground_rule or not target_var:
            continue

        raw_ln = lines[sink_line - 1].strip() if 1 <= sink_line <= len(lines) else ''
        gr = resolve_match_grounding(rel_path, sink_line, ground_rule, raw_ln, backend, source_text=text, resolver=resolver)
        if gr.grounding_status != STATUS_VERIFIED_SINK:
            continue

        family = _rule_flow_family(flow_rule)
        _, env, _, _ = _build_python_env(rel_path, text, sink_line, resolver, backend)
        chain = _py_find_enclosing_nodes(tree, sink_line)
        scope = chain[-1]
        trace = _trace_py_var_to_tainted_builder(rel_path, target_var, sink_line, scope, env, resolver, backend, family=family)
        if not trace:
            continue

        flow_check = _analyze_py_match_flow(rel_path, sink_line, ground_rule, family, raw_ln, text, resolver, backend)
        if flow_check.flow_status == FLOW_GUARDED_SAFE:
            continue

        full_trace = [*trace, f'{rel_path}:{sink_line} ({raw_ln[:60]})']
        leads.append({
            'ruleId': flow_rule,
            'severity': 'CRITICAL',
            'file': rel_path,
            'line': sink_line,
            'matched_text': re.sub(r'\s+', ' ', raw_ln)[:240],
            'rule_summary': f'Multi-hop untrusted input reaches verified sink via helper ({gr.receiver_origin})',
            'grounding_status': STATUS_VERIFIED_SINK,
            'receiver_origin': gr.receiver_origin[:80],
            'flow_status': FLOW_TAINTED_UNGUARDED,
            'flow_trace': full_trace[:6],
            'match': {
                'range': {'start': {'line': sink_line - 1}, 'end': {'line': sink_line - 1}},
                'text': raw_ln[:240],
                'message': f'Multi-hop tainted argument reaches {gr.receiver_origin}',
            },
        })
        existing_coords.add((rel_path.casefold(), sink_line))
    return leads


def _trace_py_var_to_tainted_builder(
    rel_path: str,
    target_var: str,
    sink_line: int,
    scope: ast.AST,
    env: dict,
    resolver: AliasResolver,
    backend: DiskBackend | GitBackend,
    *,
    family: str = 'GENERIC',
) -> list[str] | None:
    assigns: dict[str, tuple[int, ast.AST]] = {}
    for stmt in getattr(scope, 'body', ()):
        sline = getattr(stmt, 'lineno', 0)
        if sline >= sink_line:
            continue
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            assigns[stmt.targets[0].id] = (sline, stmt.value)
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            assigns[stmt.target.id] = (sline, stmt.value)

    scope_params: set[str] = set()
    if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        scope_params = {a.arg for a in [*scope.args.posonlyargs, *scope.args.args, *scope.args.kwonlyargs]}

    def _find_direct_request_source(expr: ast.AST) -> str | None:
        if family == 'PATH_TRAVERSAL' and _py_is_safe_path_expr(expr):
            return None
        if isinstance(expr, ast.Attribute) and expr.attr in _UNTRUSTED_PY_ATTRS:
            if isinstance(expr.value, ast.Name) and expr.value.id in _UNTRUSTED_PY_BASES:
                return f'{expr.value.id}.{expr.attr}'
        for child in ast.iter_child_nodes(expr):
            hit = _find_direct_request_source(child)
            if hit:
                return hit
        return None

    def _is_untrusted_py(expr: ast.AST, hops: int = 0) -> tuple[bool, str | None]:
        if hops > MAX_LOCAL_HOPS:
            return False, None
        if family == 'PATH_TRAVERSAL' and _py_is_safe_path_expr(expr):
            return False, None
        direct_src = _find_direct_request_source(expr)
        if direct_src:
            return True, direct_src
        if isinstance(expr, ast.Name):
            if expr.id in assigns:
                a_ln, a_val = assigns[expr.id]
                ok, desc = _is_untrusted_py(a_val, hops + 1)
                if ok:
                    return True, f'{rel_path}:{a_ln} ({desc})'
            if family != 'PATH_TRAVERSAL' and expr.id in scope_params:
                return True, f'{rel_path}:{getattr(scope, "lineno", 1)} (param {expr.id})'
        if family == 'PATH_TRAVERSAL':
            for n in ast.walk(expr):
                if isinstance(n, ast.Name) and n.id in assigns:
                    a_ln, a_val = assigns[n.id]
                    ok, desc = _is_untrusted_py(a_val, hops + 1)
                    if ok:
                        return True, f'{rel_path}:{a_ln} ({desc})'
        return False, None

    cur = target_var
    include_path_ops = (family == 'PATH_TRAVERSAL')
    for _ in range(MAX_LOCAL_HOPS):
        if cur not in assigns:
            return None
        a_ln, val = assigns[cur]
        if family == 'PATH_TRAVERSAL' and _py_is_safe_path_expr(val):
            return None
        if isinstance(val, ast.Call) and isinstance(val.func, ast.Name):
            callee = val.func.id
            origin = env.get(callee)
            if origin and origin.kind == 'local' and origin.symbol:
                for idx, carg in enumerate(val.args):
                    tainted, src_desc = _is_untrusted_py(carg)
                    if not tainted:
                        continue
                    interp, helper_trace = _py_helper_interpolates_param(
                        origin.module, origin.symbol, idx, resolver, backend, family=family,
                    )
                    if interp:
                        src_entry = src_desc if (src_desc and ':' in src_desc) else f'{rel_path}:{a_ln} ({src_desc})'
                        return [src_entry, *helper_trace]
            return None
        if _py_expr_is_interpolated_with(
            val,
            {n.id for n in ast.walk(val) if isinstance(n, ast.Name)},
            include_path_ops=include_path_ops,
        ):
            tainted, src_desc = _is_untrusted_py(val)
            if tainted:
                return [f'{rel_path}:{a_ln} ({src_desc})', f'{rel_path}:{a_ln} (path/string builder)']
            return None
        if family == 'PATH_TRAVERSAL':
            tainted, src_desc = _is_untrusted_py(val)
            if tainted:
                src_entry = src_desc if (src_desc and ':' in src_desc) else f'{rel_path}:{a_ln} ({src_desc})'
                return [src_entry, f'{rel_path}:{a_ln} (tainted assignment to {cur})']
        if isinstance(val, ast.Name):
            cur = val.id
            continue
        return None
    return None


def scan_multi_hop_taint(
    rel_paths: list[str],
    backend: DiskBackend | GitBackend,
    *,
    existing_coords: set[tuple[str, int]] | None = None,
    resolver: AliasResolver | None = None,
) -> list[dict]:
    """Scan target files for 1-2 hop untrusted Source -> Builder Helper -> Verified Sink flows."""
    active_resolver = resolver or AliasResolver(backend)
    dedup = set(existing_coords) if existing_coords is not None else set()
    all_leads: list[dict] = []
    for raw_rel in rel_paths[:50]:
        safe = safe_rel_path(raw_rel)
        if not safe:
            continue
        text = backend.read_source(safe)
        if not text:
            continue
        ext = Path(safe).suffix.lower()
        if ext == '.py':
            all_leads.extend(_scan_py_multi_hop_file(safe, text, active_resolver, backend, dedup))
        elif ext in ('.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '.cts'):
            all_leads.extend(_scan_js_multi_hop_file(safe, text, active_resolver, backend, dedup))
    return all_leads
