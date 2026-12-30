"""Deterministic semantic receiver, alias/type-binding & cross-file factory origin verifier.

Zero LLM calls, zero background daemons, strict read/depth/cycle bounds.
Resolves whether a static AST finding's receiver/callee provably binds to an
expected sink driver (`VERIFIED_SINK`), provably binds to a non-sink receiver
(`NON_SINK_RECEIVER`), or cannot be deterministically proven (`UNRESOLVED`).
"""
from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path
import re
from typing import Callable

from .symbol_graph import (
    AliasResolver,
    DiskBackend,
    GitBackend,
    ImportEdge,
    _extract_js_edges_fallback,
    _extract_python_edges,
    _is_barrel_file,
    _strip_js_comments_keep_lines,
    safe_rel_path,
)

STATUS_VERIFIED_SINK = 'VERIFIED_SINK'
STATUS_NON_SINK = 'NON_SINK_RECEIVER'
STATUS_UNRESOLVED = 'UNRESOLVED'

MAX_FACTORY_DEPTH = 2
MAX_BARREL_DEPTH = 3
MAX_LOCAL_HOPS = 3

PYTHON_STDLIB_MODULES = frozenset({
    'sqlite3', 'urllib', 'urllib.request', 'subprocess', 'os', 'os.path',
    'posixpath', 'ntpath', 'pty',
    'io', 'builtins', 're', 'json', 'math', 'datetime', 'pathlib',
    'logging', 'collections', 'itertools', 'functools', 'typing',
    'hashlib', 'hmac', 'secrets', 'base64', 'csv', 'xml', 'html',
})

NODE_BUILTIN_MODULES = frozenset({
    'fs', 'fs/promises', 'stream', 'child_process', 'http', 'https',
    'path', 'url', 'crypto', 'events', 'os', 'util', 'buffer', 'net', 'tls',
})

KNOWN_NON_SINK_MODULES = frozenset({
    're', 'json', 'math', 'datetime', 'pathlib', 'logging', 'collections',
    'itertools', 'functools', 'csv', 'base64', 'hashlib', 'uuid',
    'redis', 'ioredis', 'graphql', 'ws', 'socket.io', 'events', 'zod',
    'lodash', 'dayjs', 'moment', 'chalk', 'winston', 'pino', 'prom-client',
    'prometheus_client', 'datadog', 'opentelemetry', 'path', 'crypto',
    'cachetools', 'lru-cache', 'node-cache',
})


@dataclass(frozen=True)
class SinkExpectation:
    """Expected sink drivers/types/globals for a ZeroNit rule family."""

    category: str
    expected_modules: frozenset[str]
    expected_types: frozenset[str] = frozenset()
    expected_globals: frozenset[str] = frozenset()
    preferred_methods: frozenset[str] = frozenset()


SINK_EXPECTATIONS: dict[str, SinkExpectation] = {
    'sec-1-sql-injection': SinkExpectation(
        category='SQL_INJECTION',
        expected_modules=frozenset({
            'pg', 'pg-pool', 'pg-promise', 'mysql', 'mysql2', 'sqlite3',
            'better-sqlite3', 'psycopg', 'psycopg2', 'psycopg_pool',
            'pymysql', 'asyncpg', 'aiosqlite', 'sqlalchemy', 'knex',
            'prisma', '@prisma/client', 'typeorm', 'mssql', 'oracledb',
            'cx_oracle', 'tedious', '@vercel/postgres', 'd1', 'drizzle-orm',
            'drizzle', 'sequelize', 'slonik', 'kysely', 'databases',
            'django.db', 'pyodbc', 'duckdb', 'postgres', '@libsql/client',
        }),
        expected_types=frozenset({
            'pool', 'poolclient', 'connection', 'asyncconnection', 'cursor',
            'prismaclient', 'knex', 'datasource', 'entitymanager',
            'queryrunner', 'sqlitedatabase', 'database',
        }),
        preferred_methods=frozenset({'query', 'execute', 'prepare', 'raw', '$queryRawUnsafe', '$executeRawUnsafe', 'executemany'}),
    ),
    'learned-orm-unsafe-raw': SinkExpectation(
        category='SQL_INJECTION',
        expected_modules=frozenset({
            'pg', 'pg-pool', 'pg-promise', 'mysql', 'mysql2', 'sqlite3',
            'better-sqlite3', 'knex', 'prisma', '@prisma/client', 'typeorm',
            'mssql', 'oracledb', '@vercel/postgres', 'd1', 'drizzle-orm',
            'drizzle', 'sequelize', 'slonik', 'kysely', 'postgres', '@libsql/client',
        }),
        expected_types=frozenset({
            'pool', 'poolclient', 'connection', 'prismaclient', 'knex',
            'datasource', 'entitymanager', 'queryrunner', 'database',
        }),
        preferred_methods=frozenset({'$executeRawUnsafe', 'raw', '$queryRawUnsafe', 'query', 'execute'}),
    ),
    'leak-1-connection-pool': SinkExpectation(
        category='CONNECTION_POOL',
        expected_modules=frozenset({
            'pg', 'pg-pool', 'mysql2', 'mysql', 'psycopg', 'psycopg2',
            'psycopg_pool', 'asyncpg', 'aiomysql', 'cx_oracle', 'oracledb',
            'sqlalchemy', 'mssql', 'tedious', 'slonik', 'databases', 'pymysql',
        }),
        expected_types=frozenset({
            'pool', 'connectionpool', 'asyncconnectionpool', 'engine', 'asyncengine',
        }),
        preferred_methods=frozenset({'connect', 'acquire'}),
    ),
    'sec-2-ssrf-dynamic-url': SinkExpectation(
        category='SSRF',
        expected_modules=frozenset({
            'urllib', 'urllib.request', 'urllib3', 'requests', 'httpx',
            'aiohttp', 'node-fetch', 'axios', 'undici', 'got', 'superagent',
            'http', 'https', 'ky',
        }),
        expected_types=frozenset({'axiosinstance', 'httpclient', 'asyncclient', 'clientsession'}),
        expected_globals=frozenset({'fetch'}),
        preferred_methods=frozenset({'get', 'post', 'put', 'delete', 'request', 'urlopen', 'fetch'}),
    ),
    'sec-4-command-injection': SinkExpectation(
        category='COMMAND_INJECTION',
        expected_modules=frozenset({
            'subprocess', 'os', 'pty', 'child_process', 'execa', 'shelljs',
        }),
        preferred_methods=frozenset({'run', 'call', 'Popen', 'check_output', 'check_call', 'system', 'exec', 'execSync'}),
    ),
    'leak-2-unclosed-stream-descriptor': SinkExpectation(
        category='STREAM_DESCRIPTOR',
        expected_modules=frozenset({
            'builtins', 'io', 'os', 'fs', 'fs/promises', 'stream',
        }),
        expected_globals=frozenset({'open'}),
        preferred_methods=frozenset({'open', 'createReadStream', 'createWriteStream', 'openSync'}),
    ),
    'learned-path-traversal': SinkExpectation(
        category='PATH_TRAVERSAL',
        expected_modules=frozenset({
            'fs', 'fs/promises', 'express', 'fastify',
            'builtins', 'io', 'os', 'os.path', 'posixpath', 'ntpath', 'pathlib',
            'flask', 'werkzeug', 'starlette', 'fastapi',
        }),
        expected_types=frozenset({'response'}),
        expected_globals=frozenset({'open', 'send_file'}),
        preferred_methods=frozenset({
            'readFile', 'readFileSync', 'writeFile', 'writeFileSync', 'sendFile',
            'open', 'send_file', 'read_text', 'read_bytes', 'write_text', 'write_bytes',
            'commonprefix',
        }),
    ),
}

GENERIC_EXPECTATION = SinkExpectation(category='GENERIC', expected_modules=frozenset())


@dataclass(frozen=True)
class BindingOrigin:
    """Resolved origin of a receiver or callee identifier."""

    kind: str  # pkg | stdlib | global | type | local | unknown
    module: str
    symbol: str = ''

    def format_origin(self) -> str:
        if not self.module and not self.symbol:
            return ''
        if self.kind == 'type':
            raw = f'type:{self.symbol or self.module}'
        elif self.symbol:
            raw = f'{self.kind}:{self.module}#{self.symbol}'
        else:
            raw = f'{self.kind}:{self.module}'
        return raw[:80]


@dataclass(frozen=True)
class GroundingResult:
    """Strict 3-state deterministic grounding verdict for an AST finding."""

    grounding_status: str  # VERIFIED_SINK | NON_SINK_RECEIVER | UNRESOLVED
    receiver_origin: str
    grounding_reason: str

    def to_dict(self) -> dict[str, str]:
        return {
            'grounding_status': self.grounding_status,
            'receiver_origin': self.receiver_origin[:80],
            'grounding_reason': self.grounding_reason[:120],
        }


def get_sink_expectation(rule_id: str) -> SinkExpectation:
    """Map a ruleId to its SinkExpectation by prefix, defaulting to GENERIC."""
    rid = (rule_id or '').strip().lower()
    for prefix, spec in SINK_EXPECTATIONS.items():
        if rid == prefix or rid.startswith(prefix + '-'):
            return spec
    return GENERIC_EXPECTATION


def _norm_module_name(raw_spec: str) -> str:
    spec = (raw_spec or '').strip().split('?', 1)[0].split('#', 1)[0]
    if spec.startswith('node:'):
        spec = spec[5:]
    return spec


def _base_package(norm_mod: str) -> str:
    if not norm_mod:
        return ''
    if norm_mod.startswith('@'):
        parts = norm_mod.split('/')
        return '/'.join(parts[:2]) if len(parts) >= 2 else norm_mod
    if '/' in norm_mod:
        return norm_mod.split('/', 1)[0]
    if '.' in norm_mod:
        return norm_mod.split('.', 1)[0]
    return norm_mod


def _matches_expected_module(norm_mod: str, expected: frozenset[str]) -> bool:
    if not norm_mod:
        return False
    low = norm_mod.lower()
    if low in expected:
        return True
    base = _base_package(low)
    return base in expected


def _is_known_non_sink_module(norm_mod: str) -> bool:
    if not norm_mod:
        return False
    low = norm_mod.lower()
    return low in KNOWN_NON_SINK_MODULES or _base_package(low) in KNOWN_NON_SINK_MODULES


def _external_origin(raw_spec: str, symbol: str = '') -> BindingOrigin:
    norm = _norm_module_name(raw_spec)
    low = norm.lower()
    is_stdlib = (
        low in PYTHON_STDLIB_MODULES
        or _base_package(low) in PYTHON_STDLIB_MODULES
        or low in NODE_BUILTIN_MODULES
        or _base_package(low) in NODE_BUILTIN_MODULES
    )
    return BindingOrigin(
        kind='stdlib' if is_stdlib else 'pkg',
        module=norm,
        symbol=symbol if symbol and symbol != '*' else '',
    )


def resolve_default_export_name(text: str, ext: str = '.ts') -> str | None:
    """Return the declared name of a JS/TS default export, or None if anonymous/absent."""
    if not text or ext.lower() == '.py':
        return None
    scrubbed = _strip_js_comments_keep_lines(text)
    m_decl = re.search(
        r'\bexport\s+default\s+(?:async\s+)?(?:function\s*\*?|class)\s+([A-Za-z_$][\w$]*)',
        scrubbed,
    )
    if m_decl:
        return m_decl.group(1)
    m_ident = re.search(r'(?:^|[;\n])\s*export\s+default\s+([A-Za-z_$][\w$]*)\s*;?(?:\s|$)', scrubbed)
    if m_ident:
        cand = m_ident.group(1)
        if cand not in {'function', 'class', 'async', 'new', 'true', 'false', 'null'}:
            return cand
    return None


def _unwrap_local_symbol(
    target_rel: str,
    symbol: str,
    resolver: AliasResolver,
    backend: DiskBackend | GitBackend,
    depth: int = 0,
    visited: set[str] | None = None,
) -> tuple[str, str]:
    """Follow pure barrel re-exports (index.* / __init__.py) up to MAX_BARREL_DEPTH."""
    seen = set() if visited is None else visited
    if depth >= MAX_BARREL_DEPTH or target_rel.casefold() in seen:
        return target_rel, symbol
    txt = backend.read_source(target_rel)
    if not txt:
        return target_rel, symbol
    ext = Path(target_rel).suffix.lower()
    edges = _extract_python_edges(txt) if ext == '.py' else _extract_js_edges_fallback(txt)
    if not _is_barrel_file(target_rel, txt, edges):
        if symbol == 'default' and ext != '.py':
            resolved_name = resolve_default_export_name(txt, ext)
            if resolved_name:
                return target_rel, resolved_name
        return target_rel, symbol

    for edge in edges:
        if not edge.is_reexport:
            continue
        exported_names = set(edge.alias_map.keys()) | set(edge.symbols)
        if symbol and symbol != '*' and '*' not in edge.symbols and symbol not in exported_names:
            continue
        nxt = resolver.resolve_edge(target_rel, edge)
        if not nxt:
            continue
        nxt_sym = edge.alias_map.get(symbol, symbol) if symbol else ''
        return _unwrap_local_symbol(nxt, nxt_sym, resolver, backend, depth + 1, seen | {target_rel.casefold()})
    return target_rel, symbol


# ---------------------------------------------------------------------------
# Python AST Binding & Receiver Resolution
# ---------------------------------------------------------------------------

def _py_dotted_name(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _py_dotted_name(node.value)
        return f'{base}.{node.attr}' if base else None
    return None


def _py_unwrap_annotation(ann: ast.AST | None) -> str | None:
    if ann is None:
        return None
    if isinstance(ann, ast.Constant) and isinstance(ann.value, str):
        try:
            return _py_unwrap_annotation(ast.parse(ann.value, mode='eval').body)
        except SyntaxError:
            return ann.value.strip()
    dotted = _py_dotted_name(ann)
    if dotted:
        return dotted
    if isinstance(ann, ast.Subscript):
        # Optional[T], Annotated[T, ...], Awaitable[T]
        base = _py_dotted_name(ann.value) or ''
        if base.split('.')[-1] in {'Optional', 'Annotated', 'Awaitable', 'Coroutine', 'Union'}:
            sl = ann.slice
            if isinstance(sl, ast.Tuple) and sl.elts:
                for elt in sl.elts:
                    if not (isinstance(elt, ast.Constant) and elt.value is None):
                        res = _py_unwrap_annotation(elt)
                        if res:
                            return res
            return _py_unwrap_annotation(sl)
        return base or None
    if isinstance(ann, ast.BinOp) and isinstance(ann.op, ast.BitOr):
        for side in (ann.left, ann.right):
            if not (isinstance(side, ast.Constant) and side.value is None):
                res = _py_unwrap_annotation(side)
                if res:
                    return res
    return None


def _py_resolve_type_str(type_str: str | None, env: dict[str, BindingOrigin]) -> BindingOrigin | None:
    if not type_str:
        return None
    clean = type_str.strip()
    if '.' in clean:
        head, rest = clean.split('.', 1)
        if head in env:
            base = env[head]
            return BindingOrigin(base.kind, base.module, rest)
        return _external_origin(head, rest) if head.lower() in PYTHON_STDLIB_MODULES else BindingOrigin('type', '', rest.split('.')[-1])
    if clean in env:
        return env[clean]
    return BindingOrigin('type', '', clean)


def _py_find_enclosing_nodes(tree: ast.Module, target_line: int) -> list[ast.AST]:
    """Return outermost-to-innermost [tree, ..., innermost_scope] covering target_line."""
    chain: list[ast.AST] = [tree]

    def _descend(stmts: list[ast.stmt]) -> None:
        for node in stmts:
            start = getattr(node, 'lineno', 0)
            end = getattr(node, 'end_lineno', start) or start
            if not (start <= target_line <= end):
                continue
            if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                chain.append(node)
                _descend(node.body)
                return
            for attr in ('body', 'orelse', 'finalbody'):
                sub = getattr(node, attr, None)
                if isinstance(sub, list) and sub:
                    _descend(sub)
            for handler in getattr(node, 'handlers', ()) or ():
                if isinstance(getattr(handler, 'body', None), list):
                    _descend(handler.body)
            for case in getattr(node, 'cases', ()) or ():
                if isinstance(getattr(case, 'body', None), list):
                    _descend(case.body)

    _descend(tree.body)
    return chain


def _py_extract_target_call(
    tree: ast.Module,
    target_line: int,
    matched_text: str,
    preferred_methods: frozenset[str],
) -> tuple[str | None, str | None]:
    """Return (receiver_expr, callee_or_method_name) for the AST call at target_line."""
    calls: list[tuple[int, int, str | None, str | None]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        start = getattr(node, 'lineno', 0)
        end = getattr(node, 'end_lineno', start) or start
        if not (start <= target_line <= end or abs(start - target_line) <= 1):
            continue
        if isinstance(node.func, ast.Attribute):
            recv = _py_dotted_name(node.func.value)
            if recv is None and isinstance(node.func.value, ast.Call):
                recv = _py_dotted_name(node.func.value.func)
            method = node.func.attr
        elif isinstance(node.func, ast.Name):
            recv = None
            method = node.func.id
        else:
            continue
        score = 0
        if start == target_line:
            score += 4
        if method and method in preferred_methods:
            score += 6
        if method and matched_text and method in matched_text:
            score += 3
        calls.append((score, -abs(start - target_line), recv, method))
    if not calls:
        return None, None
    calls.sort(key=lambda item: (item[0], item[1]), reverse=True)
    _, _, recv, method = calls[0]
    return recv, method


def _py_resolve_expr(
    expr: ast.AST | None,
    rel_path: str,
    env: dict[str, BindingOrigin],
    local_classes: set[str],
    local_funcs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
    resolver: AliasResolver,
    backend: DiskBackend | GitBackend,
    depth: int,
    visited_factories: set[tuple[str, str]],
) -> BindingOrigin | None:
    if expr is None:
        return None
    if isinstance(expr, ast.Await):
        return _py_resolve_expr(
            expr.value, rel_path, env, local_classes, local_funcs,
            resolver, backend, depth, visited_factories,
        )
    dotted = _py_dotted_name(expr)
    if dotted:
        if dotted in env:
            return env[dotted]
        if '.' in dotted:
            head, tail = dotted.split('.', 1)
            if head in env:
                base = env[head]
                return BindingOrigin(base.kind, base.module, tail)
        if dotted in local_classes or dotted in local_funcs:
            return BindingOrigin('local', rel_path, dotted)
        return None
    if isinstance(expr, ast.Call):
        if isinstance(expr.func, ast.Attribute):
            recv_origin = _py_resolve_expr(
                expr.func.value, rel_path, env, local_classes, local_funcs,
                resolver, backend, depth, visited_factories,
            )
            if recv_origin:
                return BindingOrigin(recv_origin.kind, recv_origin.module, recv_origin.symbol or expr.func.attr)
        elif isinstance(expr.func, ast.Name):
            fname = expr.func.id
            if fname in local_classes:
                return BindingOrigin('local', rel_path, fname)
            if fname in local_funcs and depth < MAX_FACTORY_DEPTH:
                ret = _py_resolve_factory_node(
                    rel_path, local_funcs[fname], env, local_classes, local_funcs,
                    resolver, backend, depth + 1, visited_factories,
                )
                if ret:
                    return ret
                return BindingOrigin('local', rel_path, fname)
            origin = env.get(fname)
            if origin is None:
                return None
            if origin.kind == 'local' and origin.symbol and depth < MAX_FACTORY_DEPTH:
                fac = _resolve_factory_return(
                    origin.module, origin.symbol, resolver, backend, depth + 1, visited_factories,
                )
                if fac:
                    return fac
            return origin
    return None


def _py_resolve_factory_node(
    rel_path: str,
    func_node: ast.FunctionDef | ast.AsyncFunctionDef,
    env: dict[str, BindingOrigin],
    local_classes: set[str],
    local_funcs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
    resolver: AliasResolver,
    backend: DiskBackend | GitBackend,
    depth: int,
    visited_factories: set[tuple[str, str]],
) -> BindingOrigin | None:
    key = (rel_path.casefold(), func_node.name)
    if key in visited_factories:
        return None
    visited = visited_factories | {key}
    ret_ann = _py_unwrap_annotation(func_node.returns)
    if ret_ann:
        ann_origin = _py_resolve_type_str(ret_ann, env)
        if ann_origin and ann_origin.kind != 'unknown':
            return ann_origin
    local_env = dict(env)
    for stmt in func_node.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            val = _py_resolve_expr(
                stmt.value, rel_path, local_env, local_classes, local_funcs,
                resolver, backend, depth, visited,
            )
            if val:
                local_env[stmt.targets[0].id] = val
        elif isinstance(stmt, ast.Return) and stmt.value is not None:
            ret = _py_resolve_expr(
                stmt.value, rel_path, local_env, local_classes, local_funcs,
                resolver, backend, depth, visited,
            )
            if ret:
                return ret
    return None


def _build_python_env(
    rel_path: str,
    text: str,
    target_line: int,
    resolver: AliasResolver,
    backend: DiskBackend | GitBackend,
    depth: int = 0,
    visited_factories: set[tuple[str, str]] | None = None,
) -> tuple[ast.Module | None, dict[str, BindingOrigin], set[str], dict[str, ast.FunctionDef | ast.AsyncFunctionDef]]:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return None, {}, set(), {}
    visited = set() if visited_factories is None else visited_factories
    env: dict[str, BindingOrigin] = {}
    local_classes: set[str] = set()
    local_funcs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}

    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            local_classes.add(node.name)
            env[node.name] = BindingOrigin('local', rel_path, node.name)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            local_funcs[node.name] = node
            env[node.name] = BindingOrigin('local', rel_path, node.name)

    # Register imports
    for edge in _extract_python_edges(text):
        resolved_local = resolver.resolve_edge(rel_path, edge)
        for local_name, orig_name in edge.alias_map.items():
            if not local_name or local_name == '*':
                continue
            if resolved_local:
                unwrapped_rel, unwrapped_sym = _unwrap_local_symbol(
                    resolved_local, orig_name if edge.symbols else '', resolver, backend,
                )
                env[local_name] = BindingOrigin('local', unwrapped_rel, unwrapped_sym)
            else:
                mod = edge.specifier or orig_name
                sym = orig_name if edge.symbols else ''
                env[local_name] = _external_origin(mod, sym)

    chain = _py_find_enclosing_nodes(tree, target_line)

    def _apply_py_stmts(stmts: list[ast.stmt]) -> None:
        for stmt in stmts:
            sline = getattr(stmt, 'lineno', 0)
            if sline > target_line:
                continue
            if isinstance(stmt, ast.ClassDef):
                local_classes.add(stmt.name)
                env[stmt.name] = BindingOrigin('local', rel_path, stmt.name)
                continue
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                local_funcs[stmt.name] = stmt
                env[stmt.name] = BindingOrigin('local', rel_path, stmt.name)
                continue
            if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                ann_str = _py_unwrap_annotation(stmt.annotation)
                ann_origin = (
                    _py_resolve_type_str(ann_str, env)
                    if ann_str and ann_str.split('.')[-1] not in {'Any', 'object'}
                    else None
                )
                val_origin = _py_resolve_expr(
                    stmt.value, rel_path, env, local_classes, local_funcs,
                    resolver, backend, depth, visited,
                )
                if val_origin:
                    env[stmt.target.id] = val_origin
                elif ann_origin:
                    env[stmt.target.id] = ann_origin
                else:
                    env[stmt.target.id] = BindingOrigin('unknown', '')
            elif isinstance(stmt, ast.Assign):
                val_origin = _py_resolve_expr(
                    stmt.value, rel_path, env, local_classes, local_funcs,
                    resolver, backend, depth, visited,
                )
                for tgt in stmt.targets:
                    name = _py_dotted_name(tgt)
                    if name:
                        env[name] = val_origin if val_origin is not None else BindingOrigin('unknown', '')
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                for item in stmt.items:
                    if isinstance(item.optional_vars, ast.Name):
                        val_origin = _py_resolve_expr(
                            item.context_expr, rel_path, env, local_classes, local_funcs,
                            resolver, backend, depth, visited,
                        )
                        env[item.optional_vars.id] = val_origin if val_origin is not None else BindingOrigin('unknown', '')
                send = getattr(stmt, 'end_lineno', sline) or sline
                if sline <= target_line <= send:
                    _apply_py_stmts(stmt.body)
            elif isinstance(stmt, (ast.If, ast.Try, ast.For, ast.AsyncFor, ast.While)):
                send = getattr(stmt, 'end_lineno', sline) or sline
                if sline <= target_line <= send:
                    for attr in ('body', 'orelse', 'finalbody'):
                        sub = getattr(stmt, attr, None)
                        if isinstance(sub, list) and sub:
                            _apply_py_stmts(sub)
                    for handler in getattr(stmt, 'handlers', ()) or ():
                        if isinstance(getattr(handler, 'body', None), list):
                            _apply_py_stmts(handler.body)

    # Evaluate scopes strictly outer-to-inner so inner parameters shadow outer globals
    for idx, scope_node in enumerate(chain):
        if isinstance(scope_node, ast.ClassDef) and idx < len(chain) - 1:
            continue
        if isinstance(scope_node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            all_args = [
                *scope_node.args.posonlyargs,
                *scope_node.args.args,
                *scope_node.args.kwonlyargs,
            ]
            if scope_node.args.vararg is not None:
                all_args.append(scope_node.args.vararg)
            if scope_node.args.kwarg is not None:
                all_args.append(scope_node.args.kwarg)
            for arg in all_args:
                if arg.annotation is not None:
                    ann_str = _py_unwrap_annotation(arg.annotation)
                    if ann_str and ann_str.split('.')[-1] not in {'Any', 'object'}:
                        ann_origin = _py_resolve_type_str(ann_str, env)
                        env[arg.arg] = ann_origin if (ann_origin and ann_origin.kind != 'unknown') else BindingOrigin('unknown', '')
                    else:
                        env[arg.arg] = BindingOrigin('unknown', '')
                else:
                    env[arg.arg] = BindingOrigin('unknown', '')
        body = getattr(scope_node, 'body', None)
        if isinstance(body, list):
            _apply_py_stmts(body)

    return tree, env, local_classes, local_funcs


# ---------------------------------------------------------------------------
# JS/TS Binding & Receiver Resolution
# ---------------------------------------------------------------------------

def _js_resolve_type_expr(raw_type: str, env: dict[str, BindingOrigin]) -> BindingOrigin | None:
    clean = raw_type.strip()
    clean = re.sub(r'^(?:readonly|awaited)\s+', '', clean, flags=re.IGNORECASE)
    # Unwrap Promise<T>
    m_prom = re.match(r'^Promise\s*<\s*(.+?)\s*>$', clean)
    if m_prom:
        clean = m_prom.group(1).strip()
    # Strip union with null/undefined
    parts = [p.strip() for p in clean.split('|') if p.strip() not in {'null', 'undefined', 'void'}]
    if not parts:
        return None
    primary = re.sub(r'<.*>$', '', parts[0]).strip()
    if '.' in primary:
        head, tail = primary.split('.', 1)
        if head in env:
            base = env[head]
            return BindingOrigin(base.kind, base.module, tail)
        return BindingOrigin('type', '', tail.split('.')[-1])
    if primary in env:
        return env[primary]
    if re.match(r'^[A-Za-z_$][\w$]*$', primary):
        return BindingOrigin('type', '', primary)
    return None


def _js_extract_target_call(
    source_text: str,
    target_line: int,
    matched_text: str,
    preferred_methods: frozenset[str],
) -> tuple[str | None, str | None]:
    """Return (receiver_expr, method_or_callee) from matched_text or target_line."""
    lines = source_text.splitlines()
    line_text = lines[target_line - 1] if 1 <= target_line <= len(lines) else ''
    candidates_text = [t for t in (_strip_js_comments_keep_lines(matched_text), _strip_js_comments_keep_lines(line_text)) if t.strip()]

    for snippet in candidates_text:
        # Handle promisify(exec)(...)
        m_prom = re.search(r'\bpromisify\s*\(\s*([A-Za-z_$][\w$.]*)\s*\)\s*\(', snippet)
        if m_prom:
            inner = m_prom.group(1)
            if '.' in inner:
                recv, meth = inner.rsplit('.', 1)
                return recv, meth
            return None, inner

        # Method call matching preferred methods first
        if preferred_methods:
            pref_alt = '|'.join(re.escape(m) for m in sorted(preferred_methods, key=len, reverse=True))
            m_pref = re.search(
                rf'(?:await\s+)?([A-Za-z_$][\w$.]*)\s*\??\.\s*({pref_alt})\s*(?:<[^;\n>]*>)?\s*\(',
                snippet,
            )
            if m_pref:
                return m_pref.group(1), m_pref.group(2)

        # General method call
        m_meth = re.search(
            r'(?:await\s+)?([A-Za-z_$][\w$.]*)\s*\??\.\s*([A-Za-z_$][\w$]*)\s*(?:<[^;\n>]*>)?\s*\(',
            snippet,
        )
        if m_meth:
            return m_meth.group(1), m_meth.group(2)

        # Direct call
        for m_dir in re.finditer(r'\b([A-Za-z_$][\w$]*)\s*(?:<[^;\n>]*>)?\s*\(', snippet):
            name = m_dir.group(1)
            if name not in {'if', 'for', 'while', 'switch', 'catch', 'return', 'await', 'new', 'typeof', 'function'}:
                return None, name
    return None, None


def _js_parse_require_bindings(scrubbed: str) -> list[tuple[str, dict[str, str]]]:
    """Extract CJS require bindings: const { Pool: DbPool } = require('pg') & const cp = require('child_process')."""
    out: list[tuple[str, dict[str, str]]] = []
    for m in re.finditer(
        r'''\b(?:const|let|var)\s+\{([^}]+)\}\s*=\s*require\s*\(\s*['"]([^'"\r\n]+)['"]\s*\)''',
        scrubbed,
    ):
        clause, spec = m.group(1), m.group(2)
        alias_map: dict[str, str] = {}
        for item in clause.split(','):
            part = item.strip()
            if not part:
                continue
            m_pair = re.match(r'^([A-Za-z_$][\w$]*)\s*:\s*([A-Za-z_$][\w$]*)$', part)
            if m_pair:
                alias_map[m_pair.group(2)] = m_pair.group(1)
            elif re.match(r'^[A-Za-z_$][\w$]*$', part):
                alias_map[part] = part
        if alias_map:
            out.append((spec, alias_map))
    for m in re.finditer(
        r'''\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*['"]([^'"\r\n]+)['"]\s*\)''',
        scrubbed,
    ):
        out.append((m.group(2), {m.group(1): '*'}))
    return out


def _mask_js_strings_keep_lines(scrubbed: str) -> str:
    """Replace balanced JS/TS string/template literals with spaces while preserving line numbers."""
    return re.sub(
        r"""`(?:\\[\s\S]|[^`\\])*`|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'""",
        lambda m: re.sub(r'[^\r\n]', ' ', m.group(0)),
        scrubbed,
    )


def _js_parse_param_list(raw_params: str) -> list[tuple[str, str | None]]:
    """Parse JS/TS parameter list into [(name, type_expr_or_None), ...]."""
    params: list[tuple[str, str | None]] = []
    # Split top-level commas (ignore commas inside <> / () / [] / {})
    parts: list[str] = []
    depth = 0
    buf: list[str] = []
    for ch in raw_params:
        if ch in '<([{':
            depth += 1
        elif ch in '>)]}':
            depth = max(0, depth - 1)
        if ch == ',' and depth == 0:
            parts.append(''.join(buf))
            buf = []
        else:
            buf.append(ch)
    if buf:
        parts.append(''.join(buf))

    for part in parts:
        cleaned = re.sub(r'^\s*(?:(?:public|private|protected|readonly)\s+)*', '', part).strip()
        cleaned = re.sub(r'^\.\.\.\s*', '', cleaned)
        if not cleaned or cleaned.startswith(('{', '[')):
            continue
        m_typed = re.match(r'^([A-Za-z_$][\w$]*)\??\s*:\s*([^=]+)', cleaned)
        if m_typed:
            pname = m_typed.group(1)
            ptype = m_typed.group(2).strip()
            if ptype.lower() in {'any', 'unknown', 'object', 'never'}:
                params.append((pname, None))
            else:
                params.append((pname, ptype))
            continue
        m_plain = re.match(r'^([A-Za-z_$][\w$]*)\??(?:\s*=.*)?$', cleaned)
        if m_plain:
            params.append((m_plain.group(1), None))
    return params


def _js_extract_line_params(brace_line: str) -> list[tuple[str, str | None]] | None:
    """Return parameter list if brace_line declares a function, method, or arrow signature."""
    stripped = brace_line.strip()
    if not stripped:
        return None
    # Function declaration / expression
    m_fn = re.search(r'\bfunction\s*\*?(?:\s+[A-Za-z_$][\w$]*)?\s*(?:<[^>\n]*>)?\s*\(([^()\n]{0,240})\)', brace_line)
    if m_fn:
        return _js_parse_param_list(m_fn.group(1))
    # Arrow function with parens
    m_arrow = re.search(r'\(([^()\n]{0,240})\)\s*(?::\s*[^=\{\n]+)?\s*=>', brace_line)
    if m_arrow:
        return _js_parse_param_list(m_arrow.group(1))
    # Single-arg unparenthesized arrow: `db => ...`
    m_single_arrow = re.search(r'(?:^|[=(,\s])(?:async\s+)?([A-Za-z_$][\w$]*)\s*=>', brace_line)
    if m_single_arrow and m_single_arrow.group(1) not in {'return', 'export', 'default', 'const', 'let', 'var'}:
        return [(m_single_arrow.group(1), None)]
    # Class / object method: `async run(db, id) {`
    m_meth = re.match(
        r'^\s*(?:(?:public|private|protected|static|readonly|async|get|set)\s+)*'
        r'([A-Za-z_$][\w$]*)\s*(?:<[^>\n]*>)?\s*\(([^()\n]{0,240})\)\s*(?::\s*[^\{\n]+)?\s*\{',
        brace_line,
    )
    if m_meth and m_meth.group(1) not in {'if', 'for', 'while', 'switch', 'catch', 'with'}:
        return _js_parse_param_list(m_meth.group(2))
    return None


def _build_js_env(
    rel_path: str,
    text: str,
    target_line: int,
    resolver: AliasResolver,
    backend: DiskBackend | GitBackend,
    depth: int = 0,
    visited_factories: set[tuple[str, str]] | None = None,
) -> tuple[dict[str, BindingOrigin], set[str], set[str]]:
    visited = set() if visited_factories is None else visited_factories
    scrubbed = _strip_js_comments_keep_lines(text)
    masked = _mask_js_strings_keep_lines(scrubbed)
    module_env: dict[str, BindingOrigin] = {}
    local_classes: set[str] = set()
    local_funcs: set[str] = set()

    for m in re.finditer(r'\bclass\s+([A-Za-z_$][\w$]*)', masked):
        cname = m.group(1)
        local_classes.add(cname)
        module_env[cname] = BindingOrigin('local', rel_path, cname)
    for m in re.finditer(r'\bfunction\s*\*?\s+([A-Za-z_$][\w$]*)', masked):
        fname = m.group(1)
        local_funcs.add(fname)
        module_env.setdefault(fname, BindingOrigin('local', rel_path, fname))

    # ES imports
    for edge in _extract_js_edges_fallback(text):
        if edge.is_reexport:
            continue
        resolved_local = resolver.resolve_edge(rel_path, edge)
        for local_name, orig_name in edge.alias_map.items():
            if not local_name:
                continue
            if resolved_local:
                unwrapped_rel, unwrapped_sym = _unwrap_local_symbol(
                    resolved_local, orig_name, resolver, backend,
                )
                module_env[local_name] = BindingOrigin('local', unwrapped_rel, unwrapped_sym)
            else:
                module_env[local_name] = _external_origin(edge.specifier, orig_name)

    # CJS require bindings
    for spec, alias_map in _js_parse_require_bindings(scrubbed):
        dummy = ImportEdge(specifier=spec, symbols=tuple(alias_map.values()), is_reexport=False, is_relative=spec.startswith('.'), level=0, line=1)
        resolved_local = resolver.resolve_edge(rel_path, dummy)
        for local_name, orig_name in alias_map.items():
            if resolved_local:
                unwrapped_rel, unwrapped_sym = _unwrap_local_symbol(resolved_local, orig_name, resolver, backend)
                module_env[local_name] = BindingOrigin('local', unwrapped_rel, unwrapped_sym)
            else:
                module_env[local_name] = _external_origin(spec, orig_name)

    scrubbed_lines = scrubbed.splitlines()
    masked_lines = masked.splitlines()
    limit_line = min(max(target_line, 0), len(scrubbed_lines))

    assign_line_re = re.compile(
        r'(?:^|[;{])\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)'
        r'(?:\s*:\s*([^=;\n]+?))?\s*=\s*([^;\n]+)'
    )

    # Lexical brace-tracked scope stack: frames[0] is module scope; closed frames are popped
    frames: list[dict] = [{'params': [], 'assigns': []}]
    pending_params: list[tuple[str, str | None]] | None = None

    for ln_idx in range(1, limit_line + 1):
        raw_line = scrubbed_lines[ln_idx - 1]
        brace_line = masked_lines[ln_idx - 1] if ln_idx - 1 < len(masked_lines) else ''

        sig_params = _js_extract_line_params(brace_line)
        if sig_params is not None:
            pending_params = sig_params

        first_open = brace_line.find('{')
        m_assign = assign_line_re.search(raw_line)
        if m_assign and re.search(r'\brequire\s*\(', m_assign.group(3) or ''):
            m_assign = None
        assign_before_brace = bool(m_assign and (first_open == -1 or m_assign.start() < first_open))
        if m_assign and assign_before_brace:
            frames[-1]['assigns'].append((
                m_assign.group(1),
                (m_assign.group(2) or '').strip(),
                (m_assign.group(3) or '').strip(),
            ))

        # Track braces on this line (for target_line, push any opening frame before evaluating target)
        opened_this_line = 0
        for ch in brace_line:
            if ch == '{':
                new_frame = {'params': list(pending_params) if pending_params else [], 'assigns': []}
                pending_params = None
                frames.append(new_frame)
                opened_this_line += 1
            elif ch == '}':
                if len(frames) > 1:
                    frames.pop()
                if opened_this_line > 0:
                    opened_this_line -= 1

        # If an assignment occurred AFTER an opening `{` that stayed open on this line (e.g. `if (x) { const db = ...`),
        # attach it to the newly opened active frame; if the block closed on the same line, it is discarded!
        if m_assign and not assign_before_brace and (opened_this_line > 0 or ln_idx == limit_line):
            frames[-1]['assigns'].append((
                m_assign.group(1),
                (m_assign.group(2) or '').strip(),
                (m_assign.group(3) or '').strip(),
            ))

        # Single-line expression arrow on target_line without `{`: e.g. `const f = (db, id) => db.query(...)`
        if ln_idx == limit_line and pending_params is not None and '{' not in brace_line:
            frames.append({'params': list(pending_params), 'assigns': []})
            pending_params = None

    # Evaluate ONLY the active enclosing scope chain strictly outer-to-inner
    env = dict(module_env)
    for frame in frames:
        for pname, ptype in frame['params']:
            if ptype:
                resolved_type = _js_resolve_type_expr(ptype, env)
                if resolved_type and resolved_type.kind != 'unknown':
                    env[pname] = resolved_type
                else:
                    env[pname] = BindingOrigin('unknown', '')
            else:
                env[pname] = BindingOrigin('unknown', '')

        frame_assigns = frame['assigns']
        resolved_in_frame: set[str] = set()
        for _ in range(MAX_LOCAL_HOPS):
            changed = False
            for var_name, ann_str, rhs in frame_assigns:
                if var_name in resolved_in_frame:
                    continue
                origin: BindingOrigin | None = None

                m_as = re.search(r'\b(?:as|satisfies)\s+([A-Za-z_$][\w$.<>| ]+)$', rhs)
                if m_as:
                    origin = _js_resolve_type_expr(m_as.group(1), env)

                if origin is None and ann_str:
                    origin = _js_resolve_type_expr(ann_str, env)

                if origin is None:
                    origin = _js_resolve_rhs_expr(
                        rhs, rel_path, env, local_classes, local_funcs,
                        resolver, backend, depth, visited,
                    )

                if origin is not None:
                    env[var_name] = origin
                    resolved_in_frame.add(var_name)
                    changed = True
            if not changed:
                break

        # Any local variable assigned in this frame whose RHS couldn't be resolved shadows outer bindings
        for var_name, _, _ in frame_assigns:
            if var_name not in resolved_in_frame:
                env[var_name] = BindingOrigin('unknown', '')

    return env, local_classes, local_funcs


def _js_resolve_rhs_expr(
    rhs: str,
    rel_path: str,
    env: dict[str, BindingOrigin],
    local_classes: set[str],
    local_funcs: set[str],
    resolver: AliasResolver,
    backend: DiskBackend | GitBackend,
    depth: int,
    visited: set[tuple[str, str]],
) -> BindingOrigin | None:
    clean = re.sub(r'^(?:await\s+)+', '', rhs.strip()).lstrip('(').strip()

    # new ClassName(...)
    m_new = re.match(r'^new\s+([A-Za-z_$][\w$.]*)\s*(?:<[^>]*>)?\s*\(', clean)
    if m_new:
        ctor = m_new.group(1)
        if ctor in env:
            return env[ctor]
        if '.' in ctor:
            head, tail = ctor.split('.', 1)
            if head in env:
                base = env[head]
                return BindingOrigin(base.kind, base.module, tail)
        if ctor in local_classes:
            return BindingOrigin('local', rel_path, ctor)
        return None

    # obj.method(...)
    m_mcall = re.match(r'^([A-Za-z_$][\w$.]*)\s*\??\.\s*([A-Za-z_$][\w$]*)\s*(?:<[^>]*>)?\s*\(', clean)
    if m_mcall:
        recv, meth = m_mcall.group(1), m_mcall.group(2)
        base = env.get(recv)
        if base is None and '.' in recv:
            base = env.get(recv.split('.', 1)[0])
        if base:
            return BindingOrigin(base.kind, base.module, base.symbol or meth)
        return None

    # fn(...)
    m_call = re.match(r'^([A-Za-z_$][\w$]*)\s*(?:<[^>]*>)?\s*\(', clean)
    if m_call:
        fname = m_call.group(1)
        origin = env.get(fname)
        if origin and origin.kind == 'local' and origin.symbol and depth < MAX_FACTORY_DEPTH:
            fac = _resolve_factory_return(
                origin.module, origin.symbol, resolver, backend, depth + 1, visited,
            )
            if fac:
                return fac
        return origin

    # Identifier / property alias
    m_ref = re.match(r'^([A-Za-z_$][\w$.]*)\s*$', clean)
    if m_ref:
        ref = m_ref.group(1)
        if ref in env:
            return env[ref]
        if '.' in ref:
            head, tail = ref.split('.', 1)
            if head in env:
                base = env[head]
                return BindingOrigin(base.kind, base.module, tail)
    return None


def _resolve_factory_return(
    target_rel: str,
    func_name: str,
    resolver: AliasResolver,
    backend: DiskBackend | GitBackend,
    depth: int,
    visited: set[tuple[str, str]],
) -> BindingOrigin | None:
    """Inspect a Python or JS/TS factory function's return type or return expression."""
    key = (target_rel.casefold(), func_name)
    if depth > MAX_FACTORY_DEPTH or key in visited:
        return None
    text = backend.read_source(target_rel)
    if not text:
        return None
    next_visited = visited | {key}
    ext = Path(target_rel).suffix.lower()

    if ext == '.py':
        tree, env, local_classes, local_funcs = _build_python_env(
            target_rel, text, len(text.splitlines()) + 1, resolver, backend, depth, next_visited,
        )
        if tree is None:
            return None
        func_node = local_funcs.get(func_name)
        if func_node is None:
            return None
        return _py_resolve_factory_node(
            target_rel, func_node, env, local_classes, local_funcs,
            resolver, backend, depth, next_visited,
        )

    scrubbed = _strip_js_comments_keep_lines(text)
    env, local_classes, local_funcs = _build_js_env(
        target_rel, text, len(text.splitlines()) + 1, resolver, backend, depth, next_visited,
    )
    # Locate function declaration or arrow const
    m_fn = re.search(
        rf'(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s*\*?\s+{re.escape(func_name)}\s*\([^)]*\)\s*(?::\s*([^\{{\n]+))?\s*\{{',
        scrubbed,
    )
    if not m_fn:
        m_fn = re.search(
            rf'(?:export\s+)?(?:const|let|var)\s+{re.escape(func_name)}\s*=\s*(?:async\s+)?\([^)]*\)\s*(?::\s*([^=\n]+))?\s*=>\s*(\{{|[^\n;]+)',
            scrubbed,
        )
    if not m_fn:
        return None

    ret_ann = (m_fn.group(1) or '').strip()
    if ret_ann:
        ann_origin = _js_resolve_type_expr(ret_ann, env)
        if ann_origin and ann_origin.kind != 'unknown':
            return ann_origin

    # Single-expression arrow `const getPool = () => new Pool()`
    if m_fn.lastindex and m_fn.lastindex >= 2 and m_fn.group(2) != '{':
        return _js_resolve_rhs_expr(
            m_fn.group(2), target_rel, env, local_classes, local_funcs,
            resolver, backend, depth, next_visited,
        )

    # Extract balanced function body
    body_start = m_fn.end()
    brace_depth = 1
    body_end = body_start
    for idx in range(body_start, min(len(scrubbed), body_start + 8000)):
        ch = scrubbed[idx]
        if ch == '{':
            brace_depth += 1
        elif ch == '}':
            brace_depth -= 1
            if brace_depth == 0:
                body_end = idx
                break
    body = scrubbed[body_start:body_end]
    # Check local assignments inside body first, then return statements
    fn_env = dict(env)
    for am in re.finditer(r'\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([^;\n]+)', body):
        val = _js_resolve_rhs_expr(
            am.group(2), target_rel, fn_env, local_classes, local_funcs,
            resolver, backend, depth, next_visited,
        )
        if val:
            fn_env[am.group(1)] = val
    for rm in re.finditer(r'\breturn\s+([^;\n]+)', body):
        ret = _js_resolve_rhs_expr(
            rm.group(1), target_rel, fn_env, local_classes, local_funcs,
            resolver, backend, depth, next_visited,
        )
        if ret:
            return ret
    return None


# ---------------------------------------------------------------------------
# Non-Sink Local Class/Helper Proof & Final Classification
# ---------------------------------------------------------------------------

def _file_defines_symbol(rel_path: str, text: str, symbol: str) -> bool:
    if not symbol:
        return False
    ext = Path(rel_path).suffix.lower()
    if ext == '.py':
        try:
            tree = ast.parse(text)
        except SyntaxError:
            return False
        for node in tree.body:
            if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == symbol:
                return True
            if isinstance(node, ast.Assign):
                if any(isinstance(t, ast.Name) and t.id == symbol for t in node.targets):
                    return True
        return False

    scrubbed = _strip_js_comments_keep_lines(text)
    if re.search(rf'\b(?:class|function\s*\*?)\s+{re.escape(symbol)}\b', scrubbed):
        return True
    if re.search(rf'\b(?:const|let|var)\s+{re.escape(symbol)}\s*=', scrubbed):
        return True
    return False


def _file_delegates_to_sink(
    rel_path: str,
    spec: SinkExpectation,
    resolver: AliasResolver,
    backend: DiskBackend | GitBackend,
    depth: int = 0,
    visited: set[str] | None = None,
) -> bool:
    """Return True if rel_path (or 1-hop local import) imports/uses any expected sink module/global."""
    seen = set() if visited is None else visited
    if rel_path.casefold() in seen:
        return False
    text = backend.read_source(rel_path)
    if text is None:
        return True  # Unreadable => conservative: cannot prove non-sink
    ext = Path(rel_path).suffix.lower()
    edges = _extract_python_edges(text) if ext == '.py' else _extract_js_edges_fallback(text)

    if ext != '.py':
        scrubbed = _strip_js_comments_keep_lines(text)
        for req_spec, _ in _js_parse_require_bindings(scrubbed):
            if _matches_expected_module(_norm_module_name(req_spec), spec.expected_modules):
                return True
        for glob in spec.expected_globals:
            if re.search(rf'\b{re.escape(glob)}\s*\(', scrubbed):
                return True
    else:
        for glob in spec.expected_globals:
            if re.search(rf'\b{re.escape(glob)}\s*\(', text):
                return True

    local_targets: list[str] = []
    for edge in edges:
        resolved_local = resolver.resolve_edge(rel_path, edge)
        if resolved_local:
            local_targets.append(resolved_local)
        else:
            norm = _norm_module_name(edge.specifier)
            if _matches_expected_module(norm, spec.expected_modules):
                return True

    if depth < 1:
        next_seen = seen | {rel_path.casefold()}
        for nxt in local_targets[:8]:
            if _file_delegates_to_sink(nxt, spec, resolver, backend, depth + 1, next_seen):
                return True
    return False


def _classify_origin(
    origin: BindingOrigin | None,
    spec: SinkExpectation,
    resolver: AliasResolver,
    backend: DiskBackend | GitBackend,
) -> GroundingResult:
    if spec.category == 'GENERIC':
        return GroundingResult(STATUS_UNRESOLVED, origin.format_origin() if origin else '', 'Rule category is generic')
    if origin is None or origin.kind == 'unknown':
        return GroundingResult(STATUS_UNRESOLVED, '', 'Receiver origin could not be statically resolved')

    formatted = origin.format_origin()
    if origin.kind == 'global':
        if origin.module in spec.expected_globals:
            return GroundingResult(STATUS_VERIFIED_SINK, formatted, f'Global {origin.module} matches {spec.category}')
        return GroundingResult(STATUS_UNRESOLVED, formatted, 'Global symbol outside verified list')

    if origin.kind in ('pkg', 'stdlib'):
        norm = _norm_module_name(origin.module)
        if _matches_expected_module(norm, spec.expected_modules):
            return GroundingResult(STATUS_VERIFIED_SINK, formatted, f'Matches expected {spec.category} driver {norm}')
        if _is_known_non_sink_module(norm):
            return GroundingResult(STATUS_NON_SINK, formatted, f'Known non-sink module {norm} for {spec.category}')
        return GroundingResult(STATUS_UNRESOLVED, formatted, f'External module {norm} is unclassified')

    if origin.kind == 'type':
        sym_low = (origin.symbol or origin.module).lower()
        if sym_low in spec.expected_types:
            return GroundingResult(STATUS_VERIFIED_SINK, formatted, f'Type annotation {origin.symbol} matches {spec.category}')
        return GroundingResult(STATUS_UNRESOLVED, formatted, f'Type annotation {origin.symbol} is unclassified')

    if origin.kind == 'local':
        target_text = backend.read_source(origin.module)
        if target_text is None:
            return GroundingResult(STATUS_UNRESOLVED, formatted, 'Local receiver file unreadable')
        if origin.symbol and not _file_defines_symbol(origin.module, target_text, origin.symbol):
            return GroundingResult(STATUS_UNRESOLVED, formatted, f'Local definition {origin.symbol} not found in {origin.module}')
        if _file_delegates_to_sink(origin.module, spec, resolver, backend):
            return GroundingResult(STATUS_UNRESOLVED, formatted, f'Local definition in {origin.module} imports/uses sink driver')
        return GroundingResult(
            STATUS_NON_SINK,
            formatted,
            f'Repo-local {origin.symbol or origin.module} has zero {spec.category} driver imports',
        )

    return GroundingResult(STATUS_UNRESOLVED, formatted, 'Unclassified receiver binding')


def resolve_match_grounding(
    rel_path: str,
    line: int,
    rule_id: str,
    matched_text: str,
    backend: DiskBackend | GitBackend,
    *,
    source_text: str | None = None,
    resolver: AliasResolver | None = None,
) -> GroundingResult:
    """Resolve deterministic receiver/callee grounding for a single AST match."""
    spec = get_sink_expectation(rule_id)
    if spec.category == 'GENERIC':
        return GroundingResult(STATUS_UNRESOLVED, '', 'Rule category is generic')

    safe = safe_rel_path(rel_path)
    if not safe:
        return GroundingResult(STATUS_UNRESOLVED, '', 'Unsafe or non-relative file path')

    text = source_text if source_text is not None else backend.read_source(safe)
    if not text:
        return GroundingResult(STATUS_UNRESOLVED, '', 'Source unavailable for grounding')

    active_resolver = resolver or AliasResolver(backend)
    ext = Path(safe).suffix.lower()

    if ext == '.py':
        tree, env, local_classes, local_funcs = _build_python_env(safe, text, line, active_resolver, backend)
        if tree is None:
            return GroundingResult(STATUS_UNRESOLVED, '', 'Python source could not be parsed')
        recv, method = _py_extract_target_call(tree, line, matched_text, spec.preferred_methods)
        origin: BindingOrigin | None = None
        if recv:
            origin = env.get(recv)
            if origin is None and '.' in recv:
                head = recv.split('.', 1)[0]
                origin = env.get(head)
            if origin is None and recv in local_classes:
                origin = BindingOrigin('local', safe, recv)
        elif method:
            origin = env.get(method)
            if origin is None and method in spec.expected_globals:
                origin = BindingOrigin('global', method, '')
            elif origin is None and method in local_funcs:
                origin = BindingOrigin('local', safe, method)
        return _classify_origin(origin, spec, active_resolver, backend)

    if ext in ('.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '.cts'):
        env, local_classes, local_funcs = _build_js_env(safe, text, line, active_resolver, backend)
        recv, method = _js_extract_target_call(text, line, matched_text, spec.preferred_methods)
        origin = None
        if recv:
            origin = env.get(recv)
            if origin is None and '.' in recv:
                head = recv.split('.', 1)[0]
                origin = env.get(head)
            if origin is None and recv in local_classes:
                origin = BindingOrigin('local', safe, recv)
        elif method:
            origin = env.get(method)
            if origin is None and method in spec.expected_globals:
                origin = BindingOrigin('global', method, '')
            elif origin is None and method in local_funcs:
                origin = BindingOrigin('local', safe, method)
        return _classify_origin(origin, spec, active_resolver, backend)

    return GroundingResult(STATUS_UNRESOLVED, '', f'Unsupported language extension {ext}')


def resolve_binding_in_file(
    rel_path: str,
    identifier: str,
    backend: DiskBackend | GitBackend,
    *,
    line: int | None = None,
) -> BindingOrigin | None:
    """Resolve a single identifier's BindingOrigin in rel_path (useful for cross-file checks/tests)."""
    safe = safe_rel_path(rel_path)
    if not safe:
        return None
    text = backend.read_source(safe)
    if not text:
        return None
    target_line = line if line is not None else len(text.splitlines()) + 1
    resolver = AliasResolver(backend)
    if Path(safe).suffix.lower() == '.py':
        _, env, _, _ = _build_python_env(safe, text, target_line, resolver, backend)
        return env.get(identifier)
    env, _, _ = _build_js_env(safe, text, target_line, resolver, backend)
    return env.get(identifier)


def ground_ast_matches(
    matches: list[dict],
    backend: DiskBackend | GitBackend,
    *,
    file_resolver: Callable[[dict], str | None] | None = None,
) -> list[GroundingResult]:
    """Compute GroundingResult for each raw AST match dict using a shared AliasResolver."""
    resolver = AliasResolver(backend)
    results: list[GroundingResult] = []
    for m in matches or ():
        if not isinstance(m, dict):
            results.append(GroundingResult(STATUS_UNRESOLVED, '', 'Malformed match entry'))
            continue
        native = m.get('match') or {}
        rel = file_resolver(m) if file_resolver else str(m.get('file') or native.get('file') or '')
        start_line = (native.get('range') or {}).get('start', {}).get('line')
        line = start_line + 1 if isinstance(start_line, int) and start_line >= 0 else 1
        rule_id = str(m.get('ruleId') or '')
        matched_text = str(native.get('text') or native.get('lines') or '')
        if not rel:
            results.append(GroundingResult(STATUS_UNRESOLVED, '', 'Missing relative file path'))
            continue
        results.append(resolve_match_grounding(rel, line, rule_id, matched_text, backend, resolver=resolver))
    return results


def ground_report_matches(
    matches: list[dict],
    backend: DiskBackend | GitBackend,
    *,
    drop_non_sinks: bool = False,
) -> list[dict]:
    """Attach semantic_grounding to report match dicts and optionally drop provable NON_SINK_RECEIVERs."""
    groundings = ground_ast_matches(matches, backend)
    out: list[dict] = []
    for match, gr in zip(matches, groundings):
        if drop_non_sinks and gr.grounding_status == STATUS_NON_SINK:
            continue
        enriched = dict(match)
        enriched['semantic_grounding'] = gr.to_dict()
        out.append(enriched)
    return out
