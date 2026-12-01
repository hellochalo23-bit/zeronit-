"""Bounded multi-hop AST symbol graph and dependency context expander.

Resolves forward dependencies (hop 1 -> hop 3 with barrel unwrapping),
repo-local Python imports, tsconfig/jsconfig/package.json aliases, and
reverse callers for changed symbols across both disk and Git-commit backends.
"""
from __future__ import annotations

import ast
from collections import deque
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import posixpath
import re
import stat
import subprocess
from typing import Callable

import yaml

from .resource_budget import native_directory, run_native
from .scan_scope import WALK_EXCLUDES, bounded_git_command

try:
    import tomllib
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

DEFAULT_MAX_HOPS = 3
MAX_HOPS_HARD_CAP = 3
DEFAULT_MAX_FILES = 8
DEFAULT_MAX_FILE_BYTES = 32 * 1024
DEFAULT_MAX_CONFIG_BYTES = 256 * 1024
DEFAULT_DEEP_LIMIT = 192 * 1024
DEFAULT_MAX_CALLERS = 3
DEFAULT_MAX_CHANGED_SYMBOLS = 6
DEFAULT_MAX_REVERSE_SCAN_FILES = 400
DEFAULT_SLICE_THRESHOLD_BYTES = 8 * 1024
DEFAULT_WINDOW_RADIUS = 30
SUBPROCESS_TIMEOUT = 10
MAX_TSCONFIG_EXTENDS_DEPTH = 6

SOURCE_EXTS = ('.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '.cts', '.py')
JS_EXTS = ('.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '.cts', '.d.ts')
JS_TS_MAP = {
    '.js': ('.ts', '.tsx'),
    '.jsx': ('.tsx',),
    '.mjs': ('.mts', '.ts'),
    '.cjs': ('.cts', '.ts'),
}
WALK_SKIP_DIRS = WALK_EXCLUDES | {'node_modules', 'dist', 'build', '.next', 'coverage', '.turbo'}
GENERIC_SYMBOL_NAMES = frozenset({
    'get', 'set', 'run', 'main', 'index', 'init', 'log', 'info', 'warn',
    'error', 'debug', 'test', 'new', 'map', 'add', 'pop', 'put', 'use',
    'app', 'req', 'res', 'ctx', 'err', 'val', 'data', 'item', 'list',
    'call', 'exec', 'read', 'save', 'load', 'open', 'send', 'next',
    'start', 'stop', 'parse', 'build', 'check', 'apply', 'reset', 'close',
    'handle', 'create', 'update', 'delete', 'remove', 'render', 'format',
})

_AST_GREP_CMD_CACHE: list[str] | None | object = ...
_INVALID_PATH_CHARS = set(':*?<>|"')


@dataclass(frozen=True)
class ImportEdge:
    """Single parsed import or re-export edge inside a source file."""

    specifier: str
    symbols: tuple[str, ...]
    is_reexport: bool
    is_relative: bool
    level: int
    line: int
    alias_map: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class SymbolSpan:
    """Top-level or exported symbol definition with 1-based line bounds."""

    name: str
    start_line: int
    end_line: int
    exported: bool


@dataclass
class GraphCandidate:
    """Ranked candidate file discovered during graph expansion."""

    rel_path: str
    hop: int
    edge_type: str  # import | reexport | callee | caller
    via: str
    symbol: str
    priority: int
    target_symbols: set[str] = field(default_factory=set)


def safe_rel_path(name: str) -> str | None:
    """Validate and normalize a repository-relative POSIX path, or return None."""
    if not isinstance(name, str) or not name or '\0' in name or '\\' in name:
        return None
    if any(ch in _INVALID_PATH_CHARS for ch in name):
        return None
    p = Path(name)
    if p.is_absolute() or p.drive or p.root:
        return None
    parts = name.split('/')
    for part in parts:
        if not part or part in ('.', '..') or part.endswith((' ', '.')) or Path(part).is_reserved():
            return None
    return '/'.join(parts)


def is_reparse(info: os.stat_result) -> bool:
    """Return True if stat metadata indicates a symlink or Windows reparse point."""
    reparse_flag = getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0x400)
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, 'st_file_attributes', 0) & reparse_flag)


def is_safe_disk_file(entry_path: Path, contain_root: Path) -> bool:
    """Verify entry_path is a regular non-reparse file strictly inside contain_root."""
    try:
        root_resolved = contain_root.resolve(strict=True)
        info = entry_path.lstat()
        if is_reparse(info) or not stat.S_ISREG(info.st_mode):
            return False
        for parent in entry_path.parents:
            if not parent.is_relative_to(contain_root) and parent != contain_root:
                break
            p_info = parent.lstat()
            if is_reparse(p_info):
                return False
            if parent == contain_root:
                break
        resolved = entry_path.resolve(strict=True)
        return stat.S_ISREG(resolved.stat().st_mode) and resolved.is_relative_to(root_resolved)
    except (OSError, RuntimeError):
        return False


def _norm_join(base_dir: str, rel: str) -> str | None:
    """Join base_dir (POSIX, '' for repo root) and rel, rejecting root escapes."""
    clean = rel.split('?', 1)[0].split('#', 1)[0].replace('\\', '/')
    if not clean or clean.startswith('/'):
        return None
    joined = posixpath.join(base_dir, clean) if base_dir else clean
    norm = posixpath.normpath(joined)
    if norm in ('', '.', '..') or norm.startswith('../') or norm.startswith('/'):
        return None
    return safe_rel_path(norm)


def _norm_dir_join(base_dir: str, rel: str) -> str | None:
    """Join base_dir and rel allowing '.' to resolve to repo root ''."""
    clean = rel.replace('\\', '/').strip()
    if not clean or clean == '.':
        return base_dir
    if clean.startswith('/'):
        return None
    joined = posixpath.join(base_dir, clean) if base_dir else clean
    norm = posixpath.normpath(joined)
    if norm == '.':
        return ''
    if norm == '..' or norm.startswith('../') or norm.startswith('/'):
        return None
    return safe_rel_path(norm)


class DiskBackend:
    """Containment-enforced disk reader and bounded caller searcher."""

    def __init__(
        self,
        contain_root: Path,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
        max_config_bytes: int = DEFAULT_MAX_CONFIG_BYTES,
    ) -> None:
        self.contain_root = contain_root.resolve()
        self.max_file_bytes = max_file_bytes
        self.max_config_bytes = max_config_bytes
        self._source_cache: dict[str, str | None] = {}
        self._config_cache: dict[str, str | None] = {}
        self._exists_cache: dict[str, bool] = {}

    def _safe_candidate(self, rel_path: str) -> Path | None:
        safe = safe_rel_path(rel_path)
        if not safe:
            return None
        cand = self.contain_root / safe
        if not is_safe_disk_file(cand, self.contain_root):
            return None
        return cand

    def exists_file(self, rel_path: str) -> bool:
        safe = safe_rel_path(rel_path)
        if not safe:
            return False
        if safe not in self._exists_cache:
            self._exists_cache[safe] = self._safe_candidate(safe) is not None
        return self._exists_cache[safe]

    def _read_bounded(self, rel_path: str, limit: int) -> str | None:
        cand = self._safe_candidate(rel_path)
        if cand is None:
            return None
        try:
            with cand.open('rb') as stream:
                raw = stream.read(limit + 1)
        except OSError:
            return None
        if len(raw) > limit or b'\0' in raw:
            return None
        try:
            return raw.decode('utf-8-sig')
        except UnicodeDecodeError:
            return None

    def read_source(self, rel_path: str) -> str | None:
        safe = safe_rel_path(rel_path)
        if not safe:
            return None
        if safe not in self._source_cache:
            self._source_cache[safe] = self._read_bounded(safe, self.max_file_bytes)
        return self._source_cache[safe]

    def read_config(self, rel_path: str) -> str | None:
        safe = safe_rel_path(rel_path)
        if not safe:
            return None
        if safe not in self._config_cache:
            self._config_cache[safe] = self._read_bounded(safe, self.max_config_bytes)
        return self._config_cache[safe]

    def list_subdirs(self, rel_dir: str, max_dirs: int = 32) -> list[str]:
        safe = safe_rel_path(rel_dir) if rel_dir else ''
        if safe is None:
            return []
        base = self.contain_root / safe if safe else self.contain_root
        try:
            root_resolved = self.contain_root.resolve(strict=True)
            if not base.is_dir() or is_reparse(base.lstat()) or not base.resolve(strict=True).is_relative_to(root_resolved):
                return []
            out: list[str] = []
            for child in sorted(base.iterdir()):
                if child.name.startswith('.') or child.name in WALK_SKIP_DIRS:
                    continue
                if child.is_dir() and not is_reparse(child.lstat()):
                    rel = f'{safe}/{child.name}' if safe else child.name
                    if safe_rel_path(rel):
                        out.append(rel)
                        if len(out) >= max_dirs:
                            break
            return out
        except OSError:
            return []

    def find_caller_candidates(
        self,
        symbol: str,
        exclude_paths: set[str],
        max_candidates: int = 12,
    ) -> list[str]:
        if not symbol or len(symbol) < 3:
            return []
        if (self.contain_root / '.git').exists():
            git_hits = self._git_grep_candidates(symbol, exclude_paths, max_candidates)
            if git_hits is not None:
                return git_hits
        return self._walk_caller_candidates(symbol, exclude_paths, max_candidates)

    def _git_grep_candidates(
        self,
        symbol: str,
        exclude_paths: set[str],
        max_candidates: int,
    ) -> list[str] | None:
        try:
            cmd = [
                *bounded_git_command(),
                'grep', '--untracked', '-lz', '-F', '-w', '--', symbol,
            ]
            res = subprocess.run(
                cmd,
                cwd=self.contain_root,
                capture_output=True,
                timeout=SUBPROCESS_TIMEOUT,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if res.returncode not in (0, 1):
            return None
        results: list[str] = []
        for raw_entry in res.stdout.decode('utf-8', 'replace').split('\0'):
            safe = safe_rel_path(raw_entry)
            if not safe or safe.casefold() in exclude_paths:
                continue
            if Path(safe).suffix.lower() not in SOURCE_EXTS:
                continue
            if self.exists_file(safe):
                results.append(safe)
                if len(results) >= max_candidates:
                    break
        return results

    def _walk_caller_candidates(
        self,
        symbol: str,
        exclude_paths: set[str],
        max_candidates: int,
    ) -> list[str]:
        results: list[str] = []
        scanned = 0
        pattern = re.compile(rf'\b{re.escape(symbol)}\b')
        for dirpath, dirnames, filenames in os.walk(self.contain_root, followlinks=False):
            cur = Path(dirpath)
            kept_dirs: list[str] = []
            for dname in sorted(dirnames):
                if dname.startswith('.') or dname in WALK_SKIP_DIRS:
                    continue
                sub = cur / dname
                try:
                    if not is_reparse(sub.lstat()):
                        kept_dirs.append(dname)
                except OSError:
                    continue
            dirnames[:] = kept_dirs
            for fname in sorted(filenames):
                if scanned >= DEFAULT_MAX_REVERSE_SCAN_FILES:
                    return results
                if Path(fname).suffix.lower() not in SOURCE_EXTS:
                    continue
                fpath = cur / fname
                try:
                    rel = fpath.relative_to(self.contain_root).as_posix()
                except ValueError:
                    continue
                safe = safe_rel_path(rel)
                if not safe or safe.casefold() in exclude_paths:
                    continue
                scanned += 1
                text = self.read_source(safe)
                if text and pattern.search(text):
                    results.append(safe)
                    if len(results) >= max_candidates:
                        return results
        return results


class GitBackend:
    """Commit-pinned Git reader (never reads dirty working-tree files)."""

    def __init__(
        self,
        git_fn: Callable[..., str],
        head_ref: str,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
        max_config_bytes: int = DEFAULT_MAX_CONFIG_BYTES,
    ) -> None:
        self.git_fn = git_fn
        self.head_ref = head_ref
        self.max_file_bytes = max_file_bytes
        self.max_config_bytes = max_config_bytes
        self._source_cache: dict[str, str | None] = {}
        self._config_cache: dict[str, str | None] = {}
        self._exists_cache: dict[str, bool] = {}

    def exists_file(self, rel_path: str) -> bool:
        safe = safe_rel_path(rel_path)
        if not safe:
            return False
        if safe not in self._exists_cache:
            try:
                tree = self.git_fn('ls-tree', self.head_ref, '--', safe)
                self._exists_cache[safe] = isinstance(tree, str) and tree.startswith('100')
            except Exception:
                self._exists_cache[safe] = False
        return self._exists_cache[safe]

    def _read_bounded(self, rel_path: str, limit: int) -> str | None:
        safe = safe_rel_path(rel_path)
        if not safe or not self.exists_file(safe):
            return None
        try:
            size = int(self.git_fn('cat-file', '-s', f'{self.head_ref}:{safe}').strip())
            if size > limit:
                return None
            text = self.git_fn('show', f'{self.head_ref}:{safe}')
        except Exception:
            return None
        if not isinstance(text, str) or '\0' in text:
            return None
        return text

    def read_source(self, rel_path: str) -> str | None:
        safe = safe_rel_path(rel_path)
        if not safe:
            return None
        if safe not in self._source_cache:
            self._source_cache[safe] = self._read_bounded(safe, self.max_file_bytes)
        return self._source_cache[safe]

    def read_config(self, rel_path: str) -> str | None:
        safe = safe_rel_path(rel_path)
        if not safe:
            return None
        if safe not in self._config_cache:
            self._config_cache[safe] = self._read_bounded(safe, self.max_config_bytes)
        return self._config_cache[safe]

    def list_subdirs(self, rel_dir: str, max_dirs: int = 32) -> list[str]:
        safe = safe_rel_path(rel_dir) if rel_dir else ''
        if safe is None:
            return []
        target = f'{safe}/' if safe else ''
        try:
            out = self.git_fn('ls-tree', '-d', '--name-only', self.head_ref, '--', target) if target else self.git_fn('ls-tree', '-d', '--name-only', self.head_ref)
        except Exception:
            return []
        if not isinstance(out, str):
            return []
        dirs: list[str] = []
        for raw in out.splitlines():
            rel = safe_rel_path(raw.strip().rstrip('/'))
            if rel and Path(rel).name not in WALK_SKIP_DIRS:
                dirs.append(rel)
                if len(dirs) >= max_dirs:
                    break
        return dirs

    def find_caller_candidates(
        self,
        symbol: str,
        exclude_paths: set[str],
        max_candidates: int = 12,
    ) -> list[str]:
        if not symbol or len(symbol) < 3:
            return []
        try:
            out = self.git_fn('grep', '-lz', '-F', '-w', '--', symbol, self.head_ref)
        except Exception:
            return []
        if not isinstance(out, str) or not out:
            return []
        prefix = f'{self.head_ref}:'
        results: list[str] = []
        for entry in out.split('\0'):
            if not entry:
                continue
            rel = entry[len(prefix):] if entry.startswith(prefix) else entry
            safe = safe_rel_path(rel)
            if not safe or safe.casefold() in exclude_paths:
                continue
            if Path(safe).suffix.lower() not in SOURCE_EXTS:
                continue
            if self.exists_file(safe):
                results.append(safe)
                if len(results) >= max_candidates:
                    break
        return results


def parse_jsonc(text: str) -> dict | None:
    """Parse JSONC (comments and trailing commas) into a mapping, or None."""
    if not text:
        return None
    cleaned = re.sub(
        r'"(?:\\.|[^"\\])*"|//[^\n]*|/\*[\s\S]*?\*/',
        lambda m: m[0] if m[0].startswith('"') else '',
        text,
    )
    cleaned = re.sub(
        r'"(?:\\.|[^"\\])*"|,\s*(?=[}\]])',
        lambda m: m[0] if m[0].startswith('"') else '',
        cleaned,
    )
    try:
        data = json.loads(cleaned)
    except (json.JSONDecodeError, ValueError):
        return None
    return data if isinstance(data, dict) else None


class AliasResolver:
    """Resolve JS/TS relative, tsconfig paths/baseUrl, workspace, and Python repo-local imports."""

    def __init__(self, backend: DiskBackend | GitBackend) -> None:
        self.backend = backend
        self._tsconfig_cache: dict[str, tuple[str | None, dict[str, list[str]]]] = {}
        self._pkg_cache: dict[str, dict | None] = {}
        self._packages_loaded = False
        self._packages: dict[str, tuple[str, dict]] = {}
        self._py_roots: list[str] | None = None

    def _ancestor_dirs(self, rel_path: str) -> list[str]:
        cur = posixpath.dirname(rel_path)
        dirs: list[str] = []
        while True:
            dirs.append(cur)
            if not cur:
                break
            cur = posixpath.dirname(cur)
        return dirs

    def _load_pkg(self, dir_path: str) -> dict | None:
        pkg_path = posixpath.join(dir_path, 'package.json') if dir_path else 'package.json'
        if pkg_path not in self._pkg_cache:
            raw = self.backend.read_config(pkg_path)
            self._pkg_cache[pkg_path] = parse_jsonc(raw) if raw else None
        return self._pkg_cache[pkg_path]

    def _ensure_packages_for(self, source_rel: str) -> None:
        for d in self._ancestor_dirs(source_rel):
            data = self._load_pkg(d)
            if data and isinstance(data.get('name'), str) and data['name']:
                self._packages.setdefault(data['name'], (d, data))
        if not self._packages_loaded:
            self._packages_loaded = True
            root_pkg = self._load_pkg('')
            if root_pkg and isinstance(root_pkg.get('name'), str) and root_pkg['name']:
                self._packages.setdefault(root_pkg['name'], ('', root_pkg))
            ws_raw = root_pkg.get('workspaces') if root_pkg else None
            ws_patterns: list[str] = []
            if isinstance(ws_raw, list):
                ws_patterns = [str(w) for w in ws_raw if isinstance(w, str)]
            elif isinstance(ws_raw, dict) and isinstance(ws_raw.get('packages'), list):
                ws_patterns = [str(w) for w in ws_raw['packages'] if isinstance(w, str)]
            for pat in ws_patterns[:16]:
                clean = pat.strip().rstrip('/').replace('\\', '/')
                if not clean or clean.startswith('!'):
                    continue
                if clean.endswith('/*'):
                    parent_dir = clean[:-2]
                    if parent_dir == '.' or safe_rel_path(parent_dir) is not None:
                        for sub in self.backend.list_subdirs('' if parent_dir == '.' else parent_dir):
                            pkg = self._load_pkg(sub)
                            if pkg and isinstance(pkg.get('name'), str) and pkg['name']:
                                self._packages.setdefault(pkg['name'], (sub, pkg))
                else:
                    safe_ws = safe_rel_path(clean)
                    if safe_ws:
                        pkg = self._load_pkg(safe_ws)
                        if pkg and isinstance(pkg.get('name'), str) and pkg['name']:
                            self._packages.setdefault(pkg['name'], (safe_ws, pkg))

    def _load_tsconfig(
        self,
        config_rel: str,
        depth: int = 0,
        seen: set[str] | None = None,
    ) -> tuple[str | None, dict[str, list[str]]]:
        if config_rel in self._tsconfig_cache:
            return self._tsconfig_cache[config_rel]
        seen_set = set() if seen is None else seen
        if depth >= MAX_TSCONFIG_EXTENDS_DEPTH or config_rel in seen_set:
            return None, {}
        raw = self.backend.read_config(config_rel)
        data = parse_jsonc(raw) if raw else None
        if not data:
            return None, {}

        cfg_dir = posixpath.dirname(config_rel)
        inherited_base: str | None = None
        merged_paths: dict[str, list[str]] = {}

        parent_spec = data.get('extends')
        if isinstance(parent_spec, str) and parent_spec.strip():
            parent_rel = self._resolve_tsconfig_extends(cfg_dir, parent_spec.strip())
            if parent_rel:
                inherited_base, parent_paths = self._load_tsconfig(
                    parent_rel,
                    depth + 1,
                    seen_set | {config_rel},
                )
                merged_paths.update(parent_paths)

        compiler = data.get('compilerOptions')
        if isinstance(compiler, dict):
            raw_base = compiler.get('baseUrl')
            if isinstance(raw_base, str) and raw_base.strip():
                resolved_base = _norm_dir_join(cfg_dir, raw_base.strip())
                if resolved_base is not None:
                    inherited_base = resolved_base
            raw_paths = compiler.get('paths')
            if isinstance(raw_paths, dict):
                path_base = inherited_base if inherited_base is not None else cfg_dir
                for alias_key, targets in raw_paths.items():
                    if not isinstance(alias_key, str) or not isinstance(targets, list):
                        continue
                    resolved_targets: list[str] = []
                    for tgt in targets:
                        if not isinstance(tgt, str) or not tgt.strip():
                            continue
                        norm_tgt = self._join_path_pattern(path_base, tgt.strip())
                        if norm_tgt:
                            resolved_targets.append(norm_tgt)
                    if resolved_targets:
                        merged_paths[alias_key] = resolved_targets

        result = (inherited_base, merged_paths)
        self._tsconfig_cache[config_rel] = result
        return result

    def _resolve_tsconfig_extends(self, cfg_dir: str, parent_spec: str) -> str | None:
        if parent_spec.startswith('.'):
            joined = _norm_join(cfg_dir, parent_spec)
            if not joined:
                return None
            if not joined.endswith('.json') and not self.backend.exists_file(joined):
                joined = f'{joined}.json'
            return joined if self.backend.exists_file(joined) else None
        self._ensure_packages_for(cfg_dir + '/tsconfig.json' if cfg_dir else 'tsconfig.json')
        for pkg_name, (pkg_dir, _) in self._packages.items():
            if parent_spec.startswith(pkg_name + '/'):
                sub = parent_spec[len(pkg_name) + 1:]
                cand = _norm_join(pkg_dir, sub)
                if not cand:
                    return None
                if not cand.endswith('.json') and not self.backend.exists_file(cand):
                    cand = f'{cand}.json'
                return cand if self.backend.exists_file(cand) else None
        return None

    @staticmethod
    def _join_path_pattern(base_dir: str, pattern: str) -> str | None:
        clean = pattern.replace('\\', '/')
        if clean.startswith('./'):
            clean = clean[2:]
        if clean.startswith('/'):
            return None
        joined = posixpath.join(base_dir, clean) if base_dir else clean
        norm = posixpath.normpath(joined)
        if norm in ('', '..') or norm.startswith('../') or norm.startswith('/'):
            return None
        return norm

    def _nearest_tsconfig(self, source_rel: str) -> tuple[str | None, dict[str, list[str]]]:
        for d in self._ancestor_dirs(source_rel):
            for fname in ('tsconfig.json', 'jsconfig.json'):
                cfg = posixpath.join(d, fname) if d else fname
                if self.backend.exists_file(cfg):
                    return self._load_tsconfig(cfg)
        return None, {}

    def _js_candidates_for_stem(self, norm_stem: str) -> list[str]:
        safe_stem = safe_rel_path(norm_stem)
        if not safe_stem:
            return []
        ext = posixpath.splitext(safe_stem)[1].lower()
        cands: list[str] = []
        if ext in JS_EXTS:
            cands.append(safe_stem)
            if ext in JS_TS_MAP:
                root_stem = safe_stem[:-len(ext)]
                for alt in JS_TS_MAP[ext]:
                    cands.append(root_stem + alt)
        else:
            for suffix in JS_EXTS:
                cands.append(safe_stem + suffix)
            for suffix in JS_EXTS:
                cands.append(f'{safe_stem}/index{suffix}')
        return list(dict.fromkeys(cands))

    def _resolve_existing_js(self, norm_stem: str) -> str | None:
        for cand in self._js_candidates_for_stem(norm_stem):
            if self.backend.exists_file(cand):
                return cand
        return None

    def _resolve_package_entry(self, pkg_dir: str, pkg_data: dict, subpath: str | None) -> str | None:
        exports = pkg_data.get('exports')
        if isinstance(exports, str) and subpath is None:
            target = _norm_join(pkg_dir, exports)
            if target:
                found = self._resolve_existing_js(target)
                if found:
                    return found
        elif isinstance(exports, dict):
            key = '.' if subpath is None else f'./{subpath}'
            entry = exports.get(key)
            target_str = self._pick_export_target(entry)
            if target_str:
                target = _norm_join(pkg_dir, target_str)
                if target:
                    found = self._resolve_existing_js(target)
                    if found:
                        return found
        if subpath is None:
            for field_name in ('main', 'module'):
                val = pkg_data.get(field_name)
                if isinstance(val, str) and val.strip():
                    target = _norm_join(pkg_dir, val.strip())
                    if target:
                        found = self._resolve_existing_js(target)
                        if found:
                            return found
            return self._resolve_existing_js(posixpath.join(pkg_dir, 'index') if pkg_dir else 'index')
        target = _norm_join(pkg_dir, subpath)
        return self._resolve_existing_js(target) if target else None

    @staticmethod
    def _pick_export_target(entry: object) -> str | None:
        if isinstance(entry, str):
            return entry
        if isinstance(entry, dict):
            for cond in ('import', 'default', 'types', 'require', 'node'):
                val = entry.get(cond)
                if isinstance(val, str):
                    return val
                if isinstance(val, dict):
                    nested = AliasResolver._pick_export_target(val)
                    if nested:
                        return nested
        return None

    def _get_python_roots(self) -> list[str]:
        if self._py_roots is not None:
            return self._py_roots
        roots = ['', 'src']
        raw_pyproject = self.backend.read_config('pyproject.toml')
        if raw_pyproject:
            extracted: list[str] = []
            if tomllib is not None:
                try:
                    data = tomllib.loads(raw_pyproject)
                    tool = data.get('tool', {}) if isinstance(data, dict) else {}
                    setuptools = tool.get('setuptools', {}) if isinstance(tool, dict) else {}
                    pkg_dir = setuptools.get('package-dir', {})
                    if isinstance(pkg_dir, dict):
                        for val in pkg_dir.values():
                            if isinstance(val, str):
                                extracted.append(val)
                    find_cfg = setuptools.get('packages', {}).get('find', {})
                    if isinstance(find_cfg, dict) and isinstance(find_cfg.get('where'), list):
                        extracted.extend(str(w) for w in find_cfg['where'])
                except Exception:
                    pass
            for entry in extracted:
                norm = _norm_dir_join('', entry)
                if norm is not None and norm not in roots:
                    roots.append(norm)
        self._py_roots = roots
        return roots

    def resolve_edge(self, source_rel: str, edge: ImportEdge) -> str | None:
        """Resolve an ImportEdge from source_rel to a single repository-safe file path."""
        ext = Path(source_rel).suffix.lower()
        if ext == '.py':
            return self._resolve_python_edge(source_rel, edge)
        return self._resolve_js_edge(source_rel, edge)

    def _resolve_python_edge(self, source_rel: str, edge: ImportEdge) -> str | None:
        if edge.is_relative:
            cur_dir = posixpath.dirname(source_rel)
            for _ in range(edge.level - 1):
                if not cur_dir:
                    return None
                cur_dir = posixpath.dirname(cur_dir)
            roots = [cur_dir]
        else:
            roots = self._get_python_roots()

        cands: list[str] = []
        if edge.specifier:
            mod_rel = '/'.join(edge.specifier.split('.'))
            for root_dir in roots:
                base = posixpath.join(root_dir, mod_rel) if root_dir else mod_rel
                cands.extend((f'{base}.py', f'{base}/__init__.py'))
                for sym in edge.symbols:
                    if sym and sym != '*':
                        sub = f'{base}/{sym}'
                        cands.extend((f'{sub}.py', f'{sub}/__init__.py'))
        else:
            for root_dir in roots:
                for sym in edge.symbols:
                    if sym and sym != '*':
                        sub = posixpath.join(root_dir, sym) if root_dir else sym
                        cands.extend((f'{sub}.py', f'{sub}/__init__.py'))

        for cand in dict.fromkeys(cands):
            safe = safe_rel_path(cand)
            if safe and self.backend.exists_file(safe):
                return safe
        return None

    def _resolve_js_edge(self, source_rel: str, edge: ImportEdge) -> str | None:
        spec = edge.specifier.split('?', 1)[0].split('#', 1)[0].strip()
        if not spec:
            return None
        base_dir = posixpath.dirname(source_rel)
        if spec.startswith('.'):
            joined = _norm_join(base_dir, spec)
            return self._resolve_existing_js(joined) if joined else None

        base_url, paths = self._nearest_tsconfig(source_rel)
        for alias_key, targets in paths.items():
            if '*' in alias_key:
                before, _, after = alias_key.partition('*')
                if spec.startswith(before) and (not after or spec.endswith(after)):
                    end_idx = len(spec) - len(after) if after else len(spec)
                    middle = spec[len(before):end_idx]
                    for tgt in targets:
                        expanded = tgt.replace('*', middle)
                        if '..' in expanded.split('/'):
                            continue
                        found = self._resolve_existing_js(expanded)
                        if found:
                            return found
            elif spec == alias_key:
                for tgt in targets:
                    found = self._resolve_existing_js(tgt)
                    if found:
                        return found

        if base_url is not None and not spec.startswith('/'):
            joined = _norm_join(base_url, spec)
            if joined:
                found = self._resolve_existing_js(joined)
                if found:
                    return found

        self._ensure_packages_for(source_rel)
        for pkg_name, (pkg_dir, pkg_data) in self._packages.items():
            if spec == pkg_name:
                found = self._resolve_package_entry(pkg_dir, pkg_data, None)
                if found:
                    return found
            elif spec.startswith(pkg_name + '/'):
                sub = spec[len(pkg_name) + 1:]
                found = self._resolve_package_entry(pkg_dir, pkg_data, sub)
                if found:
                    return found
        return None


def _resolve_ast_grep_command() -> list[str] | None:
    global _AST_GREP_CMD_CACHE
    if _AST_GREP_CMD_CACHE is not ...:
        return _AST_GREP_CMD_CACHE  # type: ignore[return-value]
    try:
        from .scanner import ZeroNitScanner
        _AST_GREP_CMD_CACHE = ZeroNitScanner._resolve_ast_grep_command()
    except Exception:
        _AST_GREP_CMD_CACHE = None
    return _AST_GREP_CMD_CACHE  # type: ignore[return-value]


def _extract_python_edges(text: str) -> list[ImportEdge]:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []
    edges: list[ImportEdge] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name:
                    edges.append(ImportEdge(
                        specifier=alias.name,
                        symbols=(),
                        is_reexport=False,
                        is_relative=False,
                        level=0,
                        line=getattr(node, 'lineno', 1),
                        alias_map={(alias.asname or alias.name): alias.name},
                    ))
        elif isinstance(node, ast.ImportFrom):
            level = node.level or 0
            symbols = tuple(a.name for a in node.names if a.name)
            alias_map = {(a.asname or a.name): a.name for a in node.names if a.name}
            is_top_level = getattr(node, 'col_offset', 1) == 0
            edges.append(ImportEdge(
                specifier=node.module or '',
                symbols=symbols,
                is_reexport=is_top_level,
                is_relative=level >= 1,
                level=level,
                line=getattr(node, 'lineno', 1),
                alias_map=alias_map,
            ))
    edges.sort(key=lambda e: (e.line, e.specifier))
    return edges


def _parse_js_named_list(clause: str) -> tuple[tuple[str, ...], dict[str, str]]:
    symbols: list[str] = []
    alias_map: dict[str, str] = {}
    for item in clause.split(','):
        part = item.strip()
        if not part:
            continue
        part = re.sub(r'^type\s+', '', part)
        m = re.match(r'^([A-Za-z_$][\w$]*)\s+as\s+([A-Za-z_$][\w$]*)$', part)
        if m:
            orig, local = m.group(1), m.group(2)
            symbols.append(orig)
            alias_map[local] = orig
        else:
            ident = re.match(r'^([A-Za-z_$][\w$]*)$', part)
            if ident:
                name = ident.group(1)
                symbols.append(name)
                alias_map[name] = name
    return tuple(symbols), alias_map


def _parse_js_statement_to_edge(stmt: str, line: int) -> ImportEdge | None:
    clean = re.sub(r'\s+', ' ', stmt).strip()
    m_call = re.match(r'''^(?:import|require)\s*\(\s*(['"])([^'"\r\n]+)\1\s*\)$''', clean)
    if m_call:
        spec = m_call.group(2)
        return ImportEdge(specifier=spec, symbols=(), is_reexport=False, is_relative=spec.startswith('.'), level=0, line=line)

    m_side = re.match(r'''^import\s+(['"])([^'"\r\n]+)\1\s*;?$''', clean)
    if m_side:
        spec = m_side.group(2)
        return ImportEdge(specifier=spec, symbols=(), is_reexport=False, is_relative=spec.startswith('.'), level=0, line=line)

    m_imp = re.match(r'''^import\s+(?:type\s+)?(.+?)\s+from\s+(['"])([^'"\r\n]+)\2\s*;?$''', clean)
    if m_imp:
        clause, spec = m_imp.group(1).strip(), m_imp.group(3)
        symbols: list[str] = []
        alias_map: dict[str, str] = {}
        brace = re.search(r'\{([^}]*)\}', clause)
        if brace:
            b_syms, b_map = _parse_js_named_list(brace.group(1))
            symbols.extend(b_syms)
            alias_map.update(b_map)
        star_m = re.search(r'\*\s+as\s+([A-Za-z_$][\w$]*)', clause)
        if star_m:
            symbols.append('*')
            alias_map[star_m.group(1)] = '*'
        head = re.sub(r'\{[^}]*\}', '', clause)
        head = re.sub(r'\*\s+as\s+[A-Za-z_$][\w$]*', '', head).replace(',', ' ').strip()
        if head and re.match(r'^[A-Za-z_$][\w$]*$', head):
            symbols.append('default')
            alias_map[head] = 'default'
        return ImportEdge(
            specifier=spec,
            symbols=tuple(dict.fromkeys(symbols)),
            is_reexport=False,
            is_relative=spec.startswith('.'),
            level=0,
            line=line,
            alias_map=alias_map,
        )

    m_exp = re.match(r'''^export\s+(?:type\s+)?(.+?)\s+from\s+(['"])([^'"\r\n]+)\2\s*;?$''', clean)
    if m_exp:
        clause, spec = m_exp.group(1).strip(), m_exp.group(3)
        if clause.startswith('*'):
            star_as = re.match(r'^\*\s+as\s+([A-Za-z_$][\w$]*)$', clause)
            alias_map = {star_as.group(1): '*'} if star_as else {}
            return ImportEdge(
                specifier=spec,
                symbols=('*',),
                is_reexport=True,
                is_relative=spec.startswith('.'),
                level=0,
                line=line,
                alias_map=alias_map,
            )
        brace = re.search(r'\{([^}]*)\}', clause)
        if brace:
            b_syms, b_map = _parse_js_named_list(brace.group(1))
            return ImportEdge(
                specifier=spec,
                symbols=b_syms,
                is_reexport=True,
                is_relative=spec.startswith('.'),
                level=0,
                line=line,
                alias_map=b_map,
            )
    return None


def _strip_js_comments_keep_lines(text: str) -> str:
    """Replace JS/TS comments while preserving string literals and line numbers."""
    def _comment_repl(match: re.Match[str]) -> str:
        tok = match.group(0)
        if tok.startswith(('"', "'", '`')):
            return tok
        return re.sub(r'[^\r\n]', ' ', tok)

    return re.sub(
        r'''`(?:\\[\s\S]|[^`\\])*`|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|//[^\r\n]*|/\*[\s\S]*?\*/''',
        _comment_repl,
        text,
    )


def _extract_js_edges_fallback(text: str) -> list[ImportEdge]:
    """Extract JS/TS imports/exports with comments and non-module string literals excluded."""
    scrubbed = _strip_js_comments_keep_lines(text)

    def _mask_non_module_str(m: re.Match[str]) -> str:
        prefix = scrubbed[max(0, m.start() - 24):m.start()]
        if re.search(r'(?:\bfrom\s+|\bimport\s+|\b(?:import|require)\s*\(\s*)$', prefix):
            return m.group(0)
        return re.sub(r'[^\r\n]', ' ', m.group(0))

    masked = re.sub(
        r"""`(?:\\[\s\S]|[^`\\])*`|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'""",
        _mask_non_module_str,
        scrubbed,
    )
    stmt_patterns = (
        re.compile(r'''(?:^|[;\n])\s*(import\s+(?:type\s+)?(?:[^;'"]*?\s+from\s+)?['"][^'"\r\n]+['"]\s*;?)''', re.DOTALL),
        re.compile(r'''(?:^|[;\n])\s*(export\s+(?:type\s+)?(?:\*(?:\s+as\s+[A-Za-z_$][\w$]*)?|\{[^}]*\})\s+from\s+['"][^'"\r\n]+['"]\s*;?)''', re.DOTALL),
        re.compile(r'''\b((?:import|require)\s*\(\s*['"][^'"\r\n]+['"]\s*\))'''),
    )
    edges: list[ImportEdge] = []
    seen_spans: set[tuple[int, str]] = set()
    for pat in stmt_patterns:
        for m in pat.finditer(masked):
            stmt = m.group(1)
            line = masked[:m.start(1)].count('\n') + 1
            edge = _parse_js_statement_to_edge(stmt, line)
            if edge and (edge.line, edge.specifier) not in seen_spans:
                seen_spans.add((edge.line, edge.specifier))
                edges.append(edge)
    edges.sort(key=lambda e: (e.line, e.specifier))
    return edges


def _sg_temp_suffix(rel_path: str) -> str:
    ext = Path(rel_path).suffix.lower()
    if ext in ('.tsx', '.jsx'):
        return '.tsx'
    if ext in ('.js', '.mjs', '.cjs'):
        return '.js'
    return '.ts'


def _extract_js_edges_batch(
    files: dict[str, str],
    use_ast_grep: bool = True,
) -> dict[str, list[ImportEdge]]:
    """Extract JS/TS ImportEdge lists for a batch of files using ast-grep with fallback."""
    if not files:
        return {}
    cmd = _resolve_ast_grep_command() if use_ast_grep else None
    if cmd is None:
        return {rel: _extract_js_edges_fallback(txt) for rel, txt in files.items()}

    queries = [
        {'id': 'sg-imp', 'language': lang, 'rule': {'any': [
            {'kind': 'import_statement'},
            {'all': [{'kind': 'export_statement'}, {'has': {'field': 'source', 'kind': 'string'}}]},
            {'all': [{'kind': 'call_expression'}, {'has': {'field': 'function', 'regex': r'^(?:import|require)$'}}]},
        ]}}
        for lang in ('typescript', 'tsx', 'javascript')
    ]
    results: dict[str, list[ImportEdge]] = {rel: [] for rel in files}
    temp_map: dict[str, str] = {}
    try:
        with native_directory(prefix='zeronit-symgraph-') as directory:
            root_dir = Path(directory)
            rule_file = root_dir / '_rule.yml'
            rule_file.write_text(yaml.safe_dump_all(queries), encoding='utf-8')
            src_dir = root_dir / 'src'
            src_dir.mkdir(parents=True, exist_ok=True)
            rel_inputs: list[str] = []
            for idx, (rel_path, content) in enumerate(files.items()):
                alias = f'f_{idx}{_sg_temp_suffix(rel_path)}'
                temp_map[alias] = rel_path
                (src_dir / alias).write_text(content, encoding='utf-8')
                rel_inputs.append(alias)
            proc = run_native(
                [
                    *cmd, 'scan', '--rule', str(rule_file), '--json=stream', '--threads', '1',
                    '--no-ignore', 'hidden', '--no-ignore', 'dot', '--no-ignore', 'exclude',
                    '--no-ignore', 'global', '--no-ignore', 'parent', '--no-ignore', 'vcs',
                    *rel_inputs,
                ],
                cwd=src_dir,
                capture_output=True,
                timeout=SUBPROCESS_TIMEOUT,
            )
            if proc.returncode not in (0, 1):
                return {rel: _extract_js_edges_fallback(txt) for rel, txt in files.items()}
            seen_keys: set[tuple[str, int, str]] = set()
            for raw_line in proc.stdout.decode('utf-8', 'replace').splitlines():
                if not raw_line.strip():
                    continue
                row = json.loads(raw_line)
                rel = temp_map.get(row.get('file', ''))
                if not rel:
                    continue
                line_no = int(row.get('range', {}).get('start', {}).get('line', 0)) + 1
                edge = _parse_js_statement_to_edge(row.get('text', ''), line_no)
                if edge and (rel, edge.line, edge.specifier) not in seen_keys:
                    seen_keys.add((rel, edge.line, edge.specifier))
                    results[rel].append(edge)
            for rel in results:
                results[rel].sort(key=lambda e: (e.line, e.specifier))
            return results
    except Exception:
        return {rel: _extract_js_edges_fallback(txt) for rel, txt in files.items()}


def _is_barrel_file(rel_path: str, text: str, edges: list[ImportEdge]) -> bool:
    """Return True if rel_path is a JS/TS index or Python __init__ pure/mostly re-export barrel."""
    p = Path(rel_path)
    stem = p.stem.lower()
    if p.suffix.lower() == '.py':
        if p.name != '__init__.py':
            return False
        try:
            tree = ast.parse(text)
        except SyntaxError:
            return False
        has_defs = any(
            isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
            for n in tree.body
        )
        return not has_defs and any(e.is_reexport for e in edges)

    if stem != 'index':
        return False
    reexports = [e for e in edges if e.is_reexport]
    if not reexports:
        return False
    scrubbed = _strip_js_comments_keep_lines(text)
    has_impl_decl = bool(re.search(
        r'\b(?:export\s+)?(?:async\s+)?function\s*\*?\s+[A-Za-z_$]|'
        r'\b(?:export\s+)?class\s+[A-Za-z_${]|'
        r'\b(?:export\s+)?(?:interface|enum)\s+[A-Za-z_$]|'
        r'\bexport\s+type\s+[A-Za-z_$]|'
        r'\bexport\s+(?:const|let|var)\b|'
        r'\bexport\s+default\b',
        scrubbed,
    ))
    return not has_impl_decl


def _parse_diff_added_lines(unified_diff: str) -> dict[str, set[int]]:
    """Map HEAD file paths to sets of added/modified 1-based line numbers."""
    changed: dict[str, set[int]] = {}
    if not unified_diff:
        return changed
    current_file: str | None = None
    cur_line = 0
    for line in unified_diff.splitlines():
        if line.startswith('+++ '):
            target = line[4:].strip()
            if target.startswith('b/'):
                target = target[2:]
            current_file = None if target == '/dev/null' else safe_rel_path(target)
        elif line.startswith('@@') and current_file:
            m = re.search(r'\+(\d+)(?:,(\d+))?', line)
            if m:
                cur_line = int(m.group(1))
        elif current_file and cur_line > 0:
            if line.startswith('+') and not line.startswith('+++'):
                changed.setdefault(current_file, set()).add(cur_line)
                cur_line += 1
            elif line.startswith(' '):
                cur_line += 1
    return changed


def _extract_symbol_spans(rel_path: str, text: str) -> list[SymbolSpan]:
    """Extract top-level / exported symbol definitions and their 1-based line ranges."""
    ext = Path(rel_path).suffix.lower()
    if ext == '.py':
        try:
            tree = ast.parse(text)
        except SyntaxError:
            return []
        spans: list[SymbolSpan] = []
        for node in tree.body:
            if isinstance(node, ast.ClassDef):
                for member in node.body:
                    if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)) and not member.name.startswith('_'):
                        spans.append(SymbolSpan(
                            name=member.name,
                            start_line=member.lineno,
                            end_line=getattr(member, 'end_lineno', member.lineno) or member.lineno,
                            exported=True,
                        ))
                spans.append(SymbolSpan(
                    name=node.name,
                    start_line=node.lineno,
                    end_line=getattr(node, 'end_lineno', node.lineno) or node.lineno,
                    exported=not node.name.startswith('_'),
                ))
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                spans.append(SymbolSpan(
                    name=node.name,
                    start_line=node.lineno,
                    end_line=getattr(node, 'end_lineno', node.lineno) or node.lineno,
                    exported=not node.name.startswith('_'),
                ))
            elif isinstance(node, ast.Assign):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        spans.append(SymbolSpan(
                            name=tgt.id,
                            start_line=node.lineno,
                            end_line=getattr(node, 'end_lineno', node.lineno) or node.lineno,
                            exported=not tgt.id.startswith('_'),
                        ))
        return spans

    scrubbed = _strip_js_comments_keep_lines(text)
    masked = re.sub(
        r"""`(?:\\[\s\S]|[^`\\])*`|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'""",
        lambda m: re.sub(r'[^\r\n]', ' ', m.group(0)),
        scrubbed,
    )
    lines = masked.splitlines()
    spans = []
    decl_re = re.compile(
        r'^\s*(export\s+(?:default\s+)?)?(?:(?:abstract|declare)\s+)?(?:async\s+)?'
        r'(?:function\s*\*?\s+([A-Za-z_$][\w$]*)|class\s+([A-Za-z_$][\w$]*)|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=)'
    )
    method_re = re.compile(
        r'^\s*(?:(?:public|protected|static|async|override|readonly|abstract)\s+)*'
        r'([A-Za-z$][\w$]*)\s*(?:\([^;\n]*\)|<[^>\n]*>\s*\([^;\n]*|=\s*(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>)'
    )
    skip_method_names = frozenset({
        'constructor', 'if', 'for', 'while', 'switch', 'catch', 'else',
        'return', 'throw', 'super', 'function', 'class',
    })
    idx = 1
    while idx <= len(lines):
        raw_line = lines[idx - 1]
        m = decl_re.match(raw_line)
        if not m:
            idx += 1
            continue
        name = m.group(2) or m.group(3) or m.group(4)
        if not name:
            idx += 1
            continue
        exported = bool(m.group(1))
        end_line = _estimate_js_block_end(lines, idx - 1)
        if m.group(3):
            spans.extend(_extract_js_class_methods(lines, idx - 1, end_line, exported, method_re, skip_method_names))
        spans.append(SymbolSpan(name=name, start_line=idx, end_line=end_line, exported=exported))
        idx += 1
    return spans


def _extract_js_class_methods(
    lines: list[str],
    class_start_idx: int,
    class_end_line: int,
    class_exported: bool,
    method_re: re.Pattern[str],
    skip_names: frozenset[str],
) -> list[SymbolSpan]:
    """Extract public JS/TS class method spans ahead of the enclosing class span."""
    methods: list[SymbolSpan] = []
    depth = 0
    saw_brace = False
    for line_idx in range(class_start_idx, min(len(lines), class_end_line)):
        line = lines[line_idx]
        if saw_brace and depth == 1:
            mm = method_re.match(line)
            if mm:
                mname = mm.group(1)
                if mname not in skip_names and not mname.startswith('_'):
                    end_line = min(class_end_line, _estimate_js_block_end(lines, line_idx))
                    methods.append(SymbolSpan(
                        name=mname,
                        start_line=line_idx + 1,
                        end_line=end_line,
                        exported=class_exported,
                    ))
        depth += line.count('{') - line.count('}')
        if '{' in line:
            saw_brace = True
        if saw_brace and depth <= 0:
            break
    return methods


def _estimate_js_block_end(lines: list[str], start_idx: int) -> int:
    depth = 0
    saw_brace = False
    for idx in range(start_idx, min(len(lines), start_idx + 250)):
        line = lines[idx]
        depth += line.count('{') - line.count('}')
        if '{' in line:
            saw_brace = True
        if saw_brace and depth <= 0:
            return idx + 1
        if not saw_brace and line.rstrip().endswith(';'):
            return idx + 1
    return min(len(lines), start_idx + 1)


def _extract_changed_symbols(
    seed_entries: list[dict],
    changed_lines_map: dict[str, set[int]],
) -> list[tuple[str, str]]:
    """Return bounded list of (seed_rel_path, symbol_name) for reverse-caller lookup."""
    selected: list[tuple[str, str]] = []
    seen_syms: set[str] = set()
    for seed in seed_entries:
        rel = seed.get('file', '')
        text = seed.get('text', '')
        if not rel or not text or Path(rel).suffix.lower() not in SOURCE_EXTS:
            continue
        spans = _extract_symbol_spans(rel, text)
        changed_lines = changed_lines_map.get(rel)
        for sp in spans:
            if len(sp.name) < 3 or sp.name.lower() in GENERIC_SYMBOL_NAMES:
                continue
            if changed_lines is not None:
                if not any(sp.start_line <= ln <= sp.end_line for ln in changed_lines):
                    continue
            elif not sp.exported:
                continue
            if sp.name not in seen_syms:
                seen_syms.add(sp.name)
                selected.append((rel, sp.name))
                if len(selected) >= DEFAULT_MAX_CHANGED_SYMBOLS:
                    return selected
    return selected


def _verify_caller_uses_symbol(rel_path: str, text: str, symbol: str) -> bool:
    """Confirm candidate file actually calls or imports symbol in executable syntax."""
    ext = Path(rel_path).suffix.lower()
    if ext == '.py':
        try:
            tree = ast.parse(text)
        except SyntaxError:
            return False
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                fn = node.func
                if isinstance(fn, ast.Name) and fn.id == symbol:
                    return True
                if isinstance(fn, ast.Attribute) and fn.attr == symbol:
                    return True
            elif isinstance(node, ast.ImportFrom):
                if any(a.name == symbol for a in node.names):
                    return True
        return False

    scrubbed = _strip_js_comments_keep_lines(text)
    scrubbed = re.sub(
        r"""`(?:\\[\s\S]|[^`\\])*`|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'""",
        ' ',
        scrubbed,
    )
    if re.search(rf'\b{re.escape(symbol)}(?:\s*<[^;\n>]*>)?\s*\(', scrubbed):
        return True
    if re.search(rf'\b(?:import|export)\s*\{{[^}}]*\b{re.escape(symbol)}\b', scrubbed):
        return True
    if re.search(rf'(?:^|[;\n])\s*import\s+{re.escape(symbol)}(?:\s*,|\s+from\b)', scrubbed):
        non_import = re.sub(r'(?m)^\s*import\b[^\n]*$', '', scrubbed)
        if re.search(rf'\b{re.escape(symbol)}\b', non_import):
            return True
    return False


def _render_selected_lines(lines: list[str], selected: set[int]) -> str:
    """Format sorted 1-based line numbers with omitted-range markers across gaps."""
    if not selected:
        return ''
    ordered = sorted(selected)
    chunks: list[str] = []
    prev_ln: int | None = None
    for ln in ordered:
        if prev_ln is not None and ln > prev_ln + 1:
            chunks.append(f'# ... lines {prev_ln + 1}-{ln - 1} omitted ...')
        chunks.append(f'{ln}: {lines[ln - 1]}')
        prev_ln = ln
    return '\n'.join(chunks)


def slice_symbol_windows(
    rel_path: str,
    text: str,
    symbols: set[str],
    *,
    radius: int = DEFAULT_WINDOW_RADIUS,
    max_bytes: int | None = None,
) -> tuple[str, bool]:
    """Return compact numbered symbol windows (+/- radius lines) + top imports when slicing."""
    lines = text.splitlines()
    if not lines:
        return text, False
    hits: set[int] = set()
    named = [s for s in sorted(symbols) if s and s != '*']
    if named:
        sym_pat = re.compile(r'\b(?:' + '|'.join(re.escape(s) for s in named) + r')\b')
        for idx, ln in enumerate(lines, start=1):
            if sym_pat.search(ln):
                hits.add(idx)
    if not hits:
        selected: set[int] = set()
        for i in range(1, min(len(lines), radius * 2) + 1):
            cand = _render_selected_lines(lines, selected | {i})
            if max_bytes and len(cand.encode('utf-8')) > max_bytes:
                break
            selected.add(i)
        if not selected:
            first = f'1: {lines[0]}'
            if max_bytes and len(first.encode('utf-8')) > max_bytes:
                first = first.encode('utf-8')[:max_bytes].decode('utf-8', 'ignore')
            return first, True
        return _render_selected_lines(lines, selected), True

    header_end = min(len(lines), 15)
    full_selected: set[int] = set(range(1, header_end + 1))
    for ln in hits:
        full_selected.update(range(max(1, ln - radius), min(len(lines), ln + radius) + 1))
    full_rendered = _render_selected_lines(lines, full_selected)
    if not max_bytes or len(full_rendered.encode('utf-8')) <= max_bytes:
        return full_rendered, True

    # Under a tight byte budget, prioritize hit lines and surrounding context before header lines.
    selected = set()
    sorted_hits = sorted(hits)
    for ln in sorted_hits:
        cand = _render_selected_lines(lines, selected | {ln})
        if len(cand.encode('utf-8')) <= max_bytes:
            selected.add(ln)
    if not selected:
        first_hit = sorted_hits[0]
        single = f'{first_hit}: {lines[first_hit - 1]}'
        return single.encode('utf-8')[:max_bytes].decode('utf-8', 'ignore'), True

    for delta in range(1, radius + 1):
        grew = False
        for ln in sorted_hits:
            for neighbor in (ln - delta, ln + delta):
                if 1 <= neighbor <= len(lines) and neighbor not in selected:
                    cand = _render_selected_lines(lines, selected | {neighbor})
                    if len(cand.encode('utf-8')) <= max_bytes:
                        selected.add(neighbor)
                        grew = True
        if not grew and len(_render_selected_lines(lines, selected).encode('utf-8')) >= max_bytes:
            break

    for ln in range(1, header_end + 1):
        if ln not in selected:
            cand = _render_selected_lines(lines, selected | {ln})
            if len(cand.encode('utf-8')) <= max_bytes:
                selected.add(ln)

    return _render_selected_lines(lines, selected), True


def _extract_edges_for_files(
    files: dict[str, str],
    use_ast_grep: bool,
) -> dict[str, list[ImportEdge]]:
    py_files = {k: v for k, v in files.items() if Path(k).suffix.lower() == '.py'}
    js_files = {k: v for k, v in files.items() if Path(k).suffix.lower() != '.py'}
    out: dict[str, list[ImportEdge]] = {}
    for rel, txt in py_files.items():
        out[rel] = _extract_python_edges(txt)
    if js_files:
        out.update(_extract_js_edges_batch(js_files, use_ast_grep=use_ast_grep))
    return out


def _expand_with_backend(
    context: dict,
    backend: DiskBackend | GitBackend,
    seed_entries: list[dict],
    *,
    state_value: str | None = None,
    seen_casefold: set[str] | None = None,
    max_files: int = DEFAULT_MAX_FILES,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    deep_limit: int = DEFAULT_DEEP_LIMIT,
    max_hops: int = DEFAULT_MAX_HOPS,
    max_callers: int = DEFAULT_MAX_CALLERS,
    use_ast_grep: bool = True,
) -> None:
    effective_hops = max(1, min(max_hops, MAX_HOPS_HARD_CAP))
    resolver = AliasResolver(backend)
    seed_map: dict[str, str] = {}
    existing_casefold = set(seen_casefold) if seen_casefold is not None else set()
    for entry in context.get('files', []):
        f = entry.get('file')
        if isinstance(f, str):
            existing_casefold.add(f.casefold())
    for s in seed_entries:
        rel = safe_rel_path(s.get('file', ''))
        txt = s.get('text', '')
        if rel and isinstance(txt, str):
            seed_map[rel] = txt
            existing_casefold.add(rel.casefold())

    if not seed_map:
        return

    visited: set[str] = {k.casefold() for k in seed_map}
    barrel_expanded_syms: dict[str, set[str]] = {}
    candidates_by_path: dict[str, GraphCandidate] = {}

    seed_edges_map = _extract_edges_for_files(seed_map, use_ast_grep=use_ast_grep)
    queue: deque[tuple[str, int, str, set[str], str]] = deque()
    for seed_rel, edges in seed_edges_map.items():
        for edge in edges:
            resolved = resolver.resolve_edge(seed_rel, edge)
            if not resolved or resolved.casefold() in visited:
                continue
            target_syms = {s for s in edge.symbols if s}
            edge_type = 'reexport' if edge.is_reexport else 'import'
            queue.append((resolved, 1, seed_rel, target_syms, edge_type))

    while queue and len(candidates_by_path) < max_files * 3:
        batch_items: list[tuple[str, int, str, set[str], str]] = []
        batch_keys: dict[str, int] = {}
        while queue and len(batch_items) < 24:
            item = queue.popleft()
            rel, hop, via, target_syms, edge_type = item
            key = rel.casefold()
            if key in batch_keys:
                batch_items[batch_keys[key]][3].update(target_syms)
                continue
            if key in visited:
                prev_syms = barrel_expanded_syms.get(key)
                if prev_syms is None or (not target_syms) or (target_syms <= prev_syms):
                    continue
            visited.add(key)
            batch_keys[key] = len(batch_items)
            batch_items.append((rel, hop, via, set(target_syms), edge_type))

        if not batch_items:
            break

        batch_texts: dict[str, str] = {}
        for rel, _, _, _, _ in batch_items:
            txt = backend.read_source(rel)
            if txt is not None:
                batch_texts[rel] = txt

        batch_edges = _extract_edges_for_files(batch_texts, use_ast_grep=use_ast_grep)
        for rel, hop, via, target_syms, edge_type in batch_items:
            txt = batch_texts.get(rel)
            if txt is None:
                continue
            edges = batch_edges.get(rel, [])
            is_barrel = _is_barrel_file(rel, txt, edges)

            unwrapped_any = False
            if hop < effective_hops:
                ordered_edges = list(edges)
                if is_barrel:
                    prior_syms = barrel_expanded_syms.setdefault(rel.casefold(), set())
                    new_syms = target_syms - prior_syms
                    prior_syms.update(target_syms or {'*'})
                    if target_syms and '*' not in target_syms:
                        matching = [
                            e for e in ordered_edges
                            if e.is_reexport and (
                                '*' in e.symbols
                                or bool((set(e.alias_map.keys()) | set(e.symbols)) & new_syms)
                            )
                        ]
                        if matching:
                            ordered_edges = matching

                for edge in ordered_edges:
                    nxt = resolver.resolve_edge(rel, edge)
                    if not nxt:
                        continue
                    nxt_syms = {s for s in edge.symbols if s}
                    nxt_key = nxt.casefold()
                    if nxt_key in visited and nxt_key not in barrel_expanded_syms:
                        continue
                    if is_barrel and edge.is_reexport:
                        nxt_edge_type = 'reexport'
                        nxt_via = f'{via} -> {rel}'
                        unwrapped_any = True
                        if target_syms and '*' not in target_syms and '*' not in edge.symbols:
                            forwarded: set[str] = set()
                            for sym in target_syms:
                                if sym in edge.alias_map:
                                    forwarded.add(edge.alias_map[sym])
                                    forwarded.add(sym)
                                elif sym in edge.symbols:
                                    forwarded.add(sym)
                            nxt_target_syms = forwarded or (nxt_syms | set(target_syms))
                        elif '*' in edge.symbols and target_syms:
                            nxt_target_syms = set(target_syms)
                        else:
                            nxt_target_syms = nxt_syms or set(target_syms)
                    else:
                        nxt_edge_type = 'callee' if target_syms else ('reexport' if edge.is_reexport else 'import')
                        nxt_via = f'{via} -> {rel}'
                        nxt_target_syms = nxt_syms or set(target_syms)
                    queue.append((nxt, hop + 1, nxt_via, nxt_target_syms, nxt_edge_type))

            if is_barrel and unwrapped_any:
                continue

            if rel.casefold() in existing_casefold:
                continue
            priority = 1 if (hop == 1 and edge_type != 'reexport') else 2
            sym_label = ','.join(sorted(target_syms))[:80] if target_syms else '*'
            prev = candidates_by_path.get(rel)
            if prev is None or (priority, hop) < (prev.priority, prev.hop):
                candidates_by_path[rel] = GraphCandidate(
                    rel_path=rel,
                    hop=hop,
                    edge_type=edge_type,
                    via=via,
                    symbol=sym_label,
                    priority=priority,
                    target_symbols=set(target_syms),
                )

    diff_text = context.get('unified_diff') or context.get('tracked_git_diff') or ''
    changed_lines_map = _parse_diff_added_lines(diff_text)
    changed_symbols = _extract_changed_symbols(seed_entries, changed_lines_map)
    caller_count = 0
    exclude_for_callers = existing_casefold | {k.casefold() for k in candidates_by_path}
    for seed_rel, sym_name in changed_symbols:
        if caller_count >= max_callers:
            break
        hits = backend.find_caller_candidates(sym_name, exclude_for_callers, max_candidates=max_callers * 3)
        for cand_rel in hits:
            if caller_count >= max_callers:
                break
            if cand_rel.casefold() in exclude_for_callers:
                continue
            txt = backend.read_source(cand_rel)
            if txt is None or not _verify_caller_uses_symbol(cand_rel, txt, sym_name):
                continue
            exclude_for_callers.add(cand_rel.casefold())
            candidates_by_path[cand_rel] = GraphCandidate(
                rel_path=cand_rel,
                hop=1,
                edge_type='caller',
                via=seed_rel,
                symbol=sym_name,
                priority=3,
                target_symbols={sym_name},
            )
            caller_count += 1

    ranked = sorted(candidates_by_path.values(), key=lambda c: (c.priority, c.hop, c.rel_path))
    added = 0
    graph_summary: list[dict] = []
    for cand in ranked:
        if added >= max_files:
            break
        raw_text = backend.read_source(cand.rel_path)
        if raw_text is None:
            continue

        raw_bytes = len(raw_text.encode('utf-8'))
        text_to_attach = raw_text
        sliced = False
        if raw_bytes > DEFAULT_SLICE_THRESHOLD_BYTES and cand.target_symbols:
            text_to_attach, sliced = slice_symbol_windows(cand.rel_path, raw_text, cand.target_symbols)

        entry = {
            'file': cand.rel_path,
            'text': text_to_attach,
            'context_role': 'imported_context',
            'graph_edge': {
                'hop': cand.hop,
                'edge_type': cand.edge_type,
                'via': cand.via,
                'symbol': cand.symbol,
                'sliced': sliced,
            },
        }
        if state_value is not None:
            entry['state'] = state_value

        context['files'].append(entry)
        encoded_len = len(json.dumps(context, ensure_ascii=False).encode('utf-8'))
        if encoded_len > deep_limit:
            context['files'].pop()
            if not sliced:
                current_len = len(json.dumps(context, ensure_ascii=False).encode('utf-8'))
                remaining = deep_limit - current_len - 512
                if remaining > 256:
                    sliced_text, _ = slice_symbol_windows(
                        cand.rel_path,
                        raw_text,
                        cand.target_symbols,
                        max_bytes=remaining,
                    )
                    entry['text'] = sliced_text
                    entry['graph_edge']['sliced'] = True
                    context['files'].append(entry)
                    if len(json.dumps(context, ensure_ascii=False).encode('utf-8')) <= deep_limit:
                        existing_casefold.add(cand.rel_path.casefold())
                        if seen_casefold is not None:
                            seen_casefold.add(cand.rel_path.casefold())
                        added += 1
                        graph_summary.append({'file': cand.rel_path, **entry['graph_edge']})
                        continue
                    context['files'].pop()
            continue

        existing_casefold.add(cand.rel_path.casefold())
        if seen_casefold is not None:
            seen_casefold.add(cand.rel_path.casefold())
        added += 1
        graph_summary.append({'file': cand.rel_path, **entry['graph_edge']})

    if graph_summary:
        context['symbol_graph'] = graph_summary
        if len(json.dumps(context, ensure_ascii=False).encode('utf-8')) > deep_limit:
            context.pop('symbol_graph', None)


def expand_disk_context(
    context: dict,
    contain_root: Path,
    seed_entries: list[dict],
    *,
    max_files: int = DEFAULT_MAX_FILES,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    deep_limit: int = DEFAULT_DEEP_LIMIT,
    max_hops: int = DEFAULT_MAX_HOPS,
    max_callers: int = DEFAULT_MAX_CALLERS,
    use_ast_grep: bool = True,
) -> None:
    """Expand multi-hop imported dependencies and reverse callers from disk safely."""
    backend = DiskBackend(contain_root, max_file_bytes=max_file_bytes)
    _expand_with_backend(
        context,
        backend,
        seed_entries,
        state_value=None,
        seen_casefold=None,
        max_files=max_files,
        max_file_bytes=max_file_bytes,
        deep_limit=deep_limit,
        max_hops=max_hops,
        max_callers=max_callers,
        use_ast_grep=use_ast_grep,
    )


def expand_git_context(
    context: dict,
    git_fn: Callable[..., str],
    head_ref: str,
    seen: set[str],
    *,
    max_files: int = DEFAULT_MAX_FILES,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    deep_limit: int = DEFAULT_DEEP_LIMIT,
    max_hops: int = DEFAULT_MAX_HOPS,
    max_callers: int = DEFAULT_MAX_CALLERS,
    use_ast_grep: bool = True,
) -> None:
    """Expand multi-hop imported dependencies and reverse callers at exact head_ref."""
    seed_entries = [f for f in context.get('files', []) if f.get('state') == 'head']
    if not seed_entries:
        return
    backend = GitBackend(git_fn, head_ref, max_file_bytes=max_file_bytes)
    _expand_with_backend(
        context,
        backend,
        seed_entries,
        state_value='head',
        seen_casefold=seen,
        max_files=max_files,
        max_file_bytes=max_file_bytes,
        deep_limit=deep_limit,
        max_hops=max_hops,
        max_callers=max_callers,
        use_ast_grep=use_ast_grep,
    )
