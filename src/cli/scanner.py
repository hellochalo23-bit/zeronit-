"""
ZeroNit Local AST Scanner Engine
================================
Executes sub-50ms CPU scans using ast-grep and formats results into 
5-Pillar Surgical Diagnostic Packets.
Hardened against false-clean states, Windows argument escaping, and Git discovery edge cases.
"""

from __future__ import annotations

import json
import logging
import os
import math
import re
import shutil
import stat
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from contextlib import nullcontext
from hashlib import sha256
from pathlib import Path
from typing import Any, Dict, List, Optional

from .compiler import compile_rules, language_bundle
from .exception_syntax import dependency_path
from .scan_scope import (WALK_EXCLUDES, filter_rule_ignores, select_targets,
                         repository_root, load_rule_ignores, bounded_git_command, read_git_output, read_inventory)
from .source_guards import source_problem, syntax_problems, syntax_queries, consume_syntax, LANGUAGES, MAX_SOURCE_BYTES
from .resource_budget import run_native, native_directory
from .filesystem_boundary import normal_path, checked_target, check_entry, check_git_tree
from .diagnostic_packet import Colors, format_diagnostic_packet, format_terminal_alert


SUPPORTED_EXTENSIONS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".rb")
UNMERGED_GIT_STATES = frozenset({"DD", "AU", "UD", "UA", "DU", "AA", "UU"})
DEFAULT_TIMEOUT_SECONDS = 60.0
# Leave room for the five-domain catalog, syntax repairs and result rendering
# under the unchanged process-tree ceiling. Per-file input bounds are separate.
PATH_BATCH_SIZE = 250
NATIVE_BATCH_BYTES = 500_000
NATIVE_SCAN_THREADS = 1
LOGGER = logging.getLogger(__name__)

def analyze_file(*args, **kwargs):
    """Defer the Class B analyzer until Git has released its native allocations."""
    from .exception_verifier import analyze_file as verify
    return verify(*args, **kwargs)


def _restore_source_match(match, raw):
    """Recover original source text/coordinates after byte-preserving type erasure."""
    def restore(value):
        if isinstance(value,dict):
            offsets=value.get('range',{}).get('byteOffset')
            if offsets:
                start,end=offsets['start'],offsets['end']
                if 'text' in value:value['text']=raw[start:end].decode('utf8')
                for key,offset in [('start',start),('end',end)]:
                    prefix=raw[:offset];line=prefix.count(b'\n');column=len(prefix.rsplit(b'\n',1)[-1].decode('utf8'))
                    value['range'][key]={'line':line,'column':column}
                if 'lines' in value:
                    lines=raw.decode('utf8').split('\n');a=value['range']['start']['line'];b=value['range']['end']['line']
                    value['lines']='\n'.join(lines[a:b+1])
                if 'charCount' in value:
                    before=raw[raw.rfind(b'\n',0,start)+1:start]
                    line_end=raw.find(b'\n',end)
                    after=raw[end:line_end if line_end>=0 else len(raw)]
                    value['charCount']={'leading':len(before.decode('utf8')),'trailing':len(after.decode('utf8'))}
            for child in value.values():restore(child)
        elif isinstance(value,list):
            for child in value:restore(child)
    restore(match)


def _wrap_release(source: bytes, fix: dict) -> bytes:
    start, release, end = fix['span']
    if not 0 <= start < release < end <= len(source):
        raise ValueError('LEAK-1 fix range is outside its source snapshot')
    line = source.rfind(b'\n', 0, start) + 1
    release_line = source.rfind(b'\n', 0, release) + 1
    indent = source[line:start]
    standalone = line < release_line and not indent.strip() and source[release_line:release] == indent
    if fix['language'] == 'typescript' and not standalone:
        return (source[:start] + b'try { ' + source[start:release] + b'} finally { ' +
                source[release:end] + b' }' + source[end:])
    if not standalone:
        raise ValueError('LEAK-1 fix requires separate cleanup and release lines')
    newline = b'\r\n' if source[max(0, line - 2):line] == b'\r\n' else b'\n'
    step = b'\t' if indent.endswith(b'\t') else b'    '
    if fix['language'] == 'typescript':
        # Insert around the original statements without touching template literals.
        return (source[:start] + b'try {' + newline + indent + step + source[start:release_line] +
                indent + b'} finally {' + newline + indent + step + source[release:end] +
                newline + indent + b'}' + source[end:])
    def indent_suite(chunk):
        return b''.join(step + text if text.strip() else text for text in chunk.splitlines(keepends=True))
    return (source[:line] + indent + b'try:' + newline + indent_suite(source[line:release_line]) +
            indent + b'finally:' + newline + indent_suite(source[release_line:end]) + source[end:])


def _replace_source(path: Path, expected: bytes, updated: bytes) -> None:
    """Commit a byte edit on the same volume and check for stale source."""
    mode = stat.S_IMODE(path.stat().st_mode)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix='.zeronit-', suffix='.tmp', delete=False) as handle:
            temporary = Path(handle.name)
            handle.write(updated)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, mode)
        if path.is_symlink() or path.read_bytes() != expected:
            raise ValueError(f'Source changed since LEAK-1 analysis: {path}')
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


@dataclass
class DefectMatch:
    match_data: Dict[str, Any]
    rule_data: Dict[str, Any]
    diagnostic_packet: str
    terminal_alert: str

    @property
    def file(self) -> str:
        return self.match_data.get("file", "unknown")

    @property
    def rule_id(self) -> str:
        return self.rule_data.get("id", self.match_data.get("ruleId", "unknown"))

    @property
    def severity(self) -> str:
        return self.rule_data.get("severity", "CRITICAL")


@dataclass
class DiffTargets:
    target: Path
    paths: List[Path] = field(default_factory=list)
    error_message: Optional[str] = None
    elapsed_ms: float = 0.0


@dataclass
class ScanResult:
    matches: List[DefectMatch] = field(default_factory=list)
    targets: List[str] = field(default_factory=list)
    elapsed_ms: float = 0.0
    error_message: Optional[str] = None
    skipped_files: List[str] = field(default_factory=list)
    fixed_files: List[str] = field(default_factory=list)
    scope_excluded_files: int = 0
    rule_suppressed_findings: int = 0

    @property
    def has_error(self) -> bool:
        return self.error_message is not None or bool(self.skipped_files)

    @property
    def clean(self) -> bool:
        """A scan is clean ONLY when zero defects were detected AND zero errors/incomplete states occurred."""
        return len(self.matches) == 0 and not self.has_error

    @property
    def exit_code(self) -> int:
        if self.has_error:
            return 2  # Operational failure / incomplete scan
        return 1 if self.matches else 0  # 1 for defects, 0 for clean


class ZeroNitScanner:
    """Production local-first AST code review scanner."""

    def __init__(self, force_compile: bool = False, timeout: float = DEFAULT_TIMEOUT_SECONDS,
                 *, strict_defensive_policy: bool = False, include_prototypes: bool = False,
                 scope: str = "all", policy_roots=None, inventory_root=None) -> None:
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError('Source-analysis time budget must be finite and positive')
        # The CLI knows its target before catalog construction. Run Git while
        # parsed rules and native match buffers are absent from the process.
        self._initial_policies={}
        for target in policy_roots or ():
            root=repository_root(checked_target(target))
            if root is not None and root not in self._initial_policies:
                self._initial_policies[root]=load_rule_ignores(root)
        self._initial_inventory = {}
        if inventory_root is not None:
            directory = checked_target(inventory_root)
            repo = repository_root(directory)
            if repo and directory.is_dir() and not dependency_path(directory):
                self._initial_inventory[repo] = read_inventory(repo)
        self.catalog, self.compiled_dir, self.sgconfig_path = compile_rules(
            force=force_compile, include_prototypes=include_prototypes, metadata_only=True,
        )
        self.timeout = timeout
        self.ast_grep_cmd = self._resolve_ast_grep_command()
        self.strict_defensive_policy = strict_defensive_policy
        if scope not in ("backend", "all"):
            raise ValueError(f"Unknown scan scope: {scope}")
        self.scope = scope

    @staticmethod
    def _resolve_ast_grep_command() -> List[str]:
        """
        Detect fastest available ast-grep executable without shell injection vectors.
        Prefers verified native binary. Avoids cmd.exe /c wrapping so &, %, quotes are preserved literally.
        """
        override = os.environ.get("ZERONIT_AST_GREP")
        candidates = [override] if override else []
        if not override:
            for name in ("ast-grep.exe", "ast-grep"):
                found = shutil.which(name)
                if found:
                    candidates.append(found)
            cache = Path(os.environ.get('LOCALAPPDATA', '')) / 'npm-cache/_npx'
            candidates.extend(str(p) for p in sorted(cache.glob(
                '*/node_modules/@ast-grep/cli-win32-*/ast-grep.exe')))
        for candidate in dict.fromkeys(candidates):
            try:
                result = subprocess.run([candidate, '--version'], capture_output=True,
                                        text=True, encoding='utf-8', timeout=10)
                if result.returncode == 0 and result.stdout.strip() == 'ast-grep 0.51.0':
                    return [candidate]
            except (OSError, subprocess.SubprocessError):
                continue
        raise RuntimeError('ast-grep 0.51.0 required; set ZERONIT_AST_GREP to a local pinned executable')

    def apply_leak1_fixes(self, result: ScanResult) -> ScanResult:
        """Apply explicit LEAK-1 fixes and keep only edits verified clean."""
        if result.has_error:
            return result
        start = time.perf_counter()
        by_file = {}
        for match in result.matches:
            verification = match.match_data.get('verification', {})
            fix = verification.get('fix')
            if match.rule_id.startswith('leak-1-connection-pool-') and fix:
                by_file.setdefault(Path(match.file), []).append(fix)
        targets = [Path(target).resolve() for target in result.targets] if by_file else []
        for path, fixes in by_file.items():
            replaced = False
            verification_failed = False
            try:
                resolved = path.resolve()
                if dependency_path(path) or path.is_symlink() or not any(
                    resolved == target or target.is_dir() and resolved.is_relative_to(target)
                    for target in targets
                ):
                    continue
                original = path.read_bytes()
                digest = sha256(original).hexdigest()
                if any(fix['sourceSha256'] != digest for fix in fixes):
                    raise ValueError(f'Source changed since LEAK-1 analysis: {path}')
                ordered = sorted(fixes, key=lambda fix: fix['span'][0], reverse=True)
                if any(lower['span'][2] > upper['span'][0] for upper, lower in zip(ordered, ordered[1:])):
                    continue
                updated = original
                for fix in ordered:
                    updated = _wrap_release(updated, fix)
                _replace_source(path, original, updated)
                replaced = True
                verified = self.scan_paths([path])
                if not verified.clean or verified.skipped_files:
                    verification_failed = True
                    if verified.has_error:
                        result.error_message = verified.error_message
                    continue
                if path.read_bytes() != updated:
                    raise ValueError(f'Source changed during LEAK-1 fix verification: {path}')
                result.matches = [match for match in result.matches if Path(match.file).resolve() != resolved]
                result.fixed_files.append(str(resolved))
                replaced = False
            except (OSError, ValueError) as error:
                result.error_message = f'LEAK-1 auto-fix incomplete: {error}'
            finally:
                if replaced:
                    try:
                        _replace_source(path, updated, original)
                        if verification_failed:
                            warning = f'LEAK-1 fix verification failed for {path}. Original bytes restored.'
                            LOGGER.warning('%s', warning)
                            # A completely verified rollback with remaining
                            # defects is a repair warning, not a skipped scan.
                    except (OSError, ValueError) as error:
                        result.error_message = f'LEAK-1 rollback incomplete: {error}'
        result.elapsed_ms += (time.perf_counter() - start) * 1000
        return result

    def _ast_grep_scan_command(self) -> List[str]:
        return self.ast_grep_cmd + [
            "scan",
            "-c", str(self.sgconfig_path.resolve()),
            "--json=compact",
            "--threads", str(NATIVE_SCAN_THREADS),
            "--globs=!**/.yarn",
            "--globs=!**/.yarn/**",
            "--globs=!**/[nN][oO][dD][eE]_[mM][oO][dD][uU][lL][eE][sS]",
            "--globs=!**/[nN][oO][dD][eE]_[mM][oO][dD][uU][lL][eE][sS]/**",
        ]

    def _path_batches(self, paths: List[str], *, root=None):
        # A .cmd/.bat launcher also passes through cmd.exe, whose limit is lower.
        wrapped = self.ast_grep_cmd[0].lower().endswith((".cmd", ".bat"))
        limit = 8000 if wrapped else 32767
        prefix = self._ast_grep_scan_command()

        def units(args: List[str]) -> int:
            return len(subprocess.list2cmdline(args).encode("utf-16-le", "surrogatepass")) // 2

        # Reserve space for the language filter added at the execution boundary.
        filter_reserve = units(['--filter', '^(?:' + '|'.join(re.escape(r) for r in self.catalog) + ')$']) if hasattr(self, 'catalog') else 0
        base = units(prefix) + filter_reserve + 2  # separators + NUL terminator
        batch: List[str] = []
        length = base
        byte_count=0
        for path in paths:
            cost = units([path]) + 1  # separating space
            try:source_bytes=(Path(root)/path if root else Path(path)).stat().st_size
            except OSError:source_bytes=0
            if batch and (len(batch) == PATH_BATCH_SIZE or length + cost > limit
                          or byte_count+source_bytes>NATIVE_BATCH_BYTES
                          or Path(batch[-1]).suffix.lower() != Path(path).suffix.lower()):
                yield batch
                batch = []
                length = base
                byte_count=0
            batch.append(path)
            length += cost
            byte_count+=source_bytes
        if batch:
            yield batch

    def _execute_combined_chunk(self, paths, *, cwd=None):
        """Match rules and collect completeness evidence from one native parse."""
        language=LANGUAGES[Path(paths[0]).suffix.lower()]
        try:
            bundle=language_bundle(self.compiled_dir, 'javascript' if language=='jsx' else language)
            text=bundle.read_text(encoding='utf8')
            text+='\n---\n'+'\n---\n'.join(json.dumps(q) for q in syntax_queries(language))
            with tempfile.TemporaryFile() as output:
                def run_rules(documents):
                    source = "\n---\n".join(documents)
                    fingerprint = sha256(source.encode("utf8")).hexdigest()[:16]
                    rule = self._combined_directory / (language + "-" + fingerprint + ".yml")
                    if not rule.is_file():
                        rule.write_text(source, encoding="utf8")
                    command = self._ast_grep_scan_command()
                    index = command.index("-c")
                    command[index:index+2] = ["--rule", str(rule)]
                    command[command.index("--json=compact")] = "--json=stream"
                    start = output.tell()
                    result = run_native(command+paths, stdout=output, stderr=subprocess.PIPE,
                                        cwd=cwd, timeout=self._native_timeout())
                    if (result.returncode not in (0,1)
                            and any(message in result.stderr for message in
                                    (b"memory allocation of ", b"has overflowed its stack"))
                            and len(paths) == 1 and len(documents) > 1):
                        # Discard output from the failed process. Every rule and syntax
                        # query is evaluated once across successful, disjoint partitions.
                        output.seek(start)
                        output.truncate()
                        midpoint = len(documents) // 2
                        first = run_rules(documents[:midpoint])
                        if first.returncode not in (0,1):
                            return first
                        return run_rules(documents[midpoint:])
                    return result

                result = run_rules(text.split("\n---\n"))
                if result.returncode not in (0,1):
                    return [],f'ast-grep failed with exit code {result.returncode}: '+result.stderr.decode('utf8','replace')[:300],[]
                if result.returncode==1 and output.tell()==0:
                    return [],'ast-grep returned exit 1 without JSON output',[]
                matches=[];repairs={}
                def accept_match(match):
                    if cwd:match['file']=str((cwd/Path(match['file'])).resolve())
                    spool=getattr(self,'_match_spool',None)
                    if spool is None:
                        matches.append(match)
                    else:
                        offset=spool.tell();spool.write(json.dumps(match,ensure_ascii=False)+'\n')
                        matches.append({'file':match['file'],'ruleId':match['ruleId'],
                                        'range':match['range'],'_spool_offset':offset})
                        if spool.tell()>256_000_000:raise ValueError('Native match spool budget exceeded')
                bad,error=consume_syntax(output,self.ast_grep_cmd,paths,self._native_timeout(),cwd=cwd,repairs=repairs,matches=accept_match,defer_repairs=True)
                if error:return [],error,[]
                self._last_syntax=(bad,repairs)
                for match in matches:
                    if cwd:match['file']=str((cwd/Path(match['file'])).resolve())
                stderr=result.stderr.decode('utf8','replace')
                skipped=[line for line in stderr.splitlines() if any(word in line.lower() for word in ('skipped','cannot read','failed to parse'))]
                return matches,None,skipped
        except Exception as error:
            return [],f'Combined native validation failed: {error}',[]

    def _execute_ast_grep_chunk(self, chunk_paths, *, cwd=None, validate_syntax=False):
        result = self._execute_ast_grep_chunk_once(
            chunk_paths, cwd=cwd, validate_syntax=validate_syntax
        )
        matches, error, skipped = result
        # A failed native process contributed no accepted results. Retry smaller
        # disjoint batches under the same deadline and unchanged memory limits.
        if not (error and "memory allocation of " in error and len(chunk_paths) > 1):
            return result
        midpoint = len(chunk_paths) // 2
        merged, notices, bad, repairs = [], [], {}, {}
        for part in (chunk_paths[:midpoint], chunk_paths[midpoint:]):
            self._last_syntax = ({}, {})
            rows, failure, warnings = self._execute_ast_grep_chunk(
                part, cwd=cwd, validate_syntax=validate_syntax
            )
            if failure:
                return [], failure, []
            merged.extend(rows)
            notices.extend(warnings)
            child_bad, child_repairs = self._last_syntax
            bad.update(child_bad)
            repairs.update(child_repairs)
        self._last_syntax = (bad, repairs)
        return merged, None, notices

    def _execute_ast_grep_chunk_once(self, chunk_paths: List[str], *, cwd=None, validate_syntax=False) -> Tuple[List[Dict[str, Any]], Optional[str], List[str]]:
        """Run ast-grep against a single batch of file/directory paths."""
        if validate_syntax and LANGUAGES[Path(chunk_paths[0]).suffix.lower()]!='python':
            return self._execute_combined_chunk(chunk_paths,cwd=cwd)
        try:
            languages = {'.ts': 'typescript', '.tsx': 'tsx', '.js': 'javascript',
                         '.jsx': 'javascript', '.mjs': 'javascript', '.cjs': 'javascript',
                         '.py': 'python', '.rb': 'ruby'}
            selected_languages = {languages.get(Path(path).suffix.lower()) for path in chunk_paths}
            filter_args = []
            if None not in selected_languages:
                rule_ids = [re.escape(rule_id) for rule_id, doc in self.catalog.items()
                            if str(doc.get('language', '')).lower() in selected_languages]
                # A supported language without rules is a valid empty search.
                if not rule_ids:
                    return [], None, []
                filter_args = ['--filter', '^(?:' + '|'.join(rule_ids) + ')$']
            command=self._ast_grep_scan_command()
            if len(selected_languages)==1 and None not in selected_languages:
                bundle=language_bundle(self.compiled_dir,next(iter(selected_languages)))
                if bundle.is_file():
                    index=command.index('-c')
                    command[index:index+2]=['--rule',str(bundle.resolve())]
                    filter_args=[]
            res = run_native(
                command + filter_args + chunk_paths,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                cwd=cwd,
                timeout=self._native_timeout()
            )
        except subprocess.TimeoutExpired:
            return [], f"ast-grep scan timed out after {self.timeout}s on batch of {len(chunk_paths)} targets", []
        except Exception as e:
            return [], f"Failed to execute ast-grep command: {e}", []

        # Pinned exit status validation:
        # ast-grep returns 0 for zero findings, 1 for error/warning findings.
        # Any other exit code is an unexpected operational failure.
        if res.returncode not in (0, 1):
            stderr_snippet = res.stderr.strip()[:300] if res.stderr else "no stderr"
            return [], f"ast-grep failed with exit code {res.returncode}: {stderr_snippet}", []

        stdout = res.stdout.strip()
        raw_matches: List[Dict[str, Any]] = []

        # If stdout is empty, but returncode was 0, it means 0 matches cleanly found.
        # If returncode was 1, stdout MUST contain matches. Empty stdout on returncode 1 is a child failure.
        if res.returncode == 1 and not stdout:
            return [], f"ast-grep returned exit code 1 but emitted no JSON output: {res.stderr.strip()}", []

        if stdout:
            if not (stdout.startswith("[") and stdout.endswith("]")):
                return [], f"ast-grep emitted malformed non-array JSON: {stdout[:200]}", []
            try:
                raw_matches = json.loads(stdout)
                if cwd is not None:
                    for match in raw_matches:
                        match['file']=str((cwd/Path(match['file'])).resolve())
            except Exception as e:
                return [], f"Failed to parse ast-grep JSON output: {e}\nRaw: {stdout[:200]}", []

        # Check stderr for skipped or unreadable files
        skipped: List[str] = []
        if res.stderr:
            for line in res.stderr.splitlines():
                if any(kw in line.lower() for kw in ("skipped", "cannot read", "failed to parse")):
                    skipped.append(line.strip())

        return raw_matches, None, skipped

    def _native_timeout(self):
        deadline=getattr(self,'_analysis_deadline',None)
        return max(.001,deadline-time.perf_counter()) if deadline is not None else self.timeout

    def scan_paths(self, paths: List[str | Path], *, scope_root: Path | None = None) -> ScanResult:
        previous=getattr(self,'_analysis_deadline',None)
        self._analysis_deadline=time.perf_counter()+self.timeout
        try:
            return self._scan_paths(paths,scope_root=scope_root)
        finally:
            self._analysis_deadline=previous

    def _scan_paths(self, paths: List[str | Path], *, scope_root: Path | None = None) -> ScanResult:
        try:
            with tempfile.TemporaryFile(mode='w+t',encoding='utf8') as spool, native_directory(prefix='zeronit-combined-') as directory:
                self._combined_directory=Path(directory)
                self._match_spool=spool
                try:return self._scan_paths_inner(paths,scope_root=scope_root,match_spool=spool)
                finally:self._match_spool=None
        except (OSError,ValueError,subprocess.SubprocessError) as error:
            return ScanResult(targets=[str(p) for p in paths],error_message=f'Source analysis incomplete: {error}')

    def _scan_paths_inner(self, paths, *, scope_root=None, match_spool):
        """Scan specified file or directory paths in bounded batches."""
        start_time = time.perf_counter()
        str_paths=[];missing=[]
        for p in paths:
            try:path=checked_target(p)
            except FileNotFoundError:
                missing.append(str(p));continue
            if not dependency_path(path):str_paths.append(str(path))

        if missing:
            return ScanResult(targets=[str(p) for p in paths],
                              elapsed_ms=(time.perf_counter()-start_time)*1000,
                              error_message=f"Target path(s) not found: {', '.join(missing)}")
        if not str_paths:
            elapsed = (time.perf_counter() - start_time) * 1000
            return ScanResult(matches=[], targets=[], elapsed_ms=elapsed)

        original_targets = str_paths
        inventory, self._initial_inventory = self._initial_inventory, {}
        try:
            scoped_paths, excluded = select_targets(
                [Path(p) for p in str_paths], self.scope, SUPPORTED_EXTENSIONS, scope_root, inventory=inventory,
            )
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            return ScanResult(targets=original_targets, error_message=f"Scan scope discovery failed: {error}",
                              elapsed_ms=(time.perf_counter() - start_time) * 1000)
        str_paths = sorted((str(p) for p in scoped_paths), key=lambda p: Path(p).suffix.lower())
        del scoped_paths  # Do not retain a second full Path/parts inventory throughout native scanning.

        # Validate revision-pinned policy at scan start, before native match buffers
        # and Class B trees are resident. The source checkout is not an atomic snapshot.
        policy_snapshot = self._initial_policies
        self._initial_policies = {}
        for target in original_targets:
            root = repository_root(Path(target))
            if root is not None and root not in policy_snapshot:
                policy_snapshot[root] = load_rule_ignores(root)

        all_raw_matches: List[Dict[str, Any]] = []
        all_skipped: List[str] = []

        accepted=[]
        class_b_candidates=set()
        stream_candidates=set()
        listener_candidates=set()
        async_candidates=set()
        read_chain_candidates=set()
        spawn_candidates=set()
        timing_candidates=set()
        subprocess_pipe_candidates=set()
        re_positional_flags_candidates=set()
        for name in str_paths:
            problem=('Scan analysis timeout exhausted' if time.perf_counter()>=self._analysis_deadline
                     else source_problem(Path(name),class_b_candidates=class_b_candidates,
                                         stream_candidates=stream_candidates,
                                         listener_candidates=listener_candidates,async_candidates=async_candidates,
                                         read_chain_candidates=read_chain_candidates,spawn_candidates=spawn_candidates,
                                         timing_candidates=timing_candidates,
                                         subprocess_pipe_candidates=subprocess_pipe_candidates,
                                         re_positional_flags_candidates=re_positional_flags_candidates))
            if problem:
                warning=f'Source skipped {name}: {problem}'
                LOGGER.warning('%s',warning)
                all_skipped.append(warning)
            else:
                accepted.append(name)
        str_paths=accepted

        native_root=Path(original_targets[0]) if len(original_targets)==1 and Path(original_targets[0]).is_dir() else None
        native_paths=[str(Path(path).relative_to(native_root)) for path in str_paths] if native_root else str_paths
        analyzed_files=set()
        repaired_sources={}
        for batch in self._path_batches(native_paths,root=native_root):
            self._last_syntax=({}, {})
            raw_matches,error,skipped=self._execute_ast_grep_chunk(batch,validate_syntax=True,**({'cwd':native_root} if native_root else {}))
            if error:
                all_skipped.extend(f'Source skipped {name}: {error}' for name in batch)
                continue
            bad,repairs=self._last_syntax
            if bad:
                all_skipped.extend(f'Source skipped {name}: {bad[name]}' for name in bad)
                bad_set=set(bad)
                batch=[name for name in batch if str((native_root/ name if native_root else Path(name)).resolve()) not in bad_set]
                raw_matches=[m for m in raw_matches if m['file'] not in bad_set]
            if not batch:continue
            analyzed_files.update(str(native_root/name) if native_root else name for name in batch)
            original_matches=raw_matches
            with (native_directory(prefix='zeronit-ts-match-') if repairs else nullcontext(None)) as directory:
                staged_map={};scan_batch=[]
                for actual,(raw,normalized) in repairs.items():
                    if Path(actual).read_bytes()!=raw:raise ValueError('Source changed during syntax validation')
                    staged=Path(directory)/(str(len(staged_map))+Path(actual).suffix)
                    staged.write_bytes(normalized);staged_map[str(staged)]=actual;scan_batch.append(str(staged))
                repaired_matches=[];rejected=set()
                for repair_batch in self._path_batches(scan_batch):
                    self._last_syntax=({}, {})
                    part,error,skipped=self._execute_ast_grep_chunk(repair_batch,validate_syntax=True)
                    if error:break
                    repair_bad,again=self._last_syntax
                    # A second normalization is unsupported: do not accept an
                    # unverified parser view through the deferred internal seam.
                    repair_bad.update({name:'Repeated parser normalization; analysis incomplete' for name in again})
                    for staged,reason in repair_bad.items():
                        actual=staged_map.get(staged,staged);rejected.add(actual)
                        all_skipped.append(f'Source skipped {actual}: {reason}')
                    repaired_matches.extend(m for m in part if m['file'] not in repair_bad)
                restored=[]
                for match in repaired_matches:
                    spooled='_spool_offset' in match
                    if spooled:
                        match_spool.seek(match['_spool_offset']);match=json.loads(match_spool.readline())
                    if match['file'] in staged_map:
                        match['file']=staged_map[match['file']]
                        _restore_source_match(match,repairs[match['file']][0])
                    if spooled:
                        match_spool.seek(0,2);offset=match_spool.tell();match_spool.write(json.dumps(match,ensure_ascii=False)+'\n')
                        match={'file':match['file'],'ruleId':match['ruleId'],'range':match['range'],'_spool_offset':offset}
                    restored.append(match)
                raw_matches=[m for m in original_matches if m['file'] not in repairs]+restored
                analyzed_files.difference_update(rejected)
            repaired_sources.update({name:pair for name,pair in repairs.items() if name not in rejected and
                                     (name in class_b_candidates or name in stream_candidates or name in listener_candidates or name in async_candidates or name in read_chain_candidates or name in spawn_candidates or name in timing_candidates)})
            if error:
                elapsed = (time.perf_counter() - start_time) * 1000
                return ScanResult(
                    matches=[],
                    targets=str_paths,
                    elapsed_ms=elapsed,
                    error_message=error,
                    skipped_files=all_skipped + skipped
                )
            for match in raw_matches:
                # LOGIC-6, CA-6, and LOGIC-7 native matches are candidates, never verified findings.
                if match['ruleId'] in ('logic-6-unowned-child-spawn-typescript', 'ca-6-subprocess-pipe-deadlock-python', 'logic-7-re-positional-flags-python'):
                    continue
                if '_spool_offset' in match:
                    all_raw_matches.append(match)
                    continue
                offset=match_spool.tell()
                match_spool.write(json.dumps(match,ensure_ascii=False)+'\n')
                all_raw_matches.append({'file':match['file'],'ruleId':match['ruleId'],
                                        'range':match['range'],'_spool_offset':offset})
            if match_spool.tell()>256_000_000:raise ValueError('Native match spool budget exceeded')
            # Keep match JSON off the Python heap while later native parsers run.
            raw_matches=original_matches=repaired_matches=None
            self._last_syntax=({}, {})
            all_skipped.extend(skipped)


        # Private Class B candidates bypass Class A's finally suppression without
        # adding public catalog rules or changing direct ast-grep regression scans.
        # select_targets already returns explicit files for both scan stages.
        candidate_files = analyzed_files.intersection(class_b_candidates)
        class_b_errors = []
        for filename in sorted(candidate_files):
            path=Path(filename)
            try:
                if time.perf_counter()>=self._analysis_deadline:
                    raise TimeoutError('Scan analysis timeout exhausted before Class B verification')
                suffix = path.suffix.lower()
                language = 'python' if suffix == '.py' else 'typescript' if suffix in (
                    '.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs') else None
                document = self.catalog.get('leak-1-connection-pool-' + language) if language else None
                if document and document.get('matcher'):
                    # Avoid resolving every repository file again inside Class B.
                    # Actual candidates still pass its full dependency/boundary gate.
                    raw=path.read_bytes()
                    if str(path) in repaired_sources and raw!=repaired_sources[str(path)][0]:
                        raise ValueError('Source changed before Class B validation')
                    if b'finally' not in raw or not any(token in raw for token in (b'release',b'putconn')):
                        continue
                    promoted, reviewed_spans = analyze_file(
                        path, language, self.ast_grep_cmd, document, self._native_timeout(),
                        strict_defensive_policy=self.strict_defensive_policy,
                        syntax_source=repaired_sources[str(path)][1] if str(path) in repaired_sources else None,
                    )
                    # Apply the Class B bounded-analysis/trust policy only to
                    # this exact checkout, never another checkout on its line.
                    if reviewed_spans:
                        all_raw_matches = [m for m in all_raw_matches if not (
                            (m.get('range', {}).get('byteOffset', {}).get('start'),
                             m.get('range', {}).get('byteOffset', {}).get('end'), m.get('ruleId')) in reviewed_spans
                            and Path(m.get('file', '')).resolve() == path.resolve())]
                    all_raw_matches.extend(promoted)
                    if str(path) in repaired_sources or raw.startswith(b'\xef\xbb\xbf'):
                        for match in promoted:_restore_source_match(match,raw)
            except Exception as file_error:
                warning = f'Class B skipped {path}: {file_error}'
                LOGGER.warning('%s', warning)
                all_skipped.append(warning)
                class_b_errors.append(warning)

        ownership_errors = {}
        invalidated_sources = set()

        def invalidate_source(filename):
            invalidated_sources.add(filename)
            file_key = filename.replace('\\', '/').casefold()
            all_raw_matches[:] = [m for m in all_raw_matches
                if str(m.get('file', '')).replace('\\', '/').casefold() != file_key]

        def proof_source_digest(path):
            with checked_target(path).open('rb') as handle:
                raw = handle.read(MAX_SOURCE_BYTES + 1)
            if len(raw) > MAX_SOURCE_BYTES:
                raise ValueError('Source byte budget exceeded during multi-rule verification')
            return sha256(raw).digest()

        source_name = None
        source_digest = None
        ownership_work = [(name, 'stream') for name in analyzed_files.intersection(stream_candidates)]
        ownership_work += [(name, 'provider') for name in analyzed_files.intersection(stream_candidates)]
        ownership_work += [(name, 'provider-input') for name in analyzed_files.intersection(stream_candidates)]
        ownership_work += [(name, 'async-helper') for name in analyzed_files.intersection(async_candidates)]
        ownership_work += [(name, 'read-chain') for name in analyzed_files.intersection(read_chain_candidates)]
        ownership_work += [(name, 'child-spawn') for name in analyzed_files.intersection(spawn_candidates)]
        ownership_work += [(name, 'timing-safe-equal') for name in analyzed_files.intersection(timing_candidates)]
        ownership_work += [(name, 'subprocess-pipe') for name in analyzed_files.intersection(subprocess_pipe_candidates)]
        ownership_work += [(name, 're-positional-flags') for name in analyzed_files.intersection(re_positional_flags_candidates)]
        ownership_work += [(name, 'listener') for name in analyzed_files.intersection(listener_candidates)]
        for filename, family in sorted(ownership_work):
            if filename in invalidated_sources:
                continue
            path = Path(filename)
            try:
                if time.perf_counter() >= self._analysis_deadline:
                    raise TimeoutError('Scan analysis timeout exhausted before ownership verification')
                if filename in re_positional_flags_candidates and source_name != filename:
                    source_name = filename
                    source_digest = None
                    source_digest = proof_source_digest(path)
                if family == 'stream':
                    from .stream_ownership import analyze_file as analyze_ownership
                    document = self.catalog['leak-2-unclosed-stream-descriptor-typescript']
                elif family == 'provider':
                    from .provider_ownership import analyze_file as analyze_ownership
                    document = self.catalog['leak-4-stream-backpressure-typescript']
                elif family == 'provider-input':
                    from .provider_input_ownership import analyze_file as analyze_ownership
                    document = self.catalog['leak-4-stream-backpressure-typescript']
                elif family == 'async-helper':
                    from .async_helper_failures import analyze_file as analyze_ownership
                    document = self.catalog['ca-4-floating-promise-typescript']
                elif family == 'read-chain':
                    from .read_chain_failures import analyze_file as analyze_ownership
                    document = self.catalog['ca-4-floating-promise-typescript']
                elif family == 'child-spawn':
                    from .child_spawn_failures import analyze_file as analyze_ownership
                    document = self.catalog['logic-6-unowned-child-spawn-typescript']
                elif family == 'timing-safe-equal':
                    from .timing_safe_equal_length import analyze_file as analyze_timing
                    suffix = path.suffix.lower()
                    ts_lang = LANGUAGES.get(suffix, 'typescript')
                    rule_key = (
                        'learned-timing-unsafe-secret-tsx' if suffix == '.tsx'
                        else 'learned-timing-unsafe-secret-javascript' if suffix in ('.js', '.jsx', '.mjs', '.cjs')
                        else 'learned-timing-unsafe-secret-typescript'
                    )
                    document = self.catalog[rule_key]
                    raw = path.read_bytes()
                    repair = repaired_sources.get(filename)
                    if repair and raw != repair[0]:
                        raise ValueError('Source changed before ownership verification')
                    promoted = analyze_timing(
                        path, ts_lang, self.ast_grep_cmd, document,
                        self._native_timeout(), syntax_source=repair[1] if repair else None,
                    )
                    if repair or raw.startswith(b'\xef\xbb\xbf'):
                        for match in promoted:
                            _restore_source_match(match, raw)
                    all_raw_matches.extend(promoted)
                    continue
                elif family == 'subprocess-pipe':
                    from .subprocess_pipe_deadlock import analyze_file as analyze_subprocess, IncompleteSubprocessAnalysis
                    document = self.catalog['ca-6-subprocess-pipe-deadlock-python']
                    try:
                        promoted = analyze_subprocess(path, document, self._native_timeout())
                    except IncompleteSubprocessAnalysis as incomplete:
                        all_raw_matches.extend(incomplete.findings)
                        raise
                    all_raw_matches.extend(promoted)
                    continue
                elif family == 're-positional-flags':
                    from .re_positional_flags import analyze_file as analyze_re_flags, IncompleteRePositionalFlagsAnalysis
                    document = self.catalog['logic-7-re-positional-flags-python']
                    try:
                        promoted = analyze_re_flags(path, document, self._native_timeout())
                    except IncompleteRePositionalFlagsAnalysis as incomplete:
                        if incomplete.source_changed:
                            # Proofs for a changed file cannot be mixed across source
                            # snapshots, even when produced by a different rule family.
                            invalidate_source(filename)
                        all_raw_matches.extend(incomplete.findings)
                        raise
                    all_raw_matches.extend(promoted)
                    continue
                else:
                    from .listener_ownership import analyze_file as analyze_ownership
                    document = self.catalog['leak-3-event-listener-leak-typescript']
                raw = path.read_bytes()
                repair = repaired_sources.get(filename)
                if repair and raw != repair[0]:
                    raise ValueError('Source changed before ownership verification')
                promoted = analyze_ownership(
                    path, self.ast_grep_cmd, document,
                    self._native_timeout(), syntax_source=repair[1] if repair else None,
                )
                if repair or raw.startswith(b'\xef\xbb\xbf'):
                    for match in promoted:
                        _restore_source_match(match, raw)
                all_raw_matches.extend(promoted)
            except Exception as file_error:
                warning = f'{family.title()} ownership skipped {path}: {file_error}'
                LOGGER.warning('%s', warning)
                all_skipped.append(warning)
                ownership_errors.setdefault(family.title(), []).append(warning)
            finally:
                if source_name == filename:
                    try:
                        unchanged = source_digest is not None and proof_source_digest(path) == source_digest
                    except Exception:
                        unchanged = False
                    if not unchanged:
                        if filename not in invalidated_sources:
                            warning = f'Source changed or became unavailable during multi-rule verification: {path}'
                            LOGGER.warning('%s', warning)
                            all_skipped.append(warning)
                            ownership_errors.setdefault('Source', []).append(warning)
                        invalidate_source(filename)

        # Canonical preorder preserves the native outer expression when nested
        # matches share a start, independent of parallel file arrival order.
        all_raw_matches.sort(key=lambda match:(str(match.get('file','')).replace('\\','/').casefold(),
            match.get('range',{}).get('start',{}).get('line',0),
            match.get('range',{}).get('start',{}).get('column',0),
            -match.get('range',{}).get('end',{}).get('line',0),
            -match.get('range',{}).get('end',{}).get('column',0),match.get('ruleId','')))
        seen_spans = set()
        deduped_raw_matches = []
        for match in all_raw_matches:
            file_key = str(match.get("file", "")).replace("\\", "/").lower()
            range_info = match.get("range", {})
            rule_id = match.get("ruleId", "")
            if rule_id in ('learned-path-traversal-python', 'logic-7-re-positional-flags-python') or rule_id.startswith('learned-timing-unsafe-secret-'):
                span = (
                    file_key,
                    range_info.get("start", {}).get("line", 0),
                    range_info.get("start", {}).get("column", 0),
                    range_info.get("end", {}).get("line", 0),
                    range_info.get("end", {}).get("column", 0),
                    rule_id,
                )
            else:
                span = (file_key, range_info.get("start", {}).get("line", 0),
                        range_info.get("end", {}).get("line", 0), rule_id)
            if span in seen_spans:
                continue
            seen_spans.add(span)
            deduped_raw_matches.append(match)

        matches: List[DefectMatch] = []
        visible_matches = filter_rule_ignores(deduped_raw_matches, policy_snapshot=policy_snapshot)
        disjunction_errors = []
        disjunction_dropped = 0
        if any(m.get('ruleId') == 'logic-5-python' for m in visible_matches):
            from .exception_disjunctions import filter_candidates as filter_disjunctions
            for index, item in enumerate(visible_matches):
                if item.get('ruleId') == 'logic-5-python' and '_spool_offset' in item:
                    match_spool.seek(item['_spool_offset'])
                    visible_matches[index] = json.loads(match_spool.readline())
            before_disjunction = len(visible_matches)
            visible_matches, disjunction_errors = filter_disjunctions(visible_matches, self._native_timeout())
            disjunction_dropped = before_disjunction - len(visible_matches)
        frame_error = None
        mapping_errors = []
        if any(m.get('ruleId') == 'logic-4-python' for m in visible_matches):
            from .mapping_mutations import filter_candidates
            for index, item in enumerate(visible_matches):
                if item.get('ruleId') == 'logic-4-python' and '_spool_offset' in item:
                    match_spool.seek(item['_spool_offset'])
                    visible_matches[index] = json.loads(match_spool.readline())
            visible_matches, mapping_errors = filter_candidates(visible_matches, self._native_timeout())
        containment_errors = []
        containment_dropped = 0
        if any(m.get('ruleId') == 'learned-path-traversal-python' for m in visible_matches):
            from .path_containment import filter_candidates as filter_containment
            for index, item in enumerate(visible_matches):
                if item.get('ruleId') == 'learned-path-traversal-python' and '_spool_offset' in item:
                    match_spool.seek(item['_spool_offset'])
                    visible_matches[index] = json.loads(match_spool.readline())
            before_containment = len(visible_matches)
            visible_matches, containment_errors = filter_containment(visible_matches, self._native_timeout())
            containment_dropped = before_containment - len(visible_matches)
        yaml_loader_errors = []
        yaml_loader_dropped = 0
        if any(m.get('ruleId') == 'learned-unsafe-deserialization-python' for m in visible_matches):
            from .yaml_loader_safety import filter_candidates as filter_yaml_loaders
            for index, item in enumerate(visible_matches):
                if item.get('ruleId') == 'learned-unsafe-deserialization-python' and '_spool_offset' in item:
                    match_spool.seek(item['_spool_offset'])
                    visible_matches[index] = json.loads(match_spool.readline())
            before_yaml = len(visible_matches)
            visible_matches, yaml_loader_errors = filter_yaml_loaders(visible_matches, self._native_timeout())
            yaml_loader_dropped = before_yaml - len(visible_matches)
        if any(m.get('ruleId', '').startswith('frame-3-') for m in visible_matches):
            from .frame_imports import FrameProbeError, filter_client_only
            try:
                visible_matches = filter_client_only(
                    visible_matches, self.ast_grep_cmd, self._native_timeout(), inventory=inventory
                )
            except FrameProbeError as exc:
                # Retain every unsuppressed candidate and fail the scan explicitly.
                frame_error = f"FRAME-3 importer verification incomplete: {exc}"
        if any(m.get("ruleId", "").startswith("frame-5-") for m in visible_matches):
            from .cache_partition import filter_partitioned
            for index, item in enumerate(visible_matches):
                if item.get("ruleId", "").startswith("frame-5-") and "_spool_offset" in item:
                    match_spool.seek(item["_spool_offset"])
                    visible_matches[index] = json.loads(match_spool.readline())
            visible_matches = filter_partitioned(visible_matches, self.ast_grep_cmd, self._native_timeout())
        total = len(visible_matches)
        for idx, match_item in enumerate(visible_matches, start=1):
            if '_spool_offset' in match_item:
                match_spool.seek(match_item['_spool_offset'])
                match_item=json.loads(match_spool.readline())
            rule_id = match_item.get("ruleId", "")
            rule_doc = self.catalog.get(rule_id, {
                "id": rule_id,
                "founderImpact": match_item.get("message", "Defect detected"),
                "severity": "CRITICAL"
            })

            stage = match_item.get('verification', {}).get('stage')
            if stage in ('class-b-local-exception', 'strict-defensive-policy'):
                from .exception_verifier import diagnostic_rule
                rule_doc = diagnostic_rule(rule_doc, policy_warning=stage == 'strict-defensive-policy')
            elif stage == 'same-file-listener-exception':
                from .listener_flow import diagnostic_rule
                rule_doc = diagnostic_rule(rule_doc, match_item['verification'])
            elif stage == 'provider-stream-error-ownership':
                from .provider_ownership import diagnostic_rule
                rule_doc = diagnostic_rule(rule_doc, match_item['verification'])
            elif stage == 'provider-stream-input-ownership':
                from .provider_input_ownership import diagnostic_rule
                rule_doc = diagnostic_rule(rule_doc, match_item['verification'])
            elif stage == 'async-helper-failure-ownership':
                from .async_helper_failures import diagnostic_rule
                rule_doc = diagnostic_rule(rule_doc, match_item['verification'])
            elif stage == 'node-read-chain-failure-ownership':
                from .read_chain_failures import diagnostic_rule
                rule_doc = diagnostic_rule(rule_doc, match_item['verification'])
            elif stage == 'node-child-spawn-error-ownership':
                from .child_spawn_failures import diagnostic_rule
                rule_doc = diagnostic_rule(rule_doc, match_item['verification'])
            elif stage == 'python-live-mapping-view':
                from .mapping_mutations import diagnostic_rule
                rule_doc = diagnostic_rule(rule_doc, match_item['verification'])
            elif stage == 'python-exception-disjunction':
                from .exception_disjunctions import diagnostic_rule
                rule_doc = diagnostic_rule(rule_doc, match_item['verification'])
            elif stage == 'python-commonprefix-containment':
                from .path_containment import diagnostic_rule
                rule_doc = diagnostic_rule(rule_doc, match_item['verification'])
            elif stage == 'node-timing-safe-equal-length':
                from .timing_safe_equal_length import diagnostic_rule
                rule_doc = diagnostic_rule(rule_doc, match_item['verification'])
            elif stage == 'python-subprocess-pipe-deadlock':
                from .subprocess_pipe_deadlock import diagnostic_rule
                rule_doc = diagnostic_rule(rule_doc, match_item['verification'])
            elif stage == 'python-re-positional-flags':
                from .re_positional_flags import diagnostic_rule
                rule_doc = diagnostic_rule(rule_doc, match_item['verification'])
            packet = format_diagnostic_packet(match_item, rule_doc)
            alert = format_terminal_alert(match_item, rule_doc, index=idx, total=total)
            matches.append(DefectMatch(
                match_data=match_item,
                rule_data=rule_doc,
                diagnostic_packet=packet,
                terminal_alert=alert
            ))

        elapsed = (time.perf_counter() - start_time) * 1000
        match_spool.close()
        errors = []
        if disjunction_errors:
            errors.append('Python exception-disjunction verification incomplete: ' + '; '.join(disjunction_errors))
        if frame_error:
            errors.append(frame_error)
        if mapping_errors:
            errors.append('Python mapping verification incomplete: ' + '; '.join(mapping_errors))
        if containment_errors:
            errors.append('Python path-containment verification incomplete: ' + '; '.join(containment_errors))
        if yaml_loader_errors:
            errors.append('Python YAML loader verification incomplete: ' + '; '.join(yaml_loader_errors))
        if class_b_errors:
            errors.append("Class B exception verification incomplete: " + "; ".join(class_b_errors))
        if ownership_errors:
            for family, warnings in sorted(ownership_errors.items()):
                errors.append(f"{family} ownership verification incomplete: " + "; ".join(warnings))
        if all_skipped and not (class_b_errors or ownership_errors):
            errors.append("Source verification incomplete; see skippedFiles")
        return ScanResult(
            matches=matches,
            targets=original_targets,
            elapsed_ms=elapsed,
            scope_excluded_files=excluded,
            rule_suppressed_findings=max(0, len(deduped_raw_matches) - total - containment_dropped - disjunction_dropped - yaml_loader_dropped),
            error_message="; ".join(errors) or None,
            skipped_files=all_skipped
        )

    @staticmethod
    def discover_diff(target_dir: Path | str = ".") -> DiffTargets:
        """
        Scan only modified/staged/untracked files using NUL-delimited git porcelain status.
        Does NOT silently fall back to full repository scan on Git errors.
        Detects unmerged conflicts before scanning.
        """
        start_time = time.perf_counter()
        target_path = Path(target_dir)
        try:target_path=checked_target(target_dir)
        except (OSError,ValueError) as error:
            return DiffTargets(target=target_path,error_message=f'Filesystem discovery refused: {error}')

        # 1. Discover actual git worktree root
        try:
            root_res = subprocess.run(
                [*bounded_git_command(), "rev-parse", "--show-toplevel"],
                cwd=str(target_path),
                capture_output=True,
                text=True,
                timeout=10.0,
                check=True
            )
            repo_root = Path(root_res.stdout.strip()).resolve()
        except Exception:
            elapsed = (time.perf_counter() - start_time) * 1000
            return DiffTargets(
                target=target_path,
                elapsed_ms=elapsed,
                error_message=f"Target directory is not a Git repository: {target_path}. Use 'zeronit scan <path>' instead."
            )

        try:
            if not target_path.is_relative_to(repo_root):raise OSError('Target is outside the Git worktree boundary')
            check_git_tree(repo_root)
        except (OSError,ValueError) as error:
            return DiffTargets(target=target_path,error_message=f'Filesystem discovery refused: {error}')

        # 2. Run git status porcelain-v1 -z with untracked-files=all
        try:
            raw_bytes = read_git_output(["status", "--porcelain=v1", "-z", "--untracked-files=all"], repo_root)
        except Exception as e:
            elapsed = (time.perf_counter() - start_time) * 1000
            return DiffTargets(
                target=target_path,
                elapsed_ms=elapsed,
                error_message=f"Git status failed: {e}"
            )

        # 3. Parse NUL-delimited entries losslessly
        tokens = raw_bytes.split(b"\0")
        changed_files: List[Path] = []
        idx = 0

        while idx < len(tokens):
            token = tokens[idx]
            if not token:
                idx += 1
                continue

            # Record is XY PATH
            if len(token) < 3:
                idx += 1
                continue

            status_code = token[:2].decode("ascii", errors="replace")
            path_bytes = token[3:]
            file_rel_path = path_bytes.decode("utf-8", errors="replace")

            # Check unmerged conflict states
            if status_code in UNMERGED_GIT_STATES:
                elapsed = (time.perf_counter() - start_time) * 1000
                return DiffTargets(
                    target=target_path,
                    elapsed_ms=elapsed,
                    error_message=f"Git repository contains unmerged conflict states ({status_code} {file_rel_path}). Resolve merge conflicts before scanning."
                )

            # Handle rename / copy (requires reading next NUL token for destination/source)
            if status_code.startswith(("R", "C")):
                idx += 1
                if idx < len(tokens):
                    # Next token is orig path; destination is file_rel_path
                    pass

            try:full_file=normal_path(repo_root/file_rel_path)
            except OSError as error:return DiffTargets(target=target_path,error_message=str(error))

            # Ensure file is inside requested target_path subtree
            try:
                full_file.relative_to(target_path)
                in_subtree = True
            except ValueError:
                in_subtree = False

            if in_subtree and full_file.name.endswith(SUPPORTED_EXTENSIONS):
                try:check_entry(full_file,repo_root)
                except FileNotFoundError:pass
                except OSError as error:return DiffTargets(target=target_path,error_message=str(error))
                else:
                    if full_file.is_file():changed_files.append(full_file)

            idx += 1

        return DiffTargets(target=target_path,paths=changed_files,
                           elapsed_ms=(time.perf_counter()-start_time)*1000)

    def scan_diff(self, target_dir: Path | str = ".", *, discovery: DiffTargets | None = None) -> ScanResult:
        try:target_path=checked_target(target_dir)
        except (OSError,ValueError) as error:
            return ScanResult(targets=[str(target_dir)],error_message=f'Filesystem discovery refused: {error}')
        if discovery is None or discovery.target!=target_path:
            discovery=self.discover_diff(target_path)
        if discovery.error_message:
            return ScanResult(targets=[str(target_path)],error_message=discovery.error_message,elapsed_ms=discovery.elapsed_ms)
        if not discovery.paths:
            return ScanResult(targets=['git diff (0 changed supported files)'],elapsed_ms=discovery.elapsed_ms)
        result=self.scan_paths(discovery.paths,scope_root=target_path)
        result.elapsed_ms+=discovery.elapsed_ms
        return result

    def scan_snippet(self, code: str, language: str = "typescript") -> ScanResult:
        """Scan a single raw code snippet in memory."""
        extensions = {"python": ".py", "typescript": ".ts", "tsx": ".tsx",
                      "javascript": ".js", "jsx": ".jsx", "ruby": ".rb"}
        try:
            ext = extensions[language.lower()]
        except KeyError as exc:
            raise ValueError(f"Unsupported snippet language: {language}") from exc
        with tempfile.TemporaryDirectory() as td:
            temp_file = Path(td) / f"snippet{ext}"
            temp_file.write_text(code, encoding="utf-8")
            return self.scan_paths([temp_file])
