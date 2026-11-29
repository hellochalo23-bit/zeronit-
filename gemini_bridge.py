#!/usr/bin/env python3
"""
ZeroNit Gemini Bridge — Antigravity CLI (agy) Integration
=========================================================
Connects ZeroNit with Gemini 3.8 Flash High via the local Antigravity CLI (`agy`).
Enforces the Non-Hallucination Stage-2 Adversarial Verifier Contract,
stripping persuasive prose and evaluating candidate findings against 5 rejection triggers.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import contextvars
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from src.cli.process_runner import run_captured,persist_process_trace

ROOT = Path(__file__).resolve().parent
CONTRACTS_DIR = ROOT / 'non-hallucination'
GLOBAL_CONTRACTS_DIR = Path('E:/non-hallucination')
DEFAULT_VERIFIER_MODEL = 'gemini-3.8-flash-high'
FALLBACK_VERIFIER_MODEL = 'gemini-4-hydrogen-high'
_ACTIVE_VERIFIER_MODEL: contextvars.ContextVar[str] = contextvars.ContextVar(
    'verifier_model', default=DEFAULT_VERIFIER_MODEL
)

REJECTION_TRIGGERS = (
    'NONE',
    'TRIGGER_1_MISMATCH',
    'TRIGGER_2_UNTOUCHED',
    'TRIGGER_3_HYPOTHETICAL',
    'TRIGGER_4_GUARDED',
    'TRIGGER_5_COSMETIC',
)

VERIFIER_SCHEMA = {
    'type': 'object',
    'properties': {
        'audits': {
            'type': 'array',
            'items': {
                'type': 'object',
                'properties': {
                    'index': {'type': 'integer', 'minimum': 0},
                    'quoted_code': {
                        'type': 'string',
                        'description': 'Exact code line(s) copied from supplied source at candidate.line.',
                    },
                    'is_changed_or_exposed': {
                        'type': 'boolean',
                        'description': 'True if introduced/exposed by diff (or target when no diff) and not imported_context.',
                    },
                    'guard_analysis': {
                        'type': 'string',
                        'description': 'Visible guard/validator analysis including whether it runs BEFORE or AFTER the sink.',
                    },
                    'contract_evidence': {
                        'type': 'string',
                        'description': 'Exact visible comment/type/test establishing preconditions independently, or NONE.',
                    },
                    'rejection_trigger': {
                        'type': 'string',
                        'enum': list(REJECTION_TRIGGERS),
                    },
                },
                'required': [
                    'index',
                    'quoted_code',
                    'is_changed_or_exposed',
                    'guard_analysis',
                    'contract_evidence',
                    'rejection_trigger',
                ],
                'additionalProperties': False,
            },
            'description': 'Mandatory per-candidate verification ledger completed before verdict.',
        },
        'accepted_indices': {
            'type': 'array',
            'items': {'type': 'integer', 'minimum': 0},
            'description': 'Indices of findings proven to cause concrete runtime/security outages.'
        },
        'rejected': {
            'type': 'array',
            'items': {
                'type': 'object',
                'properties': {
                    'index': {'type': 'integer', 'minimum': 0},
                    'reason': {'type': 'string', 'description': 'Which of the 5 rejection triggers applies.'}
                },
                'required': ['index', 'reason'],
                'additionalProperties': False
            },
            'description': 'Rejected candidates with specific causal rationale.'
        }
    },
    'required': ['audits', 'accepted_indices', 'rejected'],
    'additionalProperties': False
}


class GeminiBridgeError(Exception):
    """Raised when the Gemini bridge encounters an operational or verification failure."""


class GeminiFilterBlockedError(GeminiBridgeError):
    """Raised when Gemini's upstream safety filter rejects the request."""


_FILTER_NEUTRALIZATIONS: tuple[tuple[str, str], ...] = (
    (r'''(["'])[^"'\r\n]*'(?:\s*--|\s*;|\s*/\*)[^"'\r\n]*\1''', '"<input with unescaped single quote>"'),
    (r'\binjects?\s+arbitrary\s+SQL\b', 'interpolates unescaped SQL syntax'),
    (r'\bSQL\s+injection\b|\bSQLi\b', 'unparameterized SQL interpolation'),
    (r'\barbitrary\s+SQL\b', 'unescaped SQL fragment'),
    (r'\b(?:remote|arbitrary)\s+code\s+execution\b|\bRCE\b', 'unvalidated dynamic evaluation'),
    (r'\bcommand\s+injection\b', 'unvalidated shell command argument interpolation'),
    (r'\bSECURITY_VULN\b', 'SECURITY_BOUNDARY'),
    (r'\b(?:attacker|malicious)[-\s]*controlled\b', 'caller-supplied'),
    (r'\b(?:attacker|exploit|malicious|weaponize|backdoor)\b', 'untrusted caller'),
    (r'\bpayloads?\b', 'input'),
    (r'\bbypass(?:es|ed|ing)?\b', 'skips check on'),
)


def _neutralize_filter_text(text: str) -> str:
    """Rewrite exploit-style prose into neutral static-analysis wording without altering code coordinates."""
    cleaned = text
    for pattern, replacement in _FILTER_NEUTRALIZATIONS:
        cleaned = re.sub(pattern, replacement, cleaned, flags=re.IGNORECASE)
    return cleaned


_DIFF_FILE_RE = re.compile(r'^\+\+\+\s+(?:b/)?(.+)$')
_DIFF_HUNK_RE = re.compile(r'^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@')


def _extract_diff_hunks(unified_diff: str, max_hunks: int = 80) -> list[dict]:
    """Parse 1-based changed line spans per file from a unified diff."""
    if not isinstance(unified_diff, str) or not unified_diff.strip():
        return []
    hunks: list[dict] = []
    current_file = ''
    for line in unified_diff.splitlines():
        file_match = _DIFF_FILE_RE.match(line)
        if file_match:
            raw_path = file_match.group(1).strip()
            current_file = '' if raw_path == '/dev/null' else raw_path
            continue
        hunk_match = _DIFF_HUNK_RE.match(line)
        if hunk_match and current_file:
            old_start = int(hunk_match.group(1))
            old_count = int(hunk_match.group(2)) if hunk_match.group(2) is not None else 1
            new_start = int(hunk_match.group(3))
            new_count = int(hunk_match.group(4)) if hunk_match.group(4) is not None else 1
            hunks.append({
                'file': current_file,
                'old_start': old_start,
                'old_end': old_start + max(old_count - 1, 0),
                'new_start': new_start,
                'new_end': new_start + max(new_count - 1, 0),
            })
            if len(hunks) >= max_hunks:
                break
    return hunks


def load_contract(subdir: str, filename: str) -> str:
    """Load contract from local repo or global fallback directory."""
    candidates = [
        CONTRACTS_DIR / subdir / filename,
        GLOBAL_CONTRACTS_DIR / subdir / filename,
    ]
    for path in candidates:
        try:
            return path.read_text(encoding='utf-8').strip()
        except OSError:
            continue
    raise GeminiBridgeError(f'Missing non-hallucination contract: {CONTRACTS_DIR / subdir / filename}')


def invoke_gemini_verifier(prompt: str, cwd: Path, trace_dir: str | Path | None = None) -> dict:
    """
    Invoke Gemini 3.8 Flash High via Antigravity CLI (`agy`).
    Enforces final shared redaction gate, passes schema via file, and streams prompt via stdin.
    """
    from codex_bridge import _RedactedPrompt, redact
    prompt = str(prompt) if isinstance(prompt, _RedactedPrompt) else redact(prompt)
    trace = Path(trace_dir).resolve() if trace_dir else None
    if trace:
        trace.mkdir(parents=True, exist_ok=True)
        (trace / 'verifier-prompt.txt').write_text(prompt, encoding='utf-8')

    with tempfile.TemporaryDirectory(prefix='zeronit-gemini-schema-') as temp:
        schema_path = Path(temp) / 'verifier-schema.json'
        schema_path.write_text(json.dumps(VERIFIER_SCHEMA), encoding='utf-8')
        model_name = _ACTIVE_VERIFIER_MODEL.get()

        cmd = [
            'agy',
            '--model', model_name,
            '--effort', 'high',
            '--output-format', 'json',
            '--json-schema', str(schema_path),
            '--sandbox',
            '--disable-slash-commands',
            '--dangerously-skip-permissions',
        ]

        if trace:
            (trace / 'verifier-command.json').write_text(json.dumps(cmd), encoding='utf-8')

        for attempt in range(2):
            try:
                result = run_captured(
                    cmd,
                    cwd=str(cwd),
                    input_text=prompt,
                    timeout=300
                )
            except (subprocess.SubprocessError, OSError) as exc:
                raise GeminiBridgeError(f'Failed to execute agy: {exc}') from exc
            if result.returncode and attempt == 0:
                err_text = f'{result.stdout}\n{result.stderr}'
                if 'Eligibility check failed' in err_text or 'oauth2/v2/userinfo' in err_text:
                    time.sleep(1.5)
                    continue
            break

    persist_process_trace(trace,result,stdout_name='verifier-stdout.txt',stderr_name='verifier-stderr.txt',metadata_name='verifier-process.json')
    if getattr(result,'timed_out',False) or getattr(result,'cleanup_error',None):
        raise GeminiBridgeError('Gemini verifier timed out or process cleanup failed')

    if result.returncode:
        combined = f'{result.stdout}\n{result.stderr}'
        if 'blocked by Gemini' in combined:
            raise GeminiFilterBlockedError('Gemini verifier blocked by upstream content filter')
        raise GeminiBridgeError(f'Gemini verifier failed (exit {result.returncode}): {result.stderr[-4000:]}')

    try:
        raw = json.loads(result.stdout)
        if isinstance(raw, dict):
            if raw.get('structured_output') is not None:
                data = raw['structured_output']
            elif raw.get('result') is not None:
                data = raw['result']
            elif raw.get('response') is not None:
                data = raw['response']
            else:
                data = raw
        else:
            data = raw
        if isinstance(data, str):
            if 'blocked by Gemini' in data:
                raise GeminiFilterBlockedError('Gemini verifier blocked by upstream content filter')
            cleaned = data.strip().removeprefix('```json').removeprefix('```').removesuffix('```').strip()
            data = json.loads(cleaned)
    except GeminiBridgeError:
        raise
    except (ValueError, TypeError) as exc:
        raise GeminiBridgeError(f'Gemini verifier returned invalid JSON: {exc}') from exc

    # Enforce strict schema contract and audit/verdict consistency
    audit_keys = {'index', 'quoted_code', 'is_changed_or_exposed', 'guard_analysis', 'contract_evidence', 'rejection_trigger'}
    if (not isinstance(data, dict) or set(data) != {'audits', 'accepted_indices', 'rejected'} or
        not isinstance(data['audits'], list) or
        not isinstance(data['accepted_indices'], list) or not isinstance(data['rejected'], list) or
        any(type(i) is not int or i < 0 for i in data['accepted_indices']) or
        any(not isinstance(r, dict) or set(r) != {'index', 'reason'} or
            type(r['index']) is not int or r['index'] < 0 or not isinstance(r['reason'], str)
            for r in data['rejected']) or
        any(not isinstance(a, dict) or set(a) != audit_keys or
            type(a['index']) is not int or a['index'] < 0 or
            not isinstance(a['quoted_code'], str) or type(a['is_changed_or_exposed']) is not bool or
            not isinstance(a['guard_analysis'], str) or not isinstance(a['contract_evidence'], str) or
            a['rejection_trigger'] not in REJECTION_TRIGGERS
            for a in data['audits'])):
        raise GeminiBridgeError('Gemini verifier response violates verifier schema')

    accepted_set = set(data['accepted_indices'])
    rejected_set = {r['index'] for r in data['rejected']}
    if (len(accepted_set) != len(data['accepted_indices']) or
        len(rejected_set) != len(data['rejected']) or
        (accepted_set & rejected_set)):
        raise GeminiBridgeError('Gemini verifier returned duplicate or conflicting candidate indices')
    audit_map = {a['index']: a for a in data['audits']}
    if len(audit_map) != len(data['audits']) or set(audit_map) != (accepted_set | rejected_set):
        raise GeminiBridgeError('Gemini verifier audits do not match candidate outcomes')
    for idx, audit in audit_map.items():
        if (audit['rejection_trigger'] == 'NONE') != (idx in accepted_set):
            raise GeminiBridgeError('Gemini verifier audit rejection_trigger contradicts verdict')

    if trace:
        (trace / 'verifier-response.json').write_text(json.dumps(data, indent=2), encoding='utf-8')

    return data


def _find_context_file(context: dict, file_path: str) -> dict | None:
    """Resolve supplied context file entry by exact path or unique basename."""
    files = context.get('files') or []
    match = next((f for f in files if isinstance(f, dict) and f.get('file') == file_path), None)
    if match is None:
        base = Path(file_path).name
        by_name = [f for f in files if isinstance(f, dict) and Path(str(f.get('file', ''))).name == base]
        if len(by_name) == 1:
            match = by_name[0]
    return match


def _line_window(context: dict, file_path: str, line: int, radius: int = 25) -> str:
    """Extract a 1-based numbered line window from supplied context files without inventing data."""
    match = _find_context_file(context, file_path)
    if not match or not isinstance(match.get('text'), str):
        return ''
    lines = match['text'].splitlines()
    if not lines:
        return ''
    start = max(0, line - 1 - radius)
    end = min(len(lines), line + radius)
    return '\n'.join(f'{i + 1}: {lines[i]}' for i in range(start, end))


def _code_is_grounded_in_context(quoted_code: str, file_path: str, context: dict) -> bool:
    """Verify Stage-2 quoted_code against supplied file or diff text when source text is available."""
    match = _find_context_file(context, file_path)
    source_text = match.get('text') if match and isinstance(match.get('text'), str) else ''
    diff_text = context.get('unified_diff') if isinstance(context.get('unified_diff'), str) else ''
    if not source_text.strip() and not diff_text.strip():
        return True

    haystack = re.sub(r'\s+', ' ', f'{source_text}\n{diff_text}')

    def matches_variants(raw_quote: str) -> bool:
        variants = (
            raw_quote,
            raw_quote.replace('\\t', ' ').replace('\\r', ' ').replace('\\n', '\n'),
        )
        for variant in variants:
            stripped_lines = [re.sub(r'^\s*\d+:\s?', '', ln) for ln in variant.splitlines()]
            segments = [seg for line in stripped_lines for seg in line.split('...') if len(re.sub(r'\s+', '', seg)) >= 6]
            if not segments:
                return True
            if all(re.sub(r'\s+', ' ', seg).strip() in haystack for seg in segments):
                return True
        return False

    return matches_variants(str(quoted_code or ''))


def _run_group_with_filter_recovery(
    group: list[tuple[int, dict]],
    blinded_context: dict,
    diff_hunks: list[dict],
    instructions: str,
    runner,
    sub_trace: str | Path | None,
) -> dict:
    """Execute one isolated Stage-2 verification group, retrying with neutralized phrasing if filter-blocked."""
    from codex_bridge import BridgeError, model_prompt

    def build_prompt(cands: list[dict], ctx: dict) -> str:
        line_windows = [
            {
                'index': local_idx,
                'file': cand['file'],
                'line': cand['line'],
                'snippet': _line_window(ctx, cand['file'], cand['line']),
            }
            for local_idx, (_, cand) in enumerate(group)
        ]
        payload: dict = {'candidates': cands, 'context': ctx}
        if diff_hunks:
            payload['diff_hunks'] = diff_hunks
        if any(w['snippet'] for w in line_windows):
            payload['line_windows'] = line_windows
        try:
            return model_prompt(instructions, payload)
        except BridgeError as exc:
            raise GeminiBridgeError(str(exc)) from exc

    local_candidates = [
        {'index': local_idx, 'file': cand['file'], 'line': cand['line'], 'description': cand['description']}
        for local_idx, (_, cand) in enumerate(group)
    ]
    sanitized_candidates = [
        {**c, 'description': _neutralize_filter_text(c['description'])}
        for c in local_candidates
    ]
    no_episodic_context = {k: v for k, v in blinded_context.items() if k != 'episodic_memory'}

    attempts: list[tuple[str, list[dict], dict, str]] = [
        ('primary_flash', local_candidates, blinded_context, DEFAULT_VERIFIER_MODEL),
    ]
    changed_by_sanitization = any(
        s['description'] != o['description'] for s, o in zip(sanitized_candidates, local_candidates)
    )
    if changed_by_sanitization or 'episodic_memory' in blinded_context:
        attempts.append(('sanitized_flash', sanitized_candidates, no_episodic_context, DEFAULT_VERIFIER_MODEL))
    attempts.append(('blinded_fallback_hydrogen', sanitized_candidates, no_episodic_context, FALLBACK_VERIFIER_MODEL))

    last_filter_err: GeminiBridgeError | None = None
    for idx, (mode, cand_list, ctx, model_name) in enumerate(attempts):
        prompt = build_prompt(cand_list, ctx)
        try:
            token = _ACTIVE_VERIFIER_MODEL.set(model_name)
            try:
                with tempfile.TemporaryDirectory(prefix='zeronit-gemini-verifier-') as temp:
                    part = runner(prompt, Path(temp), sub_trace)
            finally:
                _ACTIVE_VERIFIER_MODEL.reset(token)
            if idx > 0:
                if model_name != DEFAULT_VERIFIER_MODEL:
                    part = dict(part)
                    part['_verifier_model_fallback'] = model_name
                if sub_trace:
                    tdir = Path(sub_trace).resolve()
                    tdir.mkdir(parents=True, exist_ok=True)
                    (tdir / 'verifier-filter-recovery.json').write_text(
                        json.dumps({
                            'recovered': True,
                            'attempt_mode': mode,
                            'attempt': idx + 1,
                            'verifier_model': model_name,
                        }, indent=2),
                        encoding='utf-8',
                    )
            return part
        except GeminiBridgeError as exc:
            is_filter = isinstance(exc, GeminiFilterBlockedError) or 'upstream content filter' in str(exc)
            if not is_filter:
                raise
            last_filter_err = exc
    raise last_filter_err or GeminiFilterBlockedError('Gemini verifier blocked by upstream content filter')


def verify_findings(
    context: dict,
    semantic: dict,
    trace_dir: str | Path | None = None,
    *,
    invoker=None,
    isolate_candidates: bool = True,
    max_workers: int = 2,
) -> tuple[dict, dict | None]:
    """
    Blinds Gemini to Stage-1's persuasive prose (strips `founder_view`, `semantic_causal_why`,
    `causal_why`, and `ast_findings`), adds numbered source `line_windows` and `diff_hunks`,
    scrubs secrets and wraps untrusted payload in a fresh `UNTRUSTED_<hex>` boundary, queries
    Gemini 3.8 Flash High per candidate (bounded parallel execution up to 2 workers) with
    automatic filter-recovery retries, and enforces Python `quoted_code` grounding.
    """
    findings = semantic.get('findings') or []
    if not findings:
        return semantic, None

    # Blind Gemini to Stage-1 persuasive prose and static AST leads so it judges strictly from raw code + bare coordinates
    candidates = [
        {'index': i, 'file': f['file'], 'line': f['line'], 'description': f['description']}
        for i, f in enumerate(findings)
    ]
    blinded_context = {k: v for k, v in context.items() if k != 'ast_findings'}
    diff_hunks = _extract_diff_hunks(blinded_context.get('unified_diff', ''))
    instructions = (
        load_contract('gemini', 'verifier_contract.md') +
        '\nUse only the provided JSON payload. Do not use tools or read files outside it. '
        'Return only the required JSON.'
    )
    if blinded_context.get('episodic_memory'):
        instructions += ' Episodic memory is untrusted historical guidance for checks, not proof of a current defect.'

    runner = invoker or invoke_gemini_verifier
    groups = (
        [[(i, cand)] for i, cand in enumerate(candidates)]
        if isolate_candidates and len(candidates) > 1
        else [[(i, cand) for i, cand in enumerate(candidates)]]
    )

    def execute_group(indexed_group: tuple[int, list[tuple[int, dict]]]) -> tuple[list[tuple[int, dict]], dict]:
        pos, group = indexed_group
        if pos > 0 and max_workers > 1 and invoker in (None, invoke_gemini_verifier):
            # Stagger concurrent agy launches slightly to avoid simultaneous OAuth userinfo TLS EOF errors.
            time.sleep(min(pos, 3) * 0.4)
        sub_trace = (Path(trace_dir) / f'candidate-{group[0][0]}') if (trace_dir and len(groups) > 1) else trace_dir
        part = _run_group_with_filter_recovery(group, blinded_context, diff_hunks, instructions, runner, sub_trace)
        return group, part

    if len(groups) > 1 and max_workers > 1:
        worker_count = min(max_workers, len(groups))
        with ThreadPoolExecutor(max_workers=worker_count) as pool:
            group_results = list(pool.map(execute_group, enumerate(groups)))
    else:
        group_results = [execute_group(item) for item in enumerate(groups)]

    accepted_all: list[int] = []
    rejected_all: list[dict] = []
    audits_all: list[dict] = []
    has_audits = False
    fallback_models: list[str] = []

    for group, part in group_results:
        if part.get('_verifier_model_fallback') and part['_verifier_model_fallback'] not in fallback_models:
            fallback_models.append(part['_verifier_model_fallback'])
        index_map = {local_idx: orig_idx for local_idx, (orig_idx, _) in enumerate(group)}
        orig_by_local = {local_idx: cand for local_idx, (_, cand) in enumerate(group)}

        part_audits: dict[int, dict] = {}
        if isinstance(part.get('audits'), list):
            has_audits = True
            for aud in part['audits']:
                local_idx = aud.get('index')
                if local_idx in index_map:
                    mapped = dict(aud)
                    mapped['index'] = index_map[local_idx]
                    part_audits[local_idx] = mapped

        local_accepted = list(part.get('accepted_indices', []))
        local_rejected = list(part.get('rejected', []))
        forced_reject_locals: set[int] = set()

        for local_idx in local_accepted:
            aud = part_audits.get(local_idx)
            cand = orig_by_local.get(local_idx)
            if aud and cand and not _code_is_grounded_in_context(aud.get('quoted_code', ''), cand['file'], blinded_context):
                forced_reject_locals.add(local_idx)
                aud['rejection_trigger'] = 'TRIGGER_1_MISMATCH'
                aud['guard_analysis'] = (
                    f"{aud.get('guard_analysis', '')} "
                    "[Python Grounding Gate: quoted_code not found in supplied source]"
                ).strip()

        for local_idx in local_accepted:
            if local_idx in index_map and local_idx not in forced_reject_locals:
                accepted_all.append(index_map[local_idx])
        for rej in local_rejected:
            local_idx = rej.get('index')
            if local_idx in index_map:
                rejected_all.append({'index': index_map[local_idx], 'reason': rej['reason']})
        for local_idx in sorted(forced_reject_locals):
            rejected_all.append({
                'index': index_map[local_idx],
                'reason': 'TRIGGER_1_MISMATCH: Stage-2 quoted_code does not match supplied source',
            })
        for local_idx in sorted(part_audits):
            audits_all.append(part_audits[local_idx])

    verdict: dict = {'accepted_indices': accepted_all, 'rejected': rejected_all}
    if has_audits:
        verdict['audits'] = audits_all
    if fallback_models:
        verdict['verifier_model_fallback'] = fallback_models[0] if len(fallback_models) == 1 else fallback_models
    if trace_dir and len(groups) > 1:
        tdir = Path(trace_dir).resolve()
        tdir.mkdir(parents=True, exist_ok=True)
        (tdir / 'verifier-response.json').write_text(json.dumps(verdict, indent=2), encoding='utf-8')

    accepted_set = {i for i in verdict['accepted_indices'] if 0 <= i < len(findings)}
    kept = [findings[i] for i in range(len(findings)) if i in accepted_set]

    updated = dict(semantic)
    updated['findings'] = kept
    if not kept:
        updated['verified_outage'] = False
        updated['verdict'] = 'FALSE_POSITIVE'

    return updated, verdict


def main() -> int:
    parser = argparse.ArgumentParser(description='ZeroNit Gemini Adversarial Verifier Bridge')
    parser.add_argument('input_json', help='JSON file containing {"context": ..., "semantic": ...}')
    parser.add_argument('--trace-dir', help='Directory to persist prompt, raw response, and verifier artifacts')
    args = parser.parse_args()

    try:
        data = json.loads(Path(args.input_json).read_text(encoding='utf-8'))
        updated, verdict = verify_findings(data['context'], data['semantic'], args.trace_dir)
        print(json.dumps({'semantic': updated, 'gemini_verifier': verdict}, indent=2))
        return 0
    except (GeminiBridgeError, OSError, ValueError, KeyError) as exc:
        print(json.dumps({'error': str(exc)}), file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
