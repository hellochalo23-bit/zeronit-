"""CodeRabbit parity helpers: .coderabbit.yaml adapter, zero-token diff secret gate, PR Markdown & SARIF 2.1.0."""

from __future__ import annotations

from fnmatch import fnmatchcase
import logging
from pathlib import Path
import re
from typing import Any

import yaml

from .filesystem_boundary import BoundaryError, check_policies
from .review_state import (
    collect_semantic_findings as _collect_semantic_findings,
    review_summary,
)

LOGGER = logging.getLogger(__name__)

_CODERABBIT_FILENAMES = (".coderabbit.yaml", ".coderabbit.yml")
_DIFF_TARGET_RE = re.compile(r"^\+\+\+\s+(?:b/)?(.+)$")
_DIFF_HUNK_RE = re.compile(r"^@@\s+-\d+(?:,\d+)?\s+\+(\d+)(?:,\d+)?\s+@@")

_SECRET_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("SEC-SECRET-PRIVATE-KEY", "Private key header detected in added code",
     re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")),
    ("SEC-SECRET-OPENAI", "OpenAI-style API key detected in added code",
     re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("SEC-SECRET-GITHUB", "GitHub personal access token detected in added code",
     re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("SEC-SECRET-AWS", "AWS access key ID detected in added code",
     re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("SEC-SECRET-GCP", "Google Cloud API key detected in added code",
     re.compile(r"\bAIza[A-Za-z0-9_-]{30,}\b")),
    ("SEC-SECRET-SLACK", "Slack token detected in added code",
     re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("SEC-SECRET-DB-URI", "Database URI with embedded password detected in added code",
     re.compile(r"""(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/"']+:[^@\s/"']+@""")),
)

_PLACEHOLDER_MARKERS = (
    "example",
    "placeholder",
    "dummy",
    "fake",
    "redacted_secret",
    "changeme",
    "your_api_key",
    "your-api-key",
    "<token>",
    "xxxx",
)


def _is_placeholder_secret(matched_text: str) -> bool:
    lower = matched_text.lower()
    if any(marker in lower for marker in _PLACEHOLDER_MARKERS):
        return True
    # Also ignore low-variety repeated chars like '000000000000' or 'aaaaaaaaaaaa'
    body = re.sub(r"^(?:gh[pousr]_|github_pat_|sk-(?:proj-)?|akia|asia|aiza|xox[baprs]-)", "", lower)
    return len(set(body)) <= 4 and len(body) >= 12


def _mask_secret(raw: str) -> str:
    if len(raw) <= 10:
        return "***"
    return f"{raw[:4]}...{raw[-3:]}"


def _scrub_instruction_text(text: str) -> str:
    try:
        from codex_bridge import redact
        return redact(text)
    except Exception:
        return text


def load_coderabbit_config(root: Path) -> dict[str, Any]:
    """Safely load optional .coderabbit.yaml/.coderabbit.yml inside repository root."""
    root_path = Path(root).resolve()
    try:
        check_policies(root_path)
    except BoundaryError:
        raise
    except OSError as exc:
        LOGGER.warning("Policy boundary check failed for %s: %s", root_path, exc)
        return {}

    for name in _CODERABBIT_FILENAMES:
        cfg = root_path / name
        if not cfg.is_file():
            continue
        try:
            resolved = cfg.resolve(strict=True)
            if resolved.parent != root_path:
                raise ValueError("CodeRabbit config must resolve inside workspace root")
            parsed = yaml.safe_load(resolved.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError, yaml.YAMLError) as exc:
            LOGGER.warning("Could not parse %s: %s", cfg, exc)
            return {}
        if not isinstance(parsed, dict):
            return {}

        reviews = parsed.get("reviews") if isinstance(parsed.get("reviews"), dict) else {}
        profile = str(reviews.get("profile") or "assertive").strip().lower()
        if profile not in ("chill", "assertive"):
            profile = "assertive"

        raw_filters = reviews.get("path_filters") if isinstance(reviews.get("path_filters"), list) else []
        path_filters = [str(x).strip() for x in raw_filters if isinstance(x, str) and str(x).strip()]

        raw_inst = reviews.get("path_instructions") if isinstance(reviews.get("path_instructions"), list) else []
        path_instructions = []
        for entry in raw_inst[:20]:
            if not isinstance(entry, dict):
                continue
            p_glob = str(entry.get("path") or "").strip()
            inst = str(entry.get("instructions") or "").strip()
            if p_glob and inst:
                path_instructions.append({
                    "path": p_glob,
                    "instructions": _scrub_instruction_text(inst[:500]),
                })

        auto_rev = reviews.get("auto_review") if isinstance(reviews.get("auto_review"), dict) else {}
        base_branches = [
            str(b).strip()
            for b in (auto_rev.get("base_branches") or [])
            if isinstance(b, str) and str(b).strip()
        ]
        return {
            "source_file": name,
            "profile": profile,
            "path_filters": path_filters,
            "path_instructions": path_instructions,
            "auto_review_base_branches": base_branches,
        }
    return {}


def filter_paths_with_coderabbit(paths: list[str], config: dict[str, Any]) -> list[str]:
    """Filter POSIX paths using CodeRabbit-style path_filters (`!glob` exclusions + includes)."""
    filters = config.get("path_filters") or []
    if not filters:
        return list(paths)
    includes = [f for f in filters if not f.startswith("!")]
    excludes = [f[1:] for f in filters if f.startswith("!") and len(f) > 1]

    selected: list[str] = []
    for raw in paths:
        norm = raw.replace("\\", "/").lstrip("./")
        if includes and not any(fnmatchcase(norm, pat) for pat in includes):
            continue
        if any(fnmatchcase(norm, pat) for pat in excludes):
            continue
        selected.append(raw)
    return selected


def scan_diff_secrets(
    unified_diff: str,
    untracked_previews: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Deterministically detect leaked live credentials in added diff lines and untracked files."""
    findings: list[dict[str, Any]] = []
    seen_coords: set[tuple[str, int, str]] = set()

    current_file = ""
    new_line = 0
    for line in (unified_diff or "").splitlines():
        target = _DIFF_TARGET_RE.match(line)
        if target:
            raw_path = target.group(1).strip()
            current_file = "" if raw_path == "/dev/null" else raw_path
            continue
        hunk = _DIFF_HUNK_RE.match(line)
        if hunk:
            new_line = int(hunk.group(1))
            continue
        if line.startswith("+++") or line.startswith("---"):
            continue
        if line.startswith("+"):
            code_line = line[1:]
            if current_file:
                for rule_id, message, pattern in _SECRET_RULES:
                    match = pattern.search(code_line)
                    if match and not _is_placeholder_secret(match.group(0)):
                        key = (current_file, new_line, rule_id)
                        if key not in seen_coords:
                            seen_coords.add(key)
                            findings.append({
                                "ruleId": rule_id,
                                "severity": "CRITICAL",
                                "category": "EXPOSED_SECRET",
                                "file": current_file,
                                "line": max(1, new_line),
                                "description": message,
                                "masked_preview": _mask_secret(match.group(0)),
                            })
            new_line += 1
        elif not line.startswith("-"):
            new_line += 1

    for preview in untracked_previews or []:
        file_path = str(preview.get("path") or "")
        text = str(preview.get("text") or "")
        if not file_path or not text:
            continue
        for idx, code_line in enumerate(text.splitlines(), start=1):
            for rule_id, message, pattern in _SECRET_RULES:
                match = pattern.search(code_line)
                if match and not _is_placeholder_secret(match.group(0)):
                    key = (file_path, idx, rule_id)
                    if key not in seen_coords:
                        seen_coords.add(key)
                        findings.append({
                            "ruleId": rule_id,
                            "severity": "CRITICAL",
                            "category": "EXPOSED_SECRET",
                            "file": file_path,
                            "line": idx,
                            "description": message,
                            "masked_preview": _mask_secret(match.group(0)),
                        })
    return findings


def format_markdown_report(
    review_result: dict[str, Any],
    *,
    secret_findings: list[dict[str, Any]] | None = None,
) -> str:
    """Format anti-cringe high-density Markdown PR review with committable suggestion blocks."""
    semantic_findings = _collect_semantic_findings(review_result)
    secrets_list = list(secret_findings if secret_findings is not None else (review_result.get("secret_findings") or []))
    ast_matches = (review_result.get("scan") or {}).get("matches") or []

    # Show AST findings standalone only if semantic_reviews did not run (scan-only report)
    summary = review_summary(review_result)
    has_semantic = summary["mode"] != "scan"
    total_issues = len(semantic_findings) + len(secrets_list) + (0 if has_semantic else len(ast_matches))
    receipt = [
        f"**Review status**: {summary['status']}; scope: `{summary['scope']}`.",
        f"AST leads: {len(ast_matches)}; model-confirmed findings: {len(semantic_findings)}.",
    ]
    if summary["mode"] == "candidate":
        receipt.append(f"Rejected: {summary['rejected_candidates']}; policy-only: {summary['policy_candidates']}; unreviewed: {summary['unreviewed_candidates']}.")
    if summary["reviewed_commit"]:
        receipt.append(f"Reviewed commit: `{summary['reviewed_commit']}`.")
    if has_semantic:
        receipt.append("Model findings are source assessments; runtime outages were not independently executed by this review.")
    receipt.extend(f"- {reason}" for reason in summary["reasons"])
    receipt.append("Completion applies to this scope; it does not prove the project contains no defects.")
    headline = ("## ZeroNit Review — Incomplete" if summary["status"] == "incomplete" else
                "## ZeroNit Review — Clean" if total_issues == 0 else
                "## ZeroNit Outage & Security Review")
    lines: list[str] = [
        headline,
        "",
        *receipt,
        "",
        f"**Detected Issues**: {total_issues} "
        f"(Semantic/Verified: {len(semantic_findings)}, Exposed Secrets: {len(secrets_list)}, "
        f"Static AST Leads: {len(ast_matches)})",
        "",
    ]
    if total_issues:
        lines.extend(["| # | Location | Severity / Category | Summary |", "|---:|---|---|---|"])
    elif summary["status"] == "complete":
        lines.append("0 verified outage defects or credential leaks detected within this scope.")

    idx = 0
    for sec in secrets_list:
        idx += 1
        lines.append(
            f"| {idx} | `{sec['file']}:{sec['line']}` | `CRITICAL EXPOSED_SECRET` | "
            f"{sec['description']} (`{sec['masked_preview']}`) |"
        )
    for sem in semantic_findings:
        idx += 1
        finding_summary = str(sem.get("founder_risk") or sem.get("description") or "").replace("|", "\\|")[:140]
        lines.append(f"| {idx} | `{sem.get('file')}:{sem.get('line')}` | `MODEL-CONFIRMED DEFECT` | {finding_summary} |")
    if not has_semantic:
        for ast_m in ast_matches:
            idx += 1
            start_line = (ast_m.get("match") or {}).get("range", {}).get("start", {}).get("line", 0) + 1
            lines.append(
                f"| {idx} | `{ast_m.get('file')}:{start_line}` | `{ast_m.get('severity', 'CRITICAL')} AST` | "
                f"`{ast_m.get('ruleId')}` |"
            )

    if secrets_list:
        lines.extend(["", "### Exposed Credentials (Zero-Token Diff Gate)", ""])
        for sec in secrets_list:
            lines.append(f"- **`{sec['file']}:{sec['line']}`** (`{sec['ruleId']}`): {sec['description']} — preview `{sec['masked_preview']}`")

    if semantic_findings:
        lines.extend(["", "### Model-Confirmed Defects & Committable Fixes", ""])
        for num, sem in enumerate(semantic_findings, start=1):
            lines.append(f"#### {num}. `{sem.get('file')}:{sem.get('line')}`")
            if sem.get("founder_risk"):
                lines.append(f"- **Impact**: {sem['founder_risk']}")
            lines.append(f"- **Cause**: {sem.get('description', '')}")
            if sem.get("causal_why"):
                lines.append(f"- **Mechanics**: {sem['causal_why']}")
            patch = sem.get("suggested_patch") or {}
            if patch.get("verified_patch") and isinstance(patch.get("replacement_code"), str):
                lines.append(f"- **Verified Minimal Fix** (Lines {patch.get('start_line')}–{patch.get('end_line')}):")
                lines.append("```suggestion")
                lines.append(patch["replacement_code"].rstrip("\r\n"))
                lines.append("```")
            lines.append("")

    gv = review_result.get("gemini_verifier")
    if isinstance(gv, dict):
        accepted = gv.get("accepted_indices") or []
        rejected = gv.get("rejected") or []
        lines.extend([
            "<details>",
            f"<summary>Stage-2 Adversarial Verifier Ledger (Accepted: {len(accepted)}, Rejected FPs: {len(rejected)})</summary>",
            "",
        ])
        for rej in rejected:
            lines.append(f"- Rejected candidate #{rej.get('index')}: {rej.get('reason')}")
        if not rejected:
            lines.append("- No Stage-2 rejections recorded.")
        lines.extend(["", "</details>"])

    return "\n".join(lines).rstrip() + "\n"


def format_sarif_report(
    review_result: dict[str, Any],
    *,
    secret_findings: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Format review & static findings into OASIS SARIF 2.1.0 for GitHub Code Scanning."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    def register_rule(rule_id: str, short_desc: str, level: str = "error") -> None:
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": short_desc},
                "defaultConfiguration": {"level": level},
            }

    def norm_uri(path_str: str) -> str:
        return str(path_str or "").replace("\\", "/").lstrip("./")

    for sec in (secret_findings if secret_findings is not None else (review_result.get("secret_findings") or [])):
        rid = sec.get("ruleId", "SEC-SECRET")
        register_rule(rid, sec.get("description", "Exposed secret detected"), "error")
        results.append({
            "ruleId": rid,
            "level": "error",
            "message": {"text": f"{sec.get('description')} (preview: {sec.get('masked_preview')})"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": norm_uri(sec.get("file", ""))},
                    "region": {"startLine": max(1, int(sec.get("line", 1)))},
                }
            }],
        })

    semantic_findings = _collect_semantic_findings(review_result)
    for sem in semantic_findings:
        rid = "zeronit-verified-outage"
        register_rule(rid, "ZeroNit Model-Confirmed Source Defect", "error")
        msg = sem.get("description") or sem.get("causal_why") or "Verified outage defect"
        results.append({
            "ruleId": rid,
            "level": "error",
            "message": {"text": msg},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": norm_uri(sem.get("file", ""))},
                    "region": {"startLine": max(1, int(sem.get("line", 1)))},
                }
            }],
        })

    summary = review_summary(review_result)
    has_semantic = summary["mode"] != "scan"
    if not has_semantic:
        for ast_m in (review_result.get("scan") or {}).get("matches") or []:
            rid = str(ast_m.get("ruleId") or "zeronit-ast-rule")
            sev = str(ast_m.get("severity") or "CRITICAL").upper()
            level = "warning" if sev == "WARNING" else "error"
            start_line = (ast_m.get("match") or {}).get("range", {}).get("start", {}).get("line", 0) + 1
            msg = ((ast_m.get("match") or {}).get("message") or ast_m.get("packet") or rid)
            register_rule(rid, f"ZeroNit AST Rule {rid}", level)
            results.append({
                "ruleId": rid,
                "level": level,
                "message": {"text": str(msg)[:1000]},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": norm_uri(ast_m.get("file", ""))},
                        "region": {"startLine": max(1, int(start_line))},
                    }
                }],
            })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "ZeroNit",
                    "version": "1.0.0",
                    "informationUri": "https://github.com/zeronit/zeronit",
                    "rules": list(rules_by_id.values()),
                }
            },
            "results": results,
            "properties": {"review_summary": summary},
            "invocations": [{
                "executionSuccessful": summary["status"] == "complete",
                "toolExecutionNotifications": [
                    {"level": "error", "message": {"text": reason}}
                    for reason in summary["reasons"]
                ],
            }],
        }],
    }
