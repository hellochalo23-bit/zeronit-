#!/usr/bin/env python3
"""
ZeroNit CLI — Local-First, Zero-Noise Code Review Engine
=======================================================
Sub-50ms local AST code review companion for CLI terminal agents (Claude Code, Codex).
Enforces the 100% Silence Guarantee: zero cosmetic noise, alerts only on outages.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import time
from pathlib import Path

# Add project root to path
ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.cli.compiler import load_catalog
from src.cli.diagnostic_packet import Colors
from src.cli.scanner import ZeroNitScanner


def print_banner(quiet: bool = False) -> None:
    if quiet:
        return
    print(f"\n{Colors.BOLD}{Colors.CYAN}⚡ ZeroNit CLI v1.0.0{Colors.RESET} {Colors.DIM}(Local-First AST Code Review Engine){Colors.RESET}")
    print(f"{Colors.DIM}   Tri-Hybrid Code Sentinel | Deterministic AST Core | Outage-Only Signal{Colors.RESET}\n")


def cmd_rules(args: argparse.Namespace) -> int:
    catalog = load_catalog(include_prototypes=args.include_prototypes)
    print_banner(getattr(args, "quiet", False))
    print(f"{Colors.BOLD}Master Error Book Defect Catalog ({len(catalog)} Rules Active):{Colors.RESET}\n")
    
    def print_vol(title: str, rules: list) -> None:
        print(f"{Colors.CYAN}{Colors.BOLD}── {title} ({len(rules)} rules) ──{Colors.RESET}")
        for r in sorted(rules, key=lambda x: x.get("id", "")):
            rid = r.get("id", "")
            sev = r.get("severity", "CRITICAL")
            cat = r.get("category", "")
            impact = r.get("founderImpact", "")
            sev_col = Colors.RED if sev == "CRITICAL" else Colors.YELLOW
            print(f"  {sev_col}• {rid:<20}{Colors.RESET} [{cat}] {Colors.DIM}— {impact[:80]}...{Colors.RESET}")
        print()

    languages = [
        ("typescript", "TypeScript"),
        ("python", "Python"),
        ("javascript", "JavaScript"),
        ("ruby", "Ruby"),
    ]
    for language, title in languages:
        print_vol(title, [r for r in catalog.values() if r.get("language", "").lower() == language])
    extra_languages = sorted({r.get("language", "unknown").lower() for r in catalog.values()}
                             - {language for language, _ in languages})
    for language in extra_languages:
        print_vol(language, [r for r in catalog.values() if r.get("language", "unknown").lower() == language])
    return 0


FULL_SCAN_TIMEOUT = 300.0


def cmd_scan(args: argparse.Namespace) -> int:
    recompile = getattr(args, "recompile", False)
    quiet = getattr(args, "quiet", False)
    is_diff = getattr(args, "diff", False)
    timeout = getattr(args, "timeout", None)
    if timeout is None:
        timeout = 60.0 if is_diff else FULL_SCAN_TIMEOUT
    path = getattr(args, "path", ".")
    is_json = getattr(args, "json", False)
    is_promptbox = getattr(args, "promptbox", False)
    # Git status has a large native allocation even when no files changed.
    # Complete discovery before catalog construction so their peaks do not overlap.
    diff_discovery=ZeroNitScanner.discover_diff(path or '.') if is_diff else None

    try:
        scanner = ZeroNitScanner(force_compile=recompile, timeout=timeout,
                                 strict_defensive_policy=getattr(args, "strict_defensive_policy", False),
                                 include_prototypes=getattr(args, "include_prototypes", False),
                                 scope=getattr(args, "scope", "backend"),
                                 policy_roots=[Path(path or '.')],
                                 inventory_root=None if is_diff else path or '.')
    except (OSError, ValueError, RuntimeError, TypeError) as error:
        print(f'[ZeroNit OPERATIONAL ERROR] {error}', file=sys.stderr)
        if is_json:
            print(json.dumps(dict(clean=False, defectCount=0, matches=[], skippedFiles=[], errorMessage=str(error))))
        return 2
    
    if is_diff:
        result = scanner.scan_diff(path or ".",discovery=diff_discovery)
    else:
        target = path or "."
        result = scanner.scan_paths([target])
    if getattr(args, "fix", False):
        result = scanner.apply_leak1_fixes(result)

    pure_ast = getattr(args, "pure_ast", False)
    grounding_by_idx: dict[int, dict[str, str]] = {}
    flow_by_idx: dict[int, dict] = {}
    multi_hop_leads: list[dict] = []
    if pure_ast:
        from src.cli.semantic_grounding import STATUS_NON_SINK, resolve_match_grounding
        from src.cli.symbol_graph import AliasResolver, DiskBackend
        from src.cli.taint_flow import FLOW_GUARDED_SAFE, analyze_match_flow, scan_multi_hop_taint
        target_p = Path(path or ".").resolve()
        g_root = target_p if target_p.is_dir() else target_p.parent
        for ancestor in (g_root, *g_root.parents):
            if (ancestor / ".git").exists():
                g_root = ancestor
                break
        backend = DiskBackend(g_root)
        resolver = AliasResolver(backend)
        kept_matches = []
        existing_coords: set[tuple[str, int]] = set()
        for m in result.matches:
            try:
                rel = Path(m.file).resolve().relative_to(g_root).as_posix()
            except ValueError:
                rel = ""
            start_line = (m.match_data.get("range") or {}).get("start", {}).get("line")
            line_no = start_line + 1 if isinstance(start_line, int) and start_line >= 0 else 1
            if rel and str(m.rule_id).startswith(("sec-1-sql-injection", "sec-2-ssrf-dynamic-url", "sec-4-command-injection", "learned-orm-unsafe-raw", "learned-path-traversal")):
                existing_coords.add((rel.casefold(), line_no))
            m_text = str(m.match_data.get("text") or m.match_data.get("lines") or "")
            gr = resolve_match_grounding(rel, line_no, m.rule_id, m_text, backend, resolver=resolver)
            if gr.grounding_status == STATUS_NON_SINK:
                continue
            fr = analyze_match_flow(rel, line_no, m.rule_id, m_text, backend, resolver=resolver)
            if fr.flow_status == FLOW_GUARDED_SAFE:
                continue
            idx_kept = len(kept_matches)
            grounding_by_idx[idx_kept] = gr.to_dict()
            flow_by_idx[idx_kept] = fr.to_dict()
            kept_matches.append(m)
        result.matches = kept_matches
        cand_files: list[str] = []
        flow_exts = {".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}
        if is_diff:
            if diff_discovery is not None and not diff_discovery.error_message:
                for p in diff_discovery.paths:
                    if p.suffix.lower() not in flow_exts:
                        continue
                    try:
                        cand_files.append(p.resolve().relative_to(g_root).as_posix())
                    except ValueError:
                        continue
                    if len(cand_files) >= 40:
                        break
        elif target_p.is_file():
            try:
                cand_files.append(target_p.relative_to(g_root).as_posix())
            except ValueError:
                pass
        elif target_p.is_dir():
            skip_dirs = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".next"}
            for root_dir, dirnames, filenames in os.walk(target_p):
                dirnames[:] = [d for d in sorted(dirnames) if d not in skip_dirs]
                for fname in sorted(filenames):
                    if Path(fname).suffix.lower() in flow_exts:
                        try:
                            cand_files.append((Path(root_dir) / fname).resolve().relative_to(g_root).as_posix())
                        except ValueError:
                            continue
                        if len(cand_files) >= 40:
                            break
                if len(cand_files) >= 40:
                    break
        if cand_files:
            multi_hop_leads = scan_multi_hop_taint(cand_files, backend, existing_coords=existing_coords, resolver=resolver)

    def _format_flow_lead_packet(lead: dict) -> str:
        trace = " -> ".join(lead.get("flow_trace") or [])
        return (
            f"### [{lead.get('severity', 'CRITICAL')}] {lead.get('ruleId', 'flow-lead')}\n"
            f"- **File**: `{lead.get('file', '')}:{lead.get('line', 1)}`\n"
            f"- **Receiver**: `{lead.get('receiver_origin', '')}` ({lead.get('grounding_status', 'VERIFIED_SINK')})\n"
            f"- **Summary**: {lead.get('rule_summary', '')}\n"
            f"- **Flow Trace**: {trace}"
        )

    episodic = ''
    if getattr(args, 'episodic', False) or getattr(args, 'episodic_vault', None):
        try:
            from src.cli.episodic_bridge import recall_for_matches
            episodic = recall_for_matches(result.matches, path or '.', getattr(args, 'episodic_vault', None))
        except (OSError, ValueError, UnicodeError, ImportError) as error:
            result.error_message = f'Episodic annotation unavailable: {error}'

    total_defects = len(result.matches) + len(multi_hop_leads)
    effective_clean = result.clean and len(multi_hop_leads) == 0
    effective_exit = result.exit_code if (result.has_error or result.matches) else (1 if multi_hop_leads else 0)

    # Operational error handling (exit code 2)
    if result.has_error:
        print(f"\n{Colors.RED}[ZeroNit OPERATIONAL ERROR] {result.error_message}{Colors.RESET}", file=sys.stderr)
        if not is_json and not result.skipped_files and not result.matches and not multi_hop_leads:
            return result.exit_code

    # JSON output mode
    if is_json:
        if episodic:
            print(episodic, file=sys.stderr)
        output_data = {
            "clean": effective_clean,
            "defectCount": total_defects,
            "elapsedMs": round(result.elapsed_ms, 2),
            "skippedFiles": result.skipped_files,
            "errorMessage": result.error_message,
            "scope": scanner.scope,
            "scopeExcludedFiles": result.scope_excluded_files,
            "ruleSuppressedFindings": result.rule_suppressed_findings,
            "matches": [
                {
                    "ruleId": m.rule_id,
                    "severity": m.severity,
                    "file": m.file,
                    "match": m.match_data,
                    "packet": m.diagnostic_packet,
                    **({"semanticGrounding": grounding_by_idx[idx]} if idx in grounding_by_idx else {}),
                    **({"taintFlow": flow_by_idx[idx]} if idx in flow_by_idx else {}),
                }
                for idx, m in enumerate(result.matches)
            ]
        }
        if multi_hop_leads:
            output_data["multiHopFlowLeads"] = [
                {k: v for k, v in lead.items() if k != "match"}
                for lead in multi_hop_leads
            ]
        if getattr(args, "fix", False):
            output_data["fixedFiles"] = result.fixed_files
        # Finish bounded serialization before emitting any bytes: an allocation
        # failure must not leave a partial document before the emergency error.
        with tempfile.TemporaryFile(mode='w+t',encoding='utf8') as output:
            json.dump(output_data, output, indent=2)
            output.write('\n');output.seek(0)
            while chunk:=output.read(65536):sys.stdout.write(chunk)
        return effective_exit

    if result.rule_suppressed_findings and not quiet:
        print(f"[ZeroNit] Repository policy suppressed {result.rule_suppressed_findings} findings.", file=sys.stderr)

    # Promptbox output mode (only the turnkey Markdown packets)
    if is_promptbox:
        if effective_clean:
            if not quiet:
                print(f"{Colors.GREEN}No defects found. Promptbox is clean.{Colors.RESET}")
            return 0
        packets = (
            ([episodic] if episodic else [])
            + [m.diagnostic_packet for m in result.matches]
            + [_format_flow_lead_packet(lead) for lead in multi_hop_leads]
        )
        print("\n\n---\n\n".join(packets))
        return effective_exit

    # Standard Human Terminal Output
    print_banner(quiet)
    if episodic:
        print(episodic)
    if result.scope_excluded_files and not quiet:
        print(f"[ZeroNit] {scanner.scope} scope excluded {result.scope_excluded_files} supported files.")
    for fixed in result.fixed_files:
        print(f"{Colors.GREEN}[ZeroNit] Fixed and verified {fixed}{Colors.RESET}")
    
    if result.skipped_files and not quiet:
        for skip in result.skipped_files[:5]:
            print(f"{Colors.YELLOW}⚠️  [ZeroNit NOTICE] {skip}{Colors.RESET}")
    
    if effective_clean:
        target_str = ", ".join(result.targets) if result.targets else "target"
        print(f"{Colors.GREEN}🟢 [ZeroNit] Scan clean: 0 outages detected ({round(result.elapsed_ms, 1)}ms). Codebase is pristine.{Colors.RESET}\n")
        return 0

    if not result.matches and not multi_hop_leads:
        return effective_exit

    # Found defects!
    for match in result.matches:
        print(match.terminal_alert)
        print()
    for lead in multi_hop_leads:
        trace = " -> ".join(lead.get("flow_trace") or [])
        print(
            f"{Colors.RED}{Colors.BOLD}[{lead.get('severity', 'CRITICAL')}] {lead.get('ruleId', 'flow-lead')}{Colors.RESET} "
            f"{lead.get('file', '')}:{lead.get('line', 1)}\n"
            f"  Receiver: {lead.get('receiver_origin', '')} | {lead.get('rule_summary', '')}\n"
            f"  Trace: {trace}\n"
        )

    warnings = sum(match.severity == "WARNING" for match in result.matches)
    defects = (len(result.matches) - warnings) + len(multi_hop_leads)
    if defects:
        print(f"{Colors.RED}{Colors.BOLD}⚠️  [ZeroNit] {defects} Outage-Level Defect(s) Detected ({round(result.elapsed_ms, 1)}ms)!{Colors.RESET}")
    if warnings:
        print(f"{Colors.YELLOW}[ZeroNit] {warnings} Defensive Policy Warning(s) ({round(result.elapsed_ms, 1)}ms).{Colors.RESET}")
    print(f"{Colors.DIM}💡 Tip: Run with {Colors.CYAN}--promptbox{Colors.DIM} (or {Colors.CYAN}-p{Colors.DIM}) to generate the turnkey repair prompt for Claude Code / Codex.{Colors.RESET}\n")
    return effective_exit


def cmd_verify(args: argparse.Namespace) -> int:
    """Run compiler self-test verification suite."""
    from scripts.verify_rules import main as run_verifier
    print(f"\n{Colors.BOLD}{Colors.CYAN}⚡ ZeroNit Compiler Self-Test Suite{Colors.RESET}\n")
    # Pass explicit target to prevent inheriting wrapper argv
    run_verifier(verbose=getattr(args, "verbose", False))
    return 0


def cmd_review(args: argparse.Namespace) -> int:
    """Run semantic review via Codex Stage-1 + Gemini Stage-2 verifier."""
    try:
        import codex_bridge as cb
    except ImportError as err:
        print(f"[ZeroNit OPERATIONAL ERROR] Review bridge unavailable: {err}", file=sys.stderr)
        return 2

    target = getattr(args, "path", ".")
    scope = getattr(args, "scope", "backend")
    diff = getattr(args, "diff", False)
    stateless = getattr(args, "stateless", True)
    deep_review = getattr(args, "deep_review", False)
    verify_gemini = getattr(args, "verify_gemini", False)
    trace_dir = getattr(args, "trace_dir", None)
    base_ref = getattr(args, "base_ref", None)
    head_ref = getattr(args, "head_ref", None)
    allow_disk = getattr(args, "allow_disk_exploration", False)
    stage1_provider = getattr(args, "stage1_provider", "hydrogen")
    suggest_patches = getattr(args, "suggest_patches", False)
    respect_cr = getattr(args, "coderabbit_config", False)
    check_secrets = getattr(args, "check_secrets", False)
    out_format = "json" if getattr(args, "json", False) else getattr(args, "format", "text")
    quiet = getattr(args, "quiet", False)

    try:
        result = cb.review(
            target, scope, diff, stateless,
            deep_review=deep_review, trace_dir=trace_dir,
            base_ref=base_ref, head_ref=head_ref,
            allow_disk_exploration=allow_disk,
            verify_gemini=verify_gemini,
            stage1_provider=stage1_provider,
            suggest_patches_flag=suggest_patches,
            respect_coderabbit_config=respect_cr,
        )
    except (cb.BridgeError, OSError, ValueError, RuntimeError) as err:
        print(f"[ZeroNit OPERATIONAL ERROR] Review failed: {err}", file=sys.stderr)
        return 2

    if check_secrets:
        from src.cli.pr_features import scan_diff_secrets
        changes = result.get("changes") or {}
        if base_ref:
            diff_ctx = cb.range_context(target, base_ref, head_ref or "HEAD")
            result["secret_findings"] = scan_diff_secrets(diff_ctx.get("unified_diff", ""))
        elif diff:
            diff_ctx = cb.diff_context(target)
            result["secret_findings"] = scan_diff_secrets(
                diff_ctx.get("tracked_git_diff", ""),
                diff_ctx.get("untracked_file_previews", []),
            )
        else:
            result["secret_findings"] = scan_diff_secrets(changes.get("tracked_git_diff", ""))

    from src.cli.review_state import with_review_summary
    result.setdefault("review_mode", "deep" if deep_review else "candidate")
    with_review_summary(result)
    result_code = 2 if result["review_summary"]["status"] == "incomplete" else 0

    if out_format == "json":
        print(json.dumps(result, indent=2, ensure_ascii=True))
        return result_code
    if out_format == "markdown":
        from src.cli.pr_features import format_markdown_report
        print(format_markdown_report(result))
        return result_code
    if out_format == "sarif":
        from src.cli.pr_features import format_sarif_report
        print(json.dumps(format_sarif_report(result), indent=2, ensure_ascii=True))
        return result_code

    print_banner(quiet)
    reviews = result.get("semantic_reviews", [])
    for rev in reviews:
        semantic = rev.get("semantic", {})
        verdict = semantic.get("verdict", "UNKNOWN")
        col = Colors.RED if verdict == "CONFIRMED_BUG" else (Colors.GREEN if verdict == "FALSE_POSITIVE" else Colors.YELLOW)
        print(f"{col}{Colors.BOLD}Verdict: {verdict}{Colors.RESET}")
        why = semantic.get("semantic_causal_why")
        if why:
            print(f"{Colors.DIM}Forensic Causal Why:{Colors.RESET}\n  {why}\n")
        founder = semantic.get("founder_view", {})
        if founder.get("one_sentence_risk"):
            print(f"{Colors.CYAN}Founder Risk:{Colors.RESET} {founder['one_sentence_risk']}")
        from src.cli.review_state import collect_semantic_findings
        findings = collect_semantic_findings({"semantic_reviews": [rev]})
        if findings:
            print(f"\n{Colors.BOLD}Confirmed Findings ({len(findings)}):{Colors.RESET}")
            for f in findings:
                print(f"  {Colors.RED}• {f.get('file')}:{f.get('line')}{Colors.RESET} — {f.get('description')}")
                if f.get("causal_why"):
                    print(f"    {Colors.DIM}{f.get('causal_why')}{Colors.RESET}")
        print()

    if result.get("secret_findings"):
        print(f"{Colors.BOLD}{Colors.RED}Exposed Credentials ({len(result['secret_findings'])}):{Colors.RESET}")
        for sec in result["secret_findings"]:
            print(f"  • {sec['file']}:{sec['line']} [{sec['ruleId']}] {sec['description']} ({sec['masked_preview']})")
        print()

    if result.get("gemini_verifier"):
        gv = result["gemini_verifier"]
        print(f"{Colors.BOLD}{Colors.CYAN}Stage-2 Gemini Verifier Audit:{Colors.RESET}")
        print(f"  Accepted finding indices: {gv.get('accepted_indices', [])}")
        if gv.get("rejected"):
            print(f"  Rejected ({len(gv['rejected'])}):")
            for r in gv["rejected"]:
                print(f"    • Finding #{r.get('index')}: {r.get('reason')}")
        print()

    print(f"Review status: {result['review_summary']['status']}; scope: {result['review_summary']['scope']}")
    print(f"Evidence: {result['review_summary']['evidence_basis']}")
    for reason in result["review_summary"]["reasons"]:
        print(f"  {reason}")
    return result_code


def cmd_heal(args: argparse.Namespace) -> int:
    """Apply and verify minimal surgical fixes using AST diagnostic packets."""
    try:
        import codex_bridge as cb
        res = cb.heal(
            getattr(args, "path", "."),
            getattr(args, "scope", "backend"),
            getattr(args, "diff", False),
            stage1_provider=getattr(args, "stage1_provider", "hydrogen"),
            trace_dir=getattr(args, "trace_dir", None),
        )
    except (ImportError, cb.BridgeError, OSError, ValueError) as err:
        print(f"[ZeroNit OPERATIONAL ERROR] Heal failed: {err}", file=sys.stderr)
        return 2
    print(json.dumps(res, indent=2, ensure_ascii=True))
    return 0


class IncompleteReport(RuntimeError):
    def __init__(self, result, scan_payload=None):
        self.skipped = result.skipped_files
        self.reason = result.error_message or "Skipped files: " + ", ".join(self.skipped[:5])
        self.scan_payload = dict(scan_payload or {"defectCount": 0, "matches": []})
        self.scan_payload.update(clean=False, errorMessage=self.reason, skippedFiles=self.skipped)
        super().__init__(self.reason)


def generate_report(
    target: str = ".",
    *,
    scope: str = "backend",
    diff: bool = False,
    base_ref: str | None = None,
    head_ref: str | None = None,
    out_format: str = "markdown",
    drop_non_sinks: bool = False,
    include_flow_leads: bool = False,
) -> str:
    """Build deterministic zero-token AST + diff secret + .coderabbit.yaml report string."""
    from src.cli.pr_features import (
        filter_paths_with_coderabbit,
        format_markdown_report,
        format_sarif_report,
        load_coderabbit_config,
        scan_diff_secrets,
    )
    target_path = Path(target).resolve()
    cfg_root = target_path if target_path.is_dir() else target_path.parent
    cr_cfg = load_coderabbit_config(cfg_root)

    secret_findings: list[dict] = []
    scan_payload: dict = {"clean": True, "defectCount": 0, "matches": []}
    commit_range = None

    if base_ref:
        import codex_bridge as cb
        from src.cli.filesystem_boundary import checked_target
        from src.cli.scan_scope import load_rule_ignores, repository_root, rule_ignored

        root = repository_root(checked_target(target))
        # Only changed files are scanned. Resolve imports later from the pinned Git backend.
        ctx = cb.range_context(target, base_ref, head_ref or "HEAD", include_imports=False, report_only=True)
        commit_range = {"base": ctx.get("base_commit"), "head": ctx.get("head_commit")}
        policy = load_rule_ignores(root, reviewed_revision=ctx.get("head_commit")) if root else {}
        scanner = ZeroNitScanner(scope=scope)
        secret_findings = scan_diff_secrets(ctx.get("unified_diff", ""))
        with tempfile.TemporaryDirectory(prefix="zeronit-report-") as tmp:
            snap = Path(tmp)
            head_files = [
                f for f in ctx.get("files", [])
                if f.get("state") == "head" and f.get("context_role") != "imported_context"
            ]
            allowed_rels = set(filter_paths_with_coderabbit([f["file"] for f in head_files], cr_cfg))
            written = []
            for f in head_files:
                if f["file"] in allowed_rels:
                    p = snap / f["file"]
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_text(f["text"], encoding="utf-8", newline="")
                    written.append(p)
            if written:
                res = scanner.scan_paths([snap])
                # The snapshot has no .git directory. Apply the checkout policy using
                # repository-relative paths, never the temporary directory name.
                visible = [m for m in res.matches if not rule_ignored(
                    m.rule_id, Path(m.file).resolve().relative_to(snap.resolve()).as_posix(), policy
                )]
                scan_payload = {
                    "clean": not visible and not res.has_error,
                    "defectCount": len(visible),
                    "ruleSuppressedFindings": len(res.matches) - len(visible),
                    "matches": [
                        {
                            "ruleId": m.rule_id,
                            "severity": m.severity,
                            "file": Path(m.file).resolve().relative_to(snap.resolve()).as_posix(),
                            "match": m.match_data,
                            "packet": m.diagnostic_packet,
                        }
                        for m in visible
                    ],
                }
                if res.has_error:
                    raise IncompleteReport(res, scan_payload)
    else:
        scanner = ZeroNitScanner(scope=scope, timeout=60.0 if diff else FULL_SCAN_TIMEOUT, policy_roots=[Path(target)],
                                 inventory_root=None if diff else target)
        res = scanner.scan_diff(target) if diff else scanner.scan_paths([target])
        allowed_rels = None
        if cr_cfg.get("path_filters"):
            rels = []
            for m in res.matches:
                try:
                    rels.append(Path(m.file).resolve().relative_to(cfg_root).as_posix())
                except ValueError:
                    rels.append(m.file)
            allowed_rels = set(filter_paths_with_coderabbit(rels, cr_cfg))
        matches_out = []
        for m in res.matches:
            try:
                rel = Path(m.file).resolve().relative_to(cfg_root).as_posix()
            except ValueError:
                rel = m.file
            if allowed_rels is not None and rel not in allowed_rels:
                continue
            matches_out.append({
                "ruleId": m.rule_id,
                "severity": m.severity,
                "file": rel,
                "match": m.match_data,
                "packet": m.diagnostic_packet,
            })
        scan_payload = {
            "clean": len(matches_out) == 0 and not res.has_error,
            "defectCount": len(matches_out),
            "matches": matches_out,
        }
        if res.has_error:
            raise IncompleteReport(res, scan_payload)
        if diff:
            import codex_bridge as cb
            dctx = cb.diff_context(target)
            secret_findings = scan_diff_secrets(
                dctx.get("tracked_git_diff", ""),
                dctx.get("untracked_file_previews", []),
            )

    if scan_payload.get("matches") or include_flow_leads:
        from src.cli.semantic_grounding import ground_report_matches
        from src.cli.symbol_graph import AliasResolver, DiskBackend, GitBackend
        from src.cli.taint_flow import FLOW_GUARDED_SAFE, analyze_match_flow, scan_multi_hop_taint
        if base_ref and ctx.get("head_commit"):
            from src.cli.scan_scope import read_git_output

            def _git_rep(*gargs: str) -> str:
                return read_git_output(gargs, root or cfg_root, timeout=30).decode("utf-8")
            g_backend = GitBackend(_git_rep, ctx["head_commit"])
        else:
            g_backend = DiskBackend(cfg_root)
        g_resolver = AliasResolver(g_backend)
        grounded = ground_report_matches(scan_payload.get("matches", []), g_backend, drop_non_sinks=drop_non_sinks)
        enriched = []
        existing_coords: set[tuple[str, int]] = set()
        for m in grounded:
            rel = str(m.get("file") or "")
            native = m.get("match") or {}
            start_line = (native.get("range") or {}).get("start", {}).get("line")
            line_no = start_line + 1 if isinstance(start_line, int) and start_line >= 0 else 1
            if rel and str(m.get("ruleId") or "").startswith(("sec-1-sql-injection", "sec-2-ssrf-dynamic-url", "sec-4-command-injection", "learned-orm-unsafe-raw", "learned-path-traversal")):
                existing_coords.add((rel.casefold(), line_no))
            m_text = str(native.get("text") or native.get("lines") or "")
            fr = analyze_match_flow(rel, line_no, str(m.get("ruleId") or ""), m_text, g_backend, resolver=g_resolver)
            item = dict(m)
            item["taint_flow"] = fr.to_dict()
            if drop_non_sinks and fr.flow_status == FLOW_GUARDED_SAFE:
                continue
            enriched.append(item)
        if include_flow_leads:
            flow_cand_files: list[str] = []
            if base_ref:
                flow_cand_files = [f["file"] for f in head_files if f["file"] in allowed_rels]
            elif target_path.is_file():
                try:
                    flow_cand_files = [target_path.relative_to(cfg_root).as_posix()]
                except ValueError:
                    flow_cand_files = []
            elif target_path.is_dir():
                skip_dirs = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".next"}
                for root_dir, dirnames, filenames in os.walk(target_path):
                    dirnames[:] = [d for d in sorted(dirnames) if d not in skip_dirs]
                    for fname in sorted(filenames):
                        if Path(fname).suffix.lower() in {".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}:
                            try:
                                flow_cand_files.append((Path(root_dir) / fname).resolve().relative_to(cfg_root).as_posix())
                            except ValueError:
                                continue
                            if len(flow_cand_files) >= 40:
                                break
                    if len(flow_cand_files) >= 40:
                        break
            if flow_cand_files:
                mh_leads = scan_multi_hop_taint(
                    flow_cand_files,
                    g_backend,
                    existing_coords=existing_coords,
                    resolver=g_resolver,
                )
                for mh in mh_leads:
                    enriched.append({
                        "ruleId": mh["ruleId"],
                        "severity": mh["severity"],
                        "file": mh["file"],
                        "match": mh["match"],
                        "packet": mh["rule_summary"],
                        "semantic_grounding": {
                            "grounding_status": mh["grounding_status"],
                            "receiver_origin": mh["receiver_origin"],
                            "receiver_name": mh["receiver_origin"],
                        },
                        "taint_flow": {
                            "flow_status": mh["flow_status"],
                            "flow_reason": mh["rule_summary"][:120],
                            "flow_trace": mh["flow_trace"],
                        },
                    })
        scan_payload["matches"] = enriched
        scan_payload["defectCount"] = len(enriched)
        if drop_non_sinks and len(enriched) == 0:
            scan_payload["clean"] = True
        elif include_flow_leads and len(enriched) > 0:
            scan_payload["clean"] = False

    bundle = {
        "scan": scan_payload,
        "review_mode": "scan",
        "commit_range": commit_range,
        "secret_findings": secret_findings,
        "semantic_reviews": [],
        "coderabbit_config": cr_cfg or None,
    }
    from src.cli.review_state import with_review_summary
    with_review_summary(bundle)
    if out_format == "sarif":
        return json.dumps(format_sarif_report(bundle, secret_findings=secret_findings), indent=2, ensure_ascii=True)
    if out_format == "json":
        return json.dumps(bundle, indent=2, ensure_ascii=True)
    return format_markdown_report(bundle, secret_findings=secret_findings)


def cmd_report(args: argparse.Namespace) -> int:
    """Run local zero-token AST + diff secret + .coderabbit.yaml report in Markdown/SARIF/JSON."""
    import codex_bridge as cb
    target = getattr(args, "path", ".") or "."
    scope = getattr(args, "scope", "backend")
    diff = getattr(args, "diff", False)
    base_ref = getattr(args, "base_ref", None)
    head_ref = getattr(args, "head_ref", None)
    out_format = getattr(args, "format", "markdown")
    out_path = getattr(args, "out", None)

    try:
        rendered = generate_report(
            target,
            scope=scope,
            diff=diff,
            base_ref=base_ref,
            head_ref=head_ref,
            out_format=out_format,
            drop_non_sinks=getattr(args, "drop_non_sinks", False),
            include_flow_leads=getattr(args, "include_flow_leads", False),
        )
    except (cb.BridgeError, OSError, ValueError, RuntimeError) as err:
        print(f"[ZeroNit OPERATIONAL ERROR] Report failed: {err}", file=sys.stderr)
        if out_format == "json" and not out_path:
            payload = getattr(err, 'scan_payload', {
                "clean": False, "defectCount": 0, "matches": [],
                "errorMessage": str(err), "skippedFiles": getattr(err, "skipped", [])})
            print(json.dumps({"scan": payload}))
        return 2

    if out_path:
        Path(out_path).write_text(rendered, encoding="utf-8")
    else:
        print(rendered)
    return 0


def cmd_pr_post(args: argparse.Namespace) -> int:
    """Post/update sticky GitHub PR summary and inline committable suggestions."""
    from src.cli.github_pr import GitHubPRError, env_github_defaults, post_pr_review
    env_repo, env_pr, env_token, env_sha = env_github_defaults()
    repo = getattr(args, "repo", None) or env_repo
    pr_num = getattr(args, "pr", None) or env_pr
    token = getattr(args, "token", None) or env_token
    head_sha = getattr(args, "head_sha", None) or env_sha
    post_inline = not getattr(args, "no_inline", False)
    try:
        payload = json.loads(Path(args.input_json).read_text(encoding="utf-8"))
        out = post_pr_review(payload, repo, int(pr_num or 0), token, head_sha=head_sha, post_inline=post_inline)
        print(json.dumps(out, indent=2, ensure_ascii=True))
        return 0
    except (GitHubPRError, OSError, ValueError, TypeError) as err:
        print(f"[ZeroNit OPERATIONAL ERROR] GitHub PR post failed: {err}", file=sys.stderr)
        return 2


def cmd_mcp(_args: argparse.Namespace) -> int:
    """Run ZeroNit JSON-RPC MCP stdio server."""
    import codex_bridge as cb
    cb.mcp()
    return 0


def cmd_init(args: argparse.Namespace) -> int:
    """Install ZeroNit GitHub PR workflow and output MCP config snippet."""
    from src.cli.setup_tools import init_repo
    try:
        res = init_repo(Path(getattr(args, "path", ".")), ROOT, force=getattr(args, "force", False))
        print(json.dumps(res, indent=2, ensure_ascii=True))
        return 0
    except (OSError, ValueError, RuntimeError) as err:
        print(f"[ZeroNit OPERATIONAL ERROR] Init failed: {err}", file=sys.stderr)
        return 2


def cmd_install_hook(args: argparse.Namespace) -> int:
    """Install non-destructive ZeroNit pre-commit hook into target Git repo."""
    from src.cli.setup_tools import install_git_hook
    try:
        hook = install_git_hook(Path(getattr(args, "path", ".")), ROOT, sys.executable, force=getattr(args, "force", False))
        print(f"Installed pre-commit hook: {hook}")
        return 0
    except (OSError, ValueError, RuntimeError) as err:
        print(f"[ZeroNit OPERATIONAL ERROR] Hook install failed: {err}", file=sys.stderr)
        return 2


def main(*, enforce_budget=False) -> int:
    # Reconfigure stdout for UTF-8 on Windows
    if sys.platform == "win32":
        try:
            sys.stdout.reconfigure(encoding="utf-8")
            sys.stderr.reconfigure(encoding="utf-8")
        except Exception:
            pass

    parser = argparse.ArgumentParser(
        prog="zeronit",
        description="ZeroNit: Local-First, Zero-Noise Code Review Engine ($0.00 CPU)",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--fix", action="store_true", help="Apply and verify supported LEAK-1 fixes")
    subparsers = parser.add_subparsers(dest="subcommand", help="ZeroNit commands")

    # scan command
    scan_p = subparsers.add_parser("scan", help="Scan files, directories, or active git diff for defects")
    scan_p.add_argument("path", nargs="?", default=".", help="Target path to scan (default: current directory)")
    scan_p.add_argument("--diff", action="store_true", help="Scan only git modified / staged files")
    scan_p.add_argument("-p", "--promptbox", action="store_true", help="Output 5-Pillar Surgical Diagnostic Packets ready for Claude/Codex")
    scan_p.add_argument("--json", action="store_true", help="Output machine-readable JSON array")
    scan_p.add_argument("-q", "--quiet", action="store_true", help="Suppress banner and non-essential output")
    scan_p.add_argument("--recompile", action="store_true", help="Force recompile Master Error Book YAML rules")
    scan_p.add_argument("--timeout", type=float, default=None, help="Source-analysis time budget in seconds (excludes CLI startup and Git discovery)")
    scan_p.add_argument("--strict-defensive-policy", action="store_true",
                        help="Report uncontained external or unresolved LEAK-1 cleanup calls")
    scan_p.add_argument("--fix", action="store_true", default=argparse.SUPPRESS,
                        help="Apply and verify supported LEAK-1 fixes")

    # diff command (alias for scan --diff)
    diff_p = subparsers.add_parser("diff", help="Scan git modified / staged files only")
    diff_p.add_argument("path", nargs="?", default=".", help="Repository root or subtree path")
    diff_p.add_argument("-p", "--promptbox", action="store_true", help="Output 5-Pillar Surgical Diagnostic Packets ready for Claude/Codex")
    diff_p.add_argument("--json", action="store_true", help="Output machine-readable JSON array")
    diff_p.add_argument("-q", "--quiet", action="store_true", help="Suppress banner")
    diff_p.add_argument("--timeout", type=float, default=60.0, help="Source-analysis time budget in seconds (excludes CLI startup and Git discovery)")
    diff_p.add_argument("--strict-defensive-policy", action="store_true",
                        help="Report uncontained external or unresolved LEAK-1 cleanup calls")
    diff_p.add_argument("--fix", action="store_true", default=argparse.SUPPRESS,
                        help="Apply and verify supported LEAK-1 fixes")

    # rules command
    rules_p = subparsers.add_parser("rules", help="List active Master Error Book defect rules")
    rules_p.add_argument("-q", "--quiet", action="store_true", help="Suppress banner")

    for scope_parser in (scan_p, diff_p):
        scope_parser.add_argument('--episodic', action='store_true',
                                  help='Include relevant episodic guidance; JSON mode uses stderr')
        scope_parser.add_argument('--episodic-vault', type=Path,
                                  help='Use this JSONL vault and enable episodic guidance')
        scope_parser.add_argument("--scope", choices=("backend", "all"), default="backend",
                                  help="Backend scope excludes tests and UI unless explicitly targeted")
        scope_parser.add_argument("--pure-ast", action="store_true",
                                  help="Run deterministic semantic receiver grounding and suppress provable non-sink receivers")

    for profile_parser in (scan_p, diff_p, rules_p):
        profile_parser.add_argument("--include-prototypes", action="store_true",
                                    help="Include experimental Volume 1 and Volume 2 rules")

    # verify command
    verify_p = subparsers.add_parser("verify", help="Run live compiler self-test verification suite")
    verify_p.add_argument("-v", "--verbose", action="store_true", help="Verbose compiler error output")

    # review command (Semantic review via Codex Stage-1 + Gemini Stage-2 verifier)
    review_p = subparsers.add_parser("review", help="Run semantic review via Codex Stage-1 + Gemini Stage-2 verifier")
    review_p.add_argument("path", nargs="?", default=".", help="Target file or directory to review")
    review_p.add_argument("--diff", action="store_true", help="Review active git diff changes")
    review_p.add_argument("--scope", choices=("backend", "all"), default="backend", help="Analysis scope")
    review_p.add_argument("--deep-review", action="store_true", help="Opt-in deep semantic discovery")
    review_p.add_argument("--stage1-provider", choices=("hydrogen", "codex"), default="hydrogen",
                          help="Stage-1 bug finder provider (default: hydrogen)")
    review_p.add_argument("--verify-gemini", action="store_true", help="Run blinded Gemini 3.8 Flash Stage-2 verifier")
    review_p.add_argument("--suggest-patches", action="store_true", help="Generate verified minimal surgical patches for confirmed defects")
    review_p.add_argument("--coderabbit-config", action="store_true", help="Load optional .coderabbit.yaml path instructions")
    review_p.add_argument("--base-ref", help="Immutable base commit for change-focused review")
    review_p.add_argument("--head-ref", help="Immutable head commit")
    review_p.add_argument("--stateless", action="store_true", default=True, help="Stateless context-only evaluation")
    review_p.add_argument("--allow-disk-exploration", action="store_true", help="Allow disk access in review")
    review_p.add_argument("--trace-dir", help="Save review model prompts, raw responses, and verifier traces")
    review_p.add_argument("--check-secrets", action="store_true", help="Run zero-token leaked-credential check on diff/untracked additions")
    review_p.add_argument("--format", choices=("text", "json", "markdown", "sarif"), default="text", help="Output format")
    review_p.add_argument("--json", action="store_true", help="Output machine-readable JSON")
    review_p.add_argument("-q", "--quiet", action="store_true", help="Suppress banner and non-essential output")

    # heal command
    heal_p = subparsers.add_parser("heal", help="Apply and verify minimal surgical fixes using AST diagnostic packets")
    heal_p.add_argument("path", nargs="?", default=".", help="Target file or directory to heal")
    heal_p.add_argument("--diff", action="store_true", help="Restrict scan to active git diff")
    heal_p.add_argument("--scope", choices=("backend", "all"), default="backend", help="Analysis scope")
    heal_p.add_argument("--stage1-provider", choices=("hydrogen", "codex"), default="hydrogen", help="Patch provider")
    heal_p.add_argument("--trace-dir", help="Save model prompt and response artifacts")

    # report command
    report_p = subparsers.add_parser("report", help="Generate zero-token Markdown PR or OASIS SARIF 2.1.0 report")
    report_p.add_argument("path", nargs="?", default=".", help="Target file or repository root")
    report_p.add_argument("--diff", action="store_true", help="Scan git diff + untracked files")
    report_p.add_argument("--base-ref", help="Immutable base commit for PR diff/secret report")
    report_p.add_argument("--head-ref", help="Immutable head commit (default HEAD with --base-ref)")
    report_p.add_argument("--scope", choices=("backend", "all"), default="backend", help="Analysis scope")
    report_p.add_argument("--format", choices=("markdown", "sarif", "json"), default="markdown", help="Report format")
    report_p.add_argument("--drop-non-sinks", action="store_true", help="Drop AST matches proven to have non-sink receivers or pre-sink guards")
    report_p.add_argument("--include-flow-leads", action="store_true", help="Include deterministic multi-hop taint flow leads in report output")
    report_p.add_argument("--out", help="Write report output to file instead of stdout")

    # pr-post command
    pr_p = subparsers.add_parser("pr-post", help="Post or update sticky GitHub PR summary and inline suggestions")
    pr_p.add_argument("input_json", help="Path to ZeroNit report or review JSON file")
    pr_p.add_argument("--repo", help="GitHub repository owner/repo (defaults to GITHUB_REPOSITORY)")
    pr_p.add_argument("--pr", type=int, help="Pull request number (defaults to PR_NUMBER or GITHUB_REF)")
    pr_p.add_argument("--token", help="GitHub token (defaults to GITHUB_TOKEN)")
    pr_p.add_argument("--head-sha", help="PR head commit SHA for inline review comments")
    pr_p.add_argument("--no-inline", action="store_true", help="Post sticky summary comment only")

    # mcp command
    subparsers.add_parser("mcp", help="Run ZeroNit JSON-RPC MCP stdio server")

    # init command
    init_p = subparsers.add_parser("init", help="Install GitHub PR workflow and print MCP setup config")
    init_p.add_argument("path", nargs="?", default=".", help="Target repository directory")
    init_p.add_argument("--force", action="store_true", help="Overwrite existing workflow file")

    # install-hook command
    hook_p = subparsers.add_parser("install-hook", help="Install shift-left Git pre-commit guard")
    hook_p.add_argument("path", nargs="?", default=".", help="Target Git repository root")
    hook_p.add_argument("--force", action="store_true", help="Overwrite existing pre-commit hook")

    # Parse arguments
    args = parser.parse_args()

    if enforce_budget and (args.subcommand in ('scan','diff','rules','verify','report') or
                           (args.subcommand is None and args.fix)):
        try:
            from src.cli.resource_budget import enforce_cli_memory_budget
            enforce_cli_memory_budget()
        except (OSError,MemoryError) as error:
            print(f'[ZeroNit OPERATIONAL ERROR] Could not enforce 60 MB memory budget: {error}',file=sys.stderr)
            return 2

    if not args.subcommand:
        if args.fix:
            return cmd_scan(args)
        # Standard CLI behavior: show banner and help
        print_banner(False)
        parser.print_help()
        return 0
    elif args.subcommand == "scan":
        return cmd_scan(args)
    elif args.subcommand == "diff":
        args.diff = True
        args.recompile = False
        return cmd_scan(args)
    elif args.subcommand == "rules":
        return cmd_rules(args)
    elif args.subcommand == "verify":
        return cmd_verify(args)
    elif args.subcommand == "review":
        return cmd_review(args)
    elif args.subcommand == "heal":
        return cmd_heal(args)
    elif args.subcommand == "report":
        return cmd_report(args)
    elif args.subcommand == "pr-post":
        return cmd_pr_post(args)
    elif args.subcommand == "mcp":
        return cmd_mcp(args)
    elif args.subcommand == "init":
        return cmd_init(args)
    elif args.subcommand == "install-hook":
        return cmd_install_hook(args)
    else:
        parser.print_help()
        return 0


def cli_entry() -> int:
    emergency_reserve = bytearray(262144)
    try:
        exit_code = main(enforce_budget=True)
    except (MemoryError, RecursionError) as error:
        del emergency_reserve
        message = f'{type(error).__name__}: source analysis exceeded the bounded resource budget'
        print(f'[ZeroNit OPERATIONAL ERROR] {message}', file=sys.stderr)
        if '--json' in sys.argv:
            print(json.dumps(dict(clean=False, defectCount=0, skippedFiles=[], matches=[], errorMessage=message)))
        exit_code = 2
    return exit_code


if __name__ == "__main__":
    sys.exit(cli_entry())
