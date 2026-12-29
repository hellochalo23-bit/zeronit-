"""
ZeroNit 5-Pillar Surgical Diagnostic Packet & Terminal Formatter
==============================================================
Formats detected defects into turnkey promptbox payloads according to
02_Specifications/spec-zeronit-surgical-diagnostic-packet.md.
"""

from __future__ import annotations

import os
from typing import Any, Dict


# ANSI Terminal Colors
class Colors:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[38;5;196m"
    GREEN = "\033[38;5;46m"
    YELLOW = "\033[38;5;220m"
    CYAN = "\033[38;5;51m"
    MAGENTA = "\033[38;5;201m"
    GRAY = "\033[38;5;244m"
    BG_RED = "\033[48;5;52m"


def format_diagnostic_packet(match: Dict[str, Any], rule: Dict[str, Any]) -> str:
    """
    Format a defect match into the 5-Pillar Surgical Diagnostic Packet.
    This Markdown string is ready to inject directly into Claude Code / Codex.
    """
    rule_id = rule.get("id", match.get("ruleId", "unknown-rule"))
    severity = rule.get("severity", "CRITICAL")
    category = rule.get("category", "RUNTIME_DEFECT")
    file_path = match.get("file", "unknown_file")
    
    # Calculate line numbers (1-indexed for human / agent display)
    range_info = match.get("range", {})
    start_line = range_info.get("start", {}).get("line", 0) + 1
    end_line = range_info.get("end", {}).get("line", 0) + 1
    
    founder_impact = rule.get("founderImpact", "Lethal runtime crash or security flaw detected.")
    causal_why = rule.get("causalWhy", "Runtime physics failure causes unhandled exception or data corruption.")
    
    prescribed = rule.get("prescribedFix", {})
    after_code = prescribed.get("after", "").strip()
    
    guardrails = rule.get("guardrails", {})
    scope = guardrails.get("scope", "SURGICAL_BLOCK_REPLACE")
    prohibitions = guardrails.get("prohibitedModifications", [
        "Do NOT rewrite the surrounding function.",
        "Do NOT modify method signature or return types.",
        "Make the smallest possible contiguous edit."
    ])
    
    verification = guardrails.get("verificationDirective", rule.get("verificationDirective", "Run test suite to verify fix."))
    lang = rule.get("language", "typescript").lower()
    comment_prefix = "# " if lang in ("python", "ruby") else "// "
    
    # Format negative guardrails
    guardrail_lines = "\n".join(f"- {p}" for p in prohibitions)
    
    # Language-correct label and safe non-destructive replacement guidance
    if scope == "LINE_REPLACE":
        action_header = f"{comment_prefix}PRESCRIBED LINE FIX (Target lines {start_line}–{end_line}):"
    else:
        action_header = f"{comment_prefix}REFERENCE FIX PATTERN (Adapt to preserve existing function identity & contracts):"

    policy_warning = category == "DEFENSIVE_POLICY"
    report_title = "ZeroNit Defensive Policy Warning" if policy_warning else "ZeroNit Surgical Diagnostic Report"
    explanation = "Why the policy flagged this cleanup" if policy_warning else "Why this will fail at runtime"
    id_label = "Rule ID" if policy_warning else "Defect ID"
    guidance = prescribed.get('guidance')
    fix_section = (f"**5. Remediation guidance**:\n{guidance}" if guidance else
                   f"**5. Prescribed Reference Fix (Pattern)**:\n```{lang}\n{action_header}\n{after_code}\n```")
    packet = f"""🚨 **{report_title}** ({id_label}: `{rule_id}`)

**1. Location**: `{file_path}` (Lines {start_line}–{end_line})
**2. Flaw**: {severity} {category} (`{rule_id}`)
**3. 👑 Founder Impact**: {founder_impact}
**4. {explanation}**:
   {causal_why}

{fix_section}

**6. Guardrails (Strict Constraints)**:
{guardrail_lines}
- Make the smallest possible contiguous edit preserving function identity.

**7. Verification Directive**:
- {verification}
"""
    return packet


def format_terminal_alert(match: Dict[str, Any], rule: Dict[str, Any], index: int = 1, total: int = 1) -> str:
    """
    Format a defect match into a high-contrast terminal card with ANSI colors.
    """
    rule_id = rule.get("id", match.get("ruleId", "unknown-rule"))
    severity = rule.get("severity", "CRITICAL")
    category = rule.get("category", "RUNTIME_DEFECT")
    file_path = match.get("file", "unknown_file")
    
    range_info = match.get("range", {})
    start_line = range_info.get("start", {}).get("line", 0) + 1
    end_line = range_info.get("end", {}).get("line", 0) + 1
    
    founder_impact = rule.get("founderImpact", "Lethal runtime crash or security flaw detected.")
    causal_why = rule.get("causalWhy", "")
    verification = rule.get("guardrails", {}).get("verificationDirective", rule.get("verificationDirective", ""))
    lang = rule.get("language", "typescript").lower()
    
    matched_lines = match.get("lines", "").strip()
    
    # Header badge
    sev_color = Colors.RED if severity == "CRITICAL" else Colors.YELLOW
    card = []
    card.append(f"{sev_color}┌{'─'*78}┐{Colors.RESET}")
    label = "POLICY WARNING" if category == "DEFENSIVE_POLICY" else "OUTAGE DEFECT"
    card.append(f"{sev_color}│ 🚨 [ZeroNit {label} {index}/{total}] {rule_id.upper()} ({severity} {category}){Colors.RESET}")
    card.append(f"{sev_color}├{'─'*78}┤{Colors.RESET}")
    
    # Location
    card.append(f"│ 📍 {Colors.BOLD}Location{Colors.RESET}   : {Colors.CYAN}{file_path}:{start_line}-{end_line}{Colors.RESET}")
    
    # Founder Impact
    card.append(f"│ 👑 {Colors.YELLOW}{Colors.BOLD}Founder Risk{Colors.RESET}: {founder_impact}")
    
    # Causal Why
    if causal_why:
        card.append(f"│ 🔬 {Colors.BOLD}Causal Why{Colors.RESET}  : {causal_why}")
        
    # Matched Code Snippet
    card.append(f"{sev_color}├{'─'*78}┤{Colors.RESET}")
    card.append(f"│ {Colors.BOLD}Flawed Code (Lines {start_line}–{end_line}):{Colors.RESET}")
    for line in matched_lines.splitlines()[:10]:
        card.append(f"│   {Colors.RED}- {line}{Colors.RESET}")
    if len(matched_lines.splitlines()) > 10:
        card.append(f"│   {Colors.GRAY}... ({len(matched_lines.splitlines()) - 10} more lines){Colors.RESET}")
        
    # Prescribed Fix
    prescribed = rule.get("prescribedFix", {})
    after_code = prescribed.get("after", "").strip()
    guidance = prescribed.get('guidance')
    if guidance:
        card.append(f"{sev_color}├{'─'*78}┤{Colors.RESET}")
        card.append(f"│ {Colors.GREEN}{Colors.BOLD}Remediation guidance:{Colors.RESET}")
        for line in guidance.splitlines():
            card.append(f"│   {line}")
    if after_code:
        card.append(f"{sev_color}├{'─'*78}┤{Colors.RESET}")
        card.append(f"│ {Colors.GREEN}{Colors.BOLD}Prescribed Reference Fix Pattern:{Colors.RESET}")
        for line in after_code.splitlines()[:10]:
            card.append(f"│   {Colors.GREEN}+ {line}{Colors.RESET}")
            
    # Verification
    if verification:
        card.append(f"{sev_color}├{'─'*78}┤{Colors.RESET}")
        card.append(f"│ 🧪 {Colors.BOLD}Verification Directive{Colors.RESET}: {Colors.CYAN}{verification}{Colors.RESET}")
        
    card.append(f"{sev_color}└{'─'*78}┘{Colors.RESET}")
    return "\n".join(card)
