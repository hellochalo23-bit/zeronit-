"""Project both review schemas into findings and an honest completion receipt."""

from collections import Counter
import json
from typing import Any


def review_mode(result: dict[str, Any]) -> str:
    if result.get("deep_review"):
        return "deep"
    if result.get("review_mode") in ("scan", "candidate", "deep"):
        return result["review_mode"]
    reviews = result.get("semantic_reviews") or []
    if reviews:
        return "candidate" if any("candidate" in r for r in reviews) else "deep"
    return "scan"


def _candidate_key(candidate: Any) -> tuple[str, str, str] | None:
    if not isinstance(candidate, dict):
        return None
    position = candidate.get("range") or {}
    if not isinstance(position, dict) or not isinstance(position.get("start"), dict):
        return None
    line = (position.get("start") or {}).get("line")
    if (
        not isinstance(candidate.get("file"), str)
        or not candidate["file"]
        or not isinstance(candidate.get("ruleId"), str)
        or not candidate["ruleId"]
    ):
        return None
    if type(line) is not int or line < 0:
        return None
    return (
        str(candidate["file"]).replace("\\", "/"),
        candidate["ruleId"],
        json.dumps(position, sort_keys=True),
    )


def _record_findings(record: Any) -> list[dict[str, Any]] | None:
    """None means malformed/incomplete; [] means a valid negative verdict."""
    if not isinstance(record, dict) or not isinstance(record.get("semantic"), dict):
        return None
    semantic = record["semantic"]
    verdict = semantic.get("verdict")
    if verdict not in ("CONFIRMED_BUG", "FALSE_POSITIVE", "DEFENSIVE_POLICY"):
        return None
    confirmed = verdict == "CONFIRMED_BUG"
    if semantic.get("verified_outage") is not confirmed:
        return None
    risk = (semantic.get("founder_view") or {}).get("one_sentence_risk", "")
    if "findings" in semantic:
        findings = semantic["findings"]
        if not isinstance(findings, list) or bool(findings) != confirmed:
            return None
        if any(
            not isinstance(f, dict)
            or not f.get("file")
            or type(f.get("line")) is not int
            or f["line"] < 1
            for f in findings
        ):
            return None
        return [dict(f, founder_risk=f.get("founder_risk", risk)) for f in findings]
    candidate = record.get("candidate")
    if _candidate_key(candidate) is None:
        return None
    if not confirmed:
        return []
    return [
        {
            "file": candidate["file"],
            "line": candidate["range"]["start"]["line"] + 1,
            "ruleId": candidate["ruleId"],
            "description": semantic.get("semantic_causal_why") or risk,
            "causal_why": semantic.get("semantic_causal_why", ""),
            "founder_risk": risk,
        }
    ]


def collect_semantic_findings(result: dict[str, Any]) -> list[dict[str, Any]]:
    findings = []
    for record in result.get("semantic_reviews") or []:
        findings.extend(_record_findings(record) or [])
    return findings


def review_summary(result: dict[str, Any]) -> dict[str, Any]:
    """Compute from records; never trust a cached or user-supplied summary."""
    mode = review_mode(result)
    scan = result.get("scan") or {}
    matches = scan.get("matches") or []
    reviews = result.get("semantic_reviews") or []
    reasons = []
    if not result.get("scan"):
        reasons.append("Scanner result is missing.")
    if not isinstance(scan.get("matches"), list):
        reasons.append("Scanner candidate list is missing or invalid.")
    if "defectCount" in scan and scan["defectCount"] != len(matches):
        reasons.append("Scanner candidate count is inconsistent.")
    if scan.get("clean") is True and matches:
        reasons.append("Scanner clean flag contradicts its candidate list.")
    if scan.get("errorMessage"):
        reasons.append("Scanner failed: " + str(scan["errorMessage"]))
    if scan.get("skippedFiles"):
        reasons.append("Scanner skipped files; coverage is incomplete.")
    rejected = policy = 0
    pending = None
    if mode == "candidate":
        expected = Counter(
            _candidate_key(dict(m, range=(m.get("match") or {}).get("range")))
            for m in matches
        )
        if None in expected:
            reasons.append("Scanner candidate coordinates are missing.")
        for record in reviews:
            key = _candidate_key(record.get("candidate"))
            if _record_findings(record) is None or "findings" in (
                record.get("semantic") or {}
            ):
                reasons.append(
                    "Candidate review has an invalid verdict or coordinates."
                )
                continue
            if key is None or expected[key] < 1:
                reasons.append(
                    "Candidate review is duplicated or does not match a scanner lead."
                )
                continue
            expected[key] -= 1
            verdict = record["semantic"]["verdict"]
            rejected += verdict == "FALSE_POSITIVE"
            policy += verdict == "DEFENSIVE_POLICY"
        pending = sum(expected.values())
        if pending:
            reasons.append(f"{pending} scanner candidate(s) have no valid review.")
    elif mode == "deep":
        if len(reviews) != 1 or any(
            _record_findings(r) is None or "findings" not in (r.get("semantic") or {})
            for r in reviews
        ):
            reasons.append("Deep source review is missing or invalid.")
    elif reviews:
        reasons.append("Scan-only result unexpectedly contains semantic reviews.")
    revision = (result.get("commit_range") or {}).get("head")
    return {
        "status": "incomplete" if reasons else "complete",
        "mode": mode,
        "scope": {
            "scan": "selected-static-scan",
            "candidate": "candidate-snippets-and-supplied-context",
            "deep": "supplied-source-context",
        }[mode],
        "raw_ast_leads": len(matches),
        "semantic_reviews": len(reviews),
        "confirmed_findings": len(collect_semantic_findings(result)),
        "rejected_candidates": rejected if mode == "candidate" else None,
        "policy_candidates": policy if mode == "candidate" else None,
        "unreviewed_candidates": pending,
        "skipped_files": len(scan.get("skippedFiles") or []),
        "reviewed_commit": revision,
        "evidence_basis": (
            "deterministic-static-analysis"
            if mode == "scan"
            else "model-source-assessment; runtime outage not independently executed"
        ),
        "reasons": list(dict.fromkeys(reasons)),
    }


def with_review_summary(result: dict[str, Any]) -> dict[str, Any]:
    result["review_summary"] = review_summary(result)
    return result
