"""GitHub Pull Request sticky summary & inline committable suggestion poster (stdlib-only)."""

from __future__ import annotations

import json
import os
import re
from typing import Any, Callable
import urllib.error
import urllib.request

from .pr_features import _collect_semantic_findings, format_markdown_report

DEFAULT_API_URL = "https://api.github.com"
DEFAULT_STICKY_MARKER = "<!-- zeronit-pr-review -->"
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


class GitHubPRError(Exception):
    """Raised when GitHub PR posting inputs or HTTP requests fail."""


def _request_json(
    method: str,
    url: str,
    token: str,
    payload: dict[str, Any] | None = None,
    *,
    opener: Callable[..., Any] = urllib.request.urlopen,
) -> tuple[int, Any]:
    if not url.startswith(("https://", "http://")):
        raise GitHubPRError(f"Unsupported GitHub API URL scheme: {url}")
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "User-Agent": "ZeroNit-PR-Review/1.0",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    data = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload, ensure_ascii=True).encode("utf-8")

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with opener(req, timeout=30) as resp:
            status = getattr(resp, "status", 200)
            raw = resp.read().decode("utf-8", "replace")
            return status, json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace") if hasattr(exc, "read") else str(exc)
        raise GitHubPRError(f"GitHub API {method} {url} failed ({exc.code}): {body[:400]}") from exc
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise GitHubPRError(f"GitHub API request error: {exc}") from exc


def validate_repo_and_pr(repo: str, pr_number: int, token: str) -> tuple[str, int, str]:
    repo_clean = str(repo or "").strip()
    if not _REPO_RE.match(repo_clean):
        raise GitHubPRError(f"Invalid GitHub repository slug: {repo!r}")
    if type(pr_number) is not int or pr_number <= 0:
        raise GitHubPRError(f"Invalid pull request number: {pr_number!r}")
    tok_clean = str(token or "").strip()
    if not tok_clean:
        raise GitHubPRError("Missing GitHub token (pass --token or set GITHUB_TOKEN)")
    return repo_clean, pr_number, tok_clean


def find_sticky_comment_id(
    repo: str,
    pr_number: int,
    token: str,
    *,
    api_url: str = DEFAULT_API_URL,
    marker: str = DEFAULT_STICKY_MARKER,
    opener: Callable[..., Any] = urllib.request.urlopen,
) -> int | None:
    base = api_url.rstrip("/")
    for page in range(1, 6):
        url = f"{base}/repos/{repo}/issues/{pr_number}/comments?per_page=100&page={page}"
        _, comments = _request_json("GET", url, token, opener=opener)
        if not isinstance(comments, list) or not comments:
            break
        for c in comments:
            if isinstance(c, dict) and marker in str(c.get("body") or ""):
                cid = c.get("id")
                if isinstance(cid, int):
                    return cid
        if len(comments) < 100:
            break
    return None


def upsert_sticky_comment(
    repo: str,
    pr_number: int,
    token: str,
    markdown_body: str,
    *,
    api_url: str = DEFAULT_API_URL,
    marker: str = DEFAULT_STICKY_MARKER,
    opener: Callable[..., Any] = urllib.request.urlopen,
) -> dict[str, Any]:
    repo, pr_number, token = validate_repo_and_pr(repo, pr_number, token)
    body = markdown_body if marker in markdown_body else f"{marker}\n{markdown_body}"
    base = api_url.rstrip("/")
    existing_id = find_sticky_comment_id(repo, pr_number, token, api_url=base, marker=marker, opener=opener)
    if existing_id is not None:
        _, updated = _request_json(
            "PATCH",
            f"{base}/repos/{repo}/issues/comments/{existing_id}",
            token,
            {"body": body},
            opener=opener,
        )
        return {"action": "updated", "comment_id": updated.get("id", existing_id)}
    _, created = _request_json(
        "POST",
        f"{base}/repos/{repo}/issues/{pr_number}/comments",
        token,
        {"body": body},
        opener=opener,
    )
    return {"action": "created", "comment_id": created.get("id")}


def extract_inline_comments(
    review_result: dict[str, Any],
    *,
    secret_findings: list[dict[str, Any]] | None = None,
    max_comments: int = 25,
) -> list[dict[str, Any]]:
    """Build inline GitHub PR review comments with committable suggestion blocks."""
    comments: list[dict[str, Any]] = []
    secrets_list = list(secret_findings if secret_findings is not None else (review_result.get("secret_findings") or []))
    for sec in secrets_list:
        path = str(sec.get("file") or "").replace("\\", "/").lstrip("./")
        line = int(sec.get("line") or 0)
        if not path or line < 1:
            continue
        comments.append({
            "path": path,
            "line": line,
            "side": "RIGHT",
            "body": f"**ZeroNit Exposed Secret** (`{sec.get('ruleId')}`): {sec.get('description')} (`{sec.get('masked_preview')}`)",
        })

    for sem in _collect_semantic_findings(review_result):
        path = str(sem.get("file") or "").replace("\\", "/").lstrip("./")
        line = int(sem.get("line") or 0)
        if not path or line < 1:
            continue
        parts = [f"**ZeroNit Model-Confirmed Defect**: {sem.get('description', '')}"]
        patch = sem.get("suggested_patch") or {}
        if patch.get("verified_patch") and isinstance(patch.get("replacement_code"), str):
            start_l = int(patch.get("start_line") or line)
            end_l = int(patch.get("end_line") or start_l)
            entry: dict[str, Any] = {"path": path, "line": end_l, "side": "RIGHT"}
            if start_l < end_l:
                entry["start_line"] = start_l
                entry["start_side"] = "RIGHT"
            parts.append("```suggestion\n" + patch["replacement_code"].rstrip("\r\n") + "\n```")
            entry["body"] = "\n\n".join(parts)
            comments.append(entry)
        else:
            comments.append({"path": path, "line": line, "side": "RIGHT", "body": "\n\n".join(parts)})
        if len(comments) >= max_comments:
            break

    return comments[:max_comments]


def post_pr_review(
    review_result: dict[str, Any],
    repo: str,
    pr_number: int,
    token: str,
    *,
    head_sha: str = "",
    post_inline: bool = True,
    api_url: str = DEFAULT_API_URL,
    marker: str = DEFAULT_STICKY_MARKER,
    opener: Callable[..., Any] = urllib.request.urlopen,
) -> dict[str, Any]:
    """Post/update idempotent sticky PR summary and optional inline suggestion comments."""
    repo, pr_number, token = validate_repo_and_pr(repo, pr_number, token)
    base = api_url.rstrip("/")
    secret_findings = review_result.get("secret_findings")
    markdown = format_markdown_report(review_result, secret_findings=secret_findings)
    sticky = upsert_sticky_comment(repo, pr_number, token, markdown, api_url=base, marker=marker, opener=opener)

    inline_result: dict[str, Any] = {"posted": 0, "status": "skipped_no_comments"}
    inline_comments = extract_inline_comments(review_result, secret_findings=secret_findings)
    if post_inline and head_sha.strip() and inline_comments:
        payload = {
            "commit_id": head_sha.strip(),
            "event": "COMMENT",
            "comments": inline_comments,
        }
        try:
            _, rev = _request_json(
                "POST",
                f"{base}/repos/{repo}/pulls/{pr_number}/reviews",
                token,
                payload,
                opener=opener,
            )
            inline_result = {"posted": len(inline_comments), "status": "posted", "review_id": rev.get("id")}
        except GitHubPRError as exc:
            if "(422)" in str(exc):
                inline_result = {"posted": 0, "status": "skipped_422_outside_diff", "detail": str(exc)}
            else:
                raise
    elif inline_comments and not head_sha.strip():
        inline_result = {"posted": 0, "status": "skipped_missing_head_sha"}

    return {"sticky_comment": sticky, "inline_review": inline_result}


def env_github_defaults() -> tuple[str, int | None, str, str]:
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    token = os.environ.get("GITHUB_TOKEN", "")
    head_sha = os.environ.get("GITHUB_SHA", "")
    raw_pr = os.environ.get("PR_NUMBER", "")
    if not raw_pr:
        m = re.match(r"^refs/pull/(\d+)/", os.environ.get("GITHUB_REF", ""))
        if m:
            raw_pr = m.group(1)
    pr_num = int(raw_pr) if raw_pr.isdigit() else None
    return repo, pr_num, token, head_sha
