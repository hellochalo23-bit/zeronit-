"""Setup helpers for local CLI installation, .github workflow init, git pre-commit hook, and ast-grep 0.51.0 lookup."""

from __future__ import annotations

from fnmatch import fnmatchcase
import json
import os
from pathlib import Path
import shutil
import subprocess
from typing import Any

from .filesystem_boundary import BoundaryError, check_entry, check_git_tree

WORKFLOW_REL = Path(".github/workflows/zeronit-pr-review.yml")
PINNED_AST_GREP_VERSION = "ast-grep 0.51.0"


def find_pinned_ast_grep(explicit: str | None = None) -> str | None:
    """Locate a local ast-grep 0.51.0 executable without guessing or downgrading."""
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit))
    env_override = os.environ.get("ZERONIT_AST_GREP")
    if env_override:
        candidates.append(Path(env_override))

    npx_cache = Path.home() / "AppData" / "Local" / "npm-cache" / "_npx"
    if npx_cache.is_dir():
        for exe in sorted(npx_cache.glob("**/ast-grep.exe")):
            candidates.append(exe)
    for found in filter(None, [shutil.which("ast-grep"), shutil.which("ast-grep.exe")]):
        candidates.append(Path(found))

    seen: set[str] = set()
    for cand in candidates:
        try:
            resolved = str(cand.resolve())
        except OSError:
            continue
        if resolved in seen or not cand.is_file():
            continue
        seen.add(resolved)
        try:
            proc = subprocess.run([resolved, "--version"], capture_output=True, text=True, timeout=5)
            if proc.returncode == 0 and proc.stdout.strip() == PINNED_AST_GREP_VERSION:
                return resolved
        except (OSError, subprocess.SubprocessError):
            continue
    return None


def mcp_client_config(engine_root: Path, python_exe: str | None = None) -> dict[str, Any]:
    """Return ready-to-paste MCP server configuration for Claude Code, Codex, and Cursor."""
    py = str(python_exe or Path(r"E:\Website\Python\python.exe"))
    if not Path(py).is_file():
        py = "python"
    script = str(Path(engine_root).resolve() / "zeronit.py")
    env_block: dict[str, str] = {"PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"}
    pinned = find_pinned_ast_grep()
    if pinned:
        env_block["ZERONIT_AST_GREP"] = pinned
    return {
        "mcpServers": {
            "zeronit": {
                "command": py,
                "args": [script, "mcp"],
                "env": env_block,
            }
        }
    }


def _safe_write_repo_file(repo_root: Path, rel_path: Path, content: str, *, force: bool = False) -> Path:
    root = repo_root.resolve()
    target = root / rel_path
    if rel_path.is_absolute() or ".." in rel_path.parts:
        raise ValueError(f"Unsafe target path: {rel_path}")
    for ancestor in [target.parent, *target.parent.parents]:
        if ancestor == root:
            break
        if ancestor.is_symlink() or (hasattr(ancestor, "is_junction") and ancestor.is_junction()):
            raise BoundaryError(f"Refusing symlink/junction ancestor: {ancestor}")
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists() or target.is_symlink():
        check_entry(target, root)
        if not force:
            raise FileExistsError(f"Refusing to overwrite existing file without --force: {target}")
    target.write_text(content, encoding="utf-8", newline="\n")
    return target


def init_repo(repo_path: Path, engine_root: Path, *, force: bool = False) -> dict[str, Any]:
    """Install ZeroNit GitHub Action workflow into target repo and return MCP setup snippet."""
    root = Path(repo_path).resolve()
    if not root.is_dir():
        raise ValueError(f"Target repository directory does not exist: {root}")
    src_workflow = Path(engine_root).resolve() / WORKFLOW_REL
    if not src_workflow.is_file():
        raise FileNotFoundError(f"Missing workflow template: {src_workflow}")
    written = _safe_write_repo_file(root, WORKFLOW_REL, src_workflow.read_text(encoding="utf-8"), force=force)
    return {
        "workflow_installed": str(written),
        "mcp_config": mcp_client_config(engine_root),
    }


def install_git_hook(repo_path: Path, engine_root: Path, python_exe: str, *, force: bool = False) -> Path:
    """Install a shift-left pre-commit hook running fast AST scan + diff secret check."""
    root = Path(repo_path).resolve()
    git_dir = root / ".git"
    if not git_dir.is_dir():
        raise ValueError(f"Not a Git repository root: {root}")
    check_git_tree(root)
    zn_py = (Path(engine_root).resolve() / "zeronit.py").as_posix()
    py_norm = Path(python_exe).resolve().as_posix()
    pinned = find_pinned_ast_grep()
    env_export = f'export ZERONIT_AST_GREP="{Path(pinned).as_posix()}"\n' if pinned else ""
    hook_body = (
        "#!/bin/sh\n"
        "# ZeroNit shift-left pre-commit guard (AST outages + diff secret check)\n"
        f"{env_export}"
        f'"{py_norm}" "{zn_py}" scan . --diff --scope backend --quiet\n'
        "status=$?\n"
        "if [ \"$status\" -ne 0 ]; then\n"
        "  echo \"[ZeroNit] Pre-commit blocked: fix outage-level defect or operational error before commit.\"\n"
        "  exit $status\n"
        "fi\n"
    )
    return _safe_write_repo_file(root, Path(".git/hooks/pre-commit"), hook_body, force=force)


def match_coderabbit_instructions(file_paths: list[str], cr_config: dict[str, Any]) -> list[dict[str, str]]:
    """Return matching .coderabbit.yaml path_instructions for supplied repository-relative paths."""
    if not cr_config:
        return []
    matched: list[dict[str, str]] = []
    for item in cr_config.get("path_instructions") or []:
        glob = item.get("path", "")
        inst = item.get("instructions", "")
        if not glob or not inst:
            continue
        if any(fnmatchcase(p.replace("\\", "/").lstrip("./"), glob) for p in file_paths):
            matched.append({"path": glob, "instructions": inst})
    return matched
