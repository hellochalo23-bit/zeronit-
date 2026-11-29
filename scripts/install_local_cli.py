#!/usr/bin/env python3
"""Install `zeronit` command-line wrapper into Python's Scripts directory without external build deps."""
from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.cli.setup_tools import find_pinned_ast_grep


def main() -> int:
    py_exe = Path(sys.executable).resolve()
    scripts_dir = py_exe.parent / "Scripts"
    scripts_dir.mkdir(parents=True, exist_ok=True)
    pinned = find_pinned_ast_grep()
    cmd_path = scripts_dir / "zeronit.cmd"
    lines = ["@echo off"]
    if pinned:
        lines.append(f'if "%ZERONIT_AST_GREP%"=="" set "ZERONIT_AST_GREP={pinned}"')
    lines.append(f'"{py_exe}" "{ROOT / "zeronit.py"}" %*')
    cmd_path.write_text("\r\n".join(lines) + "\r\n", encoding="utf-8")
    print(f"Installed {cmd_path}")
    if pinned:
        print(f"Auto-pinned ast-grep 0.51.0: {pinned}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
