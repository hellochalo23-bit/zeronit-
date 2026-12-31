# ZeroNit

Local-first, outage-only code review engine (`$0.00` deterministic AST core + optional `gemini-4-hydrogen-high` Stage 1 & blinded `gemini-3.8-flash-high` Stage 2 verification).

## Install & Setup

Requires **Python 3.11+**, `PyYAML`, and pinned **`ast-grep 0.51.0`** (`ZERONIT_AST_GREP`).

```powershell
# Register global `zeronit` command into Python Scripts/ (zero build deps needed)
python scripts/install_local_cli.py

# Or via standard Python editable install when setuptools is present:
pip install --no-deps --no-build-isolation -e .
```

## Core Commands

- **Instant Local AST Scan ($0.00 CPU)**:
  ```powershell
  zeronit scan . --diff
  zeronit scan path/to/file.ts --promptbox
  ```
- **Zero-Token PR Report (`.coderabbit.yaml` + Diff Secret Gate + Markdown / SARIF 2.1.0)**:
  ```powershell
  zeronit report . --base-ref origin/main --format markdown
  zeronit report . --base-ref origin/main --format sarif --out zeronit.sarif.json
  ```
- **Dual-Model Semantic Review + Verified Surgical Patches**:
  ```powershell
  zeronit review . --base-ref main --deep-review --verify-gemini --suggest-patches --format markdown
  ```
- **Verified Auto-Patch (`heal`)**:
  ```powershell
  zeronit heal path/to/file.ts --stage1-provider hydrogen
  ```
- **GitHub PR Commenter (Sticky Summary + Inline Suggestion Blocks)**:
  ```powershell
  zeronit pr-post zeronit-report.json --repo owner/repo --pr 42 --head-sha <sha>
  ```
- **Repo Onboarding, Pre-Commit Hook & MCP Server**:
  ```powershell
  zeronit init .
  zeronit install-hook .
  zeronit mcp
  ```

Exposes 4 MCP tools over JSON-RPC stdio: `zeronit_scan`, `zeronit_report`, `zeronit_review`, and `zeronit_heal`.

Verified Node outage coverage includes [discarded read chains](docs/read-chain-failures.md),
[unowned child-process startup errors](docs/child-spawn-failures.md), and
[unguarded `crypto.timingSafeEqual` buffer-length crashes](docs/timing-safe-equal-length.md)
(including `stripe/stripe-node` #2928), with paired application failure/repair evidence and bounded provider checks.

Python LOGIC-4 also covers [verified live mapping-view deletion](docs/mapping-view-mutations.md), including Requests PR2737, `learned-path-traversal-python` covers [verified `os.path.commonprefix` sibling-prefix containment bypasses](docs/path-containment-commonprefix.md), including `pip` CVE-2026-1703 and `Starlette` CVE-2023-29159, and Domain 1 `ca-6-subprocess-pipe-deadlock-python` covers [verified `subprocess.Popen` PIPE + `.wait()` deadlocks](docs/subprocess-pipe-deadlock.md), including Robot Framework #4173.
