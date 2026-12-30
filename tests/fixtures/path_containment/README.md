# Upstream path-containment fixtures

Inert text extracts from upstream repositories used as regression fixtures for Python `os.path.commonprefix` path-containment bypasses (`learned-path-traversal-python`):

- `pip_parent.txt` / `pip_repair.txt`: `is_within_directory` from `pypa/pip` `src/pip/_internal/utils/unpacking.py` (CVE-2026-1703 / PR #13777, MIT License — see `LICENSE-pip.txt`).
- `starlette_parent.txt` / `starlette_repair.txt`: `StaticFiles.lookup_path` from `encode/starlette` `starlette/staticfiles.py` (CVE-2023-29159 / GHSA-v5gw-mw7f-84px, BSD-3-Clause License — see `LICENSE-Starlette.txt`).

All fixture bytes are LF-normalized and verified against `manifest.json`.
