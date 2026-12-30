"""Offline pip CVE-2026-1703 (PR #13777) replay; supply exact parent/repair archives."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
PROBE = r'''
import json, sys, tempfile, zipfile
from pathlib import Path

source = Path(sys.argv[1]).resolve()
src_dir = source / "src"
sys.path.insert(0, str(src_dir))
import pip
from pip._internal.exceptions import InstallationError
from pip._internal.utils.unpacking import is_within_directory, unzip_file

assert Path(pip.__file__).resolve().parent == (src_dir / "pip").resolve()
results = []
for iteration in range(3):
    for mode in (
        "sibling-dir-escape",
        "sibling-file-escape",
        "parent-traversal-control",
        "normal-nested",
        "normal-flatten",
    ):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            target_dir = base / "pkg"
            sibling_dir = base / "pkg_sibling"
            archive = base / "sample.zip"
            with zipfile.ZipFile(archive, "w") as zf:
                if mode == "sibling-dir-escape":
                    zf.writestr("ok.txt", "safe")
                    zf.writestr("../pkg_sibling/escaped.txt", "outside-payload")
                elif mode == "sibling-file-escape":
                    zf.writestr("ok.txt", "safe")
                    zf.writestr("../pkg_evil.txt", "outside-file")
                elif mode == "parent-traversal-control":
                    zf.writestr("ok.txt", "safe")
                    zf.writestr("../outside.txt", "outside-parent")
                elif mode == "normal-nested":
                    zf.writestr("a.txt", "alpha")
                    zf.writestr("sub/b.txt", "beta")
                elif mode == "normal-flatten":
                    zf.writestr("top/a.txt", "alpha")
                    zf.writestr("top/sub/b.txt", "beta")
            try:
                unzip_file(str(archive), str(target_dir), flatten=(mode == "normal-flatten"))
                if mode in ("normal-nested", "normal-flatten"):
                    assert (target_dir / "a.txt").read_text(encoding="utf-8") == "alpha"
                    assert (target_dir / "sub" / "b.txt").read_text(encoding="utf-8") == "beta"
                row = {
                    "iteration": iteration,
                    "case": mode,
                    "state": "extracted",
                    "escaped_sibling_dir": (sibling_dir / "escaped.txt").exists(),
                    "escaped_sibling_file": (base / "pkg_evil.txt").exists(),
                    "escaped_parent": (base / "outside.txt").exists(),
                }
            except InstallationError as error:
                row = {
                    "iteration": iteration,
                    "case": mode,
                    "state": "blocked",
                    "error": str(error),
                    "escaped_sibling_dir": (sibling_dir / "escaped.txt").exists(),
                    "escaped_sibling_file": (base / "pkg_evil.txt").exists(),
                    "escaped_parent": (base / "outside.txt").exists(),
                }
            results.append(row)

print(json.dumps({
    "python": sys.version,
    "pip": pip.__version__,
    "direct_sibling_within": is_within_directory("/tmp/pkg", "/tmp/pkg_sibling/a.txt"),
    "direct_child_within": is_within_directory("/tmp/pkg", "/tmp/pkg/a.txt"),
    "results": results,
}))
'''


def fingerprint(package: Path) -> str:
    digest = sha256()
    for path in sorted(package.rglob("*.py"), key=lambda p: p.relative_to(package).as_posix()):
        if path.is_symlink():
            raise ValueError("Symlink in application package")
        digest.update(path.relative_to(package).as_posix().encode("utf-8") + b"\0" + sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--python", default=sys.executable)
    parser.add_argument("--parent", type=Path, required=True)
    parser.add_argument("--repair", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    manifest = json.loads((ROOT / "tests/fixtures/path_containment/manifest.json").read_text(encoding="utf-8"))["pip"]
    receipt = {}
    for state in ("parent", "repair"):
        source = getattr(args, state).resolve()
        pkg_dir = source / "src" / "pip"
        before = fingerprint(pkg_dir)
        if before != manifest[state]["package_sha256"]:
            raise ValueError(f"{state} package differs from the reviewed exact revision")
        process = subprocess.run(
            [args.python, "-B", "-c", PROBE, str(source)],
            capture_output=True, text=True, encoding="utf-8", timeout=60, check=True,
        )
        data = json.loads(process.stdout)
        if data["direct_child_within"] is not True:
            raise AssertionError(data)
        if data["direct_sibling_within"] is not (state == "parent"):
            raise AssertionError(data)
        for row in data["results"]:
            case = row["case"]
            if case in ("sibling-dir-escape", "sibling-file-escape"):
                if state == "parent":
                    escaped = row["escaped_sibling_dir"] if case == "sibling-dir-escape" else row["escaped_sibling_file"]
                    if row["state"] != "extracted" or not escaped:
                        raise AssertionError(row)
                else:
                    if row["state"] != "blocked" or row["escaped_sibling_dir"] or row["escaped_sibling_file"]:
                        raise AssertionError(row)
            elif case == "parent-traversal-control":
                if row["state"] != "blocked" or row["escaped_parent"]:
                    raise AssertionError(row)
            else:
                if row["state"] != "extracted" or row["escaped_sibling_dir"] or row["escaped_sibling_file"] or row["escaped_parent"]:
                    raise AssertionError(row)
        if fingerprint(pkg_dir) != before:
            raise ValueError("Application package changed during replay")
        target_file = source / "src/pip/_internal/utils/unpacking.py"
        scan = subprocess.run(
            [sys.executable, "-B", str(ROOT / "zeronit.py"), "scan", str(target_file), "--scope", "all", "--json"],
            capture_output=True, text=True, encoding="utf-8", timeout=60,
        )
        wire = json.loads(scan.stdout)
        expected = 1 if state == "parent" else 0
        if (
            scan.returncode != expected
            or wire.get("clean") is not (state == "repair")
            or len(wire["matches"]) != expected
            or wire.get("errorMessage")
            or wire.get("skippedFiles")
        ):
            raise AssertionError({"state": state, "exit": scan.returncode, "scan": wire})
        if expected:
            match = wire["matches"][0]
            if (
                match["ruleId"] != "learned-path-traversal-python"
                or match["match"]["range"]["start"]["line"] + 1 != 86
                or match["match"].get("verification", {}).get("stage") != "python-commonprefix-containment"
            ):
                raise AssertionError(wire)
        if fingerprint(pkg_dir) != before:
            raise ValueError("Application package changed during CLI scan")
        receipt[state] = {
            "revision": manifest[state]["revision"],
            "package_sha256": before,
            "application": data,
            "scan": wire,
        }
    args.out.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    print("Passed: 6 original sibling escapes, 6 repaired blocks, 18 clean/parent controls; original scan 1 / repair scan 0.")


if __name__ == "__main__":
    main()
