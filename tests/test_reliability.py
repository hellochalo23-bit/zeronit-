"""Production reliability contracts for the CLI, catalog and Git inventory."""
import contextlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import zeronit
from src.cli.compiler import load_catalog
from src.cli.scan_scope import supported_files
from src.cli.scanner import ScanResult, ZeroNitScanner


class ReliabilityTests(unittest.TestCase):
    def test_full_scan_has_headroom_and_explicit_timeout_wins(self):
        with tempfile.TemporaryDirectory() as tmp:
            for arguments, expected in (([], 300.0), (["--timeout", "7"], 7.0)):
                with patch("zeronit.ZeroNitScanner") as scanner:
                    scanner.return_value.scan_paths.return_value = ScanResult()
                    scanner.return_value.scope = "backend"
                    code, _, _ = self.cli("scan", tmp, "--json", *arguments)
                    self.assertEqual(code, 0)
                    self.assertEqual(scanner.call_args.kwargs["timeout"], expected)

    def test_analysis_rejects_nonpositive_or_nonfinite_time_budgets_before_io(self):
        from src.cli.frame_imports import ImportProof
        for timeout in (0, -1, float("nan"), float("inf")):
            with self.subTest(timeout=timeout):
                with patch("src.cli.scanner.compile_rules", side_effect=AssertionError("unexpected compilation")):
                    with self.assertRaises(ValueError):
                        ZeroNitScanner(timeout=timeout)
                with patch("src.cli.frame_imports.supported_files", side_effect=AssertionError("unexpected inventory")):
                    with self.assertRaises(ValueError):
                        ImportProof(Path("."), [], timeout)

    def cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with patch.object(sys, "argv", ["zeronit", *args]), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = zeronit.main()
        return code, out.getvalue(), err.getvalue()

    def test_missing_json_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, out, _ = self.cli("scan", str(Path(tmp) / "missing.py"), "--json")
        self.assertEqual(code, 2)
        self.assertFalse(json.loads(out)["clean"])
        self.assertTrue(json.loads(out)["errorMessage"])

    def test_report_refuses_incomplete_scan(self):
        ctx = {"files": [{"file": "a.py", "text": "x=0", "state": "head"}]}
        with patch("zeronit.ZeroNitScanner") as scanner, patch("codex_bridge.range_context", return_value=ctx):
            for extra in ([], ["--base-ref", "base"]):
                for result in (ScanResult(error_message="injected failure"), ScanResult(skipped_files=["a.py"])):
                    scanner.return_value.scan_paths.return_value = result
                    for fmt in ("json", "sarif", "markdown"):
                        with self.subTest(extra=extra, fmt=fmt, result=result):
                            code, out, err = self.cli("report", ".", "--format", fmt, *extra)
                            self.assertEqual(code, 2)
                            self.assertIn(result.error_message or "a.py", err)
                            if fmt == "json":
                                scan = json.loads(out)["scan"]
                                self.assertFalse(scan["clean"])
                                self.assertEqual(scan["skippedFiles"], result.skipped_files)
                            else:
                                self.assertEqual(out, "")

    def test_range_report_obeys_policy_and_keeps_unrelated_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def git(*args):
                return subprocess.check_output(
                    ["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid", *args],
                    cwd=root, text=True,
                ).strip()

            git("init", "-q")
            (root / ".zeronit.yaml").write_text("ignore_rules:\n  sec-1-sql-injection: ['approved.ts']\n")
            git("add", ".")
            git("commit", "-qm", "base")
            base = git("rev-parse", "HEAD")
            for name in ("approved.ts", "visible.ts"):
                (root / name).write_text("knex.raw('SELECT ' + input);\n")
            git("add", ".")
            git("commit", "-qm", "head")
            proc = subprocess.run([sys.executable, "-B", "zeronit.py", "report", tmp, "--base-ref", base,
                                   "--format", "json"], capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            scan = json.loads(proc.stdout)["scan"]
            self.assertEqual([m["file"] for m in scan["matches"]], ["visible.ts"])
            self.assertFalse(scan["clean"])

    def test_factory_corruption_cannot_shrink_catalog(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "domain-1-concurrency"
            root.mkdir()
            source = next((Path("rules") / root.name).glob("*.yaml")).read_text(encoding="utf8")
            for data in ("", "id: [", "id: missing", source + "\n---\n" + source, "id: bad\n" + source):
                with self.subTest(prefix=data[:20]), self.assertRaises(ValueError):
                    (root / "rules.yaml").write_text(data, encoding="utf8")
                    load_catalog([root])

    def test_inventory_runs_before_compile_and_only_once_per_scan(self):
        from src.cli import compiler, scan_scope

        events = []
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / "one.py").write_text("x=1")
            original = subprocess.run

            def traced(args, **kwargs):
                if "ls-files" in args:
                    events.append("inventory")
                return original(args, **kwargs)

            def compile_catalog(**kwargs):
                events.append("compile")
                return compiler.compile_rules(**kwargs)

            with patch.object(scan_scope.subprocess, "run", side_effect=traced), patch(
                "src.cli.scanner.compile_rules", side_effect=compile_catalog
            ):
                scanner = ZeroNitScanner(policy_roots=[root], inventory_root=root)
                first = scanner.scan_paths([root])
                self.assertTrue(first.clean, first.error_message)
                self.assertEqual(events, ["inventory", "compile"])
                (root / "two.py").write_text("subprocess.run(cmd, shell=True)")
                second = scanner.scan_paths([root])
                self.assertEqual(second.exit_code, 1, second.error_message)
                self.assertEqual(events, ["inventory", "compile", "inventory"])

    def test_failed_inventory_does_not_compile_or_return_clean(self):
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(["git", "init", "-q", tmp], check=True)
            with patch("src.cli.scanner.read_inventory", side_effect=OSError("listing failed")), patch(
                "src.cli.scanner.compile_rules"
            ) as compile_rules:
                code, out, _ = self.cli("scan", tmp, "--json")
            compile_rules.assert_not_called()
            self.assertEqual(code, 2)
            self.assertIn("listing failed", json.loads(out)["errorMessage"])
            self.assertFalse(json.loads(out)["clean"])

    def test_inventory_avoids_capture_threads_and_preserves_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            path = root / "space name.py"
            path.touch()
            inventory = {}
            with patch("src.cli.scan_scope.subprocess.run", wraps=subprocess.run) as run:
                self.assertEqual(supported_files(root, root, {".py"}, inventory=inventory), [path])
                self.assertEqual(inventory[root], b"space name.py\0")
                self.assertFalse(run.call_args.kwargs.get("capture_output"))
                self.assertNotEqual(run.call_args.kwargs.get("stdout"), subprocess.PIPE)
