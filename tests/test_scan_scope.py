"""Scope contracts for the stock ZeroNit scanner and its native backend."""
import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from src.cli.scanner import ZeroNitScanner


class TestScanScope(unittest.TestCase):
    def test_backend_and_all_apply_the_same_policy_to_native_and_class_b(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            subprocess.run(["git", "init", "-q", root], check=True)
            for rel in ("src/live.ts", "src/live.spec.ts", "app/views/ui.ts", "tests/fixture.ts",
                        "src/private.ts", "src/keep.ts", "src/test_first.py", "src/.internal/probe.ts"):
                target = root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("os.system(command)\n" if target.suffix == ".py" else
                                  "const query = 'SELECT ' + input;\nknex.raw('SELECT ' + input);\n",
                                  encoding="utf-8")
            (root / ".zeronitignore").write_text("/src/*.ts\n!/src/live.ts\n!/src/keep.ts\n", encoding="utf-8")
            backend = ZeroNitScanner(scope="backend")
            audit = ZeroNitScanner(scope="all")

            def match_files(result):
                self.assertFalse(result.has_error, result.error_message)
                return {Path(m.file).relative_to(root).as_posix() for m in result.matches}

            self.assertEqual(match_files(backend.scan_paths([root])), {"src/live.ts", "src/keep.ts"})
            self.assertEqual(match_files(backend.scan_diff(root)), {"src/live.ts", "src/keep.ts"})
            self.assertEqual(match_files(backend.scan_paths([root/"app"])), {"app/views/ui.ts"})
            self.assertEqual(match_files(backend.scan_diff(root/"tests")), {"tests/fixture.ts"})
            self.assertEqual(match_files(backend.scan_paths([root/"tests/fixture.ts"])), {"tests/fixture.ts"})
            self.assertEqual(match_files(audit.scan_paths([root])),
                             {"src/live.ts", "src/keep.ts", "app/views/ui.ts", "tests/fixture.ts", "src/test_first.py"})
            self.assertEqual(backend.scan_paths([root]).scope_excluded_files, 5)

    def test_all_scope_skips_yarn_archives_in_both_scan_stages(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            yarn = root / ".yarn/releases"
            yarn.mkdir(parents=True)
            source = "os.system(command);"
            (root / "app.py").write_text(source, encoding="utf-8")
            (yarn / "bundled.py").write_text(source, encoding="utf-8")
            (yarn / "yarn.cjs").write_bytes(b"// finally release " + b"x" * 1_000_000)

            result = ZeroNitScanner(scope="all").scan_paths([root])

            self.assertFalse(result.has_error, result.error_message)
            self.assertEqual(result.skipped_files, [])
            self.assertEqual({Path(m.file) for m in result.matches}, {root / "app.py"})

    def test_ignored_class_b_candidate_never_reaches_the_verifier(self):
        from unittest.mock import patch
        with TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "test_case.py").write_text("conn = pool.getconn()\n", encoding="utf-8")
            scanner = ZeroNitScanner(scope="backend")
            with patch("src.cli.scanner.analyze_file") as verify:
                result = scanner.scan_paths([root])
            self.assertTrue(result.clean)
            self.assertEqual(result.scope_excluded_files, 1)
            verify.assert_not_called()


    def test_rule_policy_is_rule_specific_and_isolated_to_each_repository(self):
        with TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            first, second = base / "first", base / "second"
            for root in (first, second):
                root.mkdir()
                subprocess.run(["git", "init", "-q", root], check=True)
                (root / "src").mkdir()
                (root / "src/approved.ts").write_text(
                    "knex.raw('SELECT ' + input);\nfetch(req.query.url);\n", encoding="utf-8",
                )
            (first / "src/outside.ts").write_text("knex.raw('SELECT ' + input);\n", encoding="utf-8")
            (first / ".zeronit.yml").write_text(
                'ignore_rules:\n  sec-1-sql-injection:\n    - "src/approv*.ts"\n', encoding="utf-8",
            )
            scanner = ZeroNitScanner(scope="all")
            result = scanner.scan_paths([first, second])
            self.assertFalse(result.has_error, result.error_message)
            self.assertEqual(result.rule_suppressed_findings, 1)
            self.assertEqual({(Path(m.file).relative_to(base).as_posix(), m.rule_id) for m in result.matches}, {
                ("first/src/approved.ts", "sec-2-ssrf-dynamic-url-typescript"),
                ("first/src/outside.ts", "sec-1-sql-injection-typescript"),
                ("second/src/approved.ts", "sec-1-sql-injection-typescript"),
                ("second/src/approved.ts", "sec-2-ssrf-dynamic-url-typescript"),
            })
            (first / ".zeronit.yaml").write_text("ignore_rules: broken\n", encoding="utf-8")
            with self.assertLogs("src.cli.scan_scope", level="WARNING"):
                unfiltered = scanner.scan_paths([first / "src/approved.ts"])
            self.assertEqual(unfiltered.rule_suppressed_findings, 0)
            self.assertIn("sec-1-sql-injection-typescript", {m.rule_id for m in unfiltered.matches})

    def test_pinned_rule_policy_is_inactive_on_checkout_drift(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", "-q", root], check=True)
            source = root / "approved.ts"
            source.write_text("knex.raw('SELECT ' + input);\n", encoding="utf-8")
            dependency = root / "helper.ts"
            dependency.write_text("export const safe = 1;\n", encoding="utf-8")
            subprocess.run(["git", "-C", root, "add", "approved.ts", "helper.ts"], check=True)
            subprocess.run(["git", "-C", root, "-c", "user.name=Scope Test", "-c", "user.email=scope@example.invalid",
                            "commit", "-qm", "policy fixture"], check=True)
            revision = subprocess.check_output(["git", "-C", root, "rev-parse", "HEAD"], text=True).strip()
            (root / ".zeronit.yaml").write_text(
                f'ignore_rules_revision: "{revision}"\nignore_rules:\n'
                '  sec-1-sql-injection-typescript:\n    - "approved.ts"\n', encoding="utf-8",
            )
            scanner = ZeroNitScanner(scope="backend")
            approved = scanner.scan_paths([source])
            self.assertEqual((approved.exit_code, approved.rule_suppressed_findings), (0, 1))
            dependency.write_text("export const safe = 2;\n", encoding="utf-8")
            with self.assertLogs("src.cli.scan_scope", level="WARNING"):
                drifted = scanner.scan_paths([source])
            self.assertEqual((drifted.exit_code, drifted.rule_suppressed_findings), (1, 0))

