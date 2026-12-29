import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from src.cli.pr_features import (
    filter_paths_with_coderabbit,
    format_markdown_report,
    format_sarif_report,
    load_coderabbit_config,
    scan_diff_secrets,
)
import zeronit as zn


class TestCodeRabbitParityFeatures(unittest.TestCase):
    def test_load_coderabbit_config_parses_filters_and_redacts_instructions(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".coderabbit.yaml").write_text(
                "reviews:\n"
                "  profile: chill\n"
                "  path_filters:\n"
                "    - \"src/**\"\n"
                "    - \"!src/**/*.test.ts\"\n"
                "  path_instructions:\n"
                "    - path: \"src/api/**\"\n"
                "      instructions: \"Check SQL with API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz\"\n"
                "  auto_review:\n"
                "    base_branches:\n"
                "      - main\n",
                encoding="utf-8",
            )
            cfg = load_coderabbit_config(root)
        self.assertEqual(cfg["source_file"], ".coderabbit.yaml")
        self.assertEqual(cfg["profile"], "chill")
        self.assertEqual(cfg["auto_review_base_branches"], ["main"])
        self.assertNotIn("sk-proj-", cfg["path_instructions"][0]["instructions"])
        kept = filter_paths_with_coderabbit(
            ["src/api/users.ts", "src/api/users.test.ts", "docs/readme.md"],
            cfg,
        )
        self.assertEqual(kept, ["src/api/users.ts"])

    def test_scan_diff_secrets_catches_added_keys_and_masks_preview(self):
        secret_tok = "ghp_" + ("AbCd1234EfGh5678IjKl9012")
        diff = (
            "diff --git a/src/config.ts b/src/config.ts\n"
            "--- a/src/config.ts\n"
            "+++ b/src/config.ts\n"
            "@@ -10,2 +10,4 @@\n"
            " export const port = 3000;\n"
            "+export const dummy = 'ghp_examplePlaceholder00000000000000';\n"
            f"+export const ghToken = '{secret_tok}';\n"
            "-export const old = 'postgres://user:oldpass@host/db';\n"
        )
        findings = scan_diff_secrets(diff)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["ruleId"], "SEC-SECRET-GITHUB")
        self.assertEqual(findings[0]["file"], "src/config.ts")
        self.assertEqual(findings[0]["line"], 12)
        self.assertNotIn(secret_tok, json.dumps(findings))
        self.assertIn("ghp_", findings[0]["masked_preview"])

    def test_markdown_and_sarif_formatters_include_verified_suggestions(self):
        review_res = {
            "deep_review": True,
            "scan": {"clean": True, "matches": []},
            "semantic_reviews": [{
                "semantic": {
                    "verified_outage": True,
                    "verdict": "CONFIRMED_BUG",
                    "founder_view": {"one_sentence_risk": "Unparameterized SQL breaks query boundaries."},
                    "findings": [{
                        "file": "src\\db\\query.ts",
                        "line": 13,
                        "description": "raw interpolation via sql.raw",
                        "causal_why": "Missing parameter binding",
                        "suggested_patch": {
                            "verified_patch": True,
                            "start_line": 13,
                            "end_line": 13,
                            "replacement_code": "return sql`${sql.ref(column)}->${sql.val(path)}`;",
                        },
                    }],
                }
            }],
            "gemini_verifier": {
                "accepted_indices": [0],
                "rejected": [{"index": 1, "reason": "TRIGGER_5_COSMETIC"}],
            },
        }
        md = format_markdown_report(review_res, secret_findings=[])
        self.assertIn("ZeroNit Outage & Security Review", md)
        self.assertIn("```suggestion", md)
        self.assertIn("sql.val(path)", md)
        self.assertIn("Accepted: 1, Rejected FPs: 1", md)

        sarif = format_sarif_report(review_res, secret_findings=[])
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["results"]), 1)
        uri = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        self.assertEqual(uri, "src/db/query.ts")

    def test_clean_markdown_report_stays_concise_and_cringe_free(self):
        md = format_markdown_report({"deep_review": True, "scan": {"clean": True, "matches": []}, "semantic_reviews": [{"semantic": {
            "verified_outage": False, "verdict": "FALSE_POSITIVE", "findings": [],
        }}]})
        self.assertIn("ZeroNit Review — Clean", md)
        self.assertIn("0 verified outage defects", md)

    def test_zeronit_report_cli_runs_diff_secrets_and_outputs_sarif(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=repo, check=True)
            (repo / "app.ts").write_text("export const x = 1;\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-qm", "base"], cwd=repo, check=True)
            base = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()
            secret = "AKIA" + "Z9X8W7V6U5T4S3R2"
            (repo / "app.ts").write_text(f"export const x = 1;\nexport const k = '{secret}';\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-qm", "head"], cwd=repo, check=True)
            out_file = repo / "out.sarif.json"
            with patch("sys.argv", ["zeronit", "report", str(repo), "--base-ref", base, "--format", "sarif", "--out", str(out_file)]):
                code = zn.main(enforce_budget=False)
            self.assertEqual(code, 0)
            sarif = json.loads(out_file.read_text(encoding="utf-8"))
            rules = [r["ruleId"] for r in sarif["runs"][0]["results"]]
            self.assertIn("SEC-SECRET-AWS", rules)
            self.assertNotIn(secret, out_file.read_text(encoding="utf-8"))

    def test_cli_10mb_and_deep_nesting_fail_closed_under_budget(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "bundle.min.js").write_bytes(b"const a=1;" + b" " * 10_000_000)
            deep_ts = ("if (x) {\n" * 300) + "  let y = 1;\n" + ("}\n" * 300)
            (root / "deep.ts").write_text(deep_ts, encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, "zeronit.py", "scan", str(root), "--scope", "all", "--json"],
                cwd=Path(__file__).resolve().parent.parent,
                capture_output=True,
                text=True,
                timeout=30,
            )
        self.assertEqual(proc.returncode, 2)
        payload = json.loads(proc.stdout)
        self.assertFalse(payload["clean"])
        self.assertTrue(any("bundle.min.js" in s or "deep.ts" in s for s in payload["skippedFiles"]))


if __name__ == "__main__":
    unittest.main()
