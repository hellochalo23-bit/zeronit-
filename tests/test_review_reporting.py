"""Review producer/consumer regressions with a real scanner and stubbed models."""

import contextlib
import copy
import io
import json
from pathlib import Path
import sys
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import codex_bridge as bridge
import zeronit
from src.cli.github_pr import extract_inline_comments
from src.cli.pr_features import format_markdown_report, format_sarif_report
from src.cli.review_state import review_summary


def semantic(confirmed=True):
    return {
        "verified_outage": confirmed,
        "verdict": "CONFIRMED_BUG" if confirmed else "FALSE_POSITIVE",
        "semantic_causal_why": (
            "Dynamic input is concatenated into raw SQL."
            if confirmed
            else "The candidate is rejected by source review."
        ),
        "founder_view": {
            "one_sentence_risk": (
                "A supplied value can change the query." if confirmed else ""
            ),
            "real_world_analogy": "Input becomes query syntax." if confirmed else "",
        },
    }


class ReviewReporting(unittest.TestCase):
    def run_review(self, source, fmt, response=None, *, failure=None, extra_args=()):
        def provider(prompt, schema, cwd, trace_dir=None):
            if failure:
                raise failure
            bridge._validate_invoke_schema(response, schema, "Fixture provider")
            return dict(response)

        out, err = io.StringIO(), io.StringIO()
        with (
            patch.object(bridge, "invoke_hydrogen", side_effect=provider),
            patch.object(
                sys,
                "argv",
                [
                    "zeronit",
                    "review",
                    str(source),
                    "--scope",
                    "all",
                    "--format",
                    fmt,
                    *extra_args,
                ],
            ),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            code = zeronit.main()
        return code, out.getvalue(), err.getvalue()

    def fixture(self, root):
        source = Path(root) / "server.ts"
        source.write_text(
            'knex.raw("SELECT id FROM users WHERE id=" + input);\n', encoding="utf8"
        )
        return source

    def test_confirmed_candidate_survives_markdown_sarif_and_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = self.fixture(tmp)
            for fmt in ("markdown", "sarif", "json"):
                with self.subTest(fmt=fmt):
                    code, text, error = self.run_review(source, fmt, semantic())
                    self.assertEqual(code, 0, error)
                    self.assertEqual(error, "")
                    if fmt == "markdown":
                        self.assertNotIn("Review — Clean", text)
                        self.assertIn("A supplied value can change the query.", text)
                    elif fmt == "sarif":
                        results = json.loads(text)["runs"][0]["results"]
                        self.assertEqual(len(results), 1)
                        location = results[0]["locations"][0]["physicalLocation"]
                        self.assertTrue(
                            location["artifactLocation"]["uri"].endswith("server.ts")
                        )
                        self.assertEqual(location["region"]["startLine"], 1)
                    else:
                        result = json.loads(text)
                        self.assertEqual(len(result["scan"]["matches"]), 1)
                        self.assertEqual(
                            result["semantic_reviews"][0]["semantic"]["verdict"],
                            "CONFIRMED_BUG",
                        )
                        self.assertEqual(
                            result["review_summary"]["confirmed_findings"], 1
                        )
                        self.assertEqual(
                            result["review_summary"]["unreviewed_candidates"], 0
                        )
                        self.assertEqual(len(extract_inline_comments(result)), 1)

    def test_rejected_candidate_is_not_promoted_back_to_a_defect(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = self.fixture(tmp)
            for fmt in ("markdown", "sarif"):
                with self.subTest(fmt=fmt):
                    code, text, error = self.run_review(source, fmt, semantic(False))
                    self.assertEqual(code, 0, error)
                    if fmt == "markdown":
                        self.assertIn("Review — Clean", text)
                    else:
                        self.assertEqual(json.loads(text)["runs"][0]["results"], [])

    def test_provider_failure_is_explicit_and_never_a_clean_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = self.fixture(tmp)
            for fmt in ("markdown", "sarif", "json"):
                with self.subTest(fmt=fmt):
                    code, text, error = self.run_review(
                        source,
                        fmt,
                        failure=bridge.BridgeError("fixture provider timeout"),
                    )
                    self.assertEqual(code, 2)
                    self.assertEqual(text, "")
                    self.assertIn("fixture provider timeout", error)

    def test_commit_review_preserves_immutable_source_and_repository_coordinates(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def git(*args):
                return subprocess.run(
                    ["git", *args], cwd=root, check=True, capture_output=True, text=True
                ).stdout.strip()

            git("init", "-q")
            git("config", "user.name", "Reporting Test")
            git("config", "user.email", "report@example.invalid")
            source = root / "server.ts"
            source.write_text("const value = 1;\n", encoding="utf8")
            git("add", ".")
            git("commit", "-qm", "base")
            base = git("rev-parse", "HEAD")
            source.write_text(
                'const marker = "head-context";\nknex.raw("SELECT id FROM users WHERE id=" + input);\n',
                encoding="utf8",
            )
            git("add", ".")
            git("commit", "-qm", "head")
            head = git("rev-parse", "HEAD")
            source.write_text('const marker = "working-tree";\n', encoding="utf8")
            code, text, error = self.run_review(
                root,
                "json",
                semantic(),
                extra_args=("--base-ref", base, "--head-ref", head),
            )
            self.assertEqual(code, 0, error)
            result = json.loads(text)
            candidate = result["semantic_reviews"][0]["candidate"]
            self.assertEqual(candidate["file"], "server.ts")
            self.assertIn("head-context", candidate["snippet"])
            self.assertNotIn("working-tree", candidate["snippet"])
            self.assertEqual(result["scan"]["matches"][0]["file"], "server.ts")
            self.assertEqual(result["review_summary"]["reviewed_commit"], head)
            self.assertIn("`server.ts:2`", format_markdown_report(result))
            location = format_sarif_report(result)["runs"][0]["results"][0][
                "locations"
            ][0]["physicalLocation"]
            self.assertEqual(location["artifactLocation"]["uri"], "server.ts")
            self.assertEqual(location["region"]["startLine"], 2)


class ReviewCompletion(unittest.TestCase):
    def result(self):
        candidate = {
            "file": "server.ts",
            "ruleId": "SQL-1",
            "range": {
                "start": {"line": 4, "column": 0},
                "end": {"line": 4, "column": 12},
            },
        }
        return {
            "review_mode": "candidate",
            "scan": {
                "matches": [
                    {
                        "file": candidate["file"],
                        "ruleId": candidate["ruleId"],
                        "match": {"range": candidate["range"]},
                    }
                ]
            },
            "semantic_reviews": [{"candidate": candidate, "semantic": semantic(False)}],
        }

    def assert_incomplete(self, result):
        self.assertEqual(review_summary(result)["status"], "incomplete")
        md = format_markdown_report(result)
        self.assertIn("Review — Incomplete", md)
        self.assertNotIn("Review — Clean", md)
        run = format_sarif_report(result)["runs"][0]
        self.assertFalse(run["invocations"][0]["executionSuccessful"])
        self.assertTrue(run["invocations"][0]["toolExecutionNotifications"])

    def test_missing_and_duplicate_reviews_do_not_cover_other_candidates(self):
        result = self.result()
        result["semantic_reviews"] = []
        self.assert_incomplete(result)
        result = self.result()
        second = copy.deepcopy(result["scan"]["matches"][0])
        second["file"] = "unreviewed.ts"
        result["scan"]["matches"].append(second)
        result["semantic_reviews"] *= 2
        self.assert_incomplete(result)
        self.assertEqual(review_summary(result)["unreviewed_candidates"], 1)

    def test_partial_scan_and_invalid_verdict_never_become_clean(self):
        for field, value in (
            ("skippedFiles", ["large.ts"]),
            ("errorMessage", "timeout"),
        ):
            with self.subTest(field=field):
                result = self.result()
                result["scan"][field] = value
                self.assert_incomplete(result)
        for verdict, verified in (
            ("UNKNOWN", False),
            ("CONFIRMED_BUG", False),
            ("FALSE_POSITIVE", True),
        ):
            with self.subTest(verdict=verdict, verified=verified):
                result = self.result()
                result["semantic_reviews"][0]["semantic"].update(
                    verdict=verdict, verified_outage=verified
                )
                self.assert_incomplete(result)
                self.assertEqual(format_sarif_report(result)["runs"][0]["results"], [])

    def test_deep_missing_records_and_empty_confirmations_are_incomplete(self):
        for records in ([], [{"semantic": dict(semantic(), findings=[])}]):
            with self.subTest(records=records):
                self.assert_incomplete(
                    {
                        "deep_review": True,
                        "scan": {"matches": []},
                        "semantic_reviews": records,
                    }
                )

    def test_missing_or_inconsistent_scan_metadata_is_incomplete(self):
        for scan in (
            {"clean": True},
            {"matches": [], "defectCount": 1},
            {"matches": self.result()["scan"]["matches"], "clean": True},
        ):
            with self.subTest(scan=scan):
                result = self.result()
                result["scan"] = scan
                self.assert_incomplete(result)

    def test_rejected_and_policy_counts_are_visible_without_defect_resurrection(self):
        for verdict, count_field in (
            ("FALSE_POSITIVE", "rejected_candidates"),
            ("DEFENSIVE_POLICY", "policy_candidates"),
        ):
            with self.subTest(verdict=verdict):
                result = self.result()
                result["semantic_reviews"][0]["semantic"]["verdict"] = verdict
                receipt = review_summary(result)
                self.assertEqual(receipt["status"], "complete")
                self.assertEqual(receipt[count_field], 1)
                self.assertEqual(receipt["confirmed_findings"], 0)
                self.assertEqual(format_sarif_report(result)["runs"][0]["results"], [])

    def test_clean_deep_review_keeps_stage_two_rejections(self):
        result = {
            "deep_review": True,
            "scan": {"matches": []},
            "semantic_reviews": [{"semantic": dict(semantic(False), findings=[])}],
            "gemini_verifier": {
                "accepted_indices": [],
                "rejected": [{"index": 0, "reason": "Guard already handles input"}],
            },
        }
        self.assertIn("Guard already handles input", format_markdown_report(result))
        self.assertIsNone(review_summary(result)["unreviewed_candidates"])
        self.assertIsNone(review_summary(result)["rejected_candidates"])

    def test_scan_only_reports_preserve_static_leads_and_do_not_claim_model_review(
        self,
    ):
        result = self.result()
        result.update(review_mode="scan", semantic_reviews=[])
        receipt = review_summary(result)
        self.assertEqual(receipt["mode"], "scan")
        self.assertEqual(receipt["semantic_reviews"], 0)
        self.assertEqual(len(format_sarif_report(result)["runs"][0]["results"]), 1)
        self.assertIn("selected-static-scan", format_markdown_report(result))

    def test_cli_incomplete_payload_returns_two_in_every_format(self):
        for fmt in ("markdown", "sarif", "json", "text"):
            with self.subTest(fmt=fmt):
                result = self.result()
                result["semantic_reviews"] = []
                result["review_summary"] = {"status": "complete"}
                out = io.StringIO()
                with (
                    patch.object(bridge, "review", return_value=result),
                    patch.object(
                        sys,
                        "argv",
                        [
                            "zeronit",
                            "review",
                            ".",
                            "--format",
                            fmt,
                            "--quiet",
                        ],
                    ),
                    contextlib.redirect_stdout(out),
                ):
                    code = zeronit.main()
                self.assertEqual(code, 2)
                self.assertIn("incomplete", out.getvalue())
