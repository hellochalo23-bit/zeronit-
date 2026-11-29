"""
Unit Tests for ZeroNit Rule & Catalog Validator Engine (Milestone 1)
Verifies schema validation, Tree-sitter node classification matrices,
dialect trap detection, metavariable binding invariants, and circuit breaker checks.
"""

import tempfile
import unittest
from pathlib import Path

from src.engine.validator import CANONICAL_TREE_SITTER_KINDS, ZeroNitValidator, main


class TestZeroNitValidator(unittest.TestCase):
    """Test suite for ZeroNit rule and catalog validator."""

    def setUp(self) -> None:
        self.validator = ZeroNitValidator()

    # -------------------------------------------------------------------------
    # 1. Valid Rules Validation
    # -------------------------------------------------------------------------

    def test_valid_typescript_rule_passes(self) -> None:
        """Verify valid TypeScript concurrency rule passes all 4 tiers."""
        rule = {
            "id": "ts-concurrency-001",
            "language": "typescript",
            "defect_class": "CLASS_A_SYNTACTIC",
            "category": "RACE_CONDITION",
            "severity": "CRITICAL",
            "title": "Unsynchronized Read-Modify-Write Bank Balance Race Condition",
            "marker_tokens": ["getBalance", "debitAccount"],
            "tree_sitter_node_kind": "call_expression",
            "rule": {
                "pattern": "const $BAL = await $DB.getBalance($ACC); $$$MIDDLE; await $DB.debitAccount($ACC, $AMT);",
                "not_inside": "await $DB.transaction(async ($TX) => { $$$BODY })",
            },
            "founder_impact": "If two customers click Pay at the exact same millisecond, both get charged twice.",
            "causal_why": "Without wrapping getBalance and debitAccount in an atomic database transaction with row-level locks, concurrent requests read stale balances.",
            "fix": "await $DB.transaction(async (tx) => { const $BAL = await tx.getBalanceForUpdate($ACC); $$$MIDDLE; await tx.debitAccount($ACC, $AMT); });",
            "test_assertions": [
                {
                    "type": "POSITIVE_MATCH",
                    "description": "Matches bare debit without transaction",
                    "code_snippet": "const balance = await db.getBalance(acc); await debit(acc, amt);",
                    "expected_match": True,
                }
            ],
            "tags": ["typescript", "concurrency"],
        }
        report = self.validator.validate_rule_dict(rule)
        self.assertTrue(report.is_valid, f"Expected rule to pass, got errors: {report.errors}")
        self.assertEqual(len(report.errors), 0)

    def test_valid_python_rule_passes(self) -> None:
        """Verify valid Python resource leak rule passes with canonical 'call' and 'assignment'."""
        rule = {
            "id": "py-resource-001",
            "language": "python",
            "defect_class": "CLASS_A_SYNTACTIC",
            "category": "RESOURCE_EXHAUSTION",
            "severity": "HIGH",
            "title": "Unclosed File Descriptor Leak Bypassing Context Manager",
            "marker_tokens": ["open", ".read"],
            "tree_sitter_node_kind": "assignment",
            "rule": {
                "pattern": "$F = open($PATH, $$$ARGS)",
                "not_inside": "with open($PATH, $$$ARGS) as $F: $$$BODY",
            },
            "founder_impact": "Your server will quietly accumulate open file handles on disk until the OS refuses new connections.",
            "causal_why": "Calling open without a Python context manager leaves operating system file descriptors open when exceptions occur.",
            "fix": "with open($PATH, $$$ARGS) as $F: $$$BODY",
            "test_assertions": [
                {
                    "type": "POSITIVE_MATCH",
                    "description": "Matches bare open()",
                    "code_snippet": "f = open('test.txt'); data = f.read()",
                    "expected_match": True,
                }
            ],
            "tags": ["python", "resource-leak"],
        }
        report = self.validator.validate_rule_dict(rule)
        self.assertTrue(report.is_valid, f"Expected rule to pass, got errors: {report.errors}")

    def test_valid_swift_rule_passes(self) -> None:
        """Verify valid Swift rule passes with do_statement and call_expression."""
        rule = {
            "id": "swift-actor-leak-001",
            "language": "swift",
            "defect_class": "CLASS_A_SYNTACTIC",
            "category": "RACE_CONDITION",
            "severity": "CRITICAL",
            "title": "Non-Isolated Mutable State Escaping Actor Boundary",
            "marker_tokens": ["nonisolated", "var "],
            "tree_sitter_node_kind": "variable_declaration",
            "rule": {
                "pattern": "actor $ACTOR { $$$BEFORE; nonisolated var $PROP: $TYPE = $VAL; $$$AFTER; }",
            },
            "founder_impact": "Your iOS app will crash randomly with Thread Sanitizer memory corruption exceptions during concurrent background syncs.",
            "causal_why": "Declaring a mutable stored property as nonisolated within a Swift actor bypasses actor mailbox synchronization.",
            "fix": "actor $ACTOR { $$$BEFORE; private var $PROP: $TYPE = $VAL; $$$AFTER; }",
            "test_assertions": [
                {
                    "type": "POSITIVE_MATCH",
                    "description": "Matches nonisolated var",
                    "code_snippet": "actor Store { nonisolated var token: String = '' }",
                    "expected_match": True,
                }
            ],
            "tags": ["swift", "concurrency"],
        }
        report = self.validator.validate_rule_dict(rule)
        self.assertTrue(report.is_valid, f"Expected Swift rule to pass, got errors: {report.errors}")

    # -------------------------------------------------------------------------
    # 2. Dialect Trap Detection
    # -------------------------------------------------------------------------

    def test_python_call_expression_dialect_trap_detected(self) -> None:
        """Verify that Python rules using 'call_expression' instead of 'call' are flagged."""
        rule = {
            "id": "py-trap-001",
            "language": "python",
            "tree_sitter_node_kind": "call_expression",  # Trap: should be 'call'
            "rule": {"pattern": "foo()"},
        }
        report = self.validator.validate_rule_dict(rule)
        self.assertFalse(report.is_valid)
        self.assertTrue(any("Tree-sitter Dialect Trap" in err and "'call'" in err for err in report.errors))

    def test_python_await_expression_dialect_trap_detected(self) -> None:
        """Verify that Python rules using 'await_expression' instead of 'await' are flagged."""
        rule = {
            "id": "py-trap-002",
            "language": "python",
            "tree_sitter_node_kind": "await_expression",  # Trap: should be 'await'
            "rule": {"pattern": "await foo()"},
        }
        report = self.validator.validate_rule_dict(rule)
        self.assertFalse(report.is_valid)
        self.assertTrue(any("Tree-sitter Dialect Trap" in err and "'await'" in err for err in report.errors))

    def test_swift_try_statement_dialect_trap_detected(self) -> None:
        """Verify that Swift rules using 'try_statement' instead of 'do_statement' are flagged."""
        rule = {
            "id": "sw-trap-001",
            "language": "swift",
            "tree_sitter_node_kind": "try_statement",  # Trap: should be 'do_statement'
            "rule": {"pattern": "try foo()"},
        }
        report = self.validator.validate_rule_dict(rule)
        self.assertFalse(report.is_valid)
        self.assertTrue(any("Tree-sitter Dialect Trap" in err and "'do_statement'" in err for err in report.errors))

    # -------------------------------------------------------------------------
    # 3. Metavariable Binding Validation
    # -------------------------------------------------------------------------

    def test_unbound_metavariable_in_fix_flagged(self) -> None:
        """Verify that an uncaptured metavariable in fix template is flagged as an error."""
        rule = {
            "id": "ts-metavar-unbound-001",
            "language": "typescript",
            "rule": {
                "pattern": "const $BAL = await $DB.getBalance($ACC);",
            },
            # Fix references $UNBOUND_ORPHAN which never appears in pattern
            "fix": "await $DB.transfer($ACC, $BAL, $UNBOUND_ORPHAN);",
        }
        report = self.validator.validate_rule_dict(rule)
        self.assertFalse(report.is_valid)
        self.assertTrue(any("Metavariable Binding Error" in err and "$UNBOUND_ORPHAN" in err or "UNBOUND_ORPHAN" in err for err in report.errors))

    def test_transform_metavariable_allowed_in_fix(self) -> None:
        """Verify that a metavariable created in transform block is treated as bound."""
        rule = {
            "id": "py-transform-001",
            "language": "python",
            "tree_sitter_node_kind": "call",
            "rule": {
                "pattern": "datetime.utcnow()",
            },
            "transform": {
                "TIMEZONE_AWARE": {
                    "replace": {
                        "source": "datetime.now()",
                        "replace": "datetime.now()",
                        "by": "datetime.now(timezone.utc)",
                    }
                }
            },
            "fix": "$TIMEZONE_AWARE",
        }
        report = self.validator.validate_rule_dict(rule)
        # Should not flag $TIMEZONE_AWARE as unbound
        binding_errors = [e for e in report.errors if "Metavariable Binding Error" in e]
        self.assertEqual(len(binding_errors), 0, f"Transform vars should be bound: {binding_errors}")

    # -------------------------------------------------------------------------
    # 4. Circuit Breaker Test Assertion Validation
    # -------------------------------------------------------------------------

    def test_circuit_breaker_structure_validation(self) -> None:
        """Verify circuit breaker assertion must contain defectiveSnippet, postFixSnippet, and verificationAssertions."""
        rule_broken_cb = {
            "id": "ts-cb-broken-001",
            "language": "typescript",
            "rule": {"pattern": "foo()"},
            "circuit_breaker": {
                # Missing defectiveSnippet and postFixSnippet
                "expectedMatch": True,
            },
        }
        report = self.validator.validate_rule_dict(rule_broken_cb)
        self.assertFalse(report.is_valid)
        self.assertTrue(any("defectiveSnippet" in err for err in report.errors))
        self.assertTrue(any("postFixSnippet" in err for err in report.errors))

    # -------------------------------------------------------------------------
    # 5. Full Master Catalog Validation
    # -------------------------------------------------------------------------

    def test_master_catalog_validation_draft202012(self) -> None:
        """Verify master catalog dictionary validates cleanly against Draft 2020-12 schema."""
        catalog = {
            "version": "1.0.0",
            "generatedAt": "2026-10-21T12:00:00Z",
            "catalogChecksum": "a" * 64,
            "rules": [
                {
                    "id": "ts-rule-001",
                    "language": "typescript",
                    "defectClass": "CLASS_A_SYNTACTIC",
                    "category": "RACE_CONDITION",
                    "severity": "CRITICAL",
                    "title": "Test Title For Catalog Rule",
                    "markerTokens": ["getBalance"],
                    "astPattern": {
                        "rootNodeKinds": ["call_expression"],
                        "pattern": "await db.getBalance()",
                    },
                    "diagnosticPacket": {
                        "founderImpact": "Customers are charged twice for orders.",
                        "causalWhy": "Asynchronous event loop ticks interleave reads and writes without locks.",
                        "prescribedFix": {
                            "before": "await db.getBalance();",
                            "after": "await db.transaction();",
                            "scope": "SURGICAL_BLOCK_REPLACE",
                        },
                        "prohibitedModifications": ["Do not rewrite callers"],
                        "verificationDirective": "npm test",
                    },
                    "testAssertions": [
                        {
                            "type": "POSITIVE_MATCH",
                            "description": "Matches sequence",
                            "codeSnippet": "await db.getBalance()",
                            "expectedMatch": True,
                        }
                    ],
                    "tags": ["concurrency"],
                }
            ],
            "invertedIndex": {
                "typescript": {
                    "call_expression": [
                        {
                            "ruleId": "ts-rule-001",
                            "defectClass": "CLASS_A_SYNTACTIC",
                            "markerToken": "getBalance",
                            "signatureHash": "b" * 64,
                            "priority": 100,
                        }
                    ]
                }
            },
        }
        report = self.validator.validate_catalog_dict(catalog)
        self.assertTrue(report.is_valid, f"Catalog should validate, got errors: {report.errors}")

    # -------------------------------------------------------------------------
    # 6. File & CLI Validation
    # -------------------------------------------------------------------------

    def test_validate_rule_file_and_cli_runner(self) -> None:
        """Verify validating a file on disk and CLI entrypoint return code 0 on success."""
        with tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False, encoding="utf-8") as f:
            f.write("""
id: ts-file-test-001
language: typescript
defect_class: CLASS_A_SYNTACTIC
category: RACE_CONDITION
severity: CRITICAL
title: "Test File Rule"
marker_tokens: ["foo"]
tree_sitter_node_kind: "call_expression"
rule:
  pattern: "foo($ARG)"
founder_impact: "Business impact consequence plain english sentence."
causal_why: "Technical physics failure mechanism description sentence."
fix: "safeFoo($ARG)"
test_assertions:
  - type: POSITIVE_MATCH
    description: "Matches foo"
    code_snippet: "foo(1)"
    expected_match: true
""")
            temp_path = Path(f.name)

        try:
            report = self.validator.validate_rule_file(temp_path)
            self.assertTrue(report.is_valid, f"File should pass: {report.errors}")

            # Test CLI entrypoint
            exit_code = main([str(temp_path)])
            self.assertEqual(exit_code, 0)
        finally:
            temp_path.unlink(missing_ok=True)


    def test_validate_multidocument_rule_file_checks_later_documents(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "rules.yaml"
            first = "id: rule-typescript\nlanguage: typescript\ncategory: FATAL_CRASH\n"
            second = "id: rule-tsx\nlanguage: tsx\ncategory: SECURITY_VULN\n"
            path.write_text(first + "---\n" + second, encoding="utf-8")
            self.assertTrue(self.validator.validate_rule_file(path).is_valid)
            self.assertEqual(main([str(path)]), 0)

            path.write_text(first + "---\n" + second.replace("SECURITY_VULN", "RUNTIME_OUTAGE"),
                            encoding="utf-8")
            report = self.validator.validate_rule_file(path)
            self.assertFalse(report.is_valid)
            self.assertTrue(any("Document 2 (rule-tsx)" in error for error in report.errors))
            self.assertEqual(main([str(path)]), 1)


if __name__ == "__main__":
    unittest.main()
