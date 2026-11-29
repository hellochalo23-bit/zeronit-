"""
Unit Tests for ZeroNit Database Manager & SQLite DDL Schema (Milestone 1)
Verifies table creation, compound B-tree indexes, foreign keys, WAL mode,
transaction management, FTS5 sync triggers, and query methods.
"""

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from src.database.db import ZeroNitDatabaseManager


class TestZeroNitDatabase(unittest.TestCase):
    """Test suite for ZeroNit SQLite database schema and manager."""

    def setUp(self) -> None:
        self.db = ZeroNitDatabaseManager(db_path=":memory:")

    def tearDown(self) -> None:
        self.db.close()

    # -------------------------------------------------------------------------
    # 1. Connection & Schema Initialization
    # -------------------------------------------------------------------------

    def test_schema_creates_all_required_tables(self) -> None:
        """Verify that schema.sql creates all 8 core tables plus FTS5 virtual table."""
        cur = self.db.connection.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table';")
        tables = {row["name"] for row in cur.fetchall()}

        required_tables = {
            "defect_rules",
            "inverted_index",
            "ast_patterns",
            "ai_rationales",
            "test_assertions",
            "tags",
            "rule_tags",
            "schema_migrations",
            "fts_defect_rules",
        }
        for table in required_tables:
            self.assertIn(table, tables, f"Required table '{table}' missing from database")

    def test_foreign_keys_pragma_enabled(self) -> None:
        """Verify foreign keys pragma is actively enforced."""
        cur = self.db.connection.cursor()
        cur.execute("PRAGMA foreign_keys;")
        row = cur.fetchone()
        self.assertEqual(row[0], 1, "Foreign keys must be enabled")

    def test_disk_database_wal_mode(self) -> None:
        """Verify that on-disk database activates WAL journal mode."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            disk_db_path = Path(tmp_dir) / "test_catalog.sqlite"
            disk_db = ZeroNitDatabaseManager(db_path=disk_db_path)
            try:
                cur = disk_db.connection.cursor()
                cur.execute("PRAGMA journal_mode;")
                mode = cur.fetchone()[0]
                self.assertEqual(mode.lower(), "wal", "Disk database must use WAL journal mode")
            finally:
                disk_db.close()

    def test_compound_btree_index_on_inverted_lookup(self) -> None:
        """Verify presence and query plan usage of idx_inverted_lookup compound index."""
        cur = self.db.connection.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='index' AND name='idx_inverted_lookup';")
        self.assertIsNotNone(cur.fetchone(), "Compound index idx_inverted_lookup must exist")

        # Verify query plan utilizes compound index
        cur.execute("""
            EXPLAIN QUERY PLAN
            SELECT rule_id FROM inverted_index
            WHERE language = 'typescript' AND ast_root_node_kind = 'call_expression' AND defect_class = 'CLASS_A_SYNTACTIC';
        """)
        plan = cur.fetchall()
        plan_text = " ".join(str(dict(r)) for r in plan)
        self.assertIn("idx_inverted_lookup", plan_text)

    # -------------------------------------------------------------------------
    # 2. Foreign Key & Integrity Constraints
    # -------------------------------------------------------------------------

    def test_foreign_key_prevents_orphan_ast_pattern(self) -> None:
        """Verify foreign key constraint blocks inserting pattern for nonexistent rule."""
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.insert_ast_pattern(
                rule_id="nonexistent-rule",
                pattern_yaml="{}",
                pattern_structure="foo()",
            )

    def test_language_check_constraint(self) -> None:
        """Verify chk_language rejects unsupported programming languages."""
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.insert_defect_rule(
                rule_id="ruby-001",
                language="ruby",  # Unsupported
                defect_class="CLASS_A_SYNTACTIC",
                category="SECURITY_VULN",
                severity="HIGH",
                title="Ruby Defect",
            )

    def test_defect_class_check_constraint(self) -> None:
        """Verify chk_defect_class rejects invalid class names."""
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.insert_defect_rule(
                rule_id="ts-invalid-001",
                language="typescript",
                defect_class="CLASS_INVALID",  # Not A, B, or C
                category="RACE_CONDITION",
                severity="CRITICAL",
                title="Invalid Class Rule",
            )

    # -------------------------------------------------------------------------
    # 3. Transaction Management
    # -------------------------------------------------------------------------

    def test_transaction_rollback_on_exception(self) -> None:
        """Verify transaction rolls back all changes if an exception occurs."""
        try:
            with self.db.transaction() as cur:
                cur.execute("""
                    INSERT INTO defect_rules (rule_id, language, defect_class, category, severity, title)
                    VALUES ('tx-test-001', 'typescript', 'CLASS_A_SYNTACTIC', 'RACE_CONDITION', 'CRITICAL', 'Tx Test');
                """)
                # Force failure
                raise RuntimeError("Intentional error to trigger rollback")
        except RuntimeError:
            pass

        # Check rule was NOT committed
        rule = self.db.get_rule("tx-test-001")
        self.assertIsNone(rule, "Uncommitted transaction changes must be rolled back")

    # -------------------------------------------------------------------------
    # 4. FTS5 Virtual Table & Trigger Synchronization
    # -------------------------------------------------------------------------

    def test_fts5_sync_triggers_lifecycle(self) -> None:
        """Verify FTS5 virtual table syncs across insert, update, and delete."""
        # 1. Insert primary rule
        self.db.insert_defect_rule(
            rule_id="fts-rule-001",
            language="typescript",
            defect_class="CLASS_C_SEMANTIC",
            category="RACE_CONDITION",
            severity="CRITICAL",
            title="Non-Atomic Transfer Race Condition",
        )

        # 2. Insert rationale
        self.db.insert_ai_rationale(
            rule_id="fts-rule-001",
            founder_impact="Customers charged twice if they click pay repeatedly during checkout.",
            causal_why="Asynchronous event loop interleaves read and write without database locks.",
            prescribed_before="await db.debit();",
            prescribed_after="await db.transaction();",
        )

        # 3. Insert index marker
        self.db.insert_inverted_index_entry(
            rule_id="fts-rule-001",
            language="typescript",
            defect_class="CLASS_C_SEMANTIC",
            ast_root_node_kind="call_expression",
            marker_token="getBalance",
        )

        # Search FTS5 by title word
        results = self.db.search_fts("Transfer")
        self.assertGreaterEqual(len(results), 1)
        self.assertEqual(results[0]["rule_id"], "fts-rule-001")

        # Search FTS5 by founder impact word
        results_impact = self.db.search_fts("checkout")
        self.assertGreaterEqual(len(results_impact), 1)
        self.assertEqual(results_impact[0]["rule_id"], "fts-rule-001")

        # Search FTS5 by causal why word
        results_why = self.db.search_fts("interleaves")
        self.assertGreaterEqual(len(results_why), 1)
        self.assertEqual(results_why[0]["rule_id"], "fts-rule-001")

        # 4. Update rationale and verify FTS update
        self.db.insert_ai_rationale(
            rule_id="fts-rule-001",
            founder_impact="Financial loss occurs because accounts are overdrawn.",
            causal_why="Asynchronous event loop interleaves read and write without database locks.",
            prescribed_before="await db.debit();",
            prescribed_after="await db.transaction();",
        )
        results_updated = self.db.search_fts("overdrawn")
        self.assertGreaterEqual(len(results_updated), 1)
        self.assertEqual(results_updated[0]["rule_id"], "fts-rule-001")

        # 5. Delete rule and verify FTS purge
        self.db.delete_rule("fts-rule-001")
        results_deleted = self.db.search_fts("overdrawn")
        self.assertEqual(len(results_deleted), 0, "Deleted rule must be removed from FTS5 index")

    # -------------------------------------------------------------------------
    # 5. Full Rule Upsert & Inverted Index Queries
    # -------------------------------------------------------------------------

    def test_upsert_full_rule_and_get_rule(self) -> None:
        """Verify upsert_full_rule writes all relations and get_rule reconstructs them."""
        sample_rule = {
            "id": "py-resource-leak-001",
            "language": "python",
            "defect_class": "CLASS_A_SYNTACTIC",
            "category": "RESOURCE_EXHAUSTION",
            "severity": "HIGH",
            "title": "Unclosed File Descriptor Leak Bypassing Context Manager",
            "author": "ZeroNit Core",
            "marker_tokens": ["open", ".read"],
            "tree_sitter_node_kind": "assignment",
            "ast_pattern": {
                "root_node_kinds": ["assignment"],
                "pattern": "$F = open($PATH, $$$ARGS)",
                "not_inside": "with open($PATH, $$$ARGS) as $F: $$$BODY",
            },
            "diagnostic_packet": {
                "founder_impact": "Your server will accumulate open file handles until the OS halts new connections.",
                "causal_why": "Calling open without a with statement leaks descriptors when exceptions occur.",
                "prescribed_fix": {
                    "scope": "SURGICAL_BLOCK_REPLACE",
                    "before": "f = open(path)\ndata = f.read()",
                    "after": "with open(path) as f:\n    data = f.read()",
                },
                "prohibited_modifications": ["Do not alter file path", "Do not modify caller signature"],
                "verification_directive": "pytest tests/test_io.py",
            },
            "test_assertions": [
                {
                    "type": "POSITIVE_MATCH",
                    "description": "Matches bare open() call",
                    "code_snippet": "f = open('config.json'); data = f.read()",
                    "expected_match": True,
                },
                {
                    "type": "NEGATIVE_PASS",
                    "description": "Passes with statement context manager",
                    "code_snippet": "with open('config.json') as f: data = f.read()",
                    "expected_match": False,
                },
            ],
            "tags": ["python", "file-descriptor", "leak"],
        }

        rule_id = self.db.upsert_full_rule(sample_rule)
        self.assertEqual(rule_id, "py-resource-leak-001")

        # Fetch joined rule
        retrieved = self.db.get_rule("py-resource-leak-001")
        self.assertIsNotNone(retrieved)
        assert retrieved is not None
        self.assertEqual(retrieved["language"], "python")
        self.assertEqual(retrieved["category"], "RESOURCE_EXHAUSTION")
        self.assertEqual(retrieved["prescribed_after"], "with open(path) as f:\n    data = f.read()")
        self.assertEqual(len(retrieved["test_assertions"]), 2)
        self.assertIn("python", retrieved["tags"])
        self.assertIn("leak", retrieved["tags"])

        # Query inverted index
        matches = self.db.query_inverted_index(
            language="python",
            ast_root_node_kind="assignment",
            defect_class="CLASS_A_SYNTACTIC",
        )
        self.assertGreaterEqual(len(matches), 1)
        self.assertEqual(matches[0]["rule_id"], "py-resource-leak-001")

    def test_schema_migration_version_and_recording(self) -> None:
        """Verify schema_migrations table tracks initial version and new records."""
        initial_version = self.db.get_schema_version()
        self.assertEqual(initial_version, 1)

        self.db.record_migration(2, "Test migration step", "abc123sha")
        self.assertEqual(self.db.get_schema_version(), 2)


if __name__ == "__main__":
    unittest.main()
