"""
ZeroNit E2E Test Suite - Tier 3: Cross-Feature Interactions & Latency Stress Test
Verifies pairwise and cross-feature interactions:
  1. Multi-language catalog loading & strict language scope isolation
  2. FTS5 full-text search across defect classes and compound relational filters
  3. Inverted index lookup latency stress test verifying <= 1.0 ms CPU time per lookup
  4. Relational cascade integrity & multi-tag junction joins
"""

import json
import sqlite3
import time
import unittest
from typing import Dict, List, Any

from tests.e2e.fixtures import (
    init_test_database,
    populate_sample_database,
    generate_sample_catalog_dict
)


class TestTier3CrossFeature(unittest.TestCase):
    """Tier 3: Pairwise interactions, FTS5 search across classes, and sub-millisecond latency stress testing."""

    def setUp(self):
        """Set up in-memory database with canonical tables and sample rules."""
        self.conn = init_test_database()
        populate_sample_database(self.conn)
        self.catalog = generate_sample_catalog_dict()

    def tearDown(self):
        """Clean up database connection."""
        self.conn.close()

    # =========================================================================
    # 1. MULTI-LANGUAGE CATALOG LOADING & LANGUAGE ISOLATION (3 Tests)
    # =========================================================================

    def test_cross_language_catalog_loading(self):
        """1.1 Unified SQLite database and JSON catalog concurrently host TS, Python, and Swift rules."""
        cursor = self.conn.cursor()
        cursor.execute("SELECT DISTINCT language FROM defect_rules ORDER BY language;")
        languages = [row[0] for row in cursor.fetchall()]
        self.assertIn("typescript", languages)
        self.assertIn("python", languages)
        self.assertIn("swift", languages)

        # JSON catalog validation
        cat_langs = {r["language"] for r in self.catalog["rules"]}
        self.assertEqual(cat_langs, {"typescript", "python", "swift"})

    def test_language_isolation_no_cross_contamination(self):
        """1.2 Level 1 language filtering strictly isolates rules; TS queries never return Python or Swift."""
        cursor = self.conn.cursor()
        cursor.execute("""
            SELECT r.rule_id, r.language 
            FROM inverted_index i
            JOIN defect_rules r ON i.rule_id = r.rule_id
            WHERE i.language = 'typescript';
        """)
        ts_rules = cursor.fetchall()
        self.assertGreater(len(ts_rules), 0)
        for row in ts_rules:
            self.assertEqual(row["language"], "typescript", "Query with language='typescript' must never return other languages")

        # Python check
        cursor.execute("""
            SELECT r.rule_id, r.language 
            FROM inverted_index i
            JOIN defect_rules r ON i.rule_id = r.rule_id
            WHERE i.language = 'python';
        """)
        py_rules = cursor.fetchall()
        self.assertGreater(len(py_rules), 0)
        for row in py_rules:
            self.assertEqual(row["language"], "python")

    def test_multi_language_distribution_balance(self):
        """1.3 Inverted index maintains distinct root node mappings per language without cross-pollution."""
        index = self.catalog["invertedIndex"]
        self.assertIn("statement_block", index["typescript"])
        self.assertIn("function_definition", index["python"])
        self.assertIn("call_expression", index["swift"])
        
        # Verify TS does not have Python's function_definition in this sample
        self.assertNotIn("function_definition", index["typescript"])

    # =========================================================================
    # 2. FTS5 FULL-TEXT SEARCH ACROSS DEFECT CLASSES (4 Tests)
    # =========================================================================

    def test_fts5_cross_class_search(self):
        """2.1 FTS5 query on 'leak' matches across both Class A and Class C defect rules."""
        cursor = self.conn.cursor()
        cursor.execute("""
            SELECT f.rule_id, r.defect_class, r.category
            FROM fts_defect_rules f
            JOIN defect_rules r ON f.rule_id = r.rule_id
            WHERE fts_defect_rules MATCH 'leak'
            ORDER BY r.defect_class;
        """)
        matches = cursor.fetchall()
        self.assertGreaterEqual(len(matches), 2)
        classes_found = {row["defect_class"] for row in matches}
        self.assertIn("CLASS_A_SYNTACTIC", classes_found)
        self.assertIn("CLASS_C_SEMANTIC", classes_found)

    def test_fts5_combined_relational_predicate(self):
        """2.2 Combining relational WHERE clauses with FTS5 MATCH isolates security injection rule."""
        cursor = self.conn.cursor()
        cursor.execute("""
            SELECT r.rule_id, r.severity, r.defect_class
            FROM defect_rules r
            JOIN fts_defect_rules f ON r.rule_id = f.rule_id
            WHERE r.defect_class = 'CLASS_B_TAINT'
              AND r.severity = 'CRITICAL'
              AND fts_defect_rules MATCH 'injection';
        """)
        rows = cursor.fetchall()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["rule_id"], "py-sec-sqli-001")

    def test_fts5_prefix_and_boolean_queries(self):
        """2.3 FTS5 supports prefix matching ('transact*') and boolean operators ('leak OR race')."""
        cursor = self.conn.cursor()
        
        # Prefix query
        cursor.execute("SELECT rule_id FROM fts_defect_rules WHERE fts_defect_rules MATCH 'transact*';")
        prefix_matches = [row[0] for row in cursor.fetchall()]
        self.assertIn("ts-concurrency-race-001", prefix_matches)

        # Boolean OR query
        cursor.execute("SELECT rule_id FROM fts_defect_rules WHERE fts_defect_rules MATCH 'leak OR race';")
        or_matches = [row[0] for row in cursor.fetchall()]
        self.assertIn("ts-concurrency-race-001", or_matches)
        self.assertIn("py-mutable-default-arg-001", or_matches)

    def test_fts5_ranking_and_bm25(self):
        """2.4 FTS5 bm25 ranking function ranks results deterministically."""
        cursor = self.conn.cursor()
        cursor.execute("""
            SELECT rule_id, bm25(fts_defect_rules) AS rank
            FROM fts_defect_rules
            WHERE fts_defect_rules MATCH 'SQL'
            ORDER BY rank;
        """)
        rows = cursor.fetchall()
        self.assertGreater(len(rows), 0)
        # Verify rank is a float
        self.assertIsInstance(rows[0]["rank"], float)

    # =========================================================================
    # 3. INVERTED INDEX LOOKUP LATENCY STRESS TEST (<= 1.0 ms) (2 Tests)
    # =========================================================================

    def test_inverted_index_submillisecond_latency(self):
        """3.1 Stress test Level 1 + Level 2 inverted index lookup: Mean <= 0.415 ms, p99 <= 1.0 ms."""
        cursor = self.conn.cursor()
        
        # Scale database with 150 synthetic inverted index entries across languages
        synthetic_data = []
        for i in range(150):
            r_id = f"scale-rule-{i:03d}"
            lang = ["typescript", "python", "swift"][i % 3]
            d_class = ["CLASS_A_SYNTACTIC", "CLASS_B_TAINT", "CLASS_C_SEMANTIC"][i % 3]
            node_kind = f"node_kind_{i % 15}"
            marker = f"token_{i % 25}"
            
            cursor.execute("""
                INSERT OR IGNORE INTO defect_rules (rule_id, language, defect_class, category, severity, title)
                VALUES (?, ?, ?, 'SECURITY_VULN', 'HIGH', 'Scale Test Rule');
            """, (r_id, lang, d_class))
            synthetic_data.append((r_id, lang, d_class, node_kind, marker, f"hash_{i}"))

        cursor.executemany("""
            INSERT INTO inverted_index (rule_id, language, defect_class, ast_root_node_kind, marker_token, signature_hash)
            VALUES (?, ?, ?, ?, ?, ?);
        """, synthetic_data)
        self.conn.commit()

        # Run 1,000 lookup iterations and measure CPU time per lookup
        latencies_ms = []
        iterations = 1000
        
        target_lang = "typescript"
        target_node = "statement_block"
        target_marker = "getBalance"

        query = """
            SELECT rule_id FROM inverted_index
            WHERE language = ? AND ast_root_node_kind = ? AND marker_token = ?;
        """
        
        for _ in range(iterations):
            start = time.perf_counter()
            cursor.execute(query, (target_lang, target_node, target_marker))
            results = cursor.fetchall()
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            latencies_ms.append(elapsed_ms)

        latencies_ms.sort()
        mean_latency = sum(latencies_ms) / len(latencies_ms)
        p99_latency = latencies_ms[int(iterations * 0.99)]
        max_latency = latencies_ms[-1]

        # Invariant Assertions:
        # ADR-004 specification requires sub-millisecond execution: Mean <= 0.415 ms, p99 <= 1.0 ms
        self.assertLessEqual(
            mean_latency, 0.415,
            f"Mean lookup latency {mean_latency:.4f} ms must be <= 0.415 ms"
        )
        self.assertLessEqual(
            p99_latency, 1.0,
            f"99th percentile lookup latency {p99_latency:.4f} ms must be <= 1.0 ms"
        )
        self.assertLessEqual(
            max_latency, 15.0,
            f"Max lookup latency {max_latency:.4f} ms must not exhibit severe pauses"
        )

    def test_in_memory_hash_dispatch_latency(self):
        """3.2 In-memory hash dispatch latency: 10,000 lookups execute in < 0.05 ms per lookup."""
        index = self.catalog["invertedIndex"]
        
        latencies = []
        iterations = 10000
        for _ in range(iterations):
            t0 = time.perf_counter()
            # Direct O(1) hash dispatch
            candidates = index.get("typescript", {}).get("statement_block", [])
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            latencies.append(elapsed_ms)

        mean_ms = sum(latencies) / len(latencies)
        self.assertLessEqual(mean_ms, 0.05, f"In-memory hash dispatch {mean_ms:.5f} ms must be <= 0.05 ms")

    # =========================================================================
    # 4. RELATIONAL CASCADE INTEGRITY & TAG JUNCTION JOINS (2 Tests)
    # =========================================================================

    def test_cascade_delete_integrity(self):
        """4.1 Deleting a rule from defect_rules cascades deletion to all child tables."""
        cursor = self.conn.cursor()
        rule_to_delete = "ts-concurrency-race-001"
        
        # Verify entry exists across tables
        cursor.execute("SELECT COUNT(*) FROM inverted_index WHERE rule_id = ?", (rule_to_delete,))
        self.assertEqual(cursor.fetchone()[0], 1)
        cursor.execute("SELECT COUNT(*) FROM ai_rationales WHERE rule_id = ?", (rule_to_delete,))
        self.assertEqual(cursor.fetchone()[0], 1)
        cursor.execute("SELECT COUNT(*) FROM test_assertions WHERE rule_id = ?", (rule_to_delete,))
        self.assertGreater(cursor.fetchone()[0], 0)

        # Delete from defect_rules
        cursor.execute("DELETE FROM defect_rules WHERE rule_id = ?", (rule_to_delete,))
        self.conn.commit()

        # All child tables must cascade to 0 rows
        cursor.execute("SELECT COUNT(*) FROM inverted_index WHERE rule_id = ?", (rule_to_delete,))
        self.assertEqual(cursor.fetchone()[0], 0)
        cursor.execute("SELECT COUNT(*) FROM ai_rationales WHERE rule_id = ?", (rule_to_delete,))
        self.assertEqual(cursor.fetchone()[0], 0)
        cursor.execute("SELECT COUNT(*) FROM test_assertions WHERE rule_id = ?", (rule_to_delete,))
        self.assertEqual(cursor.fetchone()[0], 0)

    def test_tag_junction_multi_rule_retrieval(self):
        """4.2 Tag junction joins correctly retrieve multi-tagged rules across languages."""
        cursor = self.conn.cursor()
        
        # Insert a shared tag 'concurrency'
        cursor.execute("INSERT INTO tags (tag_name) VALUES ('concurrency');")
        tag_id = cursor.lastrowid
        
        # Tag ts-concurrency-race-001 and swift-actor-retain-cycle-001
        cursor.execute("INSERT INTO rule_tags (rule_id, tag_id) VALUES ('ts-concurrency-race-001', ?);", (tag_id,))
        cursor.execute("INSERT INTO rule_tags (rule_id, tag_id) VALUES ('swift-actor-retain-cycle-001', ?);", (tag_id,))
        self.conn.commit()

        # Query rules by tag
        cursor.execute("""
            SELECT r.rule_id, r.language
            FROM defect_rules r
            JOIN rule_tags rt ON r.rule_id = rt.rule_id
            JOIN tags t ON rt.tag_id = t.tag_id
            WHERE t.tag_name = 'concurrency'
            ORDER BY r.language;
        """)
        tagged_rules = cursor.fetchall()
        self.assertEqual(len(tagged_rules), 2)
        tagged_langs = {row["language"] for row in tagged_rules}
        self.assertEqual(tagged_langs, {"typescript", "swift"})


if __name__ == "__main__":
    unittest.main()
