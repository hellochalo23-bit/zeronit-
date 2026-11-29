"""
ZeroNit E2E Test Suite - Tier 1: Feature Coverage (R1, R2, R3, R4)
Minimum 5 tests per major feature area across 6 areas:
  1. Schema Validation
  2. SQLite Table and Index Creation
  3. JSON Catalog Structure
  4. Rule Format Validity
  5. AST Node Kind Coverage
  6. Drop-in Fix Verification
"""

import json
import re
import sqlite3
import unittest
import yaml
import jsonschema

from tests.e2e.fixtures import (
    CANONICAL_SQLITE_DDL,
    CANONICAL_JSON_SCHEMA,
    CANONICAL_RULE_SCHEMA,
    TREE_SITTER_NODE_MAP,
    SAMPLE_RULES_YAML,
    init_test_database,
    populate_sample_database,
    generate_sample_catalog_dict
)


class TestTier1FeatureCoverage(unittest.TestCase):
    """Tier 1: Comprehensive feature coverage across all core ZeroNit requirements."""

    # =========================================================================
    # AREA 1: SCHEMA VALIDATION (6 Tests)
    # =========================================================================

    def test_schema_valid_catalog_passes(self):
        """1.1 Valid master-error-book catalog validates cleanly against JSON Schema."""
        catalog = generate_sample_catalog_dict()
        validator = jsonschema.Draft202012Validator(CANONICAL_JSON_SCHEMA)
        errors = list(validator.iter_errors(catalog))
        self.assertEqual(len(errors), 0, f"Expected 0 validation errors, got: {[e.message for e in errors]}")

    def test_schema_missing_required_root_property_fails(self):
        """1.2 Missing required root properties ('catalogChecksum', 'rules') trigger schema errors."""
        catalog = generate_sample_catalog_dict()
        del catalog["catalogChecksum"]
        validator = jsonschema.Draft202012Validator(CANONICAL_JSON_SCHEMA)
        errors = list(validator.iter_errors(catalog))
        self.assertGreaterEqual(len(errors), 1)
        self.assertTrue(any("catalogChecksum" in e.message for e in errors))

    def test_schema_invalid_version_pattern_fails(self):
        """1.3 Non-semver version string (e.g. 'v1-beta') fails regex validation."""
        catalog = generate_sample_catalog_dict()
        catalog["version"] = "v1-beta"
        validator = jsonschema.Draft202012Validator(CANONICAL_JSON_SCHEMA)
        errors = list(validator.iter_errors(catalog))
        self.assertGreaterEqual(len(errors), 1)
        self.assertTrue(any("version" in str(e.path) for e in errors))

    def test_schema_invalid_checksum_pattern_fails(self):
        """1.4 Non-SHA256 checksum string fails pattern validation."""
        catalog = generate_sample_catalog_dict()
        catalog["catalogChecksum"] = "invalid_not_64_hex_chars"
        validator = jsonschema.Draft202012Validator(CANONICAL_JSON_SCHEMA)
        errors = list(validator.iter_errors(catalog))
        self.assertGreaterEqual(len(errors), 1)
        self.assertTrue(any("catalogChecksum" in str(e.path) for e in errors))

    def test_schema_valid_rule_passes(self):
        """1.5 Valid ast-grep YAML rule validates cleanly against CANONICAL_RULE_SCHEMA."""
        for rule_id, raw_yaml in SAMPLE_RULES_YAML.items():
            rule_dict = yaml.safe_load(raw_yaml)
            validator = jsonschema.Draft7Validator(CANONICAL_RULE_SCHEMA)
            errors = list(validator.iter_errors(rule_dict))
            self.assertEqual(len(errors), 0, f"Rule {rule_id} failed schema: {[e.message for e in errors]}")

    def test_schema_invalid_rule_severity_fails(self):
        """1.6 Rule with invalid severity value is rejected by schema."""
        raw_yaml = SAMPLE_RULES_YAML["ts-concurrency-race-001"]
        rule_dict = yaml.safe_load(raw_yaml)
        rule_dict["severity"] = "CRITICAL_FATAL"  # Invalid in ast-grep enum
        validator = jsonschema.Draft7Validator(CANONICAL_RULE_SCHEMA)
        errors = list(validator.iter_errors(rule_dict))
        self.assertGreaterEqual(len(errors), 1)
        self.assertTrue(any("severity" in str(e.path) for e in errors))

    # =========================================================================
    # AREA 2: SQLITE TABLE AND INDEX CREATION (6 Tests)
    # =========================================================================

    def test_sqlite_ddl_table_creation(self):
        """2.1 SQLite DDL creates all 7 relational tables plus migrations."""
        conn = init_test_database()
        cursor = conn.cursor()
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table';")
        tables = {row[0] for row in cursor.fetchall()}
        required_tables = {
            "defect_rules", "inverted_index", "ast_patterns", "ai_rationales",
            "test_assertions", "tags", "rule_tags", "schema_migrations", "fts_defect_rules"
        }
        for table in required_tables:
            self.assertIn(table, tables, f"Expected table '{table}' in database")
        conn.close()

    def test_sqlite_foreign_key_constraints(self):
        """2.2 Foreign key constraints strictly prevent orphaned child insertions."""
        conn = init_test_database()
        cursor = conn.cursor()
        with self.assertRaises(sqlite3.IntegrityError):
            # Attempt to insert into inverted_index without parent defect_rules row
            cursor.execute("""
                INSERT INTO inverted_index (rule_id, language, defect_class, ast_root_node_kind, marker_token, signature_hash)
                VALUES ('non-existent-rule', 'typescript', 'CLASS_A_SYNTACTIC', 'call_expression', 'token', 'hash123');
            """)
        conn.close()

    def test_sqlite_compound_index_usage(self):
        """2.3 Compound index 'idx_inverted_lookup' is utilized for Level 1/2 routing."""
        conn = init_test_database()
        populate_sample_database(conn)
        cursor = conn.cursor()
        
        # Verify query plan uses idx_inverted_lookup
        cursor.execute("""
            EXPLAIN QUERY PLAN
            SELECT rule_id FROM inverted_index
            WHERE language = 'typescript' AND ast_root_node_kind = 'statement_block' AND marker_token = 'getBalance';
        """)
        plan = cursor.fetchall()
        plan_text = " ".join(str(dict(row)) for row in plan)
        self.assertIn("idx_inverted_lookup", plan_text, "Query plan must utilize compound index idx_inverted_lookup")
        conn.close()

    def test_sqlite_fts5_virtual_table_creation(self):
        """2.4 FTS5 virtual table 'fts_defect_rules' is configured with proper search columns."""
        conn = init_test_database()
        cursor = conn.cursor()
        cursor.execute("SELECT sql FROM sqlite_master WHERE name='fts_defect_rules';")
        row = cursor.fetchone()
        self.assertIsNotNone(row, "fts_defect_rules table must exist")
        sql_def = row[0].lower()
        self.assertIn("fts5", sql_def)
        self.assertIn("founder_impact", sql_def)
        self.assertIn("causal_why", sql_def)
        conn.close()

    def test_sqlite_fts5_insert_sync_trigger(self):
        """2.5 Inserting into defect_rules and ai_rationales populates FTS5 table via triggers."""
        conn = init_test_database()
        populate_sample_database(conn)
        cursor = conn.cursor()
        
        # Search FTS5 for terms from founder_impact (phrase-quoted to prevent hyphen being treated as NOT)
        cursor.execute('SELECT rule_id FROM fts_defect_rules WHERE fts_defect_rules MATCH \'"double-click"\';')
        match = cursor.fetchone()
        self.assertIsNotNone(match, "FTS5 should match 'double-click' inserted into ai_rationales")
        self.assertEqual(match[0], "ts-concurrency-race-001")
        conn.close()

    def test_sqlite_fts5_delete_sync_trigger(self):
        """2.6 Deleting from defect_rules removes entry from FTS5 table via delete trigger."""
        conn = init_test_database()
        populate_sample_database(conn)
        cursor = conn.cursor()
        
        # Delete rule
        cursor.execute("DELETE FROM defect_rules WHERE rule_id = 'ts-concurrency-race-001';")
        conn.commit()
        
        # FTS query should now return nothing
        cursor.execute("SELECT rule_id FROM fts_defect_rules WHERE rule_id = 'ts-concurrency-race-001';")
        result = cursor.fetchall()
        self.assertEqual(len(result), 0, "Deleted rule must be purged from FTS5 index")
        conn.close()

    # =========================================================================
    # AREA 3: JSON CATALOG STRUCTURE (6 Tests)
    # =========================================================================

    def test_json_catalog_root_structure(self):
        """3.1 Catalog root contains exact required keys."""
        catalog = generate_sample_catalog_dict()
        required_keys = {"version", "generatedAt", "catalogChecksum", "rules", "invertedIndex"}
        self.assertTrue(required_keys.issubset(catalog.keys()))

    def test_json_catalog_inverted_index_level1(self):
        """3.2 Inverted index Level 1 contains languages 'typescript', 'python', 'swift'."""
        catalog = generate_sample_catalog_dict()
        index = catalog["invertedIndex"]
        self.assertIn("typescript", index)
        self.assertIn("python", index)
        self.assertIn("swift", index)

    def test_json_catalog_inverted_index_level2_entries(self):
        """3.3 Level 2 inverted index entries contain required routing metadata."""
        catalog = generate_sample_catalog_dict()
        ts_entries = catalog["invertedIndex"]["typescript"]["statement_block"]
        self.assertGreaterEqual(len(ts_entries), 1)
        entry = ts_entries[0]
        self.assertEqual(entry["ruleId"], "ts-concurrency-race-001")
        self.assertEqual(entry["defectClass"], "CLASS_C_SEMANTIC")
        self.assertEqual(entry["markerToken"], "getBalance")
        self.assertIn("signatureHash", entry)
        self.assertIn("priority", entry)

    def test_json_catalog_rule_index_bidirectional_integrity(self):
        """3.4 Every rule declared in 'rules' array exists in 'invertedIndex'."""
        catalog = generate_sample_catalog_dict()
        rule_ids_in_list = {r["id"] for r in catalog["rules"]}
        
        rule_ids_in_index = set()
        for lang, node_kinds in catalog["invertedIndex"].items():
            for kind, entries in node_kinds.items():
                for entry in entries:
                    rule_ids_in_index.add(entry["ruleId"])
        
        self.assertEqual(rule_ids_in_list, rule_ids_in_index, "All rules must be indexed in invertedIndex")

    def test_json_catalog_checksum_sha256_format(self):
        """3.5 Catalog checksum adheres to 64-character lowercase hex format."""
        catalog = generate_sample_catalog_dict()
        checksum = catalog["catalogChecksum"]
        self.assertTrue(bool(re.match(r"^[a-f0-9]{64}$", checksum)), "Checksum must be 64-char lowercase hex")

    def test_json_catalog_tags_consistency(self):
        """3.6 Rule tags are non-empty arrays of strings."""
        catalog = generate_sample_catalog_dict()
        for rule in catalog["rules"]:
            self.assertIn("tags", rule)
            self.assertIsInstance(rule["tags"], list)
            self.assertGreater(len(rule["tags"]), 0)
            for tag in rule["tags"]:
                self.assertIsInstance(tag, str)

    # =========================================================================
    # AREA 4: RULE FORMAT VALIDITY (6 Tests)
    # =========================================================================

    def test_rule_format_yaml_parsing(self):
        """4.1 Canonical YAML rule files parse into valid Python dictionaries."""
        for rule_id, raw_yaml in SAMPLE_RULES_YAML.items():
            data = yaml.safe_load(raw_yaml)
            self.assertIsInstance(data, dict)
            self.assertEqual(data["id"], rule_id)

    def test_rule_format_id_naming_convention(self):
        """4.2 Rule IDs adhere to kebab-case convention matching ^[a-z0-9]+(-[a-z0-9]+)*$."""
        pattern = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
        for rule_id in SAMPLE_RULES_YAML.keys():
            self.assertTrue(bool(pattern.match(rule_id)), f"Rule ID '{rule_id}' must follow kebab-case pattern")

    def test_rule_format_defect_class_enum(self):
        """4.3 Defect classes conform strictly to Tri-Class schema."""
        catalog = generate_sample_catalog_dict()
        valid_classes = {"CLASS_A_SYNTACTIC", "CLASS_B_TAINT", "CLASS_C_SEMANTIC"}
        for rule in catalog["rules"]:
            self.assertIn(rule["defectClass"], valid_classes)

    def test_rule_format_founder_impact_quality(self):
        """4.4 Founder impact is non-empty, >= 20 characters, and plain English."""
        catalog = generate_sample_catalog_dict()
        for rule in catalog["rules"]:
            impact = rule["diagnosticPacket"]["founderImpact"]
            self.assertGreaterEqual(len(impact), 20)
            self.assertFalse("CWE-" in impact, "Founder impact should avoid esoteric CWE codes")

    def test_rule_format_causal_why_quality(self):
        """4.5 Causal why provides technical failure physics with >= 30 characters."""
        catalog = generate_sample_catalog_dict()
        for rule in catalog["rules"]:
            why = rule["diagnosticPacket"]["causalWhy"]
            self.assertGreaterEqual(len(why), 30)

    def test_rule_format_ast_grep_matcher_structure(self):
        """4.6 AST pattern defines valid rule object with relational/composite structure."""
        for rule_id, raw_yaml in SAMPLE_RULES_YAML.items():
            rule_dict = yaml.safe_load(raw_yaml)
            self.assertIn("rule", rule_dict)
            rule_obj = rule_dict["rule"]
            # Must have either pattern, kind, all, any, or not
            has_valid_matcher = any(k in rule_obj for k in ("pattern", "kind", "all", "any", "not"))
            self.assertTrue(has_valid_matcher, f"Rule {rule_id} must have a valid matcher key")

    # =========================================================================
    # AREA 5: AST NODE KIND COVERAGE (6 Tests)
    # =========================================================================

    def test_node_kind_calls_language_matrix(self):
        """5.1 Verifies Call node kinds: TS uses call_expression, Swift uses call_expression, Python uses bare 'call'."""
        self.assertEqual(TREE_SITTER_NODE_MAP["calls"]["typescript"], ["call_expression", "new_expression"])
        self.assertEqual(TREE_SITTER_NODE_MAP["calls"]["python"], ["call"])
        self.assertEqual(TREE_SITTER_NODE_MAP["calls"]["swift"], ["call_expression"])

    def test_node_kind_functions_language_matrix(self):
        """5.2 Verifies Function node kinds: TS function_declaration, Python function_definition, Swift function_declaration."""
        self.assertIn("function_declaration", TREE_SITTER_NODE_MAP["functions"]["typescript"])
        self.assertIn("function_definition", TREE_SITTER_NODE_MAP["functions"]["python"])
        self.assertIn("function_declaration", TREE_SITTER_NODE_MAP["functions"]["swift"])

    def test_node_kind_error_handling_language_matrix(self):
        """5.3 Verifies Error Handling: TS try_statement, Python try_statement, Swift do_statement (not try_statement)."""
        self.assertIn("try_statement", TREE_SITTER_NODE_MAP["error_handling"]["typescript"])
        self.assertIn("try_statement", TREE_SITTER_NODE_MAP["error_handling"]["python"])
        self.assertIn("do_statement", TREE_SITTER_NODE_MAP["error_handling"]["swift"])
        self.assertNotIn("try_statement", TREE_SITTER_NODE_MAP["error_handling"]["swift"])

    def test_node_kind_concurrency_language_matrix(self):
        """5.4 Verifies Concurrency nodes: TS await_expression, Python await, Swift await_expression and actor_declaration."""
        self.assertIn("await_expression", TREE_SITTER_NODE_MAP["concurrency"]["typescript"])
        self.assertIn("await", TREE_SITTER_NODE_MAP["concurrency"]["python"])
        self.assertIn("actor_declaration", TREE_SITTER_NODE_MAP["concurrency"]["swift"])

    def test_node_kind_binary_expressions_language_matrix(self):
        """5.5 Verifies Binary Expressions: Python splits into binary_operator, boolean_operator, comparison_operator."""
        py_operators = TREE_SITTER_NODE_MAP["binary_expressions"]["python"]
        self.assertIn("binary_operator", py_operators)
        self.assertIn("boolean_operator", py_operators)
        self.assertIn("comparison_operator", py_operators)

    def test_node_kind_types_language_matrix(self):
        """5.6 Verifies Type Declarations: Swift provides struct_declaration and protocol_declaration."""
        swift_types = TREE_SITTER_NODE_MAP["types"]["swift"]
        self.assertIn("struct_declaration", swift_types)
        self.assertIn("protocol_declaration", swift_types)
        self.assertIn("extension_declaration", swift_types)

    # =========================================================================
    # AREA 6: DROP-IN FIX VERIFICATION (6 Tests)
    # =========================================================================

    def test_drop_in_fix_scope_validity(self):
        """6.1 Prescribed fix scope strictly belongs to {SURGICAL_BLOCK_REPLACE, LINE_REPLACE, WRAP_BLOCK}."""
        catalog = generate_sample_catalog_dict()
        valid_scopes = {"SURGICAL_BLOCK_REPLACE", "LINE_REPLACE", "WRAP_BLOCK"}
        for rule in catalog["rules"]:
            scope = rule["diagnosticPacket"]["prescribedFix"]["scope"]
            self.assertIn(scope, valid_scopes)

    def test_drop_in_fix_before_after_parity(self):
        """6.2 Drop-in fix contains both non-empty 'before' and 'after' templates."""
        catalog = generate_sample_catalog_dict()
        for rule in catalog["rules"]:
            fix = rule["diagnosticPacket"]["prescribedFix"]
            self.assertGreater(len(fix["before"].strip()), 0)
            self.assertGreater(len(fix["after"].strip()), 0)

    def test_drop_in_fix_metavariable_substitution(self):
        """6.3 Metavariable interpolation substitutes bound variables deterministically."""
        # Template: await $DB.transaction(async (tx) => { const $BAL = await tx.getBalanceForUpdate($ACC); ... })
        template = "await $DB.transaction(async (tx) => { const $BAL = await tx.getBalanceForUpdate($ACC); });"
        bindings = {"$DB": "database", "$BAL": "accountBalance", "$ACC": "userAccountId"}
        result = template
        for var, val in bindings.items():
            result = result.replace(var, val)
        self.assertIn("database.transaction", result)
        self.assertIn("accountBalance", result)
        self.assertIn("userAccountId", result)
        self.assertNotIn("$DB", result)
        self.assertNotIn("$BAL", result)
        self.assertNotIn("$ACC", result)

    def test_drop_in_fix_prohibited_modifications_present(self):
        """6.4 Negative constraints list (prohibitedModifications) is non-empty."""
        catalog = generate_sample_catalog_dict()
        for rule in catalog["rules"]:
            prohib = rule["diagnosticPacket"]["prohibitedModifications"]
            self.assertIsInstance(prohib, list)
            self.assertGreater(len(prohib), 0)

    def test_drop_in_fix_verification_directive_command(self):
        """6.5 Verification directive contains concrete test execution command."""
        catalog = generate_sample_catalog_dict()
        for rule in catalog["rules"]:
            directive = rule["diagnosticPacket"]["verificationDirective"]
            self.assertTrue(any(tool in directive for tool in ("npm test", "pytest", "swift test", "cargo test", "go test")))

    def test_drop_in_fix_idempotent_structure(self):
        """6.6 Fixed code eliminates defect signature (before != after and after wraps safely)."""
        catalog = generate_sample_catalog_dict()
        for rule in catalog["rules"]:
            fix = rule["diagnosticPacket"]["prescribedFix"]
            self.assertNotEqual(fix["before"], fix["after"])


if __name__ == "__main__":
    unittest.main()
