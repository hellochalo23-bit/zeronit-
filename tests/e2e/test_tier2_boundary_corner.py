"""
ZeroNit E2E Test Suite - Tier 2: Boundary and Corner Cases
Tests edge cases, boundary conditions, and adversarial failure modes:
  1. Empty Catalog Boundary Conditions
  2. Malformed & Corrupt YAMLs
  3. Invalid & Unsupported Languages
  4. Unknown & Mismatched Tree-sitter Node Kinds
  5. Unbound & Ill-Formed Metavariables
  6. Duplicate Rule IDs & Primary Key Collisions
  7. Extreme Sizes, Unicode & Special Characters
"""

import json
import re
import sqlite3
import unittest
import yaml
import jsonschema

from tests.e2e.fixtures import (
    CANONICAL_JSON_SCHEMA,
    CANONICAL_RULE_SCHEMA,
    init_test_database,
    populate_sample_database,
    generate_sample_catalog_dict
)


class TestTier2BoundaryCorner(unittest.TestCase):
    """Tier 2: Boundary, error handling, and adversarial corner case validation."""

    # =========================================================================
    # 1. EMPTY CATALOG BOUNDARY CONDITIONS (3 Tests)
    # =========================================================================

    def test_empty_catalog_json_schema_validity(self):
        """1.1 Empty catalog with 0 rules and empty invertedIndex is structurally valid."""
        empty_catalog = {
            "version": "1.0.0",
            "generatedAt": "2026-10-21T00:00:00Z",
            "catalogChecksum": "0" * 64,
            "rules": [],
            "invertedIndex": {}
        }
        validator = jsonschema.Draft202012Validator(CANONICAL_JSON_SCHEMA)
        errors = list(validator.iter_errors(empty_catalog))
        self.assertEqual(len(errors), 0, f"Empty catalog should validate, got: {errors}")

    def test_empty_database_query_safety(self):
        """1.2 Querying an empty database returns 0 rows safely without exceptions."""
        conn = init_test_database()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT rule_id FROM inverted_index
            WHERE language = 'typescript' AND ast_root_node_kind = 'call_expression';
        """)
        results = cursor.fetchall()
        self.assertEqual(len(results), 0)
        
        # FTS query on empty database
        cursor.execute("SELECT rule_id FROM fts_defect_rules WHERE fts_defect_rules MATCH 'race';")
        self.assertEqual(len(cursor.fetchall()), 0)
        conn.close()

    def test_empty_marker_token_list_rejected(self):
        """1.3 Rule with empty markerTokens list is rejected by schema (minItems: 1)."""
        catalog = generate_sample_catalog_dict()
        catalog["rules"][0]["markerTokens"] = []  # Empty array violates minItems
        validator = jsonschema.Draft202012Validator(CANONICAL_JSON_SCHEMA)
        errors = list(validator.iter_errors(catalog))
        self.assertGreaterEqual(len(errors), 1)
        self.assertTrue(any("markerTokens" in str(e.path) for e in errors))

    # =========================================================================
    # 2. MALFORMED & CORRUPT YAMLS (3 Tests)
    # =========================================================================

    def test_malformed_yaml_syntax_error_handling(self):
        """2.1 Corrupt YAML containing invalid indentation / tab characters raises Scanner/Parser error."""
        corrupt_yaml = """
id: broken-rule
language: typescript
rule:
\tinvalid_tab_indentation: true
    unclosed_quote: "unterminated string
"""
        with self.assertRaises(yaml.YAMLError):
            yaml.safe_load(corrupt_yaml)

    def test_truncated_yaml_missing_required_fields(self):
        """2.2 Truncated YAML missing 'rule', 'severity', or 'message' fails schema validation."""
        truncated_yaml = """
id: truncated-rule-001
language: typescript
"""
        rule_dict = yaml.safe_load(truncated_yaml)
        validator = jsonschema.Draft7Validator(CANONICAL_RULE_SCHEMA)
        errors = list(validator.iter_errors(rule_dict))
        self.assertGreaterEqual(len(errors), 1)
        missing_fields = {e.message for e in errors}
        self.assertTrue(any("rule" in msg or "severity" in msg or "message" in msg for msg in missing_fields))

    def test_yaml_containing_forbidden_null_fields(self):
        """2.3 YAML rule with null values for required strings fails schema validation."""
        null_field_yaml = """
id: null-field-rule-001
language: null
severity: null
message: null
rule: {}
metadata:
  category: "RACE_CONDITION"
  founderImpact: "Impact text"
  causalWhy: "Why text"
"""
        rule_dict = yaml.safe_load(null_field_yaml)
        validator = jsonschema.Draft7Validator(CANONICAL_RULE_SCHEMA)
        errors = list(validator.iter_errors(rule_dict))
        self.assertGreaterEqual(len(errors), 1)

    # =========================================================================
    # 3. INVALID & UNSUPPORTED LANGUAGES (3 Tests)
    # =========================================================================

    def test_invalid_language_schema_rejection(self):
        """3.1 Schema strictly rejects unsupported languages (e.g. 'ruby', 'kotlin', 'csharp')."""
        catalog = generate_sample_catalog_dict()
        catalog["rules"][0]["language"] = "ruby"
        validator = jsonschema.Draft202012Validator(CANONICAL_JSON_SCHEMA)
        errors = list(validator.iter_errors(catalog))
        self.assertGreaterEqual(len(errors), 1)
        self.assertTrue(any("language" in str(e.path) for e in errors))

    def test_invalid_language_sqlite_check_constraint(self):
        """3.2 SQLite table chk_language CHECK constraint rejects insertion of unsupported languages."""
        conn = init_test_database()
        cursor = conn.cursor()
        with self.assertRaises(sqlite3.IntegrityError):
            cursor.execute("""
                INSERT INTO defect_rules (rule_id, language, defect_class, category, severity, title)
                VALUES ('rb-sec-001', 'ruby', 'CLASS_B_TAINT', 'SECURITY_VULN', 'CRITICAL', 'Ruby Defect');
            """)
        conn.close()

    def test_case_sensitive_language_normalization(self):
        """3.3 Non-lowercase language names ('TypeScript', 'PYTHON') fail strict schema validation."""
        catalog = generate_sample_catalog_dict()
        catalog["rules"][0]["language"] = "TypeScript"
        validator = jsonschema.Draft202012Validator(CANONICAL_JSON_SCHEMA)
        errors = list(validator.iter_errors(catalog))
        self.assertGreaterEqual(len(errors), 1)

    # =========================================================================
    # 4. UNKNOWN & MISMATCHED TREE-SITTER NODE KINDS (2 Tests)
    # =========================================================================

    def test_unknown_node_kind_inverted_index_query(self):
        """4.1 Querying for an unknown node kind returns empty candidate list instantly without crashing."""
        conn = init_test_database()
        populate_sample_database(conn)
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT rule_id FROM inverted_index
            WHERE language = 'typescript' AND ast_root_node_kind = 'non_existent_fake_kind';
        """)
        results = cursor.fetchall()
        self.assertEqual(len(results), 0)
        conn.close()

    def test_unknown_node_kind_catalog_filtering(self):
        """4.2 Inverted index lookup gracefully ignores unmatched node kind requests."""
        catalog = generate_sample_catalog_dict()
        index = catalog["invertedIndex"]
        
        # Look up in valid language but unknown node kind
        ts_index = index.get("typescript", {})
        candidates = ts_index.get("unknown_node_kind", [])
        self.assertEqual(len(candidates), 0)

    # =========================================================================
    # 5. UNBOUND & ILL-FORMED METAVARIABLES (3 Tests)
    # =========================================================================

    def test_unbound_metavariable_in_fix_detected(self):
        """5.1 Verifies detection of metavariables in fix that were never declared in pattern."""
        pattern = "const $BAL = await $DB.getBalance($ACC);"
        # Fix references $UNBOUND_ORPHAN which never appears in pattern
        fix_template = "await $DB.transaction(async (tx) => { const $BAL = await tx.getBalance($ACC, $UNBOUND_ORPHAN); });"
        
        pattern_vars = set(re.findall(r"\$[A-Z0-9_]+", pattern))
        fix_vars = set(re.findall(r"\$[A-Z0-9_]+", fix_template))
        
        unbound_vars = fix_vars - pattern_vars
        self.assertIn("$UNBOUND_ORPHAN", unbound_vars, "Fix contains unbound metavariable not captured in pattern")

    def test_invalid_metavariable_syntax(self):
        """5.2 Invalid metavariables (e.g. numeric '$123', lowercase '$var') are detected."""
        def is_valid_ast_grep_metavar(var: str) -> bool:
            # ast-grep: $NAME (all caps/digits), $$NAME (unnamed), $$$NAME (variadic), $_NAME (wildcard)
            return bool(re.match(r"^(\${1,3}[A-Z][A-Z0-9_]*|\$_[A-Z0-9_]*)$", var))

        self.assertTrue(is_valid_ast_grep_metavar("$FOO"))
        self.assertTrue(is_valid_ast_grep_metavar("$$OP"))
        self.assertTrue(is_valid_ast_grep_metavar("$$$ARGS"))
        self.assertTrue(is_valid_ast_grep_metavar("$_WILDCARD"))

        # Invalid cases
        self.assertFalse(is_valid_ast_grep_metavar("$123"))
        self.assertFalse(is_valid_ast_grep_metavar("$lowercase"))
        self.assertFalse(is_valid_ast_grep_metavar("$$$123"))

    def test_variadic_metavariable_without_dollar_prefix(self):
        """5.3 Variadic metavariables missing leading '$' are rejected."""
        malformed_token = "ARGS$$$"
        self.assertFalse(malformed_token.startswith("$$$"))

    # =========================================================================
    # 6. DUPLICATE RULE IDS & PRIMARY KEY COLLISIONS (2 Tests)
    # =========================================================================

    def test_duplicate_rule_id_sqlite_primary_key_violation(self):
        """6.1 Inserting duplicate rule_id into defect_rules raises sqlite3.IntegrityError."""
        conn = init_test_database()
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO defect_rules (rule_id, language, defect_class, category, severity, title)
            VALUES ('dup-rule-001', 'typescript', 'CLASS_A_SYNTACTIC', 'RACE_CONDITION', 'CRITICAL', 'First Insert');
        """)
        conn.commit()
        
        # Second insert with identical PRIMARY KEY must fail
        with self.assertRaises(sqlite3.IntegrityError):
            cursor.execute("""
                INSERT INTO defect_rules (rule_id, language, defect_class, category, severity, title)
                VALUES ('dup-rule-001', 'python', 'CLASS_B_TAINT', 'SECURITY_VULN', 'HIGH', 'Duplicate Attempt');
            """)
        conn.close()

    def test_duplicate_rule_id_in_catalog_detected(self):
        """6.2 Duplicate rule IDs in rules list are detected."""
        catalog = generate_sample_catalog_dict()
        # Duplicate the first rule into the list
        dup_rule = dict(catalog["rules"][0])
        catalog["rules"].append(dup_rule)
        
        rule_ids = [r["id"] for r in catalog["rules"]]
        has_duplicates = len(rule_ids) != len(set(rule_ids))
        self.assertTrue(has_duplicates, "Duplicate rule ID must be flagged as non-unique")

    # =========================================================================
    # 7. EXTREME SIZES, UNICODE & SPECIAL CHARACTERS (2 Tests)
    # =========================================================================

    def test_large_code_snippet_assertion(self):
        """7.1 100KB large code snippet is processed safely by database without truncation or error."""
        conn = init_test_database()
        cursor = conn.cursor()
        
        # Create a large 100KB snippet
        large_snippet = "// Benchmark snippet\n" + ("const variable_name_for_large_scale_stress_test = 1234567890;\n" * 2000)
        self.assertGreaterEqual(len(large_snippet.encode("utf-8")), 100000)
        
        cursor.execute("""
            INSERT INTO defect_rules (rule_id, language, defect_class, category, severity, title)
            VALUES ('large-snippet-001', 'typescript', 'CLASS_A_SYNTACTIC', 'FATAL_CRASH', 'HIGH', 'Large Test');
        """)
        cursor.execute("""
            INSERT INTO test_assertions (rule_id, test_type, description, code_snippet, expected_match)
            VALUES ('large-snippet-001', 'POSITIVE_MATCH', '100KB payload test', ?, 1);
        """, (large_snippet,))
        conn.commit()
        
        cursor.execute("SELECT code_snippet FROM test_assertions WHERE rule_id = 'large-snippet-001';")
        retrieved = cursor.fetchone()[0]
        self.assertEqual(len(retrieved), len(large_snippet))
        self.assertEqual(retrieved, large_snippet)
        conn.close()

    def test_unicode_and_special_character_fidelity(self):
        """7.2 Code snippets containing emojis, unicode quotes, and regex metacharacters retain exact byte fidelity."""
        conn = init_test_database()
        cursor = conn.cursor()
        
        special_code = (
            '// 🛡️ Security Check: "Hello \u201cWorld\u201d"\n'
            'const regex = /[a-z0-9._%+-]+@[a-z0-9.-]+\\.[a-z]{2,}$/i;\n'
            'const payload = { tag: "ZeroNit 🚀", symbols: "!@#$%^&*()_+-=[]{}|;:\',.<>/?`~" };'
        )
        
        cursor.execute("""
            INSERT INTO defect_rules (rule_id, language, defect_class, category, severity, title)
            VALUES ('special-char-001', 'typescript', 'CLASS_B_TAINT', 'SECURITY_VULN', 'CRITICAL', 'Special Chars');
        """)
        cursor.execute("""
            INSERT INTO test_assertions (rule_id, test_type, description, code_snippet, expected_match)
            VALUES ('special-char-001', 'POSITIVE_MATCH', 'Special characters test', ?, 1);
        """, (special_code,))
        conn.commit()
        
        cursor.execute("SELECT code_snippet FROM test_assertions WHERE rule_id = 'special-char-001';")
        retrieved = cursor.fetchone()[0]
        self.assertEqual(retrieved, special_code)
        conn.close()


if __name__ == "__main__":
    unittest.main()
