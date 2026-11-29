"""
ZeroNit Master Error Book & Defect Catalog: Canonical Test Fixtures & Utilities.
Authoritative source for DDL, Schemas, Node Maps, and Sample Defect Rules.
"""

import json
import os
import re
import sqlite3
import yaml
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# 1. CANONICAL SQLITE DDL SCHEMA (ADR-004)
# ---------------------------------------------------------------------------
CANONICAL_SQLITE_DDL = """
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;

-- 1. Defect Rules Master Table
CREATE TABLE IF NOT EXISTS defect_rules (
    rule_id                 TEXT PRIMARY KEY NOT NULL,
    language                TEXT NOT NULL,
    defect_class            TEXT NOT NULL,
    category                TEXT NOT NULL,
    severity                TEXT NOT NULL,
    title                   TEXT NOT NULL,
    author                  TEXT NOT NULL DEFAULT 'ZeroNit Core',
    enabled                 INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    version                 INTEGER NOT NULL DEFAULT 1,
    
    CONSTRAINT chk_language CHECK (language IN ('typescript', 'javascript', 'python', 'swift', 'go', 'rust')),
    CONSTRAINT chk_defect_class CHECK (defect_class IN ('CLASS_A_SYNTACTIC', 'CLASS_B_TAINT', 'CLASS_C_SEMANTIC')),
    CONSTRAINT chk_severity CHECK (severity IN ('CRITICAL', 'HIGH')),
    CONSTRAINT chk_category CHECK (category IN (
        'RACE_CONDITION', 'MEMORY_LEAK', 'SECURITY_VULN', 
        'FATAL_CRASH', 'DATA_LOSS', 'RESOURCE_EXHAUSTION', 'DEADLOCK'
    ))
);

-- 2. Inverted Index Lookup Table (Level 2 & Level 3)
CREATE TABLE IF NOT EXISTS inverted_index (
    index_id                INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id                 TEXT NOT NULL,
    language                TEXT NOT NULL,
    defect_class            TEXT NOT NULL,
    ast_root_node_kind      TEXT NOT NULL,
    marker_token            TEXT NOT NULL,
    signature_hash          TEXT NOT NULL,
    priority_weight         INTEGER NOT NULL DEFAULT 100,
    
    FOREIGN KEY (rule_id) REFERENCES defect_rules(rule_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_inverted_lookup 
ON inverted_index (language, ast_root_node_kind, marker_token);

CREATE INDEX IF NOT EXISTS idx_inverted_rule 
ON inverted_index (rule_id);

CREATE INDEX IF NOT EXISTS idx_inverted_sig_hash 
ON inverted_index (signature_hash);

-- 3. AST Patterns Table (ast-grep Relational Specifications)
CREATE TABLE IF NOT EXISTS ast_patterns (
    pattern_id              INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id                 TEXT NOT NULL,
    pattern_yaml            TEXT NOT NULL,
    pattern_structure       TEXT NOT NULL,
    inside_rule             TEXT,
    not_inside_rule         TEXT,
    has_rule                TEXT,
    not_has_rule            TEXT,
    follows_rule            TEXT,
    precedes_rule           TEXT,
    stop_by                 TEXT,
    transform_rules         TEXT,
    
    FOREIGN KEY (rule_id) REFERENCES defect_rules(rule_id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_ast_patterns_rule_id 
ON ast_patterns (rule_id);

-- 4. AI Rationales & Surgical Diagnostic Packet Content Table
CREATE TABLE IF NOT EXISTS ai_rationales (
    rationale_id            INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id                 TEXT NOT NULL,
    founder_impact          TEXT NOT NULL,
    causal_why              TEXT NOT NULL,
    prescribed_before       TEXT NOT NULL,
    prescribed_after        TEXT NOT NULL,
    replacement_scope       TEXT NOT NULL DEFAULT 'SURGICAL_BLOCK_REPLACE',
    prohibited_mods         TEXT NOT NULL,
    verification_directive  TEXT NOT NULL,
    semantic_micro_prompt   TEXT,
    
    FOREIGN KEY (rule_id) REFERENCES defect_rules(rule_id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_ai_rationales_rule_id 
ON ai_rationales (rule_id);

-- 5. Test Assertions Table (Unit Verification of Rules)
CREATE TABLE IF NOT EXISTS test_assertions (
    test_id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id                 TEXT NOT NULL,
    test_type               TEXT NOT NULL CHECK (test_type IN ('POSITIVE_MATCH', 'NEGATIVE_PASS')),
    description             TEXT NOT NULL,
    code_snippet            TEXT NOT NULL,
    expected_match          INTEGER NOT NULL CHECK (expected_match IN (0, 1)),
    expected_line           INTEGER,
    
    FOREIGN KEY (rule_id) REFERENCES defect_rules(rule_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_test_assertions_rule 
ON test_assertions (rule_id, test_type);

-- 6. Tags & Categorization Table
CREATE TABLE IF NOT EXISTS tags (
    tag_id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    tag_name                TEXT UNIQUE NOT NULL
);

CREATE TABLE IF NOT EXISTS rule_tags (
    rule_id                 TEXT NOT NULL,
    tag_id                  INTEGER NOT NULL,
    PRIMARY KEY (rule_id, tag_id),
    FOREIGN KEY (rule_id) REFERENCES defect_rules(rule_id) ON DELETE CASCADE,
    FOREIGN KEY (tag_id) REFERENCES tags(tag_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_rule_tags_tag 
ON rule_tags (tag_id);

-- 7. SQLite FTS5 Full-Text Search Virtual Table
CREATE VIRTUAL TABLE IF NOT EXISTS fts_defect_rules USING fts5 (
    rule_id,
    title,
    founder_impact,
    causal_why,
    marker_token,
    tokenize='unicode61 remove_diacritics 2'
);

-- Triggers for FTS Synchronization
CREATE TRIGGER IF NOT EXISTS trg_defect_rules_ai AFTER INSERT ON defect_rules BEGIN
    INSERT INTO fts_defect_rules(rowid, rule_id, title, founder_impact, causal_why, marker_token)
    VALUES (
        new.rowid, 
        new.rule_id, 
        new.title, 
        COALESCE((SELECT founder_impact FROM ai_rationales WHERE rule_id = new.rule_id), ''),
        COALESCE((SELECT causal_why FROM ai_rationales WHERE rule_id = new.rule_id), ''),
        COALESCE((SELECT group_concat(marker_token, ' ') FROM inverted_index WHERE rule_id = new.rule_id), '')
    );
END;

CREATE TRIGGER IF NOT EXISTS trg_ai_rationales_ai AFTER INSERT ON ai_rationales BEGIN
    UPDATE fts_defect_rules 
    SET founder_impact = new.founder_impact,
        causal_why = new.causal_why
    WHERE rule_id = new.rule_id;
END;

CREATE TRIGGER IF NOT EXISTS trg_inverted_index_ai AFTER INSERT ON inverted_index BEGIN
    UPDATE fts_defect_rules 
    SET marker_token = (SELECT group_concat(marker_token, ' ') FROM inverted_index WHERE rule_id = new.rule_id)
    WHERE rule_id = new.rule_id;
END;

CREATE TRIGGER IF NOT EXISTS trg_defect_rules_ad AFTER DELETE ON defect_rules BEGIN
    DELETE FROM fts_defect_rules WHERE rule_id = old.rule_id;
END;

-- 8. Schema Migrations Audit Table
CREATE TABLE IF NOT EXISTS schema_migrations (
    version                 INTEGER PRIMARY KEY NOT NULL,
    description             TEXT NOT NULL,
    applied_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    checksum_sha256         TEXT NOT NULL
);

INSERT OR IGNORE INTO schema_migrations (version, description, checksum_sha256)
VALUES (1, 'Initial ZeroNit Master Error Book 3-Level Inverted Index Schema', 'f7c8b2e1a4d6...initial');
"""

# ---------------------------------------------------------------------------
# 2. CANONICAL JSON SCHEMA (master-error-book.schema.json)
# ---------------------------------------------------------------------------
CANONICAL_JSON_SCHEMA: Dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://zeronit.ai/schemas/master-error-book.schema.json",
    "title": "ZeroNitMasterErrorBook",
    "description": "Master Catalog and 3-Level Inverted Index Schema for ZeroNit Defect Rules",
    "type": "object",
    "required": ["version", "generatedAt", "catalogChecksum", "rules", "invertedIndex"],
    "properties": {
        "version": {"type": "string", "pattern": r"^\d+\.\d+\.\d+$"},
        "generatedAt": {"type": "string"},
        "catalogChecksum": {"type": "string", "pattern": r"^[a-f0-9]{64}$"},
        "rules": {
            "type": "array",
            "items": {"$ref": "#/$defs/DefectRule"}
        },
        "invertedIndex": {
            "type": "object",
            "additionalProperties": {
                "type": "object",
                "additionalProperties": {
                    "type": "array",
                    "items": {"$ref": "#/$defs/InvertedIndexEntry"}
                }
            }
        }
    },
    "$defs": {
        "DefectRule": {
            "type": "object",
            "required": [
                "id", "language", "defectClass", "category", "severity",
                "title", "markerTokens", "astPattern", "diagnosticPacket", "testAssertions"
            ],
            "properties": {
                "id": {"type": "string", "pattern": r"^[a-z]{2,5}-[a-z0-9-]+-\d{3,4}$"},
                "language": {"type": "string", "enum": ["typescript", "javascript", "python", "swift", "go", "rust"]},
                "defectClass": {"type": "string", "enum": ["CLASS_A_SYNTACTIC", "CLASS_B_TAINT", "CLASS_C_SEMANTIC"]},
                "category": {
                    "type": "string",
                    "enum": [
                        "RACE_CONDITION", "MEMORY_LEAK", "SECURITY_VULN",
                        "FATAL_CRASH", "DATA_LOSS", "RESOURCE_EXHAUSTION", "DEADLOCK"
                    ]
                },
                "severity": {"type": "string", "enum": ["CRITICAL", "HIGH"]},
                "title": {"type": "string", "minLength": 10, "maxLength": 140},
                "markerTokens": {
                    "type": "array",
                    "items": {"type": "string", "minLength": 2},
                    "minItems": 1
                },
                "astPattern": {"$ref": "#/$defs/ASTPattern"},
                "diagnosticPacket": {"$ref": "#/$defs/DiagnosticPacket"},
                "testAssertions": {
                    "type": "array",
                    "items": {"$ref": "#/$defs/TestAssertion"},
                    "minItems": 2
                },
                "tags": {"type": "array", "items": {"type": "string"}}
            }
        },
        "ASTPattern": {
            "type": "object",
            "required": ["rootNodeKinds", "pattern"],
            "properties": {
                "rootNodeKinds": {
                    "type": "array",
                    "items": {"type": "string"},
                    "minItems": 1
                },
                "pattern": {"type": "string"},
                "inside": {"type": "string"},
                "notInside": {"type": "string"},
                "has": {"type": "string"},
                "notHas": {"type": "string"},
                "follows": {"type": "string"},
                "precedes": {"type": "string"},
                "stopBy": {"type": "string"}
            }
        },
        "DiagnosticPacket": {
            "type": "object",
            "required": [
                "founderImpact", "causalWhy", "prescribedFix",
                "prohibitedModifications", "verificationDirective"
            ],
            "properties": {
                "founderImpact": {"type": "string", "minLength": 20},
                "causalWhy": {"type": "string", "minLength": 30},
                "prescribedFix": {
                    "type": "object",
                    "required": ["before", "after", "scope"],
                    "properties": {
                        "before": {"type": "string"},
                        "after": {"type": "string"},
                        "scope": {"type": "string", "enum": ["SURGICAL_BLOCK_REPLACE", "LINE_REPLACE", "WRAP_BLOCK"]}
                    }
                },
                "prohibitedModifications": {
                    "type": "array",
                    "items": {"type": "string"},
                    "minItems": 1
                },
                "verificationDirective": {"type": "string"},
                "semanticMicroPrompt": {"type": "string"}
            }
        },
        "TestAssertion": {
            "type": "object",
            "required": ["type", "description", "codeSnippet", "expectedMatch"],
            "properties": {
                "type": {"type": "string", "enum": ["POSITIVE_MATCH", "NEGATIVE_PASS"]},
                "description": {"type": "string"},
                "codeSnippet": {"type": "string"},
                "expectedMatch": {"type": "boolean"},
                "expectedLine": {"type": "integer"}
            }
        },
        "InvertedIndexEntry": {
            "type": "object",
            "required": ["ruleId", "defectClass", "markerToken", "signatureHash", "priority"],
            "properties": {
                "ruleId": {"type": "string"},
                "defectClass": {"type": "string", "enum": ["CLASS_A_SYNTACTIC", "CLASS_B_TAINT", "CLASS_C_SEMANTIC"]},
                "markerToken": {"type": "string"},
                "signatureHash": {"type": "string"},
                "priority": {"type": "integer"}
            }
        }
    }
}

# ---------------------------------------------------------------------------
# 3. CANONICAL RULE SCHEMA (Draft-07 ast-grep Rule Schema)
# ---------------------------------------------------------------------------
CANONICAL_RULE_SCHEMA: Dict[str, Any] = {
    "$schema": "http://json-schema.org/draft-07/schema#",
    "title": "AstGrepRule",
    "type": "object",
    "required": ["id", "language", "rule", "message", "severity"],
    "properties": {
        "id": {
            "type": "string",
            "pattern": r"^[a-z0-9]+(-[a-z0-9]+)*$"
        },
        "language": {
            "type": "string",
            "enum": [
                "typescript", "tsx", "javascript", "jsx",
                "python", "swift", "rust", "go", "java"
            ]
        },
        "rule": {"type": "object"},
        "fix": {"type": "string"},
        "message": {"type": "string"},
        "severity": {
            "type": "string",
            "enum": ["error", "warning", "info", "hint", "off"]
        },
        "metadata": {
            "type": "object",
            "required": ["category", "founderImpact", "causalWhy"],
            "properties": {
                "category": {
                    "type": "string",
                    "enum": ["RACE_CONDITION", "MEMORY_LEAK", "SECURITY_VULN", "FATAL_CRASH", "DATA_LOSS"]
                },
                "founderImpact": {"type": "string"},
                "causalWhy": {"type": "string"}
            }
        }
    }
}

# ---------------------------------------------------------------------------
# 4. TREE-SITTER NODE CLASSIFICATION MAP
# ---------------------------------------------------------------------------
TREE_SITTER_NODE_MAP = {
    "calls": {
        "typescript": ["call_expression", "new_expression"],
        "python": ["call"],
        "swift": ["call_expression"]
    },
    "assignments": {
        "typescript": ["variable_declaration", "variable_declarator", "assignment_expression"],
        "python": ["assignment", "augmented_assignment", "named_expression"],
        "swift": ["variable_declaration", "pattern_binding", "assignment"]
    },
    "functions": {
        "typescript": ["function_declaration", "function_expression", "arrow_function", "method_definition"],
        "python": ["function_definition", "lambda"],
        "swift": ["function_declaration", "closure_expression", "init_declaration"]
    },
    "imports": {
        "typescript": ["import_statement", "export_statement", "import_specifier"],
        "python": ["import_statement", "import_from_statement", "aliased_import"],
        "swift": ["import_declaration"]
    },
    "error_handling": {
        "typescript": ["try_statement", "catch_clause", "finally_clause"],
        "python": ["try_statement", "except_clause", "except_group_clause"],
        "swift": ["do_statement", "catch_block"]
    },
    "concurrency": {
        "typescript": ["await_expression"],
        "python": ["await", "async_for_statement"],
        "swift": ["await_expression", "actor_declaration"]
    },
    "binary_expressions": {
        "typescript": ["binary_expression", "logical_expression", "unary_expression"],
        "python": ["binary_operator", "boolean_operator", "comparison_operator"],
        "swift": ["binary_expression", "ternary_expression"]
    },
    "types": {
        "typescript": ["class_declaration", "interface_declaration", "type_alias_declaration"],
        "python": ["class_definition"],
        "swift": ["class_declaration", "struct_declaration", "protocol_declaration", "extension_declaration"]
    }
}

# ---------------------------------------------------------------------------
# 5. SAMPLE PRODUCTION-GRADE DEFECT RULES (TS, Python, Swift)
# ---------------------------------------------------------------------------
SAMPLE_RULES_YAML = {
    "ts-concurrency-race-001": """
id: ts-concurrency-race-001
language: typescript
severity: error
message: "Unsafe balance debit: Missing atomic database transaction allows double-spend race conditions."
metadata:
  category: "RACE_CONDITION"
  founderImpact: "Customers who click checkout twice rapidly get charged once while creating two shipping orders. Your business loses merchandise."
  causalWhy: "Without an atomic transaction wrapper and SELECT FOR UPDATE row-level lock, concurrent Node.js async event loops interleave reads and writes."
rule:
  all:
    - pattern: |
        const $BAL = await $DB.getBalance($ACC);
        $$$CHECKS;
        await $DB.debitAccount($ACC, $AMT);
    - not:
        inside:
          pattern: await $DB.transaction(async ($TX) => { $$$BODY })
          stopBy: end
fix: |
  await $DB.transaction(async (tx) => {
    const $BAL = await tx.getBalanceForUpdate($ACC);
    $$$CHECKS;
    await tx.debitAccount($ACC, $AMT);
  })
""",
    "py-mutable-default-arg-001": """
id: py-mutable-default-arg-001
language: python
severity: error
message: "State leak hazard: Mutable default argument in function definition retains mutations across calls."
metadata:
  category: "MEMORY_LEAK"
  founderImpact: "User A's items or confidential tokens will randomly leak into User B's session because the default list is shared globally in server memory."
  causalWhy: "Default parameter values are evaluated once at module import time, not at function invocation time. Mutating the parameter alters the singleton instance."
rule:
  all:
    - kind: function_definition
    - has:
        field: parameters
        pattern: "def $FUNC($$$PRE, $PARAM=[], $$$POST):"
        stopBy: end
fix: |
  def $FUNC($$$PRE, $PARAM=None, $$$POST):
""",
    "swift-actor-retain-cycle-001": """
id: swift-actor-retain-cycle-001
language: swift
severity: error
message: "Memory leak: Escaping asynchronous Task closure captures strong self reference, preventing deallocation."
metadata:
  category: "MEMORY_LEAK"
  founderImpact: "Screen view controllers are never deallocated when users leave the screen, causing app memory usage to balloon until iOS terminates the app with an OOM crash."
  causalWhy: "The asynchronous Task block implicitly captures a strong reference to self until task termination. In recurring tasks, this creates an uncollectable ARC retain cycle."
rule:
  all:
    - pattern: |
        Task {
          $$$BODY;
          self.$METHOD($$$ARGS);
          $$$REST;
        }
    - not:
        pattern: |
          Task { [weak self] in $$$ }
fix: |
  Task { [weak self] in
    guard let self = self else { return }
    $$$BODY;
    self.$METHOD($$$ARGS);
    $$$REST;
  }
""",
    "py-sec-sqli-001": """
id: py-sec-sqli-001
language: python
severity: error
message: "Critical SQL Injection: Raw f-string interpolation into SQL execution sink allows unauthorized database extraction."
metadata:
  category: "SECURITY_VULN"
  founderImpact: "Attackers can extract your entire user database, passwords, and API keys via a single crafted search query, leading to severe GDPR fines and public disclosure."
  causalWhy: "Using f-strings to format variables directly into SQL queries bypasses database driver parameter sanitization, allowing malicious SQL fragments to be interpreted as query commands."
rule:
  all:
    - pattern: $CURSOR.execute(f"$$$SQL{$EXPR}$$$REST")
fix: |
  $CURSOR.execute("$$$SQL?$$$REST", ($EXPR,))
"""
}

# ---------------------------------------------------------------------------
# 6. HELPER FUNCTIONS FOR TEST HARNESS
# ---------------------------------------------------------------------------

def init_test_database(db_path: Optional[str] = None) -> sqlite3.Connection:
    """Initialize a fully configured test SQLite database with canonical DDL."""
    if db_path is None:
        conn = sqlite3.connect(":memory:")
    else:
        conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.executescript(CANONICAL_SQLITE_DDL)
    return conn

def populate_sample_database(conn: sqlite3.Connection) -> None:
    """Populate database with sample rules representing TS, Python, and Swift."""
    rules_data = [
        (
            "ts-concurrency-race-001", "typescript", "CLASS_C_SEMANTIC", "RACE_CONDITION", "CRITICAL",
            "Non-Atomic DB Balance Debit", "getBalance", "statement_block",
            "Customers charged twice on double-click checkout without atomic row locks.",
            "Without atomic transactions, asynchronous Node.js loop ticks interleave reads and writes.",
            "const balance = await db.getBalance(id);\nawait db.debitAccount(id, amount);",
            "await db.transaction(async (tx) => {\n  const balance = await tx.getBalanceForUpdate(id);\n  await tx.debitAccount(id, amount);\n});",
            "SURGICAL_BLOCK_REPLACE", json.dumps(["Do not change method signature"]), "npm test tests/concurrency.test.ts"
        ),
        (
            "py-mutable-default-arg-001", "python", "CLASS_A_SYNTACTIC", "MEMORY_LEAK", "HIGH",
            "Mutable Default Argument List", "def ", "function_definition",
            "User sessions leak items into subsequent users carts through shared list instance.",
            "Python evaluates default argument expressions once at module import time.",
            "def add_item(item, cart=[]):\n    cart.append(item)\n    return cart",
            "def add_item(item, cart=None):\n    if cart is None:\n        cart = []\n    cart.append(item)\n    return cart",
            "LINE_REPLACE", json.dumps(["Do not remove parameter name"]), "pytest tests/test_cart.py"
        ),
        (
            "swift-actor-retain-cycle-001", "swift", "CLASS_C_SEMANTIC", "MEMORY_LEAK", "HIGH",
            "Escaping Task Strong Self Retain Cycle", "Task", "call_expression",
            "ViewControllers permanently leak on back navigation leading to iOS OOM termination.",
            "Asynchronous Task retains strong self reference across long-running operations.",
            "Task {\n    self.refreshView()\n}",
            "Task { [weak self] in\n    self?.refreshView()\n}",
            "SURGICAL_BLOCK_REPLACE", json.dumps(["Do not change async execution context"]), "swift test"
        ),
        (
            "py-sec-sqli-001", "python", "CLASS_B_TAINT", "SECURITY_VULN", "CRITICAL",
            "SQL Query F-String Interpolation Injection", "execute", "call",
            "Attackers extract confidential customer records and credentials via SQL injection.",
            "F-string interpolation directly concatenates user parameters into raw SQL query strings.",
            "cursor.execute(f'SELECT * FROM users WHERE id = {user_id}')",
            "cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))",
            "LINE_REPLACE", json.dumps(["Do not modify table or column names"]), "pytest tests/test_security.py"
        )
    ]

    cursor = conn.cursor()
    for (
        rule_id, lang, def_class, cat, sev, title, token, node_kind,
        founder_impact, causal_why, before_code, after_code, scope,
        prohib, directive
    ) in rules_data:
        # 1. defect_rules
        cursor.execute("""
            INSERT OR REPLACE INTO defect_rules (rule_id, language, defect_class, category, severity, title)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (rule_id, lang, def_class, cat, sev, title))

        # 2. inverted_index
        sig_hash = f"hash_{rule_id}"
        cursor.execute("""
            INSERT INTO inverted_index (rule_id, language, defect_class, ast_root_node_kind, marker_token, signature_hash)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (rule_id, lang, def_class, node_kind, token, sig_hash))

        # 3. ast_patterns
        raw_yaml = SAMPLE_RULES_YAML.get(rule_id, f"id: {rule_id}\nlanguage: {lang}\n")
        cursor.execute("""
            INSERT OR REPLACE INTO ast_patterns (rule_id, pattern_yaml, pattern_structure)
            VALUES (?, ?, ?)
        """, (rule_id, raw_yaml, f"pattern_{rule_id}"))

        # 4. ai_rationales
        cursor.execute("""
            INSERT OR REPLACE INTO ai_rationales (
                rule_id, founder_impact, causal_why, prescribed_before, prescribed_after,
                replacement_scope, prohibited_mods, verification_directive
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (rule_id, founder_impact, causal_why, before_code, after_code, scope, prohib, directive))

        # 5. test_assertions
        cursor.execute("""
            INSERT INTO test_assertions (rule_id, test_type, description, code_snippet, expected_match)
            VALUES (?, 'POSITIVE_MATCH', 'Should match defective code', ?, 1)
        """, (rule_id, before_code))
        cursor.execute("""
            INSERT INTO test_assertions (rule_id, test_type, description, code_snippet, expected_match)
            VALUES (?, 'NEGATIVE_PASS', 'Should not match remediated code', ?, 0)
        """, (rule_id, after_code))

    conn.commit()

def generate_sample_catalog_dict() -> Dict[str, Any]:
    """Generate a full master catalog dictionary adhering to CANONICAL_JSON_SCHEMA."""
    rules = []
    inverted_index: Dict[str, Dict[str, List[Dict[str, Any]]]] = {
        "typescript": {},
        "python": {},
        "swift": {}
    }

    # TS Rule
    ts_rule = {
        "id": "ts-concurrency-race-001",
        "language": "typescript",
        "defectClass": "CLASS_C_SEMANTIC",
        "category": "RACE_CONDITION",
        "severity": "CRITICAL",
        "title": "Non-Atomic DB Balance Check and Debit",
        "markerTokens": ["getBalance", "debitAccount"],
        "astPattern": {
            "rootNodeKinds": ["statement_block"],
            "pattern": "const $BAL = await $DB.getBalance($ACC); $$$CHECKS; await $DB.debitAccount($ACC, $AMT);",
            "notInside": "await $DB.transaction(async ($TX) => { $$$BODY })",
            "stopBy": "end"
        },
        "diagnosticPacket": {
            "founderImpact": "Customers charged twice on double-click checkout without atomic row locks.",
            "causalWhy": "Without atomic transactions, asynchronous Node.js loop ticks interleave reads and writes.",
            "prescribedFix": {
                "before": "const balance = await db.getBalance(id);\nawait db.debitAccount(id, amount);",
                "after": "await db.transaction(async (tx) => {\n  const balance = await tx.getBalanceForUpdate(id);\n  await tx.debitAccount(id, amount);\n});",
                "scope": "SURGICAL_BLOCK_REPLACE"
            },
            "prohibitedModifications": ["Do not change method signature", "Do not rewrite error handling"],
            "verificationDirective": "npm test tests/concurrency.test.ts"
        },
        "testAssertions": [
            {
                "type": "POSITIVE_MATCH",
                "description": "Matches non-atomic debit sequence",
                "codeSnippet": "const balance = await db.getBalance(id);\nawait db.debitAccount(id, amount);",
                "expectedMatch": True
            },
            {
                "type": "NEGATIVE_PASS",
                "description": "Passes transaction wrapped debit sequence",
                "codeSnippet": "await db.transaction(async (tx) => { await tx.debitAccount(id, amount); });",
                "expectedMatch": False
            }
        ],
        "tags": ["concurrency", "finance", "database"]
    }
    rules.append(ts_rule)
    inverted_index["typescript"]["statement_block"] = [{
        "ruleId": "ts-concurrency-race-001",
        "defectClass": "CLASS_C_SEMANTIC",
        "markerToken": "getBalance",
        "signatureHash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "priority": 100
    }]

    # Python Rule
    py_rule = {
        "id": "py-mutable-default-arg-001",
        "language": "python",
        "defectClass": "CLASS_A_SYNTACTIC",
        "category": "MEMORY_LEAK",
        "severity": "HIGH",
        "title": "Mutable Default Argument List Mutation Hazard",
        "markerTokens": ["def ", "=[]"],
        "astPattern": {
            "rootNodeKinds": ["function_definition"],
            "pattern": "def $FUNC($$$PRE, $PARAM=[], $$$POST):",
            "stopBy": "end"
        },
        "diagnosticPacket": {
            "founderImpact": "User sessions leak items into subsequent users carts through shared list instance.",
            "causalWhy": "Python evaluates default argument expressions once at module import time.",
            "prescribedFix": {
                "before": "def add_item(item, cart=[]):",
                "after": "def add_item(item, cart=None):",
                "scope": "LINE_REPLACE"
            },
            "prohibitedModifications": ["Do not alter parameter names"],
            "verificationDirective": "pytest tests/test_cart.py"
        },
        "testAssertions": [
            {
                "type": "POSITIVE_MATCH",
                "description": "Matches function with mutable default list",
                "codeSnippet": "def add_item(item, cart=[]):\n    pass",
                "expectedMatch": True
            },
            {
                "type": "NEGATIVE_PASS",
                "description": "Passes function with None default",
                "codeSnippet": "def add_item(item, cart=None):\n    pass",
                "expectedMatch": False
            }
        ],
        "tags": ["python", "state-leak"]
    }
    rules.append(py_rule)
    inverted_index["python"]["function_definition"] = [{
        "ruleId": "py-mutable-default-arg-001",
        "defectClass": "CLASS_A_SYNTACTIC",
        "markerToken": "def ",
        "signatureHash": "d41d8cd98f00b204e9800998ecf8427e00000000000000000000000000000000",
        "priority": 90
    }]

    # Swift Rule
    swift_rule = {
        "id": "swift-actor-retain-cycle-001",
        "language": "swift",
        "defectClass": "CLASS_C_SEMANTIC",
        "category": "MEMORY_LEAK",
        "severity": "HIGH",
        "title": "Escaping Asynchronous Task Strong Self Retain Cycle",
        "markerTokens": ["Task", "self."],
        "astPattern": {
            "rootNodeKinds": ["call_expression"],
            "pattern": "Task { $$$BODY; self.$METHOD($$$ARGS); $$$REST; }",
            "stopBy": "end"
        },
        "diagnosticPacket": {
            "founderImpact": "ViewControllers permanently leak on back navigation leading to iOS OOM termination.",
            "causalWhy": "Asynchronous Task retains strong self reference across long-running operations.",
            "prescribedFix": {
                "before": "Task { self.refreshView() }",
                "after": "Task { [weak self] in self?.refreshView() }",
                "scope": "SURGICAL_BLOCK_REPLACE"
            },
            "prohibitedModifications": ["Do not modify method call signatures"],
            "verificationDirective": "swift test"
        },
        "testAssertions": [
            {
                "type": "POSITIVE_MATCH",
                "description": "Matches unweakened self inside Task",
                "codeSnippet": "Task { self.doWork() }",
                "expectedMatch": True
            },
            {
                "type": "NEGATIVE_PASS",
                "description": "Passes [weak self] Task closure",
                "codeSnippet": "Task { [weak self] in self?.doWork() }",
                "expectedMatch": False
            }
        ],
        "tags": ["swift", "arc", "memory-leak"]
    }
    rules.append(swift_rule)
    inverted_index["swift"]["call_expression"] = [{
        "ruleId": "swift-actor-retain-cycle-001",
        "defectClass": "CLASS_C_SEMANTIC",
        "markerToken": "Task",
        "signatureHash": "c4ca4238a0b923820dcc509a6f75849b00000000000000000000000000000000",
        "priority": 85
    }]

    return {
        "version": "1.0.0",
        "generatedAt": "2026-10-21T12:00:00Z",
        "catalogChecksum": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "rules": rules,
        "invertedIndex": inverted_index
    }

def discover_workspace_artifacts(project_root: str) -> Dict[str, Any]:
    """Scan project root for actual milestone deliverables."""
    root = Path(project_root)
    return {
        "sqlite_schema": (root / "src" / "database" / "schema.sql").exists(),
        "master_json_schema": (root / "schemas" / "master-error-book.schema.json").exists(),
        "rule_schema": (root / "schemas" / "rule.schema.json").exists(),
        "catalog_json": (root / "master-error-book.json").exists(),
        "rules_dir": (root / "catalog" / "rules").exists()
    }
