-- ============================================================================
-- ZeroNit Master Error Book & Defect Catalog Schema (SQLite 3.40+)
-- Architecture: ADR-004 3-Level Inverted Index & 7-Variable Rule Formula
-- ============================================================================

PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA page_size = 4096;
PRAGMA cache_size = -64000; -- 64MB memory cache

-- ----------------------------------------------------------------------------
-- 1. Defect Rules Master Table
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS defect_rules (
    rule_id                 TEXT PRIMARY KEY NOT NULL, -- e.g. 'ts-concurrency-001' or 'TS-SEC-001'
    language                TEXT NOT NULL,            -- 'typescript', 'javascript', 'python', 'swift', 'go', 'rust'
    defect_class            TEXT NOT NULL,            -- 'CLASS_A_SYNTACTIC', 'CLASS_B_TAINT', 'CLASS_C_SEMANTIC'
    category                TEXT NOT NULL,            -- 'RACE_CONDITION', 'MEMORY_LEAK', 'SECURITY_VULN', 'FATAL_CRASH', 'DATA_LOSS', etc.
    severity                TEXT NOT NULL,            -- 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'
    title                   TEXT NOT NULL,            -- Short technical headline
    author                  TEXT NOT NULL DEFAULT 'ZeroNit Core',
    enabled                 INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    version                 INTEGER NOT NULL DEFAULT 1,
    
    -- Table Constraints
    CONSTRAINT chk_language CHECK (language IN ('typescript', 'javascript', 'python', 'swift', 'go', 'rust')),
    CONSTRAINT chk_defect_class CHECK (defect_class IN ('CLASS_A_SYNTACTIC', 'CLASS_B_TAINT', 'CLASS_C_SEMANTIC')),
    CONSTRAINT chk_severity CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
    CONSTRAINT chk_category CHECK (category IN (
        'RACE_CONDITION', 'MEMORY_LEAK', 'SECURITY_VULN', 
        'FATAL_CRASH', 'DATA_LOSS', 'RESOURCE_EXHAUSTION', 'DEADLOCK',
        'LOGIC_ERROR', 'API_MISUSE'
    ))
);

-- ----------------------------------------------------------------------------
-- 2. Level 2 & Level 3 Inverted Index Lookup Table
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS inverted_index (
    index_id                INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id                 TEXT NOT NULL,
    language                TEXT NOT NULL,
    defect_class            TEXT NOT NULL,
    ast_root_node_kind      TEXT NOT NULL, -- Tree-sitter kind: 'call_expression', 'binary_expression', etc.
    marker_token            TEXT NOT NULL, -- Aho-Corasick literal anchor token (e.g. 'getBalance')
    signature_hash          TEXT NOT NULL, -- SHA256 of canonical AST pattern for fast deduplication
    priority_weight         INTEGER NOT NULL DEFAULT 100, -- Higher executes first
    
    FOREIGN KEY (rule_id) REFERENCES defect_rules(rule_id) ON DELETE CASCADE
);

-- Compound B-tree index on (language, ast_root_node_kind, defect_class) for sub-millisecond Level 1 & Level 2 routing:
CREATE INDEX IF NOT EXISTS idx_inverted_lookup 
ON inverted_index (language, ast_root_node_kind, defect_class);

-- Fast marker filter index:
CREATE INDEX IF NOT EXISTS idx_inverted_marker 
ON inverted_index (language, ast_root_node_kind, marker_token);

CREATE INDEX IF NOT EXISTS idx_inverted_rule 
ON inverted_index (rule_id);

CREATE INDEX IF NOT EXISTS idx_inverted_sig_hash 
ON inverted_index (signature_hash);

-- ----------------------------------------------------------------------------
-- 3. AST Patterns Table (ast-grep Relational Specifications)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ast_patterns (
    pattern_id              INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id                 TEXT NOT NULL UNIQUE,
    pattern_yaml            TEXT NOT NULL, -- Raw ast-grep rule YAML definition
    pattern_structure       TEXT NOT NULL, -- The primary AST pattern string
    inside_rule             TEXT,          -- Optional: 'inside' relational clause
    not_inside_rule         TEXT,          -- Optional: 'not_inside' relational clause
    has_rule                TEXT,          -- Optional: 'has' relational clause
    not_has_rule            TEXT,          -- Optional: 'not_has' relational clause
    follows_rule            TEXT,          -- Optional: 'follows' relational clause
    precedes_rule           TEXT,          -- Optional: 'precedes' relational clause
    stop_by                 TEXT,          -- Optional: 'stopBy' relational boundary
    transform_rules         TEXT,          -- Optional: ast-grep extractors / transforms JSON
    
    FOREIGN KEY (rule_id) REFERENCES defect_rules(rule_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_ast_patterns_rule 
ON ast_patterns (rule_id);

-- ----------------------------------------------------------------------------
-- 4. AI Rationales & Surgical Diagnostic Packet Content Table
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ai_rationales (
    rationale_id            INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id                 TEXT NOT NULL UNIQUE,
    founder_impact          TEXT NOT NULL, -- 👑 "Explain Like I'm a Founder" business risk (1 sentence)
    causal_why              TEXT NOT NULL, -- Forensic runtime physics of failure
    prescribed_before       TEXT NOT NULL, -- Minimal defective code example
    prescribed_after        TEXT NOT NULL, -- Minimal drop-in replacement fix
    replacement_scope       TEXT NOT NULL DEFAULT 'SURGICAL_BLOCK_REPLACE', -- 'SURGICAL_BLOCK_REPLACE' | 'LINE_REPLACE' | 'WRAP_BLOCK'
    prohibited_mods         TEXT NOT NULL, -- JSON array of negative constraints: ["Do not rewrite callers", ...]
    verification_directive  TEXT NOT NULL, -- Exact test command directive (e.g. 'Run pytest tests/test_concurrency.py')
    semantic_micro_prompt   TEXT,          -- Optional prompt for Class C semantic micro-verifier
    
    FOREIGN KEY (rule_id) REFERENCES defect_rules(rule_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_ai_rationales_rule 
ON ai_rationales (rule_id);

-- ----------------------------------------------------------------------------
-- 5. Test Assertions Table (Unit Verification of Rules)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS test_assertions (
    test_id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id                 TEXT NOT NULL,
    test_type               TEXT NOT NULL CHECK (test_type IN ('POSITIVE_MATCH', 'NEGATIVE_PASS', 'CIRCUIT_BREAKER')),
    description             TEXT NOT NULL,
    code_snippet            TEXT NOT NULL,
    expected_match          INTEGER NOT NULL CHECK (expected_match IN (0, 1)),
    expected_line           INTEGER,
    
    FOREIGN KEY (rule_id) REFERENCES defect_rules(rule_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_test_assertions_rule 
ON test_assertions (rule_id, test_type);

-- ----------------------------------------------------------------------------
-- 6. Tags & Categorization Table
-- ----------------------------------------------------------------------------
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

-- ----------------------------------------------------------------------------
-- 7. SQLite FTS5 Full-Text Search Virtual Table
-- ----------------------------------------------------------------------------
CREATE VIRTUAL TABLE IF NOT EXISTS fts_defect_rules USING fts5 (
    rule_id UNINDEXED,
    title,
    founder_impact,
    causal_why,
    marker_token,
    tokenize='unicode61 remove_diacritics 2'
);

-- Triggers to keep FTS index synchronized with master tables:
CREATE TRIGGER IF NOT EXISTS trg_defect_rules_insert AFTER INSERT ON defect_rules BEGIN
    INSERT INTO fts_defect_rules (rule_id, title, founder_impact, causal_why, marker_token)
    VALUES (
        new.rule_id,
        new.title,
        COALESCE((SELECT founder_impact FROM ai_rationales WHERE rule_id = new.rule_id), ''),
        COALESCE((SELECT causal_why FROM ai_rationales WHERE rule_id = new.rule_id), ''),
        COALESCE((SELECT group_concat(marker_token, ' ') FROM inverted_index WHERE rule_id = new.rule_id), '')
    );
END;

CREATE TRIGGER IF NOT EXISTS trg_defect_rules_update AFTER UPDATE ON defect_rules BEGIN
    UPDATE fts_defect_rules
    SET title = new.title,
        founder_impact = COALESCE((SELECT founder_impact FROM ai_rationales WHERE rule_id = new.rule_id), ''),
        causal_why = COALESCE((SELECT causal_why FROM ai_rationales WHERE rule_id = new.rule_id), '')
    WHERE rule_id = new.rule_id;
END;

CREATE TRIGGER IF NOT EXISTS trg_defect_rules_delete AFTER DELETE ON defect_rules BEGIN
    DELETE FROM fts_defect_rules WHERE rule_id = old.rule_id;
END;

CREATE TRIGGER IF NOT EXISTS trg_ai_rationales_insert AFTER INSERT ON ai_rationales BEGIN
    UPDATE fts_defect_rules
    SET founder_impact = new.founder_impact,
        causal_why = new.causal_why
    WHERE rule_id = new.rule_id;
END;

CREATE TRIGGER IF NOT EXISTS trg_ai_rationales_update AFTER UPDATE ON ai_rationales BEGIN
    UPDATE fts_defect_rules
    SET founder_impact = new.founder_impact,
        causal_why = new.causal_why
    WHERE rule_id = new.rule_id;
END;

CREATE TRIGGER IF NOT EXISTS trg_inverted_index_insert AFTER INSERT ON inverted_index BEGIN
    UPDATE fts_defect_rules
    SET marker_token = (SELECT group_concat(marker_token, ' ') FROM inverted_index WHERE rule_id = new.rule_id)
    WHERE rule_id = new.rule_id;
END;

CREATE TRIGGER IF NOT EXISTS trg_inverted_index_delete AFTER DELETE ON inverted_index BEGIN
    UPDATE fts_defect_rules
    SET marker_token = COALESCE((SELECT group_concat(marker_token, ' ') FROM inverted_index WHERE rule_id = old.rule_id), '')
    WHERE rule_id = old.rule_id;
END;

-- ----------------------------------------------------------------------------
-- 8. Schema Migrations Audit Table
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS schema_migrations (
    version                 INTEGER PRIMARY KEY NOT NULL,
    description             TEXT NOT NULL,
    applied_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    checksum_sha256         TEXT NOT NULL
);

INSERT OR IGNORE INTO schema_migrations (version, description, checksum_sha256)
VALUES (1, 'Initial ZeroNit Master Error Book 3-Level Inverted Index Schema', 'f7c8b2e1a4d6f0c8e2a1b3d5e7f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7');
