# ZeroNit Master Error Book & Defect Catalog: End-to-End (E2E) Test Infrastructure Specification

**Document**: `TEST_INFRA.md`  
**Location**: `E:\Website\Plans\Code Rabbit\TEST_INFRA.md`  
**Classification**: High-Integrity Test Infrastructure & Architecture Standard  
**Governing Documents**: `ORIGINAL_REQUEST.md`, `PROJECT.md`, `ADR-004-catalog-first-bug-detection`  
**Status**: Ready & Normative  
**Date**: October 2026  

---

## 1. Test Philosophy & Design Principles

The ZeroNit Master Error Book test suite is engineered according to four foundational tenets:

### 1.1 Opaque-Box, Requirement-Driven Verification
Tests are written strictly against observable external contracts, schemas, and specifications—never private implementation details. Whether the engine is executed via Python, TypeScript, SQLite, or CLI binaries, the test suite asserts against:
- Database DDL, B-Tree indexes, and FTS5 full-text tables.
- JSON Schema Draft 2020-12 / Draft-07 specifications.
- ast-grep YAML rule structures and Tree-sitter CST node classifications.
- Transactional circuit breaker idempotency (0-match invariant post-fix).
- CPU execution latency bounds ($\le 1.0\text{ ms}$ per lookup).

### 1.2 Zero-Coupling & Progressive Testability
During milestone execution (M1 through M6), the E2E test suite remains executable and verifiable at any point in time. Tests feature self-contained canonical specification fixtures while dynamically discovering and validating live workspace implementation artifacts (`src/database/schema.sql`, `catalog/rules/`, `schemas/`, `master-error-book.json`) as they are produced by implementing agents.

### 1.3 Adversarial Verification & Integrity
In accordance with `doubt-driven-development`, tests systematically probe for unstated assumptions:
- Malformed, truncated, and corrupt YAML configurations.
- Unbound or ill-formed metavariables (`$$$123`, `$unbound`).
- Language dialect traps (e.g., Python bare `call` vs. TypeScript `call_expression`, Swift `do_statement` vs. `try_statement`).
- Primary key collisions and foreign key constraint violations in SQLite.
- Latency regressions under stress workloads.

---

## 2. Feature Inventory & Requirements Mapping

Every requirement from `ORIGINAL_REQUEST.md` and `PROJECT.md` is mapped to concrete test assertions:

### R1. Master Error Book Schema & Catalog Database
- **SQLite Relational DDL**:
  - Tables: `defect_rules`, `inverted_index`, `ast_patterns`, `ai_rationales`, `test_assertions`, `tags`, `rule_tags`, `schema_migrations`.
  - Foreign key constraints enabled (`PRAGMA foreign_keys = ON`) with cascading deletes.
  - Compound B-Tree Index: `idx_inverted_lookup` on `(language, ast_root_node_kind, marker_token)` enabling $O(\log K)$ dispatch.
- **SQLite FTS5 Full-Text Search**:
  - Virtual Table: `fts_defect_rules` with `unicode61` tokenizer.
  - Triggers: `trg_defect_rules_ai` (After Insert) and `trg_defect_rules_ad` (After Delete) guaranteeing real-time index synchronization.
- **Master JSON Catalog**:
  - Standard JSON Schema (Draft 2020-12) validation.
  - Root properties: `version`, `generatedAt`, `catalogChecksum` (SHA256), `rules`, `invertedIndex`.
  - Inverted index hierarchical mapping: `Level 1 (Language) -> Level 2 (Node Kind) -> Rule Entries`.

### R2. AST Pattern Signatures (ast-grep & Tree-sitter)
- **ast-grep Canonical Rule Schema**:
  - Required fields: `id`, `language`, `rule`, `message`, `severity`.
  - Relational operators: `inside`, `has`, `precedes`, `follows` with `stopBy: end`.
  - Composite operators: `all`, `any`, `not`.
  - Metavariable syntax: `$VAR` (single node), `$$VAR` (unnamed token), `$$$VAR` (variadic sequence), `$_VAR` (wildcard).
- **Tree-sitter Node Kind Classifications**:
  - Language-specific node kind mapping across TypeScript, Python, and Swift:
    - Calls: TS `call_expression` / `new_expression`, Python `call`, Swift `call_expression`.
    - Functions: TS `function_declaration`, Python `function_definition`, Swift `function_declaration`.
    - Error Handling: TS `try_statement`, Python `try_statement`, Swift `do_statement`.
    - Concurrency: TS `await_expression`, Python `await`, Swift `await_expression` / `actor_declaration`.

### R3. AI Code Anti-Pattern Taxonomy
- **The 5 Cognitive Failure Modes of LLMs**:
  1. *Local Horizon & Next-Token Greed* (missing transaction wrappers, race conditions).
  2. *Pre-Training Corpus Contamination* (deprecated APIs, Python 2 patterns).
  3. *Cross-Language Syntactic Bleed* (`for...in` array iteration in JS).
  4. *Surface Plausibility & API Hallucination* (non-existent methods).
  5. *Defensive Slop & Accidental Deadlocks* (silent exception swallowing, missing unlock).
- **Tri-Class Taxonomy**:
  - `CLASS_A_SYNTACTIC`: Structural traps, grammar flaws, scope errors.
  - `CLASS_B_TAINT`: Data-flow security hazards (SQLi, command injection, path traversal, hardcoded secrets).
  - `CLASS_C_SEMANTIC`: Concurrency races, memory leaks, unhandled promises, retain cycles.
- **Severity & Category Enums**:
  - Severity: `CRITICAL`, `HIGH`.
  - Categories: `RACE_CONDITION`, `MEMORY_LEAK`, `SECURITY_VULN`, `FATAL_CRASH`, `DATA_LOSS`, `RESOURCE_EXHAUSTION`, `DEADLOCK`.

### R4. Verified Drop-in Fixes & Transactional Circuit Breaker
- **Prescribed Minimal Diff**:
  - `before` template matching defective code.
  - `after` template applying deterministic fix.
  - `scope`: `SURGICAL_BLOCK_REPLACE`, `LINE_REPLACE`, `WRAP_BLOCK`.
  - Negative constraints: `prohibitedModifications` array.
- **Circuit Breaker 4-Part Test Assertions**:
  1. `defectiveSnippet`: Code demonstrating bug.
  2. `expectedMatch`: Asserts positive rule match.
  3. `postFixSnippet`: Code resulting from fix.
  4. `verificationAssertions`:
     - `zeroMatchInvariant`: Scanning `postFixSnippet` returns 0 matches (idempotency).
     - `syntaxTreeValid`: `postFixSnippet` parses without syntax errors.
     - `runtimeExecutionCommand`: Verification test command.

---

## 3. Test Architecture & Directory Layout

### 3.1 Directory Structure
```
tests/e2e/
├── __init__.py                     # Package marker
├── fixtures.py                     # Canonical schemas, DDL, sample rules & AST fixtures
├── run_tests.py                    # Master CLI Test Runner
├── test_tier1_feature_coverage.py  # Tier 1: 30+ feature coverage tests (6 areas)
├── test_tier2_boundary_corner.py   # Tier 2: Boundary, error handling & corner tests
├── test_tier3_cross_feature.py     # Tier 3: Pairwise, FTS5 & <= 1.0ms latency stress tests
└── test_tier4_real_world.py        # Tier 4: Real-world PR diff simulations & circuit breaker
```

### 3.2 Runner Invocation & CLI Interface
The master runner `tests/e2e/run_tests.py` provides standard CLI flags:
```bash
# Run the complete test suite across all 4 tiers
python tests/e2e/run_tests.py

# Run with verbose output
python tests/e2e/run_tests.py --verbose

# Run specific tiers
python tests/e2e/run_tests.py --tier 1
python tests/e2e/run_tests.py --tier 1,2
python tests/e2e/run_tests.py --tier 3,4
```

### 3.3 Pass/Fail Semantics & Exit Codes
- **Exit Code 0**: 100% of selected tests passed.
- **Exit Code 1**: At least one test failed.
- Output includes summary metrics: total tests run, passed, failed, duration, and tier breakdown.

---

## 4. Coverage Thresholds Across Tiers 1–4

| Tier | Name | Target Areas | Minimum Test Count | Threshold Criteria |
| :--- | :--- | :--- | :--- | :--- |
| **Tier 1** | Feature Coverage | 1. Schema Validation<br>2. SQLite Table & Index Creation<br>3. JSON Catalog Structure<br>4. Rule Format Validity<br>5. AST Node Kind Coverage<br>6. Drop-in Fix Verification | $\ge 30$ tests ($\ge 5$ per area) | 100% pass rate. Verifies all foundational contracts of R1, R2, R3, R4. |
| **Tier 2** | Boundary & Corner Cases | Empty catalog, malformed YAML, invalid languages, unknown node kinds, unbound metavariables, duplicate IDs, unicode/size extremes | $\ge 12$ tests | 100% pass rate. Invariant preservation and graceful error handling. |
| **Tier 3** | Cross-Feature & Latency | Multi-language catalog loading, FTS5 search across defect classes, inverted index lookup latency stress test | $\ge 8$ tests | 100% pass rate. Mean lookup latency $\le 0.415\text{ ms}$, p99 $\le 1.0\text{ ms}$. |
| **Tier 4** | Real-World Workloads | Real-world code diffs with intentional defects (TS race condition, Python mutable default, Swift retain cycle, SQL injection, mixed PR diffs), 100% silence contract, circuit breaker idempotency | $\ge 5$ end-to-end scenarios | 100% pass rate. Zero cosmetic alerts on benign code, 100% detection of critical defects, 0-match post-fix invariant. |

---

## 5. Verification & Execution Instructions
To execute the complete E2E test suite:
```powershell
cd "E:\Website\Plans\Code Rabbit"
python tests/e2e/run_tests.py --verbose
```
