"""
ZeroNit Master Error Book Database Manager
Manages embedded SQLite database lifecycle, migrations, transactions,
and ADR-004 3-Level Inverted Index routing.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Generator, Iterable, Sequence


class ZeroNitDatabaseManager:
    """Production database manager for ZeroNit Master Error Book and Inverted Index."""

    def __init__(
        self,
        db_path: str | Path = ":memory:",
        schema_path: str | Path | None = None,
        auto_init: bool = True,
    ) -> None:
        self.db_path = str(db_path)
        self.schema_path = (
            Path(schema_path)
            if schema_path is not None
            else Path(__file__).parent / "schema.sql"
        )
        self._conn: sqlite3.Connection | None = None
        self._connect()
        if auto_init:
            self.init_db()

    def _connect(self) -> None:
        """Establish SQLite connection and configure PRAGMAs."""
        self._conn = sqlite3.connect(
            self.db_path,
            detect_types=sqlite3.PARSE_DECLTYPES | sqlite3.PARSE_COLNAMES,
            timeout=30.0,
        )
        self._conn.row_factory = sqlite3.Row

        # Foreign keys are per-connection in SQLite
        self._conn.execute("PRAGMA foreign_keys = ON;")

        # WAL mode is persistent on disk databases, ignored or memory on :memory:
        if self.db_path != ":memory:":
            self._conn.execute("PRAGMA journal_mode = WAL;")
            self._conn.execute("PRAGMA synchronous = NORMAL;")

    @property
    def connection(self) -> sqlite3.Connection:
        """Return active connection, reconnecting if closed."""
        if self._conn is None:
            self._connect()
        assert self._conn is not None
        return self._conn

    @contextmanager
    def transaction(self) -> Generator[sqlite3.Cursor, None, None]:
        """Context manager providing an atomic transaction block with rollback on error."""
        cursor = self.connection.cursor()
        try:
            yield cursor
            self.connection.commit()
        except Exception:
            self.connection.rollback()
            raise
        finally:
            cursor.close()

    def init_db(self, schema_path: str | Path | None = None) -> None:
        """Initialize database tables, indexes, FTS5 virtual table, and triggers."""
        path = Path(schema_path) if schema_path is not None else self.schema_path
        if not path.exists():
            raise FileNotFoundError(f"Schema DDL file not found at: {path}")

        sql = path.read_text(encoding="utf-8")
        with self.transaction() as cursor:
            cursor.executescript(sql)

    def close(self) -> None:
        """Safely close active database connection."""
        if self._conn is not None:
            try:
                self._conn.close()
            finally:
                self._conn = None

    def __enter__(self) -> ZeroNitDatabaseManager:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    # -------------------------------------------------------------------------
    # Parameterized Mutation Methods
    # -------------------------------------------------------------------------

    def insert_defect_rule(
        self,
        rule_id: str,
        language: str,
        defect_class: str,
        category: str,
        severity: str,
        title: str,
        author: str = "ZeroNit Core",
        enabled: bool = True,
        version: int = 1,
    ) -> None:
        """Insert or replace a primary defect rule record."""
        sql = """
        INSERT INTO defect_rules (
            rule_id, language, defect_class, category, severity,
            title, author, enabled, version, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
        ON CONFLICT(rule_id) DO UPDATE SET
            language = excluded.language,
            defect_class = excluded.defect_class,
            category = excluded.category,
            severity = excluded.severity,
            title = excluded.title,
            author = excluded.author,
            enabled = excluded.enabled,
            version = excluded.version,
            updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now');
        """
        with self.transaction() as cur:
            cur.execute(
                sql,
                (
                    rule_id,
                    language,
                    defect_class,
                    category,
                    severity,
                    title,
                    author,
                    1 if enabled else 0,
                    version,
                ),
            )

    def insert_ast_pattern(
        self,
        rule_id: str,
        pattern_yaml: str,
        pattern_structure: str,
        inside_rule: str | None = None,
        not_inside_rule: str | None = None,
        has_rule: str | None = None,
        not_has_rule: str | None = None,
        follows_rule: str | None = None,
        precedes_rule: str | None = None,
        stop_by: str | None = None,
        transform_rules: str | None = None,
    ) -> None:
        """Insert or replace relational AST pattern specification for a rule."""
        sql = """
        INSERT INTO ast_patterns (
            rule_id, pattern_yaml, pattern_structure, inside_rule,
            not_inside_rule, has_rule, not_has_rule, follows_rule,
            precedes_rule, stop_by, transform_rules
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(rule_id) DO UPDATE SET
            pattern_yaml = excluded.pattern_yaml,
            pattern_structure = excluded.pattern_structure,
            inside_rule = excluded.inside_rule,
            not_inside_rule = excluded.not_inside_rule,
            has_rule = excluded.has_rule,
            not_has_rule = excluded.not_has_rule,
            follows_rule = excluded.follows_rule,
            precedes_rule = excluded.precedes_rule,
            stop_by = excluded.stop_by,
            transform_rules = excluded.transform_rules;
        """
        with self.transaction() as cur:
            cur.execute(
                sql,
                (
                    rule_id,
                    pattern_yaml,
                    pattern_structure,
                    inside_rule,
                    not_inside_rule,
                    has_rule,
                    not_has_rule,
                    follows_rule,
                    precedes_rule,
                    stop_by,
                    transform_rules,
                ),
            )

    def insert_inverted_index_entry(
        self,
        rule_id: str,
        language: str,
        defect_class: str,
        ast_root_node_kind: str,
        marker_token: str,
        signature_hash: str | None = None,
        priority_weight: int = 100,
    ) -> int:
        """Insert entry into Level 2 / Level 3 inverted index."""
        if signature_hash is None:
            raw = f"{language}:{ast_root_node_kind}:{marker_token}:{rule_id}"
            signature_hash = hashlib.sha256(raw.encode("utf-8")).hexdigest()

        sql = """
        INSERT INTO inverted_index (
            rule_id, language, defect_class, ast_root_node_kind,
            marker_token, signature_hash, priority_weight
        ) VALUES (?, ?, ?, ?, ?, ?, ?);
        """
        with self.transaction() as cur:
            cur.execute(
                sql,
                (
                    rule_id,
                    language,
                    defect_class,
                    ast_root_node_kind,
                    marker_token,
                    signature_hash,
                    priority_weight,
                ),
            )
            return int(cur.lastrowid)

    def insert_ai_rationale(
        self,
        rule_id: str,
        founder_impact: str,
        causal_why: str,
        prescribed_before: str,
        prescribed_after: str,
        replacement_scope: str = "SURGICAL_BLOCK_REPLACE",
        prohibited_mods: Sequence[str] | str = (),
        verification_directive: str = "",
        semantic_micro_prompt: str | None = None,
    ) -> None:
        """Insert or replace AI rationale and surgical diagnostic packet content."""
        if not isinstance(prohibited_mods, str):
            prohibited_json = json.dumps(list(prohibited_mods))
        else:
            prohibited_json = prohibited_mods

        sql = """
        INSERT INTO ai_rationales (
            rule_id, founder_impact, causal_why, prescribed_before,
            prescribed_after, replacement_scope, prohibited_mods,
            verification_directive, semantic_micro_prompt
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(rule_id) DO UPDATE SET
            founder_impact = excluded.founder_impact,
            causal_why = excluded.causal_why,
            prescribed_before = excluded.prescribed_before,
            prescribed_after = excluded.prescribed_after,
            replacement_scope = excluded.replacement_scope,
            prohibited_mods = excluded.prohibited_mods,
            verification_directive = excluded.verification_directive,
            semantic_micro_prompt = excluded.semantic_micro_prompt;
        """
        with self.transaction() as cur:
            cur.execute(
                sql,
                (
                    rule_id,
                    founder_impact,
                    causal_why,
                    prescribed_before,
                    prescribed_after,
                    replacement_scope,
                    prohibited_json,
                    verification_directive,
                    semantic_micro_prompt,
                ),
            )

    def insert_test_assertion(
        self,
        rule_id: str,
        test_type: str,
        description: str,
        code_snippet: str,
        expected_match: bool,
        expected_line: int | None = None,
    ) -> int:
        """Insert a circuit breaker verification test assertion."""
        sql = """
        INSERT INTO test_assertions (
            rule_id, test_type, description, code_snippet, expected_match, expected_line
        ) VALUES (?, ?, ?, ?, ?, ?);
        """
        with self.transaction() as cur:
            cur.execute(
                sql,
                (
                    rule_id,
                    test_type,
                    description,
                    code_snippet,
                    1 if expected_match else 0,
                    expected_line,
                ),
            )
            return int(cur.lastrowid)

    def insert_or_get_tag(self, tag_name: str) -> int:
        """Ensure tag exists and return its tag_id."""
        with self.transaction() as cur:
            cur.execute("INSERT OR IGNORE INTO tags (tag_name) VALUES (?);", (tag_name,))
            row = cur.execute("SELECT tag_id FROM tags WHERE tag_name = ?;", (tag_name,)).fetchone()
            return int(row["tag_id"])

    def add_rule_tag(self, rule_id: str, tag_name: str) -> None:
        """Link a tag to a defect rule."""
        tag_id = self.insert_or_get_tag(tag_name)
        with self.transaction() as cur:
            cur.execute(
                "INSERT OR IGNORE INTO rule_tags (rule_id, tag_id) VALUES (?, ?);",
                (rule_id, tag_id),
            )

    def upsert_full_rule(self, rule_data: dict[str, Any]) -> str:
        """
        Transactionally insert/update a complete defect rule with all relations.
        Accepts both camelCase and snake_case keys.
        """
        rule_id = rule_data.get("id") or rule_data["rule_id"]
        language = rule_data["language"]
        defect_class = rule_data.get("defect_class") or rule_data["defectClass"]
        category = rule_data["category"]
        severity = rule_data["severity"]
        title = rule_data.get("title") or rule_data.get("name") or rule_data.get("message", "")
        author = rule_data.get("author", "ZeroNit Core")
        enabled = rule_data.get("enabled", True)
        version = rule_data.get("version", 1)

        with self.transaction():
            # 1. Primary rule record
            self.insert_defect_rule(
                rule_id=rule_id,
                language=language,
                defect_class=defect_class,
                category=category,
                severity=severity,
                title=title,
                author=author,
                enabled=enabled,
                version=version,
            )

            # 2. AST Pattern
            ast_pattern = rule_data.get("ast_pattern") or rule_data.get("astPattern") or rule_data.get("ast_grep_pattern") or {}
            pattern_str = ast_pattern.get("pattern", "")
            if isinstance(pattern_str, dict):
                pattern_str = pattern_str.get("context", "")

            pattern_yaml = rule_data.get("pattern_yaml")
            if not pattern_yaml:
                rule_obj = rule_data.get("rule") or ast_pattern
                pattern_yaml = json.dumps(rule_obj)

            inside_rule = ast_pattern.get("inside") or ast_pattern.get("inside_rule")
            if isinstance(inside_rule, dict):
                inside_rule = json.dumps(inside_rule)

            not_inside_rule = ast_pattern.get("not_inside") or ast_pattern.get("notInside") or ast_pattern.get("not_inside_rule")
            if isinstance(not_inside_rule, dict):
                not_inside_rule = json.dumps(not_inside_rule)

            has_rule = ast_pattern.get("has") or ast_pattern.get("has_rule")
            if isinstance(has_rule, dict):
                has_rule = json.dumps(has_rule)

            not_has_rule = ast_pattern.get("not_has") or ast_pattern.get("notHas") or ast_pattern.get("not_has_rule")
            if isinstance(not_has_rule, dict):
                not_has_rule = json.dumps(not_has_rule)

            transform_rules = rule_data.get("transform")
            if isinstance(transform_rules, dict):
                transform_rules = json.dumps(transform_rules)

            self.insert_ast_pattern(
                rule_id=rule_id,
                pattern_yaml=pattern_yaml,
                pattern_structure=pattern_str,
                inside_rule=inside_rule,
                not_inside_rule=not_inside_rule,
                has_rule=has_rule,
                not_has_rule=not_has_rule,
                follows_rule=ast_pattern.get("follows"),
                precedes_rule=ast_pattern.get("precedes"),
                stop_by=ast_pattern.get("stopBy") or ast_pattern.get("stop_by"),
                transform_rules=transform_rules,
            )

            # 3. Inverted index entries
            # Clear old entries for this rule first to handle updates
            self.connection.execute("DELETE FROM inverted_index WHERE rule_id = ?;", (rule_id,))

            root_kinds: list[str] = []
            single_kind = rule_data.get("tree_sitter_node_kind") or ast_pattern.get("kind")
            if single_kind:
                root_kinds.append(single_kind)
            plural_kinds = ast_pattern.get("rootNodeKinds") or ast_pattern.get("root_node_kinds") or []
            for rk in plural_kinds:
                if rk not in root_kinds:
                    root_kinds.append(rk)
            if not root_kinds:
                root_kinds = ["unknown_node"]

            marker_tokens: list[str] = rule_data.get("marker_tokens") or rule_data.get("markerTokens") or []
            if not marker_tokens:
                marker_tokens = [rule_id]

            sig_hash = hashlib.sha256(pattern_str.encode("utf-8")).hexdigest()
            for rk in root_kinds:
                for mt in marker_tokens:
                    self.insert_inverted_index_entry(
                        rule_id=rule_id,
                        language=language,
                        defect_class=defect_class,
                        ast_root_node_kind=rk,
                        marker_token=mt,
                        signature_hash=sig_hash,
                    )

            # 4. AI Rationale & Diagnostic Packet
            diag = rule_data.get("diagnostic_packet") or rule_data.get("diagnosticPacket") or {}
            fix_obj = diag.get("prescribed_fix") or diag.get("prescribedFix") or rule_data.get("drop_in_fix") or {}
            
            founder_impact = diag.get("founder_impact") or diag.get("founderImpact") or rule_data.get("founder_impact", "")
            causal_why = diag.get("causal_why") or diag.get("causalWhy") or rule_data.get("causal_why", "")
            
            prescribed_before = fix_obj.get("before", "")
            prescribed_after = fix_obj.get("after") or fix_obj.get("fix_template") or rule_data.get("fix", "")
            replacement_scope = fix_obj.get("scope", "SURGICAL_BLOCK_REPLACE")
            prohibited_mods = diag.get("prohibited_modifications") or diag.get("prohibitedModifications") or []
            verification_directive = diag.get("verification_directive") or diag.get("verificationDirective") or rule_data.get("verification_directive", "")
            semantic_micro_prompt = diag.get("semantic_micro_prompt") or diag.get("semanticMicroPrompt")

            self.insert_ai_rationale(
                rule_id=rule_id,
                founder_impact=founder_impact,
                causal_why=causal_why,
                prescribed_before=prescribed_before,
                prescribed_after=prescribed_after,
                replacement_scope=replacement_scope,
                prohibited_mods=prohibited_mods,
                verification_directive=verification_directive,
                semantic_micro_prompt=semantic_micro_prompt,
            )

            # 5. Test Assertions
            self.connection.execute("DELETE FROM test_assertions WHERE rule_id = ?;", (rule_id,))
            assertions = rule_data.get("test_assertions") or rule_data.get("testAssertions") or []
            if not assertions and "test_assertion" in rule_data:
                single_ta = rule_data["test_assertion"]
                assertions = [{
                    "type": "CIRCUIT_BREAKER",
                    "description": "Primary circuit breaker assertion",
                    "code_snippet": single_ta.get("defective_snippet", ""),
                    "expected_match": single_ta.get("expected_match", True),
                }]

            for ta in assertions:
                test_type = ta.get("type", "POSITIVE_MATCH")
                description = ta.get("description", "Rule test assertion")
                snippet = ta.get("code_snippet") or ta.get("codeSnippet") or ta.get("defective_snippet", "")
                expected_match = ta.get("expected_match", ta.get("expectedMatch", True))
                expected_line = ta.get("expected_line", ta.get("expectedLine"))
                self.insert_test_assertion(
                    rule_id=rule_id,
                    test_type=test_type,
                    description=description,
                    code_snippet=snippet,
                    expected_match=expected_match,
                    expected_line=expected_line,
                )

            # 6. Tags
            tags = rule_data.get("tags", [])
            for tag in tags:
                self.add_rule_tag(rule_id, tag)

        return rule_id

    # -------------------------------------------------------------------------
    # Parameterized Query Methods
    # -------------------------------------------------------------------------

    def get_rule(self, rule_id: str) -> dict[str, Any] | None:
        """Fetch complete joined rule definition by ID."""
        sql = """
        SELECT 
            r.rule_id, r.language, r.defect_class, r.category, r.severity,
            r.title, r.author, r.enabled, r.created_at, r.updated_at, r.version,
            p.pattern_yaml, p.pattern_structure, p.inside_rule, p.not_inside_rule,
            p.has_rule, p.not_has_rule, p.follows_rule, p.precedes_rule, p.stop_by, p.transform_rules,
            a.founder_impact, a.causal_why, a.prescribed_before, a.prescribed_after,
            a.replacement_scope, a.prohibited_mods, a.verification_directive, a.semantic_micro_prompt
        FROM defect_rules r
        LEFT JOIN ast_patterns p ON r.rule_id = p.rule_id
        LEFT JOIN ai_rationales a ON r.rule_id = a.rule_id
        WHERE r.rule_id = ?;
        """
        row = self.connection.execute(sql, (rule_id,)).fetchone()
        if not row:
            return None

        result = dict(row)

        # Parse prohibited mods from JSON
        if result.get("prohibited_mods"):
            try:
                result["prohibited_mods"] = json.loads(result["prohibited_mods"])
            except Exception:
                pass

        # Fetch marker tokens and node kinds from inverted_index
        idx_rows = self.connection.execute(
            "SELECT DISTINCT ast_root_node_kind, marker_token FROM inverted_index WHERE rule_id = ?;",
            (rule_id,),
        ).fetchall()
        result["root_node_kinds"] = list({r["ast_root_node_kind"] for r in idx_rows})
        result["marker_tokens"] = list({r["marker_token"] for r in idx_rows})

        # Fetch test assertions
        ta_rows = self.connection.execute(
            "SELECT test_id, test_type, description, code_snippet, expected_match, expected_line FROM test_assertions WHERE rule_id = ?;",
            (rule_id,),
        ).fetchall()
        result["test_assertions"] = [dict(ta) for ta in ta_rows]

        # Fetch tags
        tag_rows = self.connection.execute(
            """
            SELECT t.tag_name 
            FROM tags t
            JOIN rule_tags rt ON t.tag_id = rt.tag_id
            WHERE rt.rule_id = ?;
            """,
            (rule_id,),
        ).fetchall()
        result["tags"] = [t["tag_name"] for t in tag_rows]

        return result

    def query_inverted_index(
        self,
        language: str,
        ast_root_node_kind: str,
        defect_class: str | None = None,
        marker_token: str | None = None,
    ) -> list[dict[str, Any]]:
        """
        Sub-millisecond Level 1 & Level 2 inverted index lookup using idx_inverted_lookup.
        Filters candidate rules for a touched AST node.
        """
        params: list[Any] = [language, ast_root_node_kind]
        where_clauses = ["language = ?", "ast_root_node_kind = ?"]

        if defect_class is not None:
            where_clauses.append("defect_class = ?")
            params.append(defect_class)

        if marker_token is not None:
            where_clauses.append("marker_token = ?")
            params.append(marker_token)

        sql = f"""
        SELECT 
            index_id, rule_id, language, defect_class,
            ast_root_node_kind, marker_token, signature_hash, priority_weight
        FROM inverted_index
        WHERE {' AND '.join(where_clauses)}
        ORDER BY priority_weight DESC, index_id ASC;
        """
        rows = self.connection.execute(sql, params).fetchall()
        return [dict(r) for r in rows]

    def search_fts(self, query_text: str, limit: int = 20) -> list[dict[str, Any]]:
        """Execute full-text search against fts_defect_rules virtual table."""
        sql = """
        SELECT 
            f.rule_id, f.title, f.founder_impact, f.causal_why, f.marker_token,
            bm25(fts_defect_rules) AS rank
        FROM fts_defect_rules f
        WHERE fts_defect_rules MATCH ?
        ORDER BY rank
        LIMIT ?;
        """
        rows = self.connection.execute(sql, (query_text, limit)).fetchall()
        return [dict(r) for r in rows]

    def list_rules(
        self,
        language: str | None = None,
        defect_class: str | None = None,
        category: str | None = None,
        severity: str | None = None,
        enabled_only: bool = True,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """List rules with optional filtering and pagination."""
        clauses: list[str] = []
        params: list[Any] = []

        if language:
            clauses.append("language = ?")
            params.append(language)
        if defect_class:
            clauses.append("defect_class = ?")
            params.append(defect_class)
        if category:
            clauses.append("category = ?")
            params.append(category)
        if severity:
            clauses.append("severity = ?")
            params.append(severity)
        if enabled_only:
            clauses.append("enabled = 1")

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
        SELECT rule_id, language, defect_class, category, severity, title, author, enabled, version, updated_at
        FROM defect_rules
        {where_sql}
        ORDER BY rule_id ASC
        LIMIT ? OFFSET ?;
        """
        params.extend([limit, offset])
        rows = self.connection.execute(sql, params).fetchall()
        return [dict(r) for r in rows]

    def count_rules(self, language: str | None = None) -> int:
        """Count total registered defect rules."""
        if language:
            row = self.connection.execute(
                "SELECT COUNT(*) AS cnt FROM defect_rules WHERE language = ?;", (language,)
            ).fetchone()
        else:
            row = self.connection.execute(
                "SELECT COUNT(*) AS cnt FROM defect_rules;"
            ).fetchone()
        return int(row["cnt"]) if row else 0

    def delete_rule(self, rule_id: str) -> bool:
        """Delete rule by ID. Cascade constraints remove relations and trigger removes FTS."""
        with self.transaction() as cur:
            cur.execute("DELETE FROM defect_rules WHERE rule_id = ?;", (rule_id,))
            return cur.rowcount > 0

    def get_schema_version(self) -> int:
        """Fetch latest applied schema migration version."""
        row = self.connection.execute(
            "SELECT MAX(version) AS max_v FROM schema_migrations;"
        ).fetchone()
        return int(row["max_v"]) if row and row["max_v"] is not None else 0

    def record_migration(self, version: int, description: str, checksum_sha256: str) -> None:
        """Record an applied schema migration."""
        sql = """
        INSERT OR REPLACE INTO schema_migrations (version, description, checksum_sha256)
        VALUES (?, ?, ?);
        """
        with self.transaction() as cur:
            cur.execute(sql, (version, description, checksum_sha256))


# Convenience alias
DatabaseManager = ZeroNitDatabaseManager
