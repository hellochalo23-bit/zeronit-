"""Tests for deterministic semantic receiver, alias/type-binding & cross-file factory grounding."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import tempfile
import unittest

import codex_bridge as cb
from src.cli import semantic_grounding as sg_mod
from src.cli.pr_features import format_markdown_report, format_sarif_report
from src.cli.symbol_graph import DiskBackend, GitBackend
import zeronit as zn


def _init_git_repo(repo: Path) -> None:
    for args in (
        ['init', '-q'],
        ['config', 'user.name', 'Test'],
        ['config', 'user.email', 'test@example.invalid'],
    ):
        subprocess.run(['git', *args], cwd=repo, check=True, capture_output=True)


def _git_commit_all(repo: Path, msg: str) -> str:
    subprocess.run(['git', 'add', '.'], cwd=repo, check=True, capture_output=True)
    subprocess.run(['git', 'commit', '-qm', msg], cwd=repo, check=True, capture_output=True)
    return subprocess.run(
        ['git', 'rev-parse', 'HEAD'],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
        encoding='utf-8',
    ).stdout.strip()


def _make_git_backend(repo: Path, head_ref: str) -> GitBackend:
    def git_fn(*args: str) -> str:
        res = subprocess.run(['git', *args], cwd=repo, capture_output=True, text=True, encoding='utf-8')
        if res.returncode:
            raise RuntimeError(res.stderr)
        return res.stdout

    return GitBackend(git_fn, head_ref)


class TestSemanticGrounding(unittest.TestCase):
    def test_false_positive_elimination_non_sink_receivers_ts_and_python(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / 'lib').mkdir()
            # 1. TS local InMemoryCache (zero DB driver imports)
            (root / 'lib' / 'cache.ts').write_text(
                'export class InMemoryCache {\n'
                '  private store = new Map<string, string>();\n'
                '  query(key: string) { return this.store.get(key); }\n'
                '}\n',
                encoding='utf-8',
            )
            (root / 'app.ts').write_text(
                'import { InMemoryCache } from "./lib/cache";\n'
                'export function lookup(id: string) {\n'
                '  const cache = new InMemoryCache();\n'
                '  return cache.query(`SELECT ${id}`);\n'
                '}\n',
                encoding='utf-8',
            )
            # 2. TS local LocalBus.connect() (zero pool driver imports)
            (root / 'lib' / 'bus.ts').write_text(
                'export class LocalBus {\n'
                '  async connect() { return { send: () => {} }; }\n'
                '}\n',
                encoding='utf-8',
            )
            (root / 'worker.ts').write_text(
                'import { LocalBus } from "./lib/bus";\n'
                'export async function start() {\n'
                '  const bus = new LocalBus();\n'
                '  const client = await bus.connect();\n'
                '  return client;\n'
                '}\n',
                encoding='utf-8',
            )
            # 3. TS local wrapper that DOES import pg -> must stay UNRESOLVED (conservative)
            (root / 'lib' / 'pg_wrapper.ts').write_text(
                'import { Pool } from "pg";\n'
                'export class DbWrapper {\n'
                '  private p = new Pool();\n'
                '  query(s: string) { return this.p.query(s); }\n'
                '}\n',
                encoding='utf-8',
            )
            (root / 'wrapped.ts').write_text(
                'import { DbWrapper } from "./lib/pg_wrapper";\n'
                'export function run(id: string) {\n'
                '  const w = new DbWrapper();\n'
                '  return w.query(`SELECT ${id}`);\n'
                '}\n',
                encoding='utf-8',
            )
            # 4. Python local GraphQueryRunner + unrelated external graphql/re module
            (root / 'runner.py').write_text(
                'import graphql\n'
                'class GraphQueryRunner:\n'
                '    def execute(self, q: str):\n'
                '        return q\n\n'
                'def run_local(u: str):\n'
                '    g = GraphQueryRunner()\n'
                '    return g.execute(f"SELECT {u}")\n\n'
                'def run_gql(u: str):\n'
                '    return graphql.execute(f"query {u}")\n',
                encoding='utf-8',
            )

            backend = DiskBackend(root)
            gr_cache = sg_mod.resolve_match_grounding(
                'app.ts', 4, 'sec-1-sql-injection-typescript', 'cache.query(`SELECT ${id}`)', backend,
            )
            self.assertEqual(gr_cache.grounding_status, sg_mod.STATUS_NON_SINK)
            self.assertEqual(gr_cache.receiver_origin, 'local:lib/cache.ts#InMemoryCache')

            gr_bus = sg_mod.resolve_match_grounding(
                'worker.ts', 4, 'leak-1-connection-pool-typescript', 'const client = await bus.connect();', backend,
            )
            self.assertEqual(gr_bus.grounding_status, sg_mod.STATUS_NON_SINK)
            self.assertEqual(gr_bus.receiver_origin, 'local:lib/bus.ts#LocalBus')

            gr_wrap = sg_mod.resolve_match_grounding(
                'wrapped.ts', 4, 'sec-1-sql-injection-typescript', 'w.query(`SELECT ${id}`)', backend,
            )
            self.assertEqual(gr_wrap.grounding_status, sg_mod.STATUS_UNRESOLVED)

            gr_py_local = sg_mod.resolve_match_grounding(
                'runner.py', 8, 'sec-1-sql-injection-python', 'g.execute(f"SELECT {u}")', backend,
            )
            self.assertEqual(gr_py_local.grounding_status, sg_mod.STATUS_NON_SINK)
            self.assertEqual(gr_py_local.receiver_origin, 'local:runner.py#GraphQueryRunner')

            gr_py_gql = sg_mod.resolve_match_grounding(
                'runner.py', 11, 'sec-1-sql-injection-python', 'graphql.execute(f"query {u}")', backend,
            )
            self.assertEqual(gr_py_gql.grounding_status, sg_mod.STATUS_NON_SINK)
            self.assertIn('graphql', gr_py_gql.receiver_origin)

    def test_true_positive_aliases_typed_params_and_2hop_cross_file_factory_disk_and_git(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _init_git_repo(repo)
            (repo / 'db').mkdir()
            (repo / 'db' / 'pool.ts').write_text(
                'import { Pool } from "pg";\n'
                'export function getPool() {\n'
                '  return new Pool();\n'
                '}\n',
                encoding='utf-8',
            )
            (repo / 'db' / 'index.ts').write_text(
                'export { getPool } from "./pool";\n',
                encoding='utf-8',
            )
            (repo / 'routes.ts').write_text(
                'import { getPool } from "./db";\n'
                'export async function handle() {\n'
                '  const pool = getPool();\n'
                '  const client = await pool.connect();\n'
                '  return client;\n'
                '}\n',
                encoding='utf-8',
            )
            (repo / 'aliased.ts').write_text(
                'import { Pool as PgPool } from "pg";\n'
                'import type { Pool } from "pg";\n'
                'export async function a() {\n'
                '  const p = new PgPool();\n'
                '  const c = await p.connect();\n'
                '  return c;\n'
                '}\n'
                'export async function b(pool: Pool) {\n'
                '  const c = await pool.connect();\n'
                '  return c;\n'
                '}\n',
                encoding='utf-8',
            )
            (repo / 'auth.ts').write_text(
                'export default function requireAuth(req: any) { return Boolean(req.user); }\n',
                encoding='utf-8',
            )
            (repo / 'consumer.ts').write_text(
                'import authMw from "./auth";\n'
                'export const check = authMw;\n',
                encoding='utf-8',
            )
            (repo / 'py_sql.py').write_text(
                'import sqlite3 as drv\n\n'
                'def run_alias(u: str):\n'
                '    conn = drv.connect(":memory:")\n'
                '    return conn.execute(f"SELECT {u}")\n\n'
                'def run_typed(conn: drv.Connection, u: str):\n'
                '    return conn.execute(f"SELECT {u}")\n',
                encoding='utf-8',
            )
            head = _git_commit_all(repo, 'init')

            for backend in (DiskBackend(repo), _make_git_backend(repo, head)):
                gr_factory = sg_mod.resolve_match_grounding(
                    'routes.ts', 4, 'leak-1-connection-pool-typescript', 'const client = await pool.connect();', backend,
                )
                self.assertEqual(gr_factory.grounding_status, sg_mod.STATUS_VERIFIED_SINK)
                self.assertEqual(gr_factory.receiver_origin, 'pkg:pg#Pool')

                gr_alias = sg_mod.resolve_match_grounding(
                    'aliased.ts', 5, 'leak-1-connection-pool-typescript', 'const c = await p.connect();', backend,
                )
                self.assertEqual(gr_alias.grounding_status, sg_mod.STATUS_VERIFIED_SINK)
                self.assertEqual(gr_alias.receiver_origin, 'pkg:pg#Pool')

                gr_typed_ts = sg_mod.resolve_match_grounding(
                    'aliased.ts', 9, 'leak-1-connection-pool-typescript', 'const c = await pool.connect();', backend,
                )
                self.assertEqual(gr_typed_ts.grounding_status, sg_mod.STATUS_VERIFIED_SINK)
                self.assertEqual(gr_typed_ts.receiver_origin, 'pkg:pg#Pool')

                gr_py_alias = sg_mod.resolve_match_grounding(
                    'py_sql.py', 5, 'sec-1-sql-injection-python', 'conn.execute(f"SELECT {u}")', backend,
                )
                self.assertEqual(gr_py_alias.grounding_status, sg_mod.STATUS_VERIFIED_SINK)
                self.assertIn('stdlib:sqlite3', gr_py_alias.receiver_origin)

                gr_py_typed = sg_mod.resolve_match_grounding(
                    'py_sql.py', 8, 'sec-1-sql-injection-python', 'conn.execute(f"SELECT {u}")', backend,
                )
                self.assertEqual(gr_py_typed.grounding_status, sg_mod.STATUS_VERIFIED_SINK)
                self.assertEqual(gr_py_typed.receiver_origin, 'stdlib:sqlite3#Connection')

                # Renamed default export binding
                auth_origin = sg_mod.resolve_binding_in_file('consumer.ts', 'authMw', backend)
                self.assertIsNotNone(auth_origin)
                self.assertEqual(auth_origin.format_origin(), 'local:auth.ts#requireAuth')

    def test_conservative_safety_untyped_param_stays_unresolved(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / 'untyped.ts').write_text(
                'export async function f(p: any) {\n'
                '  const c = await p.connect();\n'
                '  return c.query("SELECT 1");\n'
                '}\n',
                encoding='utf-8',
            )
            backend = DiskBackend(root)
            gr = sg_mod.resolve_match_grounding(
                'untyped.ts', 2, 'leak-1-connection-pool-typescript', 'const c = await p.connect();', backend,
            )
            self.assertEqual(gr.grounding_status, sg_mod.STATUS_UNRESOLVED)
            kept = sg_mod.ground_report_matches(
                [{'ruleId': 'leak-1-connection-pool-typescript', 'file': 'untyped.ts',
                  'match': {'range': {'start': {'line': 1}}, 'text': 'const c = await p.connect();'}}],
                backend,
                drop_non_sinks=True,
            )
            self.assertEqual(len(kept), 1)
            self.assertEqual(kept[0]['semantic_grounding']['grounding_status'], sg_mod.STATUS_UNRESOLVED)

    def test_bridge_ordering_budget_and_report_integration(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / 'cache.ts').write_text(
                'export class InMemoryCache { query(s: string) { return s; } }\n'
                'export function badCache(id: string) {\n'
                '  const cache = new InMemoryCache();\n'
                '  return cache.query(`SELECT ${id}`);\n'
                '}\n',
                encoding='utf-8',
            )
            (root / 'real.ts').write_text(
                'import { Pool } from "pg";\n'
                'export function badPg(id: string) {\n'
                '  const db = new Pool();\n'
                '  return db.query(`SELECT ${id}`);\n'
                '}\n',
                encoding='utf-8',
            )
            matches = [
                {
                    'ruleId': 'sec-1-sql-injection-typescript',
                    'severity': 'CRITICAL',
                    'file': str(root / 'cache.ts'),
                    'match': {'range': {'start': {'line': 3}}, 'text': 'cache.query(`SELECT ${id}`)'},
                },
                {
                    'ruleId': 'sec-1-sql-injection-typescript',
                    'severity': 'CRITICAL',
                    'file': str(root / 'real.ts'),
                    'match': {'range': {'start': {'line': 3}}, 'text': 'db.query(`SELECT ${id}`)'},
                },
            ]
            leads = cb._extract_ast_findings(matches, repo_root=root)
            self.assertEqual(len(leads), 2)
            # VERIFIED_SINK must be ordered ahead of NON_SINK_RECEIVER
            self.assertEqual(leads[0]['file'], 'real.ts')
            self.assertEqual(leads[0]['grounding_status'], sg_mod.STATUS_VERIFIED_SINK)
            self.assertEqual(leads[0]['receiver_origin'], 'pkg:pg#Pool')
            self.assertEqual(leads[1]['file'], 'cache.ts')
            self.assertEqual(leads[1]['grounding_status'], sg_mod.STATUS_NON_SINK)
            self.assertLessEqual(len(json.dumps(leads).encode('utf-8')), cb.AST_FINDINGS_MAX_BYTES)

            # generate_report with drop_non_sinks=True keeps real.ts and drops cache.ts
            rep_json = json.loads(zn.generate_report(str(root), scope='all', out_format='json', drop_non_sinks=True))
            rep_files = [m['file'] for m in rep_json['scan']['matches']]
            self.assertIn('real.ts', rep_files)
            self.assertNotIn('cache.ts', rep_files)

            # Markdown and SARIF formatters consume grounded report cleanly
            md = format_markdown_report(rep_json)
            self.assertIn('real.ts', md)
            sarif = format_sarif_report(rep_json)
            self.assertEqual(sarif['version'], '2.1.0')
            self.assertTrue(any(
                r['locations'][0]['physicalLocation']['artifactLocation']['uri'] == 'real.ts'
                for r in sarif['runs'][0]['results']
            ))

    def test_jsts_sibling_function_isolation_and_drop_non_sinks_safety(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _init_git_repo(repo)
            (repo / 'cache.ts').write_text(
                'export class InMemoryCache {\n'
                '  query(s: string) { return s; }\n'
                '}\n',
                encoding='utf-8',
            )
            (repo / 'service.ts').write_text(
                'import { InMemoryCache } from "./cache";\n'
                'function helperA(k: string) {\n'
                '  const db = new InMemoryCache();\n'
                '  return db.query(`KEY_${k}`);\n'
                '}\n'
                'export function realHandler(db: any, id: string) {\n'
                '  return db.query(`SELECT * FROM users WHERE id = ${id}`);\n'
                '}\n',
                encoding='utf-8',
            )
            head = _git_commit_all(repo, 'init')

            for backend in (DiskBackend(repo), _make_git_backend(repo, head)):
                gr_helper = sg_mod.resolve_match_grounding(
                    'service.ts', 4, 'sec-1-sql-injection-typescript', 'db.query(`KEY_${k}`)', backend,
                )
                self.assertEqual(gr_helper.grounding_status, sg_mod.STATUS_NON_SINK)

                gr_real = sg_mod.resolve_match_grounding(
                    'service.ts', 7, 'sec-1-sql-injection-typescript',
                    'db.query(`SELECT * FROM users WHERE id = ${id}`)', backend,
                )
                self.assertEqual(gr_real.grounding_status, sg_mod.STATUS_UNRESOLVED)

            # generate_report(..., drop_non_sinks=True) drops helperA (line 4) but MUST keep realHandler (line 7)
            rep_json = json.loads(zn.generate_report(str(repo), scope='all', out_format='json', drop_non_sinks=True))
            kept_lines = [
                (m['match']['range']['start']['line'] + 1, m['semantic_grounding']['grounding_status'])
                for m in rep_json['scan']['matches']
                if m['file'] == 'service.ts'
            ]
            self.assertEqual(kept_lines, [(7, sg_mod.STATUS_UNRESOLVED)])

    def test_jsts_unannotated_param_shadows_module_global_and_preserves_outer_closure(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _init_git_repo(repo)
            (repo / 'cache.ts').write_text(
                'export class InMemoryCache { query(s: string) { return s; } }\n',
                encoding='utf-8',
            )
            (repo / 'closure.ts').write_text(
                'import { Pool } from "pg";\n'
                'import { InMemoryCache } from "./cache";\n'
                'const db = new InMemoryCache();\n'
                'const pool = new Pool();\n'
                'export function shadowed(db, id: string) {\n'
                '  return db.query(`SELECT ${id}`);\n'
                '}\n'
                'export async function outer() {\n'
                '  const g = async () => {\n'
                '    const client = await pool.connect();\n'
                '    return client;\n'
                '  };\n'
                '  return g();\n'
                '}\n',
                encoding='utf-8',
            )
            head = _git_commit_all(repo, 'init')

            for backend in (DiskBackend(repo), _make_git_backend(repo, head)):
                gr_shadow = sg_mod.resolve_match_grounding(
                    'closure.ts', 6, 'sec-1-sql-injection-typescript', 'db.query(`SELECT ${id}`)', backend,
                )
                self.assertEqual(gr_shadow.grounding_status, sg_mod.STATUS_UNRESOLVED)

                gr_closure = sg_mod.resolve_match_grounding(
                    'closure.ts', 10, 'leak-1-connection-pool-typescript',
                    'const client = await pool.connect();', backend,
                )
                self.assertEqual(gr_closure.grounding_status, sg_mod.STATUS_VERIFIED_SINK)
                self.assertEqual(gr_closure.receiver_origin, 'pkg:pg#Pool')

    def test_python_module_global_shadowing_and_nested_function_scoping(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _init_git_repo(repo)
            (repo / 'fake_mod.py').write_text(
                'class FakeCache:\n'
                '    def execute(self, q: str):\n'
                '        return q\n',
                encoding='utf-8',
            )
            (repo / 'app.py').write_text(
                'import sqlite3\n'
                'from fake_mod import FakeCache\n\n'
                'conn = FakeCache()\n\n'
                'def run_real(conn: sqlite3.Connection, u: str):\n'
                '    return conn.execute(f"SELECT {u}")\n\n'
                'def run_untyped(conn, u: str):\n'
                '    return conn.execute(f"SELECT {u}")\n\n'
                'def outer():\n'
                '    conn = FakeCache()\n'
                '    def inner(conn: sqlite3.Connection, u: str):\n'
                '        return conn.execute(f"SELECT {u}")\n'
                '    return inner\n',
                encoding='utf-8',
            )
            head = _git_commit_all(repo, 'init')

            for backend in (DiskBackend(repo), _make_git_backend(repo, head)):
                gr_real = sg_mod.resolve_match_grounding(
                    'app.py', 7, 'sec-1-sql-injection-python', 'conn.execute(f"SELECT {u}")', backend,
                )
                self.assertEqual(gr_real.grounding_status, sg_mod.STATUS_VERIFIED_SINK)
                self.assertEqual(gr_real.receiver_origin, 'stdlib:sqlite3#Connection')

                gr_untyped = sg_mod.resolve_match_grounding(
                    'app.py', 10, 'sec-1-sql-injection-python', 'conn.execute(f"SELECT {u}")', backend,
                )
                self.assertEqual(gr_untyped.grounding_status, sg_mod.STATUS_UNRESOLVED)

                gr_nested = sg_mod.resolve_match_grounding(
                    'app.py', 15, 'sec-1-sql-injection-python', 'conn.execute(f"SELECT {u}")', backend,
                )
                self.assertEqual(gr_nested.grounding_status, sg_mod.STATUS_VERIFIED_SINK)
                self.assertEqual(gr_nested.receiver_origin, 'stdlib:sqlite3#Connection')


if __name__ == '__main__':
    unittest.main()
