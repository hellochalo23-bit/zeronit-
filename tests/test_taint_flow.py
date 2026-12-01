"""Regression tests for deterministic cross-function taint & guard flow analysis."""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

import codex_bridge
import zeronit
from src.cli.symbol_graph import DiskBackend, GitBackend
from src.cli.taint_flow import (
    FLOW_GUARDED_SAFE,
    FLOW_TAINTED_UNGUARDED,
    FLOW_UNRESOLVED,
    analyze_match_flow,
    scan_multi_hop_taint,
)


def _git_init_commit(root: Path) -> tuple[GitBackend, str]:
    subprocess.run(["git", "init", "-q"], cwd=root, check=True)
    subprocess.run(["git", "config", "user.email", "test@zeronit.local"], cwd=root, check=True)
    subprocess.run(["git", "config", "user.name", "ZeroNit Test"], cwd=root, check=True)
    subprocess.run(["git", "add", "."], cwd=root, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=root, check=True)
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()

    def _runner(*args: str) -> str:
        return subprocess.check_output(["git", *args], cwd=root, text=True)

    return GitBackend(_runner, sha), sha


class TestTaintFlowGuards(unittest.TestCase):
    """Verify execution-ordered pre-sink guards and broken-guard rejection."""

    def test_js_pre_sink_allowlist_helper_guarded_safe_disk_and_git(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "guards.ts").write_text(
                "const ALLOWED_COLS = new Set(['name', 'created_at']);\n"
                "export function assertAllowedCol(col: string): string {\n"
                "  if (!ALLOWED_COLS.has(col)) {\n"
                "    throw new Error('Invalid sort column');\n"
                "  }\n"
                "  return col;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "route.ts").write_text(
                "import { Pool } from 'pg';\n"
                "import { assertAllowedCol } from './guards';\n"
                "const db = new Pool();\n"
                "export async function listUsers(req: any) {\n"
                "  const safeCol = assertAllowedCol(req.query.sort);\n"
                "  return db.query(`SELECT * FROM users ORDER BY ${safeCol}`);\n"
                "}\n",
                encoding="utf-8",
            )
            git_backend, _ = _git_init_commit(root)
            for label, backend in (("disk", DiskBackend(root)), ("git", git_backend)):
                with self.subTest(backend=label):
                    res = analyze_match_flow(
                        "route.ts",
                        6,
                        "sec-1-sql-injection",
                        "db.query(`SELECT * FROM users ORDER BY ${safeCol}`)",
                        backend,
                    )
                    self.assertEqual(res.flow_status, FLOW_GUARDED_SAFE, res)
                    self.assertTrue(res.flow_trace)

    def test_numeric_coercion_before_sql_python_and_js(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "handler.py").write_text(
                "import psycopg2\n"
                "def get_user(conn, user_id):\n"
                "    safe_id = int(user_id)\n"
                "    cur = conn.cursor()\n"
                "    cur.execute(f'SELECT * FROM users WHERE id = {safe_id}')\n",
                encoding="utf-8",
            )
            (root / "handler.ts").write_text(
                "import { Pool } from 'pg';\n"
                "const db = new Pool();\n"
                "export async function getUser(id: string) {\n"
                "  const safeId = Number(id);\n"
                "  return db.query(`SELECT * FROM users WHERE id = ${safeId}`);\n"
                "}\n",
                encoding="utf-8",
            )
            backend = DiskBackend(root)
            py_res = analyze_match_flow(
                "handler.py",
                5,
                "sec-1-sql-injection",
                "cur.execute(f'SELECT * FROM users WHERE id = {safe_id}')",
                backend,
            )
            js_res = analyze_match_flow(
                "handler.ts",
                5,
                "sec-1-sql-injection",
                "db.query(`SELECT * FROM users WHERE id = ${safeId}`)",
                backend,
            )
            self.assertEqual(py_res.flow_status, FLOW_GUARDED_SAFE, py_res)
            self.assertEqual(js_res.flow_status, FLOW_GUARDED_SAFE, js_res)

    def test_server_action_two_hop_tsconfig_barrel_auth_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tsconfig.json").write_text(
                json.dumps({"compilerOptions": {"baseUrl": ".", "paths": {"@/*": ["src/*"]}}}),
                encoding="utf-8",
            )
            (root / "src/lib/auth").mkdir(parents=True)
            (root / "src/lib/auth/requireAdmin.ts").write_text(
                "export async function requireAdmin() {\n"
                "  const session = await getSession();\n"
                "  if (!session?.isAdmin) {\n"
                "    throw new Error('Unauthorized');\n"
                "  }\n"
                "  return session;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "src/lib/auth/index.ts").write_text(
                "export { requireAdmin } from './requireAdmin';\n",
                encoding="utf-8",
            )
            (root / "src/actions").mkdir(parents=True)
            (root / "src/actions/users.ts").write_text(
                "'use server';\n"
                "import { requireAdmin } from '@/lib/auth';\n"
                "export async function deleteUser(id: string) {\n"
                "  await requireAdmin();\n"
                "  return prisma.user.delete({ where: { id } });\n"
                "}\n",
                encoding="utf-8",
            )
            git_backend, _ = _git_init_commit(root)
            for label, backend in (("disk", DiskBackend(root)), ("git", git_backend)):
                with self.subTest(backend=label):
                    res = analyze_match_flow(
                        "src/actions/users.ts",
                        5,
                        "frame-1-server-action-auth",
                        "prisma.user.delete({ where: { id } })",
                        backend,
                    )
                    self.assertEqual(res.flow_status, FLOW_GUARDED_SAFE, res)

    def test_python_ssrf_pre_sink_ipaddress_validator_guarded_safe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "net_guard.py").write_text(
                "import ipaddress\n"
                "from urllib.parse import urlparse\n"
                "def validate_public_url(url: str) -> str:\n"
                "    parsed = urlparse(url)\n"
                "    ip = ipaddress.ip_address(parsed.hostname)\n"
                "    if ip.is_loopback or ip.is_private:\n"
                "        raise ValueError('Blocked private IP')\n"
                "    return url\n",
                encoding="utf-8",
            )
            (root / "fetcher.py").write_text(
                "import requests\n"
                "from net_guard import validate_public_url\n"
                "def fetch_hook(url: str):\n"
                "    validate_public_url(url)\n"
                "    return requests.get(url)\n",
                encoding="utf-8",
            )
            git_backend, _ = _git_init_commit(root)
            for label, backend in (("disk", DiskBackend(root)), ("git", git_backend)):
                with self.subTest(backend=label):
                    res = analyze_match_flow(
                        "fetcher.py",
                        5,
                        "sec-2-ssrf-dynamic-url",
                        "requests.get(url)",
                        backend,
                    )
                    self.assertEqual(res.flow_status, FLOW_GUARDED_SAFE, res)

    def test_broken_guard_traps_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "auth.ts").write_text(
                "export async function requireAdmin() {\n"
                "  const s = await getSession();\n"
                "  if (!s?.isAdmin) throw new Error('Forbidden');\n"
                "}\n"
                "export function isAllowedUrl(url: string): boolean {\n"
                "  return url.startsWith('https://api.example.com/');\n"
                "}\n",
                encoding="utf-8",
            )
            # Trap 1: Post-sink auth check
            (root / "post_sink.ts").write_text(
                "'use server';\n"
                "import { requireAdmin } from './auth';\n"
                "export async function deleteUser(id: string) {\n"
                "  const res = await prisma.user.delete({ where: { id } });\n"
                "  await requireAdmin();\n"
                "  return res;\n"
                "}\n",
                encoding="utf-8",
            )
            # Trap 2: Unchecked boolean predicate return
            (root / "unchecked_pred.ts").write_text(
                "import { isAllowedUrl } from './auth';\n"
                "export async function proxyFetch(req: any) {\n"
                "  const target = req.query.url;\n"
                "  isAllowedUrl(target);\n"
                "  return fetch(target);\n"
                "}\n",
                encoding="utf-8",
            )
            # Trap 3: Swallowed guard in try/catch
            (root / "swallowed.ts").write_text(
                "'use server';\n"
                "import { requireAdmin } from './auth';\n"
                "export async function deleteUser(id: string) {\n"
                "  try {\n"
                "    await requireAdmin();\n"
                "  } catch (e) {}\n"
                "  return prisma.user.delete({ where: { id } });\n"
                "}\n",
                encoding="utf-8",
            )
            # Python Trap 4: Swallowed guard in try/except pass
            (root / "swallowed.py").write_text(
                "import requests\n"
                "import ipaddress\n"
                "def validate_public_url(u):\n"
                "    if ipaddress.ip_address(u).is_private:\n"
                "        raise ValueError('bad')\n"
                "def fetch_hook(url):\n"
                "    try:\n"
                "        validate_public_url(url)\n"
                "    except Exception:\n"
                "        pass\n"
                "    return requests.get(url)\n",
                encoding="utf-8",
            )
            backend = DiskBackend(root)

            post_res = analyze_match_flow(
                "post_sink.ts",
                4,
                "frame-1-server-action-auth",
                "prisma.user.delete({ where: { id } })",
                backend,
            )
            self.assertEqual(post_res.flow_status, FLOW_TAINTED_UNGUARDED, post_res)
            self.assertIn("POST_SINK_GUARD", post_res.flow_reason)

            pred_res = analyze_match_flow(
                "unchecked_pred.ts",
                5,
                "sec-2-ssrf-dynamic-url",
                "fetch(target)",
                backend,
            )
            self.assertEqual(pred_res.flow_status, FLOW_TAINTED_UNGUARDED, pred_res)
            self.assertIn("UNCHECKED_GUARD_RETURN", pred_res.flow_reason)

            swal_js = analyze_match_flow(
                "swallowed.ts",
                7,
                "frame-1-server-action-auth",
                "prisma.user.delete({ where: { id } })",
                backend,
            )
            self.assertEqual(swal_js.flow_status, FLOW_TAINTED_UNGUARDED, swal_js)
            self.assertIn("SWALLOWED_GUARD", swal_js.flow_reason)

            swal_py = analyze_match_flow(
                "swallowed.py",
                11,
                "sec-2-ssrf-dynamic-url",
                "requests.get(url)",
                backend,
            )
            self.assertEqual(swal_py.flow_status, FLOW_TAINTED_UNGUARDED, swal_py)
            self.assertIn("SWALLOWED_GUARD", swal_py.flow_reason)


class TestMultiHopTaintAndIntegration(unittest.TestCase):
    """Verify 1-2 hop Source -> Builder -> Verified Sink discovery & bridge/report wiring."""

    def test_js_multi_hop_sqli_and_negative_controls_disk_and_git(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "helpers").mkdir()
            (root / "routes").mkdir()
            (root / "helpers/sqlBuilder.ts").write_text(
                "export function buildUserQuery(name: string): string {\n"
                "  return `SELECT * FROM users WHERE name = '${name}'`;\n"
                "}\n"
                "export function buildCacheKey(id: string): string {\n"
                "  return `user:${id}`;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "helpers/cache.ts").write_text(
                "export class InMemoryCache {\n"
                "  query(k: string) { return k; }\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "routes/users.ts").write_text(
                "import { Pool } from 'pg';\n"
                "import { buildUserQuery, buildCacheKey } from '../helpers/sqlBuilder';\n"
                "import { InMemoryCache } from '../helpers/cache';\n"
                "const db = new Pool();\n"
                "const cache = new InMemoryCache();\n"
                "export async function findUsers(req: any) {\n"
                "  const q = buildUserQuery(req.query.name);\n"
                "  return db.query(q);\n"
                "}\n"
                "export async function findUsersSafeParam(req: any) {\n"
                "  const sql = 'SELECT * FROM users WHERE id = $1';\n"
                "  return db.query(sql, [req.query.id]);\n"
                "}\n"
                "export function getCached(req: any) {\n"
                "  const key = buildCacheKey(req.query.id);\n"
                "  return cache.query(key);\n"
                "}\n",
                encoding="utf-8",
            )
            git_backend, _ = _git_init_commit(root)
            for label, backend in (("disk", DiskBackend(root)), ("git", git_backend)):
                with self.subTest(backend=label):
                    leads = scan_multi_hop_taint(["routes/users.ts"], backend)
                    self.assertEqual(len(leads), 1, leads)
                    lead = leads[0]
                    self.assertEqual(lead["ruleId"], "flow-sqli-multi-hop")
                    self.assertEqual(lead["file"], "routes/users.ts")
                    self.assertEqual(lead["line"], 8)
                    self.assertEqual(lead["grounding_status"], "VERIFIED_SINK")
                    self.assertEqual(lead["flow_status"], FLOW_TAINTED_UNGUARDED)
                    self.assertTrue(any("buildUserQuery" in step for step in lead["flow_trace"]))

    def test_python_multi_hop_ssrf_disk_and_git(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "net_utils.py").write_text(
                "def build_hook_url(host: str) -> str:\n"
                "    return f'http://{host}/hook'\n",
                encoding="utf-8",
            )
            (root / "views.py").write_text(
                "import requests\n"
                "from net_utils import build_hook_url\n"
                "def trigger_hook(request):\n"
                "    host = request.args['host']\n"
                "    url = build_hook_url(host)\n"
                "    return requests.get(url)\n",
                encoding="utf-8",
            )
            git_backend, _ = _git_init_commit(root)
            for label, backend in (("disk", DiskBackend(root)), ("git", git_backend)):
                with self.subTest(backend=label):
                    leads = scan_multi_hop_taint(["views.py"], backend)
                    self.assertEqual(len(leads), 1, leads)
                    self.assertEqual(leads[0]["ruleId"], "flow-ssrf-multi-hop")
                    self.assertEqual(leads[0]["file"], "views.py")
                    self.assertEqual(leads[0]["line"], 6)
                    self.assertEqual(leads[0]["flow_status"], FLOW_TAINTED_UNGUARDED)

    def test_codex_bridge_priority_and_16kib_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "guards.ts").write_text(
                "const ALLOWED = new Set(['id']);\n"
                "export function assertAllowedCol(c: string) {\n"
                "  if (!ALLOWED.has(c)) throw new Error('no');\n"
                "  return c;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "sqlBuilder.ts").write_text(
                "export function buildQ(x: string) {\n"
                "  return `SELECT * FROM t WHERE a = '${x}'`;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "app.ts").write_text(
                "import { Pool } from 'pg';\n"
                "import { assertAllowedCol } from './guards';\n"
                "import { buildQ } from './sqlBuilder';\n"
                "const db = new Pool();\n"
                "export async function safeList(req: any) {\n"
                "  const col = assertAllowedCol(req.query.col);\n"
                "  return db.query(`SELECT * FROM t ORDER BY ${col}`);\n"
                "}\n"
                "export async function unsafeFind(req: any) {\n"
                "  const q = buildQ(req.query.x);\n"
                "  return db.query(q);\n"
                "}\n",
                encoding="utf-8",
            )
            fake_matches = [
                {
                    "ruleId": "sec-1-sql-injection",
                    "severity": "CRITICAL",
                    "file": str(root / "app.ts"),
                    "match": {
                        "file": str(root / "app.ts"),
                        "range": {"start": {"line": 6}},
                        "text": "db.query(`SELECT * FROM t ORDER BY ${col}`)",
                    },
                    "packet": "**2. Root Cause**: SQL injection",
                }
            ]
            leads = codex_bridge._extract_ast_findings(
                fake_matches,
                repo_root=root,
                changed_rel_files=["app.ts"],
            )
            self.assertEqual(len(leads), 2, leads)
            # TAINTED_UNGUARDED multi-hop lead must sort ahead of GUARDED_SAFE match
            self.assertEqual(leads[0]["ruleId"], "flow-sqli-multi-hop")
            self.assertEqual(leads[0]["flow_status"], FLOW_TAINTED_UNGUARDED)
            self.assertEqual(leads[1]["ruleId"], "sec-1-sql-injection")
            self.assertEqual(leads[1]["flow_status"], FLOW_GUARDED_SAFE)
            payload_bytes = len(json.dumps(leads, ensure_ascii=False).encode("utf-8"))
            self.assertLessEqual(payload_bytes, codex_bridge.AST_FINDINGS_MAX_BYTES)

    def test_generate_report_drop_guarded_and_include_flow_leads_sarif_and_markdown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "net_utils.py").write_text(
                "def build_hook_url(host: str) -> str:\n"
                "    return f'http://{host}/hook'\n",
                encoding="utf-8",
            )
            (root / "views.py").write_text(
                "import requests\n"
                "from net_utils import build_hook_url\n"
                "def trigger_hook(request):\n"
                "    host = request.args['host']\n"
                "    url = build_hook_url(host)\n"
                "    return requests.get(url)\n",
                encoding="utf-8",
            )
            sarif_raw = zeronit.generate_report(
                str(root),
                out_format="sarif",
                drop_non_sinks=True,
                include_flow_leads=True,
            )
            sarif = json.loads(sarif_raw)
            results = sarif["runs"][0]["results"]
            self.assertTrue(any(r["ruleId"] == "flow-ssrf-multi-hop" for r in results), results)

            md = zeronit.generate_report(
                str(root),
                out_format="markdown",
                drop_non_sinks=True,
                include_flow_leads=True,
            )
            self.assertIn("flow-ssrf-multi-hop", md)


class TestTaintFlowSoundnessAndPureAstCli(unittest.TestCase):
    """Adversarial regression tests for Bugs 1-5 (soundness + --pure-ast CLI)."""

    def test_bug1_conditional_guards_never_guarded_safe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "net_guard.py").write_text(
                "import ipaddress\n"
                "from urllib.parse import urlparse\n"
                "def validate_public_url(url: str) -> str:\n"
                "    ip = ipaddress.ip_address(urlparse(url).hostname)\n"
                "    if ip.is_private or ip.is_loopback:\n"
                "        raise ValueError('blocked')\n"
                "    return url\n",
                encoding="utf-8",
            )
            (root / "cond_fetch.py").write_text(
                "import requests\n"
                "from net_guard import validate_public_url\n"
                "def fetch_hook(url: str, skip: bool = False):\n"
                "    if not skip:\n"
                "        validate_public_url(url)\n"
                "    return requests.get(url)\n",
                encoding="utf-8",
            )
            (root / "auth.ts").write_text(
                "export async function requireAdmin() {\n"
                "  const s = await getSession();\n"
                "  if (!s?.isAdmin) throw new Error('Forbidden');\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "cond_action.ts").write_text(
                "'use server';\n"
                "import { requireAdmin } from './auth';\n"
                "export async function deleteUser(id: string, skip: boolean) {\n"
                "  if (!skip) {\n"
                "    await requireAdmin();\n"
                "  }\n"
                "  return prisma.user.delete({ where: { id } });\n"
                "}\n",
                encoding="utf-8",
            )
            git_backend, _ = _git_init_commit(root)
            for label, backend in (("disk", DiskBackend(root)), ("git", git_backend)):
                with self.subTest(backend=label):
                    py_res = analyze_match_flow(
                        "cond_fetch.py", 6, "sec-2-ssrf-dynamic-url", "requests.get(url)", backend,
                    )
                    self.assertEqual(py_res.flow_status, FLOW_UNRESOLVED, py_res)

                    js_res = analyze_match_flow(
                        "cond_action.ts", 7, "frame-1-server-action-auth", "prisma.user.delete({ where: { id } })", backend,
                    )
                    self.assertEqual(js_res.flow_status, FLOW_UNRESOLVED, js_res)

    def test_bug2_reassigned_post_guard_var_never_guarded_safe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "retaint.ts").write_text(
                "import { Pool } from 'pg';\n"
                "const db = new Pool();\n"
                "export async function getUser(req: any) {\n"
                "  let safe = Number(req.query.id);\n"
                "  safe = req.query.raw;\n"
                "  return db.query(`SELECT * FROM users WHERE id = ${safe}`);\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "retaint.py").write_text(
                "def get_user(cur, uid, raw):\n"
                "    safe_id = int(uid)\n"
                "    safe_id = raw\n"
                "    cur.execute(f'SELECT * FROM users WHERE id = {safe_id}')\n",
                encoding="utf-8",
            )
            backend = DiskBackend(root)
            js_res = analyze_match_flow(
                "retaint.ts", 6, "sec-1-sql-injection", "db.query(`SELECT * FROM users WHERE id = ${safe}`)", backend,
            )
            self.assertEqual(js_res.flow_status, FLOW_UNRESOLVED, js_res)

            py_res = analyze_match_flow(
                "retaint.py", 4, "sec-1-sql-injection", "cur.execute(f'SELECT * FROM users WHERE id = {safe_id}')", backend,
            )
            self.assertEqual(py_res.flow_status, FLOW_UNRESOLVED, py_res)

    def test_bug3_weak_ssrf_and_sql_blacklist_helpers_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "weak_guards.py").write_text(
                "from urllib.parse import urlparse\n"
                "def check_scheme_only(u: str) -> str:\n"
                "    if not urlparse(u).scheme:\n"
                "        raise ValueError('missing scheme')\n"
                "    return u\n"
                "def block_sql_dashes(s: str) -> str:\n"
                "    if '--' in s:\n"
                "        raise ValueError('bad')\n"
                "    return s\n",
                encoding="utf-8",
            )
            (root / "py_callers.py").write_text(
                "import requests\n"
                "from weak_guards import check_scheme_only, block_sql_dashes\n"
                "def fetch_weak(url: str):\n"
                "    check_scheme_only(url)\n"
                "    return requests.get(url)\n"
                "def query_weak(cur, name: str):\n"
                "    safe = block_sql_dashes(name)\n"
                "    cur.execute(f'SELECT * FROM users WHERE name = {safe}')\n",
                encoding="utf-8",
            )
            (root / "weak_guards.ts").write_text(
                "export function checkUrlSyntax(u: string): string {\n"
                "  const parsed = new URL(u);\n"
                "  if (parsed.protocol !== 'https:') throw new Error('bad');\n"
                "  return u;\n"
                "}\n"
                "export function blockDashes(s: string): string {\n"
                "  if (s.includes('--')) throw new Error('bad');\n"
                "  return s;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "js_callers.ts").write_text(
                "import { Pool } from 'pg';\n"
                "import { checkUrlSyntax, blockDashes } from './weak_guards';\n"
                "const db = new Pool();\n"
                "export async function fetchWeak(u: string) {\n"
                "  checkUrlSyntax(u);\n"
                "  return fetch(u);\n"
                "}\n"
                "export async function queryWeak(name: string) {\n"
                "  const safe = blockDashes(name);\n"
                "  return db.query(`SELECT * FROM users WHERE name = '${safe}'`);\n"
                "}\n",
                encoding="utf-8",
            )
            backend = DiskBackend(root)
            for fname, line, rule, text in (
                ("py_callers.py", 5, "sec-2-ssrf-dynamic-url", "requests.get(url)"),
                ("py_callers.py", 8, "sec-1-sql-injection", "cur.execute(f'SELECT * FROM users WHERE name = {safe}')"),
                ("js_callers.ts", 6, "sec-2-ssrf-dynamic-url", "fetch(u)"),
                ("js_callers.ts", 10, "sec-1-sql-injection", "db.query(`SELECT * FROM users WHERE name = '${safe}'`)"),
            ):
                with self.subTest(file=fname, line=line):
                    res = analyze_match_flow(fname, line, rule, text, backend)
                    self.assertNotEqual(res.flow_status, FLOW_GUARDED_SAFE, res)

    def test_bug4_python_nested_inner_call_does_not_overwrite_sink_call(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "nested.py").write_text(
                "def find_rows(conn, u, lim):\n"
                "    return conn.execute(f'SELECT * FROM t WHERE name = {u}', (int(lim),))\n",
                encoding="utf-8",
            )
            backend = DiskBackend(root)
            res = analyze_match_flow(
                "nested.py",
                2,
                "sec-1-sql-injection",
                "conn.execute(f'SELECT * FROM t WHERE name = {u}', (int(lim),))",
                backend,
            )
            self.assertEqual(res.flow_status, FLOW_UNRESOLVED, res)
            self.assertIn("u", res.flow_reason)

    def test_bug5_pure_ast_cli_reports_multi_hop_leads_exits_1_and_scopes_diff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "helpers").mkdir()
            (root / "routes").mkdir()
            (root / "helpers/sqlBuilder.ts").write_text(
                "export function buildUserQuery(name: string): string {\n"
                "  return `SELECT * FROM users WHERE name = '${name}'`;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "routes/users.ts").write_text(
                "import { Pool } from 'pg';\n"
                "import { buildUserQuery } from '../helpers/sqlBuilder';\n"
                "const db = new Pool();\n"
                "export async function findUsers(req: any) {\n"
                "  const q = buildUserQuery(req.query.name);\n"
                "  return db.query(q);\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "routes/clean.ts").write_text(
                "export function ping(): string {\n"
                "  return 'pong';\n"
                "}\n",
                encoding="utf-8",
            )
            _git_init_commit(root)

            def _run_scan(*, is_json=False, is_promptbox=False, is_diff=False):
                args = argparse.Namespace(
                    path=str(root),
                    diff=is_diff,
                    json=is_json,
                    promptbox=is_promptbox,
                    quiet=True,
                    recompile=False,
                    timeout=60.0,
                    fix=False,
                    strict_defensive_policy=False,
                    include_prototypes=False,
                    scope="backend",
                    pure_ast=True,
                    episodic=False,
                    episodic_vault=None,
                )
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = zeronit.cmd_scan(args)
                return rc, buf.getvalue()

            # 1. --pure-ast --json
            rc_j, out_j = _run_scan(is_json=True)
            self.assertEqual(rc_j, 1, out_j)
            payload = json.loads(out_j)
            self.assertFalse(payload["clean"], payload)
            self.assertEqual(payload["defectCount"], 1, payload)
            self.assertEqual(len(payload.get("multiHopFlowLeads", [])), 1, payload)
            self.assertEqual(payload["multiHopFlowLeads"][0]["ruleId"], "flow-sqli-multi-hop")

            # 2. --pure-ast --promptbox
            rc_p, out_p = _run_scan(is_promptbox=True)
            self.assertEqual(rc_p, 1, out_p)
            self.assertIn("flow-sqli-multi-hop", out_p)
            self.assertIn("routes/users.ts:6", out_p)

            # 3. --pure-ast terminal
            rc_t, out_t = _run_scan()
            self.assertEqual(rc_t, 1, out_t)
            self.assertIn("flow-sqli-multi-hop", out_t)
            self.assertIn("1 Outage-Level Defect(s) Detected", out_t)

            # 4. --diff --pure-ast when only clean.ts is modified MUST NOT scan untouched users.ts
            (root / "routes/clean.ts").write_text(
                "export function ping(): string {\n"
                "  return 'pong-v2';\n"
                "}\n",
                encoding="utf-8",
            )
            rc_d, out_d = _run_scan(is_json=True, is_diff=True)
            self.assertEqual(rc_d, 0, out_d)
            diff_payload = json.loads(out_d)
            self.assertTrue(diff_payload["clean"], diff_payload)
            self.assertEqual(diff_payload["defectCount"], 0, diff_payload)
            self.assertNotIn("multiHopFlowLeads", diff_payload)


if __name__ == "__main__":
    unittest.main()
