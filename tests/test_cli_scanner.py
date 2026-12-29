"""
ZeroNit CLI Scanner Test Suite
==============================
Tests the local-first AST scanner engine, diagnostic packet formatter,
and catalog compiler across both TypeScript and Python defects.
Includes comprehensive regression tests for Hermes adversarial audit findings.
"""

import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.cli.compiler import _compute_state_hash, compile_rules, load_catalog
from src.cli.diagnostic_packet import format_diagnostic_packet
from src.cli.scanner import ScanResult, ZeroNitScanner
import zeronit


class TestZeroNitCLIScanner(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.scanner = ZeroNitScanner(force_compile=True)
        cls.catalog = cls.scanner.catalog

    def test_catalog_loaded_all_59_certified_rules(self):
        """All four language catalogs must be available without archived rules."""
        self.assertEqual(len(load_catalog(include_learned=False)), 59)
        self.assertTrue(load_catalog(include_learned=False).keys() <= self.catalog.keys())
        self.assertEqual(sum(r.startswith('frame-') for r in self.catalog), 14)
        self.assertTrue({'leak-2-unclosed-stream-descriptor-typescript', 'leak-2-unclosed-stream-descriptor-python', 'leak-3-event-listener-leak-typescript', 'leak-3-event-listener-leak-python', 'leak-4-stream-backpressure-typescript', 'leak-4-stream-backpressure-python', 'leak-5-unbounded-cache-typescript', 'leak-5-unbounded-cache-python'} <= self.catalog.keys())
        self.assertTrue({"sec-sqli-004", "sec-jwt-005", "ts-async-002", "sec-sqli-007", "sec-ssrf-010", "ts-db-005", "py-leak-003", "ts-leak-003"}.isdisjoint(self.catalog))
        prototypes = load_catalog(include_prototypes=True)
        self.assertEqual(len(prototypes), len(self.catalog) + 7)
        self.assertTrue({"ts-error-009", "ts-promise-006", "py-trap-002"} <= prototypes.keys() - self.catalog.keys())

    def test_scanner_deduplicates_overlapping_line_matches(self):
        """Collapse same-rule duplicates but retain distinct rules on the same line."""
        source = 'cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")\n'
        result = self.scanner.scan_snippet(source, language="python")
        self.assertFalse(result.has_error, result.error_message)
        self.assertEqual(len(result.matches), 1)

        source = 'cursor.execute(f"SELECT * FROM users WHERE id = {user_id}"); os.system(f"echo {user_id}")\n'
        result = self.scanner.scan_snippet(source, language="python")
        self.assertFalse(result.has_error, result.error_message)
        self.assertEqual({m.rule_id for m in result.matches},
                         {"sec-1-sql-injection-python", "sec-4-command-injection-python"})

        def match(file, start, end, rule):
            return {"file": file, "range": {"start": {"line": start}, "end": {"line": end}},
                    "ruleId": rule, "lines": "example()"}

        raw = [match("C:/Project/a.py", 1, 1, "first"),
               match("c:\\project\\a.py", 1, 1, "first"),
               match("C:/Project/a.py", 1, 1, "different-rule"),
               match("C:/Project/a.py", 2, 2, "other-line"),
               match("C:/Project/b.py", 1, 1, "other-file")]
        with tempfile.TemporaryDirectory() as td:
            # Discovery now supplies explicit files to language-specific batches.
            (Path(td) / 'fixture.ts').write_text('example();', encoding='utf-8')
            with patch.object(self.scanner, "_execute_ast_grep_chunk", return_value=(raw, None, [])):
                result = self.scanner.scan_paths([td])
        self.assertFalse(result.has_error, result.error_message)
        self.assertEqual([m.rule_id for m in result.matches], ["different-rule", "first", "other-line", "other-file"])
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / 'fixture.ts').write_text('example();', encoding='utf-8')
            with patch.object(self.scanner, "_execute_ast_grep_chunk", return_value=(list(reversed(raw)), None, [])):
                reordered = self.scanner.scan_paths([td])
        self.assertEqual([m.rule_id for m in reordered.matches], [m.rule_id for m in result.matches])
        self.assertIn("1/4", result.matches[0].terminal_alert)
        self.assertIn("4/4", result.matches[3].terminal_alert)

        inner=match('C:/Project/nested.ts',1,1,'pipe')
        outer=match('C:/Project/nested.ts',1,1,'pipe')
        inner['range']['end']['column']=10;inner['text']='a.pipe(b)'
        outer['range']['end']['column']=20;outer['text']='a.pipe(b).pipe(c)'
        with tempfile.TemporaryDirectory() as td:
            (Path(td)/'fixture.ts').write_text('example();',encoding='utf8')
            for arrival in ([inner,outer],[outer,inner]):
                with patch.object(self.scanner,'_execute_ast_grep_chunk',return_value=(arrival,None,[])):
                    nested=self.scanner.scan_paths([td])
                self.assertFalse(nested.has_error,nested.error_message)
                self.assertEqual(len(nested.matches),1)
                self.assertEqual(nested.matches[0].match_data['text'],outer['text'])

    def test_leak5_uses_imported_test_context_not_test_filenames(self):
        rule = 'leak-5-unbounded-cache-typescript'
        cases = [
            ("import { test } from 'vitest'; const cache = new Map(); "
             "test('fixture', () => cache.set(key, value));", False),
            ("import { vi } from 'vitest'; const cache = new Map(); "
             "vi.mock('./store.js', () => ({ set: () => cache.set(key, value) }));", False),
            ("const cache = new Map(); test('production helper', () => cache.set(key, value));", True),
            ("import { test } from './runner.js'; const cache = new Map(); "
             "test('production helper', () => cache.set(key, value));", True),
            ("import { test } from 'vitest'; const cache = new Map(); "
             "export function store(key, value) { cache.set(key, value); }", True),
        ]
        for source, expected in cases:
            with self.subTest(source=source):
                result = self.scanner.scan_snippet(source, language='typescript')
                self.assertFalse(result.has_error, result.error_message)
                self.assertEqual(any(m.rule_id == rule for m in result.matches), expected)

    def test_sql_bindings_do_not_sanitize_the_query_expression(self):
        rule = 'sec-1-sql-injection-typescript'
        cases = [
            ("knex.raw('SELECT ?? FROM ??', [field, table]);", False),
            ("knex.raw(`SELECT :value`, { value: input });", False),
            ("knex.raw(`CREATE ${unique ? 'UNIQUE ' : ''}INDEX ?? ON ?? (??)`, [name, table, field]);", False),
            ("knex.raw(`SELECT * FROM users WHERE name = '${input}' AND org = ?`, [org]);", True),
            ("knex.raw('SELECT ' + req.query.field + ' FROM ??', [table]);", True),
            ("knex.raw(`SELECT ${trusted ? '1' : input}, :value`, { value: input });", True),
            ("knex.raw(`SELECT ${flag ? '1' : '2'}, ${input} FROM ??`, [table]);", True),
            ("const p = unsafe.map(() => '??').join(', '); knex.raw(`SELECT ${p} FROM ??`, [table]);", True),
            ("const stamp = (value?: string) => { if (value === 'timestamp') { return ` AT TIME ZONE 'UTC'`; } return ''; }; "
             "class Schema { read(col) { return this.knex.raw(`SELECT ??${stamp(col)}`, [col]); } }", False),
            ("const stamp = (value?: string) => { if (value === 'timestamp') { return ` AT TIME ZONE 'UTC'`; } return ''; }; "
             "class Schema { read(stamp, col) { return this.knex.raw(`SELECT ??${stamp(col)}`, [col]); } }", True),
        ]
        for source, expected in cases:
            with self.subTest(source=source):
                result = self.scanner.scan_snippet(source, language='typescript')
                self.assertFalse(result.has_error, result.error_message)
                self.assertEqual(any(m.rule_id == rule for m in result.matches), expected)

    def test_typescript_sql_checks_the_query_argument_instead_of_route_callbacks(self):
        rule = "sec-1-sql-injection-typescript"
        cases = [
            ("procedure.input(schema).query(async () => log(`route ${id}`));", False),
            ("procedure.query(function route() { return `route ${id}`; });", False),
            ("db.query(`SELECT ${input}`, () => log(`done ${input}`));", True),
            ("return sql.raw(`->'${key}'`);", True),
        ]
        for source, expected in cases:
            with self.subTest(source=source):
                result = self.scanner.scan_snippet(source, language="typescript")
                self.assertFalse(result.has_error, result.error_message)
                self.assertEqual(any(m.rule_id == rule for m in result.matches), expected)

    def test_leak4_suppresses_framework_pipes_but_keeps_node_streams(self):
        rule = "leak-4-stream-backpressure-typescript"
        cases = [
            ("import { tap } from 'rxjs/operators'; next.handle().pipe(tap(log));", False),
            ("import { map } from 'rxjs'; observable.pipe(map(transform));", False),
            ("import z from 'zod'; z.string().pipe(z.coerce.number());", False),
            ("import { z } from 'zod'; z.string().pipe(z.number());", False),
            ("import * as z from 'zod'; schema.pipe(z.number());", False),
            ("import { tap } from 'rxjs'; "
             "createReadStream(input).pipe(map(createWriteStream(output)));", True),
            ("import { map as rxMap } from 'rxjs'; "
             "createReadStream(input).pipe(map(createWriteStream(output)));", True),
            ("import { map } from './streams'; createReadStream(input).pipe(map(output));", True),
            ("import { z } from './streams'; createReadStream(input).pipe(z.number(output));", True),
            ("createReadStream(input).pipe(createWriteStream(output));", True),
        ]
        for source, expected in cases:
            with self.subTest(source=source):
                result = self.scanner.scan_snippet(source, language="typescript")
                self.assertFalse(result.has_error, result.error_message)
                self.assertEqual(any(m.rule_id == rule for m in result.matches), expected)

    def test_leak3_destroy_must_own_the_error_emitter(self):
        rule = 'leak-3-event-listener-leak-typescript'
        cases = [
            ("const stream = createReadStream(path); stream.on('error', () => stream.destroy());", False),
            ('const stream = createReadStream(path); stream.on("error", (error) => { stream.destroy(); });', False),
            ("const stream = createReadStream(path); stream.on('error', () => other.destroy());", True),
            ("const stream = createReadStream(path); stream.on('error', () => { if (ok) stream.destroy(); });", True),
            ("const stream = createReadStream(path); stream.on('error', () => { return; stream.destroy(); });", True),
            ("const stream = createReadStream(path); stream.on('data', () => stream.destroy());", True),
            ("shared.on('error', () => shared.destroy());", True),
        ]
        for body, expected in cases:
            with self.subTest(body=body):
                source = f"app.get('/', (req, res) => {{ {body} }});"
                result = self.scanner.scan_snippet(source, language='typescript')
                self.assertFalse(result.has_error, result.error_message)
                self.assertEqual(any(m.rule_id == rule for m in result.matches), expected)

    def test_explicit_path_batching_preserves_paths_within_the_cap(self):
        scanner = copy.copy(self.scanner)
        scanner.ast_grep_cmd = ['ast-grep.exe']
        paths = [f'a{i}.ts' for i in range(501)]
        batches = list(scanner._path_batches(paths))
        self.assertGreater(len(batches), 1)
        self.assertTrue(all(0<len(batch)<=500 for batch in batches))
        self.assertEqual([p for batch in batches for p in batch], paths)

    @unittest.skipUnless(os.name == 'nt', 'Windows command-line limits')
    def test_windows_batches_fit_native_and_cmd_argument_budgets(self):
        scanner = copy.copy(self.scanner)
        paths = [f"C:/long folder/{chr(0x1f600) * 66}/file-{i}.ts" for i in range(501)]
        for executable, limit in (('ast-grep.exe', 32767), ('npx.cmd', 8000)):
            with self.subTest(executable=executable):
                scanner.ast_grep_cmd = [executable]
                batches = list(scanner._path_batches(paths))
                self.assertLess(len(batches[0]), 250)
                self.assertEqual([p for batch in batches for p in batch], paths)
                for batch in batches:
                    command = subprocess.list2cmdline(scanner._ast_grep_scan_command() + batch)
                    self.assertLessEqual(len(command.encode('utf-16-le')) // 2 + 1, limit)


    def test_ssrf_native_node_http_candidates(self):
        """Direct request-derived Node HTTP URLs are candidates; literal URLs stay clean."""
        cases = [
            ("http.get(req.query.url);", True),
            ("http.get(req.query.url, callback);", True),
            ("http.request(req.query.url);", True),
            ("http.request(req.body.url, callback);", True),
            ("https.get(req.params.url);", True),
            ("https.request(req.query.url);", True),
            ("https.request(req.query.url, callback);", True),
            ("cache.get(req.query.url);", False),
            ("store.get(req.query.url);", False),
            ("map.get(req.query.url);", False),
            ('http.get("https://example.com");', False),
        ]
        for source, expected in cases:
            with self.subTest(source=source):
                result = self.scanner.scan_snippet(source, language="typescript")
                self.assertFalse(result.has_error, result.error_message)
                self.assertEqual("sec-2-ssrf-dynamic-url-typescript" in [m.rule_id for m in result.matches], expected)

    def test_ssrf_typescript_variable_indirection(self):
        for sink in ("fetch", "axios.get", "axios.post", "http.get", "https.get", "http.request", "https.request"):
            with self.subTest(sink=sink):
                result = self.scanner.scan_snippet(f"const url = req.query.url; {sink}(url);", language="typescript")
                self.assertEqual(result.exit_code, 1, result.error_message)
                self.assertIn("sec-2-ssrf-dynamic-url-typescript", [m.rule_id for m in result.matches])

    def test_ssrf_python_variable_indirection(self):
        for source, sink in (("request.args.get('url')", "requests.get"),
                             ("request.args['url']", "requests.post"),
                             ("request.GET.get('url')", "urllib.request.urlopen"),
                             ("request.GET['url']", "urlopen"),
                             ("request.query_params.get('url')", "httpx.get"),
                             ("request.query_params['url']", "httpx.post")):
            with self.subTest(source=source, sink=sink):
                result = self.scanner.scan_snippet(f"url = {source}\n{sink}(url)\n", language="python")
                self.assertEqual(result.exit_code, 1, result.error_message)
                self.assertIn("sec-2-ssrf-dynamic-url-python", [m.rule_id for m in result.matches])

    def test_ssrf_variable_indirection_non_http_receivers(self):
        for receiver in ("cache", "map", "store"):
            for language, source in (("typescript", f"const url = req.query.url; {receiver}.get(url);"),
                                     ("python", f"url = request.args.get('url')\n{receiver}.get(url)\n")):
                with self.subTest(receiver=receiver, language=language):
                    result = self.scanner.scan_snippet(source, language=language)
                    self.assertEqual(result.exit_code, 0, result.error_message)
                    self.assertEqual(result.matches, [])

    def test_ssrf_equality_guards_keep_dangerous_literals(self):
        for host in ("169.254.169.254", "127.0.0.1", "localhost"):
            for condition in (f'req.query.url === "http://{host}/"', f'"http://{host}/" === req.query.url'):
                with self.subTest(condition=condition):
                    result = self.scanner.scan_snippet(f"if ({condition}) {{ http.get(req.query.url); }}", language="typescript")
                    self.assertEqual(result.exit_code, 1, result.error_message)
                    self.assertIn("sec-2-ssrf-dynamic-url-typescript", [m.rule_id for m in result.matches])

    def test_ssrf_python_multi_argument_indirection(self):
        for call in ("requests.get(url, timeout=5)", "httpx.post(url, json={'key': 1}, timeout=10)"):
            with self.subTest(call=call):
                result = self.scanner.scan_snippet("url = request.args['target']\n" + call, language="python")
                self.assertEqual(result.exit_code, 1, result.error_message)
                self.assertIn("sec-2-ssrf-dynamic-url-python", [m.rule_id for m in result.matches])

    def test_ssrf_typescript_multi_argument_indirection(self):
        for call in ("axios.get(url, { timeout: 1000 });",
                     "fetch(url, { method: 'POST', body: 'data' });",
                     "http.get(url, { timeout: 500 }, callback);"):
            with self.subTest(call=call):
                result = self.scanner.scan_snippet("const url = req.query.url; " + call, language="typescript")
                self.assertEqual(result.exit_code, 1, result.error_message)
                self.assertIn("sec-2-ssrf-dynamic-url-typescript", [m.rule_id for m in result.matches])

    def test_ssrf_multi_argument_non_http_receivers(self):
        for call in ("cache.get(url, { timeout: 1000 });", "store.get(url, timeout);"):
            with self.subTest(call=call):
                result = self.scanner.scan_snippet("const url = req.query.url; " + call, language="typescript")
                self.assertEqual(result.exit_code, 0, result.error_message)
                self.assertEqual(result.matches, [])

    def test_catalog_requires_known_or_explicit_rule_subdirectories(self):
        """Only explicit catalog roots bypass the production allowlist."""
        with tempfile.TemporaryDirectory() as td:
            shutil.copytree(ROOT / "rules", Path(td) / "rules")
            rules_dir = Path(td) / "rules" / "new-domain"
            rules_dir.mkdir(parents=True)
            (rules_dir / "example.yaml").write_text("id: discovered-rule\nlanguage: ruby\n", encoding="utf-8")
            with patch("src.cli.compiler.ROOT", Path(td)):
                self.assertNotIn("discovered-rule", load_catalog(include_prototypes=True))
                self.assertIn("discovered-rule", load_catalog(rules_dirs=[rules_dir]))

    def test_ruby_and_javascript_snippets_use_their_own_languages(self):
        """Real snippets exercise each language's compiler and matcher."""
        cases = [
            ("ruby", 'system("echo #{input}")', "sec-4-command-injection-ruby"),
            ("javascript", "exec(command);", "sec-4-command-injection-javascript"),
        ]
        for language, source, rule_id in cases:
            with self.subTest(language=language):
                result = self.scanner.scan_snippet(source, language=language)
                self.assertFalse(result.has_error, result.error_message)
                self.assertIn(rule_id, [m.rule_id for m in result.matches])

    def test_diff_scans_ruby_and_mjs_files(self):
        """Untracked Ruby and .mjs changes reach the corresponding rules."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            subprocess.run(["git", "init", "-q", str(root)], check=True, capture_output=True, timeout=15)
            (root / "example.rb").write_text('system("echo #{input}")\n', encoding="utf-8")
            (root / "example.mjs").write_text("exec(command);\n", encoding="utf-8")
            result = self.scanner.scan_diff(root)
            self.assertFalse(result.has_error, result.error_message)
            self.assertIn("sec-4-command-injection-ruby", [m.rule_id for m in result.matches])
            self.assertIn("sec-4-command-injection-javascript", [m.rule_id for m in result.matches])

    def test_scan_detects_typescript_concurrency_defect(self):
        """Verify ts-concurrency-001 is caught on un-transactioned balance debit."""
        broken_ts = """
async function withdraw(req, res) {
    const balance = await db.getBalance(accountId);
    if (balance < amount) throw new InsufficientFundsError();
    await db.debitAccount(accountId, amount);
}
"""
        prototypes = ZeroNitScanner(include_prototypes=True)
        self.assertNotEqual(prototypes.sgconfig_path, self.scanner.sgconfig_path)
        result = prototypes.scan_snippet(broken_ts, language="typescript")
        self.assertFalse(result.clean, "Expected scanner to detect defect in flawed TypeScript")
        rule_ids = [m.rule_id for m in result.matches]
        self.assertIn("ts-concurrency-001", rule_ids)
        
        # Verify 5-Pillar packet structure
        packet = result.matches[0].diagnostic_packet
        self.assertIn("Founder Impact", packet)
        self.assertIn("Why this will fail at runtime", packet)
        self.assertIn("Prescribed Reference Fix", packet)
        self.assertIn("Guardrails", packet)
        self.assertIn("Verification Directive", packet)

    def test_scan_detects_python_mutable_default(self):
        """Verify py-trap-002 is caught on mutable list default argument."""
        broken_py = """
def add_user_role(role: str, roles: list = []):
    roles.append(role)
    return roles
"""
        prototypes = ZeroNitScanner(include_prototypes=True)
        self.assertNotEqual(prototypes.sgconfig_path, self.scanner.sgconfig_path)
        result = prototypes.scan_snippet(broken_py, language="python")
        self.assertFalse(result.clean, "Expected scanner to detect defect in flawed Python")
        rule_ids = [m.rule_id for m in result.matches]
        self.assertIn("py-trap-002", rule_ids)

    def test_scan_is_100_percent_silent_on_clean_code(self):
        """Verify the 100% Silence Guarantee: zero false alarms on clean code."""
        clean_ts = """
async function withdrawSafe(req, res) {
    await db.transaction(async (tx) => {
        const balance = await tx.getBalanceForUpdate(accountId);
        if (balance < amount) throw new InsufficientFundsError();
        await db.debitAccount(accountId, amount);
    });
}
"""
        result = self.scanner.scan_snippet(clean_ts, language="typescript")
        self.assertTrue(result.clean, f"Expected 0 alerts on clean code, got: {[m.rule_id for m in result.matches]}")
        self.assertEqual(len(result.matches), 0)

    # -------------------------------------------------------------------------
    # Regression Tests: Priority 1 — Eliminate False-Clean Outcomes (Findings A & B)
    # -------------------------------------------------------------------------

    def test_child_failure_unexpected_return_code_sets_error_and_exit_code_2(self):
        """Unexpected return status (e.g. 2 or 127) must yield exit_code=2 and not clean."""
        mock_proc = MagicMock()
        mock_proc.returncode = 2
        mock_proc.stdout = ""
        mock_proc.stderr = "ast-grep: error: invalid configuration file"
        
        with patch("subprocess.run", return_value=mock_proc):
            matches, error, skipped = self.scanner._execute_ast_grep_chunk(["dummy.ts"])
            self.assertIsNotNone(error)
            self.assertIn("exit code 2", error)
            
            res = ScanResult(matches=[], targets=["dummy.ts"], error_message=error)
            self.assertTrue(res.has_error)
            self.assertFalse(res.clean)
            self.assertEqual(res.exit_code, 2)

    def test_child_failure_returncode_1_with_empty_stdout_reports_error(self):
        """Returncode 1 with empty stdout indicates child abnormal termination, not zero findings."""
        mock_proc = MagicMock()
        mock_proc.returncode = 1
        mock_proc.stdout = ""
        mock_proc.stderr = "Segmentation fault or premature child exit"
        
        with patch("subprocess.run", return_value=mock_proc):
            matches, error, skipped = self.scanner._execute_ast_grep_chunk(["dummy.ts"])
            self.assertIsNotNone(error)
            self.assertIn("emitted no JSON output", error)

    def test_child_failure_malformed_non_array_json_reports_error(self):
        """Non-array output (e.g. fatal error banner or HTML) must produce operational error, not empty matches."""
        mock_proc = MagicMock()
        mock_proc.returncode = 0
        mock_proc.stdout = '{"error": "internal panic in tree-sitter"}'
        mock_proc.stderr = ""
        
        with patch("subprocess.run", return_value=mock_proc):
            matches, error, skipped = self.scanner._execute_ast_grep_chunk(["dummy.ts"])
            self.assertIsNotNone(error)
            self.assertIn("malformed non-array JSON", error)

    def test_scan_paths_with_non_existent_target_returns_error_exit_2(self):
        """Requesting non-existent target path must report operational failure, not clean scan."""
        non_existent = "this_path_absolutely_does_not_exist_xyz987.ts"
        result = self.scanner.scan_paths([non_existent])
        self.assertTrue(result.has_error)
        self.assertFalse(result.clean)
        self.assertEqual(result.exit_code, 2)
        self.assertIn("Target path(s) not found", result.error_message)

    def test_stderr_skipped_files_captured_in_scan_result(self):
        """Native scanner stderr lines mentioning skipped/unreadable files must be recorded."""
        mock_proc = MagicMock()
        mock_proc.returncode = 0
        mock_proc.stdout = "[]"
        mock_proc.stderr = "Warning: skipped oversized file E:/big.ts\nCannot read binary file E:/bin.dat"
        
        with patch("subprocess.run", return_value=mock_proc):
            matches, error, skipped = self.scanner._execute_ast_grep_chunk(["big.ts"])
            self.assertIsNone(error)
            self.assertEqual(len(skipped), 2)
            self.assertTrue(any("big.ts" in s for s in skipped))

    # -------------------------------------------------------------------------
    # Regression Tests: Priority 2 — Windows Launch Boundary
    # -------------------------------------------------------------------------

    def test_windows_launch_boundary_does_not_wrap_in_cmd_exe(self):
        """ast-grep command resolution must NOT use cmd.exe /c wrapping."""
        cmd = self.scanner.ast_grep_cmd
        self.assertIsInstance(cmd, list)
        self.assertTrue(len(cmd) >= 1)
        # Ensure cmd.exe is NOT the leading binary
        leading = os.path.basename(cmd[0]).lower()
        self.assertNotIn("cmd.exe", leading)
        self.assertNotIn("/c", cmd)

    # -------------------------------------------------------------------------
    # Regression Tests: Priority 3 — Git Discovery Boundaries
    # -------------------------------------------------------------------------

    def test_git_diff_non_git_repo_reports_operational_error_exit_2(self):
        """Non-git directory must report operational failure without falling back to full scan."""
        with tempfile.TemporaryDirectory() as td:
            res = self.scanner.scan_diff(td)
            self.assertTrue(res.has_error)
            self.assertFalse(res.clean)
            self.assertEqual(res.exit_code, 2)
            self.assertIn("not a Git repository", res.error_message)

    def test_git_diff_unmerged_conflict_state_returns_error_exit_2(self):
        """Unmerged merge-conflict states (e.g. UU) must abort with non-clean exit 2."""
        # The Git protocol mock must use its own tree: this workspace may
        # contain real outside junctions which correctly fail preflight first.
        with tempfile.TemporaryDirectory() as td, patch("subprocess.run") as mock_run:
            root = Path(td).resolve()
            # 1st call: rev-parse toplevel
            res_root = MagicMock()
            res_root.returncode = 0
            res_root.stdout = str(root)
            
            # 2nd call: status porcelain-v1 -z
            def git_response(command, **kwargs):
                if "status" not in command:
                    return res_root
                kwargs["stdout"].write(b"UU src/conflicted_file.ts\0")
                return subprocess.CompletedProcess(command, 0)

            mock_run.side_effect = git_response

            res = self.scanner.scan_diff(root)
            self.assertTrue(res.has_error)
            self.assertEqual(res.exit_code, 2)
            self.assertIn("unmerged conflict states", res.error_message)

    # -------------------------------------------------------------------------
    # Regression Tests: Compiler Cache & Invalidation (Finding F)
    # -------------------------------------------------------------------------

    def test_compiler_hash_invalidated_on_field_change(self):
        """Modifying language or severity must produce a different state hash."""
        cat_copy = copy.deepcopy(self.catalog)
        h1 = _compute_state_hash(cat_copy)
        
        # Modify language
        first_key = list(cat_copy.keys())[0]
        cat_copy[first_key]["language"] = "python" if cat_copy[first_key].get("language") != "python" else "typescript"
        h2 = _compute_state_hash(cat_copy)
        self.assertNotEqual(h1, h2, "Hash must change when language is modified")
        
        # Modify severity
        cat_copy[first_key]["severity"] = "LOW"
        h3 = _compute_state_hash(cat_copy)
        self.assertNotEqual(h2, h3, "Hash must change when severity is modified")

    def test_compiler_recompiles_when_output_file_missing(self):
        """If compiled .yml is deleted, cache hit is rejected and file is regenerated."""
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            compiled_dir = td_path / "compiled"
            sgconfig = td_path / "sgconfig.yml"
            
            # Initial compilation
            cat, cdir, sgp = compile_rules(target_compiled_dir=compiled_dir, target_sgconfig=sgconfig, force=True)
            first_rule_file = compiled_dir / f"{list(cat.keys())[0]}.yml"
            self.assertTrue(first_rule_file.is_file())
            
            # Delete one compiled file
            first_rule_file.unlink()
            self.assertFalse(first_rule_file.is_file())
            
            # Recompile without force: must detect missing output and regenerate it
            cat2, cdir2, sgp2 = compile_rules(target_compiled_dir=compiled_dir, target_sgconfig=sgconfig, force=False)
            self.assertTrue(first_rule_file.is_file(), "Compiler must regenerate missing cached output file")

    # -------------------------------------------------------------------------
    # Regression Tests: Diagnostic Packet Formatting (Finding E)
    # -------------------------------------------------------------------------

    def test_diagnostic_packet_uses_language_correct_comments_and_reference_header(self):
        """Python rules must use '# ' comment prefix and REFERENCE FIX PATTERN header."""
        py_rule = {
            "id": "py-trap-002",
            "language": "python",
            "severity": "CRITICAL",
            "category": "MEMORY_LEAK",
            "founderImpact": "Shared mutable argument pollutes state",
            "causalWhy": "Default arguments evaluate once at module load",
            "guardrails": {"scope": "SURGICAL_BLOCK_REPLACE", "verificationDirective": "Run focused regression."},
            "prescribedFix": {"after": "def add_user_role(role: str, roles: list = None):\n    pass"}
        }
        match_info = {
            "file": "services/user.py",
            "range": {"start": {"line": 10}, "end": {"line": 12}}
        }
        
        packet = format_diagnostic_packet(match_info, py_rule)
        self.assertIn("# REFERENCE FIX PATTERN", packet)
        self.assertNotIn("//", packet)
        self.assertIn("```python", packet)
        self.assertIn("Run focused regression.", packet)
        ruby_rule = {**py_rule, "language": "ruby"}
        ruby_packet = format_diagnostic_packet(match_info, ruby_rule)
        self.assertIn("# REFERENCE FIX PATTERN", ruby_packet)
        self.assertIn("```ruby", ruby_packet)

    # -------------------------------------------------------------------------
    # Regression Tests: CLI Dispatch (Findings G & H)
    # -------------------------------------------------------------------------

    def test_cli_no_subcommand_exits_cleanly_with_help(self):
        """Invoking zeronit with no arguments must exit 0 and print help, not crash."""
        with patch("sys.argv", ["zeronit"]):
            exit_code = zeronit.main()
            self.assertEqual(exit_code, 0)


if __name__ == "__main__":
    unittest.main()

