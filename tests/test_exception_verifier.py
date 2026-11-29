"""Class B behavioral controls run through the installed native parser."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from src.cli.scanner import ZeroNitScanner
from src.cli.exception_syntax import dependency_path
from src.cli.exception_verifier import inspect_local_function_throws, inspect_class_method_throws


class TestExceptionVerifier(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scanner = ZeroNitScanner()

    def scan_ts(self, prefix, cleanup, expected):
        source = prefix + '\nasync function requestHandler() { const c = await pool.connect(); try { use(c); } finally { ' + cleanup + ' c.release(); } }'
        result = self.scanner.scan_snippet(source, 'typescript')
        self.assertEqual(result.exit_code, expected, result.error_message)
        self.assertEqual(len(result.matches), expected)
        return result

    def test_physical_fixture_scans(self):
        for path in sorted((ROOT / 'tests/fixtures/exception_verifier').glob('test_*')):
            with self.subTest(path=path.name):
                result = self.scanner.scan_paths([path])
                expected = int('broken' in path.name)
                self.assertEqual(result.exit_code, expected, result.error_message)
                self.assertEqual(len(result.matches), expected)

    def test_awaited_promise_catch_handles_rejection(self):
        self.scan_ts('async function cleanup() { throw new Error(); }', 'await cleanup().catch(e => { logger.error(e); });', 0)

    def test_unawaited_promise_catch_does_not_block_release(self):
        self.scan_ts('async function cleanup() { throw new Error(); }', 'cleanup().catch(e => { logger.error(e); });', 0)

    def test_promise_catch_cannot_catch_synchronous_throw(self):
        self.scan_ts('function cleanup() { throw new Error(); }', 'cleanup().catch(e => { logger.error(e); });', 1)

    def test_awaited_catch_handler_rethrow_escapes(self):
        self.scan_ts('async function cleanup() { throw new Error(); }', 'await cleanup().catch(e => { throw e; });', 1)

    def test_catch_rethrow_return_and_exit_escape(self):
        for jump in ('throw e;', 'return;', 'return 1;', 'process.exit(1);', 'process.abort();'):
            with self.subTest(jump=jump):
                self.scan_ts('', 'try { externalCleanup(); } catch (e) { ' + jump + ' }', 1)

    def test_handled_local_throw_stays_silent(self):
        self.scan_ts('function cleanup() { try { throw new Error(); } catch (e) { logger.error(e); } }', 'cleanup();', 0)

    def test_nested_definition_is_not_executed(self):
        self.scan_ts('function cleanup() { function unused() { throw new Error(); } }', 'cleanup();', 0)

    def test_external_import_scope_wall(self):
        self.scan_ts('import { cleanup } from "./missing-and-never-opened";', 'cleanup();', 0)

    def test_receiver_whitelist(self):
        for call in ('logger.error("done");', 'cursor.close();', 'stmt.close();', 'metrics.increment("done");'):
            with self.subTest(call=call):
                self.scan_ts('', call, 0)
        for call in ('cursor.execute("UPDATE t SET n = 0");', 'stmt.executeQuery("SELECT 1");'):
            with self.subTest(call=call):
                self.scan_ts('', 'try { ' + call + ' } catch (e) { return; }', 1)

    def test_unreachable_throw_after_return_is_silent(self):
        self.scan_ts('function cleanup() { return; throw new Error(); }', 'cleanup();', 0)

    def test_whitelisted_receiver_does_not_hide_throwing_arguments(self):
        self.scan_ts('function cleanup() { throw new Error(); }', 'logger.info(cleanup());', 1)

    def test_class_navigation_stays_in_enclosing_class(self):
        self.scan_ts('class Other { reset() { throw new Error(); } }', 'external.reset();', 0)

    def test_same_file_public_lookup_apis(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'lookup.ts'
            path.write_text('function cleanup() { throw new Error(); } class Service { reset() { throw new Error(); } }', encoding='utf8')
            self.assertTrue(inspect_local_function_throws(path, 'cleanup', 'typescript', self.scanner.ast_grep_cmd))
            self.assertTrue(inspect_class_method_throws(path, 'Service', 'reset', 'typescript', self.scanner.ast_grep_cmd))

    def test_explicit_symbol_and_package_whitelists(self):
        source = 'function cleanup() { throw new Error(); }\nasync function f() { const c = await pool.connect(); try { use(c); } finally { cleanup(); c.release(); } }'
        with tempfile.TemporaryDirectory() as td:
            folder = Path(td)
            path = folder / 'policy.ts'
            path.write_text(source, encoding='utf8')
            (folder / '.zeronit.yaml').write_text('rules:\n  leak-1-connection-pool:\n    safe_cleanups: [cleanup]\n', encoding='utf8')
            self.assertEqual(self.scanner.scan_paths([path]).exit_code, 0)
            path.write_text('import { cleanup } from "trusted-package";\n'
                            'async function f() { const c = await pool.connect(); try { use(c); } '
                            'finally { try { cleanup(); } catch (error) { return; } c.release(); } }',
                            encoding='utf8')
            (folder / '.zeronit.yaml').write_text('rules:\n  leak-1-connection-pool:\n    safe_cleanups: [trusted-*]\n', encoding='utf8')
            self.assertEqual(self.scanner.scan_paths([path]).exit_code, 0)

    def test_unified_shield_fixtures_through_cli(self):
        fixtures = ROOT / 'tests/fixtures/exception_verifier/unified_shield'
        cases = [
            ('test_clean_zeronit_yaml.ts', True, None),
            ('test_broken_unwhitelisted_external_policy.ts', False, None),
            ('test_broken_unwhitelisted_external_policy.ts', True, 'WARNING'),
            ('test_clean_promise_catch.ts', False, None),
            ('test_clean_promise_catch.ts', True, None),
            ('test_broken_catch_rethrow.ts', False, 'CRITICAL'),
        ]
        for name, strict, severity in cases:
            with self.subTest(name=name, strict=strict):
                command = [sys.executable, str(ROOT / 'zeronit.py'), 'scan', str(fixtures / name), '--json']
                if strict:
                    command.append('--strict-defensive-policy')
                run = subprocess.run(command, capture_output=True, timeout=60)
                self.assertEqual(run.returncode, int(severity is not None), run.stderr)
                self.assertEqual([match['severity'] for match in json.loads(run.stdout)['matches']],
                                 [severity] if severity else [])

    def test_enterprise_import_forms_and_policy_patterns(self):
        strict = ZeroNitScanner(strict_defensive_policy=True)
        cases = [
            ('import recorder from "@corp/audit";', 'recorder.flush()', 0),
            ('import * as auditApi from "@corp/audit";', 'auditApi.flush()', 0),
            ('import { flush as send } from "@corp/audit";', 'flush()', 1),
            ('', 'hooks.flush()', 0),
            ('', 'customClose()', 0),
        ]
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            folder = root / 'src'
            folder.mkdir()
            (root / '.zeronit.yaml').write_text(
                'rules:\n  leak-1-connection-pool:\n    safe_cleanups: ["@corp/*", "enterprise.telemetry", "hooks.*", customClose]\n',
                encoding='utf8')
            path = folder / 'worker.ts'
            for imports, call, expected in cases:
                with self.subTest(call=call):
                    path.write_text(imports + '\nasync function run() { const c = await pool.connect(); '
                                    'try { use(c); } finally { ' + call + '; c.release(); } }', encoding='utf8')
                    self.assertEqual(strict.scan_paths([path]).exit_code, expected)
            path.write_text('import recorder from "@corp/audit";\n'
                            'async function run(recorder) { const c = await pool.connect(); '
                            'try { use(c); } finally { recorder.flush(); c.release(); } }', encoding='utf8')
            self.assertEqual(strict.scan_paths([path]).exit_code, 1)
            path = folder / 'worker.py'
            for imports, call, expected in [
                ('from enterprise.telemetry import send_event as send', 'send()', 0),
                ('import enterprise.telemetry as events', 'events.send()', 0),
                ('import enterprise.telemetry', 'enterprise.telemetry.send()', 0),
                ('import enterprise.telemetry', 'enterprise.other.send()', 1),
                ('def unrelated():\n from enterprise.telemetry import send_event as send', 'send()', 1),
            ]:
                with self.subTest(imports=imports, call=call):
                    path.write_text(imports + '\ndef run():\n c = pool.getconn()\n try: use(c)\n'
                                    ' finally:\n  ' + call + '\n  pool.putconn(c)\n', encoding='utf8')
                    self.assertEqual(strict.scan_paths([path]).exit_code, expected)

    def test_promise_callback_return_and_rejection(self):
        strict = ZeroNitScanner(strict_defensive_policy=True)
        prefix = 'async function run() { const c = await pool.connect(); try { use(c); } finally { '
        suffix = '; c.release(); } }'
        for handler, default, policy in [
            ('console.error', 0, None),
            ('e => { return null; }', 0, 'WARNING'),
            ('e => { return Promise.reject(e); }', 1, 'CRITICAL'),
            ('e => Promise.reject(e)', 1, 'CRITICAL'),
        ]:
            with self.subTest(handler=handler):
                source = prefix + 'await external().catch(' + handler + ')' + suffix
                self.assertEqual(self.scanner.scan_snippet(source).exit_code, default)
                result = strict.scan_snippet(source)
                self.assertEqual([match.severity for match in result.matches], [policy] if policy else [])

    def test_node_modules_is_excluded_from_both_scan_stages(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dependency = root / 'node_modules'
            dependency.mkdir()
            path = dependency / 'would_trigger.py'
            path.write_text('def leak():\n c = pool.getconn()\n use(c)\n', encoding='utf8')
            (dependency / 'would_fail_class_b.py').write_text(
                'def broken(:\n # finally putconn\n', encoding='utf8')
            for target in (root, dependency, path):
                with self.subTest(target=target):
                    result = self.scanner.scan_paths([target])
                    self.assertEqual(result.exit_code, 0, result.error_message)

            config = root / '.zeronit.yaml'
            config.write_text('rules: {}', encoding='utf8')
            consumer = root / 'consumer.py'
            consumer.write_text('def f():\n c = pool.getconn()\n try: use(c)\n finally: pool.putconn(c)\n',
                                encoding='utf8')
            resolve = Path.resolve

            def resolve_config(path, *args, **kwargs):
                if path == config:
                    return dependency / '.zeronit.yaml'
                return resolve(path, *args, **kwargs)

            with patch.object(Path, 'resolve', resolve_config), self.assertLogs('src.cli.scanner', level='WARNING'):
                result = self.scanner.scan_paths([consumer])
            self.assertEqual(result.exit_code, 2)
            self.assertIn('must resolve to a file in its ancestor directory', result.error_message)

    def test_relative_class_inheritance_is_limited_to_one_source_hop(self):
        fixtures = ROOT / 'tests/fixtures/exception_verifier/hardening'
        strict = ZeroNitScanner(strict_defensive_policy=True)
        clean = strict.scan_paths([fixtures / 'test_clean_relative_class_inheritance.ts'])
        self.assertEqual(clean.exit_code, 0, clean.error_message)
        broken = self.scanner.scan_paths([fixtures / 'test_broken_relative_class_inheritance.ts'])
        self.assertEqual(broken.exit_code, 1, broken.error_message)
        self.assertEqual([match.severity for match in broken.matches], ['CRITICAL'])
        self.assertEqual(broken.matches[0].match_data['verification']['localParents'],
                         [str(fixtures / 'broken_base.ts')])
        consumer = (fixtures / 'test_broken_relative_class_inheritance.ts').read_text(encoding='utf8')
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            path = root / 'consumer.ts'
            (root / 'broken_base.ts').write_bytes((fixtures / 'broken_base.ts').read_bytes())
            path.write_text(consumer.replace('this.cleanup()', 'this.tools.cleanup()'), encoding='utf8')
            self.assertEqual(self.scanner.scan_paths([path]).exit_code, 0)
            self.assertEqual([m.severity for m in strict.scan_paths([path]).matches], ['WARNING'])
            path.write_text(consumer, encoding='utf8')
            (root / 'broken_base.ts').write_text(
                'import { Grand } from "./grand"; export class BrokenBase extends Grand {}', encoding='utf8')
            (root / 'grand.ts').write_text('export class Grand { cleanup() { throw new Error(); } }', encoding='utf8')
            self.assertEqual(self.scanner.scan_paths([path]).exit_code, 0)
            self.assertEqual([m.severity for m in strict.scan_paths([path]).matches], ['WARNING'])
            (root / 'node_modules').mkdir()
            (root / 'node_modules/broken_base.ts').write_text('invalid @@@ syntax', encoding='utf8')
            path.write_text(consumer.replace('./broken_base.js', './node_modules/broken_base.ts'), encoding='utf8')
            self.assertEqual(self.scanner.scan_paths([path]).exit_code, 0)
            self.assertEqual([m.severity for m in strict.scan_paths([path]).matches], ['WARNING'])

            (root / 'base.py').write_text('class Base:\n def cleanup(self):\n  raise ValueError()\n',
                                         encoding='utf8')
            path = root / 'consumer.py'
            path.write_text('from .base import Base\nclass Worker(Base):\n def run(self):\n'
                            '  c = pool.getconn()\n  try: use(c)\n  finally:\n'
                            '   self.cleanup()\n   pool.putconn(c)\n', encoding='utf8')
            self.assertEqual([m.severity for m in self.scanner.scan_paths([path]).matches], ['CRITICAL'])

    @unittest.skipUnless(sys.platform == 'win32', 'Windows directory junction control')
    def test_ancestor_config_and_dependency_scope_through_native_junctions(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            physical = root / 'physical'
            (physical / 'src').mkdir(parents=True)
            source = physical / 'src/consumer.py'
            source.write_text('def run():\n c = pool.getconn()\n try: use(c)\n'
                              ' finally:\n  customClose()\n  pool.putconn(c)\n', encoding='utf8')
            dependency = root / 'node_modules'
            dependency.mkdir()
            (dependency / 'sentinel.py').write_text('def leak():\n c=pool.getconn()\n use(c)\n', encoding='utf8')
            links = [root / 'workspace-link', root / 'dependency-link']
            try:
                for link, target in zip(links, (physical, dependency)):
                    environment = dict(os.environ, ZERONIT_TEST_LINK=str(link), ZERONIT_TEST_TARGET=str(target))
                    subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command',
                                    'New-Item -ItemType Junction -Path $env:ZERONIT_TEST_LINK '
                                    '-Target $env:ZERONIT_TEST_TARGET -ErrorAction Stop | Out-Null'],
                                   env=environment, capture_output=True, check=True, timeout=30)
                    self.assertTrue(link.is_junction())
                strict = ZeroNitScanner(strict_defensive_policy=True)
                consumer = links[0] / 'src/consumer.py'
                self.assertEqual([m.severity for m in strict.scan_paths([consumer]).matches], ['WARNING'])
                (physical / '.zeronit.yaml').write_text(
                    'rules:\n  leak-1-connection-pool:\n    safe_cleanups: [customClose]\n', encoding='utf8')
                self.assertEqual(strict.scan_paths([consumer]).exit_code, 0)
                self.assertTrue(dependency_path(links[1]))
                self.assertTrue(dependency_path(links[1] / 'sentinel.py'))
                self.assertEqual(strict.scan_paths([links[1]]).matches, [])
            finally:
                for link in links:
                    if link.is_junction() and link.parent == root:
                        link.rmdir()

    def test_autofix_leak1_cli_preserves_source_bytes_and_rescans(self):
        fixture = ROOT / 'tests/fixtures/exception_verifier/hardening/test_autofix_leak1.ts'
        original = fixture.read_bytes().replace(b'\r\n', b'\n')
        expected = original.replace(
            b'        cleanup();\n        client.release();',
            b'        try {\n            cleanup();\n        } finally {\n            client.release();\n        }',
        )
        self.assertNotEqual(original, expected)
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / fixture.name
            command = [sys.executable, str(ROOT / 'zeronit.py'), 'scan', str(target), '--json']
            for newline in (b'\n', b'\r\n'):
                with self.subTest(newline=newline):
                    target.write_bytes(original.replace(b'\n', newline))
                    self.assertEqual(self.scanner.scan_paths([target]).exit_code, 1)
                    fixed = subprocess.run(command + ['--fix'], capture_output=True, timeout=60)
                    self.assertEqual(fixed.returncode, 0, fixed.stderr)
                    payload = json.loads(fixed.stdout)
                    self.assertTrue(payload['clean'])
                    self.assertEqual(payload['matches'], [])
                    self.assertEqual(payload['fixedFiles'], [str(target.resolve())])
                    self.assertEqual(target.read_bytes(), expected.replace(b'\n', newline))
                    rescan = subprocess.run(command, capture_output=True, timeout=60)
                    self.assertEqual(rescan.returncode, 0, rescan.stderr)
                    self.assertEqual(json.loads(rescan.stdout)['matches'], [])

    def test_autofix_keeps_original_if_other_findings_remain(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'mixed.py'
            original = (b'def run():\n    c = pool.getconn()\n    try: use(c)\n'
                        b'    finally:\n        raise RuntimeError()\n        pool.putconn(c)\n'
                        b'def another():\n    c = pool.getconn()\n    use(c)\n')
            path.write_bytes(original)
            initial = self.scanner.scan_paths([path])
            self.assertEqual(len(initial.matches), 2)
            with self.assertLogs('src.cli.scanner', level='WARNING'):
                result = self.scanner.apply_leak1_fixes(initial)
            self.assertEqual(result.exit_code, 1)
            self.assertEqual(result.fixed_files, [])
            self.assertEqual(path.read_bytes(), original)
            path.write_bytes(original.split(b'def another():')[0])
            result = self.scanner.apply_leak1_fixes(self.scanner.scan_paths([path]))
            self.assertEqual(result.exit_code, 0, result.error_message)
            self.assertIn(b'        try:\n            raise RuntimeError()\n'
                          b'        finally:\n            pool.putconn(c)', path.read_bytes())
            chained = (ROOT / 'tests/fixtures/exception_verifier/hardening/test_autofix_leak1.ts').read_bytes()
            chained = chained.replace(b'client.release();', b'client.release()();')
            path = Path(td) / 'chained.ts'
            path.write_bytes(chained)
            result = self.scanner.apply_leak1_fixes(self.scanner.scan_paths([path]))
            self.assertEqual(result.exit_code, 1)
            self.assertEqual(result.fixed_files, [])
            self.assertEqual(path.read_bytes(), chained)

    def test_malformed_policy_is_operational_error(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'bad.py'
            path.write_text('def f():\n c=pool.getconn()\n try: use(c)\n finally:\n  cleanup()\n  pool.putconn(c)\n', encoding='utf8')
            for invalid in ('broken', 'true', '{cleanup: true}', '[valid, false]', 'null'):
                with self.subTest(invalid=invalid):
                    (Path(td) / '.zeronit.yaml').write_text(
                        'rules:\n  leak-1-connection-pool:\n    safe_cleanups: ' + invalid + '\n', encoding='utf8')
                    result = self.scanner.scan_paths([path])
                    self.assertEqual(result.exit_code, 2)
                    self.assertIn('must be a list of strings', result.error_message)

        with tempfile.TemporaryDirectory() as td:
            folder = Path(td)
            (folder / 'a.py').write_text('def f():\n c = pool.getconn()\n use(c)\n', encoding='utf8')
            (folder / 'b.py').write_text('def broken(:\n # finally putconn\n', encoding='utf8')
            (folder / 'c.py').write_text(
                'def f():\n c = pool.getconn()\n try: use(c)\n finally:\n'
                '  raise RuntimeError()\n  pool.putconn(c)\n', encoding='utf8')
            with self.assertLogs('src.cli.scanner', level='WARNING') as logs:
                result = self.scanner.scan_paths([folder])
            self.assertEqual(result.exit_code, 2)
            self.assertEqual({Path(match.file).name for match in result.matches}, {'a.py', 'c.py'})
            self.assertEqual(len(result.skipped_files), 1)
            self.assertIn('b.py', result.skipped_files[0])
            self.assertIn('b.py', logs.output[0])

    def test_python_class_method_and_handled_raise(self):
        source = 'class Service:\n def cleanup(self):\n  try:\n   raise RuntimeError()\n  except Exception:\n   logger.error("handled")\n def run(self):\n  c = pool.getconn()\n  try: use(c)\n  finally:\n   self.cleanup()\n   pool.putconn(c)\n'
        result = self.scanner.scan_snippet(source, 'python')
        self.assertEqual(result.exit_code, 0, result.error_message)

    def test_parameter_shadows_same_named_global_helper(self):
        sources = [
            ('typescript', 'function cleanup() { throw new Error(); } async function f(cleanup) { const c=await pool.connect(); try { use(c); } finally { cleanup(); c.release(); } }'),
            ('python', 'def cleanup():\n raise RuntimeError()\ndef f(pool, cleanup):\n c=pool.getconn()\n try: use(c)\n finally:\n  cleanup()\n  pool.putconn(c)\n')]
        for language, source in sources:
            with self.subTest(language=language):
                result = self.scanner.scan_snippet(source, language)
                self.assertEqual(result.exit_code, 0, result.error_message)

    def test_python_filtered_handler_does_not_swallow_other_exception(self):
        source = 'def cleanup():\n raise RuntimeError()\ndef f():\n c=pool.getconn()\n try: use(c)\n finally:\n  try: cleanup()\n  except ValueError: pass\n  pool.putconn(c)\n'
        result = self.scanner.scan_snippet(source, 'python')
        self.assertEqual(result.exit_code, 1, result.error_message)

    def test_throwing_if_condition_prevents_release(self):
        self.scan_ts('function cleanup() { throw new Error(); }', 'if (cleanup()) { logger.info("done"); }', 1)
        source = 'def cleanup():\n raise RuntimeError()\ndef f():\n c=pool.getconn()\n try: use(c)\n finally:\n  if cleanup(): pass\n  pool.putconn(c)\n'
        result = self.scanner.scan_snippet(source, 'python')
        self.assertEqual(result.exit_code, 1, result.error_message)

    def test_nested_python_checkout_is_reviewed(self):
        source = 'def f(enabled):\n if enabled:\n  c=pool.getconn()\n  try: use(c)\n  finally:\n   raise RuntimeError()\n   pool.putconn(c)\n'
        result = self.scanner.scan_snippet(source, 'python')
        self.assertEqual(result.exit_code, 1, result.error_message)

    def test_nested_finally_guarantees_release_after_cleanup_throw(self):
        self.scan_ts('function cleanup() { throw new Error(); }', 'try { cleanup(); } finally { c.release(); }', 0)
        source = 'def cleanup():\n raise RuntimeError()\ndef f():\n c=pool.getconn()\n try: use(c)\n finally:\n  try: cleanup()\n  finally: pool.putconn(c)\n'
        result = self.scanner.scan_snippet(source, 'python')
        self.assertEqual(result.exit_code, 0, result.error_message)

    def test_finally_break_cannot_skip_release(self):
        source = 'async function f() { while (ready) { const c = await pool.connect(); try { use(c); } finally { break; c.release(); } } }'
        result = self.scanner.scan_snippet(source, 'typescript')
        self.assertEqual(result.exit_code, 1, result.error_message)

    def test_conditional_only_release_does_not_gain_suppression(self):
        source = 'async function f() { const c = await pool.connect(); try { use(c); } finally { if (enabled) { c.release(); } } }'
        result = self.scanner.scan_snippet(source, 'typescript')
        self.assertEqual(result.exit_code, 1, result.error_message)

    def test_out_of_scope_block_helper_does_not_shadow_global(self):
        source = 'function cleanup() { throw new Error(); } async function f() { if (enabled) { const cleanup = () => {}; } const c = await pool.connect(); try { use(c); } finally { cleanup(); c.release(); } }'
        result = self.scanner.scan_snippet(source, 'typescript')
        self.assertEqual(result.exit_code, 1, result.error_message)

    def test_safe_checkout_does_not_suppress_another_checkout_on_same_line(self):
        source = 'async function safe() { const c = await pool.connect(); try { use(c); } finally { try { external(); } catch(e) { logger.error(e); } c.release(); } } async function broken() { const other = await pool.connect(); use(other); }'
        result = self.scanner.scan_snippet(source, 'typescript')
        self.assertEqual(result.exit_code, 1, result.error_message)
        self.assertEqual(len(result.matches), 1)
        self.assertIn('other', result.matches[0].match_data['text'])

    def test_crlf_and_lf_preserve_exact_native_suppression_spans(self):
        source = '// Unicode header: café\nasync function safe() {\n const c = await pool.connect();\n try { use(c); } finally { try { external(); } catch(e) { logger.error(e); } c.release(); }\n}\n'
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'line-endings.ts'
            for ending in ('\n', '\r\n'):
                with self.subTest(ending=repr(ending)):
                    path.write_bytes(source.replace('\n', ending).encode('utf8'))
                    result = self.scanner.scan_paths([path])
                    self.assertEqual(result.exit_code, 0, result.error_message)
