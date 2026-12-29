"""Discarded ChildProcess errors: actual Node startup plus scanner proof boundaries."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from src.cli.scanner import ZeroNitScanner

ROOT = Path(__file__).resolve().parents[1]
RULE = 'logic-6-unowned-child-spawn-typescript'
STAGE = 'node-child-spawn-error-ownership'
BROKEN = """import { spawn } from 'node:child_process';
export function launch(file: string) {
  spawn(file, [], {windowsHide: true, detached: true, shell: false, stdio: 'ignore'});
}
"""
REPAIRED = BROKEN.replace('export function', 'export async function').replace(
    "  spawn(file, [], {windowsHide: true, detached: true, shell: false, stdio: 'ignore'});",
    """  await new Promise<void>((resolve, reject) => {
    const child = spawn(file, [], {windowsHide: true, detached: true, shell: false, stdio: 'ignore'});
    child.once('error', reject);
    child.once('spawn', () => resolve());
  });""")


def project(directory, source=BROKEN):
    root = Path(directory)
    (root/'package.json').write_text('{"private":true,"type":"module"}', encoding='utf8')
    entry = root/'main.ts'
    entry.write_text(source, encoding='utf8')
    return entry


class ChildSpawnFailures(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scanner = ZeroNitScanner(scope='all')

    def scan(self, directory, source=BROKEN):
        return self.scanner.scan_paths([project(directory, source)])

    def hits(self, result):
        return [m for m in result.matches if m.match_data.get('verification', {}).get('stage') == STAGE]

    def test_normal_cli_missed_failure_then_owned_repair(self):
        with tempfile.TemporaryDirectory() as directory:
            for source, expected in ((BROKEN, 1), (REPAIRED, 0)):
                entry = project(directory, source)
                run = subprocess.run([sys.executable, '-B', str(ROOT/'zeronit.py'), 'scan', str(entry),
                                      '--scope', 'all', '--json'], capture_output=True, text=True, timeout=60)
                wire = json.loads(run.stdout)
                self.assertEqual(run.returncode, expected, wire)
                self.assertFalse(wire.get('skippedFiles'), wire)
                hits = [m for m in wire['matches'] if m['ruleId'] == RULE]
                self.assertEqual(len(hits), expected, wire)
                if hits:
                    self.assertEqual(hits[0]['match']['verification']['stage'], STAGE)

    def test_real_node_startup_error_is_owned_only_after_repair(self):
        observer = """import {pathToFileURL} from 'node:url';
process.on('uncaughtExceptionMonitor',(error,origin)=>console.log(JSON.stringify({code:error.code,origin})));
const api=await import(pathToFileURL(process.argv[2]).href);
await Promise.resolve(api.launch(process.argv[3])).catch(error=>console.log(JSON.stringify({handled:error.code})));
setTimeout(()=>console.log(JSON.stringify({settled:true})),100);
"""
        for source in (BROKEN, REPAIRED):
            with self.subTest(repaired=source == REPAIRED), tempfile.TemporaryDirectory() as directory:
                entry = project(directory, source)
                runner = Path(directory)/'observe.mjs'
                runner.write_text(observer, encoding='utf8')
                run = subprocess.run(['node', '--unhandled-rejections=strict', str(runner), str(entry),
                                      str(Path(directory)/'missing.exe')], capture_output=True, text=True, timeout=10)
                events = [json.loads(line) for line in run.stdout.splitlines()]
                if source == BROKEN:
                    self.assertEqual(run.returncode, 1, run.stderr)
                    self.assertIn({'code': 'ENOENT', 'origin': 'uncaughtException'}, events)
                    self.assertIn("Unhandled 'error' event", run.stderr)
                else:
                    self.assertEqual(run.returncode, 0, run.stderr)
                    self.assertEqual(events, [{'handled': 'ENOENT'}, {'settled': True}])

    def test_preserved_upstream_method_and_large_cli_source(self):
        method = (ROOT/'tests/fixtures/child_spawn/cdp-relay-method.txt').read_text(encoding='utf8')
        source = "import {spawn} from 'child_process';\nclass Relay {\n"+method+'\n}\n'
        with tempfile.TemporaryDirectory() as directory:
            result = self.scan(directory, source)
            self.assertFalse(result.has_error, result.error_message)
            self.assertEqual(len(self.hits(result)), 1)
            result = self.scan(directory, source.replace('    spawn(executablePath, args, {', '    const child = spawn(executablePath, args, {'))
            self.assertFalse(result.has_error, result.error_message)
            self.assertFalse(self.hits(result))
            entry = project(directory, '/*'+'padding'*32000+'*/\n'+BROKEN)
            run = subprocess.run([sys.executable, '-B', str(ROOT/'zeronit.py'), 'scan', str(entry), '--scope', 'all', '--json'],
                                 capture_output=True, text=True, timeout=60)
            wire = json.loads(run.stdout)
            self.assertGreater(entry.stat().st_size, 200_000)
            self.assertEqual(run.returncode, 1, wire)
            self.assertFalse(wire['skippedFiles'])
            self.assertEqual([m['ruleId'] for m in wire['matches']], [RULE])

    def test_import_alias_namespace_and_try_catch_do_not_hide_error(self):
        sources = [BROKEN,
            BROKEN.replace('{ spawn }', '{ spawn as launchChild }').replace('  spawn(', '  launchChild('),
            BROKEN.replace("{ spawn } from 'node:child_process'", "* as cp from 'child_process'").replace('  spawn(', '  cp.spawn('),
            BROKEN.replace("{ spawn } from 'node:child_process'", "cp from 'child_process'").replace('  spawn(', '  cp.spawn('),
            BROKEN.replace('  spawn(', '  try { spawn(').replace("stdio: 'ignore'});", "stdio: 'ignore'}); } catch {}"),
            BROKEN.replace('export function launch(file: string)', 'export class Relay { async launch(file: string)').rstrip()+'\n}\n',
        ]
        for source in sources:
            with self.subTest(source=source), tempfile.TemporaryDirectory() as directory:
                result = self.scan(directory, source)
                self.assertFalse(result.has_error, result.error_message)
                self.assertEqual(len(self.hits(result)), 1)

    def test_retained_handled_and_unrelated_calls_are_quiet(self):
        sources = [REPAIRED,
            BROKEN.replace('  spawn(', '  return spawn('),
            BROKEN.replace('  spawn(', '  const child = spawn('),
            BROKEN.replace("stdio: 'ignore'});", "stdio: 'ignore'}).once('error', () => {});"),
            BROKEN.replace("'node:child_process'", "'custom-process'"),
            'function spawn(file: string) {}\nspawn("anything");\n',
            '// spawn("missing");\nconst text = "spawn(nope)";\n',
        ]
        for source in sources:
            with self.subTest(source=source), tempfile.TemporaryDirectory() as directory:
                result = self.scan(directory, source)
                self.assertFalse(result.has_error, result.error_message)
                self.assertFalse(self.hits(result))

    def test_shadow_mutation_escape_and_ambiguous_execution_are_incomplete(self):
        sources = [BROKEN.replace('file: string', 'file: string, spawn: any'),
            BROKEN.replace('export function', 'spawn = custom;\nexport function'),
            BROKEN+'consume(spawn);\n',
            BROKEN.replace('  spawn(', '  if (enabled) spawn('),
            BROKEN.replace('  spawn(', '  return; spawn('),
            BROKEN+'eval("patch");\n',
            BROKEN.replace('{ spawn }', '{ type spawn }'),
            BROKEN+'namespace spawn {}\n',
            BROKEN+'for (var spawn of values) {}\n',
            BROKEN.replace('  spawn(', '  sp\\u0061wn('),
            BROKEN.replace('spawn(file,', 'spawn(42,'),
            BROKEN.replace('spawn(file,', 'spawn("",'),
            BROKEN+"process.on('uncaughtException', () => {});\n",
            BROKEN+"process.setUncaughtExceptionCaptureCallback(() => {});\n",
            BROKEN+"EventEmitter.prototype.emit = custom;\n",
            "import domain from 'node:domain';\n"+BROKEN,
        ]
        for source in sources:
            with self.subTest(source=source), tempfile.TemporaryDirectory() as directory:
                result = self.scan(directory, source)
                self.assertTrue(result.has_error, result.matches)
                self.assertFalse(self.hits(result))

    def test_unknown_provider_is_incomplete(self):
        for boundary in ('bundler', 'alias', 'browser', 'pnp', 'loader'):
            with self.subTest(boundary=boundary), tempfile.TemporaryDirectory() as directory:
                entry = project(directory)
                root = Path(directory)
                if boundary == 'bundler':
                    (root/'tsconfig.json').write_text('{"compilerOptions":{"moduleResolution":"bundler"}}')
                elif boundary == 'alias':
                    (root/'tsconfig.json').write_text('{"compilerOptions":{"paths":{"node:child_process":["fake"]}}}')
                elif boundary == 'browser':
                    (root/'package.json').write_text('{"browser":{"child_process":false}}')
                elif boundary == 'pnp':
                    (root/'.pnp.cjs').write_text('')
                env = dict(os.environ)
                if boundary == 'loader':
                    env['NODE_OPTIONS'] = '--import ./custom.mjs'
                with patch.object(os, 'environ', env):
                    result = self.scanner.scan_paths([entry])
                self.assertTrue(result.has_error, result.matches)
                self.assertFalse(self.hits(result))

    def test_source_and_negative_config_mutation_are_incomplete(self):
        from src.cli.node_builtin_context import establish
        for changed in ('source', 'config'):
            with self.subTest(changed=changed), tempfile.TemporaryDirectory() as directory:
                entry = project(directory)
                def mutate(*args, **kwargs):
                    evidence = establish(*args, **kwargs)
                    if changed == 'source':
                        entry.write_text(BROKEN+'\n// changed', encoding='utf8')
                    else:
                        (Path(directory)/'tsconfig.json').write_text('{}', encoding='utf8')
                    return evidence
                with patch('src.cli.child_spawn_failures.establish', side_effect=mutate):
                    result = self.scanner.scan_paths([entry])
                self.assertTrue(result.has_error)
                self.assertFalse(self.hits(result))

    def test_manual_guidance_and_partial_json_retain_independent_finding(self):
        with tempfile.TemporaryDirectory() as directory:
            result = self.scan(directory)
            packet = self.hits(result)[0].diagnostic_packet
            self.assertIn('ChildProcess', packet)
            self.assertIn('No automatic replacement', packet)
            (Path(directory)/'tsconfig.json').write_text('{"compilerOptions":{"moduleResolution":"bundler"}}')
            (Path(directory)/'other.ts').write_text("new Promise(async (resolve,reject)=>{throw new Error('independent');});")
            run = subprocess.run([sys.executable, '-B', str(ROOT/'zeronit.py'), 'scan', directory, '--scope', 'all', '--json'],
                                 capture_output=True, text=True, timeout=60)
            wire = json.loads(run.stdout)
            self.assertEqual(run.returncode, 2, wire)
            self.assertFalse(wire['clean'])
            self.assertTrue(any(m['ruleId'] == 'logic-5-typescript' for m in wire['matches']))
            self.assertFalse(any(m['ruleId'] == RULE for m in wire['matches']))
            self.assertTrue(wire['skippedFiles'])
