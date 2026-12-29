"""Failure ownership for discarded Node readFile fulfillment-only chains."""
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
RULE = 'ca-4-floating-promise-typescript'
STAGE = 'node-read-chain-failure-ownership'
BROKEN = """import fs from 'node:fs';
export function intercept(file: string, fulfill: (data: Buffer) => Promise<void>) {
  fs.promises.readFile(file).then(buffer => {
    fulfill(buffer).catch(() => {});
  });
}
"""
REPAIRED = BROKEN.replace('  });', "  }).catch(error => { console.log(JSON.stringify({handled: error.code})); });")
OBSERVER = """const {pathToFileURL}=require('node:url');
process.on('uncaughtExceptionMonitor',(error,origin)=>console.log(JSON.stringify({origin,code:error.code})));
import(pathToFileURL(process.argv[2]).href).then(module=>{
  module.intercept(process.argv[3],async buffer=>console.log(JSON.stringify({data:buffer.toString('base64')})));
  setTimeout(()=>console.log(JSON.stringify({settled:true})),100);
});
"""


def project(directory, source=BROKEN):
    root = Path(directory)
    (root/'package.json').write_text('{"type":"module","private":true}', encoding='utf8')
    entry = root/'main.ts'
    entry.write_text(source, encoding='utf8')
    return entry


class ReadChainFailures(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scanner = ZeroNitScanner(scope='all')

    def scan(self, directory, source=BROKEN):
        return self.scanner.scan_paths([project(directory, source)])

    def hits(self, result):
        return [m for m in result.matches if m.match_data.get('verification', {}).get('stage') == STAGE]

    def test_ordinary_cli_detects_read_failure_despite_inner_catch(self):
        with tempfile.TemporaryDirectory() as directory:
            entry = project(directory)
            run = subprocess.run([sys.executable, '-B', str(ROOT/'zeronit.py'), 'scan', str(entry),
                                  '--scope', 'all', '--json'], cwd=ROOT, capture_output=True, text=True, timeout=60)
            wire = json.loads(run.stdout)
            self.assertEqual(run.returncode, 1, wire)
            hits = [m for m in wire['matches'] if m['match'].get('verification', {}).get('stage') == STAGE]
            self.assertEqual(len(hits), 1, wire)
            self.assertEqual(hits[0]['ruleId'], RULE)
            self.assertEqual(hits[0]['match']['range']['start']['line'], 2)
            self.assertFalse(wire.get('skippedFiles'), wire)

    def test_real_missing_file_rejection_and_repair_preserve_payload(self):
        for source in (BROKEN, REPAIRED):
            for exists in (False, True):
                with self.subTest(repaired=source == REPAIRED, exists=exists), tempfile.TemporaryDirectory() as directory:
                    entry = project(directory, source)
                    observer = Path(directory)/'observe.cjs'
                    observer.write_text(OBSERVER, encoding='utf8')
                    target = Path(directory)/'asset.bin'
                    if exists:
                        target.write_bytes(b'\x00recorder\xff')
                    run = subprocess.run(['node', '--unhandled-rejections=strict', '--disable-warning=ExperimentalWarning',
                                          str(observer), str(entry), str(target)], capture_output=True, text=True, timeout=5)
                    events = [json.loads(line) for line in run.stdout.splitlines()]
                    if source == BROKEN and not exists:
                        self.assertEqual(run.returncode, 1, run.stdout+run.stderr)
                        self.assertIn({'origin': 'unhandledRejection', 'code': 'ENOENT'}, events)
                    else:
                        self.assertEqual(run.returncode, 0, run.stdout+run.stderr)
                        self.assertIn({'settled': True}, events)
                        self.assertIn({'data': 'AHJlY29yZGVy/w=='} if exists else {'handled': 'ENOENT'}, events)

    def test_preserved_upstream_callback_and_outer_catch_repair(self):
        callback = (ROOT/'tests/fixtures/read_chains/recorder-callback.txt').read_text(encoding='utf8')
        repaired = callback.replace('        });', '''        }).catch(error => {
          console.log(JSON.stringify({handled: error.code}));
          route.fulfill({status: 404, body: 'Recorder asset unavailable'}).catch(() => {});
        });''', 1)
        wrapper = """import fs from 'node:fs';
import path from 'node:path';
const libPath = () => process.argv[2];
const mime = {getType: () => null};
process.on('uncaughtExceptionMonitor',(error,origin)=>console.log(JSON.stringify({origin,code:error.code})));
const route = {request:()=>({url:()=> 'https://playwright/index.html'}),
  fulfill:async payload=>console.log(JSON.stringify(payload)), continue:async()=>{}};
const interceptor = CALLBACK;
interceptor(route);
setTimeout(()=>{},100);
"""
        for text in (callback, repaired):
            for exists in (False, True):
                with self.subTest(repaired=text == repaired, exists=exists), tempfile.TemporaryDirectory() as directory:
                    entry = project(directory, wrapper.replace('CALLBACK', text))
                    if exists:
                        (Path(directory)/'index.html').write_bytes(b'<html>recorder asset</html>')
                    result = self.scanner.scan_paths([entry])
                    self.assertFalse(result.has_error, result.error_message)
                    self.assertEqual(len(self.hits(result)), int(text == callback))
                    run = subprocess.run(['node', '--unhandled-rejections=strict', '--disable-warning=ExperimentalWarning',
                                          str(entry), str(directory)], capture_output=True, text=True, timeout=5)
                    events = [json.loads(line) for line in run.stdout.splitlines()]
                    if text == callback and not exists:
                        self.assertEqual(run.returncode, 1, run.stdout+run.stderr)
                        self.assertIn({'origin': 'unhandledRejection', 'code': 'ENOENT'}, events)
                    else:
                        self.assertEqual(run.returncode, 0, run.stdout+run.stderr)
                        response = next(e for e in events if 'status' in e)
                        self.assertEqual(response['status'], 200 if exists else 404)
                        if exists:
                            self.assertEqual(response['body'], 'PGh0bWw+cmVjb3JkZXIgYXNzZXQ8L2h0bWw+')
                            self.assertEqual(response['headers'], [{'name': 'Content-Type', 'value': 'application/octet-stream'}])
                            self.assertTrue(response['isBase64'])
                        else:
                            self.assertIn({'handled': 'ENOENT'}, events)

    def test_large_source_keeps_the_read_chain_finding(self):
        source = BROKEN + '\n'.join(f'function unrelated{i}(x: number): number {{ return x + {i}; }}' for i in range(3300))
        self.assertGreater(len(source.encode()), 200_000)
        with tempfile.TemporaryDirectory() as directory:
            entry = project(directory, source)
            run = subprocess.run([sys.executable, '-B', str(ROOT/'zeronit.py'), 'scan', str(entry), '--scope', 'all', '--json'],
                                 cwd=ROOT, capture_output=True, text=True, timeout=90)
            wire = json.loads(run.stdout)
            self.assertEqual(run.returncode, 1, wire)
            hits = [m for m in wire['matches'] if m['match'].get('verification', {}).get('stage') == STAGE]
            self.assertEqual(len(hits), 1, wire)
            self.assertFalse(wire.get('skippedFiles'), wire)

    def test_import_forms_aliases_comments_and_sync_try(self):
        variants = [BROKEN,
                    BROKEN.replace('import fs from', 'import * as fs from'),
                    BROKEN.replace("import fs from 'node:fs';", "import {readFile} from 'fs/promises';").replace('fs.promises.readFile', 'readFile'),
                    BROKEN.replace("import fs from 'node:fs';", "import {readFile as load} from 'node:fs/promises';").replace('fs.promises.readFile', 'load'),
                    BROKEN.replace("import fs from 'node:fs';", "import * as files from 'node:fs/promises';").replace('fs.promises.readFile', 'files.readFile'),
                    BROKEN.replace('node:fs', 'fs'),
                    BROKEN.replace('fs', 'storage'),
                    BROKEN.replace('  fs.promises', '  // file read ownership\n  fs.promises'),
                    BROKEN.replace('  fs.promises', '  try { fs.promises').replace('  });', '  }); } catch (error) {}'),
                    BROKEN.replace('readFile(file)', "readFile('asset.bin')"),
                    BROKEN.replace("import fs from 'node:fs';", "import {readFile as format} from 'node:fs/promises';").replace('fs.promises.readFile', 'format'),
                    BROKEN.replace('.then(buffer', ' /* between */ . then(buffer')]
        # Rename the binding while retaining the genuine module specifier.
        variants[6] = variants[6].replace('node:storage', 'node:fs')
        for source in variants:
            with self.subTest(source=source), tempfile.TemporaryDirectory() as directory:
                result = self.scan(directory, source)
                self.assertFalse(result.has_error, result.error_message)
                self.assertEqual(len(self.hits(result)), 1, result.matches)

    def test_handled_joined_and_unrelated_shapes_are_quiet(self):
        variants = [REPAIRED,
                    BROKEN.replace('.then(buffer =>', '.then(buffer =>').replace('  });', '  }, error => {});'),
                    BROKEN.replace('  fs.promises', '  return fs.promises'),
                    BROKEN.replace('export function', 'export async function').replace('  fs.promises', '  await fs.promises'),
                    BROKEN.replace('  fs.promises', '  void fs.promises'),
                    BROKEN.replace('node:fs', 'custom-files'),
                    BROKEN.replace('.then(buffer =>', '.catch(buffer =>'),
                    BROKEN.replace('readFile', 'writeFile'),
                    BROKEN.replace('  fs.promises', '  const pending = fs.promises'),
                    BROKEN.replace('  fs.promises', '  Promise.allSettled([fs.promises').replace('  });', '  })]);'),
                    "import fs from 'node:fs'; fs.readFile('x', () => {});",
                    "// readFile then\nconst text = 'readFile(x).then(cb);';"]
        for source in variants:
            with self.subTest(source=source), tempfile.TemporaryDirectory() as directory:
                result = self.scan(directory, source)
                self.assertFalse(result.has_error, result.error_message)
                self.assertFalse(self.hits(result), result.matches)

    def test_shadow_mutation_escape_and_dynamic_identity_are_unverified(self):
        variants = [BROKEN+'\nfunction other(fs: any) {}',
                    BROKEN+'\nfs.promises.readFile = other;',
                    BROKEN+'\ninspect(fs);',
                    BROKEN+'\ninspect(fs.promises);',
                    BROKEN+'\ninspect(fs.promises.readFile);',
                    BROKEN+'\nconst p = fs.promises; p.readFile = other;',
                    BROKEN+'\nfor (const fs of things) {}',
                    BROKEN+'\nnamespace fs { export const value = 1; }',
                    BROKEN+'\nenum fs { value }',
                    BROKEN+'\ntype fs = string;',
                    BROKEN+'\neval(source);',
                    BROKEN.replace('  fs.promises', '  return;\n  fs.promises'),
                    BROKEN.replace('  fs.promises', '  if (false) fs.promises'),
                    BROKEN.replace('  fs.promises', '  for (;;) { fs.promises').replace('  });', '  }); }'),
                    "import fs from 'node:fs'; throw new Error('stop'); fs.promises.readFile('asset').then(buffer => {});",
                    BROKEN.replace('fs.promises.readFile', '\\u0066s.promises.readFile'),
                    BROKEN.replace("import fs from 'node:fs';", "import type fs from 'node:fs';")]
        for source in variants:
            with self.subTest(source=source), tempfile.TemporaryDirectory() as directory:
                result = self.scan(directory, source)
                self.assertTrue(result.has_error, result.error_message)
                self.assertFalse(self.hits(result), result.matches)

    def test_provider_config_and_loader_boundaries(self):
        for module in ('fs', 'node:fs', 'fs/promises', 'node:fs/promises'):
            with self.subTest(module=module), tempfile.TemporaryDirectory() as directory:
                entry = project(directory)
                (Path(directory)/'tsconfig.json').write_text(json.dumps({'compilerOptions': {'paths': {module: ['./fake.ts']}}}), encoding='utf8')
                result = self.scanner.scan_paths([entry])
                self.assertTrue(result.has_error)
                self.assertFalse(self.hits(result))
        for boundary in ('bundler', 'browser', 'loader', 'pnp'):
            with self.subTest(boundary=boundary), tempfile.TemporaryDirectory() as directory:
                entry = project(directory)
                if boundary == 'bundler':
                    (Path(directory)/'tsconfig.json').write_text('{"compilerOptions":{"moduleResolution":"bundler"}}', encoding='utf8')
                elif boundary == 'browser':
                    (Path(directory)/'package.json').write_text('{"type":"module","browser":{"fs":"./fake.ts"}}', encoding='utf8')
                elif boundary == 'pnp':
                    (Path(directory)/'.pnp.cjs').write_text('', encoding='utf8')
                environment = dict(os.environ, NODE_OPTIONS='--import ./loader.mjs') if boundary == 'loader' else dict(os.environ)
                with patch.object(os, 'environ', environment):
                    result = self.scanner.scan_paths([entry])
                self.assertTrue(result.has_error, result.error_message)
                self.assertFalse(self.hits(result))
                if boundary == 'bundler':
                    self.assertIn('readFile.then candidate at line 3', result.error_message)

    def test_changed_source_and_negative_config_receipts(self):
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
                with patch('src.cli.read_chain_failures.establish', side_effect=mutate):
                    result = self.scanner.scan_paths([entry])
                self.assertTrue(result.has_error)
                self.assertFalse(self.hits(result))

    def test_manual_diagnostic_and_partial_json_keep_independent_findings(self):
        with tempfile.TemporaryDirectory() as directory:
            result = self.scan(directory)
            packet = self.hits(result)[0].diagnostic_packet
            self.assertIn('fulfillment callback cannot observe a failed read', packet)
            self.assertIn('entire read chain', packet)
            self.assertIn('No automatic replacement', packet)
            (Path(directory)/'tsconfig.json').write_text('{"compilerOptions":{"moduleResolution":"bundler"}}', encoding='utf8')
            (Path(directory)/'other.ts').write_text("new Promise(async (resolve, reject) => { throw new Error('independent'); });", encoding='utf8')
            run = subprocess.run([sys.executable, '-B', str(ROOT/'zeronit.py'), 'scan', str(directory), '--scope', 'all', '--json'],
                                 cwd=ROOT, capture_output=True, text=True, timeout=60)
            wire = json.loads(run.stdout)
            self.assertEqual(run.returncode, 2, wire)
            self.assertFalse(wire['clean'])
            self.assertTrue(any(m['ruleId'] == 'logic-5-typescript' for m in wire['matches']))
            self.assertTrue(wire['skippedFiles'])
