"""Recursive directory producer ownership against the verified ZIP provider."""
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest

from src.cli.scanner import ZeroNitScanner
from tests.test_provider_ownership import ROOT, RULE, project
from tests.test_provider_input_lifetime import OBSERVER

DIRECTORY="""import * as yazl from 'yazl';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { pipeline } from 'node:stream/promises';
export async function archive(source: string, target: string) {
  const zip = new yazl.ZipFile();
  const transfer = pipeline(zip.outputStream, fs.createWriteStream(target));
  zip.on('error', error => zip.outputStream.destroy(error));
  const walk = async (dir: string, relative: string) => {
    const entries = await fs.promises.readdir(dir, { withFileTypes: true });
    for (const entry of entries) {
      const absolute = path.join(dir, entry.name);
      const name = relative ? `${relative}/${entry.name}` : entry.name;
      if (entry.isDirectory())
        await walk(absolute, name);
      else if (entry.isFile())
        zip.addFile(absolute, name);
    }
  };
  await walk(source, '');
  zip.end();
  await transfer;
}
"""

OWNED="""import * as yazl from 'yazl';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { pipeline, finished } from 'node:stream/promises';
export async function archive(source: string, target: string) {
  const zip = new yazl.ZipFile();
  const destination = fs.createWriteStream(target);
  const owned = new Set<import('node:stream').Readable | import('node:stream').Writable>([zip.outputStream, destination]);
  let stopped: Error | undefined;
  function abort(cause: unknown) {
    if (stopped) return;
    stopped = cause instanceof Error ? cause : new Error(String(cause));
    // This exact provider stops entry pumping on its error emitter; no public abort API exists.
    zip.emit('error', stopped);
    for (const stream of owned) stream.destroy(stopped);
  }
  function check() { if (stopped) throw stopped; }
  zip.on('error', abort);
  const transfer = pipeline(zip.outputStream, destination).catch(error => { abort(error); throw error; });
  const generation = (async () => {
    try {
      const walk = async (dir: string, relative: string) => {
        check();
        const entries = await fs.promises.readdir(dir, { withFileTypes: true });
        check();
        for (const entry of entries) {
          check();
          const absolute = path.join(dir, entry.name);
          const name = relative ? `${relative}/${entry.name}` : entry.name;
          if (entry.isDirectory()) await walk(absolute, name);
          else if (entry.isFile()) {
            const metadata = await fs.promises.stat(absolute);
            check();
            zip.addReadStreamLazy(name, {size: metadata.size, mtime: metadata.mtime, mode: metadata.mode}, callback => {
              try {
                check();
                const input = fs.createReadStream(absolute);
                owned.add(input); input.on('error', abort);
                callback(null, input);
              } catch (error) { callback(error); }
            });
          }
        }
      };
      await walk(source, ''); check(); zip.end();
    } catch (error) { abort(error); throw error; }
  })();
  try {
    await Promise.all([transfer, generation]);
  } catch (error) {
    abort(error);
    await Promise.allSettled([transfer, generation]);
    await Promise.allSettled([...owned].map(stream => finished(stream, {cleanup: true})));
    throw stopped;
  }
}
"""

DIRECTORY_OBSERVER=OBSERVER.replace("process.argv[5]==='write-error'", "['write-error','write-during-walk'].includes(process.argv[5])").replace(
    'for(const s of [...inputs,...outputs])s.destroy();',
    '// Exit after observation; OS process cleanup is not credited to the helper.'
)+"""
const path=require('node:path');
const readdir=fs.promises.readdir;
fs.promises.readdir=async(...args)=>{
  if(process.argv[5]==='write-during-walk' && args[0].endsWith(path.sep+'slow'))
    await new Promise(resolve=>setTimeout(resolve,200));
  return readdir(...args);
};
// Observe fatal rejection origin without intercepting it or keeping the process alive.
process.on('uncaughtExceptionMonitor',(error,origin)=>{
  console.log(JSON.stringify({event:'uncaught',origin,error:error.code||error.message,inputs:inputs.map(state),outputs:outputs.map(state)}));
});
"""


def observe(root, source, fault):
    root=Path(root)
    entry=project(root,source)
    leaf=root/'input'/'deep'/'leaf'
    leaf.mkdir(parents=True)
    payload=random.Random(20261228).randbytes(2*1024*1024)
    files={'deep/leaf/a.bin':payload,'deep/leaf/b.txt':b'folder archive control\n'}
    for relative,data in files.items():
        file=root/'input'/relative
        file.write_bytes(data)
        os.utime(file,(1700000000,1700000000))
    if fault=='write-during-walk': (root/'input'/'slow').mkdir()
    observer=root/'observe.cjs';observer.write_text(DIRECTORY_OBSERVER,encoding='utf8')
    source_dir=root/('missing' if fault=='walk-error' else 'input')
    p=subprocess.run(['node','--disable-warning=ExperimentalWarning',str(observer),str(entry),str(source_dir),str(root/'output.zip'),fault],capture_output=True,text=True,timeout=10)
    return p,files


def runtime(root, source, fault):
    p,files=observe(root,source,fault)
    if p.returncode:
        raise AssertionError(p.stderr+p.stdout)
    return json.loads(p.stdout),files


class ProviderDirectoryLifetime(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scanner=ZeroNitScanner(scope='all')

    def test_recursive_hidden_input_is_detected_by_ordinary_cli(self):
        with tempfile.TemporaryDirectory() as directory:
            entry=project(directory,DIRECTORY)
            p=subprocess.run([sys.executable,'-B',str(ROOT/'zeronit.py'),'scan',str(entry),'--scope','all','--json'],cwd=ROOT,capture_output=True,text=True,timeout=60)
            wire=json.loads(p.stdout)
            self.assertEqual(p.returncode,1,wire)
            hits=[m for m in wire.get('matches',[]) if m['ruleId']==RULE]
            self.assertEqual(len(hits),1,wire)
            self.assertEqual(hits[0]['match']['verification']['operation'],'recursive-directory-await')
            self.assertIn('unobserved-transfer-during-walk',hits[0]['match']['verification']['additionalFailurePaths'])
            self.assertIn('Observe traversal and transfer failures together',hits[0]['packet'])
            self.assertFalse(wire.get('skippedFiles'),wire)

    def test_directory_write_failure_retains_an_actual_input_descriptor(self):
        with tempfile.TemporaryDirectory() as directory:
            receipt,_=runtime(directory,DIRECTORY,'write-error')
            self.assertEqual(receipt['settled'],'rejected',receipt)
            self.assertEqual(receipt['error'],'EIO',receipt)
            self.assertGreaterEqual(receipt['millisecondsAfterSettlement'],490,receipt)
            self.assertTrue(any(s['fdOpen'] for s in receipt['inputs']),receipt)
            self.assertTrue(all(s['closed'] and not s['fdOpen'] for s in receipt['outputs']),receipt)

    def test_caller_owned_repair_closes_after_write_and_walk_failures(self):
        for fault in ['write-error','walk-error','write-during-walk']:
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                receipt,_=runtime(directory,OWNED,fault)
                self.assertEqual(receipt['settled'],'rejected',receipt)
                self.assertEqual(receipt['error'],'ENOENT' if fault=='walk-error' else 'EIO',receipt)
                self.assertEqual(len(receipt['outputs']),1,receipt)
                if fault!='walk-error':self.assertTrue(receipt['inputs'],receipt)
                self.assertGreaterEqual(receipt['millisecondsAfterSettlement'],490)
                self.assertTrue(all(s['closed'] and not s['fdOpen'] for s in receipt['inputs']+receipt['outputs']),receipt)

    def test_caller_owned_success_preserves_nested_files_and_metadata(self):
        import zipfile
        with tempfile.TemporaryDirectory() as directory:
            receipt,files=runtime(directory,OWNED,'success')
            self.assertEqual(receipt['settled'],'resolved',receipt)
            self.assertTrue(all(s['closed'] and not s['fdOpen'] for s in receipt['inputs']+receipt['outputs']),receipt)
            with zipfile.ZipFile(Path(directory)/'output.zip') as archive:
                self.assertEqual(set(archive.namelist()),set(files))
                self.assertIsNone(archive.testzip())
                for name,data in files.items():
                    self.assertEqual(archive.read(name),data)
                    info=archive.getinfo(name)
                    self.assertEqual(info.file_size,len(data))
                    self.assertEqual(info.external_attr>>16,(Path(directory)/'input'/name).stat().st_mode&0xffff)
                    times=[];extra=info.extra
                    while extra:
                        tag=int.from_bytes(extra[:2],'little');size=int.from_bytes(extra[2:4],'little');part=extra[4:4+size]
                        if tag==0x5455 and part[0]&1: times.append(int.from_bytes(part[1:5],'little'))
                        extra=extra[4+size:]
                    self.assertEqual(times,[1700000000])
            result=self.scanner.scan_paths([Path(directory)/'main.ts'])
            self.assertFalse(result.has_error,result.error_message)
            self.assertFalse([m for m in result.matches if m.rule_id==RULE])

    def test_failed_walk_leaves_original_destination_open(self):
        with tempfile.TemporaryDirectory() as directory:
            receipt,_=runtime(directory,DIRECTORY,'walk-error')
            self.assertEqual(receipt['settled'],'rejected',receipt)
            self.assertEqual(receipt['error'],'ENOENT',receipt)
            self.assertTrue(any(s['fdOpen'] for s in receipt['outputs']),receipt)

    def test_early_write_rejection_is_fatal_only_in_original(self):
        with tempfile.TemporaryDirectory() as directory:
            p,_=observe(directory,DIRECTORY,'write-during-walk')
            self.assertNotEqual(p.returncode,0,p.stdout+p.stderr)
            receipt=json.loads(p.stdout)
            self.assertEqual(receipt['origin'],'unhandledRejection',receipt)
            self.assertEqual(receipt['error'],'EIO',receipt)

    def test_ambiguous_walkers_are_unverified_without_accusation(self):
        cases={
            'extra-walker-effect': DIRECTORY.replace('    const entries', '    inspect();\n    const entries'),
            'extra-loop-effect': DIRECTORY.replace('      const absolute', '      inspect();\n      const absolute'),
            'extra-option': DIRECTORY.replace('withFileTypes: true','withFileTypes: true, encoding: encoding'),
            'not-dirents': DIRECTORY.replace('withFileTypes: true','withFileTypes: false'),
            'unknown-entries': DIRECTORY.replace('await fs.promises.readdir(dir, { withFileTypes: true })','customEntries'),
            'unawaited-recursion': DIRECTORY.replace('await walk(absolute, name)','walk(absolute, name)'),
            'unawaited-producer': DIRECTORY.replace("await walk(source, '')", "walk(source, '')"),
            'wrong-recursion': DIRECTORY.replace('walk(absolute, name)','walk(dir, name)'),
            'wrong-file': DIRECTORY.replace('zip.addFile(absolute, name)','zip.addFile(source, name)'),
            'wrong-entry': DIRECTORY.replace('zip.addFile(absolute, name)','zip.addFile(absolute, relative)'),
            'flattened-names': DIRECTORY.replace('`${relative}/${entry.name}`','entry.name'),
            'unknown-prefix': DIRECTORY.replace("walk(source, '')", "walk(source, prefix)"),
            'custom-path': DIRECTORY.replace("'node:path'", "'custom-path'"),
            'escaped-path': DIRECTORY.replace('export async function', 'inspect(path);\nexport async function'),
            'reassigned-path': DIRECTORY.replace('export async function', 'path.join = replacement;\nexport async function'),
            'binding-collision': DIRECTORY.replace('entry','dir'),
            'extra-owner-effect': DIRECTORY.replace('  zip.end();','  inspect();\n  zip.end();'),
            'conditional-owner': DIRECTORY.replace("  await walk(source, '');", "  if (source) await walk(source, '');"),
            'wrong-directory-test': DIRECTORY.replace('entry.isDirectory()','entry.isFile()'),
            'wrong-file-test': DIRECTORY.replace('else if (entry.isFile())','else if (entry.isDirectory())'),
            'for-in': DIRECTORY.replace('entry of entries','entry in entries'),
            'mutable-walker': DIRECTORY.replace('const walk','let walk'),
            'mutable-entry-list': DIRECTORY.replace('const entries','let entries'),
            'sync-walker': DIRECTORY.replace('const walk = async','const walk ='),
            'function-scoped-loop': DIRECTORY.replace('const entry of entries','var entry of entries'),
            'nested-owner': DIRECTORY.replace('export async function archive','function outer() {\nasync function archive')+'\n}',
            'sync-owner': DIRECTORY.replace('export async function archive','export function archive'),
            'extra-comma-effect': DIRECTORY.replace('withFileTypes: true });','withFileTypes: true }), effect = inspect();'),
        }
        for name,source in cases.items():
            with self.subTest(name=name),tempfile.TemporaryDirectory() as directory:
                result=self.scanner.scan_paths([project(directory,source)])
                self.assertTrue(result.has_error,(name,result))
                self.assertIn('unverified',result.error_message)
                self.assertFalse([m for m in result.matches if m.rule_id==RULE],result.matches)

    def test_renamed_bindings_and_default_node_imports(self):
        cases=[DIRECTORY.replace('walk','visit').replace('entry','item').replace('relative','prefix').replace('absolute','filename'),
               DIRECTORY.replace("import * as fs from 'node:fs'", "import fs from 'fs'").replace("import * as path from 'node:path'", "import path from 'path'"),
               DIRECTORY.replace('    const entries','    // Full structural evidence survives comments.\n    const entries')]
        for source in cases:
            with self.subTest(source=source),tempfile.TemporaryDirectory() as directory:
                result=self.scanner.scan_paths([project(directory,source)])
                self.assertFalse(result.has_error,result.error_message)
                hits=[m for m in result.matches if m.rule_id==RULE]
                self.assertEqual(len(hits),1)
                self.assertEqual(hits[0].match_data['verification']['operation'],'recursive-directory-await')
