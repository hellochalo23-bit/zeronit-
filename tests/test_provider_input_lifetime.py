"""A handled provider error is not cancellation of hidden file inputs."""
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from src.cli.scanner import ZeroNitScanner
from tests.test_provider_ownership import ROOT, RULE, CLEAN as HIDDEN, project

OWNED="""import * as yazl from 'yazl';
import * as fs from 'node:fs';
import { pipeline, finished } from 'node:stream/promises';
export async function archive(source: string, target: string) {
  const metadata = await fs.promises.stat(source);
  const zip = new yazl.ZipFile();
  const transfer = pipeline(zip.outputStream, fs.createWriteStream(target));
  zip.on('error', error => zip.outputStream.destroy(error));
  let input: fs.ReadStream | undefined;
  try {
    zip.addReadStreamLazy('payload.bin', {size: metadata.size, mtime: metadata.mtime, mode: metadata.mode}, callback => {
      input = fs.createReadStream(source);
      input.on('error', error => zip.outputStream.destroy(error));
      callback(null, input);
    });
    zip.end();
    await transfer;
  } finally {
    if (input) {
      input.destroy();
      await finished(input).catch(() => {});
    }
  }
}
"""

# Wrap actual fs factories before importing either helper. error handlers and
# teardown remain the helper's responsibility; the harness just observes FDs.
OBSERVER="""const fs=require('node:fs');
const {pathToFileURL}=require('node:url');
const {syncBuiltinESMExports}=require('node:module');
const inputs=[],outputs=[];
const read=fs.createReadStream,write=fs.createWriteStream;
fs.createReadStream=(...args)=>{const s=read(...args);inputs.push(s);return s;};
fs.createWriteStream=(...args)=>{
  const s=write(...args);outputs.push(s);
  if(process.argv[5]==='write-error'){
    const fail=callback=>callback(Object.assign(new Error('controlled write fault'),{code:'EIO'}));
    s._write=(chunk,encoding,callback)=>fail(callback);
    s._writev=(chunks,callback)=>fail(callback);
  }
  return s;
};
syncBuiltinESMExports();
let settled='pending',error=null,settledAt=null,observed=false;
const guard=setTimeout(observe,7000);
function complete(status,cause){settled=status;error=cause;settledAt=Date.now();setTimeout(observe,500);}
import(pathToFileURL(process.argv[2]).href).then(m=>m.archive(process.argv[3],process.argv[4]))
  .then(()=>complete('resolved',null),e=>complete('rejected',e.code||e.message));
function state(s){let open=false;if(typeof s.fd==='number'){try{fs.fstatSync(s.fd);open=true;}catch{}}
  return {closed:s.closed,destroyed:s.destroyed,fdOpen:open};}
function observe(){
  if(observed)return;observed=true;clearTimeout(guard);
  console.log(JSON.stringify({settled,error,millisecondsAfterSettlement:settledAt===null?null:Date.now()-settledAt,inputs:inputs.map(state),outputs:outputs.map(state)}));
  // Harness cleanup AFTER the observation is not credited to either helper.
  for(const s of [...inputs,...outputs])s.destroy();
  setTimeout(()=>process.exit(0),30);
}
"""


def runtime(root, source, fault):
    root=Path(root)
    entry=project(root,source)
    payload=random.Random(20261228).randbytes(2*1024*1024)
    (root/'input.bin').write_bytes(payload)
    os.utime(root/'input.bin', (1700000000,1700000000))
    observer=root/'observe.cjs';observer.write_text(OBSERVER,encoding='utf-8')
    p=subprocess.run(['node','--disable-warning=ExperimentalWarning',str(observer),str(entry),str(root/'input.bin'),str(root/'output.zip'),fault],capture_output=True,text=True,timeout=10)
    if p.returncode:
        raise AssertionError(p.stderr+p.stdout)
    return json.loads(p.stdout),payload


class ProviderInputLifetime(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scanner=ZeroNitScanner(scope='all')

    def test_handled_emitter_hidden_input_is_detected_by_ordinary_cli(self):
        with tempfile.TemporaryDirectory() as directory:
            entry=project(directory,HIDDEN)
            p=subprocess.run([sys.executable,'-B',str(ROOT/'zeronit.py'),'scan',str(entry),'--scope','all','--json'],cwd=ROOT,capture_output=True,text=True,timeout=60)
            wire=json.loads(p.stdout)
            hits=[m for m in wire.get('matches',[]) if m['ruleId']==RULE]
            self.assertEqual(p.returncode,1,wire)
            self.assertEqual(len(hits),1,wire)
            self.assertEqual(hits[0]['match']['verification']['mechanism'],'hidden-input-after-failed-write')
            self.assertFalse(wire.get('skippedFiles'),wire)

    def test_real_write_failure_leaves_only_hidden_input_open(self):
        for name,source,expected in [('hidden',HIDDEN,1),('owned',OWNED,0)]:
            with self.subTest(name=name),tempfile.TemporaryDirectory() as directory:
                receipt,_=runtime(directory,source,'write-error')
                self.assertEqual(receipt['settled'],'rejected',receipt)
                self.assertEqual(receipt['error'],'EIO',receipt)
                self.assertGreaterEqual(receipt['millisecondsAfterSettlement'],490,receipt)
                self.assertEqual(len(receipt['inputs']),1,receipt)
                self.assertEqual(len(receipt['outputs']),1,receipt)
                self.assertEqual(sum(s['fdOpen'] for s in receipt['inputs']),expected,receipt)
                self.assertTrue(all(s['closed'] and not s['fdOpen'] for s in receipt['outputs']),receipt)

    def test_caller_owned_repair_produces_valid_zip_and_no_finding(self):
        import zipfile
        with tempfile.TemporaryDirectory() as directory:
            receipt,payload=runtime(directory,OWNED,'success')
            self.assertEqual(receipt['settled'],'resolved',receipt)
            self.assertTrue(all(s['closed'] and not s['fdOpen'] for s in receipt['inputs']+receipt['outputs']),receipt)
            with zipfile.ZipFile(Path(directory)/'output.zip') as archive:
                self.assertIsNone(archive.testzip())
                self.assertEqual(archive.read('payload.bin'),payload)
                info=archive.getinfo('payload.bin')
                self.assertEqual(info.file_size,len(payload))
                self.assertEqual(info.external_attr >> 16, (Path(directory)/'input.bin').stat().st_mode & 0xffff)
                # yazl stores Unix modification time in its UT extra field.
                extra=info.extra
                times=[]
                while extra:
                    tag=int.from_bytes(extra[:2],'little')
                    size=int.from_bytes(extra[2:4],'little')
                    data=extra[4:4+size]
                    if tag==0x5455 and data[0]&1:
                        times.append(int.from_bytes(data[1:5],'little'))
                    extra=extra[4+size:]
                self.assertEqual(times,[1700000000])
            result=self.scanner.scan_paths([Path(directory)/'main.ts'])
            self.assertFalse(result.has_error,result.error_message)
            self.assertEqual([m for m in result.matches if m.rule_id==RULE],[])

    def test_unproved_operation_shapes_are_incomplete_without_input_accusation(self):
        cases={
            'extra-effect': HIDDEN.replace('  zip.end();','  inspect();\n  zip.end();'),
            'extra-declaration': HIDDEN.replace('new yazl.ZipFile();','new yazl.ZipFile(), side = inspect();'),
            'return-transfer': HIDDEN.replace('await transfer;','return transfer;'),
            'caught-transfer': HIDDEN.replace('await transfer;','await transfer.catch(() => {});'),
            'try-finally': HIDDEN.replace('  const zip', '  try {\n  const zip').replace('  await transfer;','  await transfer;\n  } finally { inspect(); }'),
            'unknown-entry': HIDDEN.replace("'payload.bin'",'entryName'),
            'reassigned-transfer': HIDDEN.replace('const transfer','let transfer'),
            'aliased-transfer': HIDDEN.replace('  await transfer;','  const other = transfer;\n  await other;'),
            'conditional-input': HIDDEN.replace("  zip.addFile(source, 'payload.bin');", "  if (source) zip.addFile(source, 'payload.bin');"),
            'extra-await': HIDDEN.replace('  zip.end();','  await wait();\n  zip.end();'),
        }
        for name,source in cases.items():
            with self.subTest(name=name),tempfile.TemporaryDirectory() as directory:
                result=self.scanner.scan_paths([project(directory,source)])
                self.assertTrue(result.has_error, (name,result))
                self.assertIn('unverified',result.error_message)
                self.assertFalse([m for m in result.matches if m.rule_id==RULE],result.matches)

    def test_changed_provider_cannot_be_accused_for_input_lifetime(self):
        with tempfile.TemporaryDirectory() as directory:
            entry=project(directory,HIDDEN)
            library=Path(directory)/'node_modules/yazl/index.js'
            library.write_bytes(library.read_bytes()+b'\n// unknown implementation\n')
            result=self.scanner.scan_paths([entry])
            self.assertTrue(result.has_error)
            self.assertIn('provider input identity unverified',result.error_message)
            self.assertFalse([m for m in result.matches if m.rule_id==RULE])

    def test_lifetime_incompleteness_preserves_source_error_finding(self):
        from tests.test_provider_ownership import BROKEN
        second=HIDDEN.split('export async function archive',1)[1]
        source=BROKEN+'\nexport async function other'+second.replace('await transfer;','await transfer.catch(() => {});')
        with tempfile.TemporaryDirectory() as directory:
            result=self.scanner.scan_paths([project(directory,source)])
            self.assertTrue(result.has_error)
            hits=[m for m in result.matches if m.rule_id==RULE]
            self.assertEqual([m.match_data['verification']['mechanism'] for m in hits],['unhandled-provider-error'])

    def test_input_diagnostic_requests_complete_manual_ownership(self):
        from src.cli.provider_input_ownership import diagnostic_rule
        with tempfile.TemporaryDirectory() as directory:
            result=self.scanner.scan_paths([project(directory,HIDDEN)])
            self.assertFalse(result.has_error,result.error_message)
            hit=next(m for m in result.matches if m.rule_id==RULE)
            document=diagnostic_rule({},hit.match_data['verification'])
            self.assertNotIn('after',document['prescribedFix'])
            self.assertIn('await descriptor closure',document['prescribedFix']['guidance'])
            self.assertIn('sufficiently large input',document['causalWhy'])

    def test_supported_names_listeners_and_multiple_inputs(self):
        cases=[HIDDEN.replace('zip', 'bundle'),
               HIDDEN.replace("zip.on('error'", "zip.addListener('error'"),
               HIDDEN.replace('  zip.end();', "  zip.addFile(source, 'second.bin');\n  zip.end();")]
        for source in cases:
            with self.subTest(source=source),tempfile.TemporaryDirectory() as directory:
                result=self.scanner.scan_paths([project(directory,source)])
                self.assertFalse(result.has_error,result.error_message)
                hits=[m for m in result.matches if m.rule_id==RULE]
                self.assertEqual(len(hits),1)
                self.assertEqual(len(hits[0].match_data['verification']['inputLines']),source.count('.addFile('))

    def test_provider_mutation_during_lifetime_analysis_discards_candidate(self):
        from src.cli.provider_identity import establish
        with tempfile.TemporaryDirectory() as directory:
            entry=project(directory,HIDDEN)
            def changed(*args):
                evidence,identity=establish(*args)
                library=Path(directory)/'node_modules/yazl/index.js'
                library.write_bytes(library.read_bytes()+b'\n// graph changed\n')
                return evidence,identity
            with patch('src.cli.provider_input_ownership.establish',side_effect=changed):
                result=self.scanner.scan_paths([entry])
            self.assertTrue(result.has_error)
            self.assertIn('changed during analysis',result.error_message)
            self.assertFalse([m for m in result.matches if m.rule_id==RULE])
