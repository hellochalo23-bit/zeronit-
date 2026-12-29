"""Provider identity and real error ownership, through normal scanner/CLI routes."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from src.cli.scanner import ZeroNitScanner

ROOT=Path(__file__).resolve().parents[1]
FIXTURES=ROOT/'tests/fixtures/provider_ownership'
RULE='leak-4-stream-backpressure-typescript'
BROKEN="""import * as yazl from 'yazl';
import * as fs from 'node:fs';
import { pipeline } from 'node:stream/promises';
export async function archive(source: string, target: string) {
  const zip = new yazl.ZipFile();
  const transfer = pipeline(zip.outputStream, fs.createWriteStream(target));
  zip.addFile(source, 'payload.bin');
  zip.end();
  await transfer;
}
"""
CLEAN=BROKEN.replace('  zip.addFile',"  zip.on('error', error => zip.outputStream.destroy(error));\n  zip.addFile")


def project(root, source=BROKEN):
    root=Path(root)
    (root/'package.json').write_text(json.dumps({'name':'provider-control','private':True,'type':'module','dependencies':{'yazl':'3.3.1'}}),encoding='utf-8')
    mapping={'yazl-index.txt':'yazl/index.js','yazl-package.txt':'yazl/package.json','crc-index.txt':'buffer-crc32/dist/index.cjs','crc-package.txt':'buffer-crc32/package.json'}
    for name,path in mapping.items():
        dest=root/'node_modules'/path
        dest.parent.mkdir(parents=True,exist_ok=True)
        dest.write_bytes((FIXTURES/name).read_bytes())
    entry=root/'main.ts';entry.write_text(source,encoding='utf-8')
    return entry


class ProviderOwnership(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scanner=ZeroNitScanner(scope='all')

    def test_missing_emitter_handler_is_detected_by_ordinary_cli(self):
        with tempfile.TemporaryDirectory() as directory:
            entry=project(directory)
            p=subprocess.run([sys.executable,'-B',str(ROOT/'zeronit.py'),'scan',str(entry),'--scope','all','--json'],cwd=ROOT,capture_output=True,text=True,timeout=60)
            wire=json.loads(p.stdout)
            hits=[m for m in wire.get('matches',[]) if m['ruleId']==RULE]
            self.assertEqual(p.returncode,1,wire)
            self.assertEqual(len(hits),1,wire)
            self.assertEqual(hits[0]['match']['verification']['stage'],'provider-stream-error-ownership')
            self.assertFalse(wire.get('skippedFiles'),wire)

    def test_source_error_handler_is_not_a_missing_handler(self):
        with tempfile.TemporaryDirectory() as directory:
            entry=project(directory,CLEAN)
            result=self.scanner.scan_paths([entry])
            self.assertFalse(result.has_error,result.error_message)
            hits=[m for m in result.matches if m.rule_id==RULE]
            self.assertEqual([m.match_data['verification']['mechanism'] for m in hits],['hidden-input-after-failed-write'])

    def test_changed_provider_is_explicitly_unverified_not_a_defect(self):
        with tempfile.TemporaryDirectory() as directory:
            entry=project(directory)
            library=Path(directory)/'node_modules/yazl/index.js'
            library.write_bytes(library.read_bytes()+b'\n// replaced implementation\n')
            result=self.scanner.scan_paths([entry])
            self.assertFalse([m for m in result.matches if m.rule_id==RULE])
            self.assertTrue(result.has_error)
            self.assertIn('provider',str(result.skipped_files).lower())

    def test_bindings_and_nonowners_remain_distinct(self):
        cases={
            'namespace alias':(BROKEN.replace('as yazl','as archiveLib').replace('yazl.','archiveLib.'),1),
            'named constructor':(BROKEN.replace("import * as yazl from 'yazl';","import { ZipFile as Archive } from 'yazl';").replace('yazl.ZipFile','Archive'),1),
            'default constructor':(BROKEN.replace('import * as yazl','import yazl'),1),
            'pipeline alias':(BROKEN.replace('{ pipeline }','{ pipeline as transferZip }').replace('= pipeline(', '= transferZip('),1),
            'nested input':(BROKEN.replace("  zip.addFile(source, 'payload.bin');","  const walk = async (input: string) => { zip.addFile(input, 'payload.bin'); };\n  await walk(source);"),1),
            'repeated unrelated name':(BROKEN+'\nfunction other() { const zip = {}; }\n',1),
            'shadowed provider':(BROKEN.replace('target: string)', 'target: string, yazl: any)'),0),
            'type-only provider':(BROKEN.replace('import * as yazl','import type * as yazl'),0),
            'wrong module':(BROKEN.replace("from 'yazl'", "from './custom'"),0),
            'pipeline shadow':(BROKEN.replace('target: string)', 'target: string, pipeline: any)'),2),
            'receiver shadow':(BROKEN.replace('  zip.addFile',"  function other(zip: any) { zip.addFile('a', 'b'); }\n  zip.addFile"),2),
            'receiver escape':(BROKEN.replace('  zip.addFile','  register(zip);\n  zip.addFile'),2),
            'constructor mutation':(BROKEN.replace('export async', 'yazl.ZipFile = Replacement;\nexport async'),2),
            'factory namespace escape':(BROKEN.replace('  zip.addFile','  const alias = fs;\n  zip.addFile'),2),
            'pipeline function escape':(BROKEN.replace('  zip.addFile','  const alias = pipeline;\n  zip.addFile'),2),
            'wrong cleanup':(BROKEN.replace('  zip.addFile',"  zip.on('error', error => other.destroy(error));\n  zip.addFile"),2),
            'reject-only handler':(BROKEN.replace('  zip.addFile',"  zip.on('error', error => reject(error));\n  zip.addFile"),2),
            'dynamic event':(BROKEN.replace('  zip.addFile',"  zip.on(eventName, handler);\n  zip.addFile"),2),
            'conditional bridge':(CLEAN.replace("  zip.on('error'", "  if (flag) zip.on('error'"),2),
            'once-only bridge':(CLEAN.replace("zip.on('error'", "zip.once('error'"),2),
            'await before bridge':(CLEAN.replace("  zip.on('error'", "  await pause();\n  zip.on('error'"),2),
            'return before bridge':(BROKEN.replace("  zip.addFile(source, 'payload.bin');\n  zip.end();\n  await transfer;", "  addInput();\n  return transfer;\n  zip.on('error', error => zip.outputStream.destroy(error));\n  function addInput() { zip.addFile(source, 'payload.bin'); zip.end(); }"),2),
            'opaque call before bridge':(CLEAN.replace("  zip.on('error'", "  work();\n  zip.on('error'"),2),
            'named function shadow':(BROKEN.replace('  zip.addFile','  const other = function pipeline() {};\n  zip.addFile'),2),
            'escaped identifier':(BROKEN.replace('const zip =',r'const z\u0069p ='),2),
            'invalid input type':(BROKEN.replace("zip.addFile(source,", "zip.addFile(null,"),2),
            'unknown input type':(BROKEN.replace('source: string', 'source: any'),2),
            'invalid ZIP entry':(BROKEN.replace("'payload.bin'", "'../payload.bin'"),2),
            'invalid output type':(BROKEN.replace('fs.createWriteStream(target)', 'fs.createWriteStream(null)'),2),
            'custom output options':(BROKEN.replace('fs.createWriteStream(target)', 'fs.createWriteStream(target, {fd: descriptor})'),2),
            'literal input':(BROKEN.replace("zip.addFile(source,", "zip.addFile('input.bin',"),1),
            'input before declaration':(BROKEN.replace("zip.addFile(source, 'payload.bin');", "zip.addFile(input, 'payload.bin');\n  const input = 'file.bin';"),2),
            'entry before declaration':(BROKEN.replace("zip.addFile(source, 'payload.bin');", "zip.addFile(source, entry);\n  const entry = 'file.bin';"),2),
            'invalid const entry':(BROKEN.replace("zip.addFile(source, 'payload.bin');", "const entry = null;\n  zip.addFile(source, entry);"),2),
            'input reassignment':(BROKEN.replace('  zip.addFile', '  source = null as any;\n  zip.addFile'),2),
            'output reassignment':(BROKEN.replace('  const zip =', '  target = null as any;\n  const zip ='),2),
            'path join input':(("import * as path from 'node:path';\n"+BROKEN).replace("zip.addFile(source,", "zip.addFile(path.join(source, 'data'),"),1),
            'path namespace alias':(("import * as path from 'node:path';\n"+BROKEN).replace('  zip.addFile', "  const alias = path.posix;\n  alias.join = () => null;\n  zip.addFile").replace("zip.addFile(source,", "zip.addFile(path.join(source, 'data'),"),2),
            'end before input':(BROKEN.replace("  zip.addFile(source, 'payload.bin');\n  zip.end();", "  zip.end();\n  zip.addFile(source, 'payload.bin');"),2),
        }
        for name,(source,expected) in cases.items():
            with self.subTest(name=name),tempfile.TemporaryDirectory() as directory:
                result=self.scanner.scan_paths([project(directory,source)])
                self.assertEqual(result.exit_code,expected,result.error_message)
                self.assertEqual(len([m for m in result.matches if m.rule_id==RULE]),int(expected==1))

    def test_alias_inheritance_workspace_and_nearest_package_are_unverified(self):
        for kind in ('paths','inherited paths','missing extends','cyclic extends','workspace','browser','nearest replacement','file shadow','missing library','bundler'):
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as directory:
                root=Path(directory);entry=project(root)
                if kind=='paths': (root/'tsconfig.json').write_text('{"compilerOptions":{"paths":{"yazl":["./owned"]}}}')
                elif kind=='inherited paths':
                    (root/'tsconfig.json').write_text('{"extends":"./base.json"}')
                    (root/'base.json').write_text('{/*comment*/"compilerOptions":{"paths":{"yaz*":["./owned"]},},}')
                elif kind=='missing extends': (root/'tsconfig.json').write_text('{"extends":"./missing.json"}')
                elif kind=='cyclic extends': (root/'tsconfig.json').write_text('{"extends":"./tsconfig.json"}')
                elif kind in ('workspace','browser'):
                    package=json.loads((root/'package.json').read_text())
                    package['workspaces' if kind=='workspace' else 'browser']=['packages/*'] if kind=='workspace' else './client.js'
                    (root/'package.json').write_text(json.dumps(package))
                elif kind=='nearest replacement':
                    nested=root/'src';nested.mkdir();entry=nested/'main.ts';entry.write_text(BROKEN)
                    replacement=nested/'node_modules/yazl';replacement.mkdir(parents=True)
                    (replacement/'index.js').write_text('exports.ZipFile = class {};')
                elif kind=='missing library': (root/'node_modules/yazl/index.js').unlink()
                elif kind=='file shadow': (root/'node_modules/yazl.js').write_text('exports.ZipFile = class {};')
                elif kind=='bundler': (root/'tsconfig.json').write_text('{"compilerOptions":{"moduleResolution":"Bundler"}}')
                result=self.scanner.scan_paths([entry])
                self.assertEqual(result.exit_code,2,result.error_message)
                self.assertFalse([m for m in result.matches if m.rule_id==RULE])
                self.assertIn('unverified',str(result.skipped_files).lower())

    def test_native_runtime_source_failure_and_direct_bridge(self):
        if shutil.which('node') is None:
            self.fail('Node is required for provider runtime verification')
        for source,expected in ((BROKEN,1),(CLEAN,0)):
            with self.subTest(expected=expected),tempfile.TemporaryDirectory() as directory:
                root=Path(directory)
                entry=project(root,source+"\narchive(process.argv[2], process.argv[3]).then(() => console.log('unexpected success'), error => console.log(JSON.stringify({settled:'rejected',code:error.code})));\n")
                p=subprocess.run(['node','--disable-warning=ExperimentalWarning',str(entry),str(root/'missing.bin'),str(root/'output.zip')],capture_output=True,text=True,timeout=8)
                self.assertEqual(p.returncode,expected,p.stderr+p.stdout)
                if expected: self.assertIn('ENOENT',p.stderr)
                else: self.assertEqual(json.loads(p.stdout),{'settled':'rejected','code':'ENOENT'})

    def test_changed_graph_does_not_publish_a_partial_provider_finding(self):
        from src.cli.provider_identity import establish
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);entry=project(root)
            def changed(*args):
                evidence,identity=establish(*args)
                library=root/'node_modules/yazl/index.js'
                library.write_bytes(library.read_bytes()+b'\n// changed during analysis\n')
                return evidence,identity
            with patch('src.cli.provider_ownership.establish',side_effect=changed):
                result=self.scanner.scan_paths([entry])
            self.assertEqual(result.exit_code,2)
            self.assertFalse([m for m in result.matches if m.rule_id==RULE])

            self.assertIn('changed during',str(result.skipped_files))

    def test_provider_diagnostic_does_not_prescribe_the_incomplete_pipeline_fix(self):
        with tempfile.TemporaryDirectory() as directory:
            result=self.scanner.scan_paths([project(directory)])
            hits=[m for m in result.matches if m.rule_id==RULE]
            self.assertEqual(len(hits),1,result.error_message)
            self.assertIn('Remediation guidance',hits[0].diagnostic_packet)
            self.assertIn('output-only pipeline is insufficient',hits[0].diagnostic_packet)
            self.assertNotIn('await pipeline(fs.createReadStream',hits[0].diagnostic_packet)

    def test_incomplete_json_report_retains_independent_finding(self):
        seed=(ROOT/'tests/fixtures/stream_ownership/broken-owner.ts').read_text(encoding='utf-8')
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);project(root,BROKEN+'\n'+seed)
            (root/'.gitignore').write_text('node_modules/\n')
            commands=[['git','init','-q',str(root)],['git','-C',str(root),'add','main.ts','package.json','.gitignore'],
                      ['git','-C',str(root),'-c','user.name=Verification','-c','user.email=verification@example.invalid','-c','core.hooksPath=disabled-hooks','commit','-qm','control']]
            for command in commands:
                p=subprocess.run(command,capture_output=True,text=True)
                self.assertEqual(p.returncode,0,p.stderr)
            library=root/'node_modules/yazl/index.js';library.write_bytes(library.read_bytes()+b'\n// changed provider\n')
            p=subprocess.run([sys.executable,'-B',str(ROOT/'zeronit.py'),'report',str(root),'--scope','all','--format','json'],cwd=ROOT,capture_output=True,text=True,timeout=90)
            wire=json.loads(p.stdout)
            self.assertEqual(p.returncode,2,wire)
            self.assertFalse(wire['scan']['clean'])
            self.assertTrue(wire['scan']['skippedFiles'])
            self.assertEqual([m['ruleId'] for m in wire['scan']['matches']],['leak-2-unclosed-stream-descriptor-typescript'])

    def test_provider_incompleteness_preserves_independent_stream_finding(self):
        seed=(ROOT/'tests/fixtures/stream_ownership/broken-owner.ts').read_text(encoding='utf-8')
        with tempfile.TemporaryDirectory() as directory:
            entry=project(directory,BROKEN+'\n'+seed)
            with patch('src.cli.provider_ownership.establish',side_effect=ValueError('provider graph changed')):
                result=self.scanner.scan_paths([entry])
            self.assertEqual(result.exit_code,2)
            self.assertTrue([m for m in result.matches if m.rule_id=='leak-2-unclosed-stream-descriptor-typescript'])

    def test_same_import_name_with_owned_replacement_is_not_accused(self):
        owned="""const {EventEmitter}=require('node:events');
const {PassThrough}=require('node:stream'); const fs=require('node:fs');
exports.ZipFile=class extends EventEmitter {
  constructor(){super();this.outputStream=new PassThrough();this.on('error',e=>this.outputStream.destroy(e));}
  addFile(file,name){fs.stat(file,e=>{if(e)this.emit('error',e);else this.outputStream.end();});}
  end(){}
};
"""
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);entry=project(root,BROKEN+"\narchive(process.argv[2],process.argv[3]).catch(e=>console.log(e.code));\n")
            (root/'node_modules/yazl/index.js').write_text(owned)
            package=json.loads((root/'package.json').read_text());package['dependencies']['yazl']='file:./owned-provider'
            (root/'package.json').write_text(json.dumps(package))
            p=subprocess.run(['node','--disable-warning=ExperimentalWarning',str(entry),str(root/'missing'),str(root/'output.zip')],capture_output=True,text=True,timeout=8)
            self.assertEqual(p.returncode,0,p.stderr)
            self.assertEqual(p.stdout.strip(),'ENOENT')
            cli=subprocess.run([sys.executable,'-B',str(ROOT/'zeronit.py'),'scan',str(entry),'--json','--scope','all'],cwd=ROOT,capture_output=True,text=True,timeout=60)
            wire=json.loads(cli.stdout)
            self.assertEqual(cli.returncode,2,wire)
            self.assertFalse([m for m in wire.get('matches',[]) if m['ruleId']==RULE])
            self.assertTrue(wire.get('skippedFiles'))

    def test_parent_graph_creation_and_loader_override_cannot_go_unnoticed(self):
        from src.cli.provider_identity import establish
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);entry=project(root)
            def changed(*args):
                evidence,identity=establish(*args)
                (root/'tsconfig.json').write_text('{"compilerOptions":{"paths":{"yazl":["./owned"]}}}')
                return evidence,identity
            with patch('src.cli.provider_ownership.establish',side_effect=changed):
                result=self.scanner.scan_paths([entry])
            self.assertEqual(result.exit_code,2)
            self.assertIn('changed during',str(result.skipped_files))
        with tempfile.TemporaryDirectory() as directory:
            entry=project(directory)
            # Replace the mapping only. Windows putenv restoration can delete
            # inherited empty Git config values and break later Git processes.
            with patch.object(os, 'environ', dict(os.environ, NODE_OPTIONS='--require never-executed-test-loader')):
                result=self.scanner.scan_paths([entry])
            self.assertEqual(result.exit_code,2)
            self.assertFalse([m for m in result.matches if m.rule_id==RULE])
