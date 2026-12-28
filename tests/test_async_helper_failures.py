"""Discarded same-file async I/O failures at genuine Node HTTP callbacks."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from src.cli.scanner import ZeroNitScanner

ROOT=Path(__file__).resolve().parents[1]
RULE='ca-4-floating-promise-typescript'
BROKEN="""import * as http from 'node:http';
import { writeFile } from 'node:fs/promises';
async function writeAudit(target: string): Promise<void> {
  await writeFile(target, 'audit record\\n');
}
function reportFailure(error: NodeJS.ErrnoException) {
  console.log(JSON.stringify({handled: error.code}));
}
export function start(target: string) {
  return http.createServer((request, response) => {
    writeAudit(target);
    response.end('accepted');
  });
}
"""
REPAIRED=BROKEN.replace('writeAudit(target);','writeAudit(target).catch(reportFailure);')
OBSERVER="""const http=require('node:http');
const {pathToFileURL}=require('node:url');
process.on('uncaughtExceptionMonitor',(error,origin)=>{
  console.log(JSON.stringify({event:'uncaught',origin,error:error.code||error.message}));
});
const guard=setTimeout(()=>{console.log(JSON.stringify({event:'timeout'}));process.exit(3);},3000);
import(pathToFileURL(process.argv[2]).href).then(m=>{
  const server=m.start(process.argv[3]);
  server.listen(0,'127.0.0.1',()=>{
    const request=http.get({host:'127.0.0.1',port:server.address().port,path:'/'},response=>{
      let body='';response.setEncoding('utf8');response.on('data',chunk=>body+=chunk);
      response.on('end',()=>setTimeout(()=>server.close(()=>{
        console.log(JSON.stringify({event:'response',status:response.statusCode,body}));clearTimeout(guard);
      }),100));
    });
    // The observer owns its client transport, not the helper's discarded promise.
    request.on('error',()=>{});
  });
});
"""


def project(directory, source=BROKEN):
    root=Path(directory)
    (root/'package.json').write_text('{"type":"module","private":true}',encoding='utf8')
    entry=root/'main.ts';entry.write_text(source,encoding='utf8');return entry


def runtime(directory, source, *, fail=True):
    root=Path(directory);entry=project(root,source)
    observer=root/'observe.cjs';observer.write_text(OBSERVER,encoding='utf8')
    target=root/'missing'/'audit.log' if fail else root/'audit.log'
    p=subprocess.run(['node','--unhandled-rejections=strict','--disable-warning=ExperimentalWarning',str(observer),str(entry),str(target)],capture_output=True,text=True,timeout=8)
    receipts=[json.loads(line) for line in p.stdout.splitlines()]
    return p,receipts,target


class AsyncHelperFailures(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.scanner=ZeroNitScanner(scope='all')

    def test_discarded_async_write_is_detected_by_ordinary_cli(self):
        with tempfile.TemporaryDirectory() as directory:
            entry=project(directory)
            p=subprocess.run([sys.executable,'-B',str(ROOT/'zeronit.py'),'scan',str(entry),'--scope','all','--json'],cwd=ROOT,capture_output=True,text=True,timeout=60)
            wire=json.loads(p.stdout)
            self.assertEqual(p.returncode,1,wire)
            hits=[m for m in wire.get('matches',[]) if m['ruleId']==RULE]
            self.assertEqual(len(hits),1,wire)
            self.assertEqual(hits[0]['match']['verification']['stage'],'async-helper-failure-ownership')
            self.assertFalse(wire.get('skippedFiles'),wire)

    def test_real_http_write_failure_and_handled_background_contract(self):
        for name,source in [('broken',BROKEN),('handled',REPAIRED)]:
            with self.subTest(name=name),tempfile.TemporaryDirectory() as directory:
                p,receipts,_=runtime(directory,source)
                if name=='broken':
                    self.assertNotEqual(p.returncode,0,p.stdout+p.stderr)
                    self.assertIn({'event':'uncaught','origin':'unhandledRejection','error':'ENOENT'},receipts)
                else:
                    self.assertEqual(p.returncode,0,p.stdout+p.stderr)
                    self.assertIn({'handled':'ENOENT'},receipts)
                    self.assertIn({'event':'response','status':200,'body':'accepted'},receipts)
                    result=self.scanner.scan_paths([Path(directory)/'main.ts'])
                    self.assertFalse(result.has_error,result.error_message)
                    self.assertFalse([m for m in result.matches if m.rule_id==RULE])

    def test_successful_write_preserves_response_and_file_payload(self):
        for source in [BROKEN,REPAIRED]:
            with self.subTest(source=source),tempfile.TemporaryDirectory() as directory:
                p,receipts,target=runtime(directory,source,fail=False)
                self.assertEqual(p.returncode,0,p.stdout+p.stderr)
                self.assertIn({'event':'response','status':200,'body':'accepted'},receipts)
                self.assertEqual(target.read_bytes(),b'audit record\n')

    def test_real_node_aliases_names_and_comments(self):
        cases=[BROKEN.replace("import * as http from 'node:http'","import web from 'node:http'").replace('http.createServer','web.createServer'),
               BROKEN.replace("import * as http from 'node:http'","import {createServer as serve} from 'node:http'").replace('http.createServer','serve'),
               BROKEN.replace('writeFile','persist').replace('{ persist }','{ writeFile as persist }'),
               BROKEN.replace('writeAudit','saveAudit').replace('target','filename'),
               BROKEN.replace('  await writeFile','  // Same-file failure evidence.\n  await writeFile'),
               BROKEN.replace('writeAudit','記録'),
               BROKEN.replace(': Promise<void>',''),
               BROKEN.replace("import { writeFile } from 'node:fs/promises';","import * as storage from 'node:fs/promises';").replace('await writeFile','await storage.writeFile')]
        prefix=BROKEN.split('export function start',1)[0]
        listener="http.createServer((request, response) => { writeAudit('audit.log'); response.end('accepted'); });\n"
        cases.extend([prefix+listener,prefix+'const server = '+listener])
        for source in cases:
            with self.subTest(source=source),tempfile.TemporaryDirectory() as directory:
                result=self.scanner.scan_paths([project(directory,source)])
                self.assertFalse(result.has_error,result.error_message)
                self.assertEqual(len([m for m in result.matches if m.rule_id==RULE]),1,result.matches)

    def test_binding_boundaries_and_handled_or_unrelated_work(self):
        unknown={
            'shadowed-helper':BROKEN.replace('(request, response)','(writeAudit, response)'),
            'shadowed-http':BROKEN.replace('start(target: string)','start(target: string, http: any)'),
            'shadowed-writer':BROKEN+'\nfunction unrelated(writeFile: any) {}',
            'reassigned-helper':BROKEN+'\nwriteAudit = other;',
            'reassigned-http':BROKEN+'\nhttp.createServer = other;',
            'escaped-helper':BROKEN+'\ninspect(writeAudit);',
            'loop-shadow':BROKEN+'\nfor (const writeAudit of things) {}',
            'namespace-shadow':BROKEN+'\nnamespace writeAudit { export const value = 1; }',
            'early-return':BROKEN.replace('    writeAudit(target);','    return;\n    writeAudit(target);'),
            'conditional':BROKEN.replace('    writeAudit(target);','    if (target) writeAudit(target);'),
            'prior-effect':BROKEN.replace('    writeAudit(target);','    inspect();\n    writeAudit(target);'),
            'async-callback':BROKEN.replace('createServer((request','createServer(async (request'),
            'void-only':BROKEN.replace('    writeAudit(target);','    void writeAudit(target);'),
            'returned-only':BROKEN.replace('    writeAudit(target);','    return writeAudit(target);'),
            'unknown-path':BROKEN.replace('    writeAudit(target);','    writeAudit(getTarget());'),
            'unknown-data':BROKEN.replace("'audit record\\n'",'data'),
            'extra-server-option':BROKEN.replace('createServer((request','createServer({}, (request'),
            'escaped-callee':BROKEN.replace('    writeAudit(target);','    \\u0077riteAudit(target);'),
            'dynamic-eval':BROKEN+'\neval(source);',
            'unreachable-factory':BROKEN.replace('  return http.createServer','  if (false) return http.createServer'),
            'factory-prior-effect':BROKEN.replace('  return http.createServer','  inspect();\n  return http.createServer'),
            'argument-evaluation':BROKEN.replace('writeAudit(target);',"writeAudit(path.join(null, 'audit.log'));"),
            'const-path-alias':BROKEN.replace('export function start(target: string)',"const target = 'audit.log';\nexport function start()"),
            'callback-default-evaluation':BROKEN.replace('(request, response)','(request = inspect(), response)'),
            'callback-destructuring':BROKEN.replace('(request, response)','({missing: {value}}, response)'),
        }
        quiet={
            'attached-catch':REPAIRED,
            'joined':BROKEN.replace('writeAudit(target);','Promise.allSettled([writeAudit(target)]);'),
            'nested-callback':BROKEN.replace('writeAudit(target);','setTimeout(() => writeAudit(target), 1);'),
            'custom-http':BROKEN.replace("'node:http'","'custom-http'"),
            'custom-writer':BROKEN.replace("'node:fs/promises'","'custom-fs'"),
            'resolving-helper':BROKEN.replace("await writeFile(target, 'audit record\\n');",'return;'),
        }
        for name,source in {**unknown,**quiet}.items():
            with self.subTest(name=name),tempfile.TemporaryDirectory() as directory:
                result=self.scanner.scan_paths([project(directory,source)])
                self.assertFalse([m for m in result.matches if m.rule_id==RULE],result.matches)
                self.assertEqual(result.has_error,name in unknown,(name,result.error_message))
                if name in unknown:self.assertIn('unverified',result.error_message)

    def test_configured_alias_bundler_browser_and_loader_are_unverified(self):
        configs=[{'compilerOptions':{'paths':{'node:http':['./fake.ts']}}},
                 {'compilerOptions':{'paths':{'node:fs/promises':['./fake.ts']}}},
                 {'compilerOptions':{'moduleResolution':'bundler'}},
                 {'extends':'external-config'}, {'extends':'./missing.json'}]
        for config in configs:
            with self.subTest(config=config),tempfile.TemporaryDirectory() as directory:
                entry=project(directory);(Path(directory)/'tsconfig.json').write_text(json.dumps(config),encoding='utf8')
                result=self.scanner.scan_paths([entry])
                self.assertTrue(result.has_error,result.error_message)
                self.assertFalse([m for m in result.matches if m.rule_id==RULE])
        for context in ['browser','loader']:
            with self.subTest(context=context),tempfile.TemporaryDirectory() as directory:
                entry=project(directory)
                if context=='browser':(Path(directory)/'package.json').write_text('{"type":"module","browser":{"http":"./fake.ts"}}',encoding='utf8')
                environment=dict(os.environ,NODE_OPTIONS='--import ./custom-loader.mjs') if context=='loader' else dict(os.environ)
                with patch.object(os,'environ',environment):result=self.scanner.scan_paths([entry])
                self.assertTrue(result.has_error)
                self.assertFalse([m for m in result.matches if m.rule_id==RULE])

    def test_changed_graph_and_source_never_publish_partial_async_proof(self):
        from src.cli.node_builtin_context import establish
        for changed in ['config','source']:
            with self.subTest(changed=changed),tempfile.TemporaryDirectory() as directory:
                entry=project(directory)
                def mutate(*args):
                    evidence=establish(*args)
                    if changed=='config':(Path(directory)/'tsconfig.json').write_text('{}',encoding='utf8')
                    else:entry.write_text(BROKEN+'\n// changed',encoding='utf8')
                    return evidence
                with patch('src.cli.async_helper_failures.establish',side_effect=mutate):result=self.scanner.scan_paths([entry])
                self.assertTrue(result.has_error)
                self.assertFalse([m for m in result.matches if m.rule_id==RULE])

    def test_manual_guidance_and_incomplete_cli_preserve_independent_finding(self):
        with tempfile.TemporaryDirectory() as directory:
            entry=project(directory)
            result=self.scanner.scan_paths([entry])
            hit=next(m for m in result.matches if m.rule_id==RULE)
            self.assertIn('explicit owner',hit.diagnostic_packet)
            self.assertIn('do not blindly return an async',hit.diagnostic_packet)
            (Path(directory)/'tsconfig.json').write_text('{"compilerOptions":{"moduleResolution":"bundler"}}',encoding='utf8')
            other=Path(directory)/'other.ts';other.write_text("new Promise(async (resolve, reject) => { throw new Error('independent'); });",encoding='utf8')
            p=subprocess.run([sys.executable,'-B',str(ROOT/'zeronit.py'),'scan',str(directory),'--scope','all','--json'],cwd=ROOT,capture_output=True,text=True,timeout=60)
            self.assertTrue(p.stdout,p.stderr)
            wire=json.loads(p.stdout)
            self.assertEqual(p.returncode,2,wire)
            self.assertFalse(wire['clean'])
            self.assertTrue(any(m['ruleId']=='logic-5-typescript' for m in wire['matches']),wire)
            self.assertFalse([m for m in wire['matches'] if m['ruleId']==RULE],wire)
