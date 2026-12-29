"""LOGIC-5 outage witnesses, stock CLI coverage and lexical constructor precision."""
from pathlib import Path
import json
import subprocess
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
CASES=json.loads((ROOT/'tests/fixtures/promise_executors/cases.json').read_text(encoding='utf8'))


class PromiseExecutors(unittest.TestCase):
    def test_stock_cli_distinguishes_outages_repairs_and_custom_constructors(self):
        for language,extension in (('javascript','js'),('typescript','ts')):
            for case in CASES['runtime_cases']:
                with self.subTest(language=language,case=case['name']),tempfile.TemporaryDirectory() as temp:
                    path=Path(temp)/('source.'+extension)
                    path.write_text(case['source'],encoding='utf8')
                    run=subprocess.run([sys.executable,'-B',str(ROOT/'zeronit.py'),'scan',str(path),'--scope','all','--json'],
                                       cwd=temp,capture_output=True,text=True,timeout=45)
                    payload=json.loads(run.stdout)
                    self.assertIsNone(payload['errorMessage'],run.stderr)
                    self.assertEqual(payload['skippedFiles'],[])
                    self.assertEqual(run.returncode,case['expected'],run.stderr)
                    self.assertEqual([m['ruleId'] for m in payload['matches']],['logic-5-'+language]*case['expected'])

    def test_native_lexical_scopes_preserve_unrelated_builtin_findings(self):
        from src.cli.scanner import ZeroNitScanner
        scanner=ZeroNitScanner(scope='all')
        for case in CASES['binding_matrix']:
            for language in case['languages']:
                with self.subTest(language=language,case=case['name']):
                    result=scanner.scan_snippet(case['source'],language)
                    self.assertFalse(result.has_error,result.error_message)
                    found=[m for m in result.matches if m.rule_id=='logic-5-'+language]
                    self.assertEqual(len(found),case['expected'])

    def test_node_receipts_distinguish_pending_outer_promise_and_handled_errors(self):
        observer='const unhandled=[]; process.on("unhandledRejection",error=>unhandled.push(error.message));\n'
        receipt='''
let settlement="pending";
pending.then(()=>settlement="fulfilled",()=>settlement="rejected");
setTimeout(()=>console.log(JSON.stringify({settlement,unhandled})),40);
'''
        for case in CASES['runtime_cases']:
            with self.subTest(case=case['name']):
                run=subprocess.run(['node','--input-type=module','-e',observer+case['source']+receipt],
                                   capture_output=True,text=True,timeout=5)
                self.assertEqual(run.returncode,0,run.stderr)
                data=json.loads(run.stdout)
                self.assertEqual(data['settlement'],case['settlement'])
                self.assertEqual(len(data['unhandled']),case['unhandled'])
                strict=subprocess.run(['node','--unhandled-rejections=strict','--input-type=module','-e',case['source']],
                                      capture_output=True,text=True,timeout=5)
                self.assertEqual(strict.returncode,case['expected'],strict.stderr)
