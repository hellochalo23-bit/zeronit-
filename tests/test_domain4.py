"""Domain 4 admission: real compiler, stock CLI, counterexamples and bounded runtimes."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import yaml
import jsonschema

ROOT=Path(__file__).resolve().parents[1]
DOMAIN=ROOT/'rules/domain-4-logic-traps'

def documents():
    return [d for p in sorted(DOMAIN.glob('*.yaml')) for d in yaml.safe_load_all(p.read_text(encoding='utf8'))]

class Domain4(unittest.TestCase):
    def test_real_inventory_subprocess_applies_bounded_git_configuration(self):
        from src.cli.scan_scope import supported_files
        env={k:v for k,v in os.environ.items() if not k.startswith('GIT_')}
        with tempfile.TemporaryDirectory(prefix='zn-d4-git-') as directory:
            root=Path(directory).resolve()
            subprocess.run(['git','init','-q',str(root)],env=env,check=True)
            source=root/'live [1].py';source.write_text('value=1\n',encoding='utf8')
            with patch('src.cli.scan_scope.subprocess.run',wraps=subprocess.run) as observed:
                self.assertEqual(supported_files(root,root,{'.py'}),[source])
            command=next(call.args[0] for call in observed.call_args_list if 'ls-files' in call.args[0])
            prefix=command[:command.index('--literal-pathspecs')]
            # Query real Git with the observed child prefix, rather than infer
            # its effective configuration from names in Python source.
            for key,value in [('index.threads','1'),('core.preloadIndex','false'),('core.fscache','false')]:
                actual=subprocess.check_output([*prefix,'config','--get',key],cwd=root,env=env,text=True).strip()
                self.assertEqual(actual,value)

    def test_seven_families_schema_and_live_admission(self):
        from src.cli.compiler import load_catalog
        docs=documents();self.assertEqual(len(docs),15)
        self.assertEqual({d['id'].split('-')[1] for d in docs},{'1','2','3','4','5','6','7'})
        schema=json.loads((ROOT/'schemas/rule.schema.json').read_text())
        for d in docs:
            with self.subTest(rule=d['id']):
                jsonschema.validate(d,schema)
                self.assertTrue({'markerToken','matcher','founderImpact','causalWhy','prescribedFix','test_broken','test_clean','runtimeWitness'}<=d.keys())
                self.assertEqual(load_catalog(include_learned=False)[d['id']],d)

    def test_every_variant_has_stock_cli_broken_and_clean_exit(self):
        env=dict(os.environ,PYTHONUTF8='1',PYTHONIOENCODING='utf-8')
        with tempfile.TemporaryDirectory(prefix='zn-d4-') as directory:
            (Path(directory)/'package.json').write_text('{"private":true,"type":"module"}',encoding='utf8')
            for d in documents():
                extension={'python':'.py','typescript':'.ts','javascript':'.js'}[d['language']]
                for state,expected in [('broken',1),('clean',0)]:
                    with self.subTest(rule=d['id'],state=state):
                        path=Path(directory)/(state+extension);path.write_text(d['test_'+state],encoding='utf8')
                        p=subprocess.run([sys.executable,str(ROOT/'zeronit.py'),'scan',str(path),'--scope','all','--json'],capture_output=True,text=True,encoding='utf8',env=env,timeout=30)
                        self.assertEqual(p.returncode,expected,p.stderr)
                        data=json.loads(p.stdout)
                        if state=='broken':self.assertIn(d['id'],[m['ruleId'] for m in data['matches']])
                        else:self.assertEqual(data['matches'],[])

    def test_executable_fixtures_demonstrate_failure_and_repair(self):
        with tempfile.TemporaryDirectory(prefix='zn-d4-runtime-') as directory:
            for d in documents():
                for state in ('broken','clean'):
                    with self.subTest(rule=d['id'],state=state):
                        path=Path(directory)/('witness.py' if d['language']=='python' else 'witness.js')
                        path.write_text(d['test_'+state],encoding='utf8')
                        argv=[sys.executable if d['language']=='python' else 'node',str(path)]
                        if state=='broken' and d['runtimeWitness']['broken']=='timeout':
                            with self.assertRaises(subprocess.TimeoutExpired):subprocess.run(argv,capture_output=True,timeout=1)
                        else:
                            p=subprocess.run(argv,capture_output=True,timeout=5)
                            self.assertEqual(p.returncode,1 if state=='broken' else 0,p.stderr.decode(errors='replace'))

    def test_safe_near_misses_and_scope_boundaries(self):
        from src.cli.scanner import ZeroNitScanner
        scanner=ZeroNitScanner(scope='all')
        controls={
            'python':[
                'def read(values=[]):\n    return len(values)\n',
                'def collect(item, values=()):\n    return (*values,item)\n',
                'import re\nrx=re.compile("^a+$")\n',
                'import re\nrx=re.compile(r"^(?>a+)+$")\n',
                'import math\ninvalid=math.isnan(value)\n',
                'for item in items.copy():\n    items.remove(item)\n',
                'for key in list(mapping):\n    del mapping[key]\n',
                'for item in [1,2,3]:\n    [1,2,3].remove(item)\n',
                'for item in items:\n    items.remove(item)\n    break\n',
                'try:\n    work()\nexcept (ValueError, TypeError):\n    pass\n',
                'text="def collect(item, values=[]): values.append(item)"\n'],
            'javascript':[
                'const rx=/^a+$/;',
                'const rx=new RegExp("^a+$");',
                'if(Number.isNaN(value))throw Error("invalid");',
                'for(const item of [...items]){items.splice(0,1);}',
                'for(const item of [1,2,3]){[1,2,3].pop();}',
                'for(const item of items){items.splice(0,1);break;}',
                'new Promise((resolve,reject)=>{throw new Error("failed");}).catch(handle);',
                'new Promise(async(resolve,reject)=>{resolve(1);});',
                'const documentation="value === NaN";']}
        for language,sources in controls.items():
            for source in sources:
                with self.subTest(language=language,source=source):
                    result=scanner.scan_snippet(source,language=language)
                    self.assertFalse(result.has_error,result.error_message)
                    self.assertFalse([m for m in result.matches if m.rule_id.startswith('logic-')],source)

    def test_additional_mutation_branches_and_literal_spellings(self):
        from src.cli.scanner import ZeroNitScanner
        scanner=ZeroNitScanner(scope='all')
        cases=[
            ('python','logic-1-python','def store(k,v,d={}):\n    d[k]=v\n    return d\nstore("a",1)\nraise SystemExit(1 if store("b",2)!={"b":2} else 0)\n',False),
            ('python','logic-1-python','def collect(v,s=set()):\n    s.add(v)\n    return s\ncollect(1)\nraise SystemExit(1 if collect(2)!={2} else 0)\n',False),
            ('python','logic-4-python','mapping={1:1,2:2}\nfor key in mapping:\n    del mapping[key]\n',False),
            ('python','logic-4-python','mapping={1:1,2:2}\nfor key in mapping:\n    mapping.pop(key)\n',False),
            ('python','logic-2-python',"import re\nre.compile(r'^(a+)+$').fullmatch('a'*30+'!')\n",True),
            ('javascript','logic-4-javascript','const items=[1,2,3,4];for(const item of items){items.pop();}if(items.length)process.exit(1);',False),
            ('javascript','logic-4-javascript','const items=[1,2,3,4];for(const index in items){items.splice(index,1)}if(items.length)process.exit(1);',False),
            ('javascript','logic-2-javascript',"new RegExp('^([a-zA-Z]+)*$').test('a'.repeat(30)+'!');",True),
            ('python','logic-3-python',"def invalid(value):\n    return value == float('nan')\nraise SystemExit(1 if not invalid(float('nan')) else 0)\n",False),
            ('python','logic-5-python','try:\n    raise ValueError("bad")\nexcept TypeError or ValueError:\n    pass\n',False)]
        with tempfile.TemporaryDirectory(prefix='zn-d4-branches-') as directory:
            for lang,rule,source,bounded_timeout in cases:
                with self.subTest(rule=rule,source=source):
                    result=scanner.scan_snippet(source,language=lang)
                    self.assertFalse(result.has_error,result.error_message)
                    self.assertIn(rule,[m.rule_id for m in result.matches])
                    path=Path(directory)/('case.py' if lang=='python' else 'case.js');path.write_text(source,encoding='utf8')
                    argv=[sys.executable if lang=='python' else 'node',str(path)]
                    if bounded_timeout:
                        with self.assertRaises(subprocess.TimeoutExpired):subprocess.run(argv,capture_output=True,timeout=1)
                    else:self.assertEqual(subprocess.run(argv,capture_output=True,timeout=5).returncode,1)
