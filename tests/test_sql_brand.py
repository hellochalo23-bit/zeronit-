import json,os,subprocess,sys,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
class SqlBrand(unittest.TestCase):
 def scan(self,name):
  env=os.environ.copy();env.update(PYTHONUTF8='1',PYTHONIOENCODING='utf-8')
  return subprocess.run([sys.executable,str(ROOT/'zeronit.py'),'scan',str(ROOT/'tests/fixtures/sql_brand'/name),'--json'],cwd=ROOT,env=env,capture_output=True,text=True,encoding='utf8',timeout=60)
 def test_direct_dynamic_brands_are_candidates(self):
  p=self.scan('test_broken.ts');self.assertEqual(p.returncode,1,p.stderr);d=json.loads(p.stdout);self.assertEqual(d['defectCount'],2);self.assertTrue(all(m['ruleId']=='sec-1-sql-injection-typescript' for m in d['matches']))
 def test_helpers_bindings_literals_and_unrelated_tag_are_clean(self):
  p=self.scan('test_clean.ts');self.assertEqual(p.returncode,0,p.stderr);self.assertEqual(json.loads(p.stdout)['matches'],[])
