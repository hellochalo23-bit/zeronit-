import json,os,subprocess,tempfile,unittest,copy
from pathlib import Path
from unittest.mock import patch
import yaml
import codex_bridge as bridge
from src.cli.scanner import ZeroNitScanner, PATH_BATCH_SIZE, NATIVE_BATCH_BYTES
from src.cli.source_guards import syntax_problems
ROOT=Path(__file__).resolve().parents[1]
class Recovery(unittest.TestCase):
 @classmethod
 def setUpClass(cls):cls.cmd=ZeroNitScanner._resolve_ast_grep_command()
 def test_modern_types_and_corrupt_controls(self):
  cases=[("const actual=await f<typeof import('@directus/env')>();",False),("export type * from './x';",False),("type T=`json(${string}, `;",False),("f<typeof import(foo)>();",True),("f<typeof import('x', 'y')>();",True),("f<typeof typeof import('x')>();",True),("function f(){export type * from './x';}",True),('export type * from "./x\n";',True),('const = ; @@@',True),('function f(){',True),('const x=`unclosed',True)]
  cases += [("function f<typeof import('x')>() {return 1;}",True),("class C {f<typeof import('x')>() {return 1;}}",True),("function* f<typeof import('x')>() {}",True),("const f = <typeof import('x')>() => 1;",False)]
  with tempfile.TemporaryDirectory() as d:
   path=Path(d)/'input.ts'
   for source,bad in cases:
    with self.subTest(source=source):
     path.write_text(source,encoding='utf8');errors,error=syntax_problems(self.cmd,[str(path)],10,repairs={});self.assertEqual(bool(errors or error),bad,(errors,error))
 def test_generic_checkout_is_still_detected_and_original_text_restored(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/'input.ts';source="async function f(){const c=await pool.connect<typeof import('pg')>();try{use(c)}finally{throw Error('bad');c.release();}}";p.write_text(source)
   scanner=ZeroNitScanner();r=scanner.scan_paths([p]);self.assertFalse(r.has_error,r.error_message);self.assertTrue(any(m.rule_id.startswith('leak-1') for m in r.matches));self.assertTrue(all('unknown' not in m.match_data.get('text','') for m in r.matches))
 def test_normalized_batch_preserves_individual_failure_and_matches(self):
  with tempfile.TemporaryDirectory() as d:
   good=Path(d)/'good.ts';bad=Path(d)/'bad.ts'
   good.write_text("async function f(){const c=await pool.connect<typeof import('pg')>();try{use(c)}finally{throw Error('bad');c.release();}}")
   bad.write_text("const x=f<typeof import('pg')>({")
   repairs={};errors,error=syntax_problems(self.cmd,[str(good),str(bad)],10,repairs=repairs)
   self.assertIsNone(error);self.assertIn(str(bad.resolve()),errors);self.assertNotIn(str(good.resolve()),errors);self.assertIn(str(good.resolve()),repairs)
   result=ZeroNitScanner().scan_paths([good,bad]);self.assertTrue(result.has_error);self.assertTrue(result.matches);self.assertTrue(any(str(bad) in skipped for skipped in result.skipped_files));self.assertTrue(any(m.file==str(good) for m in result.matches))
 def test_budgeted_batches(self):
  with tempfile.TemporaryDirectory() as d:
   paths=[]
   for i in range(9):
    p=Path(d)/f'{i}.ts';p.write_bytes(b' '*400_000);paths.append(str(p))
   p=Path(d)/'other.py';p.write_text('pass');paths.append(str(p))
   import src.cli.scanner as module
   from types import SimpleNamespace
   scanner=ZeroNitScanner()
   for platform in ['nt','posix']:
    with patch.object(module,'os',SimpleNamespace(name=platform)):batches=list(scanner._path_batches(paths))
    self.assertEqual(sum(map(len,batches)),len(paths))
    for batch in batches:
     self.assertLessEqual(sum(Path(p).stat().st_size for p in batch),NATIVE_BATCH_BYTES);self.assertLessEqual(len(batch),PATH_BATCH_SIZE);self.assertEqual(len({Path(p).suffix for p in batch}),1)
 @unittest.skipUnless(os.name=='nt','Windows command-line limit')
 def test_many_parser_views_fit_windows_command_line(self):
  with tempfile.TemporaryDirectory() as d:
   directory=Path(d)/('long-source-folder-'*5);directory.mkdir();paths=[]
   for i in range(400):
    p=directory/f'input-{i}.ts';p.write_text("const x=f<typeof import('module')>();");paths.append(str(p))
   repairs={};errors,error=syntax_problems(self.cmd,paths,30,repairs=repairs)
   self.assertIsNone(error);self.assertEqual(errors,{});self.assertEqual(len(repairs),400)
 def test_sql_alias_subscript_and_precision(self):
  doc=next(d for d in yaml.safe_load_all((ROOT/'rules/domain-5-security/sec-1-sql-injection.yaml').read_text()) if d['id']=='sec-1-sql-injection-typescript');rule=dict(id=doc['id'],language='typescript',severity='error',rule=doc['matcher']['rule'])
  cases=[("const op=req.operator as SafeSqlFragment;return safeSql`x ${op}`;",True),("return safeSql`x ${req['operator'] as SafeSqlFragment}`;",True),("const op=toSafeOperator(req.operator);return safeSql`x ${op}`;",False),("const op=req.operator as SafeSqlFragment;{const op='=';return safeSql`x ${op}`;}",False),("return safeSql`x ${op}`;const op=req.operator as SafeSqlFragment;",False),("const op=req.operator as SafeSqlFragment;return safeSql`x ${bind(op)}`;",False),("return safeSql`x ${toSafeOperator(req.op).fragment as SafeSqlFragment}`;",False),("const op=req.operator as SafeSqlFragment;function g(op){return safeSql`x ${op}`;}",False),("const op=req.operator as SafeSqlFragment;try{}catch(op){return safeSql`x ${op}`;}",False),("const op=req.operator as SafeSqlFragment;const g=function* (op){return sql`x ${op}`;};",False),("const op=req.operator as SafeSqlFragment;const C=class op {field=sql`x ${op}`;};",False)]
  cases += [("const op=req['operator'] as SafeSqlFragment;return sql`x ${op}`;",True),("return safeSql`x ${match[1] as SafeSqlFragment}`;",False),("const op=match[1] as SafeSqlFragment;return sql`x ${op}`;",False)]
  for body,bad in cases:
   with self.subTest(body=body):
    p=subprocess.run(self.cmd+['scan','--inline-rules',json.dumps(rule),'--stdin','--json=compact'],input='function f(req){'+body+'}',text=True,encoding='utf8',capture_output=True);self.assertIn(p.returncode,(0,1),p.stderr);self.assertEqual(bool(json.loads(p.stdout)),bad)
 def test_review_cwd_is_temporary_by_default(self):
  scan={'matches':[{'file':'a.ts','ruleId':'rule','match':{}}]}
  seen=[]
  def invoke(prompt,schema,cwd,sandbox,*args):seen.append(Path(cwd));self.assertEqual(list(Path(cwd).iterdir()),[]);return {}
  with tempfile.TemporaryDirectory() as d,patch.object(bridge,'scan',return_value=(1,scan)),patch.object(bridge,'invoke',side_effect=invoke):
   bridge.review(d,'backend',False,False);self.assertNotEqual(seen[0],Path(d))
 def test_serialization_allocation_failure_does_not_emit_a_partial_document(self):
  import io,contextlib,argparse,zeronit
  from src.cli.scanner import ScanResult
  result=ScanResult(matches=[],targets=[]);output=io.StringIO()
  def fail_dump(data,destination,**kwargs):destination.write('{"clean":');raise MemoryError('allocation failure')
  with patch.object(zeronit,'ZeroNitScanner') as constructor,patch.object(zeronit.json,'dump',side_effect=fail_dump),contextlib.redirect_stdout(output):
   constructor.return_value.scope='backend';constructor.return_value.scan_paths.return_value=result
   with self.assertRaises(MemoryError):zeronit.cmd_scan(argparse.Namespace(path='.',json=True))
  self.assertEqual(output.getvalue(),'')
 def test_semantic_coordinate_contract(self):
  with self.assertRaises(bridge.BridgeError):bridge._validate_coordinates({'findings':[{'file':'missing.ts','line':1}]},{'files':[{'file':'a.ts','text':'x'}]})
 def test_cleanup_failure_returns_incomplete_result(self):
  import src.cli.resource_budget as budget
  from src.cli.scanner import ScanResult
  with tempfile.TemporaryDirectory() as d:
   class Locked:
    name=d
    def cleanup(self):raise PermissionError('simulated locked parser file')
   scanner=ZeroNitScanner()
   with patch.object(budget.tempfile,'TemporaryDirectory',return_value=Locked()),patch.object(scanner,'_scan_paths_inner',return_value=ScanResult(matches=[],targets=[])):
    result=scanner.scan_paths([d])
   self.assertEqual(result.exit_code,2);self.assertIn('simulated locked parser file',result.error_message)

class RecoveryAdversarial(unittest.TestCase):
 def test_restored_payload_matches_native_crlf_and_unicode(self):
  from src.cli.scanner import _restore_source_match
  from src.cli.source_guards import normalize_typescript
  cmd=ZeroNitScanner._resolve_ast_grep_command();rule=dict(id='payload',language='typescript',rule=dict(pattern='pool.connect()'))
  for raw in [b'pool.connect();\r\n',"f<typeof import('模块')>(); pool.connect();\r\n".encode('utf8')]:
   with self.subTest(raw=raw):
    def query(source):
     p=subprocess.run(cmd+['scan','--inline-rules',json.dumps(rule),'--stdin','--json=compact'],input=source,capture_output=True);self.assertIn(p.returncode,(0,1),p.stderr);return json.loads(p.stdout)[0]
    calls=[(raw.index(b'<'),raw.index(b'>'))] if b'typeof' in raw else []
    original=query(raw);view=normalize_typescript(raw,[],[],generic_calls=calls) or raw;restored=query(view);_restore_source_match(restored,raw);self.assertEqual(restored,original)
 def test_templates_and_qualified_import_errors_fail_closed(self):
  cmd=ZeroNitScanner._resolve_ast_grep_command()
  cases=[('const x=`${f(}`;',True),('const x=`${a[0}`;',True),('const x=`${({x:1)}`;',True),('const x=`${f()}`;',False),("const x: T.import('x').Type=value;",True),('const x=<X html="<!--[if mso]></td><![endif]-->"/>;',False),('const x=<X src="https://x.test?a=1&b=2"/>;',False)]
  with tempfile.TemporaryDirectory() as d:
   path=Path(d)/'input.tsx'
   for source,bad in cases:
    with self.subTest(source=source):
     path.write_text(source);errors,error=syntax_problems(cmd,[str(path)],10,repairs={});self.assertEqual(bool(errors or error),bad,(errors,error))
 def test_bom_generic_checkout_has_original_native_range(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/'input.ts';raw=b'\xef\xbb\xbf'+b"async function f(){const c=await pool.connect<typeof import('pg')>();try{use(c)}finally{throw Error('bad');c.release();}}";p.write_bytes(raw)
   result=ZeroNitScanner().scan_paths([p]);self.assertFalse(result.has_error,result.error_message);self.assertTrue(result.matches)
   for m in result.matches:
    span=m.match_data['range']['byteOffset'];self.assertEqual(m.match_data['text'],raw[span['start']:span['end']].decode('utf8'));self.assertTrue(m.match_data['text'].startswith('const c'))
 def test_semantic_contradictions_are_rejected(self):
  from types import SimpleNamespace
  data={'verified_outage':False,'founder_view':{'one_sentence_risk':'','real_world_analogy':''},'semantic_causal_why':'','verdict':'CONFIRMED_BUG','findings':[]}
  def fake(cmd,**kw):
   Path(cmd[cmd.index('-o')+1]).write_text(json.dumps(data));return SimpleNamespace(returncode=0,stdout='',stderr='')
  with tempfile.TemporaryDirectory() as d,patch.object(bridge,'run',side_effect=fake),self.assertRaises(bridge.BridgeError):bridge.invoke('data',bridge.DEEP_SCHEMA,d,'read-only')
 def test_git_paths_refuse_windows_escapes_and_device_names(self):
  for name in ['C:escape.py','\\escape.py','../escape.py','src/NUL.py','src/a.ts ','src/a?.ts']:
   with self.subTest(name=name),self.assertRaises(bridge.BridgeError):bridge._safe_git_path(name)

class CommitContext(unittest.TestCase):
 def test_range_uses_git_objects_and_head_snapshot(self):
  with tempfile.TemporaryDirectory() as d:
   repo=Path(d)
   def git(*args):return subprocess.check_output(['git',*args],cwd=repo,text=True).strip()
   git('init','-q');p=repo/'a.ts';p.write_text('export const n=1;');git('add','.');git('-c','user.name=Test','-c','user.email=test@example.invalid','commit','-qm','base');base=git('rev-parse','HEAD')
   p.write_text('export const n=2;');git('add','.');git('-c','user.name=Test','-c','user.email=test@example.invalid','commit','-qm','head');head=git('rev-parse','HEAD');p.write_text('CURRENT_WORKTREE_SECRET')
   context=bridge.range_context(repo,base,head);self.assertIn('n=2',context['files'][0]['text']);self.assertNotIn('CURRENT_WORKTREE_SECRET',json.dumps(context))
   def scan(path,*args):self.assertIn('n=2',(Path(path)/'a.ts').read_text());return 0,{'matches':[]}
   with patch.object(bridge,'scan',side_effect=scan),patch.object(bridge,'invoke',return_value={'findings':[]}):bridge.review(repo,'all',False,True,True,base_ref=base,head_ref=head)
 def test_orphan_head_and_conflicting_exploration_rejected(self):
  with self.assertRaises(bridge.BridgeError):bridge.review('.','backend',False,False,head_ref='HEAD')
  with self.assertRaises(bridge.BridgeError):bridge.review('.','backend',False,True,allow_disk_exploration=True)
