"""Adversarial controls for bounded precision and startup work."""
import json
import os
from pathlib import Path
import tempfile
import subprocess
import unittest
from unittest.mock import patch

from src.cli import compiler
from src.cli.scanner import ZeroNitScanner
from src.cli.frame_imports import ImportProof


class PrecisionPerformance(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scanner = ZeroNitScanner()

    def test_frame_probe_failures_are_incomplete_and_keep_candidates(self):
        from src.cli import frame_imports

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            subprocess.run(["git", "init", "-q", str(root)], check=True, capture_output=True)
            target = root / "Client.tsx"
            target.write_text('import React from "react"; export function Client(){return window.location.href;}')
            (root / "page.tsx").write_text(
                'import dynamic from "next/dynamic"; const C=dynamic(()=>import("./Client"),{ssr:false});'
            )
            baseline = self.scanner.scan_paths([target])
            self.assertTrue(baseline.clean, baseline.error_message)
            self.assertEqual(baseline.rule_suppressed_findings, 1)

            original = frame_imports.filter_client_only

            def expired(matches, command, timeout, **kwargs):
                return original(matches, command, 0, **kwargs)

            def malformed(*args, stdout, **kwargs):
                stdout.write(b'{"file":')
                return subprocess.CompletedProcess(args, 0, None, b"")

            for reason, fault in (
                ("malformed", patch.object(frame_imports, "run_native", side_effect=malformed)),
                ("empty", patch.object(frame_imports, "run_native",
                                       return_value=subprocess.CompletedProcess([], 1, None, b""))),
                ("deadline", patch.object(frame_imports, "filter_client_only", expired)),
                ("timeout", patch.object(frame_imports, "run_native",
                                         side_effect=subprocess.TimeoutExpired("ast-grep", 1))),
                ("exit", patch.object(frame_imports, "run_native",
                                      return_value=subprocess.CompletedProcess([], 2, None, b"failure"))),
            ):
                with self.subTest(reason=reason), fault:
                    result = self.scanner.scan_paths([target])
                    self.assertEqual(result.exit_code, 2)
                    self.assertFalse(result.clean)
                    self.assertIn("FRAME-3", result.error_message)
                    self.assertIn(reason, result.error_message.lower())
                    self.assertEqual(result.rule_suppressed_findings, 0)
                    self.assertEqual([m.rule_id for m in result.matches], ["frame-3-ssr-window-guard-tsx"])

    def test_failed_frame_index_cannot_suppress_later_candidates(self):
        from src.cli.frame_imports import filter_client_only

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / ".git").mkdir()
            matches = [{"ruleId": "frame-3-example", "file": str(root / name)} for name in ("a.ts", "b.ts")]
            with patch("src.cli.frame_imports.ImportProof") as proof:
                proof.return_value._index.side_effect = ValueError("unsupported syntax")
                proof.return_value.client_only.return_value = True
                self.assertEqual(filter_client_only(matches, [], 15), matches)
                proof.return_value.client_only.assert_not_called()
                proof.return_value._index.assert_called_once()

    def test_independent_review_regressions(self):
        import importlib.util
        from types import SimpleNamespace
        spec=importlib.util.spec_from_file_location('hardening_cases',Path(__file__).with_name('hardening_review_cases.py'))
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        for result in module.run(SimpleNamespace(engine=Path(__file__).resolve().parents[1])):
            with self.subTest(case=result['name']):
                self.assertTrue(result['passes'],result)

    def test_javascript_literals_fail_closed_without_python_syntax_errors(self):
        callers=[
            'import dynamic from "next/dynamic";const C=dynamic(()=>import("./\\u{43}lient"),{ssr:false});',
            'import path from "node:path";const mod=path.join(__dirname,"\\u{43}lient.tsx");require(mod);',
            'import path from "node:path";const mod=path.join(__dirname,filename);require(mod);',
        ]
        for caller in callers:
            with self.subTest(caller=caller),tempfile.TemporaryDirectory() as directory:
                root=Path(directory)
                subprocess.run(['git','init','-q',directory],check=True,capture_output=True)
                target=root/'Client.tsx'
                target.write_text('import React from "react";export function Client(){return window.location.href;}',encoding='utf8')
                (root/'caller.tsx').write_text(caller,encoding='utf8')
                result=self.scanner.scan_paths([target])
                self.assertFalse(result.has_error,result.error_message)
                self.assertTrue(any(m.rule_id.startswith('frame-3-') for m in result.matches))

    def test_false_state_only_suppresses_deferred_setters(self):
        prefix = 'import React, {useState, useEffect, useCallback} from "react";\n'
        cases = [
            ('const [flag,setFlag]=useState(false); return flag && document.body;', False),
            ('const [flag,setFlag]=React.useState(false); return flag ? document.body : null;', False),
            ('const [flag,setFlag]=React.useState(true); return flag && document.body;', True),
            ('const [flag,setFlag]=useState(true); return flag && document.body;', True),
            ('const [flag,setFlag]=useState(false); return document.body;', True),
            ('return flag && document.body;', True),
            ('const [flag,setFlag]=useState(false); setFlag(true); return flag && document.body;', True),
            ('const [flag,setFlag]=useState(false); useEffect(()=>setFlag(true),[]); return flag && document.body;', False),
            ('const [flag,setFlag]=useState(false); [1].map(()=>setFlag(true)); return flag && document.body;', True),
            ('const [flag,setFlag]=useState(false); const update=useCallback(()=>setFlag(true),[]); useEffect(()=>update(),[]); return flag && document.body;', False),
            ('const [flag,setFlag]=useState(false); const update=useCallback(()=>setFlag(true),[]); update(); return flag && document.body;', True),
            ('const [flag,setFlag]=useState(false); useEffect((()=>{setFlag(true);return ()=>{};})(),[]); return flag && document.body;', True),
            ('const [flag,setFlag]=useState(false); const useEffect=(f)=>f(); useEffect(()=>setFlag(true),[]); return flag && document.body;', True),
            ('const [flag,setFlag]=useState(false); return flag ? document.body : null;', False),
            ('const [flag,setFlag]=useState(true); return flag ? document.body : null;', True),
            ('const [flag,setFlag]=useState(false); function invoke({useEffect}){useEffect(()=>setFlag(true),[])} invoke({useEffect:f=>f()}); return flag && document.body;', True),
            ('const [flag,setFlag]=useState(false); {const {flag}={flag:true}; return flag && document.body;}', True),
            ('const [flag,setFlag]=useState(false); useCallback(()=>setFlag(true),[])(); return flag && document.body;', True),
            ('const [flag,setFlag]=useState(false); {function flag(){return true;} return flag && document.body;}', True),
            ('const [flag,setFlag]=useState(false); {class flag{} return flag && document.body;}', True),
            ('const [flag,setFlag]=useState(false); try{throw {useEffect:f=>f()};}catch({useEffect}){useEffect(()=>setFlag(true),[])} return flag && document.body;', True),
            ('const [flag,setFlag]=useState(false); eval("setFlag(true)"); return flag && document.body;', True),
            ('React.useState=()=>[true,()=>{}]; const [flag,setFlag]=React.useState(false); return flag && document.body;', True),
            ('Object.assign(React,{useState:()=>[true,()=>{}]}); const [flag,setFlag]=React.useState(false); return flag && document.body;', True),
            ('const [flag,setFlag]=useState(false); {const fl\\u0061g=true; return flag && document.body;}', True),
        ]
        with tempfile.TemporaryDirectory() as directory:
            for body, expected in cases:
                for extension in ('.ts','.tsx','.js','.jsx'):
                    with self.subTest(body=body,extension=extension):
                        file=Path(directory)/('component'+extension)
                        file.write_text(prefix + 'export function Component(){' + body + '}', encoding='utf8')
                        result = self.scanner.scan_paths([file])
                        self.assertFalse(result.has_error, result.error_message)
                        self.assertEqual(any(m.rule_id.startswith('frame-3-') for m in result.matches), expected)
            for declaration in ('enum flag { A }','namespace flag { export const x=1; }'):
                for extension in ('.ts','.tsx'):
                    with self.subTest(declaration=declaration,extension=extension):
                        file=Path(directory)/('component'+extension)
                        file.write_text(prefix+'export function Component(){const [flag,setFlag]=useState(false);{'+declaration+' return flag && document.body;}}',encoding='utf8')
                        result=self.scanner.scan_paths([file])
                        self.assertFalse(result.has_error,result.error_message)
                        self.assertTrue(any(m.rule_id.startswith('frame-3-') for m in result.matches))
            for initial,expected in [('false',False),('true',True)]:
                for extension in ('.ts','.tsx'):
                    with self.subTest(type_reference=initial,extension=extension):
                        file=Path(directory)/('component'+extension)
                        file.write_text(prefix+'export function Component(){const [flag,setFlag]=useState('+initial+'); const handler=(event:React.MouseEvent)=>event; return flag && document.body;}',encoding='utf8')
                        result=self.scanner.scan_paths([file])
                        self.assertFalse(result.has_error,result.error_message)
                        self.assertEqual(any(m.rule_id.startswith('frame-3-') for m in result.matches),expected)

    def test_cache_verifies_source_bytes_and_outputs(self):
        import yaml
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); rules = root / 'rules'; rules.mkdir()
            source = rules / 'one.yaml'
            source.write_text(yaml.safe_dump(dict(id='one', language='typescript', matcher={'rule':{'pattern':'danger()'}})))
            kwargs=dict(target_compiled_dir=root/'compiled', target_sgconfig=root/'sg.yml', rules_dirs=[rules], metadata_only=True)
            compiler.compile_rules(**kwargs)
            with patch.object(compiler, 'load_catalog', side_effect=AssertionError('warm cache parsed YAML')):
                self.assertIn('one', compiler.compile_rules(**kwargs)[0])
            old = source.stat()
            source.write_text(source.read_text().replace('danger()', 'safety()'))
            os.utime(source, ns=(old.st_atime_ns, old.st_mtime_ns))
            self.assertEqual(compiler.compile_rules(**kwargs)[0]['one']['matcher']['rule']['pattern'], 'safety()')
            output=root/'compiled'/'one.yml'; output.write_text('corrupt')
            compiler.compile_rules(**kwargs)
            self.assertIn('safety()', output.read_text())
            cache=root/'compiled'/'.catalog-cache.json'; cache.write_text('{}')
            self.assertIn('one', compiler.compile_rules(**kwargs)[0])
            source.unlink()
            self.assertEqual(compiler.compile_rules(**kwargs)[0], {})
            self.assertFalse(output.exists())

    def test_revision_policy_is_checked_before_native_buffers(self):
        events=[]
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory); (root/'.git').mkdir()
            file=root/'component.tsx'
            file.write_text('"use client"; export function Component(){return window.location.href;}')
            native=self.scanner._execute_ast_grep_chunk
            def execute(paths, *args, **kwargs):
                events.append('native'); return native(paths, *args, **kwargs)
            def policy(path):
                events.append('policy'); return {'frame-3':['**']}
            with patch('src.cli.scanner.load_rule_ignores',side_effect=policy), patch.object(
                    self.scanner,'_execute_ast_grep_chunk',side_effect=execute):
                result=self.scanner.scan_paths([file])
            self.assertEqual(events[:2],['policy','native'])
            self.assertEqual(result.rule_suppressed_findings,1)

    def test_factory_aliases_and_uppercase_importers_keep_findings(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);subprocess.run(['git','init','-q',directory],check=True,capture_output=True)
            target=root/'Client.tsx';target.write_text('import React from "react"; export function Client(){return window.location.href;}')
            (root/'safe.tsx').write_text('import dynamic from "next/dynamic";const C=dynamic(()=>import("./Client"),{ssr:false});')
            other=root/'other.tsx'
            for code in [
                'import {createRequire} from "node:module"; const load=createRequire(import.meta.url); load("./Client");',
                'import {createRequire as makeRequire} from "node:module"; const load=makeRequire(import.meta.url); load("./Client");',
                'import {Client} from "./Client";',
                'module["require"]("./Cli"+"ent");',
            ]:
                with self.subTest(code=code):
                    other.write_text(code)
                    self.assertFalse(ImportProof(root,self.scanner.ast_grep_cmd,20).client_only(target))
            other.unlink();(root/'other.TSX').write_text('import {Client} from "./Client";')
            self.assertFalse(ImportProof(root,self.scanner.ast_grep_cmd,20).client_only(target))
            (root/'other.TSX').unlink()
            nested=root/'components'/'Client.tsx';nested.parent.mkdir();nested.write_text(target.read_text())
            target.write_text('export function Client(){return null;}')
            (root/'safe.tsx').write_text('import dynamic from "next/dynamic";const C=dynamic(()=>import("./components/Client"),{ssr:false});')
            other.write_text('import {createRequire} from "node:module";const load=createRequire('+json.dumps(str(nested.parent/'base.js'))+');load("./Client");')
            self.assertFalse(ImportProof(root,self.scanner.ast_grep_cmd,20).client_only(nested))

    def test_framework_route_importers_are_implicit(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory).resolve();subprocess.run(['git','init','-q',directory],check=True,capture_output=True)
            (root/'package.json').write_text(json.dumps({'name':'route-fixture','dependencies':{'next':'14.2.0'}}))
            for relative,expected in [('pages/Client.tsx',False),('app/shop/page.tsx',False),('components/Client.tsx',True)]:
                with self.subTest(relative=relative):
                    target=root/relative;target.parent.mkdir(parents=True,exist_ok=True)
                    target.write_text('"use client";export default function Client(){return window.location.href;}')
                    (root/'caller.tsx').write_text('import dynamic from "next/dynamic";const C=dynamic(()=>import("./'+relative[:-4]+'"),{ssr:false});')
                    self.assertEqual(ImportProof(root,self.scanner.ast_grep_cmd,20).client_only(target),expected)
            (root/'package.json').write_text(json.dumps({'name':'route-fixture','main':'components/Client.tsx'}))
            self.assertFalse(ImportProof(root,self.scanner.ast_grep_cmd,20).client_only(target))

    def test_all_importers_must_prove_client_only(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory).resolve()
            subprocess.run(['git','init','-q',str(root)],check=True,capture_output=True)
            target=root/'Client.tsx'
            target.write_text('import React from "react"; export function Client(){return window.location.href;}')
            config=root/'tsconfig.json'
            config.write_text(json.dumps({'compilerOptions':{'baseUrl':'.','paths':{'@client':['Client.tsx']}}}))
            caller=root/'page.tsx'
            cases=[
                ('import dynamic from "next/dynamic"; const C=dynamic(()=>import("./Client"),{ssr:false});',True),
                ('import dynamic from "next/dynamic"; const C=dynamic(()=>import("@client").then((m)=>m.Client),{ssr:false});',True),
                ('import dynamic from "next/dynamic"; const C=dynamic(()=>import("./Client"),{ssr:true});',False),
                ('import {Client} from "./Client";',False),
                ('export {Client} from "./Client";',False),
                ('const C=dynamic(()=>import("./Client"),{ssr:false});',False),
                ('import dynamic from "next/dynamic"; function page(dynamic){return dynamic(()=>import("./Client"),{ssr:false});}',False),
                ('import dynamic from "next/dynamic"; const C=dynamic(()=>import("./Client"),{ssr:false,...options});',False),
                ('import dynamic from "next/dynamic"; const C=dynamic(()=>import("@missing/Client"),{ssr:false});',False),
                ('import dynamic from "next/dynamic"; const C=dynamic(()=>import("./Client"),{ssr:false}); import(variable);',False),
            ]
            for text,expected in cases:
                with self.subTest(text=text):
                    caller.write_text(text)
                    proof=ImportProof(root,self.scanner.ast_grep_cmd,20)
                    self.assertEqual(proof.client_only(target),expected)
            caller.write_text(cases[0][0])
            other=root/'other.tsx';other.write_text('import /* comment */ {Client} from /* comment */ "./Cli\\u0065nt";')
            self.assertFalse(ImportProof(root,self.scanner.ast_grep_cmd,20).client_only(target))
            other.unlink()
            result=self.scanner.scan_paths([target])
            self.assertFalse(any(m.rule_id.startswith('frame-3-') for m in result.matches))
            self.assertEqual(result.rule_suppressed_findings,1)


if __name__ == '__main__':
    unittest.main()
