"""Behaviorally verified Domain 2 fixtures through the production scanner."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import subprocess
from src.cli.scanner import ZeroNitScanner

FIXTURES = json.loads((Path(__file__).parent / "fixtures/framework_repairs/cases.json").read_text())

class FrameworkRepairs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scanner = ZeroNitScanner(scope="all")

    def test_vary_covers_the_actual_request_headers(self):
        template = '''export async function GET(request) {
  const viewer = request.headers.get("X-Tenant-ID") ?? "guest";
  return new Response(JSON.stringify({viewer}), {headers: {"Cache-Control": "public, s-maxage=60", Vary: VARY}});
}'''
        for vary, broken in [('"x-tenant-id"',False),('"Accept-Encoding, X-TENANT-ID"',False),
                              ('"Cookie"',True),('"x-viewer-id"',True),('"*"',False)]:
            for lang in ("typescript","javascript"):
                with self.subTest(vary=vary,lang=lang):
                    result=self.scanner.scan_snippet(template.replace("VARY",vary),lang)
                    self.assertFalse(result.has_error,result.error_message)
                    self.assertEqual(any(m.rule_id.startswith("frame-5-") for m in result.matches),broken)

    def test_additional_auth_and_redirect_shapes(self):
        sources=[
            ('"use server"; import {getServerSession} from "next-auth"; export async function a(){const session=await getServerSession(); if(!session.user.email){throw Error();} await db.update({});}', "frame-1-", False),
            ('"use server"; export async function a(){await db.update({});}', "frame-1-", True),
            ('"use server"; import {getServerSession} from "next-auth"; export async function a(){const session=await getServerSession(); await db.update({}); if(!session?.user?.email)throw Error();}', "frame-1-", True),
            ('"use server"; import {getServerSession} from "next-auth"; export async function a(){const session=await getServerSession(); if(!session?.user?.email){console.log("denied");} await db.update({});}', "frame-1-", True),
            ('"use server"; import {redirect as bounce} from "next/navigation"; export async function a(formData){const next=formData.get("next"); bounce(String(next ?? "/"));}', "frame-4-", True),
            ('"use server"; function redirect(x){throw Error();} export async function a(formData){redirect(formData.get("next"));}', "frame-4-", False),
            ('"use server"; import {redirect} from "next/navigation"; export async function a(formData,redirect){redirect(formData.get("next"));}', "frame-4-", False),
            ('"use server"; import {redirect} from "next/navigation"; export async function a(formData){const redirect=()=>{}; redirect(formData.get("next"));}', "frame-4-", False),
            ('"use server"; import {redirect} from "next/navigation"; export async function a(formData){function redirect(x){throw Error();} redirect(formData.get("next"));}', "frame-4-", False),
            ('"use server"; import {redirect} from "next/navigation"; export async function a(formData){if(false){const redirect=()=>{};} redirect(formData.get("next"));}', "frame-4-", True),
            ('"use server"; import {redirect} from "next/navigation"; export async function a(formData){const next=formData.get("next"); if(next!=="/alpha" && next!=="/beta"){redirect("/alpha");} redirect(next);}', "frame-4-", False),
            ('"use server"; import {redirect} from "next/navigation"; export async function a(formData){const next=formData.get("next"); if(next!=="/alpha" && next!=="/beta"){console.log("deny");} redirect(next);}', "frame-4-", True),
        ]
        for lang in ("typescript","tsx","javascript"):
            for source,prefix,broken in sources:
                with self.subTest(lang=lang,source=source):
                    result=self.scanner.scan_snippet(source,lang)
                    self.assertFalse(result.has_error,result.error_message)
                    self.assertEqual(any(m.rule_id.startswith(prefix) for m in result.matches),broken)

    def test_cache_payload_and_vary_controls(self):
        for lang in ("typescript","javascript"):
            for policy,reads,payload,vary,broken in [
                ("public, s-maxage=60",'const a=request.headers.get("x-a");', '{a}', '"x-a"',False),
                ("public, s-maxage=60",'const a=request.headers.get("x-a"); const b=request.headers.get("cookie");', '{a,b}', '"x-a"',True),
                ("public, s-maxage=60",'const a=request.headers.get("x-a"); const b=request.headers.get("cookie");', '{a,b}', '"x-a, Cookie"',False),
                ("private, no-store",'const a=request.headers.get("x-a");', '{a}', '"unrelated"',False),
                ("public, s-maxage=0",'const a=request.headers.get("x-a");', '{a}', '"unrelated"',False),
                ("public, s-maxage=60",'const a=request.headers.get("x-a");', '{fixed:1}', '"unrelated"',False),
            ]:
                with self.subTest(lang=lang,policy=policy,vary=vary):
                    source=f'export async function GET(request){{{reads} const h={{"Cache-Control":"{policy}",Vary:{vary}}}; return new Response(JSON.stringify({payload}),{{headers:h}});}}'
                    result=self.scanner.scan_snippet(source,lang)
                    self.assertFalse(result.has_error,result.error_message)
                    self.assertEqual(any(m.rule_id.startswith("frame-5-") for m in result.matches),broken)

    def test_cache_proof_errors_never_return_clean(self):
        source='export async function GET(request){const a=request.headers.get("x-a");return Response.json({a},{headers:{"Cache-Control":"public, s-maxage=60",Vary:"x-a"}});}'
        def corrupt(*args,stdout,**kwargs):
            stdout.write(b'{}\n')
            return subprocess.CompletedProcess([],0,None,b"")
        for error in (patch("src.cli.cache_partition.run_native",side_effect=subprocess.TimeoutExpired("ast-grep",1)),
                      patch("src.cli.cache_partition.run_native",side_effect=corrupt)):
            with error:
                result=self.scanner.scan_snippet(source,"javascript")
                self.assertEqual(result.exit_code,2)
                self.assertFalse(result.clean)

    def test_aliased_session_and_shadowed_response(self):
        source='"use server"; import {getServerSession as sessionForRequest} from "next-auth"; export async function act(){const session=await sessionForRequest(); if(!session?.user?.email)throw Error(); await db.update({});}'
        result=self.scanner.scan_snippet(source,"typescript")
        self.assertFalse(result.has_error,result.error_message)
        self.assertFalse(any(m.rule_id.startswith("frame-1-") for m in result.matches))
        source='class Response {constructor(a,b){}} export async function GET(request){return new Response(request.headers.get("x-a"),{headers:{"Cache-Control":"public, s-maxage=60"}});}'
        result=self.scanner.scan_snippet(source,"javascript")
        self.assertFalse(result.has_error,result.error_message)
        self.assertFalse(any(m.rule_id.startswith("frame-5-") for m in result.matches))

    def test_aliased_auth_binding_is_not_shadowed(self):
        prefix='"use server"; import {getServerSession as sessionForRequest} from "next-auth";'
        for extra,parameter in [("", "sessionForRequest"),("const sessionForRequest=async()=>({user:{email: \"demo\"}});","")]:
            source=prefix+f"export async function act({parameter}){{"+extra+"const session=await sessionForRequest(); if(!session?.user?.email)throw Error(); await db.update({});}"
            result=self.scanner.scan_snippet(source,"typescript")
            self.assertFalse(result.has_error,result.error_message)
            self.assertTrue(any(m.rule_id.startswith("frame-1-") for m in result.matches))

    def test_memory_limited_batch_keeps_both_halves_and_syntax_evidence(self):
        def once(paths,**kwargs):
            if len(paths)>1:
                return [],"ast-grep failed: memory allocation of 1572864 bytes failed",[]
            self.scanner._last_syntax=({paths[0]:"bad"}, {paths[0]:("source","repair")})
            return [{"file":paths[0]}],None,[]
        with patch.object(self.scanner,"_execute_ast_grep_chunk_once",side_effect=once,create=True):
            matches,error,skipped=self.scanner._execute_ast_grep_chunk(["one.ts","two.ts"],validate_syntax=True)
        self.assertIsNone(error)
        self.assertEqual([m["file"] for m in matches],["one.ts","two.ts"])
        self.assertEqual(set(self.scanner._last_syntax[0]),{"one.ts","two.ts"})
        self.assertEqual(set(self.scanner._last_syntax[1]),{"one.ts","two.ts"})

    def test_nonretryable_failures_remain_explicit(self):
        for paths,message in [(["one.ts","two.ts"],"ast-grep scan timed out"),
                              (["one.ts"],"ast-grep failed: memory allocation of 100 bytes failed")]:
            with patch.object(self.scanner,"_execute_ast_grep_chunk_once",return_value=([],message,[]),create=True) as call:
                matches,error,skipped=self.scanner._execute_ast_grep_chunk(paths,validate_syntax=True)
            self.assertEqual(error,message)
            call.assert_called_once()

    def test_rule_partition_retry_discards_failed_output_and_keeps_all_rules(self):
        from src.cli import scanner as module
        original=module.run_native
        calls=[]
        def constrained(command,**kwargs):
            calls.append(command)
            if len(calls)<=2:
                kwargs["stdout"].write(b"discard this failed output")
                message=(b"memory allocation of 1572864 bytes failed" if len(calls)==1
                         else b"thread '<unknown>' has overflowed its stack")
                return subprocess.CompletedProcess(command,3221226505,None,message)
            return original(command,**kwargs)
        source='async function run(items){items.forEach(async n=>{await save(n);}); knex.raw("SELECT * FROM t WHERE id="+input);}'
        with patch.object(module,"run_native",side_effect=constrained):
            result=self.scanner.scan_snippet(source,"typescript")
        self.assertFalse(result.has_error,result.error_message)
        self.assertEqual({m.rule_id for m in result.matches},{"ca-2-foreach-async","sec-1-sql-injection-typescript"})
        self.assertGreaterEqual(len(calls),4)

    def test_next_flow_safe_controls(self):
        sources=[
          ('"use server"; import {redirect} from "next/navigation"; export async function a(input){const next=input.continueTo??"/"; const check=next.startsWith("/") || next.startsWith("https://"); if(check){redirect("/safe");}}',"frame-4-",False),
          ('"use server"; import {redirect} from "next/navigation"; export async function a(other){const input={continueTo:"/safe"}; const next=input.continueTo??"/"; const check=next.startsWith("/") || next.startsWith("https://"); if(check){redirect(next);}}',"frame-4-",False),
          ('"use server"; import {redirect} from "next/navigation"; export async function a(input){const next=input.continueTo??"/"; if(next!=="/alpha" && next!=="/beta"){throw Error();}redirect(next);}',"frame-4-",False),
          ('export async function GET(request){const token=request.headers.get("cookie");const ok=!!token;const payload={ok};return Response.json(payload,{headers:{"Cache-Control":"private, no-store"}});}',"frame-5-",False),
          ('export async function GET(request){const token=request.headers.get("cookie");const ok=!!token;const payload={ok};return Response.json(payload,{headers:{"Cache-Control":"public, s-maxage=60",Vary:"Cookie"}});}',"frame-5-",False),
          ('export async function GET(request){const token=request.headers.get("cookie");const ok=!!token;const payload={ok};return Response.json(payload,{headers:{"Cache-Control":"public, s-maxage=60",Vary:"Accept-Encoding"}});}',"frame-5-",True),
        ]
        for lang in ("typescript","javascript"):
            for source,family,broken in sources:
                with self.subTest(lang=lang,source=source):
                    r=self.scanner.scan_snippet(source,lang)
                    self.assertFalse(r.has_error,r.error_message)
                    self.assertEqual(any(m.rule_id.startswith(family) for m in r.matches),broken)

    def test_next_three_verified_behaviors(self):
        cases=json.loads((Path(__file__).parent/"fixtures/framework_repairs/next_cases.json").read_text())
        for case in cases:
            with self.subTest(case=case["id"]):
                result=self.scanner.scan_snippet(case["source"],case["language"])
                self.assertFalse(result.has_error,result.error_message)
                self.assertTrue(any(m.rule_id.startswith(case["family"]+"-") for m in result.matches))

    def test_behaviorally_verified_cases(self):
        with tempfile.TemporaryDirectory() as tmp:
            for c in FIXTURES:
                (Path(tmp) / c["file"]).write_text(c["revised_source"],encoding="utf8")
            r=self.scanner.scan_paths([tmp])
            self.assertFalse(r.has_error,r.error_message or r.skipped_files)
            for c in FIXTURES:
                with self.subTest(case=c["file"]):
                    matches=[m for m in r.matches if Path(m.file).name==c["file"] and m.rule_id==c["rule"]]
                    self.assertEqual(bool(matches),c["label"]=="broken")
                    if matches:
                        self.assertEqual(matches[0].match_data["range"]["start"]["line"]+1,c["expected_line"])
                    else:
                        self.assertFalse(any(Path(m.file).name==c["file"] for m in r.matches))
