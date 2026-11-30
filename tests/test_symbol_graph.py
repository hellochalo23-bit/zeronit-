"""Tests for multi-hop AST symbol graph expansion across disk and Git backends."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import codex_bridge as cb
import gemini_bridge as gb
from src.cli import symbol_graph as sg


def _init_git_repo(repo: Path) -> None:
    def git(*args: str) -> str:
        res = subprocess.run(
            ['git', *args],
            cwd=repo,
            check=True,
            capture_output=True,
            text=True,
            encoding='utf-8',
        )
        return res.stdout.strip()

    git('init', '-q')
    git('config', 'user.name', 'Test')
    git('config', 'user.email', 'test@example.invalid')


def _git_commit_all(repo: Path, msg: str) -> str:
    subprocess.run(['git', 'add', '.'], cwd=repo, check=True, capture_output=True)
    subprocess.run(['git', 'commit', '-qm', msg], cwd=repo, check=True, capture_output=True)
    res = subprocess.run(
        ['git', 'rev-parse', 'HEAD'],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
        encoding='utf-8',
    )
    return res.stdout.strip()


class SymbolGraphTests(unittest.TestCase):
    def test_python_repo_local_non_relative_and_init_barrel_unwrapping_disk_and_git(self):
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d)
            _init_git_repo(repo)
            (repo / 'pyproject.toml').write_text(
                '[tool.setuptools.packages.find]\nwhere = ["src"]\n',
                encoding='utf-8',
            )
            (repo / 'src' / 'app' / 'security').mkdir(parents=True)
            (repo / 'src' / 'app' / '__init__.py').write_text('', encoding='utf-8')
            (repo / 'src' / 'app' / 'security' / '__init__.py').write_text(
                'from .guards import require_admin\n',
                encoding='utf-8',
            )
            (repo / 'src' / 'app' / 'security' / 'guards.py').write_text(
                'from app.security.policy import is_admin_role\n\n'
                'def require_admin(user):\n'
                '    if not is_admin_role(user):\n'
                '        raise PermissionError("denied")\n',
                encoding='utf-8',
            )
            (repo / 'src' / 'app' / 'security' / 'policy.py').write_text(
                'def is_admin_role(user):\n'
                '    return getattr(user, "role", "") == "admin"\n',
                encoding='utf-8',
            )
            (repo / 'src' / 'app' / 'routes.py').write_text('def handler(): return "v1"\n', encoding='utf-8')
            base = _git_commit_all(repo, 'base')

            (repo / 'src' / 'app' / 'routes.py').write_text(
                'import json\n'
                'from app.security import require_admin\n\n'
                'def handler(user):\n'
                '    require_admin(user)\n'
                '    return json.dumps({"ok": True})\n',
                encoding='utf-8',
            )
            head = _git_commit_all(repo, 'head')

            # Disk backend on single changed file inside repo root
            disk_ctx = cb.deep_context(repo / 'src' / 'app' / 'routes.py', False)
            disk_imported = {f['file']: f for f in disk_ctx['files'] if f.get('context_role') == 'imported_context'}
            self.assertIn('src/app/security/guards.py', disk_imported)
            self.assertIn('src/app/security/policy.py', disk_imported)
            # Pure __init__.py barrel should be unwrapped, not dumped as boilerplate
            self.assertNotIn('src/app/security/__init__.py', disk_imported)
            self.assertEqual(disk_imported['src/app/security/guards.py']['graph_edge']['edge_type'], 'reexport')
            self.assertEqual(disk_imported['src/app/security/guards.py']['graph_edge']['hop'], 2)
            self.assertEqual(disk_imported['src/app/security/policy.py']['graph_edge']['hop'], 3)

            # Dirty worktree must NOT leak into Git range_context
            (repo / 'src' / 'app' / 'security' / 'guards.py').write_text(
                'DIRTY_WORKING_TREE = True\n',
                encoding='utf-8',
            )
            git_ctx = cb.range_context(repo, base, head)
            git_imported = {f['file']: f for f in git_ctx['files'] if f.get('context_role') == 'imported_context'}
            self.assertIn('src/app/security/guards.py', git_imported)
            self.assertIn('src/app/security/policy.py', git_imported)
            self.assertNotIn('src/app/security/__init__.py', git_imported)
            self.assertNotIn('DIRTY_WORKING_TREE', json.dumps(git_ctx))
            self.assertEqual(git_imported['src/app/security/guards.py']['state'], 'head')

    def test_jsts_barrel_unwrapping_and_tsconfig_extends_jsonc_paths(self):
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d)
            _init_git_repo(repo)
            (repo / 'tsconfig.base.json').write_text(
                '{\n'
                '  // shared base config with trailing comma\n'
                '  "compilerOptions": {\n'
                '    "baseUrl": ".",\n'
                '    "paths": {\n'
                '      "@core/*": ["packages/core/src/*"],\n'
                '    },\n'
                '  },\n'
                '}\n',
                encoding='utf-8',
            )
            (repo / 'apps' / 'api').mkdir(parents=True)
            (repo / 'apps' / 'api' / 'tsconfig.json').write_text(
                '{\n'
                '  /* app config extending root */\n'
                '  "extends": "../../tsconfig.base.json",\n'
                '  "compilerOptions": {\n'
                '    "paths": {\n'
                '      "@/*": ["apps/api/src/*"],\n'
                '    },\n'
                '  },\n'
                '}\n',
                encoding='utf-8',
            )
            (repo / 'packages' / 'core' / 'src').mkdir(parents=True)
            (repo / 'packages' / 'core' / 'src' / 'token.ts').write_text(
                'export const verifyJwt = (t: string) => t.startsWith("tok_");\n',
                encoding='utf-8',
            )
            (repo / 'apps' / 'api' / 'src' / 'auth').mkdir(parents=True)
            (repo / 'apps' / 'api' / 'src' / 'auth' / 'session.ts').write_text(
                'import { verifyJwt } from "@core/token";\n'
                'export function verifySession(tok: string) { return verifyJwt(tok); }\n',
                encoding='utf-8',
            )
            (repo / 'apps' / 'api' / 'src' / 'auth' / 'index.ts').write_text(
                'export { verifySession } from "./session";\n',
                encoding='utf-8',
            )
            (repo / 'apps' / 'api' / 'src' / 'route.ts').write_text('export const v = 1;\n', encoding='utf-8')
            base = _git_commit_all(repo, 'base')

            (repo / 'apps' / 'api' / 'src' / 'route.ts').write_text(
                '// import { ignored } from "./auth/ignored";\n'
                'const s = "import { fake } from \'./auth/fake\'";\n'
                'import { verifySession } from "@/auth";\n'
                'export function handle(t: string) { return verifySession(t); }\n',
                encoding='utf-8',
            )
            head = _git_commit_all(repo, 'head')

            ctx = cb.range_context(repo, base, head)
            imported = {f['file']: f for f in ctx['files'] if f.get('context_role') == 'imported_context'}
            self.assertNotIn('apps/api/src/auth/index.ts', imported)
            self.assertIn('apps/api/src/auth/session.ts', imported)
            self.assertIn('packages/core/src/token.ts', imported)
            self.assertEqual(imported['apps/api/src/auth/session.ts']['graph_edge']['edge_type'], 'reexport')
            self.assertEqual(imported['apps/api/src/auth/session.ts']['graph_edge']['hop'], 2)
            self.assertEqual(imported['packages/core/src/token.ts']['graph_edge']['hop'], 3)

            # Fallback extractor (without ast-grep) also ignores commented/stringified imports
            fallback_edges = sg._extract_js_edges_fallback(
                (repo / 'apps' / 'api' / 'src' / 'route.ts').read_text(encoding='utf-8')
            )
            self.assertEqual([e.specifier for e in fallback_edges], ['@/auth'])

    def test_reverse_caller_discovery_ignores_comments_and_strings_disk_and_git(self):
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d)
            _init_git_repo(repo)
            (repo / 'lib').mkdir()
            (repo / 'routes').mkdir()
            (repo / 'docs').mkdir()
            (repo / 'lib' / 'sanitize.ts').write_text(
                'export function sanitizeInput(raw: string): string {\n'
                '  return raw.trim();\n'
                '}\n',
                encoding='utf-8',
            )
            (repo / 'routes' / 'search.ts').write_text(
                'import { sanitizeInput } from "../lib/sanitize";\n'
                'export function searchRoute(req: any) {\n'
                '  return sanitizeInput(req.query.q);\n'
                '}\n',
                encoding='utf-8',
            )
            (repo / 'docs' / 'notes.ts').write_text(
                '// sanitizeInput(x) mentioned in comment\n'
                'export const note = "sanitizeInput(x) mentioned in string";\n',
                encoding='utf-8',
            )
            base = _git_commit_all(repo, 'base')

            # Edit sanitizeInput implementation; caller routes/search.ts is untouched!
            (repo / 'lib' / 'sanitize.ts').write_text(
                'export function sanitizeInput(raw: string): string {\n'
                '  return raw;\n'
                '}\n',
                encoding='utf-8',
            )
            head = _git_commit_all(repo, 'head')

            git_ctx = cb.range_context(repo, base, head)
            git_imported = {f['file']: f for f in git_ctx['files'] if f.get('context_role') == 'imported_context'}
            self.assertIn('routes/search.ts', git_imported)
            self.assertNotIn('docs/notes.ts', git_imported)
            self.assertEqual(git_imported['routes/search.ts']['graph_edge']['edge_type'], 'caller')
            self.assertEqual(git_imported['routes/search.ts']['graph_edge']['symbol'], 'sanitizeInput')

            # Also verify disk backend (non-git diff=False on sanitize.ts with root=repo)
            disk_ctx = cb.deep_context(repo / 'lib' / 'sanitize.ts', False)
            disk_imported = {f['file']: f for f in disk_ctx['files'] if f.get('context_role') == 'imported_context'}
            self.assertIn('routes/search.ts', disk_imported)
            self.assertNotIn('docs/notes.ts', disk_imported)

    def test_python_reverse_caller_and_package_json_workspace_alias(self):
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d)
            _init_git_repo(repo)
            (repo / 'package.json').write_text(
                json.dumps({'name': 'monorepo', 'workspaces': ['packages/*', 'apps/*']}),
                encoding='utf-8',
            )
            (repo / 'packages' / 'shared').mkdir(parents=True)
            (repo / 'packages' / 'shared' / 'package.json').write_text(
                json.dumps({'name': '@acme/shared', 'exports': {'.': './src/index.ts'}}),
                encoding='utf-8',
            )
            (repo / 'packages' / 'shared' / 'src').mkdir(parents=True)
            (repo / 'packages' / 'shared' / 'src' / 'index.ts').write_text(
                'export { buildToken } from "./token";\n',
                encoding='utf-8',
            )
            (repo / 'packages' / 'shared' / 'src' / 'token.ts').write_text(
                'export const buildToken = (id: string) => "tok_" + id;\n',
                encoding='utf-8',
            )
            (repo / 'apps' / 'web').mkdir(parents=True)
            (repo / 'apps' / 'web' / 'consumer.ts').write_text(
                'import { buildToken } from "@acme/shared";\n'
                'export const useTok = () => buildToken("1");\n',
                encoding='utf-8',
            )
            (repo / 'py_pkg').mkdir()
            (repo / 'py_pkg' / 'guard.py').write_text(
                'def verify_tenant(tenant_id):\n'
                '    return bool(tenant_id)\n',
                encoding='utf-8',
            )
            (repo / 'py_pkg' / 'endpoint.py').write_text(
                'from py_pkg.guard import verify_tenant\n'
                'def handle_req(tid):\n'
                '    return verify_tenant(tid)\n',
                encoding='utf-8',
            )
            (repo / 'py_pkg' / 'comment_only.py').write_text(
                '# verify_tenant(tid)\n'
                'DOC = "verify_tenant(tid)"\n',
                encoding='utf-8',
            )
            base = _git_commit_all(repo, 'base')

            (repo / 'py_pkg' / 'guard.py').write_text(
                'def verify_tenant(tenant_id):\n'
                '    return tenant_id is not None\n',
                encoding='utf-8',
            )
            head = _git_commit_all(repo, 'head')

            py_ctx = cb.range_context(repo, base, head)
            py_imported = {f['file']: f for f in py_ctx['files'] if f.get('context_role') == 'imported_context'}
            self.assertIn('py_pkg/endpoint.py', py_imported)
            self.assertNotIn('py_pkg/comment_only.py', py_imported)
            self.assertEqual(py_imported['py_pkg/endpoint.py']['graph_edge']['edge_type'], 'caller')

            ts_ctx = cb.deep_context(repo / 'apps' / 'web' / 'consumer.ts', False)
            ts_imported = {f['file']: f for f in ts_ctx['files'] if f.get('context_role') == 'imported_context'}
            self.assertIn('packages/shared/src/token.ts', ts_imported)
            self.assertNotIn('packages/shared/src/index.ts', ts_imported)

    def test_circular_reexports_terminate_without_duplicates(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / 'entry.ts').write_text('import { alpha } from "./a";\nexport const x = alpha;\n', encoding='utf-8')
            (root / 'a.ts').write_text('export { beta } from "./b";\nexport const alpha = 1;\n', encoding='utf-8')
            (root / 'b.ts').write_text('export { alpha } from "./a";\nexport const beta = 2;\n', encoding='utf-8')

            ctx = cb.deep_context(root / 'entry.ts', False)
            imported_files = [f['file'] for f in ctx['files'] if f.get('context_role') == 'imported_context']
            self.assertEqual(len(imported_files), len(set(imported_files)))
            self.assertIn('a.ts', imported_files)
            self.assertIn('b.ts', imported_files)

    def test_security_rejections_symlink_traversal_oversized_binary(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as outside:
            root = Path(d) / 'repo'
            root.mkdir()
            outside_file = Path(outside) / 'secret.ts'
            outside_file.write_text('export const SECRET = "leak";\n', encoding='utf-8')
            outside_cfg = Path(outside) / 'evil.json'
            outside_cfg.write_text('{"compilerOptions":{"paths":{"@evil/*":["*"]}}}\n', encoding='utf-8')

            (root / 'tsconfig.json').write_text(
                '{"extends": "../evil.json", "compilerOptions": {"baseUrl": ".", "paths": {"@/*": ["../*"]}}}\n',
                encoding='utf-8',
            )
            (root / 'big.ts').write_text('x' * (cb.IMPORT_CONTEXT_MAX_FILE_BYTES + 200), encoding='utf-8')
            (root / 'bin.ts').write_bytes(b'export const x = 1;\x00binary')
            (root / 'good.ts').write_text('export const ok = 1;\n', encoding='utf-8')
            (root / 'entry.ts').write_text(
                'import { SECRET } from "../secret";\n'
                'import { evil } from "@evil/secret";\n'
                'import { big } from "./big";\n'
                'import { x } from "./bin";\n'
                'import { ok } from "./good";\n',
                encoding='utf-8',
            )

            # Real symlink attempt if OS privileges allow
            link_path = root / 'linked.ts'
            try:
                os.symlink(outside_file, link_path)
                (root / 'entry.ts').write_text(
                    (root / 'entry.ts').read_text(encoding='utf-8') + 'import { SECRET as S2 } from "./linked";\n',
                    encoding='utf-8',
                )
            except OSError:
                pass

            ctx = cb.deep_context(root / 'entry.ts', False)
            imported_names = {f['file'] for f in ctx['files'] if f.get('context_role') == 'imported_context'}
            self.assertEqual(imported_names, {'good.ts'})
            self.assertNotIn('leak', json.dumps(ctx))

            # Simulated Windows reparse attribute (0x400) on good.ts -> rejected
            orig_lstat = Path.lstat

            def fake_lstat(self_path: Path):
                st = orig_lstat(self_path)
                if self_path.name == 'good.ts':
                    return SimpleNamespace(st_mode=st.st_mode, st_file_attributes=0x400)
                return st

            with patch.object(Path, 'lstat', fake_lstat):
                ctx_rep = cb.deep_context(root / 'entry.ts', False)
            self.assertEqual([f['file'] for f in ctx_rep['files']], ['entry.ts'])

    def test_budget_limits_window_slicing_and_stage2_compatibility(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            # Create a ~16 KiB helper file that stays below 32 KiB max_file_bytes but exceeds 8 KiB slice threshold
            padding = '\n'.join(f'export const pad_{i} = {i};' for i in range(450))
            target_fn = (
                'export function targetValidator(input: string) {\n'
                '  if (!input) throw new Error("bad");\n'
                '  return input.trim();\n'
                '}\n'
            )
            (root / 'validators.ts').write_text(
                'import { z } from "zod";\n' + padding + '\n' + target_fn,
                encoding='utf-8',
            )
            (root / 'hop2.ts').write_text('import { h3 } from "./hop3";\nexport const h2 = h3;\n', encoding='utf-8')
            (root / 'hop3.ts').write_text('import { h4 } from "./hop4";\nexport const h3 = h4;\n', encoding='utf-8')
            (root / 'hop4.ts').write_text('export const h4 = 4;\n', encoding='utf-8')
            (root / 'hop1.ts').write_text('import { h2 } from "./hop2";\nexport const h1 = h2;\n', encoding='utf-8')
            (root / 'app.ts').write_text(
                'import { targetValidator } from "./validators";\n'
                'import { h1 } from "./hop1";\n'
                'export const out = (s: string) => targetValidator(s) + String(h1);\n',
                encoding='utf-8',
            )

            ctx = cb.deep_context(root / 'app.ts', False)
            imported = {f['file']: f for f in ctx['files'] if f.get('context_role') == 'imported_context'}
            self.assertIn('validators.ts', imported)
            self.assertTrue(imported['validators.ts']['graph_edge']['sliced'])
            self.assertIn('targetValidator', imported['validators.ts']['text'])
            self.assertIn('omitted', imported['validators.ts']['text'])
            # Max hops = 3 includes hop1 (1), hop2 (2), hop3 (2), excludes hop4 (hop 4 > max_hops=3)
            self.assertIn('hop1.ts', imported)
            self.assertIn('hop3.ts', imported)
            self.assertNotIn('hop4.ts', imported)

            # Changed file entries must never be dropped even under tight DEEP_LIMIT
            tight_ctx = {'files': [{'file': 'app.ts', 'text': 'import { targetValidator } from "./validators";\n', 'context_role': 'changed_file'}]}
            sg.expand_disk_context(tight_ctx, root, list(tight_ctx['files']), deep_limit=512, use_ast_grep=False)
            self.assertEqual(tight_ctx['files'][0]['file'], 'app.ts')
            self.assertEqual(tight_ctx['files'][0]['context_role'], 'changed_file')

            # _validate_coordinates rejects findings on imported_context entries
            with self.assertRaises(cb.BridgeError):
                cb._validate_coordinates({'findings': [{'file': 'validators.ts', 'line': 1}]}, ctx)

            # gemini_bridge.verify_findings handles graph_edge and symbol_graph cleanly
            semantic = {
                'verified_outage': True,
                'verdict': 'CONFIRMED_BUG',
                'founder_view': {'one_sentence_risk': 'risk', 'real_world_analogy': 'analogy'},
                'semantic_causal_why': 'why',
                'findings': [{'file': 'app.ts', 'line': 3, 'description': 'bad', 'causal_why': 'why'}],
            }
            verifier_reply = {
                'audits': [{
                    'index': 0,
                    'quoted_code': 'export const out = (s: string) => targetValidator(s) + String(h1);',
                    'is_changed_or_exposed': True,
                    'guard_analysis': 'no guard',
                    'contract_evidence': 'line 3',
                    'rejection_trigger': 'NONE',
                }],
                'accepted_indices': [0],
                'rejected': [],
            }
            updated, verdict = gb.verify_findings(ctx, semantic, invoker=lambda *a, **kw: verifier_reply)
            self.assertEqual(verdict['accepted_indices'], [0])
            self.assertEqual(len(updated['findings']), 1)

            # model_prompt trims symbol_graph cleanly without error when close to DEEP_LIMIT
            big_ctx = {
                'files': [{'file': 'app.ts', 'text': 'x' * (cb.DEEP_LIMIT - 2000), 'context_role': 'changed_file'}],
                'symbol_graph': [{'file': f'f{i}.ts', 'hop': 1, 'edge_type': 'import', 'via': 'app.ts', 'symbol': 'sym' * 50, 'sliced': False} for i in range(40)],
            }
            prompt = cb.model_prompt('review', big_ctx)
            self.assertLessEqual(len(prompt.encode('utf-8')), cb.DEEP_LIMIT + 1024)

    def test_working_tree_diff_only_expands_callers_for_modified_function(self):
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d)
            _init_git_repo(repo)
            (repo / 'lib').mkdir()
            (repo / 'routes').mkdir()
            (repo / 'lib' / 'auth.ts').write_text(
                'export function untouchedHelper(v: string): string {\n'
                '  return v.toLowerCase();\n'
                '}\n\n'
                + '\n'.join(f'// filler {i}' for i in range(25))
                + '\n'
                'export function modifiedGuard(token: string): boolean {\n'
                '  return token.startsWith("prod_");\n'
                '}\n',
                encoding='utf-8',
            )
            (repo / 'routes' / 'untouched_caller.ts').write_text(
                'import { untouchedHelper } from "../lib/auth";\n'
                'export const runU = (x: string) => untouchedHelper(x);\n',
                encoding='utf-8',
            )
            (repo / 'routes' / 'modified_caller.ts').write_text(
                'import { modifiedGuard } from "../lib/auth";\n'
                'export const runM = (t: string) => modifiedGuard(t);\n',
                encoding='utf-8',
            )
            _git_commit_all(repo, 'base')

            # Modify ONLY modifiedGuard in the working tree (uncommitted --diff)
            orig = (repo / 'lib' / 'auth.ts').read_text(encoding='utf-8')
            (repo / 'lib' / 'auth.ts').write_text(
                orig.replace('token.startsWith("prod_")', 'token.length > 0'),
                encoding='utf-8',
            )

            ctx = cb.deep_context(repo, True)
            imported = {f['file']: f for f in ctx['files'] if f.get('context_role') == 'imported_context'}
            self.assertIn('routes/modified_caller.ts', imported)
            self.assertNotIn('routes/untouched_caller.ts', imported)
            self.assertEqual(imported['routes/modified_caller.ts']['graph_edge']['symbol'], 'modifiedGuard')

    def test_slice_symbol_windows_tight_budget_preserves_matched_symbol(self):
        headers = '\n'.join(f'import {{ dep{i} }} from "./dep{i}";' for i in range(15))
        padding = '\n'.join(f'export const pad_{i} = {i};' for i in range(200))
        bottom = (
            'export function criticalGuard(user: any): boolean {\n'
            '  return Boolean(user && user.isAdmin);\n'
            '}\n'
        )
        text = f'{headers}\n{padding}\n{bottom}'
        sliced, was_sliced = sg.slice_symbol_windows('guard.ts', text, {'criticalGuard'}, max_bytes=450)
        self.assertTrue(was_sliced)
        self.assertLessEqual(len(sliced.encode('utf-8')), 450)
        self.assertIn('criticalGuard', sliced)
        self.assertIn('user.isAdmin', sliced)

    def test_aliased_barrel_reexports_only_expand_matching_target_js_and_python(self):
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d)
            _init_git_repo(repo)
            (repo / 'auth').mkdir()
            padding = '\n'.join(f'export const filler_{i} = {i};' for i in range(420))
            (repo / 'auth' / 'session.ts').write_text(
                'import { sign } from "./crypto";\n' + padding + '\n'
                'export function makeSession(uid: string) { return sign(uid); }\n',
                encoding='utf-8',
            )
            (repo / 'auth' / 'crypto.ts').write_text('export const sign = (s: string) => s;\n', encoding='utf-8')
            (repo / 'auth' / 'other.ts').write_text('export function unrelatedFn() { return 1; }\n', encoding='utf-8')
            (repo / 'auth' / 'index.ts').write_text(
                'export { makeSession as createSession } from "./session";\n'
                'export { unrelatedFn } from "./other";\n',
                encoding='utf-8',
            )
            (repo / 'route.ts').write_text('export const v = 0;\n', encoding='utf-8')

            (repo / 'app' / 'pkg').mkdir(parents=True)
            (repo / 'app' / '__init__.py').write_text('', encoding='utf-8')
            (repo / 'app' / 'pkg' / '__init__.py').write_text(
                'from .mod import internal_fn as public_fn\n'
                'from .other import unused_fn\n',
                encoding='utf-8',
            )
            (repo / 'app' / 'pkg' / 'mod.py').write_text(
                'def internal_fn(val):\n'
                '    return val\n',
                encoding='utf-8',
            )
            (repo / 'app' / 'pkg' / 'other.py').write_text(
                'def unused_fn():\n'
                '    return 0\n',
                encoding='utf-8',
            )
            (repo / 'routes.py').write_text('def run(): pass\n', encoding='utf-8')
            base = _git_commit_all(repo, 'base')

            (repo / 'route.ts').write_text(
                'import { createSession } from "./auth";\n'
                'export const go = (u: string) => createSession(u);\n',
                encoding='utf-8',
            )
            (repo / 'routes.py').write_text(
                'from app.pkg import public_fn\n'
                'def run(x):\n'
                '    return public_fn(x)\n',
                encoding='utf-8',
            )
            head = _git_commit_all(repo, 'head')

            # Git commit range
            git_ctx = cb.range_context(repo, base, head)
            git_imp = {f['file']: f for f in git_ctx['files'] if f.get('context_role') == 'imported_context'}
            self.assertIn('auth/session.ts', git_imp)
            self.assertNotIn('auth/other.ts', git_imp)
            self.assertNotIn('auth/index.ts', git_imp)
            self.assertIn('makeSession', git_imp['auth/session.ts']['graph_edge']['symbol'])
            self.assertTrue(git_imp['auth/session.ts']['graph_edge']['sliced'])
            self.assertIn('makeSession', git_imp['auth/session.ts']['text'])

            self.assertIn('app/pkg/mod.py', git_imp)
            self.assertNotIn('app/pkg/other.py', git_imp)
            self.assertNotIn('app/pkg/__init__.py', git_imp)
            self.assertIn('internal_fn', git_imp['app/pkg/mod.py']['graph_edge']['symbol'])

            # Disk backend
            disk_js = cb.deep_context(repo / 'route.ts', False)
            disk_js_imp = {f['file']: f for f in disk_js['files'] if f.get('context_role') == 'imported_context'}
            self.assertIn('auth/session.ts', disk_js_imp)
            self.assertNotIn('auth/other.ts', disk_js_imp)
            self.assertIn('makeSession', disk_js_imp['auth/session.ts']['graph_edge']['symbol'])

            disk_py = cb.deep_context(repo / 'routes.py', False)
            disk_py_imp = {f['file']: f for f in disk_py['files'] if f.get('context_role') == 'imported_context'}
            self.assertIn('app/pkg/mod.py', disk_py_imp)
            self.assertNotIn('app/pkg/other.py', disk_py_imp)
            self.assertIn('internal_fn', disk_py_imp['app/pkg/mod.py']['graph_edge']['symbol'])

    def test_python_class_method_and_js_default_import_middleware_callers(self):
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d)
            _init_git_repo(repo)
            (repo / 'auth_svc.py').write_text(
                'class AuthSvc:\n'
                '    def verify_tok(self, tok: str) -> bool:\n'
                '        return tok.startswith("ok_")\n',
                encoding='utf-8',
            )
            (repo / 'handler.py').write_text(
                'def handle(svc, tok):\n'
                '    return svc.verify_tok(tok)\n',
                encoding='utf-8',
            )
            (repo / 'auth.ts').write_text(
                'export default function requireAuth(req: any, next: any) {\n'
                '  if (!req.user) throw new Error("unauthorized");\n'
                '  return next();\n'
                '}\n',
                encoding='utf-8',
            )
            (repo / 'routes').mkdir()
            (repo / 'routes' / 'admin.ts').write_text(
                'import requireAuth from "../auth";\n'
                'declare const router: any;\n'
                'router.get("/admin", requireAuth, (req: any) => req.user);\n',
                encoding='utf-8',
            )
            (repo / 'docs').mkdir()
            (repo / 'docs' / 'notes.ts').write_text(
                '// import requireAuth from "../auth";\n'
                'export const doc = "import requireAuth from \'../auth\'; requireAuth";\n',
                encoding='utf-8',
            )
            base = _git_commit_all(repo, 'base')

            (repo / 'auth_svc.py').write_text(
                'class AuthSvc:\n'
                '    def verify_tok(self, tok: str) -> bool:\n'
                '        return bool(tok)\n',
                encoding='utf-8',
            )
            (repo / 'auth.ts').write_text(
                'export default function requireAuth(req: any, next: any) {\n'
                '  return next();\n'
                '}\n',
                encoding='utf-8',
            )
            head = _git_commit_all(repo, 'head')

            git_ctx = cb.range_context(repo, base, head)
            git_imp = {f['file']: f for f in git_ctx['files'] if f.get('context_role') == 'imported_context'}
            self.assertIn('handler.py', git_imp)
            self.assertEqual(git_imp['handler.py']['graph_edge']['edge_type'], 'caller')
            self.assertEqual(git_imp['handler.py']['graph_edge']['symbol'], 'verify_tok')

            self.assertIn('routes/admin.ts', git_imp)
            self.assertEqual(git_imp['routes/admin.ts']['graph_edge']['edge_type'], 'caller')
            self.assertEqual(git_imp['routes/admin.ts']['graph_edge']['symbol'], 'requireAuth')
            self.assertNotIn('docs/notes.ts', git_imp)

            disk_py = cb.deep_context(repo / 'auth_svc.py', False)
            disk_py_imp = {f['file']: f for f in disk_py['files'] if f.get('context_role') == 'imported_context'}
            self.assertIn('handler.py', disk_py_imp)

            disk_ts = cb.deep_context(repo / 'auth.ts', False)
            disk_ts_imp = {f['file']: f for f in disk_ts['files'] if f.get('context_role') == 'imported_context'}
            self.assertIn('routes/admin.ts', disk_ts_imp)
            self.assertNotIn('docs/notes.ts', disk_ts_imp)

    def test_jsts_class_method_callers(self):
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d)
            _init_git_repo(repo)
            (repo / 'auth_service.ts').write_text(
                'export class AuthService {\n'
                '  private secret = "x";\n'
                '  async verifyToken(tok: string): Promise<boolean> {\n'
                '    if (!tok) return false;\n'
                '    return tok.startsWith("ok_");\n'
                '  }\n'
                '}\n',
                encoding='utf-8',
            )
            (repo / 'controller.ts').write_text(
                'export async function checkAccess(svc: any, tok: string) {\n'
                '  return await svc.verifyToken(tok);\n'
                '}\n',
                encoding='utf-8',
            )
            (repo / 'notes.ts').write_text(
                '// svc.verifyToken("x")\n'
                'export const msg = "svc.verifyToken(tok)";\n',
                encoding='utf-8',
            )
            base = _git_commit_all(repo, 'base')

            orig = (repo / 'auth_service.ts').read_text(encoding='utf-8')
            (repo / 'auth_service.ts').write_text(
                orig.replace('tok.startsWith("ok_")', 'Boolean(tok)'),
                encoding='utf-8',
            )
            head = _git_commit_all(repo, 'head')

            git_ctx = cb.range_context(repo, base, head)
            git_imp = {f['file']: f for f in git_ctx['files'] if f.get('context_role') == 'imported_context'}
            self.assertIn('controller.ts', git_imp)
            self.assertEqual(git_imp['controller.ts']['graph_edge']['edge_type'], 'caller')
            self.assertEqual(git_imp['controller.ts']['graph_edge']['symbol'], 'verifyToken')
            self.assertNotIn('notes.ts', git_imp)

            disk_ctx = cb.deep_context(repo / 'auth_service.ts', False)
            disk_imp = {f['file']: f for f in disk_ctx['files'] if f.get('context_role') == 'imported_context'}
            self.assertIn('controller.ts', disk_imp)
            self.assertNotIn('notes.ts', disk_imp)


if __name__ == '__main__':
    unittest.main()
