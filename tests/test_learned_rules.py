"""Adversarial false-positive gauntlet, bypass regressions, dialect coverage, and self-scan tests for rules/learned/*.yaml."""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

import yaml

import codex_bridge
import zeronit
from src.cli.compiler import load_catalog
from src.cli.scanner import ZeroNitScanner
from src.cli.semantic_grounding import STATUS_NON_SINK, resolve_match_grounding
from src.cli.symbol_graph import DiskBackend

REPO_ROOT = Path(__file__).resolve().parents[1]

EXPECTED_LEARNED_IDS = {
    "learned-path-traversal-typescript",
    "learned-path-traversal-javascript",
    "learned-path-traversal-tsx",
    "learned-path-traversal-python",
    "learned-unsafe-deserialization-python",
    "learned-dynamic-eval-typescript",
    "learned-dynamic-eval-javascript",
    "learned-dynamic-eval-tsx",
    "learned-tls-verify-disabled-python",
    "learned-tls-verify-disabled-typescript",
    "learned-tls-verify-disabled-javascript",
    "learned-tls-verify-disabled-tsx",
    "learned-orm-unsafe-raw-typescript",
    "learned-orm-unsafe-raw-javascript",
    "learned-orm-unsafe-raw-tsx",
    "learned-timing-unsafe-secret-typescript",
    "learned-timing-unsafe-secret-javascript",
    "learned-timing-unsafe-secret-tsx",
    "learned-timing-unsafe-secret-python",
    "learned-http-no-timeout-python",
}

VALID_CATEGORIES = {
    "SECURITY_VULN",
    "TAINT_EXPLOIT",
    "MEMORY_LEAK",
    "RESOURCE_EXHAUSTION",
    "RACE_CONDITION",
    "DEADLOCK",
    "FATAL_CRASH",
    "DATA_LOSS",
    "DATA_CORRUPTION",
    "LOGIC_ERROR",
    "API_MISUSE",
}

SUPPORTED_LANGUAGES = {"typescript", "tsx", "javascript", "python", "ruby"}


class TestLearnedOutageRules(unittest.TestCase):
    """Verify learned outage-only rules, schema invariants, zero-noise controls, dialects, and integration."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.scanner = ZeroNitScanner(force_compile=True)

    def test_learned_yaml_no_duplicate_keys(self) -> None:
        class _NoDuplicateKeyLoader(yaml.SafeLoader):
            pass

        def _construct_mapping(loader, node, deep=False):
            seen = set()
            for key_node, _ in node.value:
                key = loader.construct_object(key_node, deep=deep)
                if key in seen:
                    raise ValueError(
                        f"Duplicate YAML key {key!r} at line {key_node.start_mark.line + 1}"
                    )
                seen.add(key)
            return yaml.SafeLoader.construct_mapping(loader, node, deep=deep)

        _NoDuplicateKeyLoader.add_constructor(
            yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
            _construct_mapping,
        )

        learned_files = sorted((REPO_ROOT / "rules" / "learned").glob("*.yaml"))
        self.assertEqual(len(learned_files), 6)
        for fpath in learned_files:
            with self.subTest(file=fpath.name):
                docs = list(yaml.load_all(fpath.read_text(encoding="utf-8"), Loader=_NoDuplicateKeyLoader))
                self.assertTrue(docs)

    def test_catalog_separation_and_learned_schema_invariants(self) -> None:
        certified = load_catalog(include_learned=False)
        full = load_catalog(include_learned=True)
        self.assertEqual(len(certified), 58)
        self.assertEqual(len(full), 58 + len(EXPECTED_LEARNED_IDS))
        self.assertTrue(EXPECTED_LEARNED_IDS <= set(full.keys()))
        self.assertTrue(EXPECTED_LEARNED_IDS.isdisjoint(set(certified.keys())))

        required = {
            "id",
            "language",
            "matcher",
            "category",
            "severity",
            "founderImpact",
            "causalWhy",
            "prescribedFix",
            "guardrails",
        }
        for rule_id in sorted(EXPECTED_LEARNED_IDS):
            doc = full[rule_id]
            with self.subTest(rule_id=rule_id):
                self.assertTrue(required <= set(doc.keys()))
                self.assertRegex(doc["id"], r"^learned-[A-Za-z0-9_-]+$")
                self.assertIn(doc["category"], VALID_CATEGORIES)
                self.assertIn(str(doc["language"]).lower(), SUPPORTED_LANGUAGES)
                self.assertIsInstance(doc["matcher"], dict)
                self.assertTrue(doc["matcher"].get("rule"))
                pfix = doc["prescribedFix"]
                self.assertTrue(str(pfix.get("before", "")).strip())
                self.assertTrue(str(pfix.get("after", "")).strip())

    def test_positive_outage_detections_and_bypasses(self) -> None:
        cases = [
            # Path traversal direct + template + f-string + multi-sink unguarded
            (
                "learned-path-traversal-typescript",
                "typescript",
                "import fs from 'fs';\nexport function f(req: any, res: any) { res.sendFile('/data/' + req.query.name); }\n",
            ),
            (
                "learned-path-traversal-typescript",
                "typescript",
                "import fs from 'fs';\nexport function f(req: any) { const p = `/var/uploads/${req.params.file}`; return fs.readFileSync(p, 'utf8'); }\n",
            ),
            (
                "learned-path-traversal-typescript",
                "typescript",
                "import fs from 'fs';\nimport path from 'path';\n"
                "export function multiSink(req: any) {\n"
                "  const root = path.resolve('/uploads');\n"
                "  const ok = path.resolve(root, String(req.params.ok));\n"
                "  if (!ok.startsWith(root + path.sep)) throw new Error('bad');\n"
                "  fs.readFileSync(ok, 'utf8');\n"
                "  return fs.readFileSync(req.query.evil, 'utf8');\n"
                "}\n",
            ),
            (
                "learned-path-traversal-python",
                "python",
                "from pathlib import Path\ndef read_doc(request):\n    return Path(request.args['doc']).read_text()\n",
            ),
            (
                "learned-path-traversal-python",
                "python",
                "def read_fstr(request):\n    p = f\"/var/uploads/{request.args['file']}\"\n    return open(p).read()\n",
            ),
            # Unsafe deserialization: pickle + yaml.load_all
            (
                "learned-unsafe-deserialization-python",
                "python",
                "import pickle\ndef load_state(raw):\n    return pickle.loads(raw)\n",
            ),
            (
                "learned-unsafe-deserialization-python",
                "python",
                "import yaml\ndef load_docs(raw):\n    return list(yaml.load_all(raw))\n",
            ),
            # Dynamic eval
            (
                "learned-dynamic-eval-typescript",
                "typescript",
                "export function runExpr(req: any) { return new Function('x', 'return ' + req.body.expr)(1); }\n",
            ),
            # TLS disabled
            (
                "learned-tls-verify-disabled-python",
                "python",
                "import ssl\nctx = ssl._create_unverified_context()\n",
            ),
            (
                "learned-tls-verify-disabled-typescript",
                "typescript",
                "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';\n",
            ),
            # ORM raw SQL
            (
                "learned-orm-unsafe-raw-typescript",
                "typescript",
                "export function run(sql: any, col: string) { return sql.raw(`SELECT ${col} FROM accounts`); }\n",
            ),
            # Timing unsafe
            (
                "learned-timing-unsafe-secret-typescript",
                "typescript",
                "export function ok(computedHmac: string, headerVal: string) { return computedHmac === headerVal; }\n",
            ),
            (
                "learned-timing-unsafe-secret-python",
                "python",
                "def ok(computed_hmac: str, header_val: str) -> bool:\n    return computed_hmac == header_val\n",
            ),
            # HTTP no timeout: omitted, timeout=None, nested dict splat, nested timeout kwarg
            (
                "learned-http-no-timeout-python",
                "python",
                "import urllib.request\ndef ping():\n    return urllib.request.urlopen('https://example.com')\n",
            ),
            (
                "learned-http-no-timeout-python",
                "python",
                "import requests\ndef ping(url):\n    return requests.get(url, timeout=None)\n",
            ),
            (
                "learned-http-no-timeout-python",
                "python",
                "import requests\ndef send(url, payload):\n    return requests.post(url, json={**payload, 'a': 1})\n",
            ),
            (
                "learned-http-no-timeout-python",
                "python",
                "import requests\ndef fetch(get_url):\n    return requests.get(get_url(timeout=5))\n",
            ),
            # Final hardening bypass regressions
            (
                "learned-path-traversal-typescript",
                "typescript",
                "import fs from 'fs';\nimport path from 'path';\n"
                "export function SAFE_ENDPOINT_ELSEWHERE(req: any) {\n"
                "  const base = path.resolve('/uploads');\n"
                "  const target = path.resolve(base, String(req.params.file));\n"
                "  if (!target.startsWith(base + path.sep)) throw new Error('bad');\n"
                "  return fs.readFileSync(target, 'utf8');\n"
                "}\n"
                "export function VULNERABLE_ENDPOINT(req: any) {\n"
                "  const target = path.join('/uploads', req.params.file);\n"
                "  return fs.readFileSync(target, 'utf8');\n"
                "}\n",
            ),
            (
                "learned-path-traversal-javascript",
                "javascript",
                "const fs = require('fs');\nconst path = require('path');\n"
                "function SAFE_ENDPOINT_ELSEWHERE(req) {\n"
                "  const base = path.resolve('/uploads');\n"
                "  const target = path.resolve(base, String(req.params.file));\n"
                "  if (!target.startsWith(base + path.sep)) throw new Error('bad');\n"
                "  return fs.readFileSync(target, 'utf8');\n"
                "}\n"
                "function VULNERABLE_ENDPOINT(req) {\n"
                "  const target = path.join('/uploads', req.params.file);\n"
                "  return fs.readFileSync(target, 'utf8');\n"
                "}\n",
            ),
            (
                "learned-path-traversal-tsx",
                "tsx",
                "import fs from 'fs';\nimport path from 'path';\n"
                "export function SAFE_ENDPOINT_ELSEWHERE(req: any) {\n"
                "  const base = path.resolve('/uploads');\n"
                "  const target = path.resolve(base, String(req.params.file));\n"
                "  if (!target.startsWith(base + path.sep)) throw new Error('bad');\n"
                "  return fs.readFileSync(target, 'utf8');\n"
                "}\n"
                "export function VULNERABLE_ENDPOINT(req: any) {\n"
                "  const target = path.join('/uploads', req.params.file);\n"
                "  return fs.readFileSync(target, 'utf8');\n"
                "}\n",
            ),
            # Partial basename bypass (TS, JS, TSX, Python)
            (
                "learned-path-traversal-typescript",
                "typescript",
                "import fs from 'fs';\nimport path from 'path';\n"
                "export function f(req: any) {\n"
                "  return fs.readFileSync(path.join('/var/uploads', req.params.dir, path.basename(req.params.file)), 'utf8');\n"
                "}\n",
            ),
            (
                "learned-path-traversal-javascript",
                "javascript",
                "const fs = require('fs');\nconst path = require('path');\n"
                "function f(req) {\n"
                "  return fs.readFileSync(path.join('/var/uploads', req.params.dir, path.basename(req.params.file)), 'utf8');\n"
                "}\n",
            ),
            (
                "learned-path-traversal-tsx",
                "tsx",
                "import fs from 'fs';\nimport path from 'path';\n"
                "export function f(req: any) {\n"
                "  return fs.readFileSync(path.join('/var/uploads', req.params.dir, path.basename(req.params.file)), 'utf8');\n"
                "}\n",
            ),
            (
                "learned-path-traversal-python",
                "python",
                "import os\ndef f(request):\n"
                "    return open(os.path.join('/var/uploads', request.args['dir'], os.path.basename(request.args['file'])), 'r').read()\n",
            ),
            # Python multi-sink masking + Python '+' concat
            (
                "learned-path-traversal-python",
                "python",
                "from pathlib import Path\ndef multi(request):\n"
                "    base = Path('/uploads').resolve()\n"
                "    ok = (base / request.args['ok']).resolve()\n"
                "    if not ok.is_relative_to(base):\n"
                "        raise ValueError('bad')\n"
                "    open(ok, 'r').read()\n"
                "    return open(request.args['evil'], 'r').read()\n",
            ),
            (
                "learned-path-traversal-python",
                "python",
                "def concat_read(request):\n"
                "    p = '/var/uploads/' + request.args['file']\n"
                "    return open(p, 'r').read()\n",
            ),
            # Express sendFile without root option
            (
                "learned-path-traversal-typescript",
                "typescript",
                "export function f(req: any, res: any) { return res.sendFile(req.params.file, { dotfiles: 'allow' }); }\n",
            ),
            # PyYAML UnsafeLoader / FullLoader / CLoader bypasses
            (
                "learned-unsafe-deserialization-python",
                "python",
                "import yaml\ndef parse(raw):\n    return yaml.load(raw, Loader=yaml.UnsafeLoader)\n",
            ),
            (
                "learned-unsafe-deserialization-python",
                "python",
                "import yaml\ndef parse(raw):\n    return yaml.load(raw, Loader=yaml.FullLoader)\n",
            ),
            (
                "learned-unsafe-deserialization-python",
                "python",
                "import yaml\ndef parse(raw):\n    return yaml.load(raw, Loader=yaml.CLoader)\n",
            ),
            (
                "learned-unsafe-deserialization-python",
                "python",
                "import yaml\ndef parse(raw):\n    return yaml.load(raw, yaml.UnsafeLoader)\n",
            ),
            # urllib.request.urlopen timeout=None bypasses
            (
                "learned-http-no-timeout-python",
                "python",
                "import urllib.request\ndef f(url):\n    return urllib.request.urlopen(url, data=None, timeout=None)\n",
            ),
            (
                "learned-http-no-timeout-python",
                "python",
                "import urllib.request\ndef f(url):\n    return urllib.request.urlopen(url, None, timeout=None)\n",
            ),
            (
                "learned-http-no-timeout-python",
                "python",
                "import urllib.request\ndef f(url):\n    return urllib.request.urlopen(url, None, None)\n",
            ),
            (
                "learned-http-no-timeout-python",
                "python",
                "import urllib.request\ndef f(url):\n    return urllib.request.urlopen(url, b'abc')\n",
            ),
            # Dynamic concat in eval / new Function / ORM raw
            (
                "learned-dynamic-eval-typescript",
                "typescript",
                "export function f(body: string) { return new Function('x', 'return ' + body)(1); }\n",
            ),
            (
                "learned-orm-unsafe-raw-typescript",
                "typescript",
                "export function f(prisma: any, role: string) { return prisma.$executeRawUnsafe('UPDATE users SET role = ' + role); }\n",
            ),
            # Unbound variable masking & untrusted root regressions (4 verified + 3 self-audit findings)
            (
                "learned-path-traversal-python",
                "python",
                "import os\ndef py_abspath_unrelated_commonpath(request):\n"
                "    target = os.path.join('/uploads', request.args['file'])\n"
                "    _ = os.path.abspath(target)\n"
                "    if os.path.commonpath(['/a', '/a/b']) != '/a':\n"
                "        raise ValueError('bad')\n"
                "    return open(target, 'r').read()\n",
            ),
            (
                "learned-path-traversal-python",
                "python",
                "import os\ndef py_realpath_unrelated_startswith(request):\n"
                "    other = '/tmp/ok'\n"
                "    target = os.path.join('/uploads', request.args['file'])\n"
                "    _ = os.path.realpath(target)\n"
                "    if not other.startswith('/tmp'):\n"
                "        raise ValueError('bad')\n"
                "    return open(target, 'r').read()\n",
            ),
            (
                "learned-path-traversal-typescript",
                "typescript",
                "export function f(req: any, res: any) { return res.sendFile(req.params.file, { root: req.query.dir }); }\n",
            ),
            (
                "learned-path-traversal-javascript",
                "javascript",
                "function f(req, res) { return res.sendFile(req.params.file, { root: req.query.dir }); }\n",
            ),
            (
                "learned-path-traversal-tsx",
                "tsx",
                "export function f(req: any, res: any) { return res.sendFile(req.params.file, { root: req.query.dir }); }\n",
            ),
            (
                "learned-path-traversal-typescript",
                "typescript",
                "import fs from 'fs';\nimport path from 'path';\n"
                "export function f(req: any) {\n"
                "  const safe = path.resolve('/safe', 'x.txt');\n"
                "  if (!safe.startsWith('/safe')) throw new Error('no');\n"
                "  return fs.readFileSync(path.resolve('/uploads', req.params.evil), 'utf8');\n"
                "}\n",
            ),
            (
                "learned-path-traversal-javascript",
                "javascript",
                "const fs = require('fs');\nconst path = require('path');\n"
                "function f(req) {\n"
                "  const safe = path.resolve('/safe', 'x.txt');\n"
                "  if (!safe.startsWith('/safe')) throw new Error('no');\n"
                "  return fs.readFileSync(path.resolve('/uploads', req.params.evil), 'utf8');\n"
                "}\n",
            ),
            (
                "learned-path-traversal-tsx",
                "tsx",
                "import fs from 'fs';\nimport path from 'path';\n"
                "export function f(req: any) {\n"
                "  const safe = path.resolve('/safe', 'x.txt');\n"
                "  if (!safe.startsWith('/safe')) throw new Error('no');\n"
                "  return fs.readFileSync(path.resolve('/uploads', req.params.evil), 'utf8');\n"
                "}\n",
            ),
            # Self-audit findings: unbound path.relative $REL, partial ternary bypass, 1-arg yaml.load(safe_loader)
            (
                "learned-path-traversal-typescript",
                "typescript",
                "import fs from 'fs';\nimport path from 'path';\n"
                "export function relUnbound(req: any) {\n"
                "  const other = '/safe';\n"
                "  const target = path.join('/uploads', req.params.file);\n"
                "  path.relative('/uploads', target);\n"
                "  if (!other.startsWith('/safe')) throw new Error('no');\n"
                "  return fs.readFileSync(target, 'utf8');\n"
                "}\n",
            ),
            (
                "learned-path-traversal-typescript",
                "typescript",
                "import fs from 'fs';\nimport path from 'path';\n"
                "export function partialTernary(req: any) {\n"
                "  return fs.readFileSync(path.join('/uploads', req.params.file, req.query.v2 ? 'v2.json' : 'v1.json'), 'utf8');\n"
                "}\n",
            ),
            (
                "learned-unsafe-deserialization-python",
                "python",
                "import yaml\ndef parse(safe_loader):\n    return yaml.load(safe_loader)\n",
            ),
        ]
        for expected_rule, lang, snippet in cases:
            with self.subTest(rule=expected_rule, snippet=snippet[:60]):
                res = self.scanner.scan_snippet(snippet, language=lang)
                self.assertFalse(res.has_error, res.error_message)
                matched_ids = {m.rule_id for m in res.matches}
                self.assertIn(expected_rule, matched_ids, f"Got {matched_ids} for:\n{snippet}")

    def test_javascript_and_tsx_dialect_coverage(self) -> None:
        dialect_cases = [
            (
                "learned-path-traversal-javascript",
                "javascript",
                "const fs = require('fs');\nfunction f(req) { return fs.readFileSync('/uploads/' + req.params.file, 'utf8'); }\n",
            ),
            (
                "learned-path-traversal-tsx",
                "tsx",
                "import fs from 'fs';\nexport function f(req: any) { return fs.readFileSync(`/uploads/${req.params.file}`, 'utf8'); }\n",
            ),
            (
                "learned-dynamic-eval-javascript",
                "javascript",
                "function f(req) { return eval('(' + req.body.expr + ')'); }\n",
            ),
            (
                "learned-dynamic-eval-tsx",
                "tsx",
                "export function f(req: any) { return eval(`(${req.body.expr})`); }\n",
            ),
            (
                "learned-tls-verify-disabled-javascript",
                "javascript",
                "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';\n",
            ),
            (
                "learned-tls-verify-disabled-tsx",
                "tsx",
                "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';\n",
            ),
            (
                "learned-orm-unsafe-raw-javascript",
                "javascript",
                "async function f(prisma, id) { return prisma.$executeRawUnsafe(`DELETE FROM t WHERE id = ${id}`); }\n",
            ),
            (
                "learned-orm-unsafe-raw-tsx",
                "tsx",
                "export async function f(prisma: any, id: string) { return prisma.$executeRawUnsafe(`DELETE FROM t WHERE id = ${id}`); }\n",
            ),
            (
                "learned-timing-unsafe-secret-javascript",
                "javascript",
                "function verify(signature, expectedSig) { return signature === expectedSig; }\n",
            ),
            (
                "learned-timing-unsafe-secret-tsx",
                "tsx",
                "export function verify(signature: string, expectedSig: string) { return signature === expectedSig; }\n",
            ),
        ]
        for expected_rule, lang, snippet in dialect_cases:
            with self.subTest(rule=expected_rule, lang=lang):
                res = self.scanner.scan_snippet(snippet, language=lang)
                self.assertFalse(res.has_error, res.error_message)
                matched_ids = {m.rule_id for m in res.matches}
                self.assertIn(expected_rule, matched_ids, f"Got {matched_ids} for {lang}:\n{snippet}")

    def test_adversarial_clean_code_false_positive_gauntlet(self) -> None:
        clean_cases = [
            # Timing-unsafe secret FPs (including src/cli/scanner.py:245 SHA-256 checksum)
            (
                "py_sha256_checksum_digest",
                "python",
                "def check(fix, digest):\n    if fix['sourceSha256'] != digest:\n        return False\n    return True\n",
            ),
            (
                "py_algo_bool_len_comparisons",
                "python",
                "import hmac\n"
                "def checks(digest, sig, signature, expected_sig):\n"
                "    if digest == 'sha256' or sig == True or len(signature) == len(expected_sig):\n"
                "        return False\n"
                "    return hmac.compare_digest(signature, expected_sig)\n",
            ),
            (
                "ts_algo_bool_typeof_len_comparisons",
                "typescript",
                "export function checks(digest: string, sig: any, signature: string, expectedSig: string, status: string, user: any, targetId: string) {\n"
                "  if (digest === 'sha256' || digest === 'hex' || sig === false) return false;\n"
                "  if (typeof signature === 'string' && signature.length === expectedSig.length) return true;\n"
                "  if (status === 'active' && user.id === targetId) return true;\n"
                "  if (signature === null || signature === undefined || signature === '') return false;\n"
                "  return true;\n"
                "}\n",
            ),
            # Nested verify=False on helper, positional urlopen timeout, dict splat with timeout
            (
                "py_http_nested_verify_and_positional_timeout",
                "python",
                "import requests, urllib.request\n"
                "def fetch_ok(url, build_headers, extra, **opts):\n"
                "    r1 = requests.get(url, headers=build_headers(verify=False), timeout=10)\n"
                "    r2 = urllib.request.urlopen('https://example.com', None, 10)\n"
                "    r3 = requests.post(url, json={**extra, 'k': 1}, timeout=5)\n"
                "    r4 = requests.get(url, verify=True, timeout=(3, 10))\n"
                "    r5 = requests.post(url, json={'a': 1}, **opts)\n"
                "    return r1, r2, r3, r4, r5\n",
            ),
            # Path traversal sanitizers & containment idioms (TS/JS/Python)
            (
                "ts_path_basename_and_relative_and_ternary",
                "typescript",
                "import fs from 'fs';\nimport path from 'path';\n"
                "export function safeReads(req: any) {\n"
                "  const a = fs.readFileSync(path.join('/var/uploads', path.basename(req.params.file)), 'utf8');\n"
                "  const root = path.resolve('/uploads');\n"
                "  const full = path.resolve(root, String(req.params.file));\n"
                "  if (!full.startsWith(root + path.sep)) throw new Error('blocked');\n"
                "  const b = fs.readFileSync(full, 'utf8');\n"
                "  const p = '/var/app/' + (req.query.v2 ? 'v2.json' : 'v1.json');\n"
                "  const c = fs.readFileSync(p, 'utf8');\n"
                "  return a + b + c;\n"
                "}\n"
                "export function safeRelative(req: any) {\n"
                "  const base = '/uploads';\n"
                "  const target = path.join(base, req.params.file);\n"
                "  const rel = path.relative(base, target);\n"
                "  if (rel.startsWith('..')) throw new Error('blocked');\n"
                "  return fs.readFileSync(target, 'utf8');\n"
                "}\n",
            ),
            (
                "py_path_sanitizers_and_containment",
                "python",
                "import os\nfrom pathlib import Path\n"
                "def safe_basename(request, secure_filename):\n"
                "    a = open(os.path.join('/var/uploads', os.path.basename(request.args['file'])), 'r').read()\n"
                "    b = open(os.path.join('/var/uploads', secure_filename(request.args['file'])), 'r').read()\n"
                "    return a + b\n"
                "def safe_realpath(request):\n"
                "    base = '/var/uploads'\n"
                "    target = os.path.join(base, request.args['file'])\n"
                "    if not os.path.realpath(target).startswith(base + os.sep):\n"
                "        raise ValueError('blocked')\n"
                "    return open(target, 'r').read()\n"
                "def safe_commonpath(request):\n"
                "    base = '/var/uploads'\n"
                "    target = os.path.join(base, request.args['file'])\n"
                "    if os.path.commonpath([base, os.path.abspath(target)]) != base:\n"
                "        raise ValueError('blocked')\n"
                "    return open(target, 'r').read()\n",
            ),
            # Positional SafeLoader / CSafeLoader
            (
                "py_yaml_positional_safe_loaders",
                "python",
                "import yaml\nfrom yaml import SafeLoader, CSafeLoader\n"
                "a = yaml.safe_load(raw)\n"
                "b = yaml.load(raw, Loader=yaml.SafeLoader)\n"
                "c = yaml.load(raw, Loader=yaml.CSafeLoader)\n"
                "d = yaml.load(raw, SafeLoader)\n"
                "e = yaml.load(raw, yaml.CSafeLoader)\n"
                "f = list(yaml.load_all(raw, SafeLoader))\n",
            ),
            # Constant string/number concat in eval / new Function / ORM raw + parameterized 2nd arg
            (
                "ts_constant_concat_and_parameterized_raw",
                "typescript",
                "export async function safeConst(prisma: any, sql: any, first: string, last: string, id: string) {\n"
                "  const fn = new Function('a', 'b', 'return ' + 'a + b');\n"
                "  const n = eval(String(1 + 2));\n"
                "  await prisma.$executeRawUnsafe('UPDATE t ' + 'SET a = 1');\n"
                "  await prisma.$executeRawUnsafe('UPDATE users SET bio = $1', `${first} ${last}`);\n"
                "  await prisma.$executeRaw`UPDATE users SET active = true WHERE id = ${id}`;\n"
                "  return { fn, n, r: sql.raw('SELECT 1') };\n"
                "}\n",
            ),
            # TLS safe
            (
                "ts_tls_safe",
                "typescript",
                "import https from 'https';\nexport const agent = new https.Agent({ rejectUnauthorized: true });\n",
            ),
            # Express sendFile with { root: ... }
            (
                "ts_express_sendfile_root_safe",
                "typescript",
                "export function download(req: any, res: any) {\n"
                "  return res.sendFile(req.params.file, { root: '/var/uploads' });\n"
                "}\n",
            ),
            # Inline path.resolve + startsWith containment
            (
                "ts_inline_path_resolve_guarded",
                "typescript",
                "import fs from 'fs';\nimport path from 'path';\n"
                "export function inlineGuarded(req: any) {\n"
                "  const base = path.resolve('/uploads');\n"
                "  if (!path.resolve(base, req.params.file).startsWith(base + path.sep)) throw new Error('no');\n"
                "  return fs.readFileSync(path.resolve(base, req.params.file), 'utf8');\n"
                "}\n",
            ),
            # 3-part constant concatenation in eval, new Function, and ORM raw
            (
                "ts_three_part_constant_concat_safe",
                "typescript",
                "export async function safeThreePart(prisma: any) {\n"
                "  const fn = new Function('a', 'b', 'return ' + 'a ' + '+ b');\n"
                "  const ev = eval('1' + ' + ' + '2');\n"
                "  await prisma.$executeRawUnsafe('UPDATE t ' + 'SET a = 1 ' + 'WHERE id = 1');\n"
                "  return { fn, ev };\n"
                "}\n",
            ),
            # Status/sentinel string literals in timing-safe comparison
            (
                "ts_and_py_timing_status_sentinels_safe",
                "typescript",
                "export function statusCheck(signature: string) {\n"
                "  if (signature === 'pending' || signature === 'invalid' || signature === 'missing') return false;\n"
                "  return true;\n"
                "}\n",
            ),
            (
                "py_timing_status_sentinels_safe",
                "python",
                "def status_check(signature: str) -> bool:\n"
                "    if signature == 'missing' or signature == 'pending' or signature == 'invalid':\n"
                "        return False\n"
                "    return True\n",
            ),
            # Variable-assigned realpath / abspath containment & dynamic trusted Express root & stored resolved
            (
                "py_realpath_and_abspath_variable_bound_safe",
                "python",
                "import os\n"
                "def safe_realpath_var(request):\n"
                "    base = '/var/uploads'\n"
                "    target = os.path.join(base, request.args['file'])\n"
                "    real_target = os.path.realpath(target)\n"
                "    if not real_target.startswith(base + os.sep):\n"
                "        raise ValueError('blocked')\n"
                "    return open(target, 'r').read()\n"
                "def safe_abspath_var(request):\n"
                "    base = '/var/uploads'\n"
                "    target = os.path.join(base, request.args['file'])\n"
                "    abs_target = os.path.abspath(target)\n"
                "    if os.path.commonpath([base, abs_target]) != base:\n"
                "        raise ValueError('blocked')\n"
                "    return open(target, 'r').read()\n",
            ),
            (
                "ts_sendfile_trusted_path_join_root_and_stored_resolve_safe",
                "typescript",
                "import fs from 'fs';\nimport path from 'path';\n"
                "export function sendStatic(req: any, res: any) {\n"
                "  return res.sendFile(req.params.file, { root: path.join(__dirname, 'public') });\n"
                "}\n"
                "export function storedResolve(req: any) {\n"
                "  const base = path.resolve('/uploads');\n"
                "  const resolved = path.resolve(base, req.params.file);\n"
                "  if (!resolved.startsWith(base + path.sep)) throw new Error('no');\n"
                "  return fs.readFileSync(resolved, 'utf8');\n"
                "}\n",
            ),
        ]
        for name, lang, snippet in clean_cases:
            with self.subTest(case=name):
                res = self.scanner.scan_snippet(snippet, language=lang)
                self.assertFalse(res.has_error, res.error_message)
                learned_hits = [m.rule_id for m in res.matches if m.rule_id in EXPECTED_LEARNED_IDS]
                self.assertEqual(learned_hits, [], f"False positive on {name}: {learned_hits}")

    def test_all_58_certified_after_samples_produce_zero_learned_hits(self) -> None:
        certified = load_catalog(include_learned=False)
        self.assertEqual(len(certified), 58)
        for rule_id, doc in sorted(certified.items()):
            lang = str(doc.get("language", "")).lower()
            if lang not in SUPPORTED_LANGUAGES:
                continue
            after = str((doc.get("prescribedFix") or {}).get("after") or "").strip()
            if not after:
                continue
            with self.subTest(certified_rule=rule_id):
                res = self.scanner.scan_snippet(after, language=lang)
                learned_hits = [m.rule_id for m in res.matches if m.rule_id in EXPECTED_LEARNED_IDS]
                self.assertEqual(learned_hits, [], f"Learned FP on {rule_id}.after: {learned_hits}")

    def test_zeronit_own_python_codebase_zero_learned_hits(self) -> None:
        targets = (
            sorted((REPO_ROOT / "src").rglob("*.py"))
            + sorted((REPO_ROOT / "scripts").glob("*.py"))
            + [
                REPO_ROOT / "zeronit.py",
                REPO_ROOT / "codex_bridge.py",
                REPO_ROOT / "gemini_bridge.py",
            ]
        )
        res = self.scanner.scan_paths([str(p) for p in targets if p.is_file()])
        self.assertFalse(res.has_error, res.error_message)
        learned_hits = [
            f"{m.rule_id}@{Path(m.file).name}:{(m.match_data.get('range') or {}).get('start', {}).get('line', 0) + 1}"
            for m in res.matches
            if m.rule_id in EXPECTED_LEARNED_IDS
        ]
        self.assertEqual(learned_hits, [], f"Self-scan learned hits: {learned_hits}")

    def test_orm_unsafe_raw_grounding_and_same_line_coexistence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "mock_sql.ts").write_text(
                "export class MockSql {\n"
                "  raw(q: string) { return q; }\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "use_mock.ts").write_text(
                "import { MockSql } from './mock_sql';\n"
                "const sql = new MockSql();\n"
                "export function build(col: string) {\n"
                "  return sql.raw(`SELECT ${col}`);\n"
                "}\n",
                encoding="utf-8",
            )
            backend = DiskBackend(root)
            gr = resolve_match_grounding(
                "use_mock.ts",
                4,
                "learned-orm-unsafe-raw-typescript",
                "sql.raw(`SELECT ${col}`)",
                backend,
            )
            self.assertEqual(gr.grounding_status, STATUS_NON_SINK, gr)

            # Same-line learned-http-no-timeout-python + flow-ssrf-multi-hop coexistence
            (root / "net_utils.py").write_text(
                "def build_hook_url(host: str) -> str:\n"
                "    return f'http://{host}/hook'\n",
                encoding="utf-8",
            )
            (root / "views.py").write_text(
                "import requests\n"
                "from net_utils import build_hook_url\n"
                "def trigger_hook(request):\n"
                "    host = request.args['host']\n"
                "    url = build_hook_url(host)\n"
                "    return requests.get(url)\n",
                encoding="utf-8",
            )

            # 1. generate_report (SARIF + Markdown)
            sarif = json.loads(
                zeronit.generate_report(str(root), out_format="sarif", drop_non_sinks=True, include_flow_leads=True)
            )
            sarif_rules = {r["ruleId"] for r in sarif["runs"][0]["results"]}
            self.assertIn("learned-http-no-timeout-python", sarif_rules)
            self.assertIn("flow-ssrf-multi-hop", sarif_rules)
            self.assertNotIn("learned-orm-unsafe-raw-typescript", sarif_rules)

            # 2. cmd_scan --pure-ast --json
            args = argparse.Namespace(
                path=str(root / "views.py"),
                diff=False,
                json=True,
                promptbox=False,
                quiet=True,
                recompile=False,
                timeout=60.0,
                fix=False,
                strict_defensive_policy=False,
                include_prototypes=False,
                scope="backend",
                pure_ast=True,
                episodic=False,
                episodic_vault=None,
            )
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = zeronit.cmd_scan(args)
            self.assertEqual(rc, 1)
            cli_payload = json.loads(buf.getvalue())
            self.assertTrue(any(m["ruleId"] == "learned-http-no-timeout-python" for m in cli_payload["matches"]))
            self.assertTrue(any(l["ruleId"] == "flow-ssrf-multi-hop" for l in cli_payload.get("multiHopFlowLeads", [])))

            # 3. codex_bridge._extract_ast_findings
            fake_timeout_match = [
                {
                    "ruleId": "learned-http-no-timeout-python",
                    "severity": "HIGH",
                    "file": str(root / "views.py"),
                    "match": {
                        "file": str(root / "views.py"),
                        "range": {"start": {"line": 5}},
                        "text": "requests.get(url)",
                    },
                    "packet": "**2. Root Cause**: Missing timeout",
                }
            ]
            leads = codex_bridge._extract_ast_findings(
                fake_timeout_match,
                repo_root=root,
                changed_rel_files=["views.py"],
            )
            lead_ids = {l["ruleId"] for l in leads}
            self.assertIn("learned-http-no-timeout-python", lead_ids)
            self.assertIn("flow-ssrf-multi-hop", lead_ids)


if __name__ == "__main__":
    unittest.main()
