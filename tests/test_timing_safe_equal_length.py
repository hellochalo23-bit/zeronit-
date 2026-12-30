"""Stripe/Node-derived crypto.timingSafeEqual buffer-length coverage and controls."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import zeronit
from src.cli import timing_safe_equal_length
from src.cli.scanner import ZeroNitScanner

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / 'tests/fixtures/timing_safe_equal'

BROKEN_BUFFER = (
    "import crypto from 'crypto';\n"
    "export function verify(sig: string, expected: string): boolean {\n"
    "  return crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected));\n"
    "}\n"
)

BROKEN_STRING_LENGTH_UTF8 = (
    "import * as crypto from 'node:crypto';\n"
    "export function secureCompare(a: string, b: string): boolean {\n"
    "  if (a.length !== b.length) return false;\n"
    "  const te = new TextEncoder();\n"
    "  const aBuf = te.encode(a);\n"
    "  const bBuf = te.encode(b);\n"
    "  return crypto.timingSafeEqual(aBuf, bBuf);\n"
    "}\n"
)


class TimingSafeEqualLength(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scanner = ZeroNitScanner(scope='all')

    def scan(self, source, language='typescript'):
        return self.scanner.scan_snippet(source, language=language)

    def test_runtime_witness_mismatched_buffer_and_non_ascii_utf8(self):
        broken_js = (
            "const crypto = require('node:crypto');\n"
            "function secureCompare(a, b) {\n"
            "  if (a.length !== b.length) return false;\n"
            "  const te = new TextEncoder();\n"
            "  const aBuf = te.encode(a);\n"
            "  const bBuf = te.encode(b);\n"
            "  return crypto.timingSafeEqual(aBuf, bBuf);\n"
            "}\n"
            "if (!secureCompare('abcd', 'abcd')) process.exit(2);\n"
            "try {\n"
            "  const res = secureCompare('cafe', 'caf\\u00e9');\n"
            "  process.exit(res === false ? 0 : 3);\n"
            "} catch (e) {\n"
            "  process.exit(e.code === 'ERR_CRYPTO_TIMING_SAFE_EQUAL_LENGTH' ? 1 : 4);\n"
            "}\n"
        )
        repaired_js = broken_js.replace(
            "  return crypto.timingSafeEqual(aBuf, bBuf);\n",
            "  if (aBuf.byteLength !== bBuf.byteLength) return false;\n"
            "  return crypto.timingSafeEqual(aBuf, bBuf);\n",
        )
        for source, expected in [(broken_js, 1), (repaired_js, 0)]:
            with self.subTest(expected=expected), tempfile.TemporaryDirectory() as td:
                p = Path(td) / 'witness.cjs'
                p.write_text(source, encoding='utf-8')
                proc = subprocess.run(['node', str(p)], capture_output=True, text=True, timeout=15)
                self.assertEqual(proc.returncode, expected, proc.stderr)
                result = self.scanner.scan_paths([p])
                self.assertFalse(result.has_error, result.error_message)
                self.assertEqual(len(result.matches), expected)
                self.assertEqual(result.rule_suppressed_findings, 0)
                if expected:
                    m = result.matches[0]
                    self.assertEqual(m.rule_id, 'learned-timing-unsafe-secret-javascript')
                    ver = m.match_data['verification']
                    self.assertEqual(ver['stage'], 'node-timing-safe-equal-length')
                    self.assertTrue(ver.get('stringLengthGuardOnly'))
                    self.assertIn('guidance', m.rule_data['prescribedFix'])
                    self.assertIn('byteLength', m.rule_data['prescribedFix']['guidance'])

    def test_supported_imports_dialects_encodings_and_patterns(self):
        cases = [
            ('ts-default-buffer', 'typescript', BROKEN_BUFFER, 'learned-timing-unsafe-secret-typescript', False),
            ('ts-namespace-textencoder-str-len', 'typescript', BROKEN_STRING_LENGTH_UTF8, 'learned-timing-unsafe-secret-typescript', True),
            ('ts-named-import', 'typescript', "import { timingSafeEqual } from 'node:crypto';\nexport function f(a: string, b: string) {\n  return timingSafeEqual(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));\n}\n", 'learned-timing-unsafe-secret-typescript', False),
            ('ts-aliased-esm-import', 'typescript', "import { timingSafeEqual as tse } from 'node:crypto';\nexport function f(a: string, b: string) {\n  return tse(Buffer.from(a), Buffer.from(b));\n}\n", 'learned-timing-unsafe-secret-typescript', False),
            ('js-aliased-cjs-destructured', 'javascript', "const { timingSafeEqual: tse } = require('node:crypto');\nfunction f(a, b) {\n  return tse(Buffer.from(a), Buffer.from(b));\n}\n", 'learned-timing-unsafe-secret-javascript', False),
            ('ts-local-destr-from-ns', 'typescript', "import crypto from 'node:crypto';\nexport function f(a: string, b: string) {\n  const { timingSafeEqual: tse } = crypto;\n  return tse(Buffer.from(a), Buffer.from(b));\n}\n", 'learned-timing-unsafe-secret-typescript', False),
            ('js-chained-require', 'javascript', "function f(a, b) {\n  return require('crypto').timingSafeEqual(Buffer.from(a), Buffer.from(b));\n}\n", 'learned-timing-unsafe-secret-javascript', False),
            ('ts-hex-string-len-insufficient', 'typescript', "import crypto from 'crypto';\nexport function f(sig: string, expected: string) {\n  if (sig.length !== expected.length) return false;\n  return crypto.timingSafeEqual(Buffer.from(sig, 'hex'), Buffer.from(expected, 'hex'));\n}\n", 'learned-timing-unsafe-secret-typescript', True),
            ('ts-base64-string-len-insufficient', 'typescript', "import crypto from 'crypto';\nexport function f(sig: string, expected: string) {\n  if (sig.length !== expected.length) return false;\n  const a = Buffer.from(sig, 'base64');\n  const b = Buffer.from(expected, 'base64');\n  return crypto.timingSafeEqual(a, b);\n}\n", 'learned-timing-unsafe-secret-typescript', True),
            ('ts-base64url-string-len-insufficient', 'typescript', "import crypto from 'crypto';\nexport function f(sig: string, expected: string) {\n  if (sig.length !== expected.length) return false;\n  return crypto.timingSafeEqual(Buffer.from(sig, 'base64url'), Buffer.from(expected, 'base64url'));\n}\n", 'learned-timing-unsafe-secret-typescript', True),
            ('ts-inexact-bytelength-hex', 'typescript', "import crypto from 'crypto';\nexport function f(a: string, b: string) {\n  if (Buffer.byteLength(a, 'hex') !== Buffer.byteLength(b, 'hex')) return false;\n  return crypto.timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));\n}\n", 'learned-timing-unsafe-secret-typescript', False),
            ('ts-inexact-bytelength-base64', 'typescript', "import crypto from 'crypto';\nexport function f(a: string, b: string) {\n  if (Buffer.byteLength(a, 'base64') !== Buffer.byteLength(b, 'base64')) return false;\n  return crypto.timingSafeEqual(Buffer.from(a, 'base64'), Buffer.from(b, 'base64'));\n}\n", 'learned-timing-unsafe-secret-typescript', False),
            ('ts-digest-vs-user-buffer', 'typescript', "import crypto from 'node:crypto';\nexport function f(body: string, secret: string, userSig: string) {\n  const expected = crypto.createHmac('sha256', secret).update(body).digest();\n  const actual = Buffer.from(userSig, 'hex');\n  return crypto.timingSafeEqual(expected, actual);\n}\n", 'learned-timing-unsafe-secret-typescript', False),
            ('ts-inline-new-textencoder', 'typescript', "import crypto from 'crypto';\nexport function f(a: string, b: string) {\n  return crypto.timingSafeEqual(new TextEncoder().encode(a), new TextEncoder().encode(b));\n}\n", 'learned-timing-unsafe-secret-typescript', False),
            ('ts-trailing-as-cast', 'typescript', "import crypto from 'crypto';\nexport function f(a: string, b: string) {\n  return crypto.timingSafeEqual(Buffer.from(a) as Uint8Array, Buffer.from(b) as Uint8Array);\n}\n", 'learned-timing-unsafe-secret-typescript', False),
            ('ts-mismatched-literals', 'typescript', "import crypto from 'crypto';\nexport function f() {\n  return crypto.timingSafeEqual(Buffer.from('abc'), Buffer.from('abcd'));\n}\n", 'learned-timing-unsafe-secret-typescript', False),
            ('ts-mismatched-digests', 'typescript', "import crypto from 'crypto';\nexport function f(a: string, b: string) {\n  const da = crypto.createHash('sha256').update(a).digest();\n  const db = crypto.createHash('sha512').update(b).digest();\n  return crypto.timingSafeEqual(da, db);\n}\n", 'learned-timing-unsafe-secret-typescript', False),
            ('ts-mismatched-alloc', 'typescript', "import crypto from 'crypto';\nexport function f() {\n  return crypto.timingSafeEqual(Buffer.alloc(16), Buffer.alloc(32));\n}\n", 'learned-timing-unsafe-secret-typescript', False),
            ('ts-try-finally-no-catch', 'typescript', "import crypto from 'crypto';\nexport function f(a: string, b: string) {\n  try {\n    return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));\n  } finally {\n    void 0;\n  }\n}\n", 'learned-timing-unsafe-secret-typescript', False),
            ('ts-parser-normalized-export-type-star', 'typescript', "export type * from './types';\nimport crypto from 'node:crypto';\nexport function f(a: string, b: string) {\n  return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));\n}\n", 'learned-timing-unsafe-secret-typescript', False),
            ('js-cjs-require', 'javascript', "const crypto = require('crypto');\nfunction f(a, b) {\n  return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));\n}\n", 'learned-timing-unsafe-secret-javascript', False),
            ('js-cjs-destructured', 'javascript', "const { timingSafeEqual } = require('node:crypto');\nfunction f(a, b) {\n  const x = Buffer.from(a); const y = Buffer.from(b);\n  return timingSafeEqual(x, y);\n}\n", 'learned-timing-unsafe-secret-javascript', False),
            ('tsx-dialect', 'tsx', "import crypto from 'crypto';\nexport function f(a: string, b: string) {\n  return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));\n}\n", 'learned-timing-unsafe-secret-tsx', False),
            ('ts-trailing-comma-and-comment', 'typescript', "import crypto from 'crypto';\nexport function f(a: string, b: string) {\n  return crypto.timingSafeEqual(\n    Buffer.from(a),\n    Buffer.from(b), // check\n  );\n}\n", 'learned-timing-unsafe-secret-typescript', False),
            ('ts-utf8-bom', 'typescript', "\ufeffimport crypto from 'crypto';\nexport function f(a: string, b: string) {\n  return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));\n}\n", 'learned-timing-unsafe-secret-typescript', False),
        ]
        for label, lang, source, expected_rule, expect_str_only in cases:
            with self.subTest(label=label):
                res = self.scan(source, language=lang)
                self.assertFalse(res.has_error, f'{label}: {res.error_message}')
                self.assertEqual(len(res.matches), 1, f'{label}: got {res.matches}')
                self.assertEqual(res.matches[0].rule_id, expected_rule)
                ver = res.matches[0].match_data['verification']
                self.assertEqual(bool(ver.get('stringLengthGuardOnly')), expect_str_only)

    def test_extensions_mjs_cjs_jsx_via_scan_paths(self):
        cases = [
            ('verify.mjs', "import { timingSafeEqual } from 'node:crypto';\nexport const f = (a, b) => timingSafeEqual(Buffer.from(a), Buffer.from(b));\n"),
            ('verify.cjs', "const { timingSafeEqual } = require('node:crypto');\nmodule.exports = (a, b) => timingSafeEqual(Buffer.from(a), Buffer.from(b));\n"),
            ('verify.jsx', "import crypto from 'crypto';\nexport function f(a, b) {\n  return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));\n}\n"),
        ]
        with tempfile.TemporaryDirectory() as td:
            for name, src in cases:
                with self.subTest(file=name):
                    p = Path(td) / name
                    p.write_text(src, encoding='utf-8')
                    res = self.scanner.scan_paths([p])
                    self.assertFalse(res.has_error, f'{name}: {res.error_message}')
                    self.assertEqual(len(res.matches), 1)
                    self.assertEqual(res.matches[0].rule_id, 'learned-timing-unsafe-secret-javascript')

    def test_unsound_control_flow_precedence_and_post_guard_mutation_are_flagged(self):
        cases = [
            ('precedence-and-or-bypass', "import crypto from 'crypto';\nexport function f(a: string, b: string, flag: boolean, bypass: boolean) {\n  const x = Buffer.from(a); const y = Buffer.from(b);\n  if (x.length === y.length && flag || bypass) {\n    return crypto.timingSafeEqual(x, y);\n  }\n  return false;\n}\n"),
            ('unbalanced-negation-and-flag', "import crypto from 'crypto';\nexport function f(a: string, b: string, flag: boolean) {\n  const x = Buffer.from(a); const y = Buffer.from(b);\n  if (!(x.length === y.length) && (flag)) return false;\n  return crypto.timingSafeEqual(x, y);\n}\n"),
            ('else-if-guard', "import crypto from 'crypto';\nexport function f(a: string, b: string, other: boolean) {\n  const x = Buffer.from(a); const y = Buffer.from(b);\n  if (other) { void 0; } else if (x.length !== y.length) { return false; }\n  return crypto.timingSafeEqual(x, y);\n}\n"),
            ('braceless-nested-if', "import crypto from 'crypto';\nexport function f(a: string, b: string, strict: boolean) {\n  const x = Buffer.from(a); const y = Buffer.from(b);\n  if (strict)\n    if (x.length !== y.length) return false;\n  return crypto.timingSafeEqual(x, y);\n}\n"),
            ('nested-loop-break-not-fn-exit', "import crypto from 'crypto';\nexport function f(a: string, b: string) {\n  const x = Buffer.from(a); const y = Buffer.from(b);\n  if (x.length !== y.length) { while (true) { break; } }\n  return crypto.timingSafeEqual(x, y);\n}\n"),
            ('caught-throw-not-fn-exit', "import crypto from 'crypto';\nexport function f(a: string, b: string) {\n  const x = Buffer.from(a); const y = Buffer.from(b);\n  if (x.length !== y.length) { try { throw new Error('x'); } catch {} }\n  return crypto.timingSafeEqual(x, y);\n}\n"),
            ('post-guard-reassignment', "import crypto from 'crypto';\nexport function f(a: string, b: string, c: string) {\n  let x = Buffer.from(a); const y = Buffer.from(b);\n  if (x.length !== y.length) return false;\n  x = Buffer.from(c);\n  return crypto.timingSafeEqual(x, y);\n}\n"),
            ('post-guard-reassignment-opaque-other', "import crypto from 'crypto';\nexport function f(a: string, c: string, y: Buffer) {\n  let x = Buffer.from(a);\n  if (x.length !== y.length) return false;\n  x = Buffer.from(c);\n  return crypto.timingSafeEqual(x, y);\n}\n"),
            ('post-guard-inner-redecl', "import crypto from 'crypto';\nexport function f(a: string, b: string, c: string) {\n  const x = Buffer.from(a); const y = Buffer.from(b);\n  if (x.length !== y.length) return false;\n  { const x = Buffer.from(c); return crypto.timingSafeEqual(x, y); }\n}\n"),
        ]
        for label, source in cases:
            with self.subTest(label=label):
                res = self.scan(source)
                self.assertFalse(res.has_error, f'{label}: {res.error_message}')
                self.assertEqual(len(res.matches), 1, f'{label} should flag')

    def test_clean_controls_byte_length_guards_digests_try_catch_and_local_custom(self):
        clean_cases = [
            ("if-length-return", "import crypto from 'crypto';\nexport function f(a: string, b: string) {\n  const x = Buffer.from(a); const y = Buffer.from(b);\n  if (x.length !== y.length) return false;\n  return crypto.timingSafeEqual(x, y);\n}\n"),
            ("if-bytelength-throw", "import crypto from 'node:crypto';\nexport function f(a: string, b: string) {\n  const te = new TextEncoder();\n  const x = te.encode(a); const y = te.encode(b);\n  if (x.byteLength !== y.byteLength) { throw new Error('mismatch'); }\n  return crypto.timingSafeEqual(x, y);\n}\n"),
            ("if-else-alternative-guard", "import crypto from 'crypto';\nexport function f(a: string, b: string) {\n  const x = Buffer.from(a); const y = Buffer.from(b);\n  if (x.length !== y.length) {\n    return false;\n  } else {\n    return crypto.timingSafeEqual(x, y);\n  }\n}\n"),
            ("negated-eq-guard", "import crypto from 'crypto';\nexport function f(a: string, b: string) {\n  const x = Buffer.from(a); const y = Buffer.from(b);\n  if (!(x.length === y.length)) return false;\n  return crypto.timingSafeEqual(x, y);\n}\n"),
            ("comment-inside-guard", "import crypto from 'crypto';\nexport function f(a: string, b: string) {\n  const x = Buffer.from(a); const y = Buffer.from(b);\n  if (x.length !== y.length /* bytes */) return false;\n  return crypto.timingSafeEqual(x, y);\n}\n"),
            ("comment-before-and", "import crypto from 'crypto';\nexport function f(a: string, b: string) {\n  const x = Buffer.from(a); const y = Buffer.from(b);\n  return x.length === y.length /* ok */ && crypto.timingSafeEqual(x, y);\n}\n"),
            ("and-guard", "import crypto from 'crypto';\nexport function f(a: string, b: string) {\n  const x = Buffer.from(a); const y = Buffer.from(b);\n  return x.length === y.length && crypto.timingSafeEqual(x, y);\n}\n"),
            ("or-guard", "import crypto from 'crypto';\nexport function f(signature: string, expectedSig: string) {\n  const a = Buffer.from(signature, 'utf8'); const b = Buffer.from(expectedSig, 'utf8');\n  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) { throw new Error('bad'); }\n  return true;\n}\n"),
            ("ternary-guard", "import crypto from 'crypto';\nexport function f(a: string, b: string) {\n  const x = Buffer.from(a); const y = Buffer.from(b);\n  return x.byteLength === y.byteLength ? crypto.timingSafeEqual(x, y) : false;\n}\n"),
            ("if-eq-enclosing", "import crypto from 'crypto';\nexport function f(a: string, b: string) {\n  const x = Buffer.from(a); const y = Buffer.from(b);\n  if (x.length === y.length) { return crypto.timingSafeEqual(x, y); }\n  return false;\n}\n"),
            ("inline-buffer-from-guard", "import crypto from 'crypto';\nexport function f(expected: string, signature: string) {\n  if (Buffer.from(expected).length !== Buffer.from(signature).length) return false;\n  return crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(signature));\n}\n"),
            ("buffer-bytelength-guard", "import crypto from 'crypto';\nexport function f(a: string, b: string) {\n  if (Buffer.byteLength(a) !== Buffer.byteLength(b)) return false;\n  return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));\n}\n"),
            ("post-reassignment-guard-valid", "import crypto from 'crypto';\nexport function f(a: string, b: string, c: string, flag: boolean) {\n  let x = Buffer.from(a); const y = Buffer.from(b);\n  if (flag) { x = Buffer.from(c); }\n  if (x.length !== y.length) return false;\n  return crypto.timingSafeEqual(x, y);\n}\n"),
            ("fixed-width-latin1-str-len", "import crypto from 'crypto';\nexport function f(a: string, b: string) {\n  if (a.length !== b.length) return false;\n  return crypto.timingSafeEqual(Buffer.from(a, 'latin1'), Buffer.from(b, 'latin1'));\n}\n"),
            ("fixed-width-ascii-str-len", "import crypto from 'crypto';\nexport function f(a: string, b: string) {\n  if (a.length !== b.length) return false;\n  return crypto.timingSafeEqual(Buffer.from(a, 'ascii'), Buffer.from(b, 'ascii'));\n}\n"),
            ("fixed-width-binary-str-len", "import crypto from 'crypto';\nexport function f(a: string, b: string) {\n  if (a.length !== b.length) return false;\n  return crypto.timingSafeEqual(Buffer.from(a, 'binary'), Buffer.from(b, 'binary'));\n}\n"),
            ("fixed-width-utf16le-str-len", "import crypto from 'crypto';\nexport function f(a: string, b: string) {\n  if (a.length !== b.length) return false;\n  return crypto.timingSafeEqual(Buffer.from(a, 'utf16le'), Buffer.from(b, 'utf16le'));\n}\n"),
            ("equal-sha256-digests", "import crypto from 'crypto';\nexport function f(a: string, b: string) {\n  const da = crypto.createHash('sha256').update(a).digest();\n  const db = crypto.createHash('sha256').update(b).digest();\n  return crypto.timingSafeEqual(da, db);\n}\n"),
            ("equal-sha256-textencoder-hex-digests", "import crypto from 'crypto';\nexport function f(a: string, b: string) {\n  const da = crypto.createHash('sha256').update(a).digest('hex');\n  const db = crypto.createHash('sha256').update(b).digest('hex');\n  const te = new TextEncoder();\n  return crypto.timingSafeEqual(te.encode(da), te.encode(db));\n}\n"),
            ("equal-sha256-hex-decoded-vs-raw", "import crypto from 'crypto';\nexport function f(a: string, b: string) {\n  const da = Buffer.from(crypto.createHash('sha256').update(a).digest('hex'), 'hex');\n  const db = crypto.createHash('sha256').update(b).digest();\n  return crypto.timingSafeEqual(da, db);\n}\n"),
            ("equal-fixed-alloc-uint8-randombytes", "import crypto from 'crypto';\nexport function f() {\n  return crypto.timingSafeEqual(Buffer.alloc(32), new Uint8Array(32)) && crypto.timingSafeEqual(crypto.randomBytes(32), Buffer.allocUnsafe(32));\n}\n"),
            ("sha256-vs-32byte-checked-buf", "import crypto from 'crypto';\nexport function f(body: string, secret: string, userHex: string) {\n  const expected = crypto.createHmac('sha256', secret).update(body).digest();\n  const actual = Buffer.from(userHex, 'hex');\n  if (actual.length !== 32) return false;\n  return crypto.timingSafeEqual(expected, actual);\n}\n"),
            ("same-length-literals", "import crypto from 'crypto';\nexport function f() {\n  return crypto.timingSafeEqual(Buffer.from('abcd'), Buffer.from('wxyz'));\n}\n"),
            ("identical-operand", "import crypto from 'crypto';\nexport function f(a: string) {\n  const x = Buffer.from(a);\n  return crypto.timingSafeEqual(x, x);\n}\n"),
            ("try-catch-guarded", "import crypto from 'crypto';\nexport function f(a: string, b: string) {\n  try {\n    return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));\n  } catch {\n    return false;\n  }\n}\n"),
            ("opaque-buffers", "import crypto from 'crypto';\nexport function f(a: Uint8Array, b: Uint8Array) {\n  return crypto.timingSafeEqual(a, b);\n}\n"),
            ("node-buffer-import-allowed", "import crypto from 'node:crypto';\nimport { Buffer } from 'node:buffer';\nexport function f(a: string, b: string) {\n  const x = Buffer.from(a); const y = Buffer.from(b);\n  if (x.length !== y.length) return false;\n  return crypto.timingSafeEqual(x, y);\n}\n"),
            ("scoped-cjs-require-does-not-leak", "function helper() {\n  const c = require('node:crypto');\n  return c.randomBytes(16);\n}\nconst c = { timingSafeEqual: (a: Buffer, b: Buffer) => a.length === b.length };\nexport function f(a: string, b: string) {\n  return c.timingSafeEqual(Buffer.from(a), Buffer.from(b));\n}\n"),
            ("param-default-and-destr-key-not-shadowing", "import crypto from 'crypto';\nexport function f(a: string, b: string, { crypto: myCrypto }: any = {}, fallback = Buffer.alloc(0)) {\n  const x = Buffer.from(a); const y = Buffer.from(b);\n  if (x.length !== y.length) return false;\n  void myCrypto; void fallback;\n  return crypto.timingSafeEqual(x, y);\n}\n"),
            ("local-custom-fn", "function timingSafeEqual(a: Buffer, b: Buffer) { return a.length === b.length; }\nexport function f(a: string, b: string) {\n  return timingSafeEqual(Buffer.from(a), Buffer.from(b));\n}\n"),
            ("this-method", "export class Verifier {\n  timingSafeEqual(a: Buffer, b: Buffer) { return a.length === b.length; }\n  check(a: string, b: string) { return this.timingSafeEqual(Buffer.from(a), Buffer.from(b)); }\n}\n"),
            ("webcrypto-subtle", "export function f(crypto: any, a: string, b: string) {\n  return crypto.subtle.timingSafeEqual(Buffer.from(a), Buffer.from(b));\n}\n"),
        ]
        for label, source in clean_cases:
            with self.subTest(label=label):
                res = self.scan(source)
                self.assertTrue(res.clean, f'{label}: {res.error_message or [m.rule_id for m in res.matches]}')
                self.assertEqual(res.rule_suppressed_findings, 0)

    def test_unknown_shadowed_mutated_and_dynamic_cases_are_incomplete(self):
        cases = [
            ('unknown-import', 'typescript', "import { timingSafeEqual } from 'custom-crypto';\nexport function f(a: string, b: string) {\n  return timingSafeEqual(Buffer.from(a), Buffer.from(b));\n}\n"),
            ('unknown-aliased-import', 'typescript', "import { timingSafeEqual as tse } from 'custom-crypto';\nexport function f(a: string, b: string) {\n  return tse(Buffer.from(a), Buffer.from(b));\n}\n"),
            ('unknown-chained-require', 'javascript', "function f(a, b) {\n  return require('custom-crypto').timingSafeEqual(Buffer.from(a), Buffer.from(b));\n}\n"),
            ('unknown-module', 'typescript', "import c from 'custom-crypto';\nexport function f(a: string, b: string) {\n  return c.timingSafeEqual(Buffer.from(a), Buffer.from(b));\n}\n"),
            ('shadowed-crypto-param', 'typescript', "import crypto from 'crypto';\nexport function f(crypto: any, a: string, b: string) {\n  return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));\n}\n"),
            ('shadowed-nested-fn-param', 'typescript', "import crypto from 'crypto';\nexport function outer(a: string, b: string) {\n  return function inner(crypto: any) {\n    return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));\n  };\n}\n"),
            ('shadowed-destr-source-ns', 'typescript', "import crypto from 'crypto';\nexport function f(crypto: any, a: string, b: string) {\n  const { timingSafeEqual: tse } = crypto;\n  return tse(Buffer.from(a), Buffer.from(b));\n}\n"),
            ('shadowed-buffer-param', 'typescript', "import crypto from 'crypto';\nexport function f(Buffer: any, a: string, b: string) {\n  return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));\n}\n"),
            ('shadowed-buffer-destr-obj', 'typescript', "import crypto from 'crypto';\nexport function f(custom: any, a: string, b: string) {\n  const { Buffer } = custom;\n  return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));\n}\n"),
            ('shadowed-buffer-destr-arr', 'typescript', "import crypto from 'crypto';\nexport function f(arr: any, a: string, b: string) {\n  const [Buffer] = arr;\n  return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));\n}\n"),
            ('shadowed-buffer-local-class', 'typescript', "import crypto from 'crypto';\nexport function f(a: string, b: string) {\n  class Buffer { static from(s: string) { return new Uint8Array(8); } }\n  return crypto.timingSafeEqual(Buffer.from(a) as any, Buffer.from(b) as any);\n}\n"),
            ('shadowed-buffer-uninit-let', 'typescript', "import crypto from 'crypto';\nexport function f(a: string, b: string, custom: any) {\n  let Buffer: any;\n  Buffer = custom;\n  return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));\n}\n"),
            ('shadowed-buffer-for-of', 'typescript', "import crypto from 'crypto';\nexport function f(list: any[], a: string, b: string) {\n  for (const Buffer of list) {\n    return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));\n  }\n}\n"),
            ('shadowed-textencoder-module', 'typescript', "import crypto from 'crypto';\nclass TextEncoder { encode(s: string) { return new Uint8Array(8); } }\nexport function f(a: string, b: string) {\n  return crypto.timingSafeEqual(new TextEncoder().encode(a), new TextEncoder().encode(b));\n}\n"),
            ('mutated-crypto-prop', 'typescript', "import crypto from 'crypto';\n(crypto as any).timingSafeEqual = () => false;\nexport function f(a: string, b: string) {\n  return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));\n}\n"),
            ('mutated-buffer-from', 'typescript', "import crypto from 'crypto';\nBuffer.from = (() => Buffer.alloc(4)) as any;\nexport function f(a: string, b: string) {\n  return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));\n}\n"),
            ('mutated-global-buffer', 'typescript', "import crypto from 'crypto';\n(global as any).Buffer = {};\nexport function f(a: string, b: string) {\n  return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));\n}\n"),
            ('mutated-globalthis-bracket-buffer', 'typescript', "import crypto from 'crypto';\n(globalThis as any)['Buffer'] = {};\nexport function f(a: string, b: string) {\n  return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));\n}\n"),
            ('mutated-globalthis-textencoder', 'typescript', "import crypto from 'crypto';\n(globalThis as any).TextEncoder = class {};\nexport function f(a: string, b: string) {\n  return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));\n}\n"),
            ('dynamic-eval', 'typescript', "import crypto from 'crypto';\nexport function f(a: string, b: string) {\n  eval('0');\n  return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));\n}\n"),
            ('dynamic-new-function', 'typescript', "import crypto from 'crypto';\nexport function f(a: string, b: string) {\n  const g = new Function('return 1');\n  void g;\n  return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));\n}\n"),
            ('dynamic-with-statement', 'javascript', "const crypto = require('crypto');\nfunction f(obj, a, b) {\n  with (obj) {\n    return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));\n  }\n}\n"),
            ('unicode-escape-id', 'typescript', "import crypto from 'crypto';\nexport function f(a: string, b: string) {\n  const \\u0078 = 1;\n  return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));\n}\n"),
        ]
        for label, lang, source in cases:
            with self.subTest(label=label):
                res = self.scan(source, language=lang)
                self.assertTrue(res.has_error, f'{label} should be incomplete')
                self.assertEqual(res.matches, [])

    def test_upstream_stripe_extracted_pair_through_stock_cli(self):
        manifest = json.loads((FIXTURES / 'manifest.json').read_text(encoding='utf-8'))['stripe_node']
        for state, expected in [('parent', 1), ('repair', 0)]:
            with self.subTest(state=state), tempfile.TemporaryDirectory() as td:
                fp = FIXTURES / f'stripe_{state}.txt'
                raw = fp.read_bytes()
                self.assertEqual(sha256(raw).hexdigest(), manifest[state]['fixture_sha256'])
                target = Path(td) / f'stripe_{state}.ts'
                target.write_text(
                    "import * as crypto from 'crypto';\nexport class NodePlatformFunctions {\n"
                    + raw.decode('utf-8')
                    + "}\n",
                    encoding='utf-8',
                )
                proc = subprocess.run(
                    [sys.executable, str(ROOT / 'zeronit.py'), 'scan', str(target), '--scope', 'all', '--json'],
                    capture_output=True, text=True, encoding='utf-8', timeout=30,
                )
                self.assertEqual(proc.returncode, expected, proc.stderr)
                wire = json.loads(proc.stdout)
                self.assertEqual(len(wire['matches']), expected)
                if expected:
                    self.assertEqual(wire['matches'][0]['ruleId'], 'learned-timing-unsafe-secret-typescript')
                    ver = wire['matches'][0]['match']['verification']
                    self.assertEqual(ver['stage'], 'node-timing-safe-equal-length')
                    self.assertTrue(ver.get('stringLengthGuardOnly'))

    def test_same_line_coexistence_and_report_drop_non_sinks_retention(self):
        same_line = (
            "import crypto from 'node:crypto';\n"
            "export function verify(signature: string, expectedSig: string) {\n"
            "  return signature === expectedSig || crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expectedSig));\n"
            "}\n"
        )
        res = self.scan(same_line)
        self.assertFalse(res.has_error, res.error_message)
        self.assertEqual(len(res.matches), 2, f'Expected both === and timingSafeEqual findings, got {res.matches}')
        stages = {m.match_data.get('verification', {}).get('stage') for m in res.matches}
        self.assertEqual(stages, {None, 'node-timing-safe-equal-length'})

        # Verify generate_report(drop_non_sinks=True) retains timingSafeEqual findings
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)

            def git(*args):
                return subprocess.check_output(['git', *args], cwd=root, stderr=subprocess.DEVNULL, text=True).strip()

            git('init', '-q')
            git('config', 'user.name', 'Test')
            git('config', 'user.email', 'test@example.invalid')
            (root / 'base.txt').write_text('base\n', encoding='utf-8')
            git('add', '.')
            git('commit', '-qm', 'base')
            base = git('rev-parse', 'HEAD')
            (root / 'verify.ts').write_text(BROKEN_STRING_LENGTH_UTF8, encoding='utf-8')
            git('add', '.')
            git('commit', '-qm', 'head')

            sarif = json.loads(
                zeronit.generate_report(
                    str(root), base_ref=base, head_ref='HEAD', scope='all',
                    out_format='sarif', drop_non_sinks=True,
                )
            )
            results = sarif['runs'][0]['results']
            self.assertEqual([r['ruleId'] for r in results], ['learned-timing-unsafe-secret-typescript'])

    def test_incomplete_retains_independent_finding_and_refuses_sarif(self):
        source = (
            "import { timingSafeEqual } from 'custom-crypto';\n"
            "export function bad(a: string, b: string) {\n"
            "  return timingSafeEqual(Buffer.from(a), Buffer.from(b));\n"
            "}\n"
            "export function legacy(signature: string, expectedSig: string) {\n"
            "  return signature === expectedSig;\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)

            def git(*args):
                return subprocess.check_output(['git', *args], cwd=root, stderr=subprocess.DEVNULL, text=True).strip()

            git('init', '-q')
            git('config', 'user.name', 'Test')
            git('config', 'user.email', 'test@example.invalid')
            (root / 'note.txt').write_text('base\n', encoding='utf-8')
            git('add', '.')
            git('commit', '-qm', 'base')
            base = git('rev-parse', 'HEAD')
            src = root / 'verify.ts'
            src.write_text(source, encoding='utf-8')
            git('add', '.')
            git('commit', '-qm', 'head')

            run = subprocess.run(
                [sys.executable, str(ROOT / 'zeronit.py'), 'scan', str(src), '--scope', 'all', '--json'],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(run.returncode, 2, run.stderr)
            wire = json.loads(run.stdout)
            self.assertFalse(wire['clean'])
            self.assertEqual([m['ruleId'] for m in wire['matches']], ['learned-timing-unsafe-secret-typescript'])
            self.assertNotIn('verification', wire['matches'][0]['match'])

            for fmt in ('json', 'sarif'):
                out = root / ('report.' + fmt)
                rep = subprocess.run(
                    [sys.executable, str(ROOT / 'zeronit.py'), 'report', str(root), '--base-ref', base, '--scope', 'all', '--format', fmt, '--out', str(out)],
                    capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(rep.returncode, 2, rep.stderr)
                self.assertFalse(out.exists(), rep.stdout)

    def test_source_change_limits_and_timeout_are_incomplete(self):
        orig = timing_safe_equal_length.TimingSafeEqualProof.findings
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / 'verify.ts'
            p.write_text(BROKEN_BUFFER, encoding='utf-8')

            def mutated(self_proof):
                res = orig(self_proof)
                self_proof.path.write_text(BROKEN_BUFFER + '// changed\n', encoding='utf-8')
                return res

            with patch.object(timing_safe_equal_length.TimingSafeEqualProof, 'findings', mutated):
                res = self.scanner.scan_paths([p])
            self.assertTrue(res.has_error)
            self.assertIn('changed during verification', res.error_message)
            self.assertEqual(res.matches, [])

            p.write_text(BROKEN_BUFFER, encoding='utf-8')
            with patch.object(timing_safe_equal_length, 'MAX_SOURCE', 10):
                res = self.scanner.scan_paths([p])
            self.assertTrue(res.has_error)
            self.assertIn('exceeds verification bound', res.error_message)
            self.assertEqual(res.matches, [])

            with patch.object(timing_safe_equal_length, 'MAX_NODES', 2):
                res = self.scanner.scan_paths([p])
            self.assertTrue(res.has_error)
            self.assertIn('AST node budget exceeded', res.error_message)
            self.assertEqual(res.matches, [])

            with patch.object(timing_safe_equal_length, 'MAX_OUTPUT', 10):
                res = self.scanner.scan_paths([p])
            self.assertTrue(res.has_error)
            self.assertEqual(res.matches, [])

            doc = self.scanner.catalog['learned-timing-unsafe-secret-typescript']
            with self.assertRaises(TimeoutError):
                timing_safe_equal_length.analyze_file(
                    p, 'typescript', self.scanner.ast_grep_cmd, doc, timeout=0.0,
                )


if __name__ == '__main__':
    unittest.main()
