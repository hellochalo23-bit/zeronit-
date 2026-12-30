"""pip/Starlette-derived os.path.commonprefix path-containment coverage and controls."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import zeronit
from src.cli import path_containment
from src.cli.scanner import ZeroNitScanner
from src.cli.semantic_grounding import STATUS_VERIFIED_SINK, resolve_match_grounding
from src.cli.symbol_graph import DiskBackend

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / 'tests/fixtures/path_containment'

BROKEN_PIP_STYLE = (
    'import os\n'
    'def is_within(directory, target):\n'
    '    abs_dir = os.path.abspath(directory)\n'
    '    abs_target = os.path.abspath(target)\n'
    '    prefix = os.path.commonprefix([abs_dir, abs_target])\n'
    '    return prefix == abs_dir\n'
)

BROKEN_STARLETTE_STYLE = (
    'import os\n'
    'def lookup(directory, name, follow=False):\n'
    '    joined = os.path.join(directory, name)\n'
    '    if follow:\n'
    '        full_path = os.path.abspath(joined)\n'
    '    else:\n'
    '        full_path = os.path.realpath(joined)\n'
    '    directory = os.path.realpath(directory)\n'
    '    if os.path.commonprefix([full_path, directory]) != directory:\n'
    '        return None\n'
    '    return full_path\n'
)


class PathContainmentCommonprefix(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scanner = ZeroNitScanner(scope='all')

    def scan(self, source):
        return self.scanner.scan_snippet(source, language='python')

    def test_sibling_prefix_bypass_witness_and_commonpath_repair(self):
        witness_tail = (
            'import tempfile\n'
            'with tempfile.TemporaryDirectory() as tmp:\n'
            '    base = os.path.join(tmp, "pkg")\n'
            '    sibling = os.path.join(tmp, "pkg_secret", "token.txt")\n'
            '    inside = os.path.join(base, "ok.txt")\n'
            '    assert is_within(base, inside) is True\n'
            '    raise SystemExit(1 if is_within(base, sibling) else 0)\n'
        )
        broken = BROKEN_PIP_STYLE + witness_tail
        repaired = BROKEN_PIP_STYLE.replace('commonprefix', 'commonpath') + witness_tail
        for source, expected in [(broken, 1), (repaired, 0)]:
            with self.subTest(expected=expected), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / 'witness.py'
                path.write_text(source, encoding='utf-8')
                proc = subprocess.run([sys.executable, str(path)], capture_output=True, text=True, timeout=10)
                self.assertEqual(proc.returncode, expected, proc.stderr)
                result = self.scan(source)
                self.assertFalse(result.has_error, result.error_message)
                self.assertEqual(len(result.matches), expected)
                self.assertEqual(result.rule_suppressed_findings, 0)
                if expected:
                    match = result.matches[0]
                    self.assertEqual(match.rule_id, 'learned-path-traversal-python')
                    self.assertEqual(match.match_data['verification']['stage'], 'python-commonprefix-containment')
                    self.assertEqual(match.match_data['verification']['provider'], 'os.path.commonprefix')
                    self.assertIn('guidance', match.rule_data['prescribedFix'])
                    self.assertIn('commonpath', match.rule_data['prescribedFix']['guidance'])

    def test_supported_import_forms_aliases_tuples_and_pathlib(self):
        cases = [
            ('os-alias', 'import os as _os\ndef f(d, t):\n    a = _os.path.abspath(d)\n    b = _os.path.abspath(t)\n    return _os.path.commonprefix([a, b]) == a\n', 'os.path.commonprefix'),
            ('import-os-path-unaliased', 'import os.path\ndef f(d, t):\n    a = os.path.abspath(d)\n    b = os.path.abspath(t)\n    return os.path.commonprefix([a, b]) == a\n', 'os.path.commonprefix'),
            ('import-os-and-os-path-combined', 'import os\nimport os.path\ndef f(d, t):\n    a = os.path.abspath(d)\n    b = os.path.abspath(t)\n    return os.path.commonprefix([a, b]) == a\n', 'os.path.commonprefix'),
            ('from-os-import-path', 'from os import path\ndef f(d, t):\n    a = path.realpath(d)\n    b = path.realpath(t)\n    return path.commonprefix((b, a)) != a\n', 'os.path.commonprefix'),
            ('from-os-import-path-alias', 'from os import path as p\ndef f(d, t):\n    a = p.normpath(d)\n    b = p.normpath(t)\n    pref = p.commonprefix([a, b])\n    return a == pref\n', 'os.path.commonprefix'),
            ('import-os-path-alias', 'import os.path as osp\ndef f(d, t):\n    a = osp.abspath(d)\n    b = osp.abspath(t)\n    return osp.commonprefix([a, b]) == a\n', 'os.path.commonprefix'),
            ('from-os-path-import-commonprefix', 'from os.path import abspath, commonprefix\ndef f(d, t):\n    a = abspath(d)\n    b = abspath(t)\n    return commonprefix([a, b]) == a\n', 'os.path.commonprefix'),
            ('from-posixpath-import-commonprefix', 'from posixpath import abspath, commonprefix\ndef f(d, t):\n    a = abspath(d)\n    b = abspath(t)\n    return commonprefix([a, b]) == a\n', 'posixpath.commonprefix'),
            ('from-ntpath-import-commonprefix', 'from ntpath import abspath, commonprefix\ndef f(d, t):\n    a = abspath(d)\n    b = abspath(t)\n    return commonprefix([a, b]) == a\n', 'ntpath.commonprefix'),
            ('posixpath', 'import posixpath\ndef f(d, t):\n    a = posixpath.abspath(d)\n    b = posixpath.abspath(t)\n    return posixpath.commonprefix([a, b]) == a\n', 'posixpath.commonprefix'),
            ('ntpath', 'import ntpath as np\ndef f(d, t):\n    a = np.abspath(d)\n    b = np.abspath(t)\n    return np.commonprefix([a, b]) == a\n', 'ntpath.commonprefix'),
            ('pathlib-resolve-str', 'import os\nfrom pathlib import Path\ndef f(d, t):\n    a = str(Path(d).resolve())\n    b = str(Path(t).resolve())\n    return os.path.commonprefix([a, b]) == a\n', 'os.path.commonprefix'),
            ('pathlib-module-fspath', 'import os, pathlib\ndef f(d, t):\n    a = os.fspath(pathlib.Path(d).resolve())\n    b = os.fspath(pathlib.Path(t).resolve())\n    return os.path.commonprefix([a, b]) == a\n', 'os.path.commonprefix'),
            ('from-os-fspath', 'import os\nfrom os import fspath\nfrom pathlib import Path\ndef f(d, t):\n    a = fspath(Path(d).resolve())\n    b = fspath(Path(t).resolve())\n    return os.path.commonprefix([a, b]) == a\n', 'os.path.commonprefix'),
            ('param-base-normalized-target', 'import os\ndef f(base_dir, user_name):\n    target = os.path.abspath(os.path.join(base_dir, user_name))\n    return os.path.commonprefix([base_dir, target]) == base_dir\n', 'os.path.commonprefix'),
            ('nonroot-path-literal', 'import os\ndef f(name):\n    target = os.path.abspath(os.path.join("/var/uploads", name))\n    return os.path.commonprefix(["/var/uploads", target]) == "/var/uploads"\n', 'os.path.commonprefix'),
            ('windows-drive-path-literal', 'import os\ndef f(name):\n    target = os.path.abspath(os.path.join("C:\\\\uploads", name))\n    return os.path.commonprefix(["C:\\\\uploads", target]) == "C:\\\\uploads"\n', 'os.path.commonprefix'),
            ('starlette-if-else-realpath', BROKEN_STARLETTE_STYLE, 'os.path.commonprefix'),
            ('annotated-prefix-var', 'import os\ndef f(d: str, t: str) -> bool:\n    a = os.path.abspath(d)\n    b = os.path.abspath(t)\n    prefix: str = os.path.commonprefix([a, b])\n    return prefix == a\n', 'os.path.commonprefix'),
            ('trailing-comma-and-comment', 'import os\ndef f(d, t):\n    a = os.path.abspath(d)\n    b = os.path.abspath(t)\n    return os.path.commonprefix(\n        [a, b],  # check\n    ) == a\n', 'os.path.commonprefix'),
            ('keyword-arg-m', 'import os\ndef f(d, t):\n    a = os.path.abspath(d)\n    b = os.path.abspath(t)\n    return os.path.commonprefix(m=[a, b]) == a\n', 'os.path.commonprefix'),
            ('same-line-semicolon-assign-compare', 'import os\ndef f(d, t):\n    a = os.path.abspath(d); b = os.path.abspath(t)\n    p = os.path.commonprefix([a, b]); return p == a\n', 'os.path.commonprefix'),
            ('class-attr-does-not-shadow-method-import', 'from os import path\nclass Route:\n    path = "/default"\n    def check(self, d, t):\n        a = path.abspath(d); b = path.abspath(t)\n        return path.commonprefix([a, b]) == a\n', 'os.path.commonprefix'),
            ('empty-string-concat-still-vulnerable', 'import os\ndef f(d, t):\n    a = os.path.abspath(d) + ""\n    b = os.path.abspath(t)\n    return os.path.commonprefix([a, b]) == a\n', 'os.path.commonprefix'),
            ('curdir-aliased-as-sep-still-vulnerable', 'import os\nfrom os import curdir as sep\ndef f(d, t):\n    a = os.path.abspath(d) + sep\n    b = os.path.abspath(t)\n    return os.path.commonprefix([a, b]) == a\n', 'os.path.commonprefix'),
            ('normcase-of-abspath-still-vulnerable', 'import os\ndef f(d, t):\n    a = os.path.normcase(os.path.abspath(d))\n    b = os.path.normcase(os.path.abspath(t))\n    return os.path.commonprefix([a, b]) == a\n', 'os.path.commonprefix'),
            ('guard-subsequent-strip-still-vulnerable', 'import os\ndef f(d, t):\n    a = os.path.abspath(d)\n    if not a.endswith(os.sep):\n        a += os.sep\n        a = os.path.abspath(a)\n    else:\n        a = os.path.normpath(a)\n    b = os.path.abspath(t)\n    return os.path.commonprefix([a, b]) == a\n', 'os.path.commonprefix'),
            ('first-comparison-vulnerable-before-sep-comparison', 'import os\ndef f(d, t):\n    a = os.path.abspath(d)\n    b = os.path.abspath(t) + os.sep\n    p = os.path.commonprefix([a, b])\n    first = p == a\n    second = p == b\n    return first and second\n', 'os.path.commonprefix'),
            ('try-block-inside', 'import os\ndef f(d, t):\n    try:\n        a = os.path.abspath(d)\n        b = os.path.abspath(t)\n        return os.path.commonprefix([a, b]) == a\n    except OSError:\n        return False\n', 'os.path.commonprefix'),
        ]
        for label, source, expected_provider in cases:
            with self.subTest(label=label):
                result = self.scan(source)
                self.assertFalse(result.has_error, f'{label}: {result.error_message}')
                self.assertEqual(len(result.matches), 1, f'{label}: got {result.matches}')
                self.assertEqual(result.matches[0].rule_id, 'learned-path-traversal-python')
                self.assertEqual(result.matches[0].match_data['verification']['provider'], expected_provider)

    def test_utf8_bom_and_non_ascii_and_coding_cookie_spans(self):
        sources = [
            ('bom-line-1', '\ufeffimport os; a = os.path.abspath("/tmp/a"); b = os.path.abspath("/tmp/b"); ok = os.path.commonprefix([a, b]) == a\n'),
            ('non-ascii-prefix', 'import os\ndef f(d, t):\n    a = os.path.abspath(d); b = os.path.abspath(t); msg = "héllo 🚀"; return os.path.commonprefix([a, b]) == a\n'),
            ('coding-cookie-utf8', '# -*- coding: latin-1 -*-\nimport os\ndef f(d, t):\n    a = os.path.abspath(d); b = os.path.abspath(t); s = "éé"; return os.path.commonprefix([a, b]) == a\n'),
        ]
        for label, source in sources:
            with self.subTest(label=label):
                result = self.scan(source)
                self.assertFalse(result.has_error, f'{label}: {result.error_message}')
                self.assertEqual(len(result.matches), 1, f'{label}: got {result.matches}')

    def test_same_line_coexistence_and_zero_false_suppressions(self):
        # 1. Clean commonprefix does NOT evict open() sink on same line and does NOT inflate rule_suppressed_findings
        s1 = 'import os\ndef f(request, d, t):\n    if os.path.commonprefix([d, t]) == "": return open(os.path.join("/var", request.args["f"])).read()\n'
        r1 = self.scan(s1)
        self.assertFalse(r1.has_error, r1.error_message)
        self.assertEqual(len(r1.matches), 1)
        self.assertEqual(r1.matches[0].rule_id, 'learned-path-traversal-python')
        self.assertNotIn('verification', r1.matches[0].match_data)
        self.assertEqual(r1.rule_suppressed_findings, 0)

        # 2. Clean commonprefix + vulnerable commonprefix on same line keeps the vulnerable one
        s2 = (
            'import os\ndef f(d, t):\n'
            '    safe = os.path.abspath(d) + os.sep; bad = os.path.abspath(d); tgt = os.path.abspath(t)\n'
            '    return os.path.commonprefix([safe, tgt]) == safe and os.path.commonprefix([bad, tgt]) == bad\n'
        )
        r2 = self.scan(s2)
        self.assertFalse(r2.has_error, r2.error_message)
        self.assertEqual(len(r2.matches), 1)
        self.assertEqual(r2.rule_suppressed_findings, 0)

        # 3. Two vulnerable commonprefix calls on same line emit BOTH matches
        s3 = (
            'import os\ndef f(d1, d2, t):\n'
            '    a = os.path.abspath(d1); b = os.path.abspath(d2); tgt = os.path.abspath(t)\n'
            '    return os.path.commonprefix([a, tgt]) == a and os.path.commonprefix([b, tgt]) == b\n'
        )
        r3 = self.scan(s3)
        self.assertFalse(r3.has_error, r3.error_message)
        self.assertEqual(len(r3.matches), 2)

        # 4. Unknown commonprefix + vulnerable open() on SAME line retains open() while marking incomplete
        s4 = (
            'from ext import commonprefix\nimport os\ndef f(request, d, t):\n'
            '    a = os.path.abspath(d); b = os.path.abspath(t)\n'
            '    if commonprefix([a, b]) == a: return open(os.path.join("/var", request.args["f"])).read()\n'
        )
        r4 = self.scan(s4)
        self.assertTrue(r4.has_error)
        self.assertEqual(len(r4.matches), 1)
        self.assertNotIn('verification', r4.matches[0].match_data)

        # 5. Clean non-containment commonprefix reports rule_suppressed_findings == 0
        r5 = self.scan('import os\ndef shared(names):\n    return os.path.commonprefix(names)\n')
        self.assertTrue(r5.clean)
        self.assertEqual(r5.rule_suppressed_findings, 0)

    def test_clean_controls_separator_terminated_nonpath_and_local_custom(self):
        clean_sources = [
            # Fixed with commonpath
            BROKEN_PIP_STYLE.replace('commonprefix', 'commonpath'),
            BROKEN_STARLETTE_STYLE.replace('commonprefix', 'commonpath'),
            # Separator-terminated via + os.sep / + os.path.sep / from os import sep / f-string
            'import os\ndef f(d, t):\n    base = os.path.abspath(d) + os.sep\n    target = os.path.abspath(t)\n    return os.path.commonprefix([base, target]) == base\n',
            'import os\ndef f(d, t):\n    base = os.path.abspath(d) + os.path.sep\n    target = os.path.abspath(t)\n    return os.path.commonprefix([base, target]) == base\n',
            'import os\nfrom os import sep\ndef f(d, t):\n    base = os.path.abspath(d) + sep\n    target = os.path.abspath(t)\n    return os.path.commonprefix([base, target]) == base\n',
            'import os\ndef f(d, t):\n    base = f"{os.path.abspath(d)}{os.sep}"\n    target = os.path.abspath(t)\n    return os.path.commonprefix([base, target]) == base\n',
            # Separator-terminated via os.path.join
            'import os\ndef f(d, t):\n    base = os.path.join(os.path.abspath(d), "")\n    target = os.path.abspath(t)\n    return os.path.commonprefix([base, target]) == base\n',
            'import os\ndef f(d, sub, t):\n    base = os.path.join(d, sub + os.sep)\n    target = os.path.abspath(t)\n    return os.path.commonprefix([base, target]) == base\n',
            'import os\ndef f(d, t):\n    base = os.path.join(d, "sub/")\n    target = os.path.abspath(t)\n    return os.path.commonprefix([base, target]) == base\n',
            # normcase preserving trailing separator
            'import os\ndef f(d, t):\n    base = os.path.normcase(os.path.abspath(d) + os.sep)\n    target = os.path.normcase(os.path.abspath(t))\n    return os.path.commonprefix([base, target]) == base\n',
            # Separator-terminated via endswith guards (append, assign, early-return)
            'import os\ndef f(d, t):\n    base = os.path.abspath(d)\n    if not base.endswith(os.sep):\n        base += os.sep\n    target = os.path.abspath(t)\n    return os.path.commonprefix([base, target]) == base\n',
            'import os\ndef f(d, t):\n    base = os.path.abspath(d)\n    if not base.endswith("/"):\n        base = base + "/"\n    target = os.path.abspath(t)\n    return os.path.commonprefix([base, target]) == base\n',
            'import os\ndef f(base, t):\n    if not base.endswith(os.sep):\n        return False\n    target = os.path.abspath(t)\n    return os.path.commonprefix([base, target]) == base\n',
            # Separator-terminated literal and filesystem root literal
            'import os\ndef f(t):\n    target = os.path.abspath(t)\n    return os.path.commonprefix(["/var/uploads/", target]) == "/var/uploads/"\n',
            'import os\ndef f(t):\n    target = os.path.abspath(t)\n    return os.path.commonprefix(["/", target]) == "/"\n',
            # Non-path slash string (MIME type)
            'import os\ndef is_mime(mime):\n    return os.path.commonprefix(["text/plain", mime]) == "text/plain"\n',
            # Multi-module non-stdlib fake fspath/Path should NOT be attributed as stdlib path provenance
            'import os, fake\ndef f(d, t):\n    a = fake.fspath(d)\n    b = fake.fspath(t)\n    return os.path.commonprefix([a, b]) == a\n',
            'import os, pathlib, fake\ndef f(d, t):\n    a = str(fake.Path(d).resolve())\n    b = str(fake.Path(t).resolve())\n    return os.path.commonprefix([a, b]) == a\n',
            # Non-containment usage & generic non-path strings & 3-element list
            'import os\ndef shared_label(names):\n    return os.path.commonprefix(names)\n',
            'import os\ndef f(d, t):\n    a = os.path.abspath(d)\n    b = os.path.abspath(t)\n    return os.path.commonprefix([a, b]) == ""\n',
            'import os\ndef has_prefix(prefix, text):\n    return os.path.commonprefix([prefix, text]) == prefix\n',
            'import os\ndef f(a, b, c):\n    a = os.path.abspath(a)\n    return os.path.commonprefix([a, b, c]) == a\n',
            # Locally defined custom function / method / instance (even with global/rebound var)
            'import os\ndef commonprefix(items):\n    return os.path.commonpath(items)\ndef f(d, t):\n    global flag\n    a = os.path.abspath(d)\n    b = os.path.abspath(t)\n    p = commonprefix([a, b])\n    p = commonprefix([a, b])\n    return p == a\n',
            'import os\nclass Guard:\n    def commonprefix(self, items):\n        return os.path.commonpath(items)\n    def check(self, d, t):\n        global flag\n        a = os.path.abspath(d)\n        b = os.path.abspath(t)\n        return self.commonprefix([a, b]) == a\n',
            'import os\nclass Guard:\n    def commonprefix(self, items):\n        return os.path.commonpath(items)\ndef f(d, t):\n    g = Guard()\n    a = os.path.abspath(d)\n    b = os.path.abspath(t)\n    return g.commonprefix([a, b]) == a\n',
            # Class-body custom def shadowing module commonprefix
            'from os.path import abspath, commonprefix\nimport os\nclass C:\n    def commonprefix(items):\n        return os.path.commonpath(items)\n    a = abspath("/tmp/pkg")\n    b = abspath("/tmp/pkg_secret/x")\n    ok = commonprefix([a, b]) == a\n',
            # Comprehension target / lambda param shadowing outer stripped-path `base`
            'import os\ndef f(d, dirs, t):\n    base = os.path.abspath(d)\n    return [os.path.commonprefix([base, t]) == base for base in dirs]\n',
            'import os\ndef f(d, t):\n    base = os.path.abspath(d)\n    return (lambda base: os.path.commonprefix([base, t]) == base)\n',
            # Control-flow mutations: try/else, try/finally, for header, with header, match/case, loop back-edge
            'import os\ndef f(d, t):\n    base = os.path.abspath(d)\n    target = os.path.abspath(t)\n    try:\n        base += os.sep\n    except OSError:\n        return False\n    else:\n        return os.path.commonprefix([base, target]) == base\n',
            'import os\ndef f(d, t):\n    base = os.path.abspath(d)\n    target = os.path.abspath(t)\n    try:\n        base += os.sep\n    finally:\n        ok = os.path.commonprefix([base, target]) == base\n    return ok\n',
            'import os\ndef f(d, t):\n    base = os.path.abspath(d)\n    target = os.path.abspath(t)\n    for base in [base + os.sep]:\n        if os.path.commonprefix([base, target]) == base:\n            return True\n    return False\n',
            'import os\ndef f(d, t, ensure):\n    base = os.path.abspath(d)\n    target = os.path.abspath(t)\n    with ensure(base) as base:\n        return os.path.commonprefix([base, target]) == base\n',
            'import os\ndef f(d, t):\n    base = os.path.abspath(d)\n    target = os.path.abspath(t)\n    match base + os.sep:\n        case base:\n            return os.path.commonprefix([base, target]) == base\n',
            'import os\ndef f(d, t):\n    base = os.path.abspath(d)\n    target = os.path.abspath(t)\n    for i in range(2):\n        if i > 0 and os.path.commonprefix([base, target]) == base:\n            return True\n        base = os.path.join(base, "")\n    return False\n',
            # Base transformed by unknown helper after abspath (do not guess)
            'import os\ndef f(d, t, ensure_sep):\n    a = os.path.abspath(d)\n    a = ensure_sep(a)\n    b = os.path.abspath(t)\n    return os.path.commonprefix([a, b]) == a\n',
            # Identical operands & text inside string literal
            'import os\ndef f(d):\n    a = os.path.abspath(d)\n    return os.path.commonprefix([a, a]) == a\n',
            'text = "os.path.commonprefix([abs_dir, abs_target]) == abs_dir"\n',
        ]
        for source in clean_sources:
            with self.subTest(source=source[:75]):
                result = self.scan(source)
                self.assertTrue(result.clean, result.error_message or [m.rule_id for m in result.matches])
                self.assertEqual(result.rule_suppressed_findings, 0)

    def test_unknown_shadowed_mutated_and_dynamic_providers_are_incomplete(self):
        incomplete_cases = [
            ('unknown-import', 'from external import commonprefix\nimport os\ndef f(d, t):\n    a = os.path.abspath(d)\n    b = os.path.abspath(t)\n    return commonprefix([a, b]) == a\n'),
            ('unknown-module', 'import custom_path, os\ndef f(d, t):\n    a = os.path.abspath(d)\n    b = os.path.abspath(t)\n    return custom_path.commonprefix([a, b]) == a\n'),
            ('wildcard-import', 'from helper import *\nimport os\ndef f(d, t):\n    a = os.path.abspath(d)\n    b = os.path.abspath(t)\n    return os.path.commonprefix([a, b]) == a\n'),
            ('dynamic-eval', 'import os\ndef f(d, t):\n    eval("0")\n    a = os.path.abspath(d)\n    b = os.path.abspath(t)\n    return os.path.commonprefix([a, b]) == a\n'),
            ('dynamic-exec', 'import os\ndef f(d, t):\n    exec("pass")\n    a = os.path.abspath(d)\n    b = os.path.abspath(t)\n    return os.path.commonprefix([a, b]) == a\n'),
            ('dynamic-setattr', 'import os\ndef f(d, t):\n    setattr(os.path, "commonprefix", os.path.commonpath)\n    a = os.path.abspath(d)\n    b = os.path.abspath(t)\n    return os.path.commonprefix([a, b]) == a\n'),
            ('mutated-commonprefix', 'import os\nos.path.commonprefix = os.path.commonpath\ndef f(d, t):\n    a = os.path.abspath(d)\n    b = os.path.abspath(t)\n    return os.path.commonprefix([a, b]) == a\n'),
            ('mutated-in-sibling-function', 'import os\ndef patch():\n    os.path.commonprefix = os.path.commonpath\ndef f(d, t):\n    a = os.path.abspath(d)\n    b = os.path.abspath(t)\n    return os.path.commonprefix([a, b]) == a\n'),
            ('mutated-via-second-alias', 'import os\nfrom os import path\npath.commonprefix = os.path.commonpath\ndef f(d, t):\n    a = os.path.abspath(d)\n    b = os.path.abspath(t)\n    return os.path.commonprefix([a, b]) == a\n'),
            ('mutated-os-path', 'import os\nos.path = custom\ndef f(d, t):\n    a = os.path.abspath(d)\n    b = os.path.abspath(t)\n    return os.path.commonprefix([a, b]) == a\n'),
            ('rebound-prefix-var', 'import os\ndef f(d, t):\n    a = os.path.abspath(d)\n    b = os.path.abspath(t)\n    prefix = os.path.commonprefix([a, b])\n    prefix = os.path.commonpath([a, b])\n    return prefix == a\n'),
            ('rebound-base-between-call-and-compare', 'import os\ndef f(d, t):\n    a = os.path.abspath(d)\n    b = os.path.abspath(t)\n    prefix = os.path.commonprefix([a, b])\n    a = a + os.sep\n    return prefix == a\n'),
            ('same-line-rebound-base-between-call-and-compare', 'import os\ndef f(d, t):\n    a = os.path.abspath(d); b = os.path.abspath(t)\n    prefix = os.path.commonprefix([a, b]); a = a + os.sep\n    return prefix == a\n'),
            ('global-statement', 'import os\ndef f(d, t):\n    global flag\n    a = os.path.abspath(d)\n    b = os.path.abspath(t)\n    return os.path.commonprefix([a, b]) == a\n'),
            ('nonlocal-statement', 'import os\ndef outer():\n    x = 1\n    def f(d, t):\n        nonlocal x\n        a = os.path.abspath(d)\n        b = os.path.abspath(t)\n        return os.path.commonprefix([a, b]) == a\n    return f\n'),
            ('match-case-shadow-os', 'import os\ndef f(safe_os, d, t):\n    a = os.path.abspath(d)\n    b = os.path.abspath(t)\n    match safe_os:\n        case os:\n            return os.path.commonprefix([a, b]) == a\n'),
            ('lambda-param-shadow-commonprefix', 'from os.path import abspath, commonprefix\ndef f(d, t):\n    a = abspath(d)\n    b = abspath(t)\n    return (lambda commonprefix: commonprefix([a, b]) == a)\n'),
        ]
        for label, source in incomplete_cases:
            with self.subTest(label=label):
                result = self.scan(source)
                self.assertTrue(result.has_error, f'{label} should be incomplete')
                self.assertIn('path-containment verification incomplete', result.error_message)
                self.assertEqual(result.matches, [])

    def test_enclosing_shadow_is_never_attributed_to_stdlib(self):
        for binding in ('parameter', 'assignment'):
            prefix = 'def outer(os):\n' if binding == 'parameter' else 'def outer():\n    os = SafeOs\n'
            source = (
                'import os as _real_os\n'
                'class SafePath:\n'
                '    abspath = staticmethod(_real_os.path.abspath)\n'
                '    commonprefix = staticmethod(_real_os.path.commonpath)\n'
                'class SafeOs:\n'
                '    path = SafePath\n'
                + prefix
                + '    def inner(d, t):\n'
                '        a = os.path.abspath(d)\n'
                '        b = os.path.abspath(t)\n'
                '        return os.path.commonprefix([a, b]) == a\n'
                '    return inner("/tmp/pkg", "/tmp/pkg_secret/x")\n'
                + ('assert outer(SafeOs) is False\n' if binding == 'parameter' else 'assert outer() is False\n')
            )
            with self.subTest(binding=binding), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / 'clean.py'
                path.write_text(source, encoding='utf-8')
                proc = subprocess.run([sys.executable, str(path)], capture_output=True, text=True, timeout=10)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                result = self.scan(source)
                self.assertTrue(result.has_error)
                self.assertIn('enclosing lexical binding', result.error_message)
                self.assertEqual(result.matches, [])

    def test_upstream_extracted_pairs_through_stock_cli(self):
        manifest = json.loads((FIXTURES / 'manifest.json').read_text(encoding='utf-8'))
        cases = [
            ('pip', 'parent', 1, lambda body: 'import os\n' + body),
            ('pip', 'repair', 0, lambda body: 'import os\n' + body),
            ('starlette', 'parent', 1, lambda body: 'import os, typing\nclass StaticFiles:\n' + body),
            ('starlette', 'repair', 0, lambda body: 'import os, typing\nclass StaticFiles:\n' + body),
        ]
        for project, state, expected, wrap in cases:
            with self.subTest(project=project, state=state), tempfile.TemporaryDirectory() as directory:
                fixture_path = FIXTURES / f'{project}_{state}.txt'
                raw = fixture_path.read_bytes()
                self.assertEqual(sha256(raw).hexdigest(), manifest[project][state]['fixture_sha256'])
                target = Path(directory) / f'{project}_{state}.py'
                target.write_text(wrap(raw.decode('utf-8')), encoding='utf-8')
                proc = subprocess.run(
                    [sys.executable, str(ROOT / 'zeronit.py'), 'scan', str(target), '--scope', 'all', '--json'],
                    capture_output=True, text=True, encoding='utf-8', timeout=30,
                )
                self.assertEqual(proc.returncode, expected, proc.stderr)
                wire = json.loads(proc.stdout)
                self.assertEqual(len(wire['matches']), expected)
                if expected:
                    self.assertEqual(wire['matches'][0]['ruleId'], 'learned-path-traversal-python')
                    self.assertEqual(
                        wire['matches'][0]['match']['verification']['stage'],
                        'python-commonprefix-containment',
                    )

    def test_source_changes_before_and_during_verification_and_limits_are_incomplete(self):
        original_filter = path_containment.filter_candidates
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'source.py'
            path.write_text(BROKEN_PIP_STYLE, encoding='utf-8')

            def changed_before(matches, timeout):
                path.write_text('import os\nx = os.path.commonpath(["/a", "/a/b"])\n', encoding='utf-8')
                return original_filter(matches, timeout)

            with patch.object(path_containment, 'filter_candidates', changed_before):
                result = self.scanner.scan_paths([path])
            self.assertTrue(result.has_error)
            self.assertIn('changed after native matching', result.error_message)
            self.assertFalse(result.matches)

        original_prove = path_containment.PathContainmentProof.prove
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'source.py'
            path.write_text(BROKEN_PIP_STYLE, encoding='utf-8')

            def changed_during(proof, call):
                res = original_prove(proof, call)
                proof.path.write_bytes(proof.path.read_bytes() + b'\n# mutated\n')
                return res

            with patch.object(path_containment.PathContainmentProof, 'prove', changed_during):
                result = self.scanner.scan_paths([path])
            self.assertTrue(result.has_error)
            self.assertIn('changed during verification', result.error_message)
            self.assertFalse(result.matches)

        # Timeout expiry and MAX_SOURCE bound
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'source.py'
            path.write_text(BROKEN_PIP_STYLE, encoding='utf-8')
            with patch.object(path_containment, 'MAX_SOURCE', 10):
                result = self.scanner.scan_paths([path])
            self.assertTrue(result.has_error)
            self.assertIn('exceeds verification bound', result.error_message)
            self.assertFalse(result.matches)

            def expired(matches, timeout):
                return original_filter(matches, -1.0)

            with patch.object(path_containment, 'filter_candidates', expired):
                result = self.scanner.scan_paths([path])
            self.assertTrue(result.has_error)
            self.assertIn('deadline exceeded', result.error_message)
            self.assertFalse(result.matches)

    def test_unknown_commonprefix_retains_independent_sink_finding(self):
        source = (
            'from external import commonprefix\n'
            'import os\n'
            'def bad_check(d, t):\n'
            '    a = os.path.abspath(d)\n'
            '    b = os.path.abspath(t)\n'
            '    return commonprefix([a, b]) == a\n'
            'def read_file(request):\n'
            '    return open(os.path.join("/var/uploads", request.args["file"])).read()\n'
        )
        result = self.scan(source)
        self.assertTrue(result.has_error)
        self.assertEqual([m.rule_id for m in result.matches], ['learned-path-traversal-python'])
        self.assertNotIn('verification', result.matches[0].match_data)

    def test_semantic_grounding_and_report_drop_non_sinks_keep_verified_commonprefix(self):
        cases = [
            ('os-path', BROKEN_PIP_STYLE, 5, 'os.path.commonprefix([abs_dir, abs_target])', 'stdlib:os'),
            ('from-os-path', 'from os.path import abspath, commonprefix\ndef f(d, t):\n    a = abspath(d)\n    b = abspath(t)\n    return commonprefix([a, b]) == a\n', 5, 'commonprefix([a, b])', 'stdlib:os.path'),
            ('posixpath', 'import posixpath\ndef f(d, t):\n    a = posixpath.abspath(d)\n    b = posixpath.abspath(t)\n    return posixpath.commonprefix([a, b]) == a\n', 5, 'posixpath.commonprefix([a, b])', 'stdlib:posixpath'),
            ('ntpath', 'import ntpath\ndef f(d, t):\n    a = ntpath.abspath(d)\n    b = ntpath.abspath(t)\n    return ntpath.commonprefix([a, b]) == a\n', 5, 'ntpath.commonprefix([a, b])', 'stdlib:ntpath'),
        ]
        for label, source, line, snippet, expected_origin_prefix in cases:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                target = root / 'unpack.py'
                target.write_text(source, encoding='utf-8')
                backend = DiskBackend(root)
                gr = resolve_match_grounding('unpack.py', line, 'learned-path-traversal-python', snippet, backend)
                self.assertEqual(gr.grounding_status, STATUS_VERIFIED_SINK, gr)
                self.assertTrue(gr.receiver_origin.startswith(expected_origin_prefix), gr)
                sarif = json.loads(
                    zeronit.generate_report(str(root), out_format='sarif', drop_non_sinks=True, include_flow_leads=True)
                )
                rules = [r['ruleId'] for r in sarif['runs'][0]['results']]
                self.assertEqual(rules, ['learned-path-traversal-python'])

    def test_partial_json_and_refused_sarif_on_incomplete(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            def git(*args):
                return subprocess.check_output(['git', *args], cwd=root, stderr=subprocess.DEVNULL, text=True).strip()

            git('init', '-q')
            git('config', 'user.name', 'Test')
            git('config', 'user.email', 'test@example.invalid')
            (root / 'note.txt').write_text('base\n', encoding='utf-8')
            git('add', '.')
            git('commit', '-qm', 'base')
            base = git('rev-parse', 'HEAD')
            source = root / 'source.py'
            source.write_text(
                'from external import commonprefix\n'
                'import os\n'
                'def check(d, t):\n'
                '    a = os.path.abspath(d)\n'
                '    b = os.path.abspath(t)\n'
                '    return commonprefix([a, b]) == a\n'
                'def read_file(request):\n'
                '    return open(os.path.join("/var/uploads", request.args["file"])).read()\n',
                encoding='utf-8',
            )
            git('add', '.')
            git('commit', '-qm', 'head')
            run = subprocess.run(
                [sys.executable, str(ROOT / 'zeronit.py'), 'scan', str(source), '--scope', 'all', '--json'],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(run.returncode, 2, run.stderr)
            wire = json.loads(run.stdout)
            self.assertFalse(wire['clean'])
            self.assertEqual([m['ruleId'] for m in wire['matches']], ['learned-path-traversal-python'])
            for fmt in ('json', 'sarif'):
                output = root / ('report.' + fmt)
                run = subprocess.run(
                    [sys.executable, str(ROOT / 'zeronit.py'), 'report', str(root), '--base-ref', base, '--scope', 'all', '--format', fmt, '--out', str(output)],
                    capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(run.returncode, 2, run.stderr)
                self.assertFalse(output.exists(), run.stdout)


if __name__ == '__main__':
    unittest.main()
