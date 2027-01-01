"""Implementation and operational boundary tests for logic-7-re-positional-flags-python."""

from __future__ import annotations

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.cli.compiler import load_catalog
from src.cli.re_positional_flags import (
    IncompleteRePositionalFlagsAnalysis,
    RULE_ID,
    STAGE_ID,
    analyze_file,
    diagnostic_rule,
)
from src.cli.scanner import ZeroNitScanner


class RePositionalFlagsImplementationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.catalog = load_catalog(include_learned=True)
        cls.rule_doc = cls.catalog[RULE_ID]
        cls.scanner = ZeroNitScanner(force_compile=True)

    def test_analyze_file_direct_and_diagnostic_rule_enrichment(self) -> None:
        src = (
            "import re\n"
            "def f(s):\n"
            "    return re.sub(r'\\W*', '', s, re.ASCII | re.IGNORECASE)\n"
        )
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "sample.py"
            p.write_text(src, encoding="utf-8")
            findings = analyze_file(p, self.rule_doc, timeout=5.0)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f["ruleId"], RULE_ID)
        self.assertEqual(f["verification"], {
            "stage": STAGE_ID,
            "function": "re.sub",
            "parameter": "count",
            "positionalIndex": 3,
            "flags": ["ASCII", "IGNORECASE"],
        })
        enriched = diagnostic_rule(self.rule_doc, f["verification"])
        self.assertIn("ASCII, IGNORECASE", enriched["causalWhy"])
        self.assertIn("`count`", enriched["causalWhy"])
        self.assertIn("`re.sub()`", enriched["causalWhy"])

    def test_class_scope_does_not_leak_into_method(self) -> None:
        src = (
            "import re\n"
            "class Helper:\n"
            "    sub = lambda a, b, c, d: c\n"
            "    def run(self, text):\n"
            "        return re.sub(r'\\W*', '', text, re.ASCII)\n"
        )
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "sample.py"
            p.write_text(src, encoding="utf-8")
            findings = analyze_file(p, self.rule_doc, timeout=5.0)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["verification"]["flags"], ["ASCII"])

    def test_if_false_overwrite_does_not_poison_re_binding(self) -> None:
        src = (
            "import re\n"
            "if False:\n"
            "    re = object()\n"
            "out = re.sub(r'a', 'b', 'AAA', re.IGNORECASE)\n"
        )
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "sample.py"
            p.write_text(src, encoding="utf-8")
            findings = analyze_file(p, self.rule_doc, timeout=5.0)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["verification"]["flags"], ["IGNORECASE"])

    def test_verified_finding_preserved_when_sibling_call_is_ambiguous(self) -> None:
        src = (
            "import re\n"
            "def f(cond, text, get_count):\n"
            "    a = re.sub(r'a', 'b', text, re.ASCII)\n"
            "    flag_or_n = re.IGNORECASE if cond else get_count()\n"
            "    b = re.sub(r'a', 'b', text, flag_or_n)\n"
            "    return a + b\n"
        )
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "sample.py"
            p.write_text(src, encoding="utf-8")
            with self.assertRaises(IncompleteRePositionalFlagsAnalysis) as ctx:
                analyze_file(p, self.rule_doc, timeout=5.0)
            self.assertEqual(len(ctx.exception.findings), 1)
            self.assertEqual(ctx.exception.findings[0]["range"]["start"]["line"], 2)

    def test_operational_failures_raise_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad_syntax = Path(td) / "bad.py"
            bad_syntax.write_text("import re\ndef f(:\n", encoding="utf-8")
            with self.assertRaises(IncompleteRePositionalFlagsAnalysis):
                analyze_file(bad_syntax, self.rule_doc, timeout=5.0)

            bad_utf8 = Path(td) / "bad_utf8.py"
            bad_utf8.write_bytes(b"\xff\xfeimport re\n")
            with self.assertRaises(IncompleteRePositionalFlagsAnalysis):
                analyze_file(bad_utf8, self.rule_doc, timeout=5.0)

    def test_frozen_click_manifest_hashes_match_on_disk(self) -> None:
        fixture_dir = ROOT / "tests" / "fixtures" / "re_positional_flags"
        manifest = json.loads((fixture_dir / "manifest.json").read_text(encoding="utf-8"))
        import hashlib

        for filename, meta in manifest["files"].items():
            raw = (fixture_dir / filename).read_bytes()
            self.assertEqual(len(raw), meta["bytes"], filename)
            self.assertEqual(hashlib.sha256(raw).hexdigest(), meta["sha256"], filename)

    def test_unrelated_dynamic_eval_without_re_candidate_stays_clean(self) -> None:
        src = (
            "def f(x):\n"
            "    return eval(x)\n"
        )
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "sample.py"
            p.write_text(src, encoding="utf-8")
            findings = analyze_file(p, self.rule_doc, timeout=5.0)
        self.assertEqual(findings, [])

    def test_review_counterexamples_scoping_and_symtable(self) -> None:
        # P0-2A: late-bound module constant after def
        late_const = (
            "import re\n"
            "def clean(text: str) -> str:\n"
            "    return re.sub(r'\\W*', '', text, FLAGS)\n"
            "FLAGS = re.IGNORECASE | re.MULTILINE\n"
        )
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "a.py"
            p.write_text(late_const, encoding="utf-8")
            res = self.scanner.scan_paths([str(p)])
        self.assertFalse(res.has_error, res.error_message)
        self.assertEqual([m.rule_id for m in res.matches], [RULE_ID])

        # P0-2B: module-level rebinding after def -> incomplete (not false positive)
        rebind_after = (
            "import re\n"
            "FLAGS = re.IGNORECASE\n"
            "def f(text: str) -> str:\n"
            "    return re.sub(r'\\W*', '', text, FLAGS)\n"
            "FLAGS = 1\n"
        )
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "b.py"
            p.write_text(rebind_after, encoding="utf-8")
            res = self.scanner.scan_paths([str(p)])
        self.assertTrue(res.has_error)
        self.assertEqual([m.rule_id for m in res.matches if m.rule_id == RULE_ID], [])

        # P0-2C: function-wide local variable assigned after textual use in loop -> clean
        local_loop = (
            "import re\n"
            "class CustomRe:\n"
            "    ASCII = 1\n"
            "    @staticmethod\n"
            "    def sub(p, r, s, count=0): return s\n"
            "def f():\n"
            "    for i in range(2):\n"
            "        if i == 1:\n"
            "            re.sub('a', 'b', 'c', re.ASCII)\n"
            "        re = CustomRe()\n"
        )
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "c.py"
            p.write_text(local_loop, encoding="utf-8")
            res = self.scanner.scan_paths([str(p)])
        self.assertFalse(res.has_error, res.error_message)
        self.assertEqual(res.matches, [])

        # P0-2D: wildcard import after def -> incomplete
        wild_after = (
            "import re\n"
            "def f(s: str) -> str:\n"
            "    return re.sub('a', 'b', s, UNKNOWN_FLAG)\n"
            "from other import *\n"
        )
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "d.py"
            p.write_text(wild_after, encoding="utf-8")
            res = self.scanner.scan_paths([str(p)])
        self.assertTrue(res.has_error)

        # P0-3A & B: global and nonlocal rebinding -> incomplete (not false positive)
        global_rebind = (
            "import re\n"
            "class CustomRe:\n"
            "    ASCII = 1\n"
            "    @staticmethod\n"
            "    def sub(p, r, s, count=0): return s\n"
            "def swap():\n"
            "    global re\n"
            "    re = CustomRe()\n"
            "swap()\n"
            "re.sub(r'\\W*', '', 'cafe', re.ASCII)\n"
        )
        nonlocal_rebind = (
            "import re\n"
            "def outer():\n"
            "    sub = re.sub\n"
            "    def inner():\n"
            "        nonlocal sub\n"
            "        sub = lambda p, r, s, c=0: s\n"
            "    inner()\n"
            "    return sub(r'\\W*', '', 'cafe', re.ASCII)\n"
        )
        for name, code in (("global_rebind", global_rebind), ("nonlocal_rebind", nonlocal_rebind)):
            with self.subTest(case=name), tempfile.TemporaryDirectory() as td:
                p = Path(td) / "g.py"
                p.write_text(code, encoding="utf-8")
                res = self.scanner.scan_paths([str(p)])
                self.assertTrue(res.has_error, name)
                self.assertEqual([m.rule_id for m in res.matches if m.rule_id == RULE_ID], [], name)

    def test_review_counterexamples_del_mutations_control_flow_and_p2(self) -> None:
        # P1-1A & B: del on local parameter/shadowed var -> clean
        del_param = "import re\ndef f(re):\n    del re\n    return re.sub('a', 'b', 'c', re.ASCII)\n"
        del_shadow = (
            "from re import sub, ASCII\n"
            "def f(cond: bool):\n"
            "    sub = lambda p, r, s, c=0: s\n"
            "    if cond:\n"
            "        del sub\n"
            "    return sub('a', 'b', 'c', ASCII)\n"
        )
        for name, code in (("del_param", del_param), ("del_shadow", del_shadow)):
            with self.subTest(case=name), tempfile.TemporaryDirectory() as td:
                p = Path(td) / "del.py"
                p.write_text(code, encoding="utf-8")
                res = self.scanner.scan_paths([str(p)])
                self.assertFalse(res.has_error, f"{name}: {res.error_message}")
                self.assertEqual(res.matches, [], name)

        # P1-2 (1-4): aliased sys.modules, re.__dict__, builtins.setattr, setattr(re.RegexFlag) -> incomplete
        hazards = {
            "sys_modules_alias": "import re, sys\nm = sys.modules\nm['re'] = object()\nre.sub('a', 'b', 'c', re.ASCII)\n",
            "re_dict_mutate": "import re\nre.__dict__['sub'] = lambda p, r, s, c=0: s\nre.sub('a', 'b', 'c', re.ASCII)\n",
            "builtins_setattr": "import builtins, re\nbuiltins.setattr(re, 'sub', lambda p, r, s, c=0: s)\nre.sub('a', 'b', 'c', re.ASCII)\n",
            "setattr_regexflag": "import re\nsetattr(re.RegexFlag, 'ASCII', 0)\nre.sub('a', 'b', 'c', re.ASCII)\n",
            "starred_tuple_flag": "import re\nre.sub('a', 'b', 'c', *(re.ASCII,))\n",
        }
        for name, code in hazards.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as td:
                p = Path(td) / "haz.py"
                p.write_text(code, encoding="utf-8")
                res = self.scanner.scan_paths([str(p)])
                self.assertTrue(res.has_error, name)
                self.assertEqual([m.rule_id for m in res.matches if m.rule_id == RULE_ID], [], name)

        # P1-2 (5): shadowed sys param -> clean
        shadow_sys = (
            "import re, sys\n"
            "def f(sys):\n"
            "    sys.modules['k'] = 1\n"
            "    return re.sub('a', 'b', 'c', flags=re.ASCII)\n"
        )
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "ss.py"
            p.write_text(shadow_sys, encoding="utf-8")
            res = self.scanner.scan_paths([str(p)])
        self.assertFalse(res.has_error, res.error_message)
        self.assertEqual(res.matches, [])

        # P1-4A & B: terminating if branch
        term_clean = (
            "import re\n"
            "def process(text: str, cond: bool) -> str:\n"
            "    val = 1\n"
            "    if cond:\n"
            "        val = re.IGNORECASE\n"
            "        return re.sub('a', 'b', text, flags=val)\n"
            "    return re.sub('a', 'b', text, val)\n"
        )
        term_broken = (
            "import re\n"
            "def process(text: str, cond: bool) -> str:\n"
            "    val = re.IGNORECASE\n"
            "    if cond:\n"
            "        val = 1\n"
            "        return re.sub('a', 'b', text, val)\n"
            "    return re.sub('a', 'b', text, val)\n"
        )
        with tempfile.TemporaryDirectory() as td:
            p1 = Path(td) / "tc.py"
            p1.write_text(term_clean, encoding="utf-8")
            r1 = self.scanner.scan_paths([str(p1)])
            self.assertFalse(r1.has_error, r1.error_message)
            self.assertEqual(r1.matches, [])

            p2 = Path(td) / "tb.py"
            p2.write_text(term_broken, encoding="utf-8")
            r2 = self.scanner.scan_paths([str(p2)])
            self.assertFalse(r2.has_error, r2.error_message)
            self.assertEqual([m.rule_id for m in r2.matches], [RULE_ID])

        # P1-5: 2nd-iteration loop flag accumulation
        loop_acc = (
            "import re\n"
            "def f(patterns, text):\n"
            "    flags = 0\n"
            "    for p in patterns:\n"
            "        text = re.sub(p, '', text, flags)\n"
            "        flags |= re.IGNORECASE\n"
            "    return text\n"
        )
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "lp.py"
            p.write_text(loop_acc, encoding="utf-8")
            res = self.scanner.scan_paths([str(p)])
        self.assertFalse(res.has_error, res.error_message)
        self.assertEqual([m.rule_id for m in res.matches], [RULE_ID])

        # P1-6A & B: try/except visibility
        try_rebind = (
            "import re\n"
            "class CustomRe:\n"
            "    ASCII = 1\n"
            "    @staticmethod\n"
            "    def sub(p, r, s, count=0): return s\n"
            "def f(text):\n"
            "    try:\n"
            "        re = CustomRe()\n"
            "        raise ValueError()\n"
            "    except ValueError:\n"
            "        return re.sub('a', 'b', text, re.ASCII)\n"
        )
        try_flag = (
            "import re\n"
            "def f(text):\n"
            "    try:\n"
            "        flag = re.IGNORECASE\n"
            "        raise ValueError()\n"
            "    except ValueError:\n"
            "        return re.sub('a', 'b', text, flag)\n"
        )
        with tempfile.TemporaryDirectory() as td:
            p1 = Path(td) / "tr.py"
            p1.write_text(try_rebind, encoding="utf-8")
            r1 = self.scanner.scan_paths([str(p1)])
            self.assertFalse(r1.has_error, r1.error_message)
            self.assertEqual(r1.matches, [])

            p2 = Path(td) / "tf.py"
            p2.write_text(try_flag, encoding="utf-8")
            r2 = self.scanner.scan_paths([str(p2)])
            self.assertFalse(r2.has_error, r2.error_message)
            self.assertEqual([m.rule_id for m in r2.matches], [RULE_ID])

        # P1-7: BitAnd with 0 is 0 (clean)
        bitand_zero = "import re\ncount = 0\ncount &= re.IGNORECASE\nre.sub('a', 'b', 'c', count)\nre.sub('a', 'b', 'c', 0 & re.ASCII)\n"
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "bz.py"
            p.write_text(bitand_zero, encoding="utf-8")
            res = self.scanner.scan_paths([str(p)])
        self.assertFalse(res.has_error, res.error_message)
        self.assertEqual(res.matches, [])

        # P2-1: two findings on same line
        same_line = "import re\nx = re.sub('a', 'b', re.sub('c', 'd', 'cafe', re.I), re.M)\n"
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "sl.py"
            p.write_text(same_line, encoding="utf-8")
            res = self.scanner.scan_paths([str(p)])
        self.assertFalse(res.has_error, res.error_message)
        self.assertEqual(len([m for m in res.matches if m.rule_id == RULE_ID]), 2)

        # P2-2: AugAssign subscript target
        aug_sub = "import re\nd = {'x': 0}\nd[re.sub('a', 'b', 'x', re.I)] += 1\n"
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "asub.py"
            p.write_text(aug_sub, encoding="utf-8")
            res = self.scanner.scan_paths([str(p)])
        self.assertFalse(res.has_error, res.error_message)
        self.assertEqual([m.rule_id for m in res.matches], [RULE_ID])

        # P2-3: walrus inside comprehension
        walrus_comp = "import re\n_ = [(flag := re.IGNORECASE) for _ in range(1)]\nre.sub('a', 'b', 'c', flag)\n"
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "wc.py"
            p.write_text(walrus_comp, encoding="utf-8")
            res = self.scanner.scan_paths([str(p)])
        self.assertFalse(res.has_error, res.error_message)
        self.assertEqual([m.rule_id for m in res.matches], [RULE_ID])

        # P2-4: Unicode NFKC identifier
        nfkc = "import \uff52\uff45\n\uff52\uff45.\uff53\uff55\uff42(r'\\W*', '', 'cafe', \uff52\uff45.ASCII)\n"
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "nfkc.py"
            p.write_text(nfkc, encoding="utf-8")
            res = self.scanner.scan_paths([str(p)])
        self.assertFalse(res.has_error, res.error_message)
        self.assertEqual([m.rule_id for m in res.matches], [RULE_ID])

        # P0-1: file larger than MAX_OWNERSHIP_SOURCE (200_000) but <= MAX_SOURCE_BYTES -> incomplete
        from src.cli.ownership_limits import MAX_SOURCE
        oversized = "import re\n" + ("# padding\n" * ((MAX_SOURCE // 10) + 100)) + "re.sub('a', 'b', 'c', re.ASCII)\n"
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "big.py"
            p.write_text(oversized, encoding="utf-8")
            res = self.scanner.scan_paths([str(p)])
        self.assertTrue(res.has_error)

    def test_review_round2_counterexamples(self) -> None:
        # R2 P1-1: wildcard import + bitwise/aliased flag expression -> incomplete
        for name, code in (
            ("wildcard_bitor", "import re\nfrom re import *\nre.sub('a', 'b', 'AAA', IGNORECASE | MULTILINE)\n"),
            ("wildcard_alias", "import re\nfrom re import *\nFLAGS = IGNORECASE\nre.sub('a', 'b', 'AAA', FLAGS)\n"),
        ):
            with self.subTest(case=name), tempfile.TemporaryDirectory() as td:
                p = Path(td) / "w.py"
                p.write_text(code, encoding="utf-8")
                res = self.scanner.scan_paths([str(p)])
                self.assertTrue(res.has_error, name)

        # R2 P1-2: global mutation of unrelated FLAGS does not wipe verified definite_bug
        unrelated_global = (
            "import re\n"
            "FLAGS = re.IGNORECASE\n"
            "def mutate():\n"
            "    global FLAGS\n"
            "    FLAGS = 1\n"
            "def definite_bug():\n"
            "    return re.sub('a', 'b', 'AAA', re.ASCII)\n"
        )
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "ug.py"
            p.write_text(unrelated_global, encoding="utf-8")
            res = self.scanner.scan_paths([str(p)])
        self.assertFalse(res.has_error, res.error_message)
        self.assertEqual([m.rule_id for m in res.matches], [RULE_ID])

        # R2 P2-1: tuple unpack / for target / del tuple mutating re.sub -> incomplete
        for name, code in (
            ("tuple_unpack", "import re\ndef custom_sub(p, r, s, flags=0): return s\nre.sub, _ = custom_sub, 0\nre.sub('a', 'b', 'AAA', re.ASCII)\n"),
            ("for_target", "import re\ndef custom_sub(p, r, s, flags=0): return s\nfor re.sub in [custom_sub]:\n    pass\nre.sub('a', 'b', 'AAA', re.ASCII)\n"),
            ("del_tuple", "import re\nx = 1\ndel (re.sub, x)\nre.sub('a', 'b', 'AAA', re.ASCII)\n"),
        ):
            with self.subTest(case=name), tempfile.TemporaryDirectory() as td:
                p = Path(td) / "m.py"
                p.write_text(code, encoding="utf-8")
                res = self.scanner.scan_paths([str(p)])
                self.assertTrue(res.has_error, name)
                self.assertEqual([m.rule_id for m in res.matches if m.rule_id == RULE_ID], [], name)

        # R2 P2-3: AugAssign |= with non_re LHS and re_flag RHS -> incomplete
        aug_non_re = "import re\ndef f():\n    x = 1\n    x |= re.IGNORECASE\n    return re.sub('a', 'b', 'AAA', x)\n"
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "anr.py"
            p.write_text(aug_non_re, encoding="utf-8")
            res = self.scanner.scan_paths([str(p)])
        self.assertTrue(res.has_error)


if __name__ == "__main__":
    unittest.main()
