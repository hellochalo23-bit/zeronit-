"""Independent black-box behavioral regression and counterexample tests for
ZeroNit rule `logic-7-re-positional-flags-python`.

Authored strictly from the frozen contract (`CONTRACT.md`) and intake evidence
(`INTAKE_EVIDENCE.md`) without importing or assuming any private detector
implementation internals. Exercises only the ordinary ZeroNit CLI
(`python -B zeronit.py scan <path> --scope all --json`) and
`ZeroNitScanner.scan_paths`.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

from src.cli.process_runner import run_captured
from src.cli.scanner import ZeroNitScanner

ROOT = Path(__file__).resolve().parents[1]
REPO_FIXTURES = ROOT / "tests" / "fixtures" / "re_positional_flags"
EVIDENCE_CLICK_DIR = Path(
    r"E:\Research for zeronit\Mira review\2027-01-01\real-outage-intake\click_upstream"
)

RULE_ID = "logic-7-re-positional-flags-python"
EXPECTED_STAGE = "python-re-positional-flags"
EXPECTED_CATEGORY = "DATA_CORRUPTION"
EXPECTED_SEVERITY = "HIGH"
INDEPENDENT_RULE_ID = "sec-4-command-injection-python"

CLICK_PARENT_SHA256 = "bfe1b96b2fae1945f9748370d2e3d05bfa447e905c1d9ae43025a337509ba798"
CLICK_REPAIR_SHA256 = "662633a3a17d8687e178ef625f16094028cf630e9cff8391646da154b32a5b70"
CLICK_PARENT_LINE_1BASED = 233

INDEPENDENT_CMDI = (
    "\n"
    "import os\n"
    "def _independent_cmd(user_input):\n"
    '    os.system(f"echo {user_input}")\n'
)


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _line_1based(source: str, needle: str) -> int:
    for idx, line in enumerate(source.splitlines(), start=1):
        if needle in line:
            return idx
    raise AssertionError(f"Needle {needle!r} not found in source")


def _match_line_1based(match) -> int:
    start = match.match_data.get("range", {}).get("start", {})
    return int(start["line"]) + 1


def _rule_matches(matches, rule_id: str = RULE_ID):
    return [m for m in matches if m.rule_id == rule_id]


def _resolve_click_pair() -> tuple[Path, Path]:
    repo_parent = REPO_FIXTURES / "shell_completion_parent.txt"
    repo_repair = REPO_FIXTURES / "shell_completion_repair.txt"
    if repo_parent.is_file() and repo_repair.is_file():
        return repo_parent, repo_repair
    ev_parent = EVIDENCE_CLICK_DIR / "parent" / "src" / "click" / "shell_completion.py"
    ev_repair = EVIDENCE_CLICK_DIR / "repair" / "src" / "click" / "shell_completion.py"
    if ev_parent.is_file() and ev_repair.is_file():
        return ev_parent, ev_repair
    raise AssertionError(
        "Could not locate Click parent/repair fixtures in either "
        f"{REPO_FIXTURES} or {EVIDENCE_CLICK_DIR}"
    )


class RePositionalFlagsIndependentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scanner = ZeroNitScanner(scope="all")

    def scan_source(self, source: str, filename: str = "sample.py"):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / filename
            path.write_text(source, encoding="utf-8")
            return self.scanner.scan_paths([path])

    def run_cli_json(self, path: Path):
        res = run_captured(
            [
                sys.executable,
                "-B",
                str(ROOT / "zeronit.py"),
                "scan",
                str(path),
                "--scope",
                "all",
                "--json",
            ],
            timeout=30.0,
        )
        self.assertFalse(res.timed_out, f"CLI scan timed out for {path}")
        self.assertIsNone(res.cleanup_error, f"cleanup_error={res.cleanup_error!r}")
        wire = json.loads(res.stdout)
        return res.returncode, wire

    def assert_positive(
        self,
        result,
        *,
        expected_line_1based: int,
        expected_function: str,
        expected_parameter: str,
        expected_positional_index: int,
        expected_flags: list[str],
        label: str = "",
    ):
        prefix = f"{label}: " if label else ""
        self.assertFalse(
            result.has_error,
            f"{prefix}unexpected scanner error: {result.error_message}",
        )
        self.assertEqual(
            result.exit_code,
            1,
            f"{prefix}expected exit_code=1, got {result.exit_code}",
        )
        self.assertFalse(result.clean, f"{prefix}expected clean=False")
        hits = _rule_matches(result.matches, RULE_ID)
        self.assertEqual(
            len(hits),
            1,
            f"{prefix}expected 1 {RULE_ID} finding, got {[m.rule_id for m in result.matches]}",
        )
        match = hits[0]
        self.assertEqual(
            _match_line_1based(match),
            expected_line_1based,
            f"{prefix}expected line {expected_line_1based}, got {_match_line_1based(match)}",
        )
        self.assertEqual(
            str(match.rule_data.get("severity", "")).upper(),
            EXPECTED_SEVERITY,
            f"{prefix}unexpected severity: {match.rule_data.get('severity')!r}",
        )
        self.assertEqual(
            str(match.rule_data.get("category", "")).upper(),
            EXPECTED_CATEGORY,
            f"{prefix}unexpected category: {match.rule_data.get('category')!r}",
        )
        verification = match.match_data.get("verification")
        self.assertIsInstance(
            verification,
            dict,
            f"{prefix}missing verification payload in match_data",
        )
        self.assertEqual(verification.get("stage"), EXPECTED_STAGE, prefix)
        self.assertEqual(verification.get("function"), expected_function, prefix)
        self.assertEqual(verification.get("parameter"), expected_parameter, prefix)
        self.assertEqual(
            verification.get("positionalIndex"),
            expected_positional_index,
            prefix,
        )
        self.assertEqual(
            verification.get("flags"),
            sorted(expected_flags),
            prefix,
        )

    def assert_clean(self, result, label: str = ""):
        prefix = f"{label}: " if label else ""
        self.assertFalse(
            result.has_error,
            f"{prefix}expected clean scan, got error: {result.error_message}",
        )
        self.assertEqual(
            result.exit_code,
            0,
            f"{prefix}expected exit_code=0, got {result.exit_code}; "
            f"matches={[m.rule_id for m in result.matches]}",
        )
        self.assertTrue(result.clean, f"{prefix}expected clean=True")
        self.assertEqual(
            _rule_matches(result.matches, RULE_ID),
            [],
            f"{prefix}unexpected {RULE_ID} finding(s)",
        )

    def assert_incomplete_preserving_independent(self, result, label: str = ""):
        prefix = f"{label}: " if label else ""
        self.assertTrue(
            result.has_error,
            f"{prefix}expected incomplete scan (has_error=True)",
        )
        self.assertTrue(
            bool(result.error_message),
            f"{prefix}expected non-empty error_message on incomplete scan",
        )
        self.assertEqual(
            result.exit_code,
            2,
            f"{prefix}expected exit_code=2, got {result.exit_code}",
        )
        self.assertFalse(result.clean, f"{prefix}expected clean=False")
        self.assertEqual(
            _rule_matches(result.matches, RULE_ID),
            [],
            f"{prefix}expected no {RULE_ID} finding on incomplete call",
        )
        indep = _rule_matches(result.matches, INDEPENDENT_RULE_ID)
        self.assertGreaterEqual(
            len(indep),
            1,
            f"{prefix}expected independent {INDEPENDENT_RULE_ID} finding to be preserved, "
            f"got {[m.rule_id for m in result.matches]}",
        )

    # ------------------------------------------------------------------
    # Positive Cases (Must Report Finding, Exit 1)
    # ------------------------------------------------------------------

    def test_positive_direct_module_and_alias_calls(self):
        cases = [
            (
                "re_sub_ascii",
                "import re\n"
                "def f(p, r, s):\n"
                "    return re.sub(p, r, s, re.ASCII)\n",
                "re.sub(p, r, s, re.ASCII)",
                "re.sub",
                "count",
                3,
                ["ASCII"],
            ),
            (
                "rx_subn_ignorecase",
                "import re as rx\n"
                "def f(p, r, s):\n"
                "    return rx.subn(p, r, s, rx.IGNORECASE)\n",
                "rx.subn(p, r, s, rx.IGNORECASE)",
                "re.subn",
                "count",
                3,
                ["IGNORECASE"],
            ),
            (
                "re_split_multiline",
                "import re\n"
                "def f(p, s):\n"
                "    return re.split(p, s, re.MULTILINE)\n",
                "re.split(p, s, re.MULTILINE)",
                "re.split",
                "maxsplit",
                2,
                ["MULTILINE"],
            ),
            (
                "re_sub_short_alias_A",
                "import re\n"
                "def f(p, r, s):\n"
                "    return re.sub(p, r, s, re.A)\n",
                "re.sub(p, r, s, re.A)",
                "re.sub",
                "count",
                3,
                ["ASCII"],
            ),
            (
                "re_sub_short_alias_S",
                "import re\n"
                "def f(p, r, s):\n"
                "    return re.sub(p, r, s, re.S)\n",
                "re.sub(p, r, s, re.S)",
                "re.sub",
                "count",
                3,
                ["DOTALL"],
            ),
            (
                "re_split_short_alias_X",
                "import re\n"
                "def f(p, s):\n"
                "    return re.split(p, s, re.X)\n",
                "re.split(p, s, re.X)",
                "re.split",
                "maxsplit",
                2,
                ["VERBOSE"],
            ),
            (
                "re_sub_noflag_or_ignorecase",
                "import re\n"
                "def f(p, r, s):\n"
                "    return re.sub(p, r, s, re.NOFLAG | re.I)\n",
                "re.sub(p, r, s, re.NOFLAG | re.I)",
                "re.sub",
                "count",
                3,
                ["IGNORECASE", "NOFLAG"],
            ),
            (
                "re_sub_debug",
                "import re\n"
                "def f(p, r, s):\n"
                "    return re.sub(p, r, s, re.DEBUG)\n",
                "re.sub(p, r, s, re.DEBUG)",
                "re.sub",
                "count",
                3,
                ["DEBUG"],
            ),
            (
                "re_sub_locale_and_unicode",
                "import re\n"
                "def f(p, r, s):\n"
                "    return re.sub(p, r, s, re.L | re.U)\n",
                "re.sub(p, r, s, re.L | re.U)",
                "re.sub",
                "count",
                3,
                ["LOCALE", "UNICODE"],
            ),
        ]
        for label, src, needle, fn, param, idx, flags in cases:
            with self.subTest(case=label):
                res = self.scan_source(src)
                self.assert_positive(
                    res,
                    expected_line_1based=_line_1based(src, needle),
                    expected_function=fn,
                    expected_parameter=param,
                    expected_positional_index=idx,
                    expected_flags=flags,
                    label=label,
                )

    def test_positive_direct_function_and_flag_imports_with_aliases(self):
        cases = [
            (
                "from_re_import_sub_and_ignorecase",
                "from re import sub, IGNORECASE\n"
                "def f(p, r, s):\n"
                "    return sub(p, r, s, IGNORECASE)\n",
                "sub(p, r, s, IGNORECASE)",
                "re.sub",
                "count",
                3,
                ["IGNORECASE"],
            ),
            (
                "from_re_import_sub_alias_and_flag_alias",
                "from re import sub as rx_sub, MULTILINE as M\n"
                "def f(p, r, s):\n"
                "    return rx_sub(p, r, s, M)\n",
                "rx_sub(p, r, s, M)",
                "re.sub",
                "count",
                3,
                ["MULTILINE"],
            ),
            (
                "from_re_import_subn_alias",
                "from re import subn as rx_subn, DOTALL as S\n"
                "def f(p, r, s):\n"
                "    return rx_subn(p, r, s, S)\n",
                "rx_subn(p, r, s, S)",
                "re.subn",
                "count",
                3,
                ["DOTALL"],
            ),
            (
                "from_re_import_split_alias",
                "from re import split as rx_split, VERBOSE\n"
                "def f(p, s):\n"
                "    return rx_split(p, s, VERBOSE)\n",
                "rx_split(p, s, VERBOSE)",
                "re.split",
                "maxsplit",
                2,
                ["VERBOSE"],
            ),
        ]
        for label, src, needle, fn, param, idx, flags in cases:
            with self.subTest(case=label):
                res = self.scan_source(src)
                self.assert_positive(
                    res,
                    expected_line_1based=_line_1based(src, needle),
                    expected_function=fn,
                    expected_parameter=param,
                    expected_positional_index=idx,
                    expected_flags=flags,
                    label=label,
                )

    def test_positive_regexflag_attribute_and_alias(self):
        cases = [
            (
                "re_RegexFlag_ASCII",
                "import re\n"
                "def f(p, r, s):\n"
                "    return re.sub(p, r, s, re.RegexFlag.ASCII)\n",
                "re.sub(p, r, s, re.RegexFlag.ASCII)",
                "re.sub",
                "count",
                3,
                ["ASCII"],
            ),
            (
                "from_re_import_RegexFlag_as_RF",
                "import re\n"
                "from re import RegexFlag as RF\n"
                "def f(p, r, s):\n"
                "    return re.sub(p, r, s, RF.IGNORECASE)\n",
                "re.sub(p, r, s, RF.IGNORECASE)",
                "re.sub",
                "count",
                3,
                ["IGNORECASE"],
            ),
            (
                "aliased_module_RegexFlag_split",
                "import re as rx\n"
                "def f(p, s):\n"
                "    return rx.split(p, s, rx.RegexFlag.MULTILINE | rx.RegexFlag.DOTALL)\n",
                "rx.split(p, s, rx.RegexFlag.MULTILINE | rx.RegexFlag.DOTALL)",
                "re.split",
                "maxsplit",
                2,
                ["DOTALL", "MULTILINE"],
            ),
        ]
        for label, src, needle, fn, param, idx, flags in cases:
            with self.subTest(case=label):
                res = self.scan_source(src)
                self.assert_positive(
                    res,
                    expected_line_1based=_line_1based(src, needle),
                    expected_function=fn,
                    expected_parameter=param,
                    expected_positional_index=idx,
                    expected_flags=flags,
                    label=label,
                )

    def test_positive_bitwise_flag_combinations(self):
        cases = [
            (
                "bitor_two_flags",
                "import re\n"
                "def f(p, r, s):\n"
                "    return re.sub(p, r, s, re.IGNORECASE | re.MULTILINE)\n",
                "re.sub(p, r, s, re.IGNORECASE | re.MULTILINE)",
                "re.sub",
                "count",
                3,
                ["IGNORECASE", "MULTILINE"],
            ),
            (
                "bitor_with_zero_rhs",
                "import re\n"
                "def f(p, r, s):\n"
                "    return re.sub(p, r, s, re.I | re.S | 0)\n",
                "re.sub(p, r, s, re.I | re.S | 0)",
                "re.sub",
                "count",
                3,
                ["DOTALL", "IGNORECASE"],
            ),
            (
                "bitor_with_zero_lhs",
                "import re\n"
                "def f(p, s):\n"
                "    return re.split(p, s, 0 | re.ASCII)\n",
                "re.split(p, s, 0 | re.ASCII)",
                "re.split",
                "maxsplit",
                2,
                ["ASCII"],
            ),
            (
                "bitand_invert",
                "import re\n"
                "def f(p, r, s):\n"
                "    return re.sub(p, r, s, re.I & ~re.A)\n",
                "re.sub(p, r, s, re.I & ~re.A)",
                "re.sub",
                "count",
                3,
                ["ASCII", "IGNORECASE"],
            ),
            (
                "bitxor",
                "import re\n"
                "def f(p, r, s):\n"
                "    return re.subn(p, r, s, (re.M ^ re.S))\n",
                "re.subn(p, r, s, (re.M ^ re.S))",
                "re.subn",
                "count",
                3,
                ["DOTALL", "MULTILINE"],
            ),
        ]
        for label, src, needle, fn, param, idx, flags in cases:
            with self.subTest(case=label):
                res = self.scan_source(src)
                self.assert_positive(
                    res,
                    expected_line_1based=_line_1based(src, needle),
                    expected_function=fn,
                    expected_parameter=param,
                    expected_positional_index=idx,
                    expected_flags=flags,
                    label=label,
                )

    def test_positive_immutable_flag_aliases_and_zero_init_accumulator(self):
        cases = [
            (
                "module_level_immutable_flag_alias",
                "import re\n"
                "FLAGS = re.IGNORECASE | re.MULTILINE\n"
                "def f(p, r, s):\n"
                "    return re.sub(p, r, s, FLAGS)\n",
                "re.sub(p, r, s, FLAGS)",
                "re.sub",
                "count",
                3,
                ["IGNORECASE", "MULTILINE"],
            ),
            (
                "local_immutable_flag_alias",
                "import re\n"
                "def f(p, r, s):\n"
                "    fl = re.DOTALL\n"
                "    return re.subn(p, r, s, fl)\n",
                "re.subn(p, r, s, fl)",
                "re.subn",
                "count",
                3,
                ["DOTALL"],
            ),
            (
                "rdflib_zero_init_bitor_accumulator",
                "import re\n"
                "def f(p, r, s, cond):\n"
                "    cFlag = 0\n"
                "    if cond:\n"
                "        cFlag |= re.IGNORECASE\n"
                "    return re.sub(p, r, s, cFlag)\n",
                "re.sub(p, r, s, cFlag)",
                "re.sub",
                "count",
                3,
                ["IGNORECASE"],
            ),
            (
                "multi_branch_zero_init_bitor_accumulator",
                "import re\n"
                "def f(p, s, a, b):\n"
                "    acc = 0\n"
                "    if a:\n"
                "        acc |= re.IGNORECASE\n"
                "    if b:\n"
                "        acc |= re.MULTILINE\n"
                "    return re.split(p, s, acc)\n",
                "re.split(p, s, acc)",
                "re.split",
                "maxsplit",
                2,
                ["IGNORECASE", "MULTILINE"],
            ),
        ]
        for label, src, needle, fn, param, idx, flags in cases:
            with self.subTest(case=label):
                res = self.scan_source(src)
                self.assert_positive(
                    res,
                    expected_line_1based=_line_1based(src, needle),
                    expected_function=fn,
                    expected_parameter=param,
                    expected_positional_index=idx,
                    expected_flags=flags,
                    label=label,
                )

    def test_positive_function_scoped_imports(self):
        cases = [
            (
                "local_import_re",
                "def f(p, r, s):\n"
                "    import re\n"
                "    return re.sub(p, r, s, re.ASCII)\n",
                "re.sub(p, r, s, re.ASCII)",
                "re.sub",
                "count",
                3,
                ["ASCII"],
            ),
            (
                "local_from_re_import_aliases",
                "def f(p, s):\n"
                "    from re import split as sp, VERBOSE as V\n"
                "    return sp(p, s, V)\n",
                "sp(p, s, V)",
                "re.split",
                "maxsplit",
                2,
                ["VERBOSE"],
            ),
        ]
        for label, src, needle, fn, param, idx, flags in cases:
            with self.subTest(case=label):
                res = self.scan_source(src)
                self.assert_positive(
                    res,
                    expected_line_1based=_line_1based(src, needle),
                    expected_function=fn,
                    expected_parameter=param,
                    expected_positional_index=idx,
                    expected_flags=flags,
                    label=label,
                )

    def test_positive_flag_in_count_slot_even_with_5th_or_4th_positional_arg(self):
        cases = [
            (
                "re_sub_flag_in_count_and_flags_slot",
                "import re\n"
                "def f(p, r, s):\n"
                "    return re.sub(p, r, s, re.ASCII, re.IGNORECASE)\n",
                "re.sub(p, r, s, re.ASCII, re.IGNORECASE)",
                "re.sub",
                "count",
                3,
                ["ASCII"],
            ),
            (
                "re_split_flag_in_maxsplit_and_flags_slot",
                "import re\n"
                "def f(p, s):\n"
                "    return re.split(p, s, re.MULTILINE, re.IGNORECASE)\n",
                "re.split(p, s, re.MULTILINE, re.IGNORECASE)",
                "re.split",
                "maxsplit",
                2,
                ["MULTILINE"],
            ),
        ]
        for label, src, needle, fn, param, idx, flags in cases:
            with self.subTest(case=label):
                res = self.scan_source(src)
                self.assert_positive(
                    res,
                    expected_line_1based=_line_1based(src, needle),
                    expected_function=fn,
                    expected_parameter=param,
                    expected_positional_index=idx,
                    expected_flags=flags,
                    label=label,
                )

    def test_click_unmodified_parent_and_repair_via_cli_and_scanner(self):
        parent_src, repair_src = _resolve_click_pair()
        self.assertEqual(
            _sha256_file(parent_src),
            CLICK_PARENT_SHA256,
            "Click parent fixture SHA-256 mismatch",
        )
        self.assertEqual(
            _sha256_file(repair_src),
            CLICK_REPAIR_SHA256,
            "Click repair fixture SHA-256 mismatch",
        )

        with tempfile.TemporaryDirectory() as directory:
            parent_py = Path(directory) / "shell_completion_parent.py"
            repair_py = Path(directory) / "shell_completion_repair.py"
            shutil.copyfile(parent_src, parent_py)
            shutil.copyfile(repair_src, repair_py)

            # Parent via ZeroNitScanner.scan_paths
            parent_res = self.scanner.scan_paths([parent_py])
            self.assert_positive(
                parent_res,
                expected_line_1based=CLICK_PARENT_LINE_1BASED,
                expected_function="re.sub",
                expected_parameter="count",
                expected_positional_index=3,
                expected_flags=["ASCII"],
                label="click_parent_scanner",
            )

            # Parent via ordinary CLI JSON
            rc, wire = self.run_cli_json(parent_py)
            self.assertEqual(rc, 1, wire)
            self.assertFalse(wire["clean"])
            self.assertEqual(wire["defectCount"], 1, wire)
            self.assertIsNone(wire["errorMessage"])
            hits = [m for m in wire["matches"] if m.get("ruleId") == RULE_ID]
            self.assertEqual(len(hits), 1, wire["matches"])
            hit = hits[0]
            self.assertEqual(str(hit.get("severity", "")).upper(), EXPECTED_SEVERITY)
            self.assertEqual(
                int(hit["match"]["range"]["start"]["line"]) + 1,
                CLICK_PARENT_LINE_1BASED,
            )
            self.assertEqual(
                hit["match"].get("verification"),
                {
                    "stage": EXPECTED_STAGE,
                    "function": "re.sub",
                    "parameter": "count",
                    "positionalIndex": 3,
                    "flags": ["ASCII"],
                },
            )

            # Repair via ZeroNitScanner.scan_paths
            repair_res = self.scanner.scan_paths([repair_py])
            self.assert_clean(repair_res, label="click_repair_scanner")

            # Repair via ordinary CLI JSON
            rc_rep, wire_rep = self.run_cli_json(repair_py)
            self.assertEqual(rc_rep, 0, wire_rep)
            self.assertTrue(wire_rep["clean"])
            self.assertEqual(wire_rep["defectCount"], 0, wire_rep)
            self.assertIsNone(wire_rep["errorMessage"])
            self.assertEqual(wire_rep["matches"], [])

    # ------------------------------------------------------------------
    # Clean Controls (Must Stay Silent, Exit 0)
    # ------------------------------------------------------------------

    def test_clean_keyword_flags_and_correct_positional_slots(self):
        cases = [
            (
                "kw_flags_sub",
                "import re\ndef f(p, r, s): return re.sub(p, r, s, flags=re.ASCII)\n",
            ),
            (
                "kw_flags_subn",
                "import re\ndef f(p, r, s): return re.subn(p, r, s, flags=re.I)\n",
            ),
            (
                "kw_flags_split",
                "import re\ndef f(p, s): return re.split(p, s, flags=re.M)\n",
            ),
            (
                "kw_count_and_flags_sub",
                "import re\ndef f(p, r, s): return re.sub(p, r, s, count=1, flags=re.IGNORECASE | re.MULTILINE)\n",
            ),
            (
                "kw_maxsplit_and_flags_split",
                "import re\ndef f(p, s): return re.split(p, s, maxsplit=2, flags=re.DOTALL)\n",
            ),
            (
                "positional_5th_flags_sub_zero",
                "import re\ndef f(p, r, s): return re.sub(p, r, s, 0, re.ASCII)\n",
            ),
            (
                "positional_5th_flags_sub_var",
                "import re\ndef f(p, r, s, count): return re.sub(p, r, s, count, re.I)\n",
            ),
            (
                "positional_5th_flags_subn",
                "import re\ndef f(p, r, s): return re.subn(p, r, s, 1, re.MULTILINE)\n",
            ),
            (
                "positional_4th_flags_split_zero",
                "import re\ndef f(p, s): return re.split(p, s, 0, re.M)\n",
            ),
            (
                "positional_4th_flags_split_var",
                "import re\ndef f(p, s, max_parts): return re.split(p, s, max_parts, re.IGNORECASE)\n",
            ),
            (
                "plain_int_count_sub",
                "import re\ndef f(p, r, s): return re.sub(p, r, s, 1)\n",
            ),
            (
                "plain_var_count_sub",
                "import re\ndef f(p, r, s, max_count): return re.sub(p, r, s, max_count)\n",
            ),
            (
                "plain_int_maxsplit_split",
                "import re\ndef f(p, s): return re.split(p, s, 2)\n",
            ),
            (
                "plain_var_maxsplit_split",
                "import re\ndef f(p, s, limit): return re.split(p, s, limit)\n",
            ),
        ]
        for label, src in cases:
            with self.subTest(case=label):
                self.assert_clean(self.scan_source(src), label=label)

    def test_clean_compiled_patterns(self):
        cases = [
            (
                "compiled_inline_sub",
                "import re\ndef f(p, r, s): return re.compile(p, re.ASCII).sub(r, s, 1)\n",
            ),
            (
                "compiled_var_sub_subn_split",
                "import re\n"
                "def f(p, r, s):\n"
                "    pat = re.compile(p, re.IGNORECASE)\n"
                "    a = pat.sub(r, s, 1)\n"
                "    b = pat.subn(r, s, 2)\n"
                "    c = pat.split(s, 2)\n"
                "    return a, b, c\n",
            ),
        ]
        for label, src in cases:
            with self.subTest(case=label):
                self.assert_clean(self.scan_source(src), label=label)

    def test_clean_shadowed_and_non_re_providers_or_flags(self):
        cases = [
            (
                "no_stdlib_re_custom_object",
                "class FakeRe:\n"
                "    ASCII = 1\n"
                "    def sub(self, a, b, c, d): return d\n"
                "re = FakeRe()\n"
                "def f(p, r, s): return re.sub(p, r, s, re.ASCII)\n",
            ),
            (
                "param_shadows_re",
                "import re\n"
                "def f(re, p, r, s):\n"
                "    return re.sub(p, r, s, re.ASCII)\n",
            ),
            (
                "local_import_shadows_re",
                "import re\n"
                "def f(p, r, s):\n"
                "    from custom_pkg import re\n"
                "    return re.sub(p, r, s, re.ASCII)\n",
            ),
            (
                "shadowed_sub_function",
                "import re\n"
                "def sub(a, b, c, d):\n"
                "    return d\n"
                "def f(p, r, s):\n"
                "    return sub(p, r, s, re.ASCII)\n",
            ),
            (
                "shadowed_split_function",
                "import re\n"
                "def split(a, b, c):\n"
                "    return c\n"
                "def f(p, s):\n"
                "    return split(p, s, re.MULTILINE)\n",
            ),
            (
                "shadowed_flag_parameter",
                "import re\n"
                "from re import IGNORECASE\n"
                "def f(IGNORECASE, p, r, s):\n"
                "    return re.sub(p, r, s, IGNORECASE)\n",
            ),
            (
                "non_re_receiver_sub",
                "import re\n"
                "def f(obj, p, r, s):\n"
                "    return obj.sub(p, r, s, re.ASCII)\n",
            ),
            (
                "non_re_receiver_split",
                "import re\n"
                "def f(obj, p, s):\n"
                "    return obj.split(p, s, re.MULTILINE)\n",
            ),
        ]
        for label, src in cases:
            with self.subTest(case=label):
                self.assert_clean(self.scan_source(src), label=label)

    def test_clean_non_executable_and_unreachable_contexts(self):
        cases = [
            (
                "string_comment_docstring",
                '"""Example: re.split(p, s, re.MULTILINE)"""\n'
                "import re\n"
                "# re.sub(p, r, s, re.ASCII)\n"
                'EXAMPLE = "re.sub(p, r, s, re.IGNORECASE)"\n',
            ),
            (
                "type_checking_block",
                "from typing import TYPE_CHECKING\n"
                "import re\n"
                "if TYPE_CHECKING:\n"
                "    _X = re.sub('a', 'b', 'c', re.ASCII)\n",
            ),
            (
                "type_annotation",
                "from __future__ import annotations\n"
                "import re\n"
                "def f(x: 're.sub(p, r, s, re.ASCII)') -> int:\n"
                "    return 1\n",
            ),
            (
                "unreachable_if_false_call",
                "import re\n"
                "def f(p, r, s):\n"
                "    if False:\n"
                "        return re.sub(p, r, s, re.ASCII)\n"
                "    return s\n",
            ),
            (
                "unreachable_if_false_re_rebind_does_not_cause_incomplete",
                "import re\n"
                "def f(p, r, s, other):\n"
                "    if False:\n"
                "        re = other\n"
                "    return re.sub(p, r, s, flags=re.ASCII)\n",
            ),
        ]
        for label, src in cases:
            with self.subTest(case=label):
                self.assert_clean(self.scan_source(src), label=label)

    # ------------------------------------------------------------------
    # Explicit Incomplete Cases (Exit 2 + Independent Findings Preserved)
    # ------------------------------------------------------------------

    def test_incomplete_dynamic_env_mutations_preserve_independent_findings(self):
        cases = [
            (
                "dynamic_exec",
                "import re\n"
                "def f(code, p, r, s):\n"
                "    exec(code)\n"
                "    return re.sub(p, r, s, re.ASCII)\n",
            ),
            (
                "dynamic_eval",
                "import re\n"
                "def f(expr, p, r, s):\n"
                "    eval(expr)\n"
                "    return re.sub(p, r, s, re.ASCII)\n",
            ),
            (
                "dynamic_globals_mutation",
                "import re\n"
                "def f(p, r, s, alt):\n"
                "    globals()['re'] = alt\n"
                "    return re.sub(p, r, s, re.ASCII)\n",
            ),
            (
                "dynamic_setattr_on_re",
                "import re\n"
                "def f(p, r, s, fn):\n"
                "    setattr(re, 'sub', fn)\n"
                "    return re.sub(p, r, s, re.ASCII)\n",
            ),
            (
                "dynamic_sys_modules_mutation",
                "import re\n"
                "import sys\n"
                "def f(p, r, s, mod):\n"
                "    sys.modules['re'] = mod\n"
                "    return re.sub(p, r, s, re.ASCII)\n",
            ),
            (
                "dynamic_importlib",
                "import importlib\n"
                "import re\n"
                "def f(p, r, s):\n"
                "    importlib.import_module('re')\n"
                "    return re.sub(p, r, s, re.ASCII)\n",
            ),
        ]
        for label, src in cases:
            with self.subTest(case=label):
                res = self.scan_source(src + INDEPENDENT_CMDI)
                self.assert_incomplete_preserving_independent(res, label=label)

    def test_incomplete_wildcard_imports_preserve_independent_findings(self):
        cases = [
            (
                "from_re_import_star",
                "from re import *\n"
                "def f(p, r, s):\n"
                "    return sub(p, r, s, ASCII)\n",
            ),
            (
                "from_other_import_star_unresolved_flag",
                "import re\n"
                "from other_mod import *\n"
                "def f(p, r, s):\n"
                "    return re.sub(p, r, s, MY_FLAG)\n",
            ),
        ]
        for label, src in cases:
            with self.subTest(case=label):
                res = self.scan_source(src + INDEPENDENT_CMDI)
                self.assert_incomplete_preserving_independent(res, label=label)

    def test_incomplete_re_attribute_mutations_preserve_independent_findings(self):
        cases = [
            (
                "mutate_re_sub",
                "import re\n"
                "def f(p, r, s, custom_sub):\n"
                "    re.sub = custom_sub\n"
                "    return re.sub(p, r, s, re.ASCII)\n",
            ),
            (
                "mutate_re_ASCII",
                "import re\n"
                "def f(p, r, s):\n"
                "    re.ASCII = 0\n"
                "    return re.sub(p, r, s, re.ASCII)\n",
            ),
            (
                "delete_re_sub",
                "import re\n"
                "def f(p, r, s):\n"
                "    del re.sub\n"
                "    return re.sub(p, r, s, re.ASCII)\n",
            ),
        ]
        for label, src in cases:
            with self.subTest(case=label):
                res = self.scan_source(src + INDEPENDENT_CMDI)
                self.assert_incomplete_preserving_independent(res, label=label)

    def test_incomplete_ambiguous_conditional_rebindings_preserve_independent_findings(self):
        cases = [
            (
                "conditional_sub_rebind",
                "import re\n"
                "from re import sub\n"
                "def f(p, r, s, cond, custom_sub):\n"
                "    if cond:\n"
                "        sub = custom_sub\n"
                "    return sub(p, r, s, re.ASCII)\n",
            ),
            (
                "ternary_flag_or_count",
                "import re\n"
                "def f(p, r, s, cond, get_count):\n"
                "    x = re.IGNORECASE if cond else get_count()\n"
                "    return re.sub(p, r, s, x)\n",
            ),
            (
                "if_else_flag_or_count",
                "import re\n"
                "def f(p, r, s, cond, get_count):\n"
                "    if cond:\n"
                "        x = re.IGNORECASE\n"
                "    else:\n"
                "        x = get_count()\n"
                "    return re.sub(p, r, s, x)\n",
            ),
        ]
        for label, src in cases:
            with self.subTest(case=label):
                res = self.scan_source(src + INDEPENDENT_CMDI)
                self.assert_incomplete_preserving_independent(res, label=label)

    def test_incomplete_star_unpacked_args_with_visible_flag_preserves_independent_findings(self):
        cases = [
            (
                "star_args_sub_with_flag",
                "import re\n"
                "def f(pair, s):\n"
                "    return re.sub(*pair, s, re.ASCII)\n",
            ),
            (
                "star_args_split_with_flag",
                "import re\n"
                "def f(args):\n"
                "    return re.split(*args, re.MULTILINE)\n",
            ),
        ]
        for label, src in cases:
            with self.subTest(case=label):
                res = self.scan_source(src + INDEPENDENT_CMDI)
                self.assert_incomplete_preserving_independent(res, label=label)

    # ------------------------------------------------------------------
    # End-to-End CLI JSON Contract Check (Broken / Clean / Incomplete)
    # ------------------------------------------------------------------

    def test_cli_json_exit_codes_for_broken_clean_and_incomplete(self):
        broken_src = (
            "import re\n"
            "def sanitize(name):\n"
            '    return re.sub(r"\\W*", "", name, re.ASCII)\n'
        )
        clean_src = (
            "import re\n"
            "def sanitize(name):\n"
            '    return re.sub(r"\\W*", "", name, flags=re.ASCII)\n'
        )
        incomplete_src = (
            "import re\n"
            "def sanitize(pair, name):\n"
            "    return re.sub(*pair, name, re.ASCII)\n"
            + INDEPENDENT_CMDI
        )
        cases = [
            ("broken", broken_src, 1, False),
            ("clean", clean_src, 0, True),
            ("incomplete", incomplete_src, 2, False),
        ]
        for label, source, expected_rc, expected_clean in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / f"{label}.py"
                path.write_text(source, encoding="utf-8")
                rc, wire = self.run_cli_json(path)
                self.assertEqual(rc, expected_rc, f"{label}: {wire}")
                self.assertEqual(wire["clean"], expected_clean, f"{label}: {wire}")
                matches = wire["matches"]
                if label == "broken":
                    hits = [m for m in matches if m.get("ruleId") == RULE_ID]
                    self.assertEqual(len(hits), 1, matches)
                    self.assertEqual(
                        int(hits[0]["match"]["range"]["start"]["line"]) + 1,
                        _line_1based(broken_src, "re.sub("),
                    )
                    self.assertEqual(
                        hits[0]["match"].get("verification"),
                        {
                            "stage": EXPECTED_STAGE,
                            "function": "re.sub",
                            "parameter": "count",
                            "positionalIndex": 3,
                            "flags": ["ASCII"],
                        },
                    )
                elif label == "clean":
                    self.assertEqual(matches, [])
                    self.assertEqual(wire["defectCount"], 0)
                else:
                    self.assertTrue(wire.get("errorMessage"), wire)
                    self.assertEqual(
                        [m for m in matches if m.get("ruleId") == RULE_ID],
                        [],
                    )
                    self.assertTrue(
                        any(m.get("ruleId") == INDEPENDENT_RULE_ID for m in matches),
                        f"expected {INDEPENDENT_RULE_ID} to survive in partial JSON, "
                        f"got {[m.get('ruleId') for m in matches]}",
                    )


if __name__ == "__main__":
    unittest.main()
