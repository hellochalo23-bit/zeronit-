"""Independent closure regressions for the inherited positional-flags proof."""
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src.cli import re_positional_flags as proof
from src.cli.scanner import ZeroNitScanner


class RePositionalFlagsClosureTests(unittest.TestCase):
    def analyze(self, source):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "example.py"
            path.write_text(source, encoding="utf8")
            return proof.analyze_file(path, {}, 10)

    def test_zero_masks_are_behaviorally_clean_including_aliases(self):
        expressions = (("re.NOFLAG", re.NOFLAG), ("re.I ^ re.I", re.I ^ re.I),
                       ("re.I & re.M", re.I & re.M), ("re.I & 0", re.I & 0))
        for expression, value in expressions:
            with self.subTest(expression=expression):
                self.assertEqual(int(value), 0)
                self.assertEqual(re.sub("a", "b", "aaa", value),
                                 re.sub("a", "b", "aaa", flags=value))
                self.assertEqual(re.split("a", "aaa", value),
                                 re.split("a", "aaa", flags=value))
                self.assertEqual(self.analyze("import re\nFLAGS = " + expression +
                                             "\nre.sub('a', 'b', 'aaa', FLAGS)\n"), [])
                self.assertEqual(self.analyze("import re\nre.split('a', 'aaa', " +
                                             expression + ")\n"), [])
        self.assertEqual(len(self.analyze("import re\nF = re.I | re.M\nre.sub('a', 'b', 'AAA', F)\n")), 1)
        for setup in ("F = 0\nF |= re.NOFLAG", "F = re.I\nF ^= re.I", "F = re.I\nF &= re.M"):
            with self.subTest(setup=setup):
                self.assertEqual(self.analyze("import re\n" + setup + "\nre.sub('a', 'b', 'aaa', F)\n"), [])

    def test_argument_values_and_callee_are_captured_in_evaluation_order(self):
        clean = "import re\ndef f():\n    F = re.I\n    return re.sub('a', 'b', (F := 1) and 'aaa', F)\n"
        self.assertEqual(self.analyze(clean), [])
        positive = (
            "import re\nF = 1\nre.sub('a', 'b', (F := re.I) and 'AAA', F)\n",
            "import re\nF = re.I\nre.sub('a', 'b', 'AAA', F, (F := 0))\n",
            "import re\nF = re.I\nre.sub('a', 'b', 'AAA', F | (F := 0))\n",
            "import re\nsub = re.sub\ndef custom(*args): pass\nsub('a', 'b', (sub := custom) and 'AAA', re.I)\n",
        )
        for source in positive:
            with self.subTest(source=source):
                self.assertEqual(len(self.analyze(source)), 1)

    def test_global_lookup_bypasses_outer_function_parameters(self):
        source = "import re\ndef outer(re):\n    def inner():\n        global re\n        return re.sub('a', 'b', 'AAA', re.I)\n    return inner()\n"
        self.assertEqual(len(self.analyze(source)), 1)
        captured = source.replace("        global re\n", "")
        self.assertEqual(self.analyze(captured), [])

    def test_deferred_zero_globals_do_not_inherit_old_nonzero_flag_proof(self):
        self.assertEqual(int(re.I ^ re.I), 0)
        for setup in ("F = re.I\nF ^= re.I", "F = re.I\nF = 0"):
            source = "import re\n" + setup + "\ndef f():\n    return re.sub('a', 'b', 'aaa', F)\nresult = f()\n"
            with self.subTest(setup=setup):
                with self.assertRaises(proof.IncompleteRePositionalFlagsAnalysis) as caught:
                    self.analyze(source)
                self.assertEqual(caught.exception.findings, [])
        for setup in ("F = re.I ^ re.I", "F = 0\nF |= re.NOFLAG"):
            source = "import re\n" + setup + "\ndef f():\n    return re.sub('a', 'b', 'aaa', F)\n"
            self.assertEqual(self.analyze(source), [])
        mixed = "import re\ndef f(condition):\n    F = re.NOFLAG if condition else 0\n    return re.sub('a', 'b', 'aaa', F)\n"
        with self.assertRaises(proof.IncompleteRePositionalFlagsAnalysis) as caught:
            self.analyze(mixed)
        self.assertEqual(caught.exception.findings, [])

    def test_global_and_nonlocal_expression_and_binding_mutations_are_unproved(self):
        bodies = (
            "(re := custom)",
            "for re in [custom]:\n        pass",
            "try:\n        raise ValueError()\n    except ValueError as re:\n        pass",
        )
        for body in bodies:
            source = "import re\ndef swap():\n    global re\n    " + body + "\nswap()\nre.sub('a', 'b', 'AAA', re.I)\n"
            with self.subTest(body=body):
                with self.assertRaises(proof.IncompleteRePositionalFlagsAnalysis) as caught:
                    self.analyze(source)
                self.assertEqual(caught.exception.findings, [])
        nonlocal_source = "import re\ndef outer():\n    alias = re\n    def swap():\n        nonlocal alias\n        (alias := custom)\n    swap()\n    return alias.sub('a', 'b', 'AAA', alias.I)\n"
        with self.assertRaises(proof.IncompleteRePositionalFlagsAnalysis) as caught:
            self.analyze(nonlocal_source)
        self.assertEqual(caught.exception.findings, [])

    def test_boolean_short_circuit_and_conditional_writes(self):
        for expression in ("False and re.sub('a', 'b', 'AAA', re.I)",
                           "True or re.sub('a', 'b', 'AAA', re.I)"):
            with self.subTest(expression=expression):
                self.assertEqual(self.analyze("import re\n" + expression + "\n"), [])
        self.assertEqual(len(self.analyze("import re\nTrue and re.sub('a', 'b', 'AAA', re.I)\n")), 1)
        source = "import re\nF = re.I\nunknown and (F := 1)\nre.sub('a', 'b', 'AAA', F)\n"
        with self.assertRaises(proof.IncompleteRePositionalFlagsAnalysis):
            self.analyze(source)
        with self.assertRaises(proof.IncompleteRePositionalFlagsAnalysis):
            self.analyze("import re\nF = re.I\n(F := 1) if unknown else None\nre.sub('a', 'b', 'AAA', F)\n")

    def test_timeout_does_not_promote_partial_provider_proof(self):
        original = proof._AnalyzerState.check_deadline

        def expire_after_provisional_match(state):
            if state.findings and state.re_mutations:
                state.deadline = float("-inf")
            return original(state)

        with patch.object(proof._AnalyzerState, "check_deadline", expire_after_provisional_match):
            with self.assertRaises(proof.IncompleteRePositionalFlagsAnalysis) as caught:
                self.analyze("import re\nre.sub = custom\nre.sub('a', 'b', 'AAA', re.I)\nx = 1\n")
        self.assertIn("timeout", str(caught.exception))
        self.assertEqual(caught.exception.findings, [])

    def test_source_drift_does_not_promote_a_stale_finding(self):
        original = proof._ScopeAnalyzer._walk_body

        def change_after_analysis(analyzer, *args, **kwargs):
            result = original(analyzer, *args, **kwargs)
            Path(analyzer.state.file_path).write_text("# source changed\n", encoding="utf8")
            return result

        with patch.object(proof._ScopeAnalyzer, "_walk_body", change_after_analysis):
            with self.assertRaises(proof.IncompleteRePositionalFlagsAnalysis) as caught:
                self.analyze("import re\nre.sub('a', 'b', 'AAA', re.I)\n")
        self.assertEqual(caught.exception.findings, [])

    def test_changed_source_invalidates_other_proofs_but_preserves_other_files(self):
        for change_on_read in (1, 3):
            with self.subTest(change_on_read=change_on_read), tempfile.TemporaryDirectory() as td:
                target = Path(td) / "changed.py"
                independent = Path(td) / "independent.py"
                target.write_text("import re, subprocess, pickle\npickle.loads(payload)\n"
                                  "re.sub('a', 'b', 'AAA', re.I)\n"
                                  "def run(cmd):\n    p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                                  "    return p.wait()\n", encoding="utf8")
                independent.write_text("import re\nre.sub('a', 'b', 'AAA', re.I)\n", encoding="utf8")
                original_read = Path.read_bytes
                reads = 0

                def mutate_once(path):
                    nonlocal reads
                    data = original_read(path)
                    if path.resolve() == target.resolve():
                        reads += 1
                        if reads == change_on_read:
                            target.write_bytes(data + b"\n# source changed during proof\n")
                    return data

                with patch.object(Path, "read_bytes", mutate_once):
                    result = ZeroNitScanner(scope="all").scan_paths([target, independent])
                self.assertTrue(result.has_error)
                self.assertEqual(result.exit_code, 2)
                self.assertFalse([m for m in result.matches if Path(m.match_data["file"]).resolve() == target.resolve()])
                remaining = [m for m in result.matches if m.rule_id == proof.RULE_ID]
                self.assertEqual(len(remaining), 1)
                self.assertEqual(Path(remaining[0].match_data["file"]).resolve(), independent.resolve())


if __name__ == "__main__":
    unittest.main()
