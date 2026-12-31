"""Regression tests for the four PR #9 final-review defects in CA-6.

Covers:
1. Concurrent-reader provider identity (Thread / ThreadPoolExecutor).
2. timeout=None / non-finite / dynamic timeout in TimeoutExpired handlers.
3. Surviving resource aliases after original or sibling reassignment.
4. Safe instance-attribute draining (self.p.communicate() / read() / timeout).

Runtime hang witnesses use bounded owned-process-tree cleanup via
``src.cli.process_runner.run_captured`` and explicitly assert
``cleanup_error is None`` and ``timed_out`` vs natural exit.
"""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from src.cli.process_runner import run_captured
from src.cli.scanner import ZeroNitScanner

ROOT = Path(__file__).resolve().parents[1]
RULE_ID = "ca-6-subprocess-pipe-deadlock-python"
LARGE_STDOUT = "import sys; sys.stdout.write('x' * 200000)"
LARGE_BOTH = "import sys; sys.stdout.write('x' * 200000); sys.stderr.write('y' * 200000)"


class SubprocessPipeDeadlockPR9RepairTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scanner = ZeroNitScanner(scope="all")

    def scan(self, source: str):
        return self.scanner.scan_snippet(source, language="python")

    def scan_cli(self, source: str, name: str = "sample.py"):
        with tempfile.TemporaryDirectory(prefix="ca6-pr9-") as td:
            target = Path(td) / name
            target.write_text(source, encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, "-B", str(ROOT / "zeronit.py"), "scan", str(target), "--scope", "all", "--json"],
                cwd=ROOT,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=40,
            )
            return proc.returncode, json.loads(proc.stdout), proc.stderr

    def assert_single_ca6(self, result, label: str = ""):
        self.assertFalse(result.has_error, f"{label}: {result.error_message}")
        ca6 = [m for m in result.matches if m.rule_id == RULE_ID]
        self.assertEqual(len(ca6), 1, f"{label}: expected 1 {RULE_ID}, got {[m.rule_id for m in result.matches]}")
        return ca6[0]

    def assert_clean(self, result, label: str = ""):
        self.assertFalse(result.has_error, f"{label}: {result.error_message}")
        self.assertTrue(result.clean, f"{label}: unexpected matches {[m.rule_id for m in result.matches]}")

    # ------------------------------------------------------------------
    # Defect 1: Concurrent-reader provider identity
    # ------------------------------------------------------------------

    def test_custom_thread_and_executor_classes_do_not_suppress_deadlock(self):
        cases = {
            "custom_thread_class": (
                "import subprocess, sys\n"
                "class Thread:\n"
                "    def __init__(self, **kwargs): pass\n"
                "    def start(self): pass\n"
                f"p = subprocess.Popen([sys.executable, '-c', {LARGE_STDOUT!r}], stdout=subprocess.PIPE)\n"
                "t = Thread(target=p.stdout.read)\n"
                "t.start()\n"
                "p.wait()\n"
            ),
            "custom_executor_class": (
                "import subprocess, sys\n"
                "class ThreadPoolExecutor:\n"
                "    def submit(self, *args): pass\n"
                f"p = subprocess.Popen([sys.executable, '-c', {LARGE_STDOUT!r}], stdout=subprocess.PIPE)\n"
                "pool = ThreadPoolExecutor()\n"
                "pool.submit(p.stdout.read)\n"
                "p.wait()\n"
            ),
            "custom_executor_context_manager": (
                "import subprocess, sys\n"
                "class ThreadPoolExecutor:\n"
                "    def __enter__(self): return self\n"
                "    def __exit__(self, *exc): return False\n"
                "    def submit(self, *args): pass\n"
                f"p = subprocess.Popen([sys.executable, '-c', {LARGE_STDOUT!r}], stdout=subprocess.PIPE)\n"
                "with ThreadPoolExecutor() as pool:\n"
                "    pool.submit(p.stdout.read)\n"
                "    p.wait()\n"
            ),
            "shadowed_threading_import_then_rebound": (
                "import subprocess, threading\n"
                "class FakeThreading:\n"
                "    class Thread:\n"
                "        def __init__(self, **kwargs): pass\n"
                "        def start(self): pass\n"
                "threading = FakeThreading()\n"
                "p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "t = threading.Thread(target=p.stdout.read)\n"
                "t.start()\n"
                "p.wait()\n"
            ),
            "shadowed_thread_param_in_function": (
                "import subprocess\n"
                "from threading import Thread\n"
                "def run(cmd, Thread):\n"
                "    p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "    t = Thread(target=p.stdout.read)\n"
                "    t.start()\n"
                "    return p.wait()\n"
            ),
            "shadowed_thread_local_class_after_import": (
                "import subprocess\n"
                "from threading import Thread\n"
                "def run(cmd):\n"
                "    class Thread:\n"
                "        def __init__(self, **kwargs): pass\n"
                "        def start(self): pass\n"
                "    p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "    t = Thread(target=p.stdout.read)\n"
                "    t.start()\n"
                "    return p.wait()\n"
            ),
            "foreign_thread_import": (
                "import subprocess\n"
                "from fake_concurrency import Thread\n"
                "p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "t = Thread(target=p.stdout.read)\n"
                "t.start()\n"
                "p.wait()\n"
            ),
            "foreign_executor_import": (
                "import subprocess\n"
                "from fake_concurrency import ThreadPoolExecutor\n"
                "p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "with ThreadPoolExecutor() as pool:\n"
                "    pool.submit(p.stdout.read)\n"
                "    p.wait()\n"
            ),
            "mutated_threading_thread_attr": (
                "import subprocess, threading\n"
                "threading.Thread = lambda **kw: type('T', (), {'start': lambda self: None})()\n"
                "p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "t = threading.Thread(target=p.stdout.read)\n"
                "t.start()\n"
                "p.wait()\n"
            ),
            "mutated_executor_attr": (
                "import subprocess, concurrent.futures\n"
                "concurrent.futures.ThreadPoolExecutor = object\n"
                "p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "with concurrent.futures.ThreadPoolExecutor() as pool:\n"
                "    pool.submit(p.stdout.read)\n"
                "    p.wait()\n"
            ),
            "mutated_thread_class_start": (
                "import subprocess, threading\n"
                "threading.Thread.start = lambda self: None\n"
                "p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "t = threading.Thread(target=p.stdout.read)\n"
                "t.start()\n"
                "p.wait()\n"
            ),
            "mutated_thread_alias_class_start": (
                "import subprocess\n"
                "from threading import Thread as StdThread\n"
                "StdThread.start = lambda self: None\n"
                "p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "t = StdThread(target=p.stdout.read)\n"
                "t.start()\n"
                "p.wait()\n"
            ),
            "mutated_executor_class_submit": (
                "import subprocess, concurrent.futures\n"
                "concurrent.futures.ThreadPoolExecutor.submit = lambda self, fn: None\n"
                "p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "pool = concurrent.futures.ThreadPoolExecutor()\n"
                "pool.submit(p.stdout.read)\n"
                "p.wait()\n"
            ),
            "mutated_executor_alias_class_submit": (
                "import subprocess\n"
                "from concurrent.futures import ThreadPoolExecutor as Pool\n"
                "Pool.submit = lambda self, fn: None\n"
                "p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "with Pool() as pool:\n"
                "    pool.submit(p.stdout.read)\n"
                "    p.wait()\n"
            ),
            "deleted_thread_class_start": (
                "import subprocess, threading\n"
                "del threading.Thread.start\n"
                "p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "t = threading.Thread(target=p.stdout.read)\n"
                "t.start()\n"
                "p.wait()\n"
            ),
            "thread_start_overwritten": (
                "import subprocess, threading\n"
                "p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "t = threading.Thread(target=p.stdout.read)\n"
                "t.start = lambda: None\n"
                "t.start()\n"
                "p.wait()\n"
            ),
            "executor_submit_overwritten": (
                "import subprocess\n"
                "from concurrent.futures import ThreadPoolExecutor\n"
                "p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "with ThreadPoolExecutor() as pool:\n"
                "    pool.submit = lambda *a: None\n"
                "    pool.submit(p.stdout.read)\n"
                "    p.wait()\n"
            ),
            "custom_thread_both_pipes": (
                "import subprocess\n"
                "class Thread:\n"
                "    def __init__(self, **kwargs): pass\n"
                "    def start(self): pass\n"
                "p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)\n"
                "t1 = Thread(target=p.stdout.read)\n"
                "t2 = Thread(target=p.stderr.read)\n"
                "t1.start()\n"
                "t2.start()\n"
                "p.wait()\n"
            ),
            "unqualified_from_threading_import_shadowed_by_module_rebind": (
                "import subprocess\n"
                "from threading import Thread\n"
                "Thread = object\n"
                "p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "t = Thread(target=p.stdout.read)\n"
                "t.start()\n"
                "p.wait()\n"
            ),
            "conditional_local_thread_import": (
                "import subprocess\n"
                "def run(cmd, flag):\n"
                "    if flag:\n"
                "        from threading import Thread\n"
                "    p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "    t = Thread(target=p.stdout.read)\n"
                "    t.start()\n"
                "    return p.wait()\n"
            ),
        }
        for label, source in cases.items():
            with self.subTest(case=label):
                self.assert_single_ca6(self.scan(source), label)

        # Dynamic eval() invalidates subprocess provider identity too -> explicit incomplete.
        dyn_src = (
            "import subprocess, threading\n"
            "eval('1')\n"
            "p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
            "t = threading.Thread(target=p.stdout.read)\n"
            "t.start()\n"
            "p.wait()\n"
        )
        dyn_res = self.scan(dyn_src)
        self.assertTrue(dyn_res.has_error, "eval() must produce explicit incomplete status")
        self.assertFalse(dyn_res.clean)
        self.assertEqual(dyn_res.exit_code, 2)

    def test_genuine_stdlib_concurrent_readers_and_aliases_remain_clean(self):
        cases = {
            "threading_module_alias": (
                "import subprocess, threading as th\n"
                "p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "t = th.Thread(target=p.stdout.read)\n"
                "t.start()\n"
                "p.wait()\n"
            ),
            "from_threading_alias": (
                "import subprocess\n"
                "from threading import Thread as StdThread\n"
                "p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "t = StdThread(target=p.stdout.read)\n"
                "t.start()\n"
                "p.wait()\n"
            ),
            "concurrent_futures_dotted": (
                "import subprocess, concurrent.futures\n"
                "p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "with concurrent.futures.ThreadPoolExecutor() as pool:\n"
                "    pool.submit(p.stdout.read)\n"
                "    p.wait()\n"
            ),
            "concurrent_futures_alias": (
                "import subprocess, concurrent.futures as cf\n"
                "p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)\n"
                "with cf.ThreadPoolExecutor(max_workers=2) as pool:\n"
                "    pool.submit(p.stdout.read)\n"
                "    pool.submit(p.stderr.read)\n"
                "    p.wait()\n"
            ),
            "from_concurrent_import_futures_alias": (
                "import subprocess\n"
                "from concurrent import futures as f\n"
                "p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "pool = f.ThreadPoolExecutor()\n"
                "pool.submit(p.stdout.read)\n"
                "p.wait()\n"
            ),
            "from_futures_executor_alias": (
                "import subprocess\n"
                "from concurrent.futures import ThreadPoolExecutor as Pool\n"
                "p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "with Pool() as pool:\n"
                "    pool.submit(p.stdout.read)\n"
                "    p.wait()\n"
            ),
            "sibling_shadow_does_not_poison_genuine_thread": (
                "import subprocess, threading\n"
                "def unrelated(threading):\n"
                "    return threading\n"
                "def run(cmd):\n"
                "    p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "    t = threading.Thread(target=p.stdout.read)\n"
                "    t.start()\n"
                "    return p.wait()\n"
            ),
            "local_stdlib_thread_import_before_use": (
                "import subprocess\n"
                "def run(cmd):\n"
                "    from threading import Thread\n"
                "    p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "    t = Thread(target=p.stdout.read)\n"
                "    t.start()\n"
                "    return p.wait()\n"
            ),
        }
        for label, source in cases.items():
            with self.subTest(case=label):
                self.assert_clean(self.scan(source), label)

    # ------------------------------------------------------------------
    # Defect 2: timeout=None / non-finite / dynamic timeout handling
    # ------------------------------------------------------------------

    def test_unbounded_and_unresolved_timeouts_do_not_protect_wait(self):
        unbounded_cases = {
            "keyword_none": ("", "p.wait(timeout=None)"),
            "positional_none": ("", "p.wait(None)"),
            "local_none_var": ("    t = None\n", "p.wait(timeout=t)"),
            "rebound_to_none": ("    t = 0.5\n    t = None\n", "p.wait(timeout=t)"),
            "float_inf_kw": ("", "p.wait(timeout=float('inf'))"),
            "float_nan_kw": ("", "p.wait(timeout=float('nan'))"),
            "float_inf_pos": ("", "p.wait(float('inf'))"),
            "negative_timeout": ("", "p.wait(timeout=-1)"),
            "bool_true_timeout": ("", "p.wait(timeout=True)"),
            "bool_false_timeout": ("", "p.wait(timeout=False)"),
        }
        for label, setup, call in ((k, v[0], v[1]) for k, v in unbounded_cases.items()):
            source = (
                "import subprocess\n"
                "def f(cmd):\n"
                "    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)\n"
                f"{setup}"
                "    try:\n"
                f"        {call}\n"
                "    except subprocess.TimeoutExpired:\n"
                "        p.communicate()\n"
            )
            with self.subTest(unbounded=label):
                self.assert_single_ca6(self.scan(source), label)

        unresolved_cases = {
            "dynamic_variable_kw": ("", "p.wait(timeout=limit)"),
            "dynamic_variable_pos": ("", "p.wait(limit)"),
            "dynamic_call_kw": ("", "p.wait(timeout=get_limit())"),
            "conditional_timeout_binding": ("    if flag:\n        t = 0.5\n    else:\n        t = None\n", "p.wait(timeout=t)"),
            "conflicting_pos_and_kw": ("", "p.wait(5, timeout=None)"),
            "star_kwargs_present": ("", "p.wait(timeout=5, **opts)"),
        }
        for label, setup, call in ((k, v[0], v[1]) for k, v in unresolved_cases.items()):
            source = (
                "import subprocess\n"
                "def f(cmd, limit, get_limit, opts, flag):\n"
                "    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)\n"
                f"{setup}"
                "    try:\n"
                f"        {call}\n"
                "    except subprocess.TimeoutExpired:\n"
                "        p.communicate()\n"
            )
            with self.subTest(unresolved=label):
                res = self.scan(source)
                self.assertTrue(res.has_error, f"{label}: expected incomplete scan for unresolved timeout")
                self.assertEqual(res.exit_code, 2, label)
                self.assertFalse(res.clean, label)
                self.assertEqual([m for m in res.matches if m.rule_id == RULE_ID], [], label)

        # Unresolved timeout must still retain independent genuine findings.
        partial_src = (
            "import subprocess\n"
            "def collect(item, bucket=[]):\n"
            "    bucket.append(item)\n"
            "    return bucket\n"
            "def f(cmd, limit):\n"
            "    p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
            "    try:\n"
            "        p.wait(timeout=limit)\n"
            "    except subprocess.TimeoutExpired:\n"
            "        p.communicate()\n"
        )
        partial_res = self.scan(partial_src)
        self.assertTrue(partial_res.has_error)
        self.assertEqual(partial_res.exit_code, 2)
        self.assertEqual([m for m in partial_res.matches if m.rule_id == RULE_ID], [])
        self.assertTrue(any(m.rule_id == "logic-1-python" for m in partial_res.matches))

    def test_proven_finite_timeouts_with_timeout_handler_remain_clean(self):
        cases = {
            "keyword_int": ("", "p.wait(timeout=5)"),
            "keyword_float": ("", "p.wait(timeout=0.5)"),
            "keyword_zero": ("", "p.wait(timeout=0)"),
            "positional_int": ("", "p.wait(5)"),
            "positional_float": ("", "p.wait(0.25)"),
            "positional_zero": ("", "p.wait(0)"),
            "local_finite_timeout_kw": ("    timeout = 0.01\n", "p.wait(timeout=timeout)"),
            "local_finite_timeout_pos": ("    timeout = 0.01\n", "p.wait(timeout)"),
            "local_rebound_to_finite": ("    timeout = None\n    timeout = 0.05\n", "p.wait(timeout=timeout)"),
            "local_finite_with_unreachable_overwrite": (
                "    timeout = 0.01\n    if False:\n        timeout = None\n",
                "p.wait(timeout=timeout)",
            ),
            "self_attr_finite_timeout": None,
        }
        for label, spec in cases.items():
            if label == "self_attr_finite_timeout":
                source = (
                    "import subprocess\n"
                    "class Runner:\n"
                    "    def run(self, cmd):\n"
                    "        self.p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                    "        try:\n"
                    "            self.p.wait(timeout=5)\n"
                    "        except subprocess.TimeoutExpired:\n"
                    "            self.p.communicate()\n"
                )
            else:
                setup, call = spec
                source = (
                    "import subprocess\n"
                    "def f(cmd):\n"
                    "    p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                    f"{setup}"
                    "    try:\n"
                    f"        {call}\n"
                    "    except subprocess.TimeoutExpired:\n"
                    "        p.communicate()\n"
                )
            with self.subTest(case=label):
                self.assert_clean(self.scan(source), label)

    # ------------------------------------------------------------------
    # Defect 3: Surviving resource aliases
    # ------------------------------------------------------------------

    def test_surviving_aliases_flagged_and_rebound_receiver_quiet(self):
        broken_cases = {
            "module_rebind_original_wait_alias": (
                "import subprocess\n"
                "p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "q = p\n"
                "p = object()\n"
                "q.wait()\n"
            ),
            "chained_alias_rebind_originals": (
                "import subprocess\n"
                "p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "q = p\n"
                "r = q\n"
                "p = object()\n"
                "q = None\n"
                "r.wait()\n"
            ),
            "rebind_original_then_communicate_original_does_not_protect_alias": (
                "import subprocess\n"
                "p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "q = p\n"
                "p = object()\n"
                "p.communicate()\n"
                "q.wait()\n"
            ),
            "rebind_original_to_new_popen_drained_does_not_protect_old_alias": (
                "import subprocess\n"
                "p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "q = p\n"
                "p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "p.communicate()\n"
                "q.wait()\n"
            ),
            "conditional_alias_communicate_does_not_protect_original": (
                "import subprocess\n"
                "def f(cmd, flag):\n"
                "    p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "    if flag:\n"
                "        q = p\n"
                "    else:\n"
                "        q = object()\n"
                "    q.communicate()\n"
                "    p.wait()\n"
            ),
            "self_attr_alias_survives_self_rebind": (
                "import subprocess\n"
                "class Runner:\n"
                "    def run(self, cmd):\n"
                "        self.p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "        q = self.p\n"
                "        self.p = object()\n"
                "        q.wait()\n"
            ),
            "conditional_original_rebind_still_waits_on_popen": (
                "import subprocess\n"
                "def f(cmd, flag):\n"
                "    p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "    if flag:\n"
                "        p = object()\n"
                "    p.wait()\n"
            ),
            "both_pipes_surviving_alias": (
                "import subprocess\n"
                "p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)\n"
                "q = p\n"
                "p = object()\n"
                "q.wait()\n"
            ),
            "rebind_original_wrong_timeout_handler_alias": (
                "import subprocess\n"
                "p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "q = p\n"
                "p = object()\n"
                "try:\n"
                "    q.wait(timeout=5)\n"
                "except subprocess.TimeoutExpired:\n"
                "    p.communicate()\n"
            ),
        }
        for label, source in broken_cases.items():
            with self.subTest(case=label):
                self.assert_single_ca6(self.scan(source), label)

        clean_cases = {
            "rebound_original_wait_rebound": (
                "import subprocess\n"
                "p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "p = object()\n"
                "p.wait()\n"
            ),
            "rebound_original_with_alias_wait_rebound_original": (
                "import subprocess\n"
                "p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "q = p\n"
                "p = object()\n"
                "p.wait()\n"
            ),
            "rebound_alias_wait_rebound_alias": (
                "import subprocess\n"
                "p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "q = p\n"
                "q = object()\n"
                "q.wait()\n"
            ),
            "alias_reassigned_from_rebound_original": (
                "import subprocess\n"
                "p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "p = object()\n"
                "q = p\n"
                "q.wait()\n"
            ),
            "communicate_on_alias_protects_original": (
                "import subprocess\n"
                "p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "q = p\n"
                "q.communicate()\n"
                "p.wait()\n"
            ),
            "communicate_on_original_protects_alias": (
                "import subprocess\n"
                "p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "q = p\n"
                "p.communicate()\n"
                "q.wait()\n"
            ),
            "unreachable_alias_overwrite_preserves_protection": (
                "import subprocess\n"
                "p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "q = p\n"
                "if False:\n"
                "    q = object()\n"
                "q.communicate()\n"
                "p.wait()\n"
            ),
            "unreachable_else_alias_overwrite_preserves_protection": (
                "import subprocess\n"
                "p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "if True:\n"
                "    q = p\n"
                "else:\n"
                "    q = object()\n"
                "q.communicate()\n"
                "p.wait()\n"
            ),
        }
        for label, source in clean_cases.items():
            with self.subTest(case=label):
                self.assert_clean(self.scan(source), label)

    # ------------------------------------------------------------------
    # Defect 4: Safe instance-attribute draining
    # ------------------------------------------------------------------

    def test_instance_attribute_drain_respects_order_reassignment_and_identity(self):
        clean_cases = {
            "communicate_then_wait_same_method": (
                "import subprocess\n"
                "class Runner:\n"
                "    def run(self, cmd):\n"
                "        self.p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "        self.p.communicate()\n"
                "        self.p.wait()\n"
            ),
            "stdout_read_then_wait_same_method": (
                "import subprocess\n"
                "class Runner:\n"
                "    def run(self, cmd):\n"
                "        self.p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "        self.p.stdout.read()\n"
                "        self.p.wait()\n"
            ),
            "both_pipes_read_then_wait_same_method": (
                "import subprocess\n"
                "class Runner:\n"
                "    def run(self, cmd):\n"
                "        self.p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)\n"
                "        self.p.stdout.read()\n"
                "        self.p.stderr.read()\n"
                "        self.p.wait()\n"
            ),
            "cross_method_communicate_before_wait": (
                "import subprocess\n"
                "class Runner:\n"
                "    def start(self, cmd):\n"
                "        self.p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "    def finish(self):\n"
                "        self.p.communicate()\n"
                "        self.p.wait()\n"
            ),
            "self_p_thread_drain": (
                "import subprocess, threading\n"
                "class Runner:\n"
                "    def run(self, cmd):\n"
                "        self.p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "        t = threading.Thread(target=self.p.stdout.read)\n"
                "        t.start()\n"
                "        self.p.wait()\n"
            ),
            "self_p_rebound_to_object_before_wait": (
                "import subprocess\n"
                "class Runner:\n"
                "    def run(self, cmd):\n"
                "        self.p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "        self.p = object()\n"
                "        self.p.wait()\n"
            ),
        }
        for label, source in clean_cases.items():
            with self.subTest(case=label):
                self.assert_clean(self.scan(source), label)

        broken_cases = {
            "wait_before_communicate": (
                "import subprocess\n"
                "class Runner:\n"
                "    def run(self, cmd):\n"
                "        self.p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "        self.p.wait()\n"
                "        self.p.communicate()\n"
            ),
            "intervening_reassignment_invalidates_prior_communicate": (
                "import subprocess\n"
                "class Runner:\n"
                "    def run(self, cmd):\n"
                "        self.p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "        self.p.communicate()\n"
                "        self.p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "        self.p.wait()\n"
            ),
            "draining_other_instance_attr_does_not_protect_self_p": (
                "import subprocess\n"
                "class Runner:\n"
                "    def run(self, cmd):\n"
                "        self.other = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "        self.p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "        self.other.communicate()\n"
                "        self.p.wait()\n"
            ),
            "conditional_communicate_on_self_p": (
                "import subprocess\n"
                "class Runner:\n"
                "    def run(self, cmd, flag):\n"
                "        self.p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "        if flag:\n"
                "            self.p.communicate()\n"
                "        self.p.wait()\n"
            ),
            "partial_drain_only_stdout_when_both_piped": (
                "import subprocess\n"
                "class Runner:\n"
                "    def run(self, cmd):\n"
                "        self.p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)\n"
                "        self.p.stdout.read()\n"
                "        self.p.wait()\n"
            ),
            "cross_method_drain_other_attr_does_not_protect_self_p": (
                "import subprocess\n"
                "class Runner:\n"
                "    def start(self, cmd):\n"
                "        self.p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "        self.other = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "    def finish(self):\n"
                "        self.other.communicate()\n"
                "        self.p.wait()\n"
            ),
        }
        for label, source in broken_cases.items():
            with self.subTest(case=label):
                self.assert_single_ca6(self.scan(source), label)

    # ------------------------------------------------------------------
    # End-to-end ordinary CLI + bounded owned-tree runtime witnesses
    # ------------------------------------------------------------------

    def test_pr9_review_probes_cli_and_owned_runtime(self):
        prelude = "import subprocess, sys\n"
        create = (
            f"p = subprocess.Popen([sys.executable, '-c', {LARGE_STDOUT!r}], stdout=subprocess.PIPE)\n"
        )
        cases = [
            ("unsafe_control", prelude + create + "p.wait()\n", 1, True),
            (
                "custom_thread",
                prelude
                + "class Thread:\n    def __init__(self, **kwargs): pass\n    def start(self): pass\n"
                + create
                + "t = Thread(target=p.stdout.read)\nt.start()\np.wait()\n",
                1,
                True,
            ),
            (
                "custom_executor",
                prelude
                + "class ThreadPoolExecutor:\n    def submit(self, *args): pass\n"
                + create
                + "pool = ThreadPoolExecutor()\npool.submit(p.stdout.read)\np.wait()\n",
                1,
                True,
            ),
            (
                "timeout_none",
                prelude
                + create
                + "try:\n    p.wait(timeout=None)\nexcept subprocess.TimeoutExpired:\n    p.communicate()\n",
                1,
                True,
            ),
            (
                "surviving_alias",
                prelude + create + "q = p\np = object()\nq.wait()\n",
                1,
                True,
            ),
            (
                "safe_instance_attribute",
                prelude
                + "class Runner:\n"
                + "    def run(self):\n"
                + f"        self.p = subprocess.Popen([sys.executable, '-c', {LARGE_STDOUT!r}], stdout=subprocess.PIPE)\n"
                + "        out, _ = self.p.communicate()\n"
                + "        self.p.wait()\n"
                + "        assert self.p.returncode == 0 and len(out) == 200000\n"
                + "Runner().run()\n",
                0,
                False,
            ),
            (
                "mutated_thread_class_start",
                "import subprocess, sys, threading\n"
                "threading.Thread.start = lambda self: None\n"
                + create
                + "t = threading.Thread(target=p.stdout.read)\nt.start()\np.wait()\n",
                1,
                True,
            ),
            (
                "mutated_executor_class_submit",
                "import subprocess, sys, concurrent.futures\n"
                "concurrent.futures.ThreadPoolExecutor.submit = lambda self, fn: None\n"
                + create
                + "pool = concurrent.futures.ThreadPoolExecutor()\npool.submit(p.stdout.read)\np.wait()\n",
                1,
                True,
            ),
            (
                "unreachable_alias_overwrite",
                prelude
                + create
                + "q = p\nif False:\n    q = object()\nout, _ = q.communicate()\np.wait()\n"
                + "assert p.returncode == 0 and len(out) == 200000\n",
                0,
                False,
            ),
            (
                "finite_local_timeout",
                prelude
                + create
                + "timeout = 0.01\ntry:\n    p.wait(timeout=timeout)\nexcept subprocess.TimeoutExpired:\n    out, _ = p.communicate()\nelse:\n    out, _ = p.communicate()\n"
                + "assert p.returncode == 0 and len(out) == 200000\n",
                0,
                False,
            ),
        ]
        for label, source, expected_ca6, hangs in cases:
            with self.subTest(case=label):
                rc, wire, stderr = self.scan_cli(source, f"{label}.py")
                self.assertEqual(wire["skippedFiles"], [], label)
                self.assertIsNone(wire["errorMessage"], f"{label}: {stderr}")
                actual_ca6 = sum(m["ruleId"] == RULE_ID for m in wire["matches"])
                self.assertEqual(rc, expected_ca6, f"{label}: cli stderr={stderr}")
                self.assertEqual(actual_ca6, expected_ca6, label)

                rt = run_captured([sys.executable, "-B", "-c", source], cwd=ROOT, timeout=2.0 if hangs else 10.0)
                self.assertIsNone(rt.cleanup_error, f"{label}: cleanup_error={rt.cleanup_error!r}")
                self.assertEqual(rt.timed_out, hangs, f"{label}: timed_out={rt.timed_out}, exit={rt.returncode}, stderr={rt.stderr}")
                if hangs:
                    self.assertNotEqual(rt.returncode, 0, label)
                else:
                    self.assertEqual(rt.returncode, 0, rt.stderr)


if __name__ == "__main__":
    unittest.main()
