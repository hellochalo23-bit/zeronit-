"""Independent black-box regression tests for ZeroNit rule ca-6-subprocess-pipe-deadlock-python."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

from src.cli.process_runner import run_captured
from src.cli.scanner import ZeroNitScanner

ROOT = Path(__file__).resolve().parents[1]
REPO_FIXTURES = ROOT / "tests" / "fixtures" / "subprocess_pipe_deadlock"
EVIDENCE_DIR = Path(r"E:\Research for zeronit\Mira review\2026-12-31\robot-subprocess-deadlock")

RULE_ID = "ca-6-subprocess-pipe-deadlock-python"
EXPECTED_CATEGORY = "DEADLOCK"
EXPECTED_SEVERITY = "HIGH"
INDEPENDENT_RULE_ID = "sec-1-sql-injection-python"

ROBOT_PARENT_SHA256 = "f1b553316b394e10fb97ebf6afd5e5024152bcc4f800c8aff26734dfd2ff0037"
ROBOT_REPAIR_SHA256 = "cc998759bee7e0814547e7124e6d34d536881c29f1b4463ce763593f6976192b"
ROBOT_PARENT_WAIT_LINE_1BASED = 527

INDEPENDENT_SQLI = (
    "import sqlite3\n"
    "def fetch_user(cursor, user_id):\n"
    '    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")\n'
)

LARGE_PAYLOAD_BYTES = 200_000
LARGE_BOTH_SCRIPT = (
    f"import sys; sys.stdout.write('A' * {LARGE_PAYLOAD_BYTES}); "
    f"sys.stderr.write('B' * {LARGE_PAYLOAD_BYTES})"
)
SMALL_BOTH_SCRIPT = (
    "import sys; sys.stdout.write('0123456789abcdef'); "
    "sys.stderr.write('fedcba9876543210')"
)

DIRECT_WITNESS_DRIVER = r"""
import json, subprocess, sys, tempfile
from pathlib import Path

mode = sys.argv[1]
payload = sys.argv[2]

if mode == 'pipe-wait-hang':
    proc = subprocess.Popen(
        [sys.executable, '-c', payload],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    rc = proc.wait()
    print(json.dumps({'rc': rc}))
elif mode == 'pipe-communicate':
    proc = subprocess.Popen(
        [sys.executable, '-c', payload],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    out, err = proc.communicate()
    print(json.dumps({'rc': proc.returncode, 'stdout_len': len(out), 'stderr_len': len(err)}))
elif mode == 'pipe-wait-small':
    proc = subprocess.Popen(
        [sys.executable, '-c', payload],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    rc = proc.wait()
    out = proc.stdout.read().decode('utf-8')
    err = proc.stderr.read().decode('utf-8')
    proc.stdout.close()
    proc.stderr.close()
    print(json.dumps({'rc': rc, 'stdout': out, 'stderr': err}))
elif mode == 'devnull-wait':
    proc = subprocess.Popen(
        [sys.executable, '-c', payload],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    rc = proc.wait()
    print(json.dumps({'rc': rc}))
elif mode == 'file-wait':
    with tempfile.TemporaryDirectory() as td:
        out_path = Path(td) / 'out.txt'
        err_path = Path(td) / 'err.txt'
        with out_path.open('wb') as fo, err_path.open('wb') as fe:
            proc = subprocess.Popen(
                [sys.executable, '-c', payload],
                stdout=fo,
                stderr=fe,
            )
            rc = proc.wait()
        print(json.dumps({
            'rc': rc,
            'stdout_len': len(out_path.read_bytes()),
            'stderr_len': len(err_path.read_bytes()),
        }))
else:
    raise ValueError(f'Unknown mode: {mode}')
"""

GENERIC_FORM_B_RUNNER = """\
import subprocess


class JobResult:
    def __init__(self, proc, stdout, stderr):
        self._proc = proc
        self._stdout = stdout
        self._stderr = stderr
        self.rc = None
        self.out = b""
        self.err = b""

    def close_streams(self):
        if self._proc.stdout and not self._proc.stdout.closed:
            self.out = self._proc.stdout.read()
            self._proc.stdout.close()
        if self._proc.stderr and not self._proc.stderr.closed:
            self.err = self._proc.stderr.read()
            self._proc.stderr.close()


class Spec:
    def __init__(self, stdout=None, stderr=None):
        self.stdout_stream = self._make_stream(stdout)
        self.stderr_stream = self._pick_stderr(stderr, self.stdout_stream)

    def _make_stream(self, name):
        if name == "DEVNULL":
            return subprocess.DEVNULL
        if name:
            return open(name, "wb")
        return subprocess.PIPE

    def _pick_stderr(self, stderr, stdout_stream):
        if stderr == "STDOUT":
            return subprocess.STDOUT if stdout_stream == subprocess.PIPE else stdout_stream
        return self._make_stream(stderr)

    @property
    def popen_config(self):
        return {
            "stdout": self.stdout_stream,
            "stderr": self.stderr_stream,
        }


class Runner:
    def __init__(self):
        self._handles = []
        self._jobs = {}

    def launch(self, cmd, **opts):
        spec = Spec(**opts)
        handle = subprocess.Popen(cmd, **spec.popen_config)
        self._jobs[handle] = JobResult(handle, spec.stdout_stream, spec.stderr_stream)
        self._handles.append(handle)
        return handle

    def finish(self, handle):
        res = self._jobs[handle]
        res.rc = handle.wait() or 0
        res.close_streams()
        return res
"""

GENERIC_FORM_B_POOL = """\
import subprocess


class LaunchConfig:
    def __init__(self, mode="pipe"):
        self.out = self._resolve(mode)

    def _resolve(self, mode):
        if mode == "null":
            return subprocess.DEVNULL
        return subprocess.PIPE


class WorkerPool:
    def __init__(self):
        self._active = {}

    def spawn(self, name, cmd, mode="pipe"):
        cfg = LaunchConfig(mode)
        proc = subprocess.Popen(cmd, stdout=cfg.out)
        self._active[name] = proc
        return proc

    def join(self, name):
        proc = self._active[name]
        rc = proc.wait()
        data = proc.stdout.read() if proc.stdout else b""
        return rc, data
"""

ROBOT_LIKE_EMBEDDED_SHAPE = """\
import subprocess


class ExecutionResult:
    def __init__(self, process, stdout, stderr):
        self._process = process
        self.rc = None
        self.stdout_data = b""
        self.stderr_data = b""

    def close_streams(self):
        if self._process.stdout and not self._process.stdout.closed:
            self.stdout_data = self._process.stdout.read()
            self._process.stdout.close()
        if self._process.stderr and not self._process.stderr.closed:
            self.stderr_data = self._process.stderr.read()
            self._process.stderr.close()


class ProcessConfiguration:
    def __init__(self, stdout=None, stderr=None):
        self.stdout_stream = self._new_stream(stdout)
        self.stderr_stream = self._get_stderr(stderr, stdout, self.stdout_stream)

    def _new_stream(self, name):
        if name == "DEVNULL":
            return open("/dev/null", "w")
        return subprocess.PIPE

    def _get_stderr(self, stderr, stdout, stdout_stream):
        if stderr and stderr in ("STDOUT", stdout):
            if stdout_stream != subprocess.PIPE:
                return stdout_stream
            return subprocess.STDOUT
        return self._new_stream(stderr)

    @property
    def popen_config(self):
        return {
            "stdout": self.stdout_stream,
            "stderr": self.stderr_stream,
        }


class ProcessDriver:
    def __init__(self):
        self._processes = {}
        self._results = {}

    def start_process(self, cmd, alias="default", **configuration):
        conf = ProcessConfiguration(**configuration)
        process = subprocess.Popen(cmd, **conf.popen_config)
        self._results[process] = ExecutionResult(process, conf.stdout_stream, conf.stderr_stream)
        self._processes[alias] = process
        return process

    def _wait(self, process):
        result = self._results[process]
        result.rc = process.wait() or 0
        result.close_streams()
        return result
"""


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _line_1based(source: str, needle: str) -> int:
    for idx, line in enumerate(source.splitlines(), start=1):
        if needle in line:
            return idx
    raise AssertionError(f"Needle {needle!r} not found in snippet")


def _match_line_1based(match) -> int:
    start = match.match_data.get("range", {}).get("start", {})
    return int(start["line"]) + 1


def _rule_matches(matches, rule_id: str = RULE_ID):
    return [m for m in matches if m.rule_id == rule_id]


def _resolve_robot_pair():
    repo_parent = REPO_FIXTURES / "Process_parent.txt"
    repo_repair = REPO_FIXTURES / "Process_repair.txt"
    if repo_parent.is_file() and repo_repair.is_file():
        return repo_parent, repo_repair
    ev_parent = EVIDENCE_DIR / "Process_parent.py"
    ev_repair = EVIDENCE_DIR / "Process_repair.py"
    if ev_parent.is_file() and ev_repair.is_file():
        return ev_parent, ev_repair
    return None


class SubprocessPipeDeadlockNeonTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scanner = ZeroNitScanner(scope="all")

    def scan(self, source: str):
        return self.scanner.scan_snippet(source, language="python")

    def assert_deadlock_finding(self, result, expected_line_1based: int, label: str = ""):
        prefix = f"{label}: " if label else ""
        self.assertFalse(result.has_error, f"{prefix}unexpected error: {result.error_message}")
        self.assertEqual(result.exit_code, 1, f"{prefix}expected exit_code=1, got {result.exit_code}")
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
            f"{prefix}expected .wait() at 1-based line {expected_line_1based}, got {_match_line_1based(match)}",
        )
        self.assertEqual(
            str(match.rule_data.get("severity", "")).upper(),
            EXPECTED_SEVERITY,
            f"{prefix}unexpected severity: {match.rule_data.get('severity')!r}",
        )
        if "category" in match.rule_data:
            self.assertEqual(
                str(match.rule_data["category"]).upper(),
                EXPECTED_CATEGORY,
                f"{prefix}unexpected category: {match.rule_data.get('category')!r}",
            )
        prescribed = str(match.rule_data.get("prescribedFix", "")).lower()
        self.assertIn(
            "communicate",
            prescribed,
            f"{prefix}prescribedFix must recommend communicate(), got: {match.rule_data.get('prescribedFix')!r}",
        )
        self.assertTrue(
            "closed" in prescribed and "pipe" in prescribed,
            f"{prefix}prescribedFix must warn about closed PIPEs on communicate(), got: {match.rule_data.get('prescribedFix')!r}",
        )

    def assert_quiet(self, result, label: str = ""):
        prefix = f"{label}: " if label else ""
        self.assertFalse(result.has_error, f"{prefix}expected complete quiet scan, got error: {result.error_message}")
        self.assertEqual(
            _rule_matches(result.matches, RULE_ID),
            [],
            f"{prefix}unexpected {RULE_ID} finding(s)",
        )
        self.assertEqual(result.exit_code, 0, f"{prefix}expected exit_code=0, got {result.exit_code}")
        self.assertTrue(result.clean, f"{prefix}expected clean=True")

    def assert_incomplete_without_rule(self, result, label: str = ""):
        prefix = f"{label}: " if label else ""
        self.assertTrue(result.has_error, f"{prefix}expected incomplete scan (has_error=True)")
        self.assertEqual(result.exit_code, 2, f"{prefix}expected exit_code=2, got {result.exit_code}")
        self.assertFalse(result.clean, f"{prefix}expected clean=False")
        self.assertEqual(
            _rule_matches(result.matches, RULE_ID),
            [],
            f"{prefix}expected no {RULE_ID} match when incomplete",
        )

    def test_form_a_same_function_broken_cases(self):
        cases = [
            (
                "import_subprocess_stdout_only",
                "import subprocess\n"
                "def run(cmd):\n"
                "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "    return proc.wait()\n",
                "proc.wait()",
            ),
            (
                "import_subprocess_stderr_only",
                "import subprocess\n"
                "def run(cmd):\n"
                "    proc = subprocess.Popen(cmd, stderr=subprocess.PIPE)\n"
                "    return proc.wait()\n",
                "proc.wait()",
            ),
            (
                "import_subprocess_both_pipes",
                "import subprocess\n"
                "def run(cmd):\n"
                "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)\n"
                "    return proc.wait()\n",
                "proc.wait()",
            ),
            (
                "import_subprocess_stdout_pipe_stderr_stdout",
                "import subprocess\n"
                "def run(cmd):\n"
                "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)\n"
                "    return proc.wait()\n",
                "proc.wait()",
            ),
            (
                "import_subprocess_alias",
                "import subprocess as sp\n"
                "def run(cmd):\n"
                "    proc = sp.Popen(cmd, stdout=sp.PIPE)\n"
                "    return proc.wait()\n",
                "proc.wait()",
            ),
            (
                "from_subprocess_import_popen_pipe",
                "from subprocess import Popen, PIPE\n"
                "def run(cmd):\n"
                "    proc = Popen(cmd, stdout=PIPE, stderr=PIPE)\n"
                "    return proc.wait()\n",
                "proc.wait()",
            ),
            (
                "from_subprocess_aliased_imports",
                "from subprocess import Popen as SubProc, PIPE as STD_PIPE\n"
                "def run(cmd):\n"
                "    proc = SubProc(cmd, stderr=STD_PIPE)\n"
                "    return proc.wait()\n",
                "proc.wait()",
            ),
            (
                "dict_unpacking_stdout_pipe",
                "import subprocess\n"
                "def run(cmd):\n"
                '    cfg = {"stdout": subprocess.PIPE}\n'
                "    proc = subprocess.Popen(cmd, **cfg)\n"
                "    return proc.wait()\n",
                "proc.wait()",
            ),
            (
                "dict_unpacking_stderr_pipe",
                "from subprocess import Popen, PIPE\n"
                "def run(cmd):\n"
                '    cfg = {"stderr": PIPE}\n'
                "    proc = Popen(cmd, **cfg)\n"
                "    return proc.wait()\n",
                "proc.wait()",
            ),
            (
                "non_reassigned_receiver_alias",
                "import subprocess\n"
                "def run(cmd):\n"
                "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "    alias = proc\n"
                "    return alias.wait()\n",
                "alias.wait()",
            ),
            (
                "wait_with_timeout_without_timeout_handler",
                "import subprocess\n"
                "def run(cmd):\n"
                "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "    return proc.wait(timeout=5)\n",
                "proc.wait(timeout=5)",
            ),
            (
                "post_wait_drain_still_flagged",
                "import subprocess\n"
                "def run(cmd):\n"
                "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)\n"
                "    rc = proc.wait()\n"
                "    out = proc.stdout.read()\n"
                "    err = proc.stderr.read()\n"
                "    proc.stdout.close()\n"
                "    proc.stderr.close()\n"
                "    return rc, out, err\n",
                "proc.wait()",
            ),
            (
                "async_function_scope",
                "import subprocess\n"
                "async def run(cmd):\n"
                "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "    return proc.wait()\n",
                "proc.wait()",
            ),
        ]
        for label, source, wait_expr in cases:
            with self.subTest(case=label):
                self.assert_deadlock_finding(self.scan(source), _line_1based(source, wait_expr), label=label)

    def test_form_b_generic_same_class_broken_cases(self):
        cases = [
            ("runner_spec_post_wait_close_streams", GENERIC_FORM_B_RUNNER, "handle.wait()"),
            ("worker_pool_dict_container_post_wait_read", GENERIC_FORM_B_POOL, "proc.wait()"),
        ]
        for label, source, wait_expr in cases:
            with self.subTest(case=label):
                self.assert_deadlock_finding(self.scan(source), _line_1based(source, wait_expr), label=label)

    def test_upstream_robot_shape_and_pinned_files(self):
        with self.subTest(case="robot_like_embedded_shape"):
            self.assert_deadlock_finding(
                self.scan(ROBOT_LIKE_EMBEDDED_SHAPE),
                _line_1based(ROBOT_LIKE_EMBEDDED_SHAPE, "process.wait()"),
                label="robot_like_embedded_shape",
            )
        pair = _resolve_robot_pair()
        if pair is None:
            return
        parent_src, repair_src = pair
        with self.subTest(case="pinned_robot_hashes"):
            self.assertEqual(_sha256_file(parent_src), ROBOT_PARENT_SHA256)
            self.assertEqual(_sha256_file(repair_src), ROBOT_REPAIR_SHA256)
        with tempfile.TemporaryDirectory() as directory:
            parent_py = Path(directory) / "Process_parent.py"
            repair_py = Path(directory) / "Process_repair.py"
            shutil.copyfile(parent_src, parent_py)
            shutil.copyfile(repair_src, repair_py)
            with self.subTest(case="pinned_robot_parent"):
                self.assert_deadlock_finding(
                    self.scanner.scan_paths([parent_py]),
                    ROBOT_PARENT_WAIT_LINE_1BASED,
                    label="pinned_robot_parent",
                )
            with self.subTest(case="pinned_robot_repair"):
                self.assert_quiet(
                    self.scanner.scan_paths([repair_py]),
                    label="pinned_robot_repair",
                )

    def test_clean_and_repaired_controls_stay_quiet(self):
        cases = [
            (
                "communicate_both_pipes",
                "import subprocess\n"
                "def run(cmd):\n"
                "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)\n"
                "    out, err = proc.communicate()\n"
                "    return proc.returncode, out, err\n",
            ),
            (
                "communicate_after_closed_pipe_guard",
                "import subprocess\n"
                "def finish(proc):\n"
                "    for name in ('stdin', 'stdout', 'stderr'):\n"
                "        stream = getattr(proc, name)\n"
                "        if stream and stream.closed:\n"
                "            setattr(proc, name, None)\n"
                "    return proc.communicate()\n"
                "def run(cmd):\n"
                "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)\n"
                "    return finish(proc)\n",
            ),
            (
                "redirect_to_files",
                "import subprocess\n"
                "def run(cmd, out_path, err_path):\n"
                "    with open(out_path, 'wb') as fo, open(err_path, 'wb') as fe:\n"
                "        proc = subprocess.Popen(cmd, stdout=fo, stderr=fe)\n"
                "        return proc.wait()\n",
            ),
            (
                "redirect_to_devnull",
                "import subprocess\n"
                "def run(cmd):\n"
                "    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
                "    return proc.wait()\n",
            ),
            (
                "redirect_to_none",
                "import subprocess\n"
                "def run(cmd):\n"
                "    proc = subprocess.Popen(cmd, stdout=None, stderr=None)\n"
                "    return proc.wait()\n",
            ),
            (
                "stderr_stdout_with_file_stdout",
                "import subprocess\n"
                "def run(cmd, out_path):\n"
                "    with open(out_path, 'wb') as fo:\n"
                "        proc = subprocess.Popen(cmd, stdout=fo, stderr=subprocess.STDOUT)\n"
                "        return proc.wait()\n",
            ),
            (
                "pre_wait_read_all_pipe_streams",
                "import subprocess\n"
                "def run(cmd):\n"
                "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)\n"
                "    out = proc.stdout.read()\n"
                "    err = proc.stderr.read()\n"
                "    rc = proc.wait()\n"
                "    return rc, out, err\n",
            ),
            (
                "pre_wait_readline_loop",
                "import subprocess\n"
                "def run(cmd):\n"
                "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "    while proc.stdout.readline():\n"
                "        pass\n"
                "    return proc.wait()\n",
            ),
            (
                "pre_wait_readlines",
                "import subprocess\n"
                "def run(cmd):\n"
                "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "    lines = proc.stdout.readlines()\n"
                "    return proc.wait(), lines\n",
            ),
            (
                "pre_wait_iteration_drain",
                "import subprocess\n"
                "def run(cmd):\n"
                "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "    for _ in proc.stdout:\n"
                "        pass\n"
                "    return proc.wait()\n",
            ),
            (
                "pre_wait_close_all_pipe_streams",
                "import subprocess\n"
                "def run(cmd):\n"
                "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)\n"
                "    proc.stdout.close()\n"
                "    proc.stderr.close()\n"
                "    return proc.wait()\n",
            ),
            (
                "concurrent_threading_drain",
                "import subprocess\n"
                "import threading\n"
                "def run(cmd):\n"
                "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "    t = threading.Thread(target=proc.stdout.read)\n"
                "    t.start()\n"
                "    rc = proc.wait()\n"
                "    t.join()\n"
                "    return rc\n",
            ),
            (
                "concurrent_thread_pool_executor_drain",
                "import subprocess\n"
                "from concurrent.futures import ThreadPoolExecutor\n"
                "def run(cmd):\n"
                "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "    with ThreadPoolExecutor(max_workers=1) as pool:\n"
                "        fut = pool.submit(proc.stdout.read)\n"
                "        rc = proc.wait()\n"
                "        out = fut.result()\n"
                "    return rc, out\n",
            ),
            (
                "concurrent_select_drain",
                "import select\n"
                "import subprocess\n"
                "def run(cmd):\n"
                "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "    while True:\n"
                "        ready, _, _ = select.select([proc.stdout], [], [], 0.1)\n"
                "        if ready:\n"
                "            chunk = proc.stdout.read(4096)\n"
                "            if not chunk:\n"
                "                break\n"
                "    return proc.wait()\n",
            ),
            (
                "concurrent_selectors_drain",
                "import selectors\n"
                "import subprocess\n"
                "def run(cmd):\n"
                "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "    sel = selectors.DefaultSelector()\n"
                "    sel.register(proc.stdout, selectors.EVENT_READ)\n"
                "    while sel.get_map():\n"
                "        for key, _ in sel.select():\n"
                "            if not key.fileobj.read(4096):\n"
                "                sel.unregister(key.fileobj)\n"
                "    return proc.wait()\n",
            ),
            (
                "try_wait_timeout_except_timeout_expired_communicate",
                "import subprocess\n"
                "def run(cmd):\n"
                "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)\n"
                "    try:\n"
                "        return proc.wait(timeout=5)\n"
                "    except subprocess.TimeoutExpired:\n"
                "        proc.kill()\n"
                "        return proc.communicate()\n",
            ),
            (
                "try_wait_timeout_except_exception_communicate",
                "import subprocess\n"
                "def run(cmd):\n"
                "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "    try:\n"
                "        return proc.wait(timeout=5)\n"
                "    except Exception:\n"
                "        proc.kill()\n"
                "        return proc.communicate()\n",
            ),
            (
                "try_wait_timeout_bare_except_communicate",
                "import subprocess\n"
                "def run(cmd):\n"
                "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "    try:\n"
                "        return proc.wait(timeout=5)\n"
                "    except:\n"
                "        proc.kill()\n"
                "        return proc.communicate()\n",
            ),
            (
                "subprocess_run_capture_output",
                "import subprocess\n"
                "def run(cmd):\n"
                "    return subprocess.run(cmd, capture_output=True)\n",
            ),
            (
                "subprocess_run_explicit_pipes",
                "import subprocess\n"
                "def run(cmd):\n"
                "    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)\n",
            ),
            (
                "receiver_reassigned_before_wait",
                "import subprocess\n"
                "class Done:\n"
                "    def wait(self):\n"
                "        return 0\n"
                "def run(cmd):\n"
                "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "    proc = Done()\n"
                "    return proc.wait()\n",
            ),
            (
                "threading_event_wait",
                "import threading\n"
                "def pause():\n"
                "    ev = threading.Event()\n"
                "    return ev.wait(timeout=0.1)\n",
            ),
            (
                "threading_condition_wait",
                "import threading\n"
                "def pause():\n"
                "    cond = threading.Condition()\n"
                "    with cond:\n"
                "        return cond.wait(timeout=0.1)\n",
            ),
            (
                "custom_object_wait",
                "class Latch:\n"
                "    def wait(self):\n"
                "        return True\n"
                "def pause():\n"
                "    latch = Latch()\n"
                "    return latch.wait()\n",
            ),
            (
                "class_param_without_proven_popen_storage",
                "class Monitor:\n"
                "    def finish(self, proc):\n"
                "        return proc.wait()\n",
            ),
            (
                "local_custom_class_popen",
                "class Popen:\n"
                "    def __init__(self, cmd, stdout=None):\n"
                "        self.stdout = stdout\n"
                "    def wait(self):\n"
                "        return 0\n"
                "PIPE = -1\n"
                "def run(cmd):\n"
                "    proc = Popen(cmd, stdout=PIPE)\n"
                "    return proc.wait()\n",
            ),
            (
                "local_custom_pipe_without_stdlib_pipe",
                "from subprocess import Popen\n"
                "PIPE = -99\n"
                "def run(cmd):\n"
                "    proc = Popen(cmd, stdout=PIPE)\n"
                "    return proc.wait()\n",
            ),
            (
                "local_custom_def_subprocess",
                "class Holder:\n"
                "    PIPE = 1\n"
                "    def Popen(self, cmd, stdout=None):\n"
                "        return self\n"
                "    def wait(self):\n"
                "        return 0\n"
                "def subprocess():\n"
                "    return Holder()\n"
                "def run(cmd):\n"
                "    sub = subprocess()\n"
                "    proc = sub.Popen(cmd, stdout=sub.PIPE)\n"
                "    return proc.wait()\n",
            ),
            (
                "ambiguous_factory_handle_wait_stays_quiet",
                "def run(factory):\n"
                "    handle = factory()\n"
                "    return handle.wait()\n",
            ),
        ]
        for label, source in cases:
            with self.subTest(case=label):
                self.assert_quiet(self.scan(source), label=label)

    def test_incomplete_boundaries(self):
        cases = [
            (
                "unknown_from_custom_subprocess",
                "from custom_subprocess import Popen, PIPE\n"
                "def run(cmd):\n"
                "    proc = Popen(cmd, stdout=PIPE)\n"
                "    return proc.wait()\n",
            ),
            (
                "unknown_import_fake_sub_as_subprocess",
                "import fake_sub as subprocess\n"
                "def run(cmd):\n"
                "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "    return proc.wait()\n",
            ),
            (
                "shadowed_pipe_local_assignment",
                "from subprocess import Popen, PIPE\n"
                "def run(cmd):\n"
                "    PIPE = -1\n"
                "    proc = Popen(cmd, stdout=PIPE)\n"
                "    return proc.wait()\n",
            ),
            (
                "shadowed_pipe_parameter",
                "import subprocess\n"
                "from subprocess import PIPE\n"
                "def run(cmd, PIPE=subprocess.PIPE):\n"
                "    proc = subprocess.Popen(cmd, stdout=PIPE)\n"
                "    return proc.wait()\n",
            ),
            (
                "shadowed_popen_local_assignment",
                "from subprocess import Popen, PIPE\n"
                "def run(cmd):\n"
                "    Popen = object\n"
                "    proc = Popen(cmd, stdout=PIPE)\n"
                "    return proc.wait()\n",
            ),
            (
                "shadowed_popen_parameter",
                "import subprocess\n"
                "from subprocess import Popen, PIPE\n"
                "def run(cmd, Popen=subprocess.Popen):\n"
                "    proc = Popen(cmd, stdout=PIPE)\n"
                "    return proc.wait()\n",
            ),
            (
                "shadowed_subprocess_local_assignment",
                "import subprocess\n"
                "def run(cmd):\n"
                "    subprocess = object()\n"
                "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "    return proc.wait()\n",
            ),
            (
                "shadowed_subprocess_parameter",
                "import subprocess\n"
                "def run(cmd, subprocess=subprocess):\n"
                "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "    return proc.wait()\n",
            ),
            (
                "wildcard_import",
                "from custom_helpers import *\n"
                "import subprocess\n"
                "def run(cmd):\n"
                "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "    return proc.wait()\n",
            ),
            (
                "dynamic_eval",
                "import subprocess\n"
                "def run(cmd):\n"
                "    eval('1')\n"
                "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "    return proc.wait()\n",
            ),
            (
                "dynamic_exec",
                "import subprocess\n"
                "def run(cmd):\n"
                "    exec('pass')\n"
                "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "    return proc.wait()\n",
            ),
            (
                "dynamic_globals",
                "import subprocess\n"
                "def run(cmd):\n"
                "    ns = globals()\n"
                "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "    return proc.wait()\n",
            ),
            (
                "dynamic_locals",
                "import subprocess\n"
                "def run(cmd):\n"
                "    ns = locals()\n"
                "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "    return proc.wait()\n",
            ),
            (
                "dynamic_dunder_import",
                "import subprocess\n"
                "def run(cmd):\n"
                "    mod = __import__('subprocess')\n"
                "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "    return proc.wait()\n",
            ),
            (
                "dynamic_sys_modules",
                "import subprocess\n"
                "import sys\n"
                "def run(cmd):\n"
                "    mods = sys.modules\n"
                "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "    return proc.wait()\n",
            ),
            (
                "visible_mutation_subprocess_pipe",
                "import subprocess\n"
                "subprocess.PIPE = -1\n"
                "def run(cmd):\n"
                "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "    return proc.wait()\n",
            ),
            (
                "visible_mutation_subprocess_popen",
                "import subprocess\n"
                "subprocess.Popen = object\n"
                "def run(cmd):\n"
                "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "    return proc.wait()\n",
            ),
        ]
        for label, source in cases:
            with self.subTest(case=label):
                self.assert_incomplete_without_rule(self.scan(source), label=label)

    def test_incomplete_retains_independent_finding(self):
        cases = [
            (
                "shadowed_pipe_with_sqli",
                "import subprocess\n"
                "from subprocess import PIPE\n"
                "def run(cmd, PIPE=subprocess.PIPE):\n"
                "    proc = subprocess.Popen(cmd, stdout=PIPE)\n"
                "    return proc.wait()\n\n"
                + INDEPENDENT_SQLI,
            ),
            (
                "unknown_import_with_sqli",
                "from custom_subprocess import Popen, PIPE\n"
                "def run(cmd):\n"
                "    proc = Popen(cmd, stdout=PIPE)\n"
                "    return proc.wait()\n\n"
                + INDEPENDENT_SQLI,
            ),
            (
                "wildcard_import_with_sqli",
                "from custom_helpers import *\n"
                "import subprocess\n"
                "def run(cmd):\n"
                "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "    return proc.wait()\n\n"
                + INDEPENDENT_SQLI,
            ),
        ]
        for label, source in cases:
            with self.subTest(case=label):
                result = self.scan(source)
                self.assert_incomplete_without_rule(result, label=label)
                self.assertTrue(
                    any(m.rule_id == INDEPENDENT_RULE_ID for m in result.matches),
                    f"{label}: expected {INDEPENDENT_RULE_ID} to survive, got {[m.rule_id for m in result.matches]}",
                )

    def test_incomplete_on_oversized_source_and_mid_scan_modification(self):
        with self.subTest(case="oversized_source"), tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "oversized.py"
            source = (
                "import subprocess\n"
                "def run(cmd):\n"
                "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "    return proc.wait()\n"
                "# " + ("x" * 1_000_050) + "\n"
            )
            path.write_text(source, encoding="utf-8")
            self.assert_incomplete_without_rule(self.scanner.scan_paths([path]), label="oversized_source")

        with self.subTest(case="mid_scan_modification"), tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "mutated.py"
            original = (
                "import subprocess\n"
                "def run(cmd):\n"
                "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
                "    return proc.wait()\n"
            )
            target.write_text(original, encoding="utf-8")
            resolved_target = target.resolve()
            orig_read_bytes = Path.read_bytes
            mutated = {"done": False}

            def mutating_read_bytes(self):
                data = orig_read_bytes(self)
                try:
                    if not mutated["done"] and self.resolve() == resolved_target:
                        mutated["done"] = True
                        target.write_bytes(data + b"\n# changed during verification\n")
                except OSError:
                    pass
                return data

            with patch.object(Path, "read_bytes", mutating_read_bytes):
                result = self.scanner.scan_paths([target])
            self.assert_incomplete_without_rule(result, label="mid_scan_modification")

    def test_runtime_witness_deadlock_and_controls_via_run_captured(self):
        hang = run_captured(
            [sys.executable, "-c", DIRECT_WITNESS_DRIVER, "pipe-wait-hang", LARGE_BOTH_SCRIPT],
            timeout=3.0,
        )
        self.assertTrue(hang.timed_out, f"expected deliberate pipe deadlock timeout, got rc={hang.returncode}")
        self.assertIsNone(hang.cleanup_error, f"cleanup_error must be None, got {hang.cleanup_error!r}")

        repaired = run_captured(
            [sys.executable, "-c", DIRECT_WITNESS_DRIVER, "pipe-communicate", LARGE_BOTH_SCRIPT],
            timeout=15.0,
        )
        self.assertFalse(repaired.timed_out, repaired.stderr)
        self.assertIsNone(repaired.cleanup_error, repaired.cleanup_error)
        self.assertEqual(repaired.returncode, 0, repaired.stderr)
        self.assertEqual(
            json.loads(repaired.stdout),
            {"rc": 0, "stdout_len": LARGE_PAYLOAD_BYTES, "stderr_len": LARGE_PAYLOAD_BYTES},
        )

        small = run_captured(
            [sys.executable, "-c", DIRECT_WITNESS_DRIVER, "pipe-wait-small", SMALL_BOTH_SCRIPT],
            timeout=15.0,
        )
        self.assertFalse(small.timed_out, small.stderr)
        self.assertIsNone(small.cleanup_error, small.cleanup_error)
        self.assertEqual(small.returncode, 0, small.stderr)
        self.assertEqual(
            json.loads(small.stdout),
            {"rc": 0, "stdout": "0123456789abcdef", "stderr": "fedcba9876543210"},
        )

        devnull = run_captured(
            [sys.executable, "-c", DIRECT_WITNESS_DRIVER, "devnull-wait", LARGE_BOTH_SCRIPT],
            timeout=15.0,
        )
        self.assertFalse(devnull.timed_out, devnull.stderr)
        self.assertIsNone(devnull.cleanup_error, devnull.cleanup_error)
        self.assertEqual(devnull.returncode, 0, devnull.stderr)
        self.assertEqual(json.loads(devnull.stdout), {"rc": 0})

        file_redir = run_captured(
            [sys.executable, "-c", DIRECT_WITNESS_DRIVER, "file-wait", LARGE_BOTH_SCRIPT],
            timeout=15.0,
        )
        self.assertFalse(file_redir.timed_out, file_redir.stderr)
        self.assertIsNone(file_redir.cleanup_error, file_redir.cleanup_error)
        self.assertEqual(file_redir.returncode, 0, file_redir.stderr)
        self.assertEqual(
            json.loads(file_redir.stdout),
            {"rc": 0, "stdout_len": LARGE_PAYLOAD_BYTES, "stderr_len": LARGE_PAYLOAD_BYTES},
        )

    def test_cli_json_exit_codes_for_broken_clean_and_incomplete(self):
        broken_src = (
            "import subprocess\n"
            "def run(cmd):\n"
            "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)\n"
            "    return proc.wait()\n"
        )
        clean_src = (
            "import subprocess\n"
            "def run(cmd):\n"
            "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)\n"
            "    out, err = proc.communicate()\n"
            "    return proc.returncode, out, err\n"
        )
        incomplete_src = (
            "import subprocess\n"
            "from subprocess import PIPE\n"
            "def run(cmd, PIPE=subprocess.PIPE):\n"
            "    proc = subprocess.Popen(cmd, stdout=PIPE)\n"
            "    return proc.wait()\n\n"
            + INDEPENDENT_SQLI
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
                res = run_captured(
                    [sys.executable, str(ROOT / "zeronit.py"), "scan", str(path), "--scope", "all", "--json"],
                    timeout=30.0,
                )
                self.assertFalse(res.timed_out, f"{label}: CLI scan timed out")
                self.assertIsNone(res.cleanup_error, f"{label}: {res.cleanup_error!r}")
                self.assertEqual(res.returncode, expected_rc, f"{label}: {res.stderr}\n{res.stdout}")
                wire = json.loads(res.stdout)
                self.assertEqual(wire["clean"], expected_clean)
                matches = wire["matches"]
                if label == "broken":
                    ca6 = [m for m in matches if m.get("ruleId") == RULE_ID]
                    self.assertEqual(len(ca6), 1, matches)
                    self.assertEqual(
                        int(ca6[0]["match"]["range"]["start"]["line"]) + 1,
                        _line_1based(broken_src, "proc.wait()"),
                    )
                elif label == "clean":
                    self.assertEqual(matches, [])
                else:
                    self.assertTrue(wire.get("errorMessage"))
                    self.assertEqual([m for m in matches if m.get("ruleId") == RULE_ID], [])
                    self.assertTrue(
                        any(m.get("ruleId") == INDEPENDENT_RULE_ID for m in matches),
                        f"expected {INDEPENDENT_RULE_ID} to survive in partial JSON, got {[m.get('ruleId') for m in matches]}",
                    )


if __name__ == "__main__":
    unittest.main()
