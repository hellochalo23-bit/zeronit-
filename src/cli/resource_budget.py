"""Windows CLI process-tree commit ceiling; no background service or sampler."""
import os
import subprocess
import tempfile
import time
from contextlib import contextmanager

# Measured 200KB ownership inputs exceed the old 25MB native allowance even
# with one rule. These ceilings admit that work; they do not reserve this RAM.
MAX_JOB_COMMIT_BYTES = 96_000_000
MAX_NATIVE_COMMIT_BYTES = 64_000_000
_job = None


@contextmanager
def native_directory(*, prefix):
    """Wait briefly for Windows to release native parser file handles on exit."""
    directory=tempfile.TemporaryDirectory(prefix=prefix)
    try:
        yield directory.name
    finally:
        for attempt in range(6):
            try:
                directory.cleanup()
                break
            except PermissionError:
                if attempt==5:raise
                time.sleep(.01*(attempt+1))

def enforce_cli_memory_budget():
    """Keep the job handle until process exit; child processes inherit membership.

    A nested job cannot loosen an existing host job. Failure to install this
    boundary is operational failure, rather than an unbounded fallback.
    """
    global _job
    if os.name != 'nt' or _job is not None:
        return
    kernel,job=_create_memory_job(MAX_JOB_COMMIT_BYTES,0x200)
    if not kernel.AssignProcessToJobObject(job,kernel.GetCurrentProcess()):
        import ctypes as C
        error=C.WinError(C.get_last_error());kernel.CloseHandle(job);raise error
    _job=job

def _create_memory_job(limit,flag):
    import ctypes as C
    from ctypes import wintypes as W
    class Basic(C.Structure):
        _fields_=[('process_time',C.c_longlong),('job_time',C.c_longlong),('flags',W.DWORD),
                  ('min_ws',C.c_size_t),('max_ws',C.c_size_t),('active',W.DWORD),
                  ('affinity',C.c_size_t),('priority',W.DWORD),('scheduling',W.DWORD)]
    class IO(C.Structure):
        _fields_=[(name,C.c_ulonglong) for name in ('read_ops','write_ops','other_ops','read','write','other')]
    class Limits(C.Structure):
        _fields_=[('basic',Basic),('io',IO),('process_limit',C.c_size_t),('job_limit',C.c_size_t),
                  ('peak_process',C.c_size_t),('peak_job',C.c_size_t)]
    kernel=C.WinDLL('kernel32',use_last_error=True)
    kernel.CreateJobObjectW.argtypes=[C.c_void_p,W.LPCWSTR];kernel.CreateJobObjectW.restype=W.HANDLE
    kernel.SetInformationJobObject.argtypes=[W.HANDLE,C.c_int,C.c_void_p,W.DWORD]
    kernel.AssignProcessToJobObject.argtypes=[W.HANDLE,W.HANDLE]
    kernel.GetCurrentProcess.restype=W.HANDLE
    kernel.CloseHandle.argtypes=[W.HANDLE]
    job=kernel.CreateJobObjectW(None,None)
    if not job:raise C.WinError(C.get_last_error())
    limits=Limits();limits.basic.flags=flag | 0x2000  # KILL_ON_JOB_CLOSE
    if flag==0x200:limits.job_limit=limit
    else:limits.process_limit=limit
    if not kernel.SetInformationJobObject(job,9,C.byref(limits),C.sizeof(limits)):
        error=C.WinError(C.get_last_error());kernel.CloseHandle(job);raise error
    return kernel,job

def _resume_created_process(kernel,pid):
    """Resume the primary thread only after its memory job is installed."""
    import ctypes as C
    from ctypes import wintypes as W
    class ThreadEntry(C.Structure):
        _fields_=[('size',W.DWORD),('usage',W.DWORD),('thread_id',W.DWORD),('process_id',W.DWORD),
                  ('base_priority',W.LONG),('delta_priority',W.LONG),('flags',W.DWORD)]
    kernel.CreateToolhelp32Snapshot.argtypes=[W.DWORD,W.DWORD]
    kernel.CreateToolhelp32Snapshot.restype=W.HANDLE
    kernel.Thread32First.argtypes=[W.HANDLE,C.POINTER(ThreadEntry)]
    kernel.Thread32Next.argtypes=[W.HANDLE,C.POINTER(ThreadEntry)]
    kernel.OpenThread.argtypes=[W.DWORD,W.BOOL,W.DWORD];kernel.OpenThread.restype=W.HANDLE
    kernel.ResumeThread.argtypes=[W.HANDLE];kernel.ResumeThread.restype=W.DWORD
    snapshot=kernel.CreateToolhelp32Snapshot(4,0)
    if snapshot==W.HANDLE(-1).value:raise C.WinError(C.get_last_error())
    try:
        entry=ThreadEntry();entry.size=C.sizeof(entry)
        found=kernel.Thread32First(snapshot,C.byref(entry))
        while found:
            if entry.process_id==pid:
                thread=kernel.OpenThread(2,False,entry.thread_id)
                if not thread:raise C.WinError(C.get_last_error())
                try:
                    if kernel.ResumeThread(thread)==0xffffffff:raise C.WinError(C.get_last_error())
                finally:kernel.CloseHandle(thread)
                return
            found=kernel.Thread32Next(snapshot,C.byref(entry))
        raise OSError('Cannot locate suspended native process thread')
    finally:kernel.CloseHandle(snapshot)

class NativeOutputLimitError(ValueError):
    pass


def _communicate_bounded(process, input, timeout, output, limit):
    """Bound file-backed output while the child runs, with a finite deadline."""
    deadline = time.monotonic() + timeout
    while True:
        if os.fstat(output.fileno()).st_size > limit:
            raise NativeOutputLimitError('Node ownership AST output budget exceeded')
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise subprocess.TimeoutExpired(process.args, timeout)
        try:
            result = process.communicate(input, timeout=min(.02, remaining))
            if os.fstat(output.fileno()).st_size > limit:
                raise NativeOutputLimitError('Node ownership AST output budget exceeded')
            return result
        except subprocess.TimeoutExpired:
            # communicate retains its unfinished input/output state between calls.
            input = None


def run_native(*args,input=None,capture_output=False,timeout=None,check=False,output_limit=None,**kwargs):
    """subprocess.run contract with a pre-resume native-process budget on CLI.

    Library callers retain their host policy. CLI children receive a lower cap
    because an observed failed native allocation can transiently inflate the
    parent job peak above its configured limit.
    """
    capped = os.name == 'nt' and _job is not None
    if output_limit is not None:
        output = kwargs.get('stdout')
        if output is None or not hasattr(output, 'fileno') or timeout is None or timeout <= 0 or output_limit <= 0:
            raise ValueError('Bounded native output requires a file, positive limit and timeout')
    if not capped and output_limit is None:
        return subprocess.run(*args,input=input,capture_output=capture_output,timeout=timeout,check=check,**kwargs)
    if capped:
        import ctypes as C
        from ctypes import wintypes as W
    if input is not None:
        if 'stdin' in kwargs:raise ValueError('stdin and input are mutually exclusive')
        kwargs['stdin']=subprocess.PIPE
    if capture_output:
        if 'stdout' in kwargs or 'stderr' in kwargs:raise ValueError('capture_output conflicts with stdout/stderr')
        kwargs.update(stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    kernel=job=None
    if capped:
        kwargs['creationflags']=kwargs.get('creationflags',0)|4  # CREATE_SUSPENDED
        kernel,job=_create_memory_job(MAX_NATIVE_COMMIT_BYTES,0x100)
    process=None
    try:
        process=subprocess.Popen(*args,**kwargs)
        if capped:
            if not kernel.AssignProcessToJobObject(job,W.HANDLE(int(process._handle))):
                raise C.WinError(C.get_last_error())
            _resume_created_process(kernel,process.pid)
        try:
            stdout,stderr=(_communicate_bounded(process,input,timeout,output,output_limit)
                           if output_limit is not None else process.communicate(input,timeout=timeout))
        except BaseException:
            process.kill();process.communicate();raise
        result=subprocess.CompletedProcess(process.args,process.returncode,stdout,stderr)
        if check:result.check_returncode()
        return result
    finally:
        if process is not None and process.poll() is None:
            process.kill();process.wait()
        if job is not None:kernel.CloseHandle(job)
