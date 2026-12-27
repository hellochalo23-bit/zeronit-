"""File-backed CLI transport with bounded, owned process-tree cleanup."""
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time


def run_captured(command, *, cwd=None, input_text=None, timeout=300, env=None):
    """Wait on the process, never on inherited stdout/stderr pipe EOF.

    Windows children enter a kill-on-close lifetime job before resuming. This
    job has no memory limit; scan children still install their own resource job.
    """
    started=time.perf_counter();process=None;kernel=job=None;timed_out=False;cleanup_error=None
    with tempfile.TemporaryFile() as stdin, tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        if input_text is not None:stdin.write(input_text.encode('utf8'))
        stdin.seek(0)
        kwargs=dict(cwd=cwd,env=env,stdin=stdin,stdout=stdout,stderr=stderr)
        try:
            if os.name=='nt':
                import ctypes as C
                from ctypes import wintypes as W
                from .resource_budget import _create_memory_job,_resume_created_process
                kernel,job=_create_memory_job(0,0)  # lifetime ownership only
                kwargs['creationflags']=4  # CREATE_SUSPENDED (not exported by every Python build)
            else:kwargs['start_new_session']=True
            process=subprocess.Popen(command,**kwargs)
            if job is not None:
                if not kernel.AssignProcessToJobObject(job,W.HANDLE(int(process._handle))):
                    raise C.WinError(C.get_last_error())
                _resume_created_process(kernel,process.pid)
            try:process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:timed_out=True
        finally:
            if job is not None:
                import ctypes as C
                from ctypes import wintypes as W
                kernel.TerminateJobObject.argtypes=[W.HANDLE,W.UINT]
                kernel.QueryInformationJobObject.argtypes=[W.HANDLE,C.c_int,C.c_void_p,W.DWORD,C.c_void_p]
                class Accounting(C.Structure):
                    _fields_=[(n,C.c_longlong) for n in ('user','kernel','period_user','period_kernel')]+[(n,W.DWORD) for n in ('faults','total','active','terminated')]
                if not kernel.TerminateJobObject(job,125):cleanup_error='Could not terminate owned process job'
                deadline=time.monotonic()+2
                while True:
                    state=Accounting()
                    if not kernel.QueryInformationJobObject(job,1,C.byref(state),C.sizeof(state),None):
                        cleanup_error='Could not observe owned job cleanup';break
                    if not state.active:break
                    if time.monotonic()>=deadline:
                        cleanup_error='Owned job did not settle within2s';break
                    time.sleep(.01)
                kernel.CloseHandle(job)
            elif process is not None:
                try:os.killpg(process.pid,signal.SIGKILL)
                except ProcessLookupError:pass
            if process is not None and process.poll() is None:
                process.kill()
                try:process.wait(timeout=2)
                except subprocess.TimeoutExpired:cleanup_error='Root process did not stop within2s'
        stdout.seek(0);stderr.seek(0)
        result=subprocess.CompletedProcess(command,process.returncode,stdout.read().decode('utf8','replace'),stderr.read().decode('utf8','replace'))
        result.timed_out=timed_out;result.cleanup_error=cleanup_error
        result.wall_seconds=time.perf_counter()-started
        return result


def persist_process_trace(trace, result, *, stdout_name, stderr_name, metadata_name):
    if trace is None:return
    trace=Path(trace);trace.mkdir(parents=True,exist_ok=True)
    (trace/stdout_name).write_text(result.stdout,encoding='utf8')
    (trace/stderr_name).write_text(result.stderr,encoding='utf8')
    (trace/metadata_name).write_text(json.dumps({key:getattr(result,key,None) for key in ('returncode','timed_out','cleanup_error','wall_seconds')},indent=2),encoding='utf8')
