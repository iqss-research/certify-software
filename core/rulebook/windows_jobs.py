"""A Windows job object around a step's process tree (2026-10-19). Windows has no process groups
to signal: `taskkill /T` follows parent links, which an exited parent no longer provides. A job
object holds every process assigned to it and their descendants, and ends them all at once
(`TerminateJobObject`) or when its handle closes (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), so a
step's tree is stopped as one on Windows as the process group is on a Mac and Linux. Nothing
here runs on another platform: the functions return None or do nothing there."""

from __future__ import annotations

import ctypes
import os
import subprocess
from typing import Any

WINDOWS = os.name == "nt"
JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000

if WINDOWS:                                           # the structures and calls exist on Windows alone
    from ctypes import wintypes

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    class _IoCounters(ctypes.Structure):
        _fields_ = [(name, ctypes.c_ulonglong) for name in ("ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                                                           "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

    class _BasicLimits(ctypes.Structure):
        _fields_ = [("PerProcessUserTimeLimit", ctypes.c_longlong), ("PerJobUserTimeLimit", ctypes.c_longlong), ("LimitFlags", wintypes.DWORD),
                    ("MinimumWorkingSetSize", ctypes.c_size_t), ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
                    ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD), ("SchedulingClass", wintypes.DWORD)]

    class _ExtendedLimits(ctypes.Structure):
        _fields_ = [("BasicLimitInformation", _BasicLimits), ("IoInfo", _IoCounters), ("ProcessMemoryLimit", ctypes.c_size_t),
                    ("JobMemoryLimit", ctypes.c_size_t), ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]

    _kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    _kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    _kernel32.SetInformationJobObject.restype = wintypes.BOOL
    _kernel32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    _kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
    _kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    _kernel32.TerminateJobObject.restype = wintypes.BOOL
    _kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
    _kernel32.CloseHandle.restype = wintypes.BOOL
    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]


def enclose(process: subprocess.Popen) -> Any:
    """Put the process (and so its descendants) into a job object that ends them all when it
    closes; the job handle, or None when this is not Windows or the job could not be made."""
    if not WINDOWS:
        return None
    job = _kernel32.CreateJobObjectW(None, None)
    if not job:
        return None
    limits = _ExtendedLimits()
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if not _kernel32.SetInformationJobObject(job, JOB_OBJECT_EXTENDED_LIMIT_INFORMATION, ctypes.byref(limits), ctypes.sizeof(limits)) \
            or not _kernel32.AssignProcessToJobObject(job, wintypes.HANDLE(process._handle)):
        _kernel32.CloseHandle(job)
        return None
    return job


def end(job: Any) -> bool:
    """End every process in the job and release it; False when there was no job to end."""
    if not WINDOWS or not job:
        return False
    ended = bool(_kernel32.TerminateJobObject(job, 1))
    _kernel32.CloseHandle(job)
    return ended
