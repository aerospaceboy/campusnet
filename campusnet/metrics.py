"""Read resource counters for the current Windows guard process."""
import ctypes
import os
import time
from ctypes import wintypes


class _Memory(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD), ("faults", wintypes.DWORD),
        ("peak_working", ctypes.c_size_t), ("working", ctypes.c_size_t),
        ("peak_paged", ctypes.c_size_t), ("paged", ctypes.c_size_t),
        ("peak_nonpaged", ctypes.c_size_t), ("nonpaged", ctypes.c_size_t),
        ("pagefile", ctypes.c_size_t), ("peak_pagefile", ctypes.c_size_t), ("private", ctypes.c_size_t),
    ]


_kernel = ctypes.WinDLL("kernel32", use_last_error=True)
_kernel.GetCurrentProcess.restype = wintypes.HANDLE
_kernel.GetProcessHandleCount.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
_kernel.GetProcessHandleCount.restype = wintypes.BOOL
_memory_info = ctypes.WinDLL("psapi", use_last_error=True).GetProcessMemoryInfo
_memory_info.argtypes = [wintypes.HANDLE, ctypes.POINTER(_Memory), wintypes.DWORD]
_memory_info.restype = wintypes.BOOL


def current() -> dict:
    counters = _Memory()
    counters.cb = ctypes.sizeof(counters)
    handles = wintypes.DWORD()
    process = _kernel.GetCurrentProcess()
    result = {"pid": os.getpid(), "cpu_seconds": round(time.process_time(), 4)}
    if _kernel.GetProcessHandleCount(process, ctypes.byref(handles)):
        result["handles"] = handles.value
    if _memory_info(process, ctypes.byref(counters), counters.cb):
        result["working_set_bytes"] = counters.working
        result["private_bytes"] = counters.private
    return result

