"""Windows awake time and sleep accounting."""
import ctypes
from ctypes import wintypes

_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_kernel32.GetTickCount64.restype = ctypes.c_ulonglong
_kernel32.QueryUnbiasedInterruptTime.argtypes = [ctypes.POINTER(ctypes.c_ulonglong)]
_kernel32.QueryUnbiasedInterruptTime.restype = wintypes.BOOL


def awake_seconds() -> float:
    awake = ctypes.c_ulonglong()
    if not _kernel32.QueryUnbiasedInterruptTime(ctypes.byref(awake)):
        raise ctypes.WinError(ctypes.get_last_error())
    return awake.value / 10_000_000


def sleep_seconds() -> float:
    return _kernel32.GetTickCount64() / 1000 - awake_seconds()

