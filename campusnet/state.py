"""运行状态持久化：掉线次数、最近认证时间等。"""

from __future__ import annotations

import threading
import time

from . import paths
from .util import atomic_write_json, read_json

_LOCK = threading.RLock()

_DEFAULT = {
    "drop_count": 0,
    "total_checks": 0,
    "last_auth_ts": None,
    "last_recovery_ts": None,
    "last_ok_ts": None,
    "last_status": "",
    "consecutive_failures": 0,
    "first_run_ts": None,
}


def load() -> dict:
    with _LOCK:
        data = dict(_DEFAULT)
        data.update(read_json(paths.state_path(), {}))
        if not data.get("first_run_ts"):
            data["first_run_ts"] = time.time()
        return data


def save(data: dict) -> None:
    with _LOCK:
        try:
            atomic_write_json(paths.state_path(), data)
        except OSError:
            pass


def update(**kwargs) -> dict:
    with _LOCK:
        data = load()
        data.update(kwargs)
        save(data)
        return data
