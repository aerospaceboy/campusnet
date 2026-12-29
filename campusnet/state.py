"""运行状态持久化：掉线次数、最近认证时间等。"""

from __future__ import annotations

import logging
import threading
import time
from pathlib import Path

from . import paths
from .util import atomic_write_json, read_json

_LOCK = threading.RLock()
log = logging.getLogger("campusnet.state")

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
        path = Path(paths.state_path())
        fallback = path.with_suffix(".pending.json")
        candidates = [path, fallback]
        try:
            if fallback.is_file() and (not path.is_file() or fallback.stat().st_mtime_ns >= path.stat().st_mtime_ns):
                candidates.reverse()
        except OSError:
            pass
        for candidate in candidates:
            saved = read_json(str(candidate), {})
            if isinstance(saved, dict) and saved:
                data.update(saved)
                break
        if not data.get("first_run_ts"):
            data["first_run_ts"] = time.time()
        return data


def save(data: dict) -> bool:
    with _LOCK:
        path = Path(paths.state_path())
        fallback = path.with_suffix(".pending.json")
        try:
            atomic_write_json(str(path), data)
        except OSError:
            # On Windows another process can temporarily prevent replacing state.json.
            try:
                atomic_write_json(str(fallback), data)
            except OSError:
                log.error("守护状态暂时无法落盘，保留内存状态并在下一轮重试")
                return False
            return True
        try:
            fallback.unlink(missing_ok=True)
        except OSError:
            log.warning("暂存状态清理失败，将优先读取最新记录")
        return True


def update(**kwargs) -> dict:
    with _LOCK:
        data = load()
        data.update(kwargs)
        save(data)
        return data
