"""通用工具：静默执行子进程、原子写文件。"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time

CREATE_NO_WINDOW = 0x08000000


def run_hidden(cmd: list[str], timeout: int = 20, *, check: bool = False) -> str:
    """静默执行命令；check=True 时拒绝非零退出码。"""
    proc = subprocess.run(
        cmd,
        capture_output=True,
        timeout=timeout,
        creationflags=CREATE_NO_WINDOW,
        check=check,
    )
    data = proc.stdout or b""
    for enc in ("utf-8", "gbk", "mbcs"):
        try:
            return data.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return data.decode("utf-8", errors="replace")


def atomic_write_json(path: str, obj: dict) -> None:
    """原子写入，避免掉电/崩溃产生半截文件。"""
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".tmp_", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def read_json(path: str, default: dict | None = None) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else dict(default or {})
    except (OSError, UnicodeError, json.JSONDecodeError):
        return dict(default or {})


def now_str(ts: float | None = None) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts if ts is not None else time.time()))
