"""日志：滚动文件 + 敏感信息脱敏。

安全要求：账号密码绝不落盘。所有日志先经过 RedactionFilter，
把 password/passwd/pwd 等键值以及形似密码的字段替换为 ***。
"""

from __future__ import annotations

import logging
import logging.handlers
import os
import re

from . import paths

_PATTERNS = [
    # key=value / "key": "value" / 'key':'value' 形式：group(1) 保留键名与分隔符
    re.compile(
        r"(?i)([\"']?\b(?:password|passwd|pwd|pass|secret|token)\b[\"']?\s*[:=]\s*)"
        r"(\"[^\"]*\"|'[^']*'|[^\s,;}\]]+)"
    ),
    # URL 中的密码参数
    re.compile(r"(?i)([?&](?:password|passwd|pwd)=)[^&\s]+"),
]


class RedactionFilter(logging.Filter):
    """兜底脱敏，避免任何调用点疏忽导致凭据进入日志。"""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
        except Exception:
            return True
        original = msg
        for pat in _PATTERNS:
            msg = pat.sub(lambda m: m.group(1) + "***", msg)
        if msg != original:
            record.msg = msg
            record.args = ()
        return True


def setup(level: int = logging.INFO, max_bytes: int = 5 * 1024 * 1024, backup_count: int = 5) -> logging.Logger:
    logger = logging.getLogger("campusnet")
    if logger.handlers:
        return logger

    logger.setLevel(level)
    logger.propagate = False

    fmt = logging.Formatter(
        "%(asctime)s [%(levelname)s] %(threadName)s %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    fh = logging.handlers.RotatingFileHandler(
        os.path.join(paths.log_dir(), "guard.log"),
        maxBytes=max_bytes,
        backupCount=backup_count,
        encoding="utf-8",
    )
    fh.setFormatter(fmt)
    fh.addFilter(RedactionFilter())
    logger.addHandler(fh)

    # 控制台仅在调试运行时存在
    import sys

    if sys.stderr is not None and sys.stderr.isatty():
        ch = logging.StreamHandler()
        ch.setFormatter(fmt)
        ch.addFilter(RedactionFilter())
        logger.addHandler(ch)

    return logger
