"""配置读写。密码不在配置里，只在凭据管理器。"""

from __future__ import annotations

import copy

from . import paths
from .util import atomic_write_json, read_json

DEFAULTS: dict = {
    # 目标 SSID（WHUT-1X 为 802.1X 增强型，认证后 30 天免认证）
    "ssid": "WHUT-1X",
    # 多无线网卡且无法唯一确定目标时，可指定 Windows 接口 GUID。
    "interface_guid": "",
    # 轮询间隔（秒）
    "check_interval": 10,
    # 连续失败多少次后启动故障诊断与修复
    "failure_threshold": 2,
    # 单次探测超时（秒）
    "probe_timeout": 3,
    # 外网连通性探测目标（真实 IP，避免 DNS 干扰）
    "targets": ["223.5.5.5:443", "119.29.29.29:443", "1.1.1.1:443"],
    "dns_test_domain": "www.baidu.com",
    "dns_servers": ["202.114.49.34", "202.114.49.38"],
    # 是否强制保持连接在目标 SSID 上
    "enforce_ssid": True,
    # 凭据管理器条目名
    "credential_target": "CampusNetGuard/WHUT",
    # 强制门户自动登录（当前网络无门户，默认关闭）
    "portal": {"enabled": False},
    # 失败退避
    "backoff": {"initial": 10, "max": 120, "factor": 2, "attempts": 3, "cooldown": 900},
    "automatic_recovery": True,
    # 日志
    "log": {"max_bytes": 5242880, "backup_count": 5},
    "tray": {"enabled": True},
}


def _merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


def load() -> dict:
    return _merge(DEFAULTS, read_json(paths.config_path(), {}))


def save(cfg: dict) -> None:
    atomic_write_json(paths.config_path(), cfg)


def ensure() -> dict:
    cfg = load()
    if not read_json(paths.config_path(), {}):
        save(cfg)
    return cfg
