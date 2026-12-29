"""配置读写。密码不在配置里，只在凭据管理器。"""

from __future__ import annotations

import copy
import json
import math
import uuid

from . import paths
from .util import atomic_write_json

DEFAULTS: dict = {
    # 首次启动按单网观察。双网切换另需本机授权。
    "ssid": "WHUT-1X",
    "fallback_ssid": "",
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
    # 保留旧配置字段。守护程序不会向门户提交账号或密码。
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


class ConfigurationError(ValueError):
    """The configuration needs correction before the guard can start."""


def _load_saved() -> dict | None:
    try:
        with open(paths.config_path(), encoding="utf-8-sig") as stream:
            data = json.load(stream)
    except FileNotFoundError:
        return None
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ConfigurationError(f"配置文件读取失败（{type(exc).__name__}）") from exc
    if not isinstance(data, dict):
        raise ConfigurationError("配置文件顶层必须是 JSON 对象")
    return data


def _validated(cfg: dict) -> dict:
    for key in ("ssid", "dns_test_domain"):
        if not isinstance(cfg[key], str) or not cfg[key].strip():
            raise ConfigurationError(f"{key} 必须是非空字符串")
    if cfg["interface_guid"] is not None and not isinstance(cfg["interface_guid"], str):
        raise ConfigurationError("interface_guid 必须是字符串或 null")
    if not isinstance(cfg["fallback_ssid"], str):
        raise ConfigurationError("fallback_ssid 必须是字符串")
    for key in ("ssid", "fallback_ssid"):
        cfg[key] = cfg[key].strip()
        if len(cfg[key].encode("utf-8")) > 32:
            raise ConfigurationError(f"{key} 超过 32 字节")
    guid = (cfg["interface_guid"] or "").strip()
    if guid:
        try:
            cfg["interface_guid"] = "{" + str(uuid.UUID(guid)).upper() + "}"
        except ValueError as exc:
            raise ConfigurationError("interface_guid 格式无效") from exc
    else:
        cfg["interface_guid"] = ""
    if cfg["fallback_ssid"] and (cfg["ssid"] == cfg["fallback_ssid"] or not guid):
        raise ConfigurationError("双网切换需要两个不同的 SSID 和指定无线接口 GUID")
    for key in ("automatic_recovery", "enforce_ssid"):
        if not isinstance(cfg[key], bool):
            raise ConfigurationError(f"{key} 必须是布尔值")
    for key in ("targets", "dns_servers"):
        if not isinstance(cfg[key], list) or any(not isinstance(value, str) for value in cfg[key]):
            raise ConfigurationError(f"{key} 必须是字符串列表")
    for key in ("backoff", "log", "tray"):
        if not isinstance(cfg[key], dict):
            raise ConfigurationError(f"{key} 必须是 JSON 对象")
    for values, fields in (
        (cfg, ("check_interval", "failure_threshold", "probe_timeout")),
        (cfg["backoff"], ("initial", "max", "factor", "attempts", "cooldown")),
        (cfg["log"], ("max_bytes", "backup_count")),
    ):
        for key in fields:
            number = values[key]
            nonnegative = key == "backup_count"
            if (
                isinstance(number, bool) or not isinstance(number, (int, float))
                or (isinstance(number, float) and not math.isfinite(number))
                or number < 0 or (not nonnegative and number == 0)
            ):
                raise ConfigurationError(f"{key} 必须是有效的数值")
    return cfg


def load() -> dict:
    return _validated(_merge(DEFAULTS, _load_saved() or {}))


def save(cfg: dict) -> None:
    atomic_write_json(paths.config_path(), cfg)


def ensure() -> dict:
    saved = _load_saved()
    cfg = _validated(_merge(DEFAULTS, saved or {}))
    if saved is None:
        save(cfg)
    return cfg
