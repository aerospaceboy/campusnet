"""通过 Windows 的现有无线配置，在指定 WLAN 接口内执行恢复。"""

from __future__ import annotations

import subprocess
import time
from dataclasses import dataclass

from . import ipcfg, wlan
from .util import run_hidden


@dataclass
class RemedyResult:
    ok: bool
    action: str
    detail: str = ""
    elapsed: float = 0.0


def _repair_adapter(state: wlan.WlanState, interface_guid: str) -> ipcfg.AdapterInfo | None:
    if state.error or not state.interface_guid or state.interface_guid != interface_guid:
        return None
    adapter = ipcfg.wlan_adapter(interface_guid)
    if not adapter.found or not adapter.if_index or not adapter.name.strip() or any(c in adapter.name for c in "*?"):
        return None
    return adapter


def _wait_connected(ssid: str, interface_guid: str, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        state = wlan.query(ssid, interface_guid)
        if state.connected and state.ssid == ssid:
            adapter = _repair_adapter(state, interface_guid)
            if adapter and adapter.ipv4:
                return True
        time.sleep(1)
    return False


def reconnect(
    ssid: str, timeout: float = 20.0, *, interface_guid: str, allow_switch: bool = True,
    only_disconnected: bool = False,
) -> RemedyResult:
    """仅在目标 SSID 对选定网卡可见时操作该网卡。"""
    start = time.monotonic()
    state = wlan.query(ssid, interface_guid)
    adapter = _repair_adapter(state, interface_guid)
    if not adapter:
        return RemedyResult(False, "reconnect", "无法确认目标无线网卡，跳过重连")
    if wlan.is_ssid_visible(ssid, adapter.name) is not True:
        return RemedyResult(False, "reconnect", f"无法确认 {ssid} 在 {adapter.name} 上可见，跳过重连")

    # 查询可能耗时。再次核对接口和连接状态后下发命令。
    state = wlan.query(ssid, interface_guid)
    current = _repair_adapter(state, interface_guid)
    if not current or current.name != adapter.name:
        return RemedyResult(False, "reconnect", "无线网卡在查询期间发生变化，跳过重连")
    if only_disconnected and state.connected:
        return RemedyResult(False, "reconnect", "无线接口已经关联，跳过重连")
    if not allow_switch and state.connected and state.ssid != ssid:
        return RemedyResult(False, "reconnect", f"{adapter.name} 正在使用 {state.ssid}，配置禁止切换")
    already_on_target = state.connected and state.ssid == ssid
    profile = state.profile if already_on_target and state.profile else ssid
    interface_arg = f"interface={adapter.name}"
    try:
        if already_on_target:
            run_hidden(["netsh", "wlan", "disconnect", interface_arg], timeout=10, check=True)
            time.sleep(1)
        run_hidden(
            ["netsh", "wlan", "connect", f"name={profile}", f"ssid={ssid}", interface_arg],
            timeout=15, check=True,
        )
        if _wait_connected(ssid, interface_guid, timeout):
            return RemedyResult(
                True, "reconnect", f"{adapter.name} 已连接 {ssid} 并持有 IPv4 地址", time.monotonic() - start,
            )
        return RemedyResult(
            False, "reconnect", f"{adapter.name} 连接 {ssid} 或等待 IPv4 超时", time.monotonic() - start,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return RemedyResult(False, "reconnect", f"{adapter.name}: {exc}", time.monotonic() - start)


def renew_ip(ssid: str, *, interface_guid: str, only_without_ipv4: bool = False) -> RemedyResult:
    """对已关联目标 SSID 且启用 DHCP 的无线网卡直接续约。"""
    start = time.monotonic()
    state = wlan.query(ssid, interface_guid)
    adapter = _repair_adapter(state, interface_guid)
    if not adapter or not state.connected or state.ssid != ssid:
        return RemedyResult(False, "renew_ip", "未确认无线网卡已连接目标 SSID，跳过 DHCP 续约")
    if not adapter.dhcp_enabled:
        return RemedyResult(False, "renew_ip", f"{adapter.name} 未启用 DHCP，跳过续约")
    if only_without_ipv4 and adapter.ipv4:
        return RemedyResult(False, "renew_ip", f"{adapter.name} 已有可用 IPv4 地址，跳过续约")
    try:
        run_hidden(["ipconfig", "/renew", adapter.name], timeout=40, check=True)
    except (OSError, subprocess.SubprocessError) as exc:
        return RemedyResult(False, "renew_ip", f"{adapter.name}: {exc}", time.monotonic() - start)

    state = wlan.query(ssid, interface_guid)
    current = _repair_adapter(state, interface_guid)
    ok = bool(current and state.connected and state.ssid == ssid and current.ipv4)
    detail = f"{adapter.name} 已请求 DHCP 续约，" + ("持有可用 IPv4 地址" if ok else "未确认可用 IPv4 地址")
    return RemedyResult(ok, "renew_ip", detail, time.monotonic() - start)


def is_admin() -> bool:
    import ctypes

    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False

