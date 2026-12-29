"""通过 Windows 的现有无线配置，在指定 WLAN 接口内执行恢复。"""

from __future__ import annotations

import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass

from . import ipcfg, wlan
from .util import run_hidden


@dataclass
class RemedyResult:
    ok: bool
    action: str
    detail: str = ""
    elapsed: float = 0.0
    reason: str = ""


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
    only_disconnected: bool = False, switch_from: tuple[str, ...] | None = None,
    permit_switch: Callable[[], bool] | None = None, reassociate: bool = False,
    confirm_source: Callable[[], bool] | None = None,
    scan: wlan.ScanResult | None = None,
    no_ip_if_index: int | None = None,
) -> RemedyResult:
    """仅在目标 SSID 对选定网卡可见时操作该网卡。"""
    start = time.monotonic()
    state = wlan.query(ssid, interface_guid)
    adapter = _repair_adapter(state, interface_guid)
    if not adapter:
        return RemedyResult(False, "reconnect", "无法确认目标无线网卡，跳过重连", reason="interface_unavailable")
    if only_disconnected and state.connected:
        return RemedyResult(False, "reconnect", "无线接口已经关联，跳过重连", reason="already_associated")
    if switch_from is not None:
        if state.connected and state.ssid == ssid and not reassociate:
            return RemedyResult(True, "reconnect", f"{adapter.name} 已关联 {ssid}", reason="already_associated")
        if state.connected and state.ssid not in switch_from:
            return RemedyResult(False, "reconnect", "无线接口已连接其他网络，跳过切换", reason="other_network")
        if permit_switch and not permit_switch():
            return RemedyResult(False, "reconnect", "双网切换已关闭", reason="disabled")
    if reassociate and state.connected and state.ssid == ssid:
        visible = True
    elif scan is not None:
        if scan.interface_guid != interface_guid or scan.status != "complete" or not scan.networks.get(ssid):
            return RemedyResult(False, "reconnect", "没有该网卡已确认的扫描结果", reason="visibility_unavailable")
        visible = scan.can_connect(ssid)
    elif switch_from is not None or only_disconnected:
        visible = wlan.scan_ssid_visible(ssid, interface_guid, adapter.name)
    else:
        visible = wlan.is_ssid_visible(ssid, adapter.name)
    if visible is not True:
        reason = "not_visible" if visible is False else "visibility_unavailable"
        return RemedyResult(False, "reconnect", f"无法确认 {ssid} 在 {adapter.name} 上可见，跳过重连", reason=reason)
    if confirm_source is not None and not confirm_source():
        return RemedyResult(False, "reconnect", "当前连接已变化或已能上网，跳过切换", reason="source_changed")

    # 查询可能耗时。再次核对接口和连接状态后下发命令。
    state = wlan.query(ssid, interface_guid)
    current = _repair_adapter(state, interface_guid)
    if not current or current.name != adapter.name or current.if_index != adapter.if_index:
        return RemedyResult(False, "reconnect", "无线网卡在查询期间发生变化，跳过重连", reason="source_changed")
    if confirm_source is not None and not state.connected:
        return RemedyResult(False, "reconnect", "自动连接已结束，跳过本次切换", reason="source_changed")
    if no_ip_if_index is not None and (
        not state.connected or not state.onex_enabled or current.if_index != no_ip_if_index
        or not current.dhcp_enabled or current.ipv4
    ):
        return RemedyResult(False, "reconnect", "复查后原网已取得地址或状态已改变", reason="source_changed")
    if switch_from is not None:
        if state.connected and state.ssid == ssid and not reassociate:
            return RemedyResult(True, "reconnect", f"{adapter.name} 已关联 {ssid}", reason="already_associated")
        if state.connected and state.ssid not in switch_from:
            return RemedyResult(False, "reconnect", "无线接口已连接其他网络，跳过切换", reason="other_network")
    if permit_switch and not permit_switch():
        return RemedyResult(False, "reconnect", "网络操作已取消", reason="disabled")
    if only_disconnected and state.connected:
        return RemedyResult(False, "reconnect", "无线接口已经关联，跳过重连", reason="already_associated")
    if not allow_switch and state.connected and state.ssid != ssid:
        return RemedyResult(False, "reconnect", "配置禁止切换当前连接", reason="other_network")
    already_on_target = state.connected and state.ssid == ssid
    profile = state.profile if already_on_target and state.profile else ssid
    interface_arg = f"interface={adapter.name}"
    try:
        if already_on_target:
            run_hidden(["netsh", "wlan", "disconnect", interface_arg], timeout=10, check=True)
            time.sleep(1)
            if reassociate:
                after = wlan.query(ssid, interface_guid)
                checked = _repair_adapter(after, interface_guid)
                if (not checked or checked.name != adapter.name or (after.connected and after.ssid != ssid)
                        or (permit_switch and not permit_switch())):
                    return RemedyResult(False, "reconnect", "重新接入前接口、网络或授权已变化", time.monotonic() - start)
                if after.connected:
                    ok = _wait_connected(ssid, interface_guid, timeout)
                    return RemedyResult(ok, "reconnect", "Windows 已重新关联目标无线网络", time.monotonic() - start)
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


def renew_ip(
    ssid: str, *, interface_guid: str, only_without_ipv4: bool = False,
    permit_renew: Callable[[], bool] | None = None,
) -> RemedyResult:
    """对已关联目标 SSID 且启用 DHCP 的无线网卡直接续约。"""
    start = time.monotonic()
    state = wlan.query(ssid, interface_guid)
    adapter = _repair_adapter(state, interface_guid)
    if not adapter or not state.connected or state.ssid != ssid:
        return RemedyResult(False, "renew_ip", "未确认无线网卡已连接目标 SSID，跳过 DHCP 续约", reason="source_changed")
    if not adapter.dhcp_enabled:
        return RemedyResult(False, "renew_ip", f"{adapter.name} 未启用 DHCP，跳过续约", reason="dhcp_disabled")
    if only_without_ipv4 and adapter.ipv4:
        return RemedyResult(False, "renew_ip", f"{adapter.name} 已有可用 IPv4 地址，跳过续约", reason="address_present")
    if permit_renew is not None:
        identity = (adapter.name, adapter.if_index)
        if not permit_renew():
            return RemedyResult(False, "renew_ip", "网络操作已取消", reason="disabled")
        state = wlan.query(ssid, interface_guid)
        current = _repair_adapter(state, interface_guid)
        if (not current or not state.connected or state.ssid != ssid or not current.dhcp_enabled
                or (current.name, current.if_index) != identity):
            return RemedyResult(False, "renew_ip", "无线接口或网络已变化，跳过续约", reason="source_changed")
        if only_without_ipv4 and current.ipv4:
            return RemedyResult(False, "renew_ip", "已获得可用 IPv4 地址，跳过续约", reason="address_present")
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

