"""诊断目标 WLAN 的关联、IPv4、网关、DNS 和公网连通性。"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum

from . import events, ipcfg, probe, wlan


class NetStatus(str, Enum):
    OK = "ok"
    WIFI_DISCONNECTED = "wifi_disconnected"
    WRONG_SSID = "wrong_ssid"
    OFF_TARGET = "off_target"
    LINK_FAIL = "link_fail"
    AUTH_FAILED = "auth_failed"
    NO_IP = "no_ip"
    DNS_FAIL = "dns_fail"
    UPSTREAM_DOWN = "upstream_down"
    PORTAL = "portal"
    UNKNOWN = "unknown"


STATUS_TEXT = {
    NetStatus.OK: "网络正常",
    NetStatus.WIFI_DISCONNECTED: "Wi-Fi 未连接",
    NetStatus.WRONG_SSID: "未连接目标 Wi-Fi",
    NetStatus.OFF_TARGET: "已跳过目标网络",
    NetStatus.LINK_FAIL: "目标 WLAN 链路异常",
    NetStatus.AUTH_FAILED: "Windows 802.1X 认证失败",
    NetStatus.NO_IP: "未获取到 IP 地址",
    NetStatus.DNS_FAIL: "DNS 解析异常",
    NetStatus.UPSTREAM_DOWN: "公网可达性未验证",
    NetStatus.PORTAL: "检测到强制门户",
    NetStatus.UNKNOWN: "状态未知",
}


@dataclass
class Diagnosis:
    status: NetStatus = NetStatus.UNKNOWN
    detail: str = ""
    ssid: str = ""
    signal: int = 0
    interface_guid: str = ""
    interface_name: str = ""
    ipv4: str = ""
    gateway: str = ""
    dns_ok: bool | None = None
    gateway_ok: bool | None = None
    internet_ok: bool | None = None
    latency_ms: int = -1
    portal_url: str = ""
    evidence: dict = field(default_factory=dict)
    ts: float = field(default_factory=time.time)

    @property
    def text(self) -> str:
        return STATUS_TEXT.get(self.status, "状态未知")

    @property
    def healthy(self) -> bool:
        return self.status is NetStatus.OK


def _internet_probe(
    targets: list[str], timeout: float, *, interface_index: int, source_ip: str,
) -> tuple[bool, int, str]:
    failures = []
    for target in targets:
        host, _, port_s = target.partition(":")
        port = int(port_s) if port_s.isdigit() else 443
        result = probe.tcp_probe(host, port, timeout, interface_index=interface_index, source_ip=source_ip)
        if result.ok:
            return True, result.latency_ms, f"{target} 可达"
        failures.append(f"{target} {result.detail}")
    return False, -1, "，".join(failures) or "无可用探测目标"


def _dns_probe(cfg: dict, adapter: ipcfg.AdapterInfo, source_ip: str) -> bool:
    domain = cfg.get("dns_test_domain", "www.baidu.com")
    servers = adapter.dns or cfg.get("dns_servers", [])
    for server in servers[:2]:
        if probe.dns_query(server, domain, interface_index=adapter.if_index, source_ip=source_ip):
            return True
    return False


def _portal_probe(*, interface_index: int, source_ip: str) -> str:
    result = probe.http_probe(
        "204.79.197.203", "www.msftconnecttest.com", "/connecttest.txt", timeout=5,
        interface_index=interface_index, source_ip=source_ip,
    )
    if not result.ok:
        return ""
    if result.status == 200 and "Microsoft Connect Test" in result.body:
        return ""
    if result.status in (301, 302, 303, 307, 308) and result.location:
        return result.location
    for keyword in ("login", "认证", "portal", "srun", "eportal", "上网"):
        if keyword in result.body.lower() or keyword in result.location.lower():
            return result.location or "http://www.msftconnecttest.com/connecttest.txt"
    return ""


def _record_auth_failure(result: Diagnosis, target: str) -> None:
    event = events.recent_auth_failure(target, result.interface_guid)
    if not event:
        return
    result.status = NetStatus.AUTH_FAILED
    result.evidence["auth_record_id"] = event.record_id
    result.evidence["auth_credentials_rejected"] = event.credentials_rejected
    result.evidence["auth_error"] = event.error
    result.detail = f"Windows WLAN 事件 12013，记录 {event.record_id}"
    if event.error is not None:
        result.detail += f"，错误码 0x{event.error:X}"


def diagnose(cfg: dict) -> Diagnosis:
    result = Diagnosis()
    target = (cfg.get("ssid") or "").strip()
    if not target:
        result.detail = "未配置目标 SSID，跳过诊断"
        return result
    state = wlan.query(target, (cfg.get("interface_guid") or "").strip())
    result.ssid = state.ssid
    result.signal = state.signal
    result.evidence["onex"] = state.onex_enabled
    result.evidence["wlan_error"] = state.error
    if not state.available or state.error or not state.interface_guid:
        result.detail = state.error or "无法确定目标无线接口"
        return result

    adapter = ipcfg.wlan_adapter(state.interface_guid)
    if not adapter.found or not adapter.name or not adapter.if_index:
        result.detail = "无法通过 GUID 核实无线接口的 IP 配置"
        return result
    result.interface_guid = state.interface_guid
    result.interface_name = adapter.name
    result.evidence["if_index"] = adapter.if_index

    if not state.connected or state.ssid != target:
        if state.connected and not cfg.get("enforce_ssid", True):
            result.status = NetStatus.OFF_TARGET
            result.detail = f"当前连接 {state.ssid}，配置禁止切换至 {target}"
            return result
        visible = wlan.is_ssid_visible(target, adapter.name)
        if visible is None:
            result.detail = f"无法确认 {target} 在 {adapter.name} 上可见"
        elif not visible:
            result.status = NetStatus.OFF_TARGET
            result.detail = f"{adapter.name} 当前未发现 {target}，跳过守护"
        elif not state.connected:
            result.status = NetStatus.WIFI_DISCONNECTED
            result.detail = f"{adapter.name} 未连接，可见 {target}"
            _record_auth_failure(result, target)
        else:
            result.status = NetStatus.WRONG_SSID
            result.detail = f"当前连接 {state.ssid}，期望 {target}"
        return result

    result.gateway = adapter.gateway
    result.ipv4 = adapter.ipv4[0] if adapter.ipv4 else ""
    if not result.ipv4:
        result.status = NetStatus.NO_IP
        result.detail = f"{adapter.name} 已关联 {target}，尚无可用 IPv4 地址"
        if state.onex_enabled:
            _record_auth_failure(result, target)
        return result

    targets = list(cfg.get("targets", []))
    if not targets:
        result.detail = "未配置公网 TCP 探测目标"
        return result
    result.gateway_ok = probe.ping(result.gateway, source_ip=result.ipv4) if result.gateway else None
    result.dns_ok = _dns_probe(cfg, adapter, result.ipv4)
    result.internet_ok, result.latency_ms, detail = _internet_probe(
        targets, float(cfg.get("probe_timeout", 4)), interface_index=adapter.if_index, source_ip=result.ipv4,
    )
    if not result.internet_ok:
        result.portal_url = _portal_probe(interface_index=adapter.if_index, source_ip=result.ipv4)

    current = wlan.query(target, state.interface_guid)
    current_adapter = ipcfg.wlan_adapter(state.interface_guid)
    if (
        current.error or not current.connected or current.ssid != target
        or current.interface_guid != state.interface_guid
        or current_adapter.if_index != adapter.if_index or result.ipv4 not in current_adapter.ipv4
    ):
        result.detail = "探测期间目标 WLAN 的连接或 IP 配置发生变化，结果作废"
        result.gateway_ok = result.dns_ok = result.internet_ok = None
        result.latency_ms = -1
        result.portal_url = ""
        return result

    if result.internet_ok and result.dns_ok:
        result.status = NetStatus.OK
        result.detail = detail
    elif result.portal_url:
        result.status = NetStatus.PORTAL
        result.detail = f"流量被重定向到认证门户：{result.portal_url}"
    elif not result.internet_ok and not result.gateway and adapter.dhcp_enabled:
        result.status = NetStatus.NO_IP
        result.detail = "目标接口启用了 DHCP，已持有 IPv4，但没有 IPv4 默认网关"
    elif not (result.internet_ok or result.dns_ok or result.gateway_ok):
        result.status = NetStatus.LINK_FAIL
        result.detail = f"目标接口的网关、DNS 和公网 TCP 均未证实可达（{detail}）"
    elif not result.dns_ok:
        result.status = NetStatus.DNS_FAIL
        result.detail = f"目标接口的 DNS 无法解析 {cfg.get('dns_test_domain', 'www.baidu.com')}（{detail}）"
    else:
        result.status = NetStatus.UPSTREAM_DOWN
        result.detail = f"目标接口 DNS 查询成功，公网 TCP 探测失败（{detail}）"
    if state.onex_enabled and not result.internet_ok and not result.portal_url:
        _record_auth_failure(result, target)
    return result


def verify_public(result: Diagnosis, ssid: str) -> bool:
    """Require a successful HTTPS response while the diagnosed WLAN stays selected."""
    index = int(result.evidence.get("if_index", 0))
    if not result.healthy or not result.interface_guid or not probe.verify_https(index, result.ipv4):
        return False
    return _same_wlan(result, ssid)


def _same_wlan(result: Diagnosis, ssid: str) -> bool:
    index = result.evidence.get("if_index")
    current = wlan.query(ssid, result.interface_guid)
    adapter = ipcfg.wlan_adapter(result.interface_guid)
    return bool(
        current.connected and not current.error and current.ssid == ssid
        and current.interface_guid == result.interface_guid
        and adapter.if_index == index and result.ipv4 in adapter.ipv4
    )


def diagnose_https(result: Diagnosis, ssid: str) -> bool | None:
    """Check the case where TCP/DNS pass but the network still blocks HTTPS."""
    if not result.healthy:
        return None
    if verify_public(result, ssid):
        result.evidence["https_ok"] = True
        return True
    if not _same_wlan(result, ssid):
        result.status = NetStatus.UNKNOWN
        result.detail = "HTTPS 探测期间目标无线接口或 IPv4 已变化"
        return None
    result.evidence["https_ok"] = False
    result.status = NetStatus.UPSTREAM_DOWN
    result.detail = "目标 WLAN 的 TCP 和 DNS 可达，但公网 HTTPS 未通过复验"
    if result.evidence.get("onex"):
        _record_auth_failure(result, ssid)
    return False

