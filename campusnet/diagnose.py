"""诊断目标 WLAN 的关联、IPv4、网关、DNS 和公网连通性。"""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from enum import Enum

from . import events, ipcfg, policy, probe, wlan

# Bounded, reused workers. Each socket still gets the selected WLAN index and source IPv4.
_PROBES = ThreadPoolExecutor(max_workers=4, thread_name_prefix="wlan-probe")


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
    def check(target: str) -> probe.ProbeResult:
        host, _, port_s = target.partition(":")
        port = int(port_s) if port_s.isdigit() else 443
        return probe.tcp_probe(host, port, timeout, interface_index=interface_index, source_ip=source_ip)

    if not targets:
        return False, -1, "无可用探测目标"
    failures = []
    for target, result in probe.endpoint_results(targets, check):
        if result.ok:
            return True, result.latency_ms, f"{target} 可达"
        failures.append(f"{target} {result.detail}")
    return False, -1, "，".join(failures)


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
        if cfg.get("fallback_ssid") and cfg.get("interface_guid"):
            # The failover round performs one confirmed scan after the failure threshold.
            # A stale cached list must not suppress the round or authorize a connection.
            if state.connected:
                result.status = NetStatus.WRONG_SSID
                result.detail = f"当前连接 {state.ssid}，目标为 {target}"
            else:
                result.status = NetStatus.WIFI_DISCONNECTED
                result.detail = f"{adapter.name} 未连接，等待双网扫描确认可用网络"
                _record_auth_failure(result, target)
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
        result.evidence["dhcp_enabled"] = adapter.dhcp_enabled
        result.detail = f"{adapter.name} 已关联 {target}，尚无可用 IPv4 地址"
        if state.onex_enabled:
            _record_auth_failure(result, target)
        return result

    targets = list(cfg.get("targets", []))
    if not targets:
        result.detail = "未配置公网 TCP 探测目标"
        return result
    # The worker fills this per-call object. Publish only after the original WLAN and IP are confirmed.
    ping_details = {}
    gateway = (_PROBES.submit(probe.ping, result.gateway, source_ip=result.ipv4, details=ping_details)
               if result.gateway else None)
    dns = _PROBES.submit(_dns_probe, cfg, adapter, result.ipv4)
    result.internet_ok, result.latency_ms, detail = _internet_probe(
        targets, float(cfg.get("probe_timeout", 4)), interface_index=adapter.if_index, source_ip=result.ipv4,
    )
    https = None
    if not result.internet_ok:
        if cfg.get("_enforce_live_policy"):
            https = _PROBES.submit(probe.verify_https, adapter.if_index, result.ipv4)
        result.portal_url = _portal_probe(interface_index=adapter.if_index, source_ip=result.ipv4)
    result.gateway_ok = gateway.result() if gateway else None
    result.dns_ok = dns.result()
    if https:
        result.evidence["https_ok"] = https.result()

    current = wlan.query(target, state.interface_guid)
    current_adapter = ipcfg.wlan_adapter(state.interface_guid)
    if (
        current.error or not current.connected or current.ssid != target
        or current.interface_guid != state.interface_guid
        or current_adapter.if_index != adapter.if_index or result.ipv4 not in current_adapter.ipv4
    ):
        result.detail = "探测期间目标 WLAN 的连接或 IP 配置发生变化，结果作废"
        result.evidence.pop("https_ok", None)
        result.gateway_ok = result.dns_ok = result.internet_ok = None
        result.latency_ms = -1
        result.portal_url = ""
        return result

    if ping_details:
        result.evidence["gateway_ping"] = ping_details
    if result.internet_ok and result.dns_ok:
        result.status = NetStatus.OK
        result.detail = detail
    elif result.portal_url:
        result.status = NetStatus.PORTAL
        result.detail = "流量被重定向到认证门户"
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


def associated_https(sample: Diagnosis) -> bool | None:
    """Check HTTPS only while the same interface, association and IPv4 remain selected."""
    sample.evidence.pop("no_ipv4", None)
    if not sample.ssid or not sample.interface_guid:
        return None
    adapter = ipcfg.wlan_adapter(sample.interface_guid)
    if not adapter.found or not adapter.if_index or adapter.if_index != sample.evidence.get("if_index"):
        return None
    if not adapter.ipv4:
        current = wlan.query(sample.ssid, sample.interface_guid)
        confirmed = ipcfg.wlan_adapter(sample.interface_guid)
        if (not sample.ipv4 and current.connected and not current.error and current.ssid == sample.ssid
                and current.interface_guid == sample.interface_guid and confirmed.found
                and confirmed.if_index == adapter.if_index and not confirmed.ipv4):
            sample.evidence["no_ipv4"] = True
        return None
    if sample.ipv4 and sample.ipv4 not in adapter.ipv4:
        return None
    sample.ipv4 = sample.ipv4 or adapter.ipv4[0]
    if not _same_wlan(sample, sample.ssid):
        return None
    ok = probe.verify_https(adapter.if_index, sample.ipv4)
    return ok if _same_wlan(sample, sample.ssid) else None


def crosscheck_failure(result: Diagnosis, cfg: dict) -> None:
    """A failed TCP endpoint or single DNS test name alone must not force a switch."""
    if (result.status not in (NetStatus.UPSTREAM_DOWN, NetStatus.DNS_FAIL, NetStatus.LINK_FAIL, NetStatus.PORTAL,
                              NetStatus.NO_IP, NetStatus.AUTH_FAILED)
            or not result.ipv4 or not result.evidence.get("if_index") or result.ssid != cfg.get("ssid")):
        return
    verified = result.evidence.get("https_ok")
    if verified is None:
        verified = associated_https(result)
    result.evidence["https_ok"] = verified
    if verified and result.dns_ok is False:
        adapter = ipcfg.wlan_adapter(result.interface_guid)
        if adapter.if_index != result.evidence["if_index"] or result.ipv4 not in adapter.ipv4:
            verified = None
        else:
            result.dns_ok = _dns_probe({**cfg, "dns_test_domain": "example.com"}, adapter, result.ipv4)
            if not _same_wlan(result, result.ssid):
                verified = None
    if verified is None:
        result.status = NetStatus.UNKNOWN
        result.evidence["https_ok"] = None
        result.detail = "公网复核期间无线接口或 IPv4 发生变化"
    elif verified and result.dns_ok:
        result.status = NetStatus.OK
        result.portal_url = ""
        result.detail = "目标网卡的 DNS 和公网 HTTPS 复核通过"
    elif not verified and result.internet_ok and result.ssid == policy.PORTAL_SSID:
        _check_blocked_portal(result)


def _check_blocked_portal(result: Diagnosis) -> None:
    portal = _portal_probe(interface_index=result.evidence["if_index"], source_ip=result.ipv4)
    if not _same_wlan(result, result.ssid):
        result.status = NetStatus.UNKNOWN
        result.evidence["https_ok"] = None
        result.detail = "门户复核期间无线接口或 IPv4 发生变化"
    elif portal:
        result.status = NetStatus.PORTAL
        result.portal_url = portal
        result.detail = "公网 HTTPS 失败，检测到认证门户"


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
    elif ssid == policy.PORTAL_SSID and result.ssid == ssid and result.ipv4 and result.evidence.get("if_index"):
        _check_blocked_portal(result)
    return result.evidence["https_ok"]

