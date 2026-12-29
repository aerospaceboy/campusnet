"""无线接口状态查询和指定接口的网络扫描。"""

from __future__ import annotations

import ctypes
import logging
import queue
import threading
import time
import uuid
from ctypes import wintypes
from dataclasses import asdict, dataclass
from xml.etree import ElementTree as ET

from . import journal

log = logging.getLogger("campusnet.wlan")
wlan_interface_state_connected = 1

WLAN_INTF_OPCODE_CURRENT_CONNECTION = 7
WLAN_NOTIFICATION_SOURCE_ACM = 0x00000008
ACM_SCAN_COMPLETE = 7
ACM_SCAN_FAIL = 8
_scan_lock = threading.Lock()


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class WLAN_INTERFACE_INFO(ctypes.Structure):
    _fields_ = [
        ("InterfaceGuid", GUID),
        ("strInterfaceDescription", wintypes.WCHAR * 256),
        ("isState", wintypes.DWORD),
    ]


class WLAN_INTERFACE_INFO_LIST(ctypes.Structure):
    _fields_ = [
        ("dwNumberOfItems", wintypes.DWORD),
        ("dwIndex", wintypes.DWORD),
        ("InterfaceInfo", WLAN_INTERFACE_INFO * 1),
    ]


class DOT11_SSID(ctypes.Structure):
    _fields_ = [("uSSIDLength", wintypes.ULONG), ("ucSSID", ctypes.c_ubyte * 32)]


class WLAN_NOTIFICATION_DATA(ctypes.Structure):
    _fields_ = [
        ("NotificationSource", wintypes.DWORD),
        ("NotificationCode", wintypes.DWORD),
        ("InterfaceGuid", GUID),
        ("dwDataSize", wintypes.DWORD),
        ("pData", ctypes.c_void_p),
    ]


WLAN_NOTIFICATION_CALLBACK = ctypes.WINFUNCTYPE(None, ctypes.POINTER(WLAN_NOTIFICATION_DATA), ctypes.c_void_p)


class WLAN_AVAILABLE_NETWORK(ctypes.Structure):
    _fields_ = [
        ("strProfileName", wintypes.WCHAR * 256),
        ("dot11Ssid", DOT11_SSID),
        ("dot11BssType", wintypes.DWORD),
        ("uNumberOfBssids", wintypes.ULONG),
        ("bNetworkConnectable", wintypes.BOOL),
        ("wlanNotConnectableReason", wintypes.DWORD),
        ("uNumberOfPhyTypes", wintypes.ULONG),
        ("dot11PhyTypes", wintypes.DWORD * 8),
        ("bMorePhyTypes", wintypes.BOOL),
        ("wlanSignalQuality", wintypes.ULONG),
        ("bSecurityEnabled", wintypes.BOOL),
        ("dot11DefaultAuthAlgorithm", wintypes.DWORD),
        ("dot11DefaultCipherAlgorithm", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("dwReserved", wintypes.DWORD),
    ]


class WLAN_AVAILABLE_NETWORK_LIST(ctypes.Structure):
    _fields_ = [
        ("dwNumberOfItems", wintypes.DWORD),
        ("dwIndex", wintypes.DWORD),
        ("Network", WLAN_AVAILABLE_NETWORK * 1),
    ]


class WLAN_ASSOCIATION_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("dot11Ssid", DOT11_SSID),
        ("dot11BssType", wintypes.DWORD),
        ("dot11Bssid", ctypes.c_ubyte * 6),
        ("dot11PhyType", wintypes.DWORD),
        ("dot11PhyIndex", wintypes.ULONG),
        ("wlanSignalQuality", wintypes.ULONG),
        ("ulRxRate", wintypes.ULONG),
        ("ulTxRate", wintypes.ULONG),
    ]


class WLAN_SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("bSecurityEnabled", wintypes.BOOL),
        ("bOneXEnabled", wintypes.BOOL),
        ("dot11AuthAlgorithm", wintypes.DWORD),
        ("dot11CipherAlgorithm", wintypes.DWORD),
    ]


class WLAN_CONNECTION_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("isState", wintypes.DWORD),
        ("wlanConnectionMode", wintypes.DWORD),
        ("strProfileName", wintypes.WCHAR * 256),
        ("wlanAssociationAttributes", WLAN_ASSOCIATION_ATTRIBUTES),
        ("wlanSecurityAttributes", WLAN_SECURITY_ATTRIBUTES),
    ]


try:
    _wlan = ctypes.WinDLL("wlanapi", use_last_error=True)
except OSError:
    _wlan = None
else:
    _wlan.WlanOpenHandle.argtypes = [wintypes.DWORD, ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.HANDLE)]
    _wlan.WlanOpenHandle.restype = wintypes.DWORD
    _wlan.WlanCloseHandle.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
    _wlan.WlanCloseHandle.restype = wintypes.DWORD
    _wlan.WlanEnumInterfaces.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(ctypes.POINTER(WLAN_INTERFACE_INFO_LIST))]
    _wlan.WlanEnumInterfaces.restype = wintypes.DWORD
    _wlan.WlanQueryInterface.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(GUID),
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.DWORD),
    ]
    _wlan.WlanQueryInterface.restype = wintypes.DWORD
    _wlan.WlanFreeMemory.argtypes = [ctypes.c_void_p]
    _wlan.WlanFreeMemory.restype = None
    _wlan.WlanGetProfile.argtypes = [
        wintypes.HANDLE, ctypes.POINTER(GUID), wintypes.LPCWSTR, ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD),
    ]
    _wlan.WlanGetProfile.restype = wintypes.DWORD
    _wlan.WlanScan.argtypes = [wintypes.HANDLE, ctypes.POINTER(GUID), ctypes.POINTER(DOT11_SSID),
                               ctypes.c_void_p, ctypes.c_void_p]
    _wlan.WlanScan.restype = wintypes.DWORD
    _wlan.WlanRegisterNotification.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, wintypes.BOOL, WLAN_NOTIFICATION_CALLBACK,
        ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD),
    ]
    _wlan.WlanRegisterNotification.restype = wintypes.DWORD
    _wlan.WlanGetAvailableNetworkList.argtypes = [
        wintypes.HANDLE, ctypes.POINTER(GUID), wintypes.DWORD, ctypes.c_void_p,
        ctypes.POINTER(ctypes.POINTER(WLAN_AVAILABLE_NETWORK_LIST)),
    ]
    _wlan.WlanGetAvailableNetworkList.restype = wintypes.DWORD


@dataclass
class WlanState:
    available: bool = False
    connected: bool = False
    ssid: str = ""
    bssid: str = ""
    signal: int = 0
    onex_enabled: bool = False
    profile: str = ""
    interface_desc: str = ""
    interface_guid: str = ""
    error: str = ""


def _guid_to_str(g: GUID) -> str:
    d4 = "".join(f"{b:02X}" for b in g.Data4)
    return f"{{{g.Data1:08X}-{g.Data2:04X}-{g.Data3:04X}-{d4[:4]}-{d4[4:]}}}"


def _connection_state(handle, info: WLAN_INTERFACE_INFO) -> WlanState:
    state = WlanState(
        available=True,
        connected=info.isState == wlan_interface_state_connected,
        interface_desc=info.strInterfaceDescription,
        interface_guid=_guid_to_str(info.InterfaceGuid),
    )
    if not state.connected:
        if info.isState != 4:  # wlan_interface_state_disconnected
            state.error = f"无线接口尚未就绪（WLAN state={info.isState}）"
        return state

    size = wintypes.DWORD()
    p_data = ctypes.c_void_p()
    rc = _wlan.WlanQueryInterface(
        handle,
        ctypes.byref(info.InterfaceGuid),
        WLAN_INTF_OPCODE_CURRENT_CONNECTION,
        None,
        ctypes.byref(size),
        ctypes.byref(p_data),
        None,
    )
    if rc != 0:
        state.error = f"WlanQueryInterface={rc}"
        return state

    try:
        attrs = ctypes.cast(p_data, ctypes.POINTER(WLAN_CONNECTION_ATTRIBUTES)).contents
        ssid_len = min(attrs.wlanAssociationAttributes.dot11Ssid.uSSIDLength, 32)
        raw = bytes(attrs.wlanAssociationAttributes.dot11Ssid.ucSSID[:ssid_len])
        state.ssid = raw.decode("utf-8", errors="replace")
        state.bssid = ":".join(f"{b:02x}" for b in attrs.wlanAssociationAttributes.dot11Bssid)
        state.signal = int(attrs.wlanAssociationAttributes.wlanSignalQuality)
        state.onex_enabled = bool(attrs.wlanSecurityAttributes.bOneXEnabled)
        state.profile = attrs.strProfileName or ""
        state.connected = attrs.isState == wlan_interface_state_connected
    finally:
        _wlan.WlanFreeMemory(p_data)
    return state


def query(ssid: str = "", interface_guid: str = "") -> WlanState:
    """按明确的 GUID、唯一无线接口或唯一已连接目标的接口选择 WLAN。"""
    if _wlan is None:
        return WlanState(error="Windows WLAN API 不可用")
    handle = wintypes.HANDLE()
    negotiated = wintypes.DWORD()
    rc = _wlan.WlanOpenHandle(2, None, ctypes.byref(negotiated), ctypes.byref(handle))
    if rc != 0:
        return WlanState(error=f"WlanOpenHandle={rc}")

    try:
        p_list = ctypes.POINTER(WLAN_INTERFACE_INFO_LIST)()
        rc = _wlan.WlanEnumInterfaces(handle, None, ctypes.byref(p_list))
        if rc != 0:
            return WlanState(error=f"WlanEnumInterfaces={rc}")
        try:
            info_list = p_list.contents
            count = info_list.dwNumberOfItems
            if count == 0:
                return WlanState(error="无无线接口")
            interfaces = ctypes.cast(
                ctypes.byref(info_list, WLAN_INTERFACE_INFO_LIST.InterfaceInfo.offset),
                ctypes.POINTER(WLAN_INTERFACE_INFO * count),
            ).contents
            if interface_guid:
                guid = interface_guid.strip("{}").casefold()
                for info in interfaces:
                    if _guid_to_str(info.InterfaceGuid).strip("{}").casefold() == guid:
                        return _connection_state(handle, info)
                return WlanState(available=True, error="未找到配置指定的无线接口 GUID")
            if count == 1:
                return _connection_state(handle, interfaces[0])
            matches = [
                state for info in interfaces
                if (state := _connection_state(handle, info)).connected and not state.error
                and ssid and state.ssid == ssid
            ]
            if len(matches) == 1:
                return matches[0]
            return WlanState(available=True, error="无法唯一确定目标无线接口，请设置 interface_guid")
        finally:
            _wlan.WlanFreeMemory(p_list)
    finally:
        _wlan.WlanCloseHandle(handle, None)


def is_ssid_visible(ssid: str, interface_name: str, timeout: int = 20) -> bool | None:
    """查询指定接口的网络列表。None 表示查询失败。"""
    from .util import run_hidden

    if not ssid or not interface_name:
        return None
    try:
        out = run_hidden(
            ["netsh", "wlan", "show", "networks", f"interface={interface_name}"],
            timeout=timeout,
            check=True,
        )
    except Exception:
        return None
    for line in out.splitlines():
        label, _, name = line.strip().partition(":")
        if label.upper().startswith("SSID ") and name.strip() == ssid:
            return True
    return False


@dataclass(frozen=True)
class ScannedNetwork:
    visible: bool = False
    connectable: bool = False
    signal: int | None = None
    access_points: int = 0
    reason_code: int | None = None


@dataclass
class ScanResult:
    interface_guid: str
    status: str
    networks: dict[str, ScannedNetwork | None]
    error_code: int | None = None
    notification_code: int | None = None
    network_count: int | None = None
    started_ts: float = 0
    duration_s: float = 0
    scan_id: str = ""

    def can_connect(self, ssid: str) -> bool:
        network = self.networks.get(ssid)
        return bool(self.status == "complete" and network and network.visible and network.connectable)


def _read_scan(handle, guid: GUID, result: ScanResult) -> None:
    data = ctypes.POINTER(WLAN_AVAILABLE_NETWORK_LIST)()
    rc = _wlan.WlanGetAvailableNetworkList(handle, ctypes.byref(guid), 0, None, ctypes.byref(data))
    if rc or not data:
        result.status, result.error_code = "list_error", rc or None
        return
    try:
        count = data.contents.dwNumberOfItems
        entries = ctypes.cast(
            ctypes.byref(data.contents, WLAN_AVAILABLE_NETWORK_LIST.Network.offset),
            ctypes.POINTER(WLAN_AVAILABLE_NETWORK * count),
        ).contents
        targets = {name.encode("utf-8"): name for name in result.networks}
        results = {name: ScannedNetwork() for name in targets.values()}
        seen = set()
        for entry in entries:
            ssid = entry.dot11Ssid
            if not entry.uNumberOfBssids or not 1 <= ssid.uSSIDLength <= 32:
                continue
            raw = bytes(ssid.ucSSID[:ssid.uSSIDLength])
            seen.add(raw)
            if raw not in targets:
                continue
            name = targets[raw]
            candidate = ScannedNetwork(
                visible=True, connectable=bool(entry.bNetworkConnectable),
                signal=entry.wlanSignalQuality, access_points=entry.uNumberOfBssids,
                reason_code=None if entry.bNetworkConnectable else entry.wlanNotConnectableReason,
            )
            # Windows can list the same SSID once for each compatible profile.
            previous = results[name]
            if not previous.visible or (candidate.connectable, candidate.signal) > (previous.connectable, previous.signal):
                results[name] = candidate
        result.networks = results
        result.network_count = len(seen)
        result.status = "complete"
    finally:
        _wlan.WlanFreeMemory(data)


def _scan_once(guid: GUID, result: ScanResult, timeout: float) -> None:
    if _wlan is None:
        result.status = "api_unavailable"
        return
    terminal = queue.Queue(maxsize=1)
    requested = False

    @WLAN_NOTIFICATION_CALLBACK
    def on_notification(pointer, context):
        if not requested or not pointer:
            return
        data = pointer.contents
        code = data.NotificationCode
        if (data.NotificationSource != WLAN_NOTIFICATION_SOURCE_ACM or code not in (ACM_SCAN_COMPLETE, ACM_SCAN_FAIL)
                or bytes(data.InterfaceGuid) != bytes(guid)):
            return
        reason = None
        if code == ACM_SCAN_FAIL and data.pData and data.dwDataSize >= ctypes.sizeof(wintypes.DWORD):
            reason = wintypes.DWORD.from_address(data.pData).value
        try:
            terminal.put_nowait((code, reason))
        except queue.Full:
            pass

    handle, negotiated = wintypes.HANDLE(), wintypes.DWORD()
    rc = _wlan.WlanOpenHandle(2, None, ctypes.byref(negotiated), ctypes.byref(handle))
    if rc:
        result.status, result.error_code = "open_error", rc
        return
    try:
        rc = _wlan.WlanRegisterNotification(handle, WLAN_NOTIFICATION_SOURCE_ACM, False, on_notification, None, None, None)
        if rc:
            result.status, result.error_code = "register_error", rc
            return
        try:
            requested = True
            # A single undirected scan gives both targets the same discovery window.
            rc = _wlan.WlanScan(handle, ctypes.byref(guid), None, None, None)
            if rc:
                result.status, result.error_code = "request_error", rc
                return
            try:
                code, reason = terminal.get(timeout=timeout)
            except queue.Empty:
                result.status = "timeout"
                return
            result.notification_code = code
            if code == ACM_SCAN_FAIL:
                result.status, result.error_code = "scan_failed", reason
                return
            _read_scan(handle, guid, result)
        finally:
            # Unregister outside the callback. Keep its Python reference until the handle closes.
            requested = False
            _wlan.WlanRegisterNotification(handle, 0, False, WLAN_NOTIFICATION_CALLBACK(), None, None, None)
    finally:
        _wlan.WlanCloseHandle(handle, None)


def scan_networks(
    interface_guid: str, ssids: tuple[str, ...], *, timeout: float = 8.0,
    run_id: str = "standalone", incident_id: str | None = None,
) -> ScanResult:
    """Wait for Windows to confirm a scan on this GUID, then archive only the requested SSIDs."""
    result = ScanResult(interface_guid, "pending", dict.fromkeys(ssids), started_ts=time.time(), scan_id=uuid.uuid4().hex)
    start = time.monotonic()
    try:
        guid = GUID.from_buffer_copy(uuid.UUID(interface_guid).bytes_le)
        if not ssids or any(not 1 <= len(name.encode("utf-8")) <= 32 for name in ssids) or timeout <= 0:
            raise ValueError("invalid WLAN scan parameters")
        with _scan_lock:
            _scan_once(guid, result, timeout)
    except ValueError:
        result.status = "invalid_request"
    except OSError as exc:
        result.status, result.error_code = "api_error", getattr(exc, "winerror", None) or exc.errno
    result.duration_s = round(time.monotonic() - start, 3)
    entry = {**asdict(result), "incident": incident_id, "time": result.started_ts}
    journal.record("wlan_scan", run_id, **entry)
    try:
        journal.archive("wlan-scans", {"kind": "wlan_scan", "run": run_id, **entry})
    except OSError:
        log.exception("无法追加无线扫描归档，扫描结果已写入滚动日志")
    return result


def scan_ssid_visible(ssid: str, interface_guid: str, interface_name: str) -> bool | None:
    """Compatibility entry point for callers checking a single network."""
    if not interface_name:
        return None
    result = scan_networks(interface_guid, (ssid,))
    return result.can_connect(ssid) if result.status == "complete" else None


def profile_audit(interface_guid: str, profile_name: str) -> dict:
    """Request only ordinary profile XML and return an allowlist of non-secret fields."""
    if _wlan is None:
        return {"error": "wlan_api_unavailable"}
    guid = GUID.from_buffer_copy(uuid.UUID(interface_guid).bytes_le)
    handle, negotiated = wintypes.HANDLE(), wintypes.DWORD()
    rc = _wlan.WlanOpenHandle(2, None, ctypes.byref(negotiated), ctypes.byref(handle))
    if rc:
        return {"error": f"WlanOpenHandle={rc}"}
    xml = ctypes.c_void_p()
    flags = wintypes.DWORD(0)  # Do not request plaintext key material.
    access = wintypes.DWORD()
    try:
        rc = _wlan.WlanGetProfile(
            handle, ctypes.byref(guid), profile_name, None, ctypes.byref(xml), ctypes.byref(flags), ctypes.byref(access),
        )
        if rc:
            return {"error": f"WlanGetProfile={rc}"}
        root = ET.fromstring(ctypes.wstring_at(xml))
        fields = {}
        for node in root.iter():
            fields.setdefault(node.tag.rsplit("}", 1)[-1], []).append((node.text or "").strip())
        allowlist = (
            "connectionMode", "authentication", "encryption", "useOneX", "authMode",
            "cacheUserData", "UseWinLogonCredentials", "PerformServerValidation", "FastReconnect",
            "enableRandomization",
        )
        result = {key: fields[key][0] for key in allowlist if key in fields}
        result["eap_types"] = sorted({int(value) for value in fields.get("Type", []) if value.isascii() and value.isdigit()})
        result["cache_user_data_explicit"] = "cacheUserData" in fields
        result["trusted_root_count"] = sum(bool(value) for value in fields.get("TrustedRootCA", []))
        result["server_name_configured"] = any(fields.get("ServerNames", []))
        return result
    except ET.ParseError:
        return {"error": "invalid_profile_xml"}
    finally:
        if xml:
            _wlan.WlanFreeMemory(xml)
        _wlan.WlanCloseHandle(handle, None)


def open_profile_with_stable_mac(interface_guid: str, ssid: str) -> bool:
    profile = profile_audit(interface_guid, ssid)
    return (profile.get("authentication", "").casefold() == "open"
            and profile.get("enableRandomization", "").casefold() not in ("true", "1"))

