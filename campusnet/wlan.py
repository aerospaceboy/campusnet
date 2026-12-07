"""无线接口状态查询。

直接调用 wlanapi.dll，避免解析 netsh 的中文输出（语言环境变化即失效）。
仅读取状态，不做任何认证绕过。
"""

from __future__ import annotations

import ctypes
import uuid
from ctypes import wintypes
from dataclasses import dataclass
from xml.etree import ElementTree as ET

wlan_interface_state_connected = 1

WLAN_INTF_OPCODE_CURRENT_CONNECTION = 7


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

