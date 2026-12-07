"""IPv4 配置查询：地址、网关、DNS、网卡状态。

用 iphlpapi 而非解析 ipconfig，保证中英文系统一致。
"""

from __future__ import annotations

import ctypes
import socket
from ctypes import wintypes
from dataclasses import dataclass, field

AF_UNSPEC = 0
AF_INET = 2
GAA_FLAG_SKIP_ANYCAST = 0x0002
GAA_FLAG_SKIP_MULTICAST = 0x0004
GAA_FLAG_INCLUDE_ALL_INTERFACES = 0x0100
IP_ADAPTER_DHCP_ENABLED = 0x0004
ERROR_BUFFER_OVERFLOW = 111
IF_OPER_STATUS_UP = 1


class SOCKET_ADDRESS(ctypes.Structure):
    _fields_ = [("lpSockaddr", ctypes.c_void_p), ("iSockaddrLength", ctypes.c_int)]


class IP_ADAPTER_UNICAST_ADDRESS(ctypes.Structure):
    pass


IP_ADAPTER_UNICAST_ADDRESS._fields_ = [
    ("Length", wintypes.ULONG),
    ("Flags", wintypes.DWORD),
    ("Next", ctypes.POINTER(IP_ADAPTER_UNICAST_ADDRESS)),
    ("Address", SOCKET_ADDRESS),
    ("PrefixOrigin", ctypes.c_int),
    ("SuffixOrigin", ctypes.c_int),
    ("DadState", ctypes.c_int),
    ("ValidLifetime", wintypes.ULONG),
    ("PreferredLifetime", wintypes.ULONG),
    ("LeaseLifetime", wintypes.ULONG),
    ("OnLinkPrefixLength", ctypes.c_ubyte),
]


class IP_ADAPTER_DNS_SERVER_ADDRESS(ctypes.Structure):
    pass


IP_ADAPTER_DNS_SERVER_ADDRESS._fields_ = [
    ("Length", wintypes.ULONG),
    ("Reserved", wintypes.DWORD),
    ("Next", ctypes.POINTER(IP_ADAPTER_DNS_SERVER_ADDRESS)),
    ("Address", SOCKET_ADDRESS),
]


class IP_ADAPTER_ADDRESSES(ctypes.Structure):
    pass


IP_ADAPTER_ADDRESSES._fields_ = [
    ("Length", wintypes.ULONG),
    ("IfIndex", wintypes.DWORD),
    ("Next", ctypes.POINTER(IP_ADAPTER_ADDRESSES)),
    ("AdapterName", ctypes.c_char_p),
    ("FirstUnicastAddress", ctypes.POINTER(IP_ADAPTER_UNICAST_ADDRESS)),
    ("FirstAnycastAddress", ctypes.c_void_p),
    ("FirstMulticastAddress", ctypes.c_void_p),
    ("FirstDnsServerAddress", ctypes.POINTER(IP_ADAPTER_DNS_SERVER_ADDRESS)),
    ("DnsSuffix", wintypes.LPWSTR),
    ("Description", wintypes.LPWSTR),
    ("FriendlyName", wintypes.LPWSTR),
    ("PhysicalAddress", ctypes.c_ubyte * 8),
    ("PhysicalAddressLength", wintypes.ULONG),
    ("Flags", wintypes.ULONG),
    ("Mtu", wintypes.ULONG),
    ("IfType", wintypes.DWORD),
    ("OperStatus", ctypes.c_int),
]


class MIB_IPFORWARDROW(ctypes.Structure):
    _fields_ = [(name, wintypes.DWORD) for name in (
        "dwForwardDest", "dwForwardMask", "dwForwardPolicy", "dwForwardNextHop",
        "dwForwardIfIndex", "dwForwardType", "dwForwardProto", "dwForwardAge",
        "dwForwardNextHopAS", "dwForwardMetric1", "dwForwardMetric2",
        "dwForwardMetric3", "dwForwardMetric4", "dwForwardMetric5",
    )]


class MIB_IPFORWARDTABLE(ctypes.Structure):
    _fields_ = [("dwNumEntries", wintypes.DWORD), ("table", MIB_IPFORWARDROW * 1)]


_iphlp = ctypes.WinDLL("iphlpapi", use_last_error=True)
_iphlp.GetAdaptersAddresses.argtypes = [
    wintypes.ULONG, wintypes.ULONG, ctypes.c_void_p,
    ctypes.POINTER(IP_ADAPTER_ADDRESSES), ctypes.POINTER(wintypes.ULONG),
]
_iphlp.GetAdaptersAddresses.restype = wintypes.ULONG
_iphlp.GetIpForwardTable.argtypes = [ctypes.POINTER(MIB_IPFORWARDTABLE), ctypes.POINTER(wintypes.ULONG), wintypes.BOOL]
_iphlp.GetIpForwardTable.restype = wintypes.DWORD


def _sockaddr_to_ip(sa: SOCKET_ADDRESS) -> str:
    if not sa.lpSockaddr or sa.iSockaddrLength < 8:
        return ""
    raw = ctypes.string_at(sa.lpSockaddr, sa.iSockaddrLength)
    if len(raw) < 8:
        return ""
    family = int.from_bytes(raw[0:2], "little")
    if family != AF_INET:
        return ""
    return socket.inet_ntoa(raw[4:8])


@dataclass
class AdapterInfo:
    found: bool = False
    name: str = ""
    description: str = ""
    if_index: int = 0
    oper_up: bool = False
    dhcp_enabled: bool = False
    ipv4: list[str] = field(default_factory=list)
    dns: list[str] = field(default_factory=list)
    gateway: str = ""


def _get_adapters() -> list[IP_ADAPTER_ADDRESSES]:
    size = wintypes.ULONG(16 * 1024)
    flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_INCLUDE_ALL_INTERFACES
    for _ in range(3):
        buf = ctypes.create_string_buffer(size.value)
        p = ctypes.cast(buf, ctypes.POINTER(IP_ADAPTER_ADDRESSES))
        rc = _iphlp.GetAdaptersAddresses(AF_UNSPEC, flags, None, p, ctypes.byref(size))
        if rc == 0:
            out = []
            cur = p
            while cur:
                out.append(cur.contents)
                cur = cur.contents.Next
            return out
        if rc != ERROR_BUFFER_OVERFLOW:
            return []
    return []


def _default_gateway(if_index: int) -> str:
    size = wintypes.ULONG(0)
    _iphlp.GetIpForwardTable(None, ctypes.byref(size), False)
    if size.value == 0:
        return ""
    buf = ctypes.create_string_buffer(size.value)
    table = ctypes.cast(buf, ctypes.POINTER(MIB_IPFORWARDTABLE))
    if _iphlp.GetIpForwardTable(table, ctypes.byref(size), False) != 0:
        return ""
    n = table.contents.dwNumEntries
    rows = ctypes.cast(
        ctypes.byref(table.contents, MIB_IPFORWARDTABLE.table.offset),
        ctypes.POINTER(MIB_IPFORWARDROW * n),
    ).contents
    candidates = [
        row for row in rows
        if row.dwForwardDest == 0 and row.dwForwardMask == 0
        and row.dwForwardIfIndex == if_index and row.dwForwardNextHop
    ]
    if not candidates:
        return ""
    row = min(candidates, key=lambda route: route.dwForwardMetric1)
    return socket.inet_ntoa(row.dwForwardNextHop.to_bytes(4, "little"))


def wlan_adapter(interface_guid: str) -> AdapterInfo:
    """通过 Native Wi-Fi 接口 GUID 精确查找同一网卡。"""
    info = AdapterInfo()
    guid = interface_guid.strip("{}").casefold().encode("ascii", errors="replace")
    if not guid:
        return info
    target = next(
        (a for a in _get_adapters() if (a.AdapterName or b"").strip(b"{}").lower() == guid),
        None,
    )
    if target is None:
        return info

    info.found = True
    info.name = target.FriendlyName or ""
    info.description = target.Description or ""
    info.if_index = int(target.IfIndex)
    info.oper_up = target.OperStatus == IF_OPER_STATUS_UP
    info.dhcp_enabled = bool(target.Flags & IP_ADAPTER_DHCP_ENABLED)

    u = target.FirstUnicastAddress
    while u:
        ip = _sockaddr_to_ip(u.contents.Address)
        if ip and not ip.startswith("169.254."):
            info.ipv4.append(ip)
        u = u.contents.Next

    d = target.FirstDnsServerAddress
    while d:
        ip = _sockaddr_to_ip(d.contents.Address)
        if ip:
            info.dns.append(ip)
        d = d.contents.Next

    info.gateway = _default_gateway(info.if_index)
    return info
