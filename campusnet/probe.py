"""通过指定 WLAN 的 IPv4 链路探测 TCP、HTTP、DNS 和网关。"""

from __future__ import annotations

import ctypes
import http.client
import ipaddress
import json
import random
import socket
import ssl
import struct
import time
from collections.abc import Callable, Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed, wait
from dataclasses import dataclass
from typing import TypeVar
from ctypes import wintypes

_IP_UNICAST_IF = 31  # Windows ws2ipdef.h；接口索引使用网络字节序
_HTTPS_TARGETS = (
    ("223.5.5.5", "dns.alidns.com", "/resolve"),
    ("1.12.12.12", "doh.pub", "/dns-query"),
)
# Keep endpoint work independent of the diagnostic workers waiting for HTTPS.
_ENDPOINTS = ThreadPoolExecutor(max_workers=4, thread_name_prefix="wlan-endpoint")
_PRIMARY_GRACE_S = 0.25
_Target = TypeVar("_Target")
_Result = TypeVar("_Result")
_icmp = ctypes.WinDLL("iphlpapi", use_last_error=True)
_icmp.IcmpCreateFile.argtypes = []
_icmp.IcmpCreateFile.restype = wintypes.HANDLE
_icmp.IcmpCloseHandle.argtypes = [wintypes.HANDLE]
_icmp.IcmpCloseHandle.restype = wintypes.BOOL
_icmp.IcmpSendEcho2Ex.argtypes = [
    wintypes.HANDLE, wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
    wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.WORD,
    ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
]
_icmp.IcmpSendEcho2Ex.restype = wintypes.DWORD


def _bind_ipv4(sock: socket.socket, interface_index: int, source_ip: str) -> None:
    if interface_index <= 0 or not source_ip:
        raise OSError("缺少无线接口索引或 IPv4 源地址")
    sock.setsockopt(socket.IPPROTO_IP, _IP_UNICAST_IF, struct.pack("!I", interface_index))
    sock.bind((source_ip, 0))


def endpoint_results(targets: Sequence[_Target], check: Callable[[_Target], _Result]) -> Iterator[tuple[_Target, _Result]]:
    """Keep the fast path to one endpoint. Start backups if the first one stalls or fails."""
    if not targets:
        return
    if len(targets) == 1:
        yield targets[0], check(targets[0])
        return
    first = _ENDPOINTS.submit(check, targets[0])
    jobs = {first: targets[0]}
    try:
        done, _ = wait(jobs, timeout=_PRIMARY_GRACE_S)
        if done:
            # The caller stops consuming on success, before any backup is scheduled.
            yield jobs.pop(first), first.result()
        for target in targets[1:]:
            jobs[_ENDPOINTS.submit(check, target)] = target
        for job in as_completed(jobs):
            yield jobs[job], job.result()
    finally:
        for job in jobs:
            job.cancel()


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("HTTPS probe timed out")
    return remaining


def _https_response(address: str, host: str, path: str, interface_index: int, source_ip: str, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(_remaining(deadline))
            _bind_ipv4(sock, interface_index, source_ip)
            sock.connect((address, 443))
            context = ssl.create_default_context()
            sock.settimeout(_remaining(deadline))
            with context.wrap_socket(sock, server_hostname=host) as tls:
                tls.settimeout(_remaining(deadline))
                tls.sendall((
                    f"GET {path}?name=example.com&type=A HTTP/1.1\r\nHost: {host}\r\n"
                    "Accept: application/dns-json\r\nConnection: close\r\n\r\n"
                ).encode("ascii"))
                with http.client.HTTPResponse(tls) as response:
                    tls.settimeout(_remaining(deadline))
                    response.begin()
                    if response.status != 200:
                        return False
                    tls.settimeout(_remaining(deadline))
                    body = json.loads(response.read(4096))
                    return (time.monotonic() <= deadline and body.get("Status") == 0
                            and any(item.get("type") == 1 for item in body.get("Answer", [])))
    except (OSError, ValueError, AttributeError, TypeError, http.client.HTTPException):
        return False


def verify_https(interface_index: int, source_ip: str, timeout: float = 3.0) -> bool:
    """Verify a public HTTPS response with normal certificate and hostname validation."""
    def check(target: tuple[str, str, str]) -> bool:
        return _https_response(*target, interface_index, source_ip, timeout)

    return any(ok for _, ok in endpoint_results(_HTTPS_TARGETS, check))


@dataclass
class ProbeResult:
    ok: bool
    latency_ms: int = -1
    detail: str = ""


def tcp_probe(
    ip: str, port: int = 443, timeout: float = 4.0, *, interface_index: int, source_ip: str
) -> ProbeResult:
    start = time.monotonic()
    try:
        target = str(ipaddress.IPv4Address(ip))
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            _bind_ipv4(sock, interface_index, source_ip)
            sock.connect((target, port))
        return ProbeResult(True, int((time.monotonic() - start) * 1000), "tcp ok")
    except (OSError, ValueError, OverflowError) as exc:
        return ProbeResult(False, -1, f"{type(exc).__name__}:{exc}")


_IP_REQ_TIMED_OUT = 11010
# Sub-second waits can produce premature IP_REQ_TIMED_OUT on Windows.
DEFAULT_GATEWAY_TIMEOUT_MS = 1000


def ping(ip: str, timeout_ms: int = DEFAULT_GATEWAY_TIMEOUT_MS, *,
         source_ip: str, details: dict | None = None) -> bool:
    """Send one source-bound echo. Optional per-call telemetry never includes addresses."""
    started_ts = time.time()
    start = time.perf_counter_ns()

    def finish(reason: str, *, status: int | None = None, win_error: int | None = None,
               rtt_ms: int | None = None) -> bool:
        if details is not None:
            elapsed = time.perf_counter_ns() - start
            details.clear()
            details["timeout_ms"] = timeout_ms
            details["elapsed_ms"] = round(elapsed / 1_000_000, 3)
            if status is not None:
                details["status"] = status
            if rtt_ms is not None:
                details["rtt_ms"] = rtt_ms
            if reason != "ok":
                details.update(reason=reason, started_ts=started_ts)
                if win_error:
                    details["win_error"] = win_error
        return reason == "ok"

    if not ip or not source_ip:
        return finish("invalid_address")
    try:
        source = int.from_bytes(ipaddress.IPv4Address(source_ip).packed, "little")
        destination = int.from_bytes(ipaddress.IPv4Address(ip).packed, "little")
    except ValueError:
        return finish("invalid_address")
    # WinDLL(use_last_error=True) holds a thread-local copy. Capture it before closing the handle.
    ctypes.set_last_error(0)
    handle = _icmp.IcmpCreateFile()
    if not handle or handle == ctypes.c_void_p(-1).value:
        return finish("open_error", win_error=ctypes.get_last_error())
    try:
        payload = ctypes.create_string_buffer(b"CG")
        reply = ctypes.create_string_buffer(128)
        ctypes.set_last_error(0)
        count = _icmp.IcmpSendEcho2Ex(
            handle, None, None, None, source, destination, payload, 2,
            None, reply, ctypes.sizeof(reply), timeout_ms,
        )
        if not count:
            error = ctypes.get_last_error()
            if error == _IP_REQ_TIMED_OUT:
                return finish("timeout", win_error=error)
            return finish("send_error" if error else "no_reply", win_error=error)
        # The first three DWORDs of ICMP_ECHO_REPLY are the address, IP_STATUS and RTT.
        address, status, rtt_ms = struct.unpack_from("<III", reply)
        if status:
            return finish("timeout" if status == _IP_REQ_TIMED_OUT else "reply_error", status=status)
        if address != destination:
            return finish("unexpected_reply", status=status)
        return finish("ok", status=status, rtt_ms=rtt_ms)
    finally:
        _icmp.IcmpCloseHandle(handle)


@dataclass
class HttpResult:
    ok: bool
    status: int = 0
    location: str = ""
    body: str = ""
    detail: str = ""


def http_probe(
    ip: str, host: str, path: str = "/", timeout: float = 5.0, *,
    interface_index: int, source_ip: str,
) -> HttpResult:
    """直接用 IP 建连并手工拼 Host 头，绕开 DNS 与系统代理。"""
    req = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "User-Agent: CampusNetGuard/1.0\r\n"
        "Accept: */*\r\n"
        "Connection: close\r\n\r\n"
    ).encode()
    try:
        target = str(ipaddress.IPv4Address(ip))
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            _bind_ipv4(sock, interface_index, source_ip)
            sock.connect((target, 80))
            sock.sendall(req)
            chunks = bytearray()
            deadline = time.monotonic() + timeout
            while len(chunks) < 8192:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                sock.settimeout(remaining)
                data = sock.recv(min(4096, 8192 - len(chunks)))
                if not data:
                    break
                chunks.extend(data)
                header, separator, _ = chunks.partition(b"\r\n\r\n")
                if separator and b"\r\nlocation:" in header.lower():
                    parts = header.split(None, 2)
                    if len(parts) > 1 and parts[1] in (b"301", b"302", b"303", b"307", b"308"):
                        break
        raw = chunks.decode("utf-8", errors="replace")
    except (OSError, ValueError) as exc:
        return HttpResult(False, detail=f"{type(exc).__name__}:{exc}")

    head, _, body = raw.partition("\r\n\r\n")
    lines = head.split("\r\n")
    status = 0
    if lines and lines[0].startswith("HTTP/"):
        parts = lines[0].split()
        if len(parts) >= 2 and parts[1].isdigit():
            status = int(parts[1])
    location = ""
    for line in lines[1:]:
        if line.lower().startswith("location:"):
            location = line.split(":", 1)[1].strip()
            break
    return HttpResult(True, status, location, body[:2000], "http ok")


def _build_query(name: str, qtype: int = 1) -> tuple[int, bytes]:
    tid = random.randint(0, 0xFFFF)
    header = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    labels = [label.encode("idna") for label in name.rstrip(".").split(".")]
    if any(not 1 <= len(label) <= 63 for label in labels):
        raise ValueError("无效的 DNS 域名")
    qname = b"".join(bytes([len(label)]) + label for label in labels) + b"\x00"
    return tid, header + qname + struct.pack(">HH", qtype, 1)


def dns_query(
    server: str, name: str, timeout: float = 3.0, *, interface_index: int, source_ip: str
) -> list[str]:
    """向指定 DNS 服务器发 UDP 查询，返回 A 记录。失败返回空列表。"""
    try:
        tid, packet = _build_query(name)
        target = str(ipaddress.IPv4Address(server))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            _bind_ipv4(sock, interface_index, source_ip)
            sock.connect((target, 53))
            sock.send(packet)
            data = sock.recv(4096)
    except (OSError, ValueError):
        return []

    if len(data) < 12:
        return []
    rid, flags, qd, an = struct.unpack(">HHHH", data[:8])
    if rid != tid or not (flags & 0x8000) or (flags & 0x020F) or qd != 1:
        return []
    idx = 12
    try:
        for _ in range(qd):
            while data[idx] != 0:
                idx += data[idx] + 1
            idx += 5
        out: list[str] = []
        for _ in range(an):
            if data[idx] & 0xC0 == 0xC0:
                idx += 2
            else:
                while data[idx] != 0:
                    idx += data[idx] + 1
                idx += 1
            rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", data[idx:idx + 10])
            idx += 10
            rd = data[idx:idx + rdlen]
            idx += rdlen
            if rtype == 1 and _rclass == 1 and rdlen == len(rd) == 4:
                out.append(".".join(str(b) for b in rd))
        return out
    except (IndexError, struct.error):
        return []
