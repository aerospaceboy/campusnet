"""Read WLAN event metadata without exposing identity, MAC or message text."""
from __future__ import annotations

import logging
import re
import subprocess
import time
from dataclasses import dataclass
from datetime import datetime
from xml.etree import ElementTree as ET

from .util import run_hidden

LOG = "Microsoft-Windows-WLAN-AutoConfig/Operational"
NCSI_LOG = "Microsoft-Windows-NCSI/Operational"
log = logging.getLogger("campusnet.events")
AUTH_EVENTS = (12012, 12013)
AUDIT_EVENTS = (8000, 8001, 8002, 8003, 12011, 12012, 12013, 12014)
_XML_NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
_CREDENTIAL_ERRORS = {1317, 1326, 1330, 1907, 1909, 0x80420111, 0x80420112}


@dataclass(frozen=True)
class WlanEvent:
    event_id: int
    timestamp: float
    record_id: int
    reason: int | None = None
    error: int | None = None
    eap_reason: int | None = None
    eap_error: int | None = None
    eap_type: int | None = None
    explicit_credentials: bool | None = None

    @property
    def credentials_rejected(self) -> bool:
        return self.event_id == 12013 and bool({self.error, self.eap_error, self.eap_reason} & _CREDENTIAL_ERRORS)


def _number(value: str) -> int | None:
    try:
        return int(value, 16 if value.lower().startswith("0x") else 10)
    except ValueError:
        return None


def _interface_records(text: str, interface_guid: str):
    if not text.strip():
        return
    text = text.lstrip("\ufeff").strip()
    if not text.startswith("<Events"):
        text = f"<Events>{text}</Events>"
    root = ET.fromstring(text)
    expected = interface_guid.strip("{}").casefold()
    for item in root:
        fields = {
            el.attrib.get("Name"): el.text or ""
            for el in item.findall("e:EventData/e:Data", _XML_NS)
        }
        current = fields.get("DeviceGuid", fields.get("InterfaceGuid", "")).strip("{}").casefold()
        if not expected or current != expected:
            continue
        system = item.find("e:System", _XML_NS)
        if system is None:
            continue
        created = system.find("e:TimeCreated", _XML_NS)
        event_id = _number(system.findtext("e:EventID", "", _XML_NS))
        record_id = _number(system.findtext("e:EventRecordID", "", _XML_NS))
        if created is None or event_id is None or record_id is None:
            continue
        try:
            value = re.sub(r"(\.\d{6})\d+(?=Z$)", r"\1", created.attrib["SystemTime"])
            timestamp = datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
        except (ValueError, KeyError):
            continue
        yield event_id, timestamp, record_id, fields


def _parse(text: str, ssid: str, interface_guid: str) -> list[WlanEvent]:
    result = []
    for event_id, timestamp, record_id, fields in _interface_records(text, interface_guid):
        if fields.get("SSID") != ssid:
            continue
        explicit = fields.get("ExplicitCredentials", "").lower()
        result.append(WlanEvent(
            event_id, timestamp, record_id,
            reason=_number(fields.get("ReasonCode", "")), error=_number(fields.get("ErrorCode", "")),
            eap_reason=_number(fields.get("EAPReasonCode", "")), eap_error=_number(fields.get("EAPErrorCode", "")),
            eap_type=_number(fields.get("EapType", "")),
            explicit_credentials=explicit in ("true", "1") if explicit in ("true", "false", "0", "1") else None,
        ))
    return sorted(result, key=lambda event: (event.timestamp, event.record_id), reverse=True)


def _event_xml(channel: str, ids: tuple[int, ...], limit: int) -> str:
    selector = " or ".join(f"EventID={event_id}" for event_id in ids)
    return run_hidden(
        ["wevtutil", "qe", channel, f"/q:*[System[({selector})]]", f"/c:{limit}", "/rd:true", "/f:xml", "/e:Events"],
        timeout=5, check=True,
    )


def query(ssid: str, interface_guid: str, ids: tuple[int, ...] = AUTH_EVENTS, *, limit: int = 100) -> list[WlanEvent] | None:
    if not ssid or not interface_guid:
        return None
    try:
        # Event data is filtered by GUID and SSID after parsing, never logged.
        return _parse(_event_xml(LOG, ids, limit), ssid, interface_guid)
    except (OSError, subprocess.SubprocessError, ET.ParseError) as exc:
        log.debug("WLAN 事件查询不可用（%s）", type(exc).__name__)
        return None


def _automatic_profile(fields: dict, ssid: str) -> bool:
    mode = fields.get("ConnectionMode", "").strip().casefold()
    return fields.get("SSID") == ssid and mode in ("使用配置文件自动连接", "automatic connection with a profile")


def _automatic_attempt(records: list, ssid: str, terminal: int) -> bool:
    if [row[0] for row in records[:2]] != [terminal, 8000]:
        return False
    return all(_automatic_profile(row[3], ssid) for row in records[:2])


def _matched_failure(row: tuple, proof: dict) -> bool:
    return (row[0] == 8002 and row[2] == proof.get("failed_id") and row[1] == proof.get("failed_ts")
            and row[3].get("SSID") == proof.get("target"))


def confirm_failed_join(
    interface_guid: str, source: str, target: str, connection_id: int,
    started: float, finished: float, previous: dict | None = None,
) -> dict | None:
    """Correlate a failed guard command with the exact still-connected auto-join."""
    try:
        rows = list(_interface_records(_event_xml(LOG, (8000, 8001, 8002, 8003), 32), interface_guid))
    except (OSError, subprocess.SubprocessError, ET.ParseError):
        return None
    if len(rows) < 3 or source == target:
        return None
    failed, requested, prior = rows[:3]
    if (failed[0] != 8002 or requested[0] != 8000 or not prior[2] < requested[2] < failed[2]
            or not started <= requested[1] <= failed[1] <= finished
            or any(row[3].get("SSID") != target for row in (failed, requested))):
        return None
    # Every pair must follow the original connection or our previously proven pair directly.
    if prior[0] == 8001 and prior[2] == connection_id and _automatic_profile(prior[3], source):
        connected_ts = prior[1]
    elif (isinstance(previous, dict) and previous.get("connection_id") == connection_id
          and isinstance(previous.get("connected_ts"), (int, float)) and _matched_failure(prior, previous)):
        connected_ts = previous["connected_ts"]
    else:
        return None
    return {"connection_id": connection_id, "connected_ts": connected_ts, "target": target,
            "requested_id": requested[2], "failed_id": failed[2], "failed_ts": failed[1]}


def offline_auto_join(
    ssid: str, interface_guid: str, managed: tuple[str, ...] | str, since: float,
    *, failed_join: dict | None = None,
) -> int | None:
    """Require a matching driver drop or failed Windows auto-connect to a managed network."""
    targets = (managed,) if isinstance(managed, str) else managed
    if not ssid or not targets or ssid in targets or not interface_guid:
        return None
    try:
        # Reverse chronological order. Never skip a newer user action or unrelated attempt.
        xml = _event_xml(LOG, (8000, 8001, 8002, 8003), 32)
        records = list(_interface_records(xml, interface_guid))
        if len(records) < 3:
            return None
        if _automatic_attempt(records, ssid, 8001):
            connected = records[0]
            previous = records[2]
            prior_ssid = previous[3].get("SSID")
            if previous[1] < since or prior_ssid not in targets:
                return None
            driver_drop = previous[0] == 8003 and previous[3].get("ReasonCode") == "0"
            if not driver_drop and not _automatic_attempt(records[2:], prior_ssid, 8002):
                return None
        elif (isinstance(failed_join, dict) and failed_join.get("target") in targets
              and _matched_failure(records[0], failed_join)
              and records[1][0] == 8000 and records[1][2] == failed_join.get("requested_id")
              and records[1][3].get("SSID") == failed_join["target"]):
            connected = next((row for row in records if row[0] in (8001, 8003)), None)
            if connected is None:
                # Repeated failed attempts may have pushed the live association out of the short query.
                links = _event_xml(LOG, (8001, 8003), 32)
                connected = next(_interface_records(links, interface_guid), None)
            if (not connected or connected[0] != 8001 or not _automatic_profile(connected[3], ssid)
                    or connected[2] != failed_join.get("connection_id") or connected[1] < since
                    or connected[1] != failed_join.get("connected_ts")):
                return None
        else:
            return None

        # Check the most recent NCSI state of each address family for this association only.
        latest = {}
        ipv4_probe_failed = False
        same_local_period = True
        ncsi = _event_xml(NCSI_LOG, (4042,), 160)
        for _, timestamp, _, fields in _interface_records(ncsi, interface_guid):
            if timestamp < connected[1]:
                continue
            family = fields.get("Family")
            latest.setdefault(family, fields)
            # Passive refreshes can repeat "local" after an active probe failed.
            # Never reuse that failure across a later Internet connection or reset.
            if family == "0" and same_local_period:
                same_local_period = fields.get("Capability") == "1"
                if same_local_period and fields.get("CapabilityChangeReason") in ("5", "7"):
                    ipv4_probe_failed = True
        if not ipv4_probe_failed or latest.get("1", {}).get("Capability") == "2":
            return None
        return connected[2]
    except (OSError, subprocess.SubprocessError, ET.ParseError) as exc:
        log.debug("无法核对 Windows 自动连接事件（%s）", type(exc).__name__)
        return None


def last_success_ts(ssid: str, interface_guid: str) -> float | None:
    items = query(ssid, interface_guid, (12012,))
    return items[0].timestamp if items else None


def recent_auth_failure(ssid: str, interface_guid: str, max_age: int = 180) -> WlanEvent | None:
    items = query(ssid, interface_guid)
    if items and items[0].event_id == 12013 and 0 <= time.time() - items[0].timestamp <= max_age:
        return items[0]
    return None


def utc_to_local_str(ts: float | None) -> str:
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts is not None else "未知"

