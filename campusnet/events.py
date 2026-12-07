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


def _parse(text: str, ssid: str, interface_guid: str) -> list[WlanEvent]:
    if not text.strip():
        return []
    text = text.lstrip("\ufeff").strip()
    if not text.startswith("<Events"):
        text = f"<Events>{text}</Events>"
    root = ET.fromstring(text)
    expected = interface_guid.strip("{}").casefold()
    result = []
    for item in root:
        fields = {
            el.attrib.get("Name"): el.text or ""
            for el in item.findall("e:EventData/e:Data", _XML_NS)
        }
        current = fields.get("DeviceGuid", fields.get("InterfaceGuid", "")).strip("{}").casefold()
        if fields.get("SSID") != ssid or current != expected:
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
        explicit = fields.get("ExplicitCredentials", "").lower()
        result.append(WlanEvent(
            event_id, timestamp, record_id,
            reason=_number(fields.get("ReasonCode", "")), error=_number(fields.get("ErrorCode", "")),
            eap_reason=_number(fields.get("EAPReasonCode", "")), eap_error=_number(fields.get("EAPErrorCode", "")),
            eap_type=_number(fields.get("EapType", "")),
            explicit_credentials=explicit in ("true", "1") if explicit in ("true", "false", "0", "1") else None,
        ))
    return sorted(result, key=lambda event: (event.timestamp, event.record_id), reverse=True)


def query(ssid: str, interface_guid: str, ids: tuple[int, ...] = AUTH_EVENTS, *, limit: int = 100) -> list[WlanEvent] | None:
    if not ssid or not interface_guid:
        return None
    selector = " or ".join(f"EventID={event_id}" for event_id in ids)
    try:
        # Event data is filtered by GUID and SSID after parsing, never logged.
        xml = run_hidden(
            ["wevtutil", "qe", LOG, f"/q:*[System[({selector})]]", f"/c:{limit}", "/rd:true", "/f:xml", "/e:Events"],
            timeout=5, check=True,
        )
        return _parse(xml, ssid, interface_guid)
    except (OSError, subprocess.SubprocessError, ET.ParseError) as exc:
        log.debug("WLAN 事件查询不可用（%s）", type(exc).__name__)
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

