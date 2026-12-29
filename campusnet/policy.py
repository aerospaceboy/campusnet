"""Authorize automatic actions only from scoped, independently correlated live trials."""
from __future__ import annotations

import json
import uuid
from pathlib import Path

from . import paths
from .util import atomic_write_json, read_json

_SCENARIOS = {"wifi_disconnect": ("wifi_disconnected", "reconnect"), "dhcp_lease_loss": ("no_ip", "renew_ip")}
PORTAL_SSID = "WHUT-WLAN"
_MARKER = "campusnet.journal: AUDIT "


def grade(folder: Path) -> dict:
    results = [json.loads(line) for line in (folder / "rounds.jsonl").read_text(encoding="utf-8").splitlines()]
    raw = (folder / "runtime" / "CampusNetGuard" / "logs" / "guard.log").read_text(encoding="utf-8")
    audit = [json.loads(line.partition(_MARKER)[2]) for line in raw.splitlines() if _MARKER in line]
    summary = json.loads((folder / "summary.json").read_text(encoding="utf-8"))
    if summary.get("source") != "live_wlan_fault_injection":
        raise ValueError("The evidence directory is not a recorded live WLAN trial")
    qualified = []
    outcomes = {}
    for scenario, (fault, action) in _SCENARIOS.items():
        rows = [row for row in results if row.get("kind") == "result" and row.get("scenario") == scenario]
        evaluated = []
        for row in rows:
            matching = [
                item for item in audit if item["kind"] == "result" and item.get("fault") == fault
                and item.get("actions") == [action] and item.get("verified")
                and row["started_ts"] <= item["time"] <= row["finished_ts"]
            ]
            windows_ids = {item["event_id"] for item in row.get("windows_events", [])}
            windows_ok = {8003, 12012} <= windows_ids if fault == "wifi_disconnected" else row["injected_status"] == "no_ip"
            valid = (
                len(matching) == 1 and windows_ok and row.get("before_status") == "ok"
                and row.get("verified_https") and row.get("automatic_recovery") and row.get("end_status") == "ok"
                and row.get("adapter_guid") == summary["interface_guid"]
            )
            evaluated.append({
                "round": row["round"], "passed": bool(valid), "elapsed_s": row["elapsed_s"],
                "first_sample": row["injected_status"], "guard_fault": matching[0]["fault"] if matching else None,
                "guard_result_id": matching[0]["id"] if matching else None,
                "windows_event_ids": sorted(windows_ids), "https": row.get("verified_https"),
            })
        passed = [item for item in evaluated if item["passed"]]
        if len(rows) >= 10 and len(passed) == len(rows) and len({row["round"] for row in rows}) == len(rows):
            qualified.append(fault)
        outcomes[fault] = {
            "attempted": len(rows), "passed": len(passed), "success_rate": len(passed) / len(rows) if rows else None,
            "elapsed_min_s": min((item["elapsed_s"] for item in passed), default=None),
            "elapsed_max_s": max((item["elapsed_s"] for item in passed), default=None),
            "rounds": evaluated,
        }
    return {
        "source": "correlated_live_wlan_fault_injection", "ssid": summary["ssid"], "interface_guid": summary["interface_guid"],
        "source_directory": str(folder.resolve()), "qualified_faults": qualified, "outcomes": outcomes,
    }


def current() -> dict:
    try:
        data = read_json(_path(), {})
        if isinstance(data, dict) and isinstance(data.get("enabled_faults"), list):
            return data
    except (ValueError, OSError):
        pass
    return {"enabled_faults": []}


def _path() -> str:
    return str(Path(paths.data_dir(), "recovery-policy.json"))


def permits(ssid: str, guid: str, fault: str) -> bool:
    if fault not in {item[0] for item in _SCENARIOS.values()} or Path(paths.data_dir(), "maintenance.flag").exists():
        return False
    data = current()
    return data.get("ssid") == ssid and data.get("interface_guid") == guid and fault in data["enabled_faults"]


def permits_failover(primary: str, fallback: str, guid: str) -> bool:
    return bool(
        guid and primary and fallback and primary != fallback
        and not Path(paths.data_dir(), "maintenance.flag").exists()
        and current().get("failover") == {"primary": primary, "fallback": fallback, "interface_guid": guid}
    )


def enable_failover(primary: str, fallback: str, guid: str) -> None:
    if not primary or not fallback or primary == fallback or not guid:
        raise ValueError("双网切换需要两个不同的 SSID 和指定无线接口 GUID")
    approved = current()
    approved["failover"] = {"primary": primary, "fallback": fallback, "interface_guid": guid}
    atomic_write_json(_path(), approved)


def portal_trial_id(guid: str) -> str:
    trial = current().get("native_portal_trial", {})
    if isinstance(trial, dict) and trial.get("ssid") == PORTAL_SSID and trial.get("interface_guid") == guid:
        return trial.get("id", "")
    return ""


def arm_portal_trial(primary: str, fallback: str, guid: str) -> str:
    if PORTAL_SSID not in (primary, fallback) or not permits_failover(primary, fallback, guid):
        raise ValueError("无感认证实测需要已授权的双网配置和指定 WLAN 接口")
    approved = current()
    trial_id = uuid.uuid4().hex
    approved["native_portal_trial"] = {"id": trial_id, "ssid": PORTAL_SSID, "interface_guid": guid}
    atomic_write_json(_path(), approved)
    return trial_id


def enable(folder: Path, faults: list[str]) -> dict:
    grading = grade(folder)
    if not faults or not set(faults) <= set(grading["qualified_faults"]):
        raise ValueError("The requested fault types did not qualify in the supplied live evidence")
    approved = {
        "ssid": grading["ssid"], "interface_guid": grading["interface_guid"],
        "enabled_faults": sorted(set(faults)), "evidence": grading["source_directory"],
    }
    current_policy = current()
    for key in ("failover", "native_portal_trial"):
        if key in current_policy:
            approved[key] = current_policy[key]
    atomic_write_json(_path(), approved)
    return approved


def observe() -> None:
    atomic_write_json(_path(), {"enabled_faults": []})

