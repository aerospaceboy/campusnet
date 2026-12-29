"""Run authorized live WLAN and DHCP fault injections on a single target adapter."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from dataclasses import asdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from campusnet import config, diagnose, events, guard, ipcfg, journal, logsetup, policy, remedy, util, wlan
from campusnet.diagnose import NetStatus


SCENARIOS = {
    "wifi_disconnect": (NetStatus.WIFI_DISCONNECTED, NetStatus.WRONG_SSID, NetStatus.AUTH_FAILED),
    "dhcp_lease_loss": (NetStatus.NO_IP,),
}


def run(args) -> int:
    approved = policy.current()
    if approved["enabled_faults"] or approved.get("failover") or approved.get("native_portal_trial"):
        raise RuntimeError("Switch the installed guard to observe mode before live fault injection")
    if os.environ.get("CAMPUSNET_TEST_DATA"):
        raise RuntimeError("Live fault injection is disabled in isolated package checks")
    original = config.load()
    cfg = {**original, "automatic_recovery": True, "fallback_ssid": ""}
    ssid = cfg["ssid"]
    link = wlan.query(ssid, cfg.get("interface_guid", ""))
    if not link.connected or link.ssid != ssid or not link.onex_enabled or not link.interface_guid or link.error:
        raise RuntimeError("The requested 802.1X WLAN is not currently connected")
    guid = link.interface_guid
    cfg["interface_guid"] = guid
    adapter = ipcfg.wlan_adapter(guid)
    if not adapter.found or not adapter.dhcp_enabled or not adapter.name or re.search(r"[*?]", adapter.name):
        raise RuntimeError("Cannot confirm DHCP-enabled target adapter")
    # The live guard exercises real remediation but writes only to this run's isolated state.
    args.output.mkdir(parents=True, exist_ok=False)
    os.environ["PROGRAMDATA"] = str(args.output / "runtime")
    logsetup.setup()
    worker = guard.Guard(cfg)
    operation_started = False
    current_round = None

    def record(item):
        with (args.output / "rounds.jsonl").open("a", encoding="utf-8") as out:
            out.write(json.dumps(item, ensure_ascii=False) + "\n")
            out.flush()
            os.fsync(out.fileno())

    def health():
        current = diagnose.diagnose(cfg)
        return current, diagnose.verify_public(current, ssid)

    results = []
    try:
        for name in args.scenarios:
            for index in range(1, args.rounds + 1):
                baseline, baseline_verified = health()
                if baseline.interface_guid != guid or not baseline_verified:
                    raise RuntimeError("The target interface failed baseline HTTPS validation")
                if ipcfg.wlan_adapter(guid).name != adapter.name:
                    raise RuntimeError("Interface alias changed")
                latest = events.query(ssid, guid, events.AUDIT_EVENTS, limit=4000)
                if latest is None:
                    raise RuntimeError("WLAN event log is unavailable")
                old_record_id = max((row.record_id for row in latest), default=0)
                worker._cycle_once()
                started = time.time()
                elapsed_start = time.monotonic()
                operation_started = True
                current_round = {"scenario": name, "round": index, "started_ts": started, "before_status": baseline.status.value,
                                 "interface": adapter.name, "adapter_guid": guid}
                record({"kind": "started", **current_round})
                if name == "wifi_disconnect":
                    command = ["netsh", "wlan", "disconnect", f"interface={adapter.name}"]
                else:
                    command = ["ipconfig", "/release", adapter.name]
                util.run_hidden(command, timeout=15, check=True)
                first = diagnose.diagnose(cfg)
                current_round["injected_status"] = first.status.value
                while time.monotonic() - elapsed_start < args.timeout:
                    worker._cycle_once()
                    if worker.operator_required:
                        raise RuntimeError("Windows requires operator attention for EAP credentials")
                    if worker.last_diag and worker.last_diag.healthy:
                        break
                    time.sleep(worker.interval)
                current, verified = health()
                elapsed = round(time.monotonic() - elapsed_start, 3)
                observed = events.query(ssid, guid, events.AUDIT_EVENTS, limit=100) or []
                round_events = [asdict(row) for row in observed if row.record_id > old_record_id and row.timestamp >= started - 1]
                accepted_fault = first.status in SCENARIOS[name]
                auto_verified = bool(worker._st.get("last_verified_recovery_ts", 0) >= started)
                eap_success = any(row["event_id"] == 12012 for row in round_events)
                if name == "wifi_disconnect" and first.status is NetStatus.UNKNOWN:
                    trials = journal.report(1)["completed_attempts"]
                    accepted_fault = any(row["event_id"] == 8003 for row in round_events) and any(
                        trial["fault"] == NetStatus.WIFI_DISCONNECTED.value and trial["verified"]
                        and started <= trial["time"] <= time.time() for trial in trials
                    )
                passed = accepted_fault and verified and auto_verified and (name != "wifi_disconnect" or eap_success)
                result = {
                    "kind": "result", **current_round, "verified_https": verified, "automatic_recovery": auto_verified,
                    "end_status": current.status.value, "elapsed_s": elapsed, "windows_events": round_events,
                    "eap_success": eap_success, "passed": passed, "finished_ts": time.time(),
                }
                record(result)
                results.append(result)
                if not verified:
                    raise RuntimeError("Public HTTPS did not recover within the controlled trial")
                operation_started = False
                current_round = None
                time.sleep(2)
    except (OSError, RuntimeError, KeyboardInterrupt) as exc:
        record({"kind": "stop", "reason": str(exc), "time": time.time(), "round": current_round})
    finally:
        if operation_started and not worker.operator_required:
            current, verified = health()
            if not verified and not current.evidence.get("auth_credentials_rejected"):
                if current.status is NetStatus.NO_IP:
                    remedy.renew_ip(ssid, interface_guid=guid)
                else:
                    remedy.reconnect(ssid, interface_guid=guid)
                current, verified = health()
                record({"kind": "fallback", "verified_https": verified, "end_status": current.status.value, "time": time.time()})
        summary = {}
        for scenario in args.scenarios:
            rows = [row for row in results if row["scenario"] == scenario]
            passed_count = sum(row["passed"] for row in rows)
            summary[scenario] = {"attempted": len(rows), "passed": passed_count,
                                 "rate": passed_count / len(rows) if rows else None,
                                 "times_s": [row["elapsed_s"] for row in rows],
                                 "native_auth_successes": sum(row["eap_success"] for row in rows)}
        report = {"source": "live_wlan_fault_injection", "ssid": ssid, "interface_guid": guid,
                  "requested_rounds": args.rounds, "completed_ts": time.time(), "scenarios": summary}
        util.atomic_write_json(str(args.output / "summary.json"), report)
    return 0 if all(item["passed"] == args.rounds for item in summary.values()) else 1


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True, help="Absolute path to a new evidence directory")
    parser.add_argument("--rounds", type=int, default=10, choices=range(1, 11))
    parser.add_argument("--scenarios", nargs="+", choices=SCENARIOS, default=list(SCENARIOS))
    parser.add_argument("--timeout", type=int, default=80)
    parser.add_argument("--authorized-live-disruption", action="store_true", required=True)
    args = parser.parse_args()
    if not args.output.is_absolute():
        parser.error("--output must be absolute")
    return run(args)


if __name__ == "__main__":
    sys.exit(main())

