"""Structured records stored with the application's existing rotating log."""
from __future__ import annotations

import collections
import heapq
import json
import logging
import math
import time

from pathlib import Path
from typing import NamedTuple
from . import paths
from .util import atomic_write_json

log = logging.getLogger("campusnet.journal")
_MARKER = "campusnet.journal: AUDIT "


def record(kind: str, run: str, **fields) -> None:
    log.info("AUDIT %s", json.dumps({"time": time.time(), "kind": kind, "run": run, **fields}, ensure_ascii=False))


def observation_gap(previous: float, current: float, interval: float) -> bool:
    """The prior sample's polling interval determines when the next sample was due."""
    return current < previous or current - previous > max(30, 2 * interval)


class _Sample(NamedTuple):
    time: float
    run: str
    interval: float
    paused: bool
    segment_start: float | None


class _GatewayPings:
    """Count only completed gateway probes. Do not infer codes for older, boolean-only samples."""

    def __init__(self) -> None:
        self.probes = self.measured = self.failed = 0
        self.latest = None
        self.failures = []
        self.by_timeout_ms = {}
        self.unknown_timeout_probes = 0

    def add(self, sample: dict) -> None:
        ok = sample.get("gw")
        if not isinstance(ok, bool):
            return
        self.probes += 1
        details = sample.get("gateway_ping")
        if isinstance(details, dict) and "elapsed_ms" in details:
            self.measured += 1
        else:
            details = None
        limit = details.get("timeout_ms") if details else None
        if type(limit) is int and limit > 0:
            group = self.by_timeout_ms.setdefault(
                str(limit), {"probes": 0, "failed": 0, "reported_11010": 0, "early_11010": 0}
            )
            group["probes"] += 1
            if not ok:
                group["failed"] += 1
                if 11010 in (details.get("win_error"), details.get("status")):
                    group["reported_11010"] += 1
                    elapsed = details["elapsed_ms"]
                    if type(elapsed) in (int, float) and 0 <= elapsed < limit:
                        group["early_11010"] += 1
        else:
            # Earlier releases omitted the timeout on success. Guessing it would bias comparisons.
            self.unknown_timeout_probes += 1
        if self.latest is None or sample["time"] > self.latest["time"]:
            self.latest = {"time": sample["time"], "ok": ok, "gateway_ping": details}
        if ok:
            return
        self.failed += 1
        row = {k: sample.get(k) for k in ("time", "status", "dns", "tcp", "tcp_ms", "https")}
        row["gateway_ping"] = details
        # Rotation can put older records after newer ones. Bound memory even during prolonged outages.
        heapq.heappush(self.failures, (sample["time"], self.failed, row))
        if len(self.failures) > 20:
            heapq.heappop(self.failures)

    def summary(self) -> dict:
        return {
            "probes": self.probes, "measured": self.measured, "failed": self.failed,
            "by_timeout_ms": self.by_timeout_ms, "unknown_timeout_probes": self.unknown_timeout_probes,
            "latest": self.latest, "recent_failures": [r for _, _, r in sorted(self.failures, reverse=True)],
        }


def incident_outcome(incident: dict) -> str:
    """Attribute recovery only to a verified action that matches a completed outage."""
    if incident.get("ended_ts") is None:
        return "open"
    latest = incident.get("latest") or {}
    if latest.get("public_https") is not True:
        return "unverified"
    target = latest.get("ssid")
    for key in ("native_portal_recovery", "native_portal_trial"):
        attempt = incident.get(key) or {}
        if (target and attempt.get("ssid") == target and attempt.get("verified") is True
                and attempt.get("association_ok") is True):
            return "native_portal"
    if any(row.get("verified") is True and row.get("actions") for row in incident.get("actions", [])):
        return "direct"
    if target and any(
        row.get("action") == "connected" and row.get("verified") is True and row.get("target_ssid") == target
        for row in incident.get("failover_checks", [])
    ):
        return "failover"
    return "observed"


def _outage_evidence(cutoff: float, end: float) -> tuple[dict, list[dict]]:
    """Count by outage start, but recover checks by their own timestamps across window boundaries."""
    outcomes = collections.Counter()
    durations = []
    checks = []
    direct_actions = 0
    unreadable = 0
    for path in Path(paths.data_dir(), "evidence", "incidents").glob("*.json"):
        try:
            incident = json.loads(path.read_text(encoding="utf-8-sig"))
            for row in incident.get("failover_checks", []):
                if (isinstance(row, dict) and isinstance(row.get("action"), str)
                        and cutoff <= row["time"] <= end):
                    checks.append(row)
            if not cutoff <= incident["started_ts"] <= end:
                continue
            outcome = incident_outcome(incident) if (incident.get("ended_ts") or 0) <= end else "open"
            direct_actions += sum(bool(row.get("actions")) for row in incident.get("actions", []))
            outcomes[outcome] += 1
            duration = incident.get("duration_s")
            if (outcome in ("failover", "direct", "native_portal") and type(duration) in (int, float)
                    and 0 <= duration < math.inf):
                durations.append(duration)
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            unreadable += 1
    return {
        "started": sum(outcomes.values()), "outcomes": dict(outcomes),
        "automatic_verified": sum(outcomes[key] for key in ("failover", "direct", "native_portal")),
        "automatic_duration_samples": len(durations),
        "automatic_within_60s": sum(value <= 60 for value in durations),
        "automatic_min_s": min(durations, default=None), "automatic_max_s": max(durations, default=None),
        "direct_actions_recorded": direct_actions, "unreadable_files": unreadable,
    }, checks


def _restore_checks(switches: list[dict], saved: list[dict]) -> int:
    def identity(row: dict) -> tuple:
        # Releases before check_id stored the same start timestamp in both files.
        if row.get("check_id"):
            return ("id", str(row["check_id"]))
        return ("legacy", row["time"], str(row.get("target_ssid")), str(row.get("action")))

    known = {identity(row) for row in switches}
    restored = 0
    for row in saved:
        key = identity(row)
        if key not in known:
            switches.append({**row, "kind": "failover_check", "evidence_source": "incident_file"})
            known.add(key)
            restored += 1
    if restored:
        switches.sort(key=lambda item: item["time"])
    return restored


def _failover_summary(checks: list[dict]) -> dict:
    attempts = [row for row in checks if row.get("action") in ("connected", "connect_failed")]
    verified = sum(row.get("action") == "connected" and row.get("verified") is True for row in attempts)
    skipped = collections.Counter(
        row.get("action") or "unknown" for row in checks if row.get("action") not in ("connected", "connect_failed")
    )
    return {
        "checks": len(checks), "attempts": len(attempts), "verified_successes": verified,
        "verified_success_rate": verified / len(attempts) if attempts else None,
        "skipped_by_reason": dict(skipped),
    }


def _archived_records(
    records: list[dict], cutoff: float, end: float, *, kind: str, prefix: str, key: str, timestamp: str,
) -> list[dict]:
    """Merge monthly evidence and rotated logs, preserving append order for equal timestamps."""
    entries = {}
    for path in sorted(Path(paths.data_dir(), "evidence").glob(f"{prefix}-*.jsonl")):
        try:
            if path.stat().st_mtime < cutoff:
                continue
            with path.open(encoding="utf-8", errors="replace") as stream:
                for line in stream:
                    try:
                        item = json.loads(line)
                        if cutoff <= item[timestamp] <= end:
                            entries.setdefault(item[key], item)
                    except (ValueError, KeyError, TypeError):
                        continue
        except OSError:
            continue
    legacy = []
    for item in records:
        if item.get("kind") != kind or timestamp not in item:
            continue
        if item.get(key):
            entries.setdefault(item[key], item)
        else:
            # Older failover checks have no unique ID and were only written to guard.log.
            legacy.append(item)
    return sorted([*entries.values(), *legacy], key=lambda item: item[timestamp])


def report(hours: float, *, sample_mode: str | None = None) -> dict:
    end = time.time()
    cutoff = end - hours * 3600
    records = []
    samples = []
    modes = collections.Counter()
    statuses = collections.Counter()
    gateway_pings = _GatewayPings()
    runs = {}
    for path in Path(paths.data_dir(), "logs").glob("guard.log*"):
        try:
            # The mtime of an open Windows log may lag its final record.
            if path.name != "guard.log" and path.stat().st_mtime < cutoff:
                continue
            with path.open(encoding="utf-8", errors="replace") as stream:
                for line in stream:
                    _, marker, payload = line.partition(_MARKER)
                    if marker:
                        try:
                            item = json.loads(payload)
                            if not cutoff <= item["time"] <= end:
                                continue
                            if item["kind"] == "sample":
                                mode, status, run = item["mode"], item["status"], item["run"]
                                if sample_mode is not None and mode != sample_mode:
                                    continue
                                if not all(isinstance(value, str) for value in (mode, status, run)):
                                    continue
                                interval = float(item.get("interval_s", 10))
                                samples.append(_Sample(item["time"], runs.setdefault(run, run), interval,
                                                       bool(item.get("paused")), item.get("segment_start")))
                                modes[mode] += 1
                                statuses[status] += 1
                                gateway_pings.add(item)
                            elif isinstance(item["kind"], str) and item["kind"] != "https_baseline":
                                records.append(item)
                        except (ValueError, KeyError, TypeError):
                            continue
        except OSError:
            continue
    records.sort(key=lambda item: item["time"])
    samples.sort(key=lambda item: item.time)
    skipped = {item["id"] for item in records if item["kind"] == "attempt_skipped"}
    attempts = [item for item in records if item["kind"] == "attempt" and item["id"] not in skipped]
    completed = {item["id"]: item for item in records if item["kind"] == "result"}
    total_by_fault = collections.Counter(item["fault"] for item in attempts)
    success_by_fault = collections.Counter(
        item["fault"] for item in attempts if completed.get(item["id"], {}).get("verified")
    )
    longest = 0.0
    segment = None
    previous = None
    max_gap = 0.0
    resumes = collections.deque(item["time"] for item in records if item["kind"] == "resume")
    for sample in samples:
        if previous:
            max_gap = max(max_gap, sample.time - previous.time)
        resumed = False
        while resumes and resumes[0] <= sample.time:
            resumed = True
            resumes.popleft()
        if (
            resumed or previous is None or previous.run != sample.run or previous.paused or sample.paused
            or observation_gap(previous.time, sample.time, previous.interval)
            or sample.segment_start != previous.segment_start
        ):
            segment = sample.time
        longest = max(longest, sample.time - segment)
        previous = sample
    switches = _archived_records(records, cutoff, end, kind="failover_check", prefix="failover-checks",
                                 key="check_id", timestamp="time")
    outages, saved_checks = _outage_evidence(cutoff, end)
    restored = _restore_checks(switches, saved_checks)
    return {
        "window_hours": hours,
        "sample_mode": sample_mode,
        "samples": len(samples),
        "modes": dict(modes),
        "status_counts": dict(statuses),
        "gateway_ping": gateway_pings.summary(),
        "failover_summary": {**_failover_summary(switches), "restored_from_incidents": restored},
        "outage_summary": outages,
        "first_sample_ts": samples[0].time if samples else None,
        "last_sample_ts": samples[-1].time if samples else None,
        "latest_run": samples[-1].run if samples else None,
        "longest_continuous_hours": round(longest / 3600, 4),
        "longest_continuous_seconds": longest,
        "max_sample_gap_s": round(max_gap, 2),
        "wake_events": sum(item["kind"] == "resume" for item in records),
        "observed_native_authentications": [x for x in records if x["kind"] == "native_authentication"],
        "incidents": [x for x in records if x["kind"] in {"incident", "natural_recovery", "external_network_recovery", "escalation"}],
        "automatic_attempts": len(attempts),
        "attempts_from_healthy_status": sum(item["fault"] == "ok" for item in attempts),
        "results": {
            fault: {
                "attempts": total, "verified_successes": success_by_fault[fault],
                "verified_success_rate": success_by_fault[fault] / total,
            }
            for fault, total in total_by_fault.items()
        },
        "completed_attempts": list(completed.values()),
        "wlan_scans": _archived_records(records, cutoff, end, kind="wlan_scan", prefix="wlan-scans",
                                        key="scan_id", timestamp="started_ts"),
        "failover_prechecks": [item for item in records if item["kind"] == "failover_precheck"],
        "fast_rechecks": [item for item in records if item["kind"] == "fast_recheck"],
        "link_loss_searches": [item for item in records if item["kind"] == "link_loss_search"],
        "failover_checks": switches,
        "native_portal_trials": [item for item in records if item["kind"].startswith("native_portal_trial_")],
        "native_portal_recoveries": [item for item in records if item["kind"].startswith("native_portal_recovery_")],
    }


def export_observation_checkpoints(coverage: dict | None = None) -> None:
    """Save a checkpoint only after a continuous observed sample span reaches it."""
    pending = [
        (hours, Path(paths.data_dir(), "evidence", f"observation-{hours}h.json"))
        for hours in (24, 72, 168, 336, 720)
    ]
    missing = [(hours, path) for hours, path in pending if not path.is_file()]
    if not missing:
        return
    current = coverage if coverage is not None else report(96, sample_mode="observe")
    for hours, path in missing:
        if current["longest_continuous_seconds"] >= hours * 3600:
            atomic_write_json(str(path), current)


def incident_file(incident: dict) -> None:
    path = Path(paths.data_dir(), "evidence", "incidents", f"{incident['id']}.json")
    atomic_write_json(str(path), incident)


def archive(kind: str, item: dict) -> None:
    month = time.strftime("%Y-%m")
    directory = Path(paths.data_dir(), "evidence")
    directory.mkdir(parents=True, exist_ok=True)
    with (directory / f"{kind}-{month}.jsonl").open("a", encoding="utf-8") as output:
        output.write(json.dumps(item, ensure_ascii=False) + "\n")

