"""Structured records stored with the application's existing rotating log."""
from __future__ import annotations

import collections
import json
import logging
import time

from pathlib import Path
from . import paths
from .util import atomic_write_json

log = logging.getLogger("campusnet.journal")
_MARKER = "campusnet.journal: AUDIT "


def record(kind: str, run: str, **fields) -> None:
    log.info("AUDIT %s", json.dumps({"time": time.time(), "kind": kind, "run": run, **fields}, ensure_ascii=False))


def report(hours: float, *, sample_mode: str | None = None) -> dict:
    end = time.time()
    cutoff = end - hours * 3600
    records = []
    for path in Path(paths.data_dir(), "logs").glob("guard.log*"):
        try:
            with path.open(encoding="utf-8") as stream:
                for line in stream:
                    _, marker, payload = line.partition(_MARKER)
                    if marker:
                        try:
                            item = json.loads(payload)
                            if cutoff <= item["time"] <= end:
                                records.append(item)
                        except (ValueError, KeyError, TypeError):
                            continue
        except OSError:
            continue
    records.sort(key=lambda item: item["time"])
    samples = [
        item for item in records if item["kind"] == "sample"
        and (sample_mode is None or item["mode"] == sample_mode)
    ]
    attempts = [item for item in records if item["kind"] == "attempt"]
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
            max_gap = max(max_gap, sample["time"] - previous["time"])
        resumed = False
        while resumes and resumes[0] <= sample["time"]:
            resumed = True
            resumes.popleft()
        if (
            resumed or previous is None or previous["run"] != sample["run"] or previous.get("paused") or sample.get("paused")
            or sample["time"] - previous["time"] > max(60, 2 * sample.get("interval_s", 10))
        ):
            segment = sample["time"]
        longest = max(longest, sample["time"] - segment)
        previous = sample
    return {
        "window_hours": hours,
        "sample_mode": sample_mode,
        "samples": len(samples),
        "modes": dict(collections.Counter(item["mode"] for item in samples)),
        "status_counts": dict(collections.Counter(item["status"] for item in samples)),
        "first_sample_ts": samples[0]["time"] if samples else None,
        "last_sample_ts": samples[-1]["time"] if samples else None,
        "latest_run": samples[-1]["run"] if samples else None,
        "longest_continuous_hours": round(longest / 3600, 4),
        "longest_continuous_seconds": longest,
        "max_sample_gap_s": round(max_gap, 2),
        "wake_events": sum(item["kind"] == "resume" for item in records),
        "observed_native_authentications": [x for x in records if x["kind"] == "native_authentication"],
        "incidents": [x for x in records if x["kind"] in {"incident", "natural_recovery", "escalation"}],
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

