"""Monitor one WLAN, with durable retry limits and recovery evidence."""
from __future__ import annotations

import logging
import os
import threading
import time
import uuid
from dataclasses import asdict, dataclass

from . import __version__
from . import config as config_mod
from . import diagnose, events, journal, metrics, policy, power, remedy, state, wlan
from .diagnose import Diagnosis, NetStatus

log = logging.getLogger("campusnet.guard")
FAILOVER_RECHECK_SECONDS = 30
FAST_RECHECK_SECONDS = 5
HTTPS_BASELINE_SECONDS = 30
RECENT_FAILOVER_CHECKS = 32


@dataclass(frozen=True)
class _Recheck:
    proof: dict
    if_index: int
    normal_due: float


@dataclass
class Snapshot:
    status: str = "初始化中"
    healthy: bool = True
    drop_count: int = 0
    last_auth: str = "未知"
    last_check: str = "-"
    fail_streak: int = 0
    paused: bool = False
    ssid: str = ""
    detail: str = ""
    recovering: bool = False
    skipped: bool = False
    attention: str = ""
    attention_key: str = ""


class Guard:
    def __init__(self, cfg: dict | None = None) -> None:
        self.cfg = dict(cfg or config_mod.ensure())
        self.primary_ssid = (self.cfg.get("ssid") or "").strip()
        self.ssid = self.primary_ssid
        self.interface_guid = (self.cfg.get("interface_guid") or "").strip()
        fallback = (self.cfg.get("fallback_ssid") or "").strip()
        self.failover_scope = [self.primary_ssid, fallback, self.interface_guid] if (
            self.primary_ssid and fallback and fallback != self.primary_ssid and self.interface_guid
        ) else []
        self.auto_enabled = bool(self.cfg.get("automatic_recovery", True))
        self.enforce_policy = bool(self.cfg.get("_enforce_live_policy"))
        self.interval = max(2.0, float(self.cfg.get("check_interval", 10)))
        self.threshold = max(1, int(self.cfg.get("failure_threshold", 2)))
        self.backoff = self.cfg.get("backoff", {})
        self.max_attempts = max(1, min(10, int(self.backoff.get("attempts", 3))))
        self.cooldown = max(60, int(self.backoff.get("cooldown", 900)))
        self.run_id = uuid.uuid4().hex
        self._stop = threading.Event()
        self._repair_lock = threading.Lock()
        self._cycle_lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self.last_beat = power.awake_seconds()
        self.last_diag: Diagnosis | None = None
        self.paused = False
        self.recovering = False
        self._reset_confirmation()
        self._auth_read_at = 0.0
        self._resource_read_at = 0.0
        self._https_read_at = 0.0
        self._report_retry_ts = 0.0
        self._egress_failures = 0
        self._poll_period = self.interval
        self._st = state.load()
        self._st["pid"] = os.getpid()
        self._st["worker_version"] = __version__
        self._st.pop("in_repair", None)
        self._st.pop("offline_auto_join", None)
        self._last_auth_cache = None
        retry = self._st.get("retry", {})
        self.failover = {}
        if self.failover_scope and retry.get("failover_scope") == self.failover_scope:
            if retry.get("ssid") in self.failover_scope[:2]:
                self.ssid = self.cfg["ssid"] = retry["ssid"]
                self.failover = dict(retry.get("failover", {}))
        self.rejected_ssids = set(retry.get("rejected_ssids", [])) if retry.get("failover_scope") == self.failover_scope else set()
        if retry.get("ssid") != self.ssid:
            retry = {}
        self.retry_guid = retry.get("guid", "")
        self.attempt = int(retry.get("attempt", 0))
        self.next_attempt_ts = float(retry.get("next_ts", 0))
        self.operator_required = bool(retry.get("operator_required", False))
        self.incident_ts = retry.get("incident_ts")
        self.incident = self._st.get("open_incident")
        self.fault_attempts = dict(retry.get("fault_attempts", {}))
        if self.failover.get("phase") == "done" and self.incident_ts is not None:
            # Older workers stopped after trying both networks. Resume only after a fresh check.
            self._set_recheck(self.ssid, 1)
        if self.enforce_policy and "fault_attempts" not in retry and self.retry_guid:
            if (self.incident or {}).get("interface_guid") == self.retry_guid:
                for entry in self.incident.get("actions", []):
                    actions = entry.get("actions", [])
                    if actions == ["renew_ip"]:
                        fault = NetStatus.NO_IP.value
                    elif actions == ["reconnect"]:
                        fault = NetStatus.WIFI_DISCONNECTED.value
                    else:
                        continue
                    self.fault_attempts[fault] = self.fault_attempts.get(fault, 0) + 1

    def start(self) -> None:
        if not self.alive:
            self._thread = threading.Thread(target=self._run, name="guard-loop", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=10)

    @property
    def alive(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def heartbeat_age(self) -> float:
        return power.awake_seconds() - self.last_beat

    def enabled_faults(self) -> list[str]:
        config = policy.current() if self.auto_enabled and self.enforce_policy else {}
        return config.get("enabled_faults", []) if config.get("ssid") == self.ssid else []

    def _mode(self) -> str:
        if self.auto_enabled and (not self.enforce_policy or self.enabled_faults() or self._failover_allowed()):
            return "automatic"
        return "observe"

    def _failover_allowed(self) -> bool:
        return bool(self.failover_scope and self.auto_enabled and self.cfg.get("enforce_ssid", True)
                    and policy.permits_failover(*self.failover_scope))

    def _select_ssid(self, ssid: str) -> None:
        if self.ssid == ssid:
            return
        # Returning to an SSID must not replenish its DHCP or direct repair budget.
        budgets = self.failover.setdefault("repair_by_ssid", {})
        budgets[self.ssid] = {
            "attempt": self.attempt, "next_ts": self.next_attempt_ts, "fault_attempts": self.fault_attempts.copy(),
        }
        saved = budgets.pop(ssid, {})
        self.ssid = self.cfg["ssid"] = ssid
        self.attempt = saved.get("attempt", 0)
        self.next_attempt_ts = saved.get("next_ts", 0)
        self.operator_required = ssid in self.rejected_ssids
        self.fault_attempts = dict(saved.get("fault_attempts", {}))
        self._last_auth_cache = None
        self._auth_read_at = self._https_read_at = 0

    def _allowed(self, diagnosis: Diagnosis) -> bool:
        if self.enforce_policy and diagnosis.status is NetStatus.NO_IP and diagnosis.ipv4:
            return False
        return self.auto_enabled and (
            not self.enforce_policy or policy.permits(self.ssid, diagnosis.interface_guid, diagnosis.status.value)
        )

    def _associated_without_ip(self, d: Diagnosis) -> bool:
        """A failed scan cannot authorize a switch, but a known association can still renew DHCP."""
        return bool(
            self.enforce_policy and d.status is NetStatus.NO_IP and not d.ipv4
            and d.ssid == self.ssid and d.interface_guid == self.interface_guid and self.interface_guid
            and not d.evidence.get("auth_credentials_rejected") and self.ssid not in self.rejected_ssids
        )

    def _retry_limit_reached(self, d: Diagnosis) -> bool:
        return self.enforce_policy and self.fault_attempts.get(d.status.value, 0) >= self.max_attempts

    def _retry_limit_message(self, d: Diagnosis) -> str:
        return f"{d.text}，已达到 {self.max_attempts} 次自动修复上限。确认目标网络恢复前暂停此类修复。"

    def snapshot(self) -> Snapshot:
        d = self.last_diag
        status = d.text if d else "初始化中"
        if self._mode() == "observe":
            status += "（观察）"
        incident = self.incident
        attention = (incident or {}).get("attention", {})
        pending = self.failover.copy()
        other_ssid = bool(d and d.ssid and d.ssid != self.ssid
                          and d.status in (NetStatus.WRONG_SSID, NetStatus.OFF_TARGET))
        offline_fallback = bool(other_ssid and d.evidence.get("offline_auto_join"))
        if offline_fallback:
            status = "Windows 自动连接的 Wi-Fi 无法上网，正在查找校园网"
        elif other_ssid:
            status = f"当前连接 {d.ssid}，目标为 {self.ssid}"
        if attention.get("reason") != "credentials":
            if other_ssid and not offline_fallback:
                attention = {}
            elif pending.get("phase") == "recheck" and incident and self._failover_allowed():
                deadline = events.utc_to_local_str(pending.get("next_check_ts"))
                attention = {"message": f"公网未恢复，预计 {deadline} 复验 {pending['next_ssid']}。",
                             "key": f"{incident['id']}:failover_recheck"}
            elif d and self._retry_limit_reached(d) and incident:
                attention = {"message": self._retry_limit_message(d), "key": f"{incident['id']}:{d.status.value}"}
        return Snapshot(
            status=status, healthy=bool(d and d.healthy), drop_count=int(self._st.get("drop_count", 0)),
            last_auth=events.utc_to_local_str(self._last_auth_cache),
            last_check=time.strftime("%H:%M:%S", time.localtime(d.ts)) if d else "-",
            fail_streak=0 if other_ssid else self.fail_streak, paused=self.paused, ssid=d.ssid if d else "",
            detail=d.detail if d else "", recovering=self.recovering,
            skipped=not d or (not offline_fallback and (other_ssid or d.status in (NetStatus.OFF_TARGET, NetStatus.UNKNOWN))),
            attention=attention.get("message", ""), attention_key=attention.get("key", ""),
        )

    def manual_reconnect(self) -> bool:
        if self.failover_scope:
            self._cycle_once(force=True)
            return bool(self.last_diag and self.last_diag.healthy)
        if self.enforce_policy:
            detected = diagnose.diagnose(self.cfg)
            self._remediate(detected)
            return bool(self.last_diag and self.last_diag.healthy)
        if not self.auto_enabled or not self._repair_lock.acquire(blocking=False):
            return False
        try:
            link = wlan.query(self.ssid, self.interface_guid)
            if not self.ssid or link.error or not link.interface_guid:
                return False
            result = self._exec("reconnect", link.interface_guid)
            self.last_diag = diagnose.diagnose(self.cfg)
            verified = self._verify_public(self.last_diag, link.interface_guid)
            journal.record("manual_result", self.run_id, verified=verified, action_ok=result)
            if verified:
                self._clear_outage()
                self._save()
            return verified
        finally:
            self._repair_lock.release()

    def _reset_confirmation(self) -> None:
        """Restart consecutive sampling without granting new repair or authentication attempts."""
        self.fail_streak = 0
        self._pending_recheck: _Recheck | None = None
        self._unassociated_samples = 0
        self._auto_join_record = None
        self._auto_join_failures = 0

    def set_paused(self, paused: bool) -> None:
        if self.paused != paused:
            self._reset_confirmation()
        self.paused = paused
        log.info("守护已%s", "暂停" if paused else "恢复")

    def _refresh_auth_time(self, interface_guid: str) -> None:
        if not interface_guid:
            return
        self._auth_read_at = time.time()
        if self.enforce_policy:
            observed = events.query(self.ssid, interface_guid, events.AUDIT_EVENTS, limit=200)
            if observed is None:
                return
            cursor = self._st.get("wlan_event_cursor", {})
            if self.failover_scope:
                cursor = self._st.get("wlan_event_cursors", {}).get(self.ssid, {})
            stamp = cursor.get("ts", time.time() - 86400) if cursor.get("guid") == interface_guid else time.time() - 86400
            key = (stamp, cursor.get("record_id", 0))
            for item in reversed(observed):
                order = (item.timestamp, item.record_id)
                if order > key:
                    try:
                        journal.archive("wlan-events", {"ssid": self.ssid, "interface_guid": interface_guid, **asdict(item)})
                    except OSError:
                        log.warning("无线事件归档暂不可写，下轮从原记录继续")
                        break
                    position = {"guid": interface_guid, "ts": item.timestamp, "record_id": item.record_id}
                    if self.failover_scope:
                        self._st.setdefault("wlan_event_cursors", {})[self.ssid] = position
                    else:
                        self._st["wlan_event_cursor"] = position
            ts = next((item.timestamp for item in observed if item.event_id == 12012), None)
        else:
            ts = events.last_success_ts(self.ssid, interface_guid)
        if ts:
            self._last_auth_cache = ts
            if ts != self._st.get("last_auth_ts") or interface_guid != self._st.get("last_auth_guid"):
                journal.record("native_authentication", self.run_id, event_ts=ts, event_id=12012)
            self._st["last_auth_ts"] = ts
            self._st["last_auth_guid"] = interface_guid
            self._st["last_auth_ssid"] = self.ssid

    def _save(self) -> bool:
        self._st["retry"] = {
            "ssid": self.ssid, "guid": self.retry_guid, "attempt": self.attempt, "next_ts": self.next_attempt_ts,
            "operator_required": self.operator_required, "incident_ts": self.incident_ts,
            "fault_attempts": self.fault_attempts.copy(),
        }
        if self.failover_scope:
            self._st["retry"].update(failover_scope=self.failover_scope, failover=self.failover.copy(),
                                     rejected_ssids=sorted(self.rejected_ssids))
        self._st["open_incident"] = self.incident
        return state.save(self._st) is not False

    def _history(self, mode: str, status: str, now: float) -> None:
        existing = self._st.get("continuous", {})
        if existing.get("run") != self.run_id or journal.observation_gap(existing.get("last_sample_ts", 0), now, self._poll_period):
            existing = {"run": self.run_id, "first_sample_ts": now, "status_counts": {}, "modes": {}, "samples": 0}
        existing["last_sample_ts"] = now
        existing["longest_continuous_seconds"] = now - existing["first_sample_ts"]
        existing["samples"] += 1
        for name, value in (("status_counts", status), ("modes", mode)):
            existing[name][value] = existing[name].get(value, 0) + 1
        self._st["continuous"] = existing

    def _incident_snapshot(self, d: Diagnosis, https: bool | None = None) -> dict:
        return {
            "ts": d.ts, "status": d.status.value, "interface": d.interface_name,
            "ssid": d.ssid if d.ssid in (self.ssid, *self.failover_scope[:2]) else "",
            "target_associated": d.ssid == self.ssid, "ipv4_assigned": bool(d.ipv4),
            "gateway_configured": bool(d.gateway), "gateway_icmp": d.gateway_ok,
            "gateway_ping": d.evidence.get("gateway_ping"),
            "wlan_dns": d.dns_ok, "public_tcp": d.internet_ok,
            "public_https": d.evidence.get("https_ok") if https is None else https,
            "credentials_need_attention": bool(d.evidence.get("auth_credentials_rejected")),
            "auth_record_id": d.evidence.get("auth_record_id"), "auth_error": d.evidence.get("auth_error"),
        }

    def _write_incident(self, d: Diagnosis, *, verified: bool | None, finished: bool, refresh_events: bool = False) -> None:
        if not self.incident:
            return
        self.incident["latest"] = self._incident_snapshot(d, verified)
        if finished:
            self.incident["ended_ts"] = time.time()
            elapsed = self.incident["ended_ts"] - self.incident["started_ts"] + self.incident.get("clock_rollback_s", 0)
            self.incident["duration_s"] = round(max(0, elapsed), 3)
            self.incident["outcome"] = journal.incident_outcome(self.incident)
            if verified is True:
                self.incident.pop("attention", None)
        if finished or refresh_events or "windows_wlan_events" not in self.incident:
            observed = events.query(self.incident.get("ssid", self.ssid), self.incident["interface_guid"],
                                    events.AUDIT_EVENTS, limit=200)
            if observed is not None:
                self.incident["windows_wlan_events"] = [
                    asdict(item) for item in observed if item.timestamp >= self.incident["started_ts"] - 300
                ]
            if (finished and verified is True and d.interface_guid == self.incident["interface_guid"]
                    and d.ssid in self.failover_scope[:2] and d.ssid != self.incident.get("ssid")):
                target_events = events.query(d.ssid, d.interface_guid, events.AUDIT_EVENTS, limit=200)
                self.incident["recovery_wlan_events"] = {
                    "ssid": d.ssid, "available": target_events is not None,
                    "events": [asdict(item) for item in target_events or []
                               if self.incident["started_ts"] <= item.timestamp <= self.incident["ended_ts"]],
                }
        if self.enforce_policy:
            try:
                journal.incident_file(self.incident)
            except OSError:
                if not self._st.get("incident_write_pending"):
                    log.warning("故障报告暂不可写，继续检测和恢复，稍后重试写入")
                self._st["incident_write_pending"] = True
                if finished:
                    self._st.setdefault("pending_reports", {})[self.incident["id"]] = self.incident
            else:
                self._st.pop("incident_write_pending", None)
        if finished:
            self.incident = None

    def _retry_reports(self, now: float) -> None:
        pending = self._st.get("pending_reports", {})
        if now < self._report_retry_ts or not (pending or self._st.get("incident_write_pending")):
            return
        self._report_retry_ts = now + 60
        try:
            for key in list(pending):
                journal.incident_file(pending[key])
                del pending[key]
            if self.incident:
                journal.incident_file(self.incident)
        except OSError:
            return
        self._st.pop("pending_reports", None)
        self._st.pop("incident_write_pending", None)

    def _alert(self, reason: str, message: str, d: Diagnosis) -> None:
        if not self.incident:
            return
        key = f"{self.incident['id']}:{reason}"
        history = self.incident.setdefault("alerts", [])
        if any(item["key"] == key for item in history):
            return
        if reason != "credentials" and (self.incident.get("attention") or {}).get("reason") == "credentials":
            return
        item = {"key": key, "reason": reason, "message": message, "ts": time.time()}
        history.append(item)
        self.incident["attention"] = item
        journal.record("attention", self.run_id, reason=reason, incident=self.incident["id"])
        log.warning("%s", message)
        self._write_incident(d, verified=d.evidence.get("https_ok"), finished=False, refresh_events=True)

    def _clear_outage(self) -> None:
        self._reset_confirmation()
        self.attempt = 0
        self._egress_failures = 0
        self._poll_period = self.interval
        self.fault_attempts.clear()
        self.failover.clear()
        self._st.pop("offline_auto_join", None)
        self.next_attempt_ts = 0
        self.incident_ts = None
        self.incident = None
        self.operator_required = False
        self._st["consecutive_failures"] = 0

    def _run(self) -> None:
        mode = self._mode()
        journal.record("start", self.run_id, version=__version__, mode=mode, pid=self._st.get("pid"),
                       scan_confirmation="wlan_acm",
                       https_interval_s=HTTPS_BASELINE_SECONDS, single_join_cooldown_s=self.cooldown,
                       failover_rechecks="backoff" if self._failover_allowed() else "disabled")
        last_sleep = power.sleep_seconds()
        next_check = self.last_beat
        next_checkpoint = self.last_beat
        while not self._stop.is_set():
            self.last_beat = power.awake_seconds()
            total_sleep = power.sleep_seconds()
            if total_sleep - last_sleep >= 2.0:
                journal.record("resume", self.run_id, slept_s=round(total_sleep - last_sleep, 2))
                self._reset_confirmation()
                self._https_read_at = 0
                self._st.pop("continuous", None)
                next_check = self.last_beat
            last_sleep = total_sleep

            if self.last_beat >= next_check:
                cycle_started = self.last_beat
                if self.paused:
                    self._st.pop("continuous", None)
                    journal.record("sample", self.run_id, status="paused", mode=self._mode(), paused=True, interval_s=self.interval)
                else:
                    try:
                        self._cycle_once()
                        if self.last_beat >= next_checkpoint:
                            next_checkpoint = self.last_beat + 1800
                            journal.export_observation_checkpoints(self._st.get("continuous", {"longest_continuous_seconds": 0}))
                    except Exception:
                        log.exception("本轮检测异常")
                next_check = cycle_started + (self.interval if self.paused else self._poll_period)
            self._stop.wait(min(1.0, self.interval))

    def _cycle_once(self, force: bool = False) -> None:
        if self.paused or not self._cycle_lock.acquire(blocking=False):
            return
        try:
            self._check_connection(force)
        finally:
            self._cycle_lock.release()

    def _adjust_deadlines(self, now: float) -> None:
        """Keep the remaining wait bounded if the Windows wall clock moves backwards."""
        previous = self._st.get("last_sample_ts") or now
        if previous <= now:
            return
        offset = previous - now
        self.next_attempt_ts = max(0, self.next_attempt_ts - offset)
        if "next_check_ts" in self.failover:
            self.failover["next_check_ts"] -= offset
        for target, due in self.failover.get("join_after", {}).items():
            self.failover["join_after"][target] = due - offset
        for budget in self.failover.get("repair_by_ssid", {}).values():
            budget["next_ts"] = max(0, budget.get("next_ts", 0) - offset)
        if self.incident_ts is not None:
            self.incident_ts -= offset
            if self.incident:
                self.incident["clock_rollback_s"] = self.incident.get("clock_rollback_s", 0) + offset
        self._auth_read_at = self._https_read_at = self._resource_read_at = self._report_retry_ts = 0
        self._reset_confirmation()
        self._st.pop("continuous", None)
        journal.record("clock_rollback", self.run_id, offset_s=round(offset, 3))

    def _can_recheck(self, d: Diagnosis, now: float) -> bool:
        return bool(
            self.ssid == events.REAUTH_SSID and self._associated_without_ip(d)
            and d.evidence.get("onex") is True and d.evidence.get("dhcp_enabled") is True
            and d.evidence.get("if_index") and self.threshold == 2 and self.interval > FAST_RECHECK_SECONDS
            and policy.PORTAL_SSID in self.failover_scope[:2] and self._failover_allowed()
            and not self.paused and not self._stop.is_set() and not self.operator_required
            and not self.rejected_ssids and not self.failover.get("phase")
            and not self.failover.get("join_after") and now >= self.failover.get("next_check_ts", 0)
            and now >= self.next_attempt_ts and not self._retry_limit_reached(d)
        )

    def _same_recheck(self, d: Diagnosis, token: _Recheck, now: float) -> bool:
        return (self._can_recheck(d, now) and d.evidence["if_index"] == token.if_index
                and events.reauth_renewal_timeout(self.interface_guid, now) == token.proof)

    def _plan_recheck(self, d: Diagnosis, started: float, now: float, force: bool) -> bool:
        """Return True only when an extra sample must not advance the normal recovery path."""
        pending, self._pending_recheck = self._pending_recheck, None
        if force:
            return False
        if pending:
            if started >= pending.normal_due:
                return False
            confirmed = self.fail_streak == 1 and self._same_recheck(d, pending, now)
            outcome = "confirmed" if confirmed else ("healthy" if d.healthy else "deferred")
            journal.record("fast_recheck", self.run_id, incident=(self.incident or {}).get("id"),
                           result=outcome, status=d.status.value)
            if self.incident and "fast_recheck" in self.incident:
                self.incident["fast_recheck"].update(result=outcome, checked_ts=now)
            if confirmed:
                d.evidence["fast_recheck"] = pending
            elif not d.healthy:
                # An early sample of a different fault is not a second confirmation.
                self._poll_period = max(1.0, pending.normal_due - started)
                if not self._associated_without_ip(d) or d.evidence.get("if_index") != pending.if_index:
                    self._reset_confirmation()
                return not d.evidence.get("auth_credentials_rejected")
            return False

        if (self.fail_streak or not self._can_recheck(d, now)
                or (self.incident and (self.incident.get("ssid") != self.ssid or "fast_recheck" in self.incident))):
            return False
        proof = events.reauth_renewal_timeout(self.interface_guid, now)
        if (proof and 0 <= now - proof["no_address_ts"] <= 12
                and proof["dhcp_ts"] > (self._st.get("last_ok_ts") or 0)):
            self._pending_recheck = _Recheck(proof, d.evidence["if_index"], started + self.interval)
            self._poll_period = FAST_RECHECK_SECONDS
        return False

    def _check_connection(self, force: bool) -> None:
        started = time.time()
        self._adjust_deadlines(started)
        self._retry_reports(started)
        previous = self.last_diag
        self._st.pop("offline_auto_join", None)
        if self.failover_scope:
            link = wlan.query(self.ssid, self.interface_guid)
            if not link.error and link.connected and link.interface_guid == self.interface_guid:
                if link.ssid in self.failover_scope[:2]:
                    self._select_ssid(link.ssid)
        d = self._read_network(self.ssid)
        now = time.time()
        if self.enforce_policy and d.healthy and (self.incident_ts is not None or now - self._https_read_at >= HTTPS_BASELINE_SECONDS):
            https = d.evidence.get("https_ok") or diagnose.diagnose_https(d, self.ssid)
            now = time.time()
            self._https_read_at = now
            self._st["last_https"] = {"time": now, "verified": https, "ssid": self.ssid}
            journal.record("https_baseline", self.run_id, **self._st["last_https"])
        self.last_diag = d
        mode = self._mode()
        self._history(mode, d.status.value, now)
        if d.interface_guid and d.interface_guid != self.retry_guid:
            self._clear_outage()
            self.retry_guid = d.interface_guid
        unassociated = (d.interface_guid == self.interface_guid and not d.ssid
                        and d.status in (NetStatus.WIFI_DISCONNECTED, NetStatus.AUTH_FAILED, NetStatus.OFF_TARGET))
        self._unassociated_samples = self._unassociated_samples + 1 if unassociated else 0
        if (self.failover.get("phase") == "recheck" and d.interface_guid == self.interface_guid
                and d.ssid in self.failover_scope[:2] and d.status is not NetStatus.UNKNOWN):
            self.failover["recheck_linked"] = True
        self._egress_failures = self._egress_failures + 1 if d.status is NetStatus.UPSTREAM_DOWN else 0
        egress_delay = min(120, self.interval * (2 ** min(4, self._egress_failures)))
        self._poll_period = max(self.interval, egress_delay)
        if self.failover.get("phase") in ("await_visibility", "recheck"):
            self._poll_period = min(self._poll_period, self.interval, FAILOVER_RECHECK_SECONDS)
        elif self._egress_failures and self._failover_allowed():
            # First confirm the outage at the normal cadence. Rotation has its own backoff.
            self._poll_period = self.interval
        defer = self._plan_recheck(d, started, now, force)
        self._st.update(
            total_checks=int(self._st.get("total_checks", 0)) + 1,
            last_status=d.status.value, last_sample_ts=now, mode=mode, last_interface=d.interface_name,
        )
        journal.record(
            "sample", self.run_id, status=d.status.value, ssid=self.ssid, mode=mode, interval_s=self._poll_period,
            time=now, segment_start=self._st["continuous"]["first_sample_ts"],
            https=d.evidence.get("https_ok"),
            other_association=bool(d.ssid and d.ssid != self.ssid and d.ssid not in self.failover_scope[:2]),
            gw=d.gateway_ok, dns=d.dns_ok, tcp=d.internet_ok, tcp_ms=d.latency_ms,
            gateway_ping=d.evidence.get("gateway_ping"),
        )
        if now - self._auth_read_at >= 300:
            self._refresh_auth_time(d.interface_guid)
        if self.enforce_policy and now - self._resource_read_at >= 300:
            self._resource_read_at = now
            try:
                self._st["resources"] = {"time": now, **metrics.current()}
                journal.archive("resources", self._st["resources"])
            except OSError:
                log.warning("本次资源采样或归档失败，继续网络检测")
        if defer:
            self._st["consecutive_failures"] = self.fail_streak
            self._save()
            return
        if d.healthy:
            self._finish_observed(d, now)
            self._save()
            return
        if (self.failover_scope and d.ssid and d.ssid not in self.failover_scope[:2]
                and d.status in (NetStatus.OFF_TARGET, NetStatus.WRONG_SSID)):
            self.fail_streak = self._st["consecutive_failures"] = 0
            self._check_auto_join(d, previous, now)
            self._save()
            return
        self._auto_join_record = None
        self._auto_join_failures = 0
        missing_target = self._failover_allowed() and d.status is NetStatus.OFF_TARGET and not d.ssid and d.interface_guid
        if d.status in (NetStatus.OFF_TARGET, NetStatus.UNKNOWN) and not missing_target:
            self.fail_streak = 0
            self._st["consecutive_failures"] = 0
            self._save()
            return

        if self.incident_ts is None:
            self._begin_incident(d, previous, now)
        if self._pending_recheck and self.incident:
            detail = dict(self._pending_recheck.proof, scheduled_ts=now, delay_s=FAST_RECHECK_SECONDS)
            self.incident["fast_recheck"] = detail
            journal.record("fast_recheck", self.run_id, incident=self.incident["id"], result="scheduled", **detail)
        self.fail_streak += 1
        if self.enforce_policy and d.evidence.get("auth_credentials_rejected"):
            if self.failover_scope:
                self.rejected_ssids.add(self.ssid)
            if not self.operator_required:
                journal.record("escalation", self.run_id, fault=d.status.value, reason="credentials_require_attention")
            self.operator_required = True
            self._alert("credentials", "Windows 拒绝校园网凭据，已停止自动重试。请检查 Windows 认证提示。", d)
        elif (self.enforce_policy and d.status is not NetStatus.WRONG_SSID
              and self.failover.get("phase") not in ("await_visibility", "recheck")
              and now - self.incident_ts >= 60 and not self._allowed(d)):
            self._alert("observe_only", f"{d.text}持续存在；已保留本地故障报告，等待人工处理。", d)
        self._st["consecutive_failures"] = self.fail_streak
        self._save()
        should_check = force or self.fail_streak >= self.threshold
        phase = self.failover.get("phase")
        can_failover = self._failover_allowed() and (phase != "done" or not d.ssid)
        if should_check and can_failover and self._failover_due(d, now):
            if d.interface_guid != self.interface_guid or (d.ssid and d.ssid != self.ssid):
                return
            d = self._try_failover(d)
            if d is None or d.healthy or not d.ssid:
                return
        elif can_failover and (phase not in ("await_visibility", "recheck") or not d.ssid):
            return
        awaiting_scan = can_failover and (self.failover.get("scan_pending") or self.failover.get("waiting_for_either"))
        if awaiting_scan and not self._associated_without_ip(d):
            return
        if should_check and not awaiting_scan and self._try_portal_recovery(d):
            return
        if (not self._allowed(d) or self.paused or self.operator_required
                or now < self.next_attempt_ts or self._retry_limit_reached(d)):
            return
        if should_check:
            confirmed = self._read_network(self.ssid)
            if (confirmed.interface_guid == d.interface_guid and confirmed.ssid == d.ssid
                    and confirmed.status is d.status and (not awaiting_scan or self._associated_without_ip(confirmed))):
                self._remediate(confirmed)

    def _begin_incident(self, d: Diagnosis, previous: Diagnosis | None, now: float) -> None:
        self.incident_ts = now
        self._st["drop_count"] = int(self._st.get("drop_count", 0)) + 1
        journal.record("incident", self.run_id, fault=d.status.value, interface=d.interface_name,
                       auth_record=d.evidence.get("auth_record_id"))
        log.warning("检测到目标网络异常：%s", d.text)
        if self.enforce_policy:
            self.incident = {
                "id": uuid.uuid4().hex, "ssid": self.ssid, "interface_guid": d.interface_guid,
                "started_ts": now, "fault": d.status.value,
                "before": self._incident_snapshot(previous) if previous else None,
                "during": self._incident_snapshot(d), "actions": [],
                "last_https_sample": self._st.get("last_https"),
            }
            self._write_incident(d, verified=None, finished=False)

    def _auto_join_id(self, d: Diagnosis) -> int | None:
        if not self.enforce_policy or d.interface_guid != self.interface_guid or not self._failover_allowed():
            return None
        since = self._st.get("last_ok_ts") or self._st.get("first_run_ts")
        if not since:
            return None
        return events.offline_auto_join(d.ssid, self.interface_guid, tuple(self.failover_scope[:2]), since,
                                        failed_join=self.failover.get("confirmed_join_failure"))

    def _check_auto_join(self, d: Diagnosis, previous: Diagnosis | None, now: float) -> None:
        """Resume an interrupted campus outage only after a proven, offline Windows auto-join."""
        record = self._auto_join_id(d)
        if record is None:
            self._auto_join_record = None
            self._auto_join_failures = 0
            return
        reachable = diagnose.associated_https(d)
        no_ipv4 = bool(d.evidence.get("no_ipv4"))
        identity = (record, d.ipv4, no_ipv4)
        if identity != self._auto_join_record:
            self._auto_join_record = identity
            self._auto_join_failures = 0
        journal.record("auto_join_check", self.run_id, association_record=record, public_https=reachable,
                       no_ipv4=no_ipv4)
        if reachable is not False and not no_ipv4:
            self._auto_join_failures = 0
            return
        self._auto_join_failures += 1
        if self._auto_join_failures < max(2, self.threshold):
            return
        self._st["offline_auto_join"] = d.evidence["offline_auto_join"] = record
        d.evidence["https_ok"] = reachable
        if self.incident_ts is None:
            self._begin_incident(d, previous, now)
        if self.incident:
            self.incident["offline_auto_join"] = {"record_id": record, "public_https": reachable,
                                                  "no_ipv4": no_ipv4, "checked_ts": now}
            self._alert("auto_join_offline", "Windows 自动连接的 Wi-Fi 无法上网，正在查找校园网。", d)
        if self._failover_due(d, now):
            self._try_failover(d)

    def _failover_due(self, d: Diagnosis, now: float) -> bool:
        """A confirmed loss of the campus association starts one new search, not a new retry budget."""
        prior = self.failover
        if (prior.get("phase") == "recheck" and prior.get("recheck_linked")
                and d.interface_guid == self.interface_guid
                and (not d.ssid or d.evidence.get("offline_auto_join"))):
            if not d.ssid and self._unassociated_samples < self.threshold:
                return False
            # An external network reaches this point only after the Windows and HTTPS checks.
            # Consume this transition before scanning, including across a process restart.
            self._unassociated_samples = 0
            prior["pending_link_loss"] = {
                "reason": "offline_auto_join" if d.evidence.get("offline_auto_join") else "association_lost",
                "confirmed_ts": now, "previous_wait_s": round(max(0, prior.get("next_check_ts", now) - now), 3),
                "recheck_round": prior.get("recheck_round", 0),
            }
            prior.update(phase="await_visibility", recheck_linked=False, waiting_for_either=True,
                         next_check_ts=now)
        return now >= prior.get("next_check_ts", 0)

    def _read_network(self, ssid: str) -> Diagnosis:
        cfg = {**self.cfg, "ssid": ssid}
        checked = diagnose.diagnose(cfg)
        if self.enforce_policy and not checked.healthy:
            diagnose.crosscheck_failure(checked, cfg)
        self.last_beat = power.awake_seconds()
        return checked

    def _diagnose_target(self, ssid: str) -> Diagnosis:
        checked = self._read_network(ssid)
        if checked.healthy and checked.evidence.get("https_ok") is not True:
            diagnose.diagnose_https(checked, ssid)
        return checked

    def _still_offline(self, sample: Diagnosis) -> bool:
        reachable = diagnose.associated_https(sample)
        no_ipv4 = bool(sample.evidence.get("no_ipv4"))
        if reachable is not False and not no_ipv4:
            return False
        record = self._auto_join_id(sample)
        return record is not None and self._auto_join_record == (record, sample.ipv4, no_ipv4)

    def _scan_targets(self, d: Diagnosis) -> wlan.ScanResult:
        scan = wlan.scan_networks(
            self.interface_guid, tuple(self.failover_scope[:2]), run_id=self.run_id,
            incident_id=self.incident["id"] if self.incident else None,
        )
        self.last_beat = power.awake_seconds()
        self._st["last_scan"] = asdict(scan)
        if trigger := self.failover.pop("pending_link_loss", None):
            search = {**trigger, "scan_id": scan.scan_id, "scan_status": scan.status}
            journal.record("link_loss_search", self.run_id, incident=(self.incident or {}).get("id"), **search)
            if self.incident:
                self.incident["last_link_loss_search"] = search
                self.incident["link_loss_search_count"] = self.incident.get("link_loss_search_count", 0) + 1
        if self.incident:
            self.incident["scan_count"] = self.incident.get("scan_count", 0) + 1
            self.incident["last_scan"] = self._st["last_scan"]
            self._write_incident(d, verified=d.evidence.get("https_ok"), finished=False)
        self._save()
        return scan

    def _switch_and_verify(
        self, source: str, target: str, scan: wlan.ScanResult, auto_join: Diagnosis | None = None,
        *, no_ip_if_index: int | None = None,
    ) -> tuple[Diagnosis, str]:
        start = time.time()
        dispatch_ts = None

        def permit_switch() -> bool:
            nonlocal dispatch_ts
            if self.paused or self._stop.is_set() or not self._failover_allowed():
                return False
            dispatch_ts = time.time()
            return True

        recent = events.recent_auth_failure(target, self.interface_guid)
        if recent and recent.credentials_rejected:
            self.rejected_ssids.add(target)
        if target in self.rejected_ssids:
            action = "credentials_rejected"
        elif self.paused or self._stop.is_set() or not self._failover_allowed():
            action = "disabled"
        else:
            attempts = self.failover.setdefault("connection_attempts", {})
            previous_due = self.failover.get("join_after", {}).get(target)
            attempts[target] = attempts.get(target, 0) + 1
            if attempts[target] >= self.max_attempts:
                self.failover.setdefault("join_after", {})[target] = time.time() + self.cooldown
            self._save()
            result = remedy.reconnect(
                target, timeout=12, interface_guid=self.interface_guid, scan=scan,
                switch_from=(source,) if source else (),
                confirm_source=(lambda: self._still_offline(auto_join)) if auto_join else None,
                no_ip_if_index=no_ip_if_index,
                permit_switch=permit_switch,
            )
            self.last_beat = power.awake_seconds()
            action = result.reason or ("connected" if result.ok else "connect_failed")
            if action == "connected":
                # Association with IPv4 succeeded. An Internet outage has its own rotation timer.
                attempts.pop(target, None)
                self.failover.get("join_after", {}).pop(target, None)
                self.failover.get("absent_scans", {}).pop(target, None)
            elif action != "connect_failed":
                attempts[target] -= 1
                if previous_due is None:
                    self.failover.get("join_after", {}).pop(target, None)
                else:
                    self.failover["join_after"][target] = previous_due
            elif attempts[target] >= self.max_attempts:
                self.failover.setdefault("join_after", {})[target] = time.time() + self.cooldown
        command_end = time.time()
        checked = self._diagnose_target(target)
        if action == "connected" and checked.status is NetStatus.UNKNOWN and not self._stop.wait(2):
            # IP assignment can change while Windows finishes associating. Discard that sample.
            link = wlan.query(target, self.interface_guid)
            if (link.connected and not link.error and link.ssid == target and link.interface_guid == self.interface_guid):
                checked = self._diagnose_target(target)
        if checked.evidence.get("auth_credentials_rejected"):
            self.rejected_ssids.add(target)
        audit = {
            "check_id": uuid.uuid4().hex, "incident": (self.incident or {}).get("id"),
            "recheck_round": self.failover.get("recheck_round", 0),
            "time": start, "from_ssid": source, "target_ssid": target, "action": action,
            "scan_id": scan.scan_id,
            "status": checked.status.value, "verified": action == "connected" and self._verified_target(checked, target),
            "public_https": checked.evidence.get("https_ok"),
            "gw": checked.gateway_ok, "gateway_ping": checked.evidence.get("gateway_ping"),
            "duration_s": round(time.time() - start, 3),
        }
        if auto_join:
            audit["from_ssid"] = None
            audit["auto_join_record"] = auto_join.evidence["offline_auto_join"]
            audit["managed_origin"] = self.ssid
            if (action == "connect_failed" and dispatch_ts is not None and checked.ssid == auto_join.ssid
                    and checked.interface_guid == self.interface_guid and checked.status in
                    (NetStatus.OFF_TARGET, NetStatus.WRONG_SSID)):
                proof = events.confirm_failed_join(
                    self.interface_guid, auto_join.ssid, target, audit["auto_join_record"],
                    dispatch_ts, command_end, self.failover.get("confirmed_join_failure"),
                )
                if proof:
                    self.failover["confirmed_join_failure"] = proof
                    audit["failed_connection_record"] = proof["failed_id"]
        journal.record("failover_check", self.run_id, **audit)
        try:
            journal.archive("failover-checks", {"kind": "failover_check", "run": self.run_id, **audit})
        except OSError:
            log.exception("切换复验归档写入失败，结果已写入滚动日志")
        if self.incident:
            checks = self.incident.setdefault("failover_checks", [])
            self.incident["failover_check_count"] = self.incident.get("failover_check_count", len(checks)) + 1
            checks.append(audit)
            # Keep the opening round plus a bounded tail in frequently rewritten state files.
            if len(checks) > RECENT_FAILOVER_CHECKS:
                checks[2:] = checks[-(RECENT_FAILOVER_CHECKS - 2):]
            self._write_incident(checked, verified=checked.evidence.get("https_ok"), finished=False)
        return checked, action

    def _verified_target(self, checked: Diagnosis, target: str) -> bool:
        return (checked.healthy and checked.ssid == target and checked.interface_guid == self.interface_guid
                and checked.evidence.get("https_ok") is True)

    def _finish_observed(self, checked: Diagnosis, now: float) -> None:
        """Close a healthy observation without claiming the guard performed a repair."""
        self.last_diag = checked
        self._st.update(last_status=checked.status.value, last_sample_ts=now, last_ok_ts=now)
        if checked.evidence.get("https_ok") is True:
            self.rejected_ssids.discard(self.ssid)
            self._st["last_https"] = {"time": now, "verified": True, "ssid": self.ssid}
        if self.incident_ts is not None:
            original = (self.incident or {}).get("ssid", self.ssid)
            event = "external_network_recovery" if original != self.ssid else "natural_recovery"
            journal.record(event, self.run_id, ssid=self.ssid, elapsed_s=round(now - self.incident_ts, 3))
            self._write_incident(checked, verified=checked.evidence.get("https_ok"), finished=True)
        self._clear_outage()

    def _accept_verified(self, checked: Diagnosis, record: str) -> None:
        self._select_ssid(checked.ssid)
        self.rejected_ssids.discard(checked.ssid)
        self.last_diag = checked
        now = time.time()
        self._st.update(last_status=checked.status.value, last_sample_ts=now, last_ok_ts=now,
                        last_https={"time": now, "verified": True, "ssid": checked.ssid})
        self._st[record] = {"time": now, "ssid": checked.ssid}
        self._write_incident(checked, verified=True, finished=True)
        self._clear_outage()

    def _await_visibility(self, d: Diagnosis, *, unconfirmed: bool = False, interrupted: bool = False) -> None:
        self.failover.update(phase="await_visibility", next_check_ts=time.time() + FAILOVER_RECHECK_SECONDS)
        self.failover["scan_pending"] = unconfirmed or interrupted
        self._poll_period = min(self.interval, FAILOVER_RECHECK_SECONDS)
        if interrupted:
            return
        if unconfirmed:
            self._alert("scan_unconfirmed", "Windows 未提供有效扫描结果，将继续扫描两条校园网。", d)
        elif not d.evidence.get("offline_auto_join"):
            self._alert("failover_waiting", "暂未发现可用的校园网，故障持续时会定期重新扫描。", d)

    def _set_recheck(self, last_ssid: str, round_number: int) -> None:
        delay = self._backoff_delay(round_number)
        next_ssid = next(ssid for ssid in self.failover_scope[:2] if ssid != last_ssid)
        self.failover.pop("scan_pending", None)
        self.failover.pop("waiting_for_either", None)
        self.failover.update(
            phase="recheck", recheck_round=round_number, next_ssid=next_ssid,
            next_check_ts=time.time() + delay, recheck_delay_s=delay,
        )
        self._poll_period = min(self.interval, delay)

    def _schedule_recheck(self, checked: Diagnosis, last_ssid: str, *, started_associated: bool = False) -> None:
        self._set_recheck(last_ssid, self.failover.get("recheck_round", 0) + 1)
        self._unassociated_samples = 0
        # A failed switch may have lost the source before its result was sampled.
        self.failover["recheck_linked"] = started_associated or (
            checked.interface_guid == self.interface_guid and checked.ssid in self.failover_scope[:2]
        )
        journal.record(
            "failover_backoff", self.run_id, incident=(self.incident or {}).get("id"),
            next_ssid=self.failover["next_ssid"], round=self.failover["recheck_round"],
            delay_s=self.failover["recheck_delay_s"], next_check_ts=self.failover["next_check_ts"],
        )
        self._alert("failover_recheck", "两条校园网都未通过公网验证，正在按退避间隔轮流复验。", checked)

    def _try_failover(self, d: Diagnosis) -> Diagnosis | None:
        if (self.paused or self._stop.is_set() or not self._failover_allowed()
                or d.interface_guid != self.interface_guid or not self._repair_lock.acquire(blocking=False)):
            return None
        try:
            self.recovering = self._st["in_repair"] = True
            self._save()
            scan = self._scan_targets(d)
            if self.paused or self._stop.is_set() or not self._failover_allowed():
                return None
            fast = d.evidence.get("fast_recheck")
            if fast and (scan.interface_guid != self.interface_guid or scan.status != "complete"
                         or not scan.can_connect(policy.PORTAL_SSID)):
                # An extra check cannot bring forward DHCP repair or spend a retry.
                self._poll_period = max(1.0, fast.normal_due - self._st["last_sample_ts"])
                journal.record("fast_recheck", self.run_id, incident=(self.incident or {}).get("id"),
                               result="backup_unconfirmed")
                return None
            if scan.status != "complete" or scan.interface_guid != self.interface_guid:
                self._await_visibility(d, unconfirmed=True)
                return d if scan.interface_guid == self.interface_guid and self._associated_without_ip(d) else None
            link = wlan.query(self.ssid, self.interface_guid)
            if (link.error or not link.available or link.interface_guid != d.interface_guid
                    or link.connected != bool(d.ssid) or link.ssid != d.ssid):
                # A Windows or user-initiated association during the scan takes precedence.
                journal.record("failover_precheck", self.run_id, scan_id=scan.scan_id, initial=d.status.value,
                               confirmed="association_changed", same_link=False, proceed=False)
                self._await_visibility(d, interrupted=True)
                return None
            if d.ssid == self.ssid:
                confirmed = self._diagnose_target(self.ssid)
                same_link = confirmed.interface_guid == d.interface_guid and confirmed.ssid == d.ssid
                still_failed = (not confirmed.healthy and confirmed.status not in
                                (NetStatus.UNKNOWN, NetStatus.WRONG_SSID, NetStatus.OFF_TARGET)
                                and (confirmed.status == d.status or confirmed.evidence.get("https_ok") is False
                                     or (confirmed.status is NetStatus.NO_IP and not confirmed.ipv4)))
                if fast and still_failed:
                    still_failed = self._same_recheck(confirmed, fast, time.time())
                    if not still_failed:
                        self._poll_period = max(1.0, fast.normal_due - self._st["last_sample_ts"])
                journal.record("failover_precheck", self.run_id, scan_id=scan.scan_id, initial=d.status.value,
                               confirmed=confirmed.status.value, same_link=same_link,
                               gw=confirmed.gateway_ok, gateway_ping=confirmed.evidence.get("gateway_ping"),
                               public_https=confirmed.evidence.get("https_ok"), proceed=same_link and still_failed)
                if same_link and self._verified_target(confirmed, self.ssid):
                    self._finish_observed(confirmed, time.time())
                    return confirmed
                if not same_link or not still_failed:
                    return None
                d = confirmed
            return self._use_scan(d, scan, fast=fast)
        except Exception:
            # An interrupted last leg must never leave the live worker parked in "done".
            self._await_visibility(d, interrupted=True)
            raise
        finally:
            self.recovering = False
            self._st.pop("in_repair", None)
            try:
                self._save()
            finally:
                self._repair_lock.release()

    def _track_reappearance(self, scan: wlan.ScanResult) -> None:
        for ssid, due in self.failover.get("join_after", {}).items():
            if due <= time.time() or ssid in self.rejected_ssids:
                continue
            network = scan.networks.get(ssid)
            if network is None:
                continue
            missing = self.failover.setdefault("absent_scans", {})
            if not network.visible:
                missing[ssid] = min(2, missing.get(ssid, 0) + 1)
            elif network.connectable and missing.pop(ssid, 0) >= 2:
                # One fresh opportunity after an AP disappears and comes back.
                self.failover["join_after"][ssid] = 0

    def _use_scan(self, d: Diagnosis, scan: wlan.ScanResult, *, fast: _Recheck | None = None) -> Diagnosis | None:
        pair = self.failover_scope[:2]
        source = self.ssid
        alternate = next(ssid for ssid in pair if ssid != source)
        auto_join = d if d.evidence.get("offline_auto_join") else None
        searching = not d.ssid or auto_join is not None
        if self.operator_required or d.evidence.get("auth_credentials_rejected"):
            self.rejected_ssids.add(self.ssid)

        order = [alternate, source]
        previous_round = bool(self.failover.get("recheck_round"))
        if previous_round and searching:
            preferred = self.failover.get("next_ssid", alternate)
            order = sorted(pair, key=lambda ssid: ssid != preferred)
        elif self.failover.get("phase") == "alternate" and not searching:
            # Resume a previously reserved return leg after a worker restart.
            order = [self.failover.get("from_ssid", source)]
        elif searching and self.failover.get("waiting_for_either"):
            order = pair  # Both returned in one scan: prefer the configured primary.
        attempts = self.failover.get("connection_attempts", {})
        available = [ssid for ssid in order if scan.can_connect(ssid) and ssid not in self.rejected_ssids]
        # A prior dual-network round must never disable single-network cooldown or rescans.
        rotating = previous_round and len(available) == 2
        if rotating:
            # A normal turn tries one target. After losing the link, try both eligible
            # networks once before resuming the previous dual-network backoff.
            candidates = available[:1]
            if searching and self.failover.get("phase") == "await_visibility":
                candidates = [name for name in available if attempts.get(name, 0) < self.max_attempts] or candidates
        else:
            self._track_reappearance(scan)
            candidates = [ssid for ssid in available if attempts.get(ssid, 0) < self.max_attempts]
            if len(available) == 2 and (not candidates or (not searching and candidates[0] == d.ssid)):
                self._schedule_recheck(d, source)
                return None
            if not candidates and len(available) == 1:
                only = available[0]
                if only == d.ssid:
                    self._await_visibility(d)
                    return d
                # An AP may still be starting up when the short join budget runs out.
                # Preserve the count and permit just one additional join per cooldown.
                due = self.failover.setdefault("join_after", {}).setdefault(only, time.time() + self.cooldown)
                if time.time() >= due:
                    candidates = [only]
        if not candidates:
            self.failover["waiting_for_either"] = True
            self._await_visibility(d, interrupted=bool(available))
            if available:
                self._alert("connection_limit", "连接暂未成功，继续扫描两条网，冷却到期后再试可见网络。", d)
            return d if self._associated_without_ip(d) else None
        self.failover.pop("waiting_for_either", None)
        if not searching and candidates[0] == d.ssid:
            self._await_visibility(d)
            return d

        if not rotating:
            self.failover.pop("next_check_ts", None)
        self.failover.pop("scan_pending", None)
        checked = d
        # Only the association we actually verified as unhealthy may be replaced.
        previous = d.ssid
        dispatched = False
        for index, target in enumerate(candidates):
            # Reserve the next leg before changing the adapter. Empty scans never spend an attempt.
            if rotating:
                # Reserve a deadline before issuing the command so a crash cannot cause a busy loop.
                self.failover["next_check_ts"] = time.time() + self.failover["recheck_delay_s"]
                self.failover["phase"] = "recheck"
            elif len(available) == 1 and len(order) > 1:
                self.failover.update(phase="await_visibility", from_ssid=source,
                                     next_check_ts=time.time() + FAILOVER_RECHECK_SECONDS)
            else:
                phase = "alternate" if index == 0 and len(candidates) > 1 else "done"
                self.failover.update(from_ssid=candidates[-1], phase=phase)
            self._save()
            checked, action = self._switch_and_verify(
                previous, target, scan, auto_join, no_ip_if_index=fast.if_index if fast and index == 0 else None,
            )
            if checked.interface_guid != self.interface_guid or checked.status is NetStatus.UNKNOWN:
                self._await_visibility(d, interrupted=True)
                return None
            if action in ("other_network", "source_changed", "disabled"):
                self._await_visibility(d, interrupted=True)
                return None
            if action in ("not_visible", "visibility_unavailable") and checked.ssid == source:
                self._await_visibility(d)
                return d
            if self._verified_target(checked, target):
                if action == "connected":
                    self._accept_verified(checked, "last_verified_failover")
                else:
                    self._select_ssid(checked.ssid)
                    self._finish_observed(checked, time.time())
                return checked
            if checked.ssid == policy.PORTAL_SSID and checked.status is NetStatus.PORTAL:
                self.failover["portal_seen"] = True
            if checked.ssid and checked.ssid not in pair and not (auto_join and checked.ssid == auto_join.ssid):
                self._await_visibility(d, interrupted=True)
                return None
            if checked.ssid in pair:
                auto_join = None
            if action in ("connected", "connect_failed"):
                dispatched = True
            previous = checked.ssid

        if not dispatched:
            self._await_visibility(d)
            return d if not searching else None
        if rotating or all(scan.can_connect(name) and name not in self.rejected_ssids for name in pair):
            if checked.ssid in pair:
                self._select_ssid(checked.ssid)
            self.last_diag = checked
            self._schedule_recheck(checked, checked.ssid if checked.ssid in pair else candidates[-1],
                                   started_associated=not searching)
            return checked if checked.ssid in pair else None
        if not checked.ssid or (auto_join and checked.ssid == auto_join.ssid):
            self._await_visibility(d, interrupted=True)
            self._alert("join_failed", "发现校园网，但连接未成功。将继续扫描并按上限重试。", d)
            return None
        if checked.ssid not in pair:
            return None
        if source in self.rejected_ssids and checked.ssid != source:
            return None
        self._select_ssid(checked.ssid)
        self.last_diag = checked
        self.failover["from_ssid"] = self.ssid
        self._await_visibility(checked)
        return checked

    def _try_portal_recovery(self, d: Diagnosis) -> bool:
        target = policy.PORTAL_SSID
        if (self.failover.get("phase") not in ("done", "await_visibility", "recheck") or self.failover.get("portal_attempted")
                or not self._failover_allowed()):
            return False
        source = self.ssid
        if d.interface_guid != self.interface_guid or (d.ssid and d.ssid != source):
            return False
        if self.failover.get("recheck_round") and source != target:
            # The next scheduled switch will give WHUT-WLAN its own portal check.
            return False
        if source == target and d.status is not NetStatus.PORTAL:
            return False
        if source != target and not self.failover.get("portal_seen"):
            return False
        trial_id = policy.portal_trial_id(self.interface_guid)
        previous_trial = self._st.get("native_portal_trial", {})
        is_trial = previous_trial.get("id") != trial_id
        if (not trial_id or (not is_trial and previous_trial.get("qualified") is not True)
                or not self._repair_lock.acquire(blocking=False)):
            return False

        def still_allowed() -> bool:
            return (not self.paused and not self._stop.is_set() and self._failover_allowed()
                    and policy.portal_trial_id(self.interface_guid) == trial_id)

        try:
            confirmed = self._diagnose_target(source)
            if (not still_allowed() or confirmed.healthy or confirmed.status is NetStatus.UNKNOWN
                    or confirmed.interface_guid != self.interface_guid or confirmed.ssid != d.ssid
                    or (source == target and confirmed.status is not NetStatus.PORTAL)):
                return False
            if not wlan.open_profile_with_stable_mac(self.interface_guid, target):
                self._alert("portal_trial_profile", "WHUT-WLAN 配置不符合无感认证条件，等待检查无线配置。", confirmed)
                return False
            scan = None
            if source != target:
                scan = self._scan_targets(confirmed)
                if not still_allowed() or not scan.can_connect(target):
                    self._await_visibility(confirmed, unconfirmed=scan.status != "complete")
                    return False
                current = self._diagnose_target(source)
                if (current.interface_guid != self.interface_guid or current.ssid != confirmed.ssid
                        or current.status != confirmed.status or not still_allowed()):
                    return False
            start = time.time()
            category = "native_portal_trial" if is_trial else "native_portal_recovery"
            prior = self._st.get(category)

            def release_reservation() -> None:
                self.failover.pop("portal_attempted", None)
                self._st.pop(category, None)
                if prior is not None:
                    self._st[category] = prior

            attempt = {"id": trial_id, "ssid": target, "from_ssid": source, "started_ts": start, "status": "started"}
            self.recovering = self._st["in_repair"] = True
            self.failover["portal_attempted"] = True
            self._st[category] = attempt
            if not self._save():
                release_reservation()
                self._alert("portal_state_unavailable", "暂时无法保存认证次数，继续双网检测。", confirmed)
                return False
            journal.record(f"{category}_start", self.run_id, **attempt)

            result = remedy.reconnect(target, timeout=16, interface_guid=self.interface_guid, switch_from=(source,), scan=scan,
                                      permit_switch=still_allowed, reassociate=source == target)
            self.last_beat = power.awake_seconds()
            if result.reason:
                release_reservation()
                journal.record(f"{category}_skipped", self.run_id, reason=result.reason, incident=(self.incident or {}).get("id"))
                return True
            checked = self._diagnose_target(target)
            if (not self._verified_target(checked, target) and checked.ssid in ("", target)
                    and still_allowed() and not self._stop.wait(4)):
                checked = self._diagnose_target(target)
            verified = self._verified_target(checked, target)
            attempt.update(status="verified" if verified else "failed", result=checked.status.value,
                           verified=verified, action=result.reason or result.action, association_ok=result.ok,
                           duration_s=round(time.time() - start, 3))
            if is_trial:
                attempt["qualified"] = verified and result.ok and not result.reason
            journal.record(f"{category}_result", self.run_id, **attempt)
            if self.incident:
                self.incident[category] = attempt.copy()
            if verified:
                self._accept_verified(checked, "last_verified_portal_recovery")
            else:
                self._alert("portal_recovery_failed", "校方无感认证未恢复公网，已停止本次故障的重复尝试。", checked)
                self._write_incident(checked, verified=checked.evidence.get("https_ok"), finished=False)
            return True
        finally:
            self.recovering = False
            self._st.pop("in_repair", None)
            try:
                self._save()
            finally:
                self._repair_lock.release()

    def _remediate(self, d: Diagnosis) -> None:
        if (
            not self._allowed(d) or self.paused or d.healthy or not d.interface_guid or self.operator_required
            or (self.enforce_policy and d.evidence.get("auth_credentials_rejected"))
            or self.ssid in self.rejected_ssids
            or (self._failover_allowed() and self.failover.get("phase") not in ("done", "await_visibility", "recheck"))
            or time.time() < self.next_attempt_ts or self._retry_limit_reached(d)
            or not self._repair_lock.acquire(blocking=False)
        ):
            return
        try:
            fault = d.status.value
            if self.enforce_policy:
                self.attempt = self.fault_attempts.get(fault, 0)
            elif self.attempt >= self.max_attempts:
                self.attempt = 0
            self.attempt += 1
            actions = self._plan(d)
            if not actions:
                self.attempt -= 1
                return
            self.recovering = True
            self._st["in_repair"] = True
            start = time.time()
            attempt_id = uuid.uuid4().hex
            journal.record("attempt", self.run_id, id=attempt_id, fault=d.status.value, plan=actions, round=self.attempt)
            # Persist before changing the network, also bounding retries after an unexpected exit.
            if self.enforce_policy:
                self.fault_attempts[fault] = self.attempt
            delay = self.cooldown if self.attempt >= self.max_attempts else self._backoff_delay()
            self.next_attempt_ts = start + delay
            self.operator_required = bool(d.evidence.get("auth_credentials_rejected"))
            self._save()
            checked = d
            verified = False
            performed = []
            for action in actions:
                if self.paused or self._stop.is_set() or not self._allowed(d):
                    break
                if self._exec(action, d.interface_guid) is not None:
                    performed.append(action)
                self.last_beat = power.awake_seconds()
                checked = self._read_network(self.ssid)
                self.last_diag = checked
                if self.enforce_policy:
                    self._st["last_status"] = checked.status.value
                    self._st["last_sample_ts"] = time.time()
                if checked.healthy:
                    if self.enforce_policy:
                        if checked.interface_guid != d.interface_guid or checked.ssid != self.ssid:
                            checked.status = NetStatus.UNKNOWN
                            checked.detail = "修复后的无线接口或网络已变化"
                        else:
                            verified = (checked.evidence.get("https_ok") is True
                                        or diagnose.diagnose_https(checked, self.ssid) is True)
                            self._st["last_https"] = {"time": time.time(), "verified": checked.evidence.get("https_ok"),
                                                     "ssid": self.ssid}
                        self._st["last_status"] = checked.status.value
                    else:
                        verified = self._verify_public(checked, d.interface_guid)
                        checked.evidence["https_ok"] = verified
                    break
                if checked.interface_guid != d.interface_guid or checked.status in (NetStatus.OFF_TARGET, NetStatus.UNKNOWN):
                    break
                if checked.evidence.get("auth_credentials_rejected"):
                    break
            finished = time.time()
            if not performed:
                self.attempt -= 1
                if self.enforce_policy:
                    if self.attempt:
                        self.fault_attempts[fault] = self.attempt
                    else:
                        self.fault_attempts.pop(fault, None)
                self.next_attempt_ts = finished + self.interval
                journal.record("attempt_skipped", self.run_id, id=attempt_id, fault=fault,
                               end_status=checked.status.value, public_https=checked.evidence.get("https_ok"))
                if verified:
                    self._finish_observed(checked, finished)
                return
            journal.record(
                "result", self.run_id, id=attempt_id, fault=d.status.value, actions=performed,
                verified=verified, end_status=checked.status.value, repair_s=round(finished - start, 3),
                outage_s=round(finished - self.incident_ts, 3) if self.incident_ts is not None else None,
            )
            if verified:
                self._st.update(last_status=checked.status.value, last_sample_ts=finished,
                                last_https={"time": finished, "verified": True, "ssid": self.ssid})
                if self.incident:
                    self.incident["actions"].append({"time": start, "actions": performed, "verified": True,
                                                     "duration_s": round(finished - start, 3), "result_id": attempt_id})
                    self._write_incident(checked, verified=True, finished=True)
                self._clear_outage()
                self._st["last_recovery_ts"] = finished
                self._st["last_verified_recovery_ts"] = finished
                self._st["last_ok_ts"] = finished
                self._refresh_auth_time(d.interface_guid)
            else:
                self.next_attempt_ts = finished + delay
                self.operator_required = bool(
                    (d.evidence.get("auth_credentials_rejected") or checked.evidence.get("auth_credentials_rejected"))
                    and not checked.healthy
                )
                if self.operator_required and self.failover_scope:
                    self.rejected_ssids.add(self.ssid)
                if self.operator_required or self.attempt >= self.max_attempts:
                    reason = "credentials_require_attention" if self.operator_required else "retry_limit"
                    journal.record("escalation", self.run_id, fault=d.status.value, reason=reason, cooldown_s=delay)
                    log.warning("自动修复升级：%s", reason)
                if self.incident:
                    self.incident["actions"].append({"time": start, "actions": performed, "verified": False,
                                                     "duration_s": round(finished - start, 3), "result_id": attempt_id})
                    self._write_incident(checked, verified=False, finished=False)
                    if self.operator_required:
                        self._alert("credentials", "Windows 拒绝校园网凭据，已停止自动重试。请检查 Windows 认证提示。", checked)
                    elif self.attempt >= self.max_attempts:
                        message = (self._retry_limit_message(d) if self.enforce_policy
                                   else f"本轮恢复未通过公网验证，已冷却 {delay} 秒。")
                        self._alert("retry_limit", message, checked)
            self._save()
        finally:
            self.recovering = False
            try:
                if self._st.pop("in_repair", False):
                    self._save()
            finally:
                self._repair_lock.release()

    def _verify_public(self, checked: Diagnosis, guid: str) -> bool:
        return checked.interface_guid == guid and diagnose.verify_public(checked, self.ssid)

    def _backoff_delay(self, attempt: int | None = None) -> int:
        initial = max(1, int(self.backoff.get("initial", 10)))
        factor = min(10.0, max(1.0, float(self.backoff.get("factor", 2))))
        maximum = max(1, int(self.backoff.get("max", 120)))
        index = self.attempt if attempt is None else attempt
        return int(min(initial * factor ** min(10, max(0, index - 1)), maximum))

    def _plan(self, diagnosis: Diagnosis) -> list[str]:
        status = diagnosis.status
        if status in (NetStatus.WIFI_DISCONNECTED, NetStatus.WRONG_SSID, NetStatus.AUTH_FAILED):
            return ["reconnect"]
        if status is NetStatus.LINK_FAIL:
            return ["reconnect"] if self.attempt <= 1 else ["reconnect", "renew_ip"]
        if status is NetStatus.NO_IP:
            return ["renew_ip"] if self.enforce_policy or self.attempt <= 1 else ["reconnect", "renew_ip"]
        if status is NetStatus.DNS_FAIL:
            return ["renew_ip"]
        return []

    def _exec(self, action: str, interface_guid: str) -> bool | None:
        """Return None if the final interface/policy checks prevented the command."""
        ssid = self.ssid

        def still_allowed() -> bool:
            fault = NetStatus.WIFI_DISCONNECTED if action == "reconnect" else NetStatus.NO_IP
            return bool(
                self.auto_enabled and not self.paused and not self._stop.is_set()
                and not self.operator_required and self.ssid == ssid and ssid not in self.rejected_ssids
                and policy.permits(ssid, interface_guid, fault.value)
            )

        permit = still_allowed if self.enforce_policy else None
        try:
            if action == "reconnect":
                result = remedy.reconnect(
                    ssid, interface_guid=interface_guid, allow_switch=self.cfg.get("enforce_ssid", True),
                    only_disconnected=self.enforce_policy, permit_switch=permit,
                )
            elif action == "renew_ip":
                result = remedy.renew_ip(
                    ssid, interface_guid=interface_guid, only_without_ipv4=self.enforce_policy, permit_renew=permit,
                )
            else:
                raise ValueError(f"未知修复动作 {action}")
            if result.reason:
                log.info("跳过修复 %s，原因=%s", action, result.reason)
                return None
            level = logging.INFO if result.ok else logging.WARNING
            log.log(level, "修复 %s，成功=%s，耗时 %.2fs，%s", action, result.ok, result.elapsed, result.detail)
            return result.ok
        except Exception:
            log.exception("修复动作异常：%s", action)
            return False

