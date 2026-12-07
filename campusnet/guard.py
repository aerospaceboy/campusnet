"""Monitor one WLAN, with durable retry limits and recovery evidence."""
from __future__ import annotations

import logging
import os
import threading
import time
import uuid
from dataclasses import asdict, dataclass

from . import config as config_mod
from . import diagnose, events, journal, metrics, policy, power, remedy, state, wlan
from .diagnose import Diagnosis, NetStatus

log = logging.getLogger("campusnet.guard")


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
        self.cfg = cfg or config_mod.ensure()
        self.ssid = (self.cfg.get("ssid") or "").strip()
        self.interface_guid = (self.cfg.get("interface_guid") or "").strip()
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
        self._thread: threading.Thread | None = None
        self.last_beat = power.awake_seconds()
        self.last_diag: Diagnosis | None = None
        self.paused = False
        self.recovering = False
        self.fail_streak = 0
        self._auth_read_at = 0.0
        self._resource_read_at = 0.0
        self._https_read_at = 0.0
        self._egress_failures = 0
        self._poll_period = self.interval
        self._st = state.load()
        self._st["pid"] = os.getpid()
        self._last_auth_cache = None
        retry = self._st.get("retry", {})
        if retry.get("ssid") != self.ssid:
            retry = {}
        self.retry_guid = retry.get("guid", "")
        self.attempt = int(retry.get("attempt", 0))
        self.next_attempt_ts = float(retry.get("next_ts", 0))
        self.operator_required = bool(retry.get("operator_required", False))
        self.incident_ts = retry.get("incident_ts")
        self.incident = self._st.get("open_incident")
        self.fault_attempts = dict(retry.get("fault_attempts", {}))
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
        return "automatic" if self.auto_enabled and (not self.enforce_policy or self.enabled_faults()) else "observe"

    def _allowed(self, diagnosis: Diagnosis) -> bool:
        if self.enforce_policy and diagnosis.status is NetStatus.NO_IP and diagnosis.ipv4:
            return False
        return self.auto_enabled and (
            not self.enforce_policy or policy.permits(self.ssid, diagnosis.interface_guid, diagnosis.status.value)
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
        attention = (self.incident or {}).get("attention", {})
        other_ssid = bool(d and d.ssid and d.ssid != self.ssid
                          and d.status in (NetStatus.WRONG_SSID, NetStatus.OFF_TARGET))
        if other_ssid:
            status = f"当前连接 {d.ssid}，目标为 {self.ssid}"
        if attention.get("reason") != "credentials":
            if other_ssid:
                attention = {}
            elif d and self._retry_limit_reached(d) and self.incident:
                attention = {"message": self._retry_limit_message(d), "key": f"{self.incident['id']}:{d.status.value}"}
        return Snapshot(
            status=status, healthy=bool(d and d.healthy), drop_count=int(self._st.get("drop_count", 0)),
            last_auth=events.utc_to_local_str(self._last_auth_cache),
            last_check=time.strftime("%H:%M:%S", time.localtime(d.ts)) if d else "-",
            fail_streak=0 if other_ssid else self.fail_streak, paused=self.paused, ssid=d.ssid if d else "",
            detail=d.detail if d else "", recovering=self.recovering,
            skipped=not d or other_ssid or d.status in (NetStatus.OFF_TARGET, NetStatus.UNKNOWN),
            attention=attention.get("message", ""), attention_key=attention.get("key", ""),
        )

    def manual_reconnect(self) -> bool:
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

    def set_paused(self, paused: bool) -> None:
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
            stamp = cursor.get("ts", time.time() - 86400) if cursor.get("guid") == interface_guid else time.time() - 86400
            key = (stamp, cursor.get("record_id", 0))
            for item in reversed(observed):
                order = (item.timestamp, item.record_id)
                if order > key:
                    journal.archive("wlan-events", {"ssid": self.ssid, "interface_guid": interface_guid, **asdict(item)})
                    self._st["wlan_event_cursor"] = {
                        "guid": interface_guid, "ts": item.timestamp, "record_id": item.record_id,
                    }
            ts = next((item.timestamp for item in observed if item.event_id == 12012), None)
        else:
            ts = events.last_success_ts(self.ssid, interface_guid)
        if ts:
            self._last_auth_cache = ts
            if ts != self._st.get("last_auth_ts") or interface_guid != self._st.get("last_auth_guid"):
                journal.record("native_authentication", self.run_id, event_ts=ts, event_id=12012)
            self._st["last_auth_ts"] = ts
            self._st["last_auth_guid"] = interface_guid

    def _save(self) -> None:
        self._st["retry"] = {
            "ssid": self.ssid, "guid": self.retry_guid, "attempt": self.attempt, "next_ts": self.next_attempt_ts,
            "operator_required": self.operator_required, "incident_ts": self.incident_ts,
            "fault_attempts": self.fault_attempts.copy(),
        }
        self._st["open_incident"] = self.incident
        state.save(self._st)

    def _history(self, mode: str, status: str, now: float) -> None:
        existing = self._st.get("continuous", {})
        if existing.get("run") != self.run_id or now - existing.get("last_sample_ts", 0) > max(30, 2 * self._poll_period):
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
            "target_associated": d.ssid == self.ssid, "ipv4_assigned": bool(d.ipv4),
            "gateway_configured": bool(d.gateway), "gateway_icmp": d.gateway_ok,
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
            self.incident["duration_s"] = round(self.incident["ended_ts"] - self.incident["started_ts"], 3)
        if finished or refresh_events or "windows_wlan_events" not in self.incident:
            observed = events.query(self.ssid, self.incident["interface_guid"], events.AUDIT_EVENTS, limit=200)
            if observed is not None:
                self.incident["windows_wlan_events"] = [
                    asdict(item) for item in observed if item.timestamp >= self.incident["started_ts"] - 300
                ]
        if self.enforce_policy:
            journal.incident_file(self.incident)
        if finished:
            self.incident = None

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
        self.fail_streak = self.attempt = 0
        self.fault_attempts.clear()
        self.next_attempt_ts = 0
        self.incident_ts = None
        self.incident = None
        self.operator_required = False
        self._st["consecutive_failures"] = 0

    def _run(self) -> None:
        mode = self._mode()
        journal.record("start", self.run_id, mode=mode, pid=self._st.get("pid"))
        last_sleep = power.sleep_seconds()
        next_check = self.last_beat
        next_checkpoint = self.last_beat
        while not self._stop.is_set():
            self.last_beat = power.awake_seconds()
            total_sleep = power.sleep_seconds()
            if total_sleep - last_sleep >= 2.0:
                journal.record("resume", self.run_id, slept_s=round(total_sleep - last_sleep, 2))
                self._st.pop("continuous", None)
                next_check = self.last_beat
            last_sleep = total_sleep

            if self.last_beat >= next_check:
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
                next_check = self.last_beat + (self.interval if self.paused else self._poll_period)
            self._stop.wait(min(1.0, self.interval))

    def _cycle_once(self, force: bool = False) -> None:
        previous = self.last_diag
        d = diagnose.diagnose(self.cfg)
        now = time.time()
        if self.enforce_policy and d.healthy and (self.incident is not None or now - self._https_read_at >= 120):
            self._https_read_at = now
            https = diagnose.diagnose_https(d, self.ssid)
            self._st["last_https"] = {"time": now, "verified": https}
            journal.record("https_baseline", self.run_id, **self._st["last_https"])
        self.last_diag = d
        mode = self._mode()
        self._history(mode, d.status.value, now)
        self._egress_failures = self._egress_failures + 1 if d.status is NetStatus.UPSTREAM_DOWN else 0
        egress_delay = min(120, self.interval * (2 ** min(4, self._egress_failures)))
        self._poll_period = max(self.interval, egress_delay)
        self._st.update(
            total_checks=int(self._st.get("total_checks", 0)) + 1,
            last_status=d.status.value, last_sample_ts=now, mode=mode, last_interface=d.interface_name,
        )
        journal.record(
            "sample", self.run_id, status=d.status.value, mode=mode, interval_s=self._poll_period,
            gw=d.gateway_ok, dns=d.dns_ok, tcp=d.internet_ok, tcp_ms=d.latency_ms,
        )
        if d.interface_guid and d.interface_guid != self.retry_guid:
            self._clear_outage()
            self.retry_guid = d.interface_guid
        if now - self._auth_read_at >= 300:
            self._refresh_auth_time(d.interface_guid)
        if self.enforce_policy and now - self._resource_read_at >= 300:
            self._resource_read_at = now
            self._st["resources"] = {"time": now, **metrics.current()}
            journal.archive("resources", self._st["resources"])
        if d.healthy:
            if self.incident_ts is not None:
                journal.record("natural_recovery", self.run_id, elapsed_s=round(now - self.incident_ts, 3))
                if self.incident:
                    self._write_incident(d, verified=d.evidence.get("https_ok"), finished=True)
            self._clear_outage()
            self._st["last_ok_ts"] = now
            self._save()
            return
        if d.status in (NetStatus.OFF_TARGET, NetStatus.UNKNOWN):
            self.fail_streak = 0
            self._st["consecutive_failures"] = 0
            self._save()
            return

        if self.incident_ts is None:
            self.incident_ts = now
            self._st["drop_count"] = int(self._st.get("drop_count", 0)) + 1
            journal.record(
                "incident", self.run_id, fault=d.status.value, interface=d.interface_name,
                auth_record=d.evidence.get("auth_record_id"),
            )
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
        self.fail_streak += 1
        if self.enforce_policy and d.evidence.get("auth_credentials_rejected"):
            if not self.operator_required:
                journal.record("escalation", self.run_id, fault=d.status.value, reason="credentials_require_attention")
            self.operator_required = True
            self._alert("credentials", "Windows 拒绝校园网凭据，已停止自动重试。请检查 Windows 认证提示。", d)
        elif (self.enforce_policy and d.status is not NetStatus.WRONG_SSID
              and now - self.incident_ts >= 60 and not self._allowed(d)):
            self._alert("observe_only", f"{d.text}持续存在；已保留本地故障报告，等待人工处理。", d)
        self._st["consecutive_failures"] = self.fail_streak
        self._save()
        if (not self._allowed(d) or self.paused or self.operator_required
                or now < self.next_attempt_ts or self._retry_limit_reached(d)):
            return
        if force or self.fail_streak >= self.threshold:
            confirmed = diagnose.diagnose(self.cfg)
            if confirmed.interface_guid == d.interface_guid and confirmed.status is d.status:
                self._remediate(confirmed)

    def _remediate(self, d: Diagnosis) -> None:
        if (
            not self._allowed(d) or self.paused or d.healthy or not d.interface_guid or self.operator_required
            or (self.enforce_policy and d.evidence.get("auth_credentials_rejected"))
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
                if not self._allowed(d):
                    break
                performed.append(action)
                self._exec(action, d.interface_guid)
                checked = diagnose.diagnose(self.cfg)
                self.last_diag = checked
                if checked.healthy:
                    verified = self._verify_public(checked, d.interface_guid)
                    checked.evidence["https_ok"] = verified
                    break
                if checked.interface_guid != d.interface_guid or checked.status in (NetStatus.OFF_TARGET, NetStatus.UNKNOWN):
                    break
                if checked.evidence.get("auth_credentials_rejected"):
                    break
            finished = time.time()
            journal.record(
                "result", self.run_id, id=attempt_id, fault=d.status.value, actions=performed,
                verified=verified, end_status=checked.status.value, repair_s=round(finished - start, 3),
                outage_s=round(finished - self.incident_ts, 3) if self.incident_ts is not None else None,
            )
            if verified:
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
            if self._st.pop("in_repair", False):
                self._save()
            self._repair_lock.release()

    def _verify_public(self, checked: Diagnosis, guid: str) -> bool:
        return checked.interface_guid == guid and diagnose.verify_public(checked, self.ssid)

    def _backoff_delay(self) -> int:
        initial = max(1, int(self.backoff.get("initial", 10)))
        factor = min(10.0, max(1.0, float(self.backoff.get("factor", 2))))
        maximum = max(1, int(self.backoff.get("max", 120)))
        return int(min(initial * factor ** min(10, max(0, self.attempt - 1)), maximum))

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

    def _exec(self, action: str, interface_guid: str) -> bool:
        try:
            if action == "reconnect":
                result = remedy.reconnect(
                    self.ssid, interface_guid=interface_guid, allow_switch=self.cfg.get("enforce_ssid", True),
                    only_disconnected=self.enforce_policy,
                )
            elif action == "renew_ip":
                result = remedy.renew_ip(
                    self.ssid, interface_guid=interface_guid, only_without_ipv4=self.enforce_policy,
                )
            else:
                raise ValueError(f"未知修复动作 {action}")
            level = logging.INFO if result.ok else logging.WARNING
            log.log(level, "修复 %s，成功=%s，耗时 %.2fs，%s", action, result.ok, result.elapsed, result.detail)
            return result.ok
        except Exception:
            log.exception("修复动作异常：%s", action)
            return False

