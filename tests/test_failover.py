import io
import unittest
from contextlib import redirect_stdout
from itertools import product
from unittest.mock import patch

import main
from campusnet import config, guard, remedy, wlan
from campusnet.diagnose import Diagnosis, NetStatus


PRIMARY = "WHUT-WLAN"
BACKUP = "WHUT-1X"
GUID = "{00000000-0000-4000-8000-000000000001}"


class FailoverTests(unittest.TestCase):
    def setUp(self):
        self.cfg = {**config.DEFAULTS, "ssid": PRIMARY, "fallback_ssid": BACKUP, "interface_guid": GUID,
                    "_enforce_live_policy": True}
        self.current = PRIMARY
        self.status = {PRIMARY: NetStatus.NO_IP, BACKUP: NetStatus.OK}
        self.rejected = set()
        self.switches = []
        self.repairs = []
        self.visible = {PRIMARY, BACKUP}
        self.scan_mock = patch.object(guard.wlan, "scan_networks", side_effect=self.scan)
        self.scans = self.scan_mock.start()
        self.addCleanup(self.scan_mock.stop)
        for mock in (
            patch.object(guard.state, "save"), patch.object(guard.metrics, "current", return_value={}),
            patch.object(guard.journal, "record"), patch.object(guard.journal, "archive"),
            patch.object(guard.journal, "incident_file"), patch.object(guard.events, "query", return_value=[]),
            patch.object(guard.events, "recent_auth_failure", return_value=None),
            patch.object(guard.policy, "permits", side_effect=lambda _, __, fault: fault in ("no_ip", "wifi_disconnected")),
            patch.object(guard.policy, "permits_failover", return_value=True),
            patch.object(guard.policy, "portal_trial_id", return_value=""),
            patch.object(guard.policy, "current", return_value={}),
            patch.object(guard.wlan, "query", side_effect=self.link),
            patch.object(guard.wlan, "open_profile_with_stable_mac", return_value=True),
            patch.object(guard.diagnose, "diagnose", side_effect=self.sample),
            patch.object(guard.diagnose, "diagnose_https", side_effect=self.https),
            patch.object(guard.remedy, "reconnect", side_effect=self.connect),
        ):
            mock.start()
            self.addCleanup(mock.stop)

    def link(self, target, guid):
        return wlan.WlanState(available=True, connected=bool(self.current), ssid=self.current, interface_guid=guid)

    def scan(self, guid, ssids, **kwargs):
        self.assertEqual(guid, GUID)
        self.assertEqual(ssids, (PRIMARY, BACKUP))
        networks = {name: wlan.ScannedNetwork(name in self.visible, name in self.visible) for name in ssids}
        return wlan.ScanResult(guid, "complete", networks, scan_id=f"test-{self.scans.call_count}")

    def sample(self, cfg):
        target = cfg["ssid"]
        status = self.status[target] if self.current == target else NetStatus.WRONG_SSID
        if not self.current:
            status = NetStatus.WIFI_DISCONNECTED
        return Diagnosis(status=status, ssid=self.current, interface_guid=GUID, interface_name="WLAN",
                         evidence={"auth_credentials_rejected": target in self.rejected})

    def https(self, sample, target):
        if target == self.current and sample.healthy:
            sample.evidence["https_ok"] = True
            return True
        return None

    def connect(self, target, timeout, *, interface_guid, switch_from, permit_switch, confirm_source=None, scan=None,
                no_ip_if_index=None):
        self.assertEqual(interface_guid, GUID)
        if no_ip_if_index is not None:
            self.assertEqual((self.current, target, no_ip_if_index), (BACKUP, PRIMARY, 3))
        if self.current:
            self.assertEqual(switch_from, (self.current,))
        if scan is not None:
            self.assertTrue(scan.can_connect(target))
        self.assertTrue(permit_switch())
        if confirm_source and not confirm_source():
            return remedy.RemedyResult(False, "reconnect", reason="source_changed")
        self.switches.append(target)
        self.current = target
        return remedy.RemedyResult(True, "reconnect")

    def worker(self, saved=None):
        with patch.object(guard.state, "load", return_value=saved or {}):
            worker = guard.Guard(self.cfg)
        worker._remediate = lambda sample: self.repairs.append((sample.ssid, sample.status))
        return worker

    def _reauth_case(self):
        self.current = BACKUP
        self.status = {BACKUP: NetStatus.NO_IP, PRIMARY: NetStatus.OK}
        self.cfg.update(check_interval=10, failure_threshold=2)
        self.details = {"onex": True, "if_index": 3, "dhcp_enabled": True}
        self.proof = {"auth_id": 81, "auth_ts": 9970, "dhcp_id": 24, "dhcp_ts": 9996,
                      "no_address_id": 6, "no_address_ts": 9997}

        def read(cfg):
            d = self.sample(cfg)
            d.evidence.update(self.details)
            return d

        for key, mocked in (
            ("clock", patch.object(guard.time, "time", return_value=10000)),
            ("proof_query", patch.object(guard.events, "reauth_renewal_timeout", return_value=self.proof)),
            ("diagnosis", patch.object(guard.diagnose, "diagnose", side_effect=read)),
            ("audit", patch.object(guard.journal, "record")),
        ):
            setattr(self, key, mocked.start())
            self.addCleanup(mocked.stop)
        return self.worker()

    def test_reauth_worker_actually_polls_after_five_seconds_then_returns_to_ten(self):
        w = self._reauth_case()
        w.last_beat = 10000

        def advance(seconds):
            self.clock.return_value += seconds
            if self.clock.return_value >= 10016:
                w._stop.set()

        with (patch.object(guard.power, "awake_seconds", side_effect=lambda: self.clock.return_value),
              patch.object(guard.power, "sleep_seconds", return_value=0),
              patch.object(w._stop, "wait", side_effect=advance),
              patch.object(guard.journal, "export_observation_checkpoints")):
            w._run()
        samples = [call.kwargs for call in self.audit.call_args_list if call.args[0] == "sample"]
        self.assertEqual([s["time"] for s in samples], [10000, 10005, 10015])
        self.assertEqual([s["interval_s"] for s in samples], [5, 10, 10])
        self.assertEqual(self.switches, [PRIMARY])
        self.assertEqual(self.scans.call_count, 1)
        self.assertEqual(self.repairs, [])
        self.assertTrue(w._st["last_https"]["verified"])
        self.assertIsNone(w.incident)

    def test_reauth_after_inconclusive_sample_needs_two_valid_no_ip_checks(self):
        w = self._reauth_case()
        for at, status, streak, period in (
            (9989, NetStatus.LINK_FAIL, 1, 10), (9997, NetStatus.UNKNOWN, 0, 10),
            (10000, NetStatus.NO_IP, 1, 5),
        ):
            self.status[BACKUP] = status
            self.clock.return_value = at
            w._cycle_once()
            self.assertEqual((w.fail_streak, w._poll_period), (streak, period))
            self.assertEqual(self.switches, [])
            self.scans.assert_not_called()
        self.clock.return_value = 10005
        w._cycle_once()
        self.assertEqual(self.switches, [PRIMARY])
        self.assertEqual(self.proof_query.call_count, 3)
        self.assertEqual(self.repairs, [])
        self.assertEqual(w._poll_period, 10)

    def test_reauth_not_armed_by_healthy_link_disabled_dhcp_rejection_or_ordinary_failure(self):
        self._reauth_case()
        for status, change in (
            (NetStatus.OK, {}), (NetStatus.LINK_FAIL, {}), (NetStatus.AUTH_FAILED, {}),
            (NetStatus.NO_IP, {"dhcp_enabled": False}), (NetStatus.NO_IP, {"onex": False}),
            (NetStatus.NO_IP, {"auth_credentials_rejected": True}), (NetStatus.NO_IP, {"if_index": 0}),
        ):
            with self.subTest(status=status, change=change), patch.dict(self.details, change):
                self.status[BACKUP] = status
                w = self.worker()
                w._cycle_once()
                self.assertEqual(w._poll_period, 10)
        self.current = PRIMARY
        self.status[PRIMARY] = NetStatus.NO_IP
        self.worker()._cycle_once()
        self.proof_query.assert_not_called()
        self.scans.assert_not_called()
        self.assertEqual(self.switches, [])

    def test_reauth_preserves_observation_interval_cooldowns_and_limits(self):
        self._reauth_case()
        for key, value in (("auto_enabled", False), ("enforce_policy", False), ("threshold", 3),
                           ("interval", 4), ("next_attempt_ts", 10100), ("operator_required", True),
                           ("failover", {"phase": "recheck", "next_check_ts": 10120}),
                           ("rejected_ssids", {PRIMARY}), ("fault_attempts", {"no_ip": 3})):
            with self.subTest(key=key):
                # Start on the same saved network so selection cannot exchange its retry budget.
                w = self.worker({"retry": {"ssid": BACKUP, "guid": GUID,
                                           "failover_scope": [PRIMARY, BACKUP, GUID]}})
                setattr(w, key, value)
                w._cycle_once()
                self.assertEqual(w._poll_period, w.interval)
        self.proof_query.assert_not_called()
        self.assertFalse(self.switches or self.repairs)

    def test_reauth_absent_or_stale_proof_retains_ten_seconds(self):
        self._reauth_case()
        for proof in (None, {**self.proof, "no_address_ts": 9987}, {**self.proof, "no_address_ts": 10001}):
            self.proof_query.return_value = proof
            w = self.worker()
            w._cycle_once()
            self.assertEqual(w._poll_period, 10)
        self.proof_query.return_value = self.proof
        w = self.worker({"last_ok_ts": 9998})
        w._cycle_once()
        self.assertEqual(w._poll_period, 10)
        self.assertFalse(self.switches or self.repairs)

    def test_reauth_cancels_if_original_recovers_during_scan(self):
        w = self._reauth_case()
        w._cycle_once()

        def recover(*args, **kwargs):
            self.status[BACKUP] = NetStatus.OK
            return self.scan(*args, **kwargs)

        self.scans.side_effect = recover
        self.clock.return_value += 5
        w._cycle_once()
        self.assertEqual(self.scans.call_count, 1)
        self.assertFalse(self.switches or self.repairs)
        self.assertIsNone(w.incident)
        self.assertEqual(w.ssid, BACKUP)
        self.assertTrue(w._st["last_https"]["verified"])

    def test_reauth_cancels_if_first_connection_changed_or_proof_disappears(self):
        self._reauth_case()
        for change in ("index", "renewal", "proof", "status", "healthy", "permission"):
            with self.subTest(change=change):
                self.status[BACKUP] = NetStatus.NO_IP
                self.details["if_index"] = 3
                self.proof_query.return_value = self.proof
                self.clock.return_value = 10000
                w = self.worker()
                w._cycle_once()
                self.assertEqual(w._poll_period, 5)
                if change == "index":
                    self.details["if_index"] = 4
                if change == "renewal":
                    self.proof_query.return_value = {**self.proof, "dhcp_id": 25}
                if change == "proof":
                    self.proof_query.return_value = None
                if change == "status":
                    self.status[BACKUP] = NetStatus.DNS_FAIL
                if change == "healthy":
                    self.status[BACKUP] = NetStatus.OK
                if change == "permission":
                    w.auto_enabled = False
                self.clock.return_value += 5
                w._cycle_once()
                self.assertFalse(self.switches or self.repairs)
                self.scans.assert_not_called()
                self.assertIsNone(w._pending_recheck)

    def test_reauth_no_early_dhcp_or_switch_if_scan_or_final_evidence_fails(self):
        self._reauth_case()
        for reason in ("hidden", "timeout", "changed"):
            with self.subTest(reason=reason):
                self.clock.return_value = 10000
                w = self.worker()
                self.scans.side_effect = self.scan
                self.visible = {BACKUP} if reason == "hidden" else {BACKUP, PRIMARY}
                if reason == "timeout":
                    self.scans.side_effect = None
                    self.scans.return_value = wlan.ScanResult(GUID, "timeout", {})
                if reason == "changed":
                    self.proof_query.side_effect = [self.proof, self.proof, None]
                w._cycle_once()
                self.clock.return_value += 5
                w._cycle_once()
                self.assertFalse(self.switches or self.repairs)
                self.assertFalse(w.failover.get("connection_attempts"))
                self.assertEqual(w._poll_period, 5)

    def test_reauth_missing_backup_keeps_original_deadline_for_custom_intervals(self):
        w = self._reauth_case()
        w.interval = 25
        self.visible = {BACKUP}
        w._cycle_once()
        self.assertEqual(w._poll_period, 5)
        self.clock.return_value += 5
        w._cycle_once()
        self.assertEqual(w._poll_period, 20)
        self.assertFalse(self.switches or self.repairs)

    def test_reauth_once_per_incident_even_after_restart(self):
        w = self._reauth_case()
        w._cycle_once()
        self.assertEqual(w._poll_period, 5)
        self.assertEqual(w._st["open_incident"]["fast_recheck"]["dhcp_id"], self.proof["dhcp_id"])
        restarted = self.worker(w._st)
        self.clock.return_value += 1
        restarted._cycle_once()
        self.assertEqual(restarted._poll_period, 10)
        self.assertEqual(self.proof_query.call_count, 1)
        self.assertFalse(self.switches or self.repairs)

    def test_recovery_matrix(self):
        """320 combinations, using a virtual clock and the simulated WLAN above."""
        pair = (PRIMARY, BACKUP)
        variants = product(
            (*pair, "", "external"), ((), (PRIMARY,), (BACKUP,), pair),
            (NetStatus.PORTAL, NetStatus.NO_IP, NetStatus.LINK_FAIL, NetStatus.UPSTREAM_DOWN, NetStatus.DNS_FAIL),
            pair, (False, True),
        )
        with (patch.object(guard.time, "time") as clock,
              patch.object(guard.events, "offline_auto_join", return_value=114),
              patch.object(guard.diagnose, "associated_https", return_value=False),
              patch.object(guard, "log")):
            for initial, visible, fault, restored, restart in variants:
                with self.subTest(initial=initial, visible=visible, fault=fault, restored=restored, restart=restart):
                    self.current, self.visible = initial, set(visible)
                    self.status = dict.fromkeys(pair, fault)
                    self.switches.clear()
                    self.repairs.clear()
                    clock.return_value = 10000
                    worker = self.worker({"last_ok_ts": 9999})
                    for tick in range(91):
                        clock.return_value = 10000 + 10 * tick
                        if restart and tick in (12, 37):
                            worker = self.worker(worker._st)
                        if tick == 40:
                            self.status[restored] = NetStatus.OK
                            self.visible = set(pair)
                        worker._cycle_once()
                        if tick >= 40 and self.current == restored and worker.incident is None:
                            self.assertTrue(worker._st.get("last_https", {}).get("verified"))
                            count = len(self.switches)
                            clock.return_value += 600
                            worker._cycle_once()
                            self.assertEqual(len(self.switches), count)
                            self.assertEqual(self.current, restored)
                            break
                    else:
                        self.fail("Failed to recover on the only network with Internet access")

    def test_verified_backup_stays_active_across_worker_restart(self):
        worker = self.worker()
        worker._cycle_once()
        self.assertEqual(self.switches, [])
        worker._cycle_once()
        self.assertEqual(self.switches, [BACKUP])
        self.assertEqual(worker.ssid, BACKUP)
        self.assertTrue(worker.last_diag.evidence["https_ok"])
        restarted = self.worker(worker._st)
        restarted._cycle_once(force=True)
        self.assertEqual(restarted.ssid, BACKUP)
        self.assertEqual(self.switches, [BACKUP])
        self.assertEqual(self.repairs, [])

    def test_one_scan_per_round_keeps_searching_until_either_ssid_returns(self):
        self.status[PRIMARY] = NetStatus.OK
        for returning in (PRIMARY, BACKUP, "both"):
            with self.subTest(returning=returning), patch.object(guard.time, "time", return_value=1000) as clock:
                self.current = ""
                self.visible.clear()
                self.switches.clear()
                self.scans.reset_mock()
                worker = self.worker()
                worker._cycle_once()
                for index in range(12):
                    clock.return_value += 35
                    worker._cycle_once()
                    self.assertEqual(worker.failover["phase"], "await_visibility")
                    self.assertEqual(self.scans.call_count, index + 1)
                    self.assertEqual(self.switches, [])
                    self.assertEqual(self.repairs, [])
                    self.assertEqual(worker.incident["scan_count"], index + 1)
                    self.assertFalse(worker.incident.get("failover_checks"))
                    if index == 5:
                        worker = self.worker(worker._st)
                    clock.return_value += 10
                    worker._cycle_once()
                    self.assertEqual(self.scans.call_count, index + 1)
                self.visible = {returning} if returning != "both" else {PRIMARY, BACKUP}
                clock.return_value += 35
                worker._cycle_once()
                self.assertEqual(self.scans.call_count, 13)
                self.assertEqual(self.switches, [returning if returning != "both" else PRIMARY])
                self.assertTrue(worker._st["last_https"]["verified"])
                self.assertIsNone(worker.incident)

    def test_missing_scan_confirmation_never_dispatches_or_consumes_retries(self):
        self.current = ""
        worker = self.worker()
        with patch.object(guard.time, "time", return_value=1000) as clock:
            for status in ("timeout", "scan_failed", "list_error", "register_error"):
                self.scans.side_effect = None
                self.scans.return_value = wlan.ScanResult(GUID, status, {PRIMARY: None, BACKUP: None})
                worker._cycle_once(force=True)
                self.assertEqual(worker.failover["phase"], "await_visibility")
                self.assertEqual(worker._st["last_scan"]["status"], status)
                clock.return_value += 10
                worker._cycle_once(force=True)
                self.assertEqual(worker.fault_attempts, {})
                self.assertEqual(self.switches, [])
                self.assertEqual(self.repairs, [])
                clock.return_value += 30

    def test_associated_dhcp_recovery_is_independent_of_scan_availability(self):
        for status in ("timeout", "request_error", "scan_failed", "list_error", "complete"):
            self.current = BACKUP
            self.status[BACKUP] = NetStatus.NO_IP
            self.visible.clear()
            self.scans.side_effect = self.scan if status == "complete" else None
            self.scans.return_value = wlan.ScanResult(GUID, status, {PRIMARY: None, BACKUP: None})

            def renew(ssid, *, interface_guid, only_without_ipv4, **kwargs):
                self.assertEqual((ssid, interface_guid, only_without_ipv4), (BACKUP, GUID, True))
                self.status[BACKUP] = NetStatus.OK
                return remedy.RemedyResult(True, "renew_ip")

            with (self.subTest(scan=status), patch.object(guard.state, "load", return_value={}),
                  patch.object(guard.time, "time", return_value=10000) as clock,
                  patch.object(guard.remedy, "renew_ip", side_effect=renew) as dhcp):
                worker = guard.Guard(self.cfg)
                worker._cycle_once()
                dhcp.assert_not_called()
                clock.return_value += 10
                worker._cycle_once()
                dhcp.assert_called_once()
                self.assertEqual(self.switches, [])
                self.assertIsNone(worker.incident)
                self.assertTrue(worker._st["last_verified_recovery_ts"])
                self.assertTrue(worker._st["last_https"]["verified"])
                self.assertEqual(worker._st["last_status"], "ok")

    def test_scan_failure_does_not_override_safety_or_the_dhcp_budget(self):
        self.scans.side_effect = None
        self.scans.return_value = wlan.ScanResult(GUID, "timeout", {PRIMARY: None, BACKUP: None})
        for case in ("unapproved", "manual", "rejected", "ipv4_returned", "budget"):
            self.current = BACKUP
            self.status[BACKUP] = NetStatus.NO_IP
            self.rejected = {BACKUP} if case == "rejected" else set()

            def scan(*args, **kwargs):
                if case == "manual":
                    self.current = "Other"
                if case == "ipv4_returned":
                    self.status[BACKUP] = NetStatus.OK
                return self.scans.return_value

            self.scans.side_effect = scan
            with (self.subTest(case=case), patch.object(guard.state, "load", return_value={}),
                  patch.object(guard.time, "time", return_value=10000) as clock,
                  patch.object(guard.events, "offline_auto_join", return_value=None),
                  patch.object(guard.policy, "permits", return_value=case != "unapproved"),
                  patch.object(guard.remedy, "renew_ip", return_value=remedy.RemedyResult(False, "renew_ip")) as dhcp):
                worker = guard.Guard(self.cfg)
                for _ in range(10):
                    worker._cycle_once()
                    clock.return_value += 10
                self.assertEqual(dhcp.call_count, worker.max_attempts if case == "budget" else 0)
                self.assertEqual(self.switches, [])
                self.assertNotIn("last_verified_recovery_ts", worker._st)

    def test_incident_includes_target_authentication_on_verified_failover(self):
        def events_for(ssid, guid, ids, *, limit):
            self.assertEqual(guid, GUID)
            if ssid == BACKUP:
                return [guard.events.WlanEvent(12012, 10000, 3), guard.events.WlanEvent(12013, 9000, 1)]
            return [guard.events.WlanEvent(8003, 9999, 2)]

        with (patch.object(guard.time, "time", return_value=10000),
              patch.object(guard.events, "query", side_effect=events_for),
              patch.object(guard.journal, "incident_file") as write):
            self.worker()._cycle_once(force=True)
        report = write.call_args.args[0]
        self.assertEqual(report["windows_wlan_events"][0]["event_id"], 8003)
        self.assertEqual(report["recovery_wlan_events"]["ssid"], BACKUP)
        self.assertEqual([r["event_id"] for r in report["recovery_wlan_events"]["events"]], [12012])
        self.assertEqual(report["outcome"], "failover")

    def test_healthy_manual_and_observe_paths_do_not_start_scans(self):
        self.status[PRIMARY] = NetStatus.OK
        worker = self.worker()
        worker._cycle_once(force=True)
        self.current = "manual"
        with patch.object(guard.events, "offline_auto_join", return_value=None):
            worker._cycle_once(force=True)
        self.current = ""
        with patch.object(guard.policy, "permits_failover", return_value=False), patch.object(guard.policy, "permits", return_value=False):
            worker._cycle_once(force=True)
        self.scans.assert_not_called()
        self.assertEqual(self.switches, [])

    def test_windows_connects_during_scan_so_guard_leaves_the_new_link_alone(self):
        self.current = ""
        worker = self.worker()

        def windows_connected(*args, **kwargs):
            self.current = PRIMARY
            self.status[PRIMARY] = NetStatus.OK
            return self.scan(*args, **kwargs)

        self.scans.side_effect = windows_connected
        worker._cycle_once(force=True)
        self.assertEqual(self.switches, [])
        self.assertNotIn("last_verified_failover", worker._st)
        worker._cycle_once()
        self.assertTrue(worker.last_diag.healthy)
        self.assertEqual(self.repairs, [])

    def test_disconnected_scan_does_not_authorize_replacing_a_new_association(self):
        self.current = ""
        self.visible = {BACKUP}
        worker = self.worker()

        def windows_rejoined(target, *, switch_from, **kwargs):
            self.current = PRIMARY
            self.status[PRIMARY] = NetStatus.OK
            self.assertNotIn(PRIMARY, switch_from)
            return remedy.RemedyResult(False, "reconnect", reason="other_network")

        with patch.object(guard.remedy, "reconnect", side_effect=windows_rejoined):
            worker._cycle_once(force=True)
        worker._cycle_once()
        self.assertEqual(self.current, PRIMARY)
        self.assertTrue(worker.last_diag.healthy)
        self.assertNotIn("last_verified_failover", worker._st)

    def test_connection_recovers_or_policy_is_revoked_during_scan(self):
        for changed in ("recovered", "revoked", "paused"):
            self.current = PRIMARY
            self.status[PRIMARY] = NetStatus.NO_IP
            worker = self.worker()

            def scan_then_change(*args, **kwargs):
                if changed == "recovered":
                    self.status[PRIMARY] = NetStatus.OK
                elif changed == "revoked":
                    allowed.return_value = False
                else:
                    worker.set_paused(True)
                return self.scan(*args, **kwargs)

            with self.subTest(change=changed), patch.object(guard.policy, "permits_failover", return_value=True) as allowed:
                self.scans.side_effect = scan_then_change
                worker._cycle_once(force=True)
                self.assertEqual(self.switches, [])
                self.assertEqual(self.repairs, [])

    def test_failed_joins_are_bounded_while_scanning_continues_for_other_target(self):
        self.current = ""
        self.visible = {BACKUP}
        self.status[PRIMARY] = NetStatus.OK
        failed = []

        def connect(target, **kwargs):
            if target == BACKUP:
                failed.append(target)
                return remedy.RemedyResult(False, "reconnect")
            return self.connect(target, **kwargs)

        with (patch.object(guard.remedy, "reconnect", side_effect=connect),
              patch.object(guard.time, "time", return_value=1000) as clock):
            worker = self.worker()
            for _ in range(7):
                worker._cycle_once(force=True)
                clock.return_value += 35
            self.assertEqual(len(failed), worker.max_attempts)
            self.assertEqual(self.scans.call_count, 7)
            self.visible.add(PRIMARY)
            self.worker(worker._st)._cycle_once(force=True)
        self.assertEqual(self.switches, [PRIMARY])
        self.assertEqual(self.repairs, [])

    def test_only_visible_network_can_recover_after_its_join_budget_was_exhausted(self):
        self.current = ""
        self.visible = {BACKUP}
        self.status[BACKUP] = NetStatus.OK
        calls = []

        def connect(target, **kwargs):
            calls.append(target)
            if len(calls) <= 3:
                return remedy.RemedyResult(False, "reconnect")
            return self.connect(target, **kwargs)

        with (patch.object(guard.remedy, "reconnect", side_effect=connect),
              patch.object(guard.time, "time", return_value=1000) as now):
            worker = self.worker()
            for _ in range(3):
                worker._cycle_once(force=True)
                now.return_value += 35
            restarted = self.worker(worker._st)
            for _ in range(10):
                restarted._cycle_once(force=True)
                now.return_value += 35
            self.assertEqual(calls, [BACKUP] * 3)
            now.return_value += restarted.cooldown
            restarted._cycle_once(force=True)
        self.assertEqual(calls, [BACKUP] * 4)
        self.assertTrue(restarted._st["last_https"]["verified"])
        self.assertIsNone(restarted.incident)

    def test_fault_class_change_does_not_block_a_confirmed_outage(self):
        self.status[BACKUP] = NetStatus.OK
        reports = iter([NetStatus.LINK_FAIL, NetStatus.UPSTREAM_DOWN, NetStatus.DNS_FAIL])

        def sample(cfg):
            if self.current == PRIMARY and cfg["ssid"] == PRIMARY:
                return Diagnosis(status=next(reports), ssid=PRIMARY, interface_guid=GUID,
                                 interface_name="WLAN", ipv4="192.0.2.10", evidence={"if_index": 17})
            return self.sample(cfg)

        with (patch.object(guard.diagnose, "diagnose", side_effect=sample),
              patch.object(guard.diagnose, "associated_https", return_value=False)):
            worker = self.worker()
            worker._cycle_once()
            worker._cycle_once()
        self.assertEqual(self.switches, [BACKUP])
        self.assertTrue(worker._st["last_https"]["verified"])

    def test_recovered_https_prevents_switch_when_tcp_probes_are_still_failing(self):
        def sample(cfg):
            if self.current == PRIMARY:
                return Diagnosis(status=NetStatus.UPSTREAM_DOWN, ssid=PRIMARY, interface_guid=GUID,
                                 interface_name="WLAN", ipv4="192.0.2.10", dns_ok=True,
                                 internet_ok=False, evidence={"if_index": 17})
            return self.sample(cfg)

        with (patch.object(guard.diagnose, "diagnose", side_effect=sample),
              patch.object(guard.diagnose, "associated_https", return_value=True)):
            worker = self.worker()
            worker._cycle_once(force=True)
            worker._cycle_once(force=True)
        self.assertEqual(self.switches, [])
        self.assertFalse(worker.incident)

    def test_newly_joined_network_gets_a_second_check_if_its_ip_is_changing(self):
        sampled = []

        def sample(cfg):
            if self.current == BACKUP:
                sampled.append(cfg["ssid"])
                if len(sampled) == 1:
                    return Diagnosis(status=NetStatus.UNKNOWN, ssid=BACKUP, interface_guid=GUID)
            return self.sample(cfg)

        worker = self.worker()
        with (patch.object(worker._stop, "wait", return_value=False),
              patch.object(guard.diagnose, "diagnose", side_effect=sample)):
            worker._cycle_once(force=True)
        self.assertEqual(self.switches, [BACKUP])
        self.assertEqual(sampled, [BACKUP, BACKUP])
        self.assertTrue(worker._st["last_https"]["verified"])

    def test_incident_file_write_failure_does_not_cancel_the_recovery(self):
        with patch.object(guard.journal, "incident_file", side_effect=OSError("file busy")):
            worker = self.worker()
            worker._cycle_once(force=True)
        self.assertEqual(self.switches, [BACKUP])
        self.assertTrue(worker._st["last_https"]["verified"])
        self.assertIsNone(worker.incident)
        self.assertEqual(len(worker._st["pending_reports"]), 1)
        with patch.object(guard.journal, "incident_file") as write:
            self.worker(worker._st)._cycle_once()
        write.assert_called_once()
        self.assertTrue(write.call_args.args[0]["latest"]["public_https"])
        self.assertNotIn("pending_reports", worker._st)

    def test_confirmed_disappearance_and_return_permit_one_early_join(self):
        self.current = ""
        self.visible = {BACKUP}
        worker = self.worker()
        with (patch.object(guard.time, "time", return_value=1000) as clock,
              patch.object(guard.remedy, "reconnect", return_value=remedy.RemedyResult(False, "reconnect")) as blocked):
            for _ in range(3):
                worker._cycle_once(force=True)
                clock.return_value += 35
            self.assertEqual(blocked.call_count, 3)
            self.visible.clear()
            for _ in range(2):
                worker._cycle_once(force=True)
                clock.return_value += 35
            self.visible.add(BACKUP)
            worker = self.worker(worker._st)
            worker._cycle_once(force=True)
            self.assertEqual(blocked.call_count, 4)
            clock.return_value += 35
            worker._cycle_once(force=True)
            self.assertEqual(blocked.call_count, 4)

    def test_recovery_at_the_precheck_closes_incident_without_waiting_for_next_sample(self):
        worker = self.worker()
        self.status[PRIMARY] = NetStatus.UPSTREAM_DOWN

        def restore_during_scan(*args, **kwargs):
            self.status[PRIMARY] = NetStatus.OK
            return self.scan(*args, **kwargs)

        self.scans.side_effect = restore_during_scan
        worker._cycle_once(force=True)
        self.assertIsNone(worker.incident)
        self.assertTrue(worker._st["last_https"]["verified"])
        self.assertFalse(worker._st.get("last_verified_failover"))
        self.assertEqual(self.switches, [])

    def test_failed_portal_reservation_never_sends_a_reassociation(self):
        self.status[PRIMARY] = NetStatus.PORTAL
        self.status[BACKUP] = NetStatus.UPSTREAM_DOWN
        with (patch.object(guard.state, "save", return_value=False),
              patch.object(guard.policy, "portal_trial_id", return_value="test-trial")):
            worker = self.worker()
            worker._cycle_once(force=True)
        self.assertEqual(self.switches, [BACKUP, PRIMARY])
        self.assertNotIn("native_portal_trial", worker._st)
        self.assertFalse(worker.failover.get("portal_attempted"))

    def test_healthy_link_detects_https_only_failure_within_the_shorter_interval(self):
        self.status[PRIMARY] = NetStatus.OK
        worker = self.worker()
        def check(sample, target):
            if clock.return_value >= 1030:
                sample.status = NetStatus.UPSTREAM_DOWN
                sample.evidence["https_ok"] = False
                return False
            return self.https(sample, target)

        with (patch.object(guard.time, "time", return_value=1000) as clock,
              patch.object(guard.diagnose, "diagnose_https", side_effect=check) as verify):
            worker._cycle_once()
            clock.return_value += 10
            worker._cycle_once()
            self.assertEqual(verify.call_count, 1)
            clock.return_value += 20
            worker._cycle_once()
            self.assertEqual(verify.call_count, 2)
            self.assertEqual(worker.incident["fault"], "upstream_down")
        self.scans.assert_not_called()
        self.assertEqual(self.switches, [])

    def test_unwritable_resources_and_event_archive_do_not_block_switching(self):
        auth = guard.events.WlanEvent(12012, guard.time.time(), 999)
        with (
            patch.object(guard.events, "query", return_value=[auth]),
            patch.object(guard.journal, "archive", side_effect=PermissionError("busy")),
        ):
            worker = self.worker()
            worker._cycle_once(force=True)
        self.assertEqual(self.switches, [BACKUP])
        self.assertTrue(worker._st["last_https"]["verified"])

    def test_auto_join_without_ipv4_rechecks_identity_before_leaving(self):
        self.current = "Windows-auto"

        def no_address(sample):
            sample.evidence["no_ipv4"] = True
            return None

        with (patch.object(guard.events, "offline_auto_join", return_value=114),
              patch.object(guard.diagnose, "associated_https", side_effect=no_address)):
            worker = self.worker({"last_ok_ts": 990.0})
            worker._cycle_once()
            worker._cycle_once()
        self.assertEqual(self.switches, [BACKUP])
        self.assertTrue(worker._st["last_https"]["verified"])

    def test_single_network_budget_survives_worker_exit_during_join(self):
        self.current = ""
        self.visible = {BACKUP}
        with patch.object(guard.time, "time", return_value=1000) as now:
            worker = self.worker()
            worker.failover["connection_attempts"] = {BACKUP: worker.max_attempts - 1}
            worker.retry_guid = GUID
            with patch.object(guard.remedy, "reconnect", side_effect=RuntimeError("interrupted")):
                with self.assertRaises(RuntimeError):
                    worker._cycle_once(force=True)
            restarted = self.worker(worker._st)
            now.return_value += 45
            restarted._cycle_once(force=True)
            self.assertEqual(self.switches, [])
            now.return_value += restarted.cooldown
            restarted._cycle_once(force=True)
            self.assertEqual(self.switches, [BACKUP])

    def test_exception_on_return_leg_cannot_end_future_checks(self):
        self.status = {PRIMARY: NetStatus.LINK_FAIL, BACKUP: NetStatus.LINK_FAIL}
        worker = self.worker()

        def sudden_error(target, **kwargs):
            if target == PRIMARY:
                raise OSError("interface resetting")
            return self.connect(target, **kwargs)

        with patch.object(guard.time, "time", return_value=1000) as now:
            with patch.object(guard.remedy, "reconnect", side_effect=sudden_error), self.assertRaises(OSError):
                worker._cycle_once(force=True)
            self.status[PRIMARY] = NetStatus.OK
            now.return_value += 125
            worker._cycle_once(force=True)
        self.assertEqual(self.switches, [BACKUP, PRIMARY])
        self.assertTrue(worker._st["last_https"]["verified"])

    def test_avoided_portal_action_does_not_spend_the_one_time_trial(self):
        self.status = {PRIMARY: NetStatus.PORTAL, BACKUP: NetStatus.LINK_FAIL}
        worker = self.worker()

        def cancelled(target, timeout, *, reassociate=False, **kwargs):
            if reassociate:
                return remedy.RemedyResult(False, "reconnect", reason="source_changed")
            return self.connect(target, timeout, **kwargs)

        with (patch.object(guard.policy, "portal_trial_id", return_value="test-trial"),
              patch.object(guard.remedy, "reconnect", side_effect=cancelled),
              patch.object(worker._stop, "wait", return_value=True)):
            worker._cycle_once(force=True)
        self.assertNotIn("native_portal_trial", worker._st)
        self.assertFalse(worker.failover.get("portal_attempted"))

    def test_clock_rollback_cannot_postpone_rotation_for_hours(self):
        self.status = {PRIMARY: NetStatus.UPSTREAM_DOWN, BACKUP: NetStatus.UPSTREAM_DOWN}
        with patch.object(guard.time, "time", return_value=10000) as now:
            worker = self.worker()
            worker._cycle_once(force=True)
            self.status[BACKUP] = NetStatus.OK
            now.return_value -= 3600
            worker._cycle_once(force=True)
            now.return_value += 120
            worker._cycle_once(force=True)
        self.assertEqual(self.switches, [BACKUP, PRIMARY, BACKUP])
        self.assertIsNone(worker.incident)

    def test_slow_but_progressing_recovery_keeps_the_watchdog_informed(self):
        with patch.object(guard.power, "awake_seconds", return_value=100) as awake:
            worker = self.worker()
            def slow_scan(*args, **kwargs):
                awake.return_value += 50
                return self.scan(*args, **kwargs)
            def slow_join(*args, **kwargs):
                awake.return_value += 60
                return self.connect(*args, **kwargs)
            self.scans.side_effect = slow_scan
            self.status[BACKUP] = NetStatus.LINK_FAIL
            with patch.object(guard.remedy, "reconnect", side_effect=slow_join):
                awake.return_value += 40
                worker._cycle_once(force=True)
            self.assertLess(worker.heartbeat_age(), 90)

    def test_backup_with_ip_requires_https_and_return_is_verified(self):
        worker = self.worker()

        def verify(sample, target):
            if target == BACKUP:
                sample.evidence["https_ok"] = False
                sample.status = NetStatus.UPSTREAM_DOWN
                self.status[PRIMARY] = NetStatus.OK
                return False
            return self.https(sample, target)

        with patch.object(guard.diagnose, "diagnose_https", side_effect=verify):
            worker._cycle_once(force=True)
        self.assertEqual(self.switches, [BACKUP, PRIMARY])
        self.assertTrue(worker.last_diag.healthy)
        self.assertEqual(self.repairs, [])

    def test_both_fail_then_repair_and_dont_loop_between_networks(self):
        self.status[BACKUP] = NetStatus.NO_IP
        worker = self.worker()
        worker._cycle_once(force=True)
        self.assertEqual(self.switches, [BACKUP, PRIMARY])
        self.assertEqual(self.repairs, [(PRIMARY, NetStatus.NO_IP)])
        self.worker(worker._st)._cycle_once(force=True)
        self.assertEqual(self.switches, [BACKUP, PRIMARY])

    def test_both_visible_keep_alternating_after_limit_then_stay_on_verified_network(self):
        for initial, other in ((PRIMARY, BACKUP), (BACKUP, PRIMARY)):
            with self.subTest(initial=initial), patch.object(guard.time, "time", return_value=1000) as clock:
                self.current = initial
                self.status = {PRIMARY: NetStatus.UPSTREAM_DOWN, BACKUP: NetStatus.UPSTREAM_DOWN}
                self.switches.clear()
                worker = self.worker()
                worker._cycle_once(force=True)
                expected = [other, initial]
                self.assertEqual(self.switches, expected)
                for index, delay in enumerate((10, 20, 40, 80, 120, 120, 120, 120, 120)):
                    if index == 4:
                        worker = self.worker(worker._st)
                    clock.return_value += delay - 1
                    worker._cycle_once(force=True)
                    self.assertEqual(self.switches, expected)
                    clock.return_value += 1
                    if index == 8:
                        self.status[other] = NetStatus.OK
                    worker._cycle_once(force=True)
                    expected.append(other if index % 2 == 0 else initial)
                    self.assertEqual(self.switches, expected)
                self.assertIsNone(worker.incident)
                self.assertEqual(worker.ssid, other)
                self.assertEqual(worker._st["last_verified_failover"]["ssid"], other)
                self.assertTrue(worker._st["last_https"]["verified"])
                clock.return_value += 600
                worker._cycle_once(force=True)
                self.assertEqual(self.switches, expected)
                self.assertEqual(worker.failover, {})

    def long_outage(self, clock):
        self.status = {PRIMARY: NetStatus.UPSTREAM_DOWN, BACKUP: NetStatus.UPSTREAM_DOWN}
        worker = self.worker({"last_ok_ts": clock.return_value - 1})
        for _ in range(25):
            worker._cycle_once()
            if worker.failover.get("recheck_delay_s") == 120:
                break
            clock.return_value += 10
        self.assertEqual(worker.failover["phase"], "recheck")
        self.assertEqual(worker.failover["next_check_ts"], clock.return_value + 120)
        self.switches.clear()
        self.scans.reset_mock()
        return worker

    def test_new_link_loss_does_not_wait_out_the_previous_egress_backoff(self):
        for initial, restart in product((PRIMARY, BACKUP), (False, True)):
            with (self.subTest(initial=initial, restart=restart),
                  patch.object(guard.time, "time", return_value=10000) as clock):
                self.current = initial
                self.visible = {PRIMARY, BACKUP}
                worker = self.long_outage(clock)
                other = worker.failover["next_ssid"]
                if restart:
                    worker = self.worker(worker._st)
                self.current = ""
                self.visible = {other}
                self.status[other] = NetStatus.OK
                clock.return_value += 10
                worker._cycle_once()
                self.scans.assert_not_called()
                clock.return_value += 10
                worker._cycle_once()
                self.assertEqual(self.switches, [other])
                self.assertEqual(self.scans.call_count, 1)
                self.assertIsNone(worker.incident)
                self.assertTrue(worker._st["last_https"]["verified"])

    def test_offline_auto_join_during_long_backoff_requires_fresh_proof(self):
        with (patch.object(guard.time, "time", return_value=10000) as clock,
              patch.object(guard.events, "offline_auto_join", return_value=None) as history,
              patch.object(guard.diagnose, "associated_https", return_value=True) as https):
            worker = self.long_outage(clock)
            other = worker.failover["next_ssid"]
            self.current = "External"
            self.visible = {other}
            self.status[other] = NetStatus.OK
            for proof, online in ((None, False), (13, True), (13, False), (14, False)):
                clock.return_value += 10
                history.return_value = proof
                https.return_value = online
                worker._cycle_once()
                self.scans.assert_not_called()
            clock.return_value += 10
            worker._cycle_once()
            self.assertEqual(self.switches, [other])
            self.assertIsNone(worker.incident)

    def test_brief_loss_or_unknown_sample_does_not_advance_a_scheduled_turn(self):
        with patch.object(guard.time, "time", return_value=10000) as clock:
            worker = self.long_outage(clock)
            original = self.current
            deadline = worker.failover["next_check_ts"]
            for index in range(4):
                clock.return_value += 10
                self.current = original if index == 3 else ""
                if index == 1:
                    with patch.object(guard.diagnose, "diagnose", return_value=Diagnosis(status=NetStatus.UNKNOWN)):
                        worker._cycle_once()
                else:
                    worker._cycle_once()
            self.assertEqual(worker.failover["next_check_ts"], deadline)
            self.scans.assert_not_called()
            self.assertEqual(self.switches, [])

    def test_only_one_network_left_after_rotation_obeys_cooldown_and_keeps_searching(self):
        with patch.object(guard.time, "time", return_value=10000) as clock:
            worker = self.long_outage(clock)
            original = self.current
            other = worker.failover["next_ssid"]
            self.current = ""
            self.visible = {other}
            with patch.object(guard.remedy, "reconnect", return_value=remedy.RemedyResult(False, "reconnect")) as join:
                for tick in range(1, 76):
                    clock.return_value += 10
                    if tick in (22, 41):
                        worker = self.worker(worker._st)
                    worker._cycle_once()
                self.assertEqual(join.call_count, 3)
                self.assertGreaterEqual(self.scans.call_count, 24)
                self.assertGreater(worker.failover["join_after"][other], clock.return_value)
            self.visible.add(original)
            self.status[original] = NetStatus.OK
            clock.return_value += 30
            worker._cycle_once()
            self.assertEqual(self.switches, [original])
            self.assertIsNone(worker.incident)

    def test_scheduled_switch_drops_the_link_and_original_network_returns(self):
        with patch.object(guard.time, "time", return_value=10000) as clock:
            worker = self.long_outage(clock)
            original = self.current

            def fail_and_drop(target, **kwargs):
                self.current = ""
                self.status[original] = NetStatus.OK
                return remedy.RemedyResult(False, "reconnect")

            clock.return_value += 120
            with patch.object(guard.remedy, "reconnect", side_effect=fail_and_drop):
                worker._cycle_once()
            self.assertEqual(self.current, "")
            self.visible = {original}
            worker = self.worker(worker._st)
            for _ in range(2):
                clock.return_value += 10
                worker._cycle_once()
            self.assertEqual(self.switches, [original])
            self.assertIsNone(worker.incident)
            self.assertTrue(worker._st["last_https"]["verified"])

    def test_loss_confirmation_is_not_reused_after_reacquiring_a_network(self):
        with patch.object(guard.time, "time", return_value=10000) as clock:
            worker = self.long_outage(clock)
            self.current = ""
            for _ in range(2):
                clock.return_value += 10
                worker._cycle_once()
            self.assertTrue(self.current)
            self.assertEqual(self.scans.call_count, 1)
            self.assertEqual(len(self.switches), 2)
            self.current = ""
            clock.return_value += 10
            worker._cycle_once()
            self.assertEqual(self.scans.call_count, 1)
            self.assertEqual(len(self.switches), 2)

    def test_pause_breaks_a_disconnection_confirmation_sequence(self):
        with patch.object(guard.time, "time", return_value=10000) as clock:
            worker = self.long_outage(clock)
            self.current = ""
            clock.return_value += 10
            worker._cycle_once()
            worker.set_paused(True)
            clock.return_value += 10
            worker._cycle_once()
            worker.set_paused(False)
            clock.return_value += 10
            worker._cycle_once()
            self.scans.assert_not_called()
            self.assertEqual(self.switches, [])
            clock.return_value += 10
            worker._cycle_once()
            self.assertEqual(self.scans.call_count, 1)

    def test_resume_checks_https_even_when_pre_sleep_success_is_recent(self):
        self.status[PRIMARY] = NetStatus.OK
        worker = self.worker()
        worker.last_beat = 100
        with (patch.object(guard.time, "time", return_value=10000),
              patch.object(guard.power, "awake_seconds", return_value=100),
              patch.object(guard.power, "sleep_seconds", side_effect=[0, 0, 5]),
              patch.object(worker._stop, "is_set", side_effect=[False, False, True]),
              patch.object(worker._stop, "wait"),
              patch.object(guard.journal, "export_observation_checkpoints"),
              patch.object(guard.diagnose, "diagnose_https", side_effect=self.https) as https):
            worker._run()
        self.assertEqual(https.call_count, 2)
        self.assertEqual(self.switches, [])
        self.assertEqual(self.repairs, [])

    def test_cancelled_join_does_not_extend_the_expired_cooldown(self):
        self.current = ""
        self.visible = {BACKUP}
        with (patch.object(guard.time, "time", return_value=10000) as clock,
              patch.object(guard.remedy, "reconnect", return_value=remedy.RemedyResult(False, "reconnect")) as join):
            worker = self.worker()
            for _ in range(3):
                worker._cycle_once(force=True)
                clock.return_value += 30
            deadline = worker.failover["join_after"][BACKUP]
            self.assertEqual(join.call_count, 3)
            clock.return_value = deadline
            join.return_value = remedy.RemedyResult(False, "reconnect", reason="source_changed")
            worker._cycle_once(force=True)
            self.assertEqual(worker.failover["join_after"][BACKUP], deadline)
            self.assertEqual(worker.failover["connection_attempts"][BACKUP], 3)
        clock_time = deadline + 30
        with patch.object(guard.time, "time", return_value=clock_time):
            self.worker(worker._st)._cycle_once(force=True)
        self.assertEqual(self.switches, [BACKUP])

    def test_link_loss_search_explains_why_the_scan_was_advanced(self):
        with patch.object(guard.time, "time", return_value=10000) as clock:
            worker = self.long_outage(clock)
            self.current = ""
            self.visible.clear()
            for _ in range(2):
                clock.return_value += 10
                worker._cycle_once()
            link_loss = worker.incident["last_link_loss_search"]
            self.assertEqual(link_loss["reason"], "association_lost")
            self.assertEqual(link_loss["previous_wait_s"], 100)
            self.assertEqual(link_loss["scan_id"], worker._st["last_scan"]["scan_id"])
            self.assertEqual(link_loss["scan_status"], "complete")
            clock.return_value += 30
            worker._cycle_once()
            self.assertEqual(worker.incident["link_loss_search_count"], 1)
            self.assertEqual(self.scans.call_count, 2)
            self.assertEqual(self.switches, [])
            out = io.StringIO()
            with patch.object(guard.state, "load", return_value=worker._st), redirect_stdout(out):
                main.cmd_status(self.cfg)
            self.assertIn("下次扫描", out.getvalue())
            self.assertNotIn("双网轮流复验", out.getvalue())

    def test_early_search_does_not_replace_a_new_manual_or_working_network(self):
        for change in ("manual", "restored", "pause", "revoked", "different_adapter", "rejected"):
            with (self.subTest(change=change), patch.object(guard.time, "time", return_value=10000) as clock,
                  patch.object(guard.policy, "permits_failover", return_value=True) as allowed):
                self.current = PRIMARY
                self.visible = {PRIMARY, BACKUP}
                self.scans.side_effect = self.scan
                worker = self.long_outage(clock)
                other = worker.failover["next_ssid"]
                self.current = ""
                self.visible = {other}
                self.status[other] = NetStatus.OK
                if change == "rejected":
                    worker.rejected_ssids.add(other)

                def changed_while_scanning(*args, **kwargs):
                    scan = self.scan(*args, **kwargs)
                    if change == "manual":
                        self.current = "Manual"
                    if change == "restored":
                        self.current = other
                    if change == "pause":
                        worker.set_paused(True)
                    if change == "revoked":
                        allowed.return_value = False
                    if change == "different_adapter":
                        scan.interface_guid = "{00000000-0000-4000-8000-000000000002}"
                    return scan

                self.scans.side_effect = changed_while_scanning
                for _ in range(2):
                    clock.return_value += 10
                    worker._cycle_once()
                self.assertEqual(self.scans.call_count, 1)
                self.assertEqual(self.switches, [])
                self.assertEqual(self.repairs, [])
                self.assertNotIn("last_verified_failover", worker._st)

    def test_link_loss_rechecks_both_once_then_preserves_long_dual_backoff(self):
        with patch.object(guard.time, "time", return_value=10000) as clock:
            worker = self.long_outage(clock)
            self.current = ""
            with patch.object(guard.remedy, "reconnect", return_value=remedy.RemedyResult(False, "reconnect")) as join:
                for _ in range(13):
                    clock.return_value += 10
                    worker._cycle_once()
                self.assertEqual(join.call_count, 2)
                self.assertEqual(set(c.args[0] for c in join.call_args_list), {PRIMARY, BACKUP})
                self.assertEqual(self.scans.call_count, 1)
                self.assertEqual(worker.failover["next_check_ts"], clock.return_value + 10)
                clock.return_value += 10
                worker._cycle_once()
                self.assertEqual(join.call_count, 3)
                self.assertEqual(self.scans.call_count, 2)

    def test_egress_backoff_does_not_delay_an_authorized_first_failover(self):
        self.status[PRIMARY] = NetStatus.UPSTREAM_DOWN
        with patch.object(guard.time, "time", return_value=10000) as clock:
            worker = self.worker()
            worker._cycle_once()
            self.assertEqual(self.switches, [])
            self.assertEqual(worker._poll_period, worker.interval)
            clock.return_value += worker._poll_period
            worker._cycle_once()
            self.assertEqual(self.switches, [BACKUP])
            self.assertTrue(worker._st["last_https"]["verified"])
            self.assertEqual(worker._poll_period, worker.interval)

    def test_egress_backoff_is_kept_without_failover_permission(self):
        self.status[PRIMARY] = NetStatus.UPSTREAM_DOWN
        with patch.object(guard.policy, "permits_failover", return_value=False):
            worker = self.worker()
            worker._cycle_once()
            self.assertGreater(worker._poll_period, worker.interval)
            self.assertEqual(self.switches, [])

    def test_current_network_recovers_between_turns(self):
        self.status = {PRIMARY: NetStatus.UPSTREAM_DOWN, BACKUP: NetStatus.UPSTREAM_DOWN}
        with patch.object(guard.time, "time", return_value=1000) as clock:
            worker = self.worker()
            worker._cycle_once(force=True)
            clock.return_value += 10
            worker._cycle_once(force=True)
            self.assertEqual(self.current, BACKUP)
            self.status[BACKUP] = NetStatus.OK
            clock.return_value += 5
            worker._cycle_once()
            clock.return_value += 300
            worker._cycle_once(force=True)
        self.assertEqual(self.switches, [BACKUP, PRIMARY, BACKUP])
        self.assertIsNone(worker.incident)
        self.assertTrue(worker._st["last_https"]["verified"])

    def test_recheck_waits_for_valid_scan_and_resumes_when_other_ssid_returns(self):
        self.status = {PRIMARY: NetStatus.UPSTREAM_DOWN, BACKUP: NetStatus.UPSTREAM_DOWN}
        with patch.object(guard.time, "time", return_value=1000) as clock:
            worker = self.worker()
            worker._cycle_once(force=True)
            clock.return_value += 10
            unknown = wlan.ScanResult(GUID, "timeout", {PRIMARY: None, BACKUP: None})
            with patch.object(guard.wlan, "scan_networks", return_value=unknown):
                worker._cycle_once()
            self.visible = {PRIMARY}
            clock.return_value += 30
            worker._cycle_once()
            self.assertEqual(self.switches, [BACKUP, PRIMARY])
            self.visible.add(BACKUP)
            self.status[BACKUP] = NetStatus.OK
            clock.return_value += 30
            worker._cycle_once()
        self.assertEqual(self.switches, [BACKUP, PRIMARY, BACKUP])
        self.assertTrue(worker._st["last_https"]["verified"])

    def test_recheck_stops_for_revoked_policy_manual_selection_and_rejected_credentials(self):
        for reason in ("observe", "pause", "manual", "rejected"):
            with self.subTest(reason=reason), patch.object(guard.time, "time", return_value=1000) as clock:
                self.current = PRIMARY
                self.switches.clear()
                self.status = {PRIMARY: NetStatus.LINK_FAIL, BACKUP: NetStatus.LINK_FAIL}
                worker = self.worker()
                worker._cycle_once(force=True)
                if reason == "pause":
                    worker.set_paused(True)
                if reason == "manual":
                    self.current = "other"
                rejected = guard.events.WlanEvent(12013, 1005, 33, error=1326) if reason == "rejected" else None
                with (patch.object(guard.policy, "permits_failover", return_value=reason != "observe"),
                      patch.object(guard.events, "offline_auto_join", return_value=None),
                      patch.object(guard.events, "recent_auth_failure", return_value=rejected)):
                    for _ in range(6):
                        clock.return_value += 120
                        worker._cycle_once(force=True)
                self.assertEqual(self.switches, [BACKUP, PRIMARY])
                if reason == "rejected":
                    self.assertIn(BACKUP, worker.rejected_ssids)

    def test_alternating_does_not_reset_direct_dhcp_limits(self):
        self.status = {PRIMARY: NetStatus.UPSTREAM_DOWN, BACKUP: NetStatus.NO_IP}
        with (
            patch.object(guard.time, "time", return_value=1000) as clock,
            patch.object(guard.state, "load", return_value={}),
            patch.object(guard.Guard, "_exec", return_value=False) as action,
        ):
            worker = guard.Guard(self.cfg)
            for _ in range(20):
                worker._cycle_once(force=True)
                clock.return_value += 120
            self.assertEqual(action.call_count, worker.max_attempts)
            self.assertTrue(all(call.args == ("renew_ip", GUID) for call in action.call_args_list))
            self.assertGreater(self.switches.count(BACKUP), worker.max_attempts)
            self.assertGreater(self.switches.count(PRIMARY), worker.max_attempts)

    def test_recheck_keeps_incident_bounded_and_archives_every_check(self):
        self.status = {PRIMARY: NetStatus.UPSTREAM_DOWN, BACKUP: NetStatus.UPSTREAM_DOWN}
        with patch.object(guard.time, "time", return_value=1000) as clock:
            worker = self.worker()
            for _ in range(60):
                worker._cycle_once(force=True)
                clock.return_value += 120
            archived = [call.args[1] for call in guard.journal.archive.call_args_list
                        if call.args[0] == "failover-checks"]
        self.assertEqual(worker.incident["failover_check_count"], 61)
        self.assertEqual(len(archived), 61)
        self.assertEqual(len({row["check_id"] for row in archived}), 61)
        self.assertEqual(len(worker.incident["failover_checks"]), guard.RECENT_FAILOVER_CHECKS)
        self.assertEqual(worker.incident["failover_checks"][0]["check_id"], archived[0]["check_id"])
        self.assertEqual(worker.incident["failover_checks"][-1]["check_id"], archived[-1]["check_id"])

    def test_old_completed_round_can_resume_without_resetting_repair_limits(self):
        self.status = {PRIMARY: NetStatus.LINK_FAIL, BACKUP: NetStatus.OK}
        saved = {
            "retry": {"ssid": PRIMARY, "guid": GUID, "incident_ts": 500,
                      "failover_scope": [PRIMARY, BACKUP, GUID],
                      "failover": {"phase": "done", "from_ssid": PRIMARY,
                                   "connection_attempts": {PRIMARY: 3, BACKUP: 3}}},
            "open_incident": {"id": "prior", "started_ts": 500, "ssid": PRIMARY,
                              "interface_guid": GUID, "actions": []},
        }
        with patch.object(guard.time, "time", return_value=1000) as clock:
            worker = self.worker(saved)
            worker._cycle_once(force=True)
            clock.return_value += 120
            worker._cycle_once(force=True)
        self.assertEqual(self.switches, [BACKUP])
        self.assertTrue(worker._st["last_https"]["verified"])
        self.assertIsNone(worker.incident)

    def test_backup_failure_can_switch_back_to_primary(self):
        self.current = BACKUP
        self.status = {PRIMARY: NetStatus.OK, BACKUP: NetStatus.PORTAL}
        worker = self.worker()
        worker._cycle_once(force=True)
        self.assertEqual(self.switches, [PRIMARY])
        self.assertEqual(worker.ssid, PRIMARY)

    def test_backup_temporarily_not_visible_is_rechecked_after_restart(self):
        self.status[PRIMARY] = NetStatus.PORTAL
        visible = False
        clock = 1000.0
        tried = []

        def connect(target, timeout, **kwargs):
            if target == self.current:
                return remedy.RemedyResult(True, "reconnect")
            tried.append(target)
            if not visible and target == BACKUP:
                result = remedy.RemedyResult(False, "reconnect")
                result.reason = "not_visible"
                return result
            return self.connect(target, timeout, **kwargs)

        with (
            patch.object(guard.time, "time", side_effect=lambda: clock),
            patch.object(guard.remedy, "reconnect", side_effect=connect),
        ):
            worker = self.worker()
            worker._cycle_once(force=True)
            self.assertEqual(self.current, PRIMARY)
            self.assertEqual(tried, [BACKUP])
            restarted = self.worker(worker._st)
            visible = True
            clock += 15
            restarted._cycle_once(force=True)
            self.assertEqual(tried, [BACKUP])
            clock += 20
            restarted._cycle_once(force=True)
        self.assertEqual(tried, [BACKUP, BACKUP])
        self.assertEqual(self.switches, [BACKUP])
        self.assertEqual(self.repairs, [])
        self.assertTrue(restarted.last_diag.evidence["https_ok"])

    def test_windows_auto_join_while_scanning_does_not_end_the_outage(self):
        self.current = ""
        worker = self.worker({"last_ok_ts": 990.0})
        clock = 1000.0

        def sample(cfg):
            if self.current == cfg["ssid"]:
                return self.sample(cfg)
            return Diagnosis(status=NetStatus.OFF_TARGET, ssid=self.current, interface_guid=GUID, interface_name="WLAN")

        def connect(target, **kwargs):
            if not self.current:
                self.current = "Windows-auto"
                return remedy.RemedyResult(False, "reconnect", reason="not_visible")
            return self.connect(target, **kwargs)

        with (
            patch.object(guard.time, "time", side_effect=lambda: clock),
            patch.object(guard.diagnose, "diagnose", side_effect=sample),
            patch.object(guard.remedy, "reconnect", side_effect=connect),
            patch.object(guard.events, "offline_auto_join", return_value=114),
            patch.object(guard.diagnose, "associated_https", return_value=False),
        ):
            worker._cycle_once()
            clock += 10
            worker._cycle_once()
            self.assertEqual(worker.failover["phase"], "await_visibility")
            self.assertEqual(self.switches, [])
            worker = self.worker(worker._st)
            for _ in range(5):
                clock += 10
                worker._cycle_once()
        self.assertEqual(self.switches, [BACKUP])
        self.assertTrue(worker._st["last_https"]["verified"])
        self.assertEqual(worker._st["last_verified_failover"]["ssid"], BACKUP)
        self.assertIsNone(worker.incident)
        self.assertEqual(self.repairs, [])

    def test_auto_join_skips_manual_working_and_changed_associations(self):
        self.current = "other"
        for history, checks in (
            ([None, None], []),                  # Manual or no trustworthy event.
            ([114, 114], [True, True]),          # Working internet despite an NCSI failure.
            ([114, 114], [False, None]),         # IP changed during verification.
            ([114, 114], [False, False, True]),  # Internet restored after the scan.
            ([114, 115], [False, False]),        # A new connection resets the counter.
            ([114, 114, None], [False] * 3),     # Manual selection during the scan.
        ):
            with (
                self.subTest(history=history, checks=checks),
                patch.object(guard.events, "offline_auto_join", side_effect=history),
                patch.object(guard.diagnose, "associated_https", side_effect=checks),
            ):
                worker = self.worker({"last_ok_ts": 990.0})
                worker._cycle_once(force=True)
                worker._cycle_once(force=True)
                self.assertEqual(self.switches, [])
                self.assertEqual(self.repairs, [])

    def test_failed_guard_join_cannot_hide_the_still_offline_windows_fallback(self):
        self.current = "Fallback"
        self.status[PRIMARY] = NetStatus.OK
        self.visible = {BACKUP}
        auto = {"SSID": self.current, "ConnectionMode": "automatic connection with a profile"}
        history = [(8001, 9998, 13, auto), (8000, 9997, 12, auto),
                   (8003, 9996, 11, {"SSID": PRIMARY, "ReasonCode": "0"})]
        ncsi = [(4042, 9999, 14, {"Family": "0", "Capability": "1", "CapabilityChangeReason": "5"})]

        def read(channel, ids, limit):
            return [r for r in (history if channel == guard.events.LOG else ncsi) if r[0] in ids][:limit]

        def join(target, **kwargs):
            if target == BACKUP:
                self.assertTrue(kwargs["confirm_source"]())
                self.assertTrue(kwargs["permit_switch"]())
                self.switches.append(target)
                history[:0] = [(8002, 10012, 16, {"SSID": target}), (8000, 10011, 15, {"SSID": target})]
                clock.return_value = 10013
                return remedy.RemedyResult(False, "reconnect")
            return self.connect(target, **kwargs)

        with (patch.object(guard.time, "time", return_value=10000) as clock,
              patch.object(guard.events, "_event_xml", side_effect=read),
              patch.object(guard.events, "_interface_records", side_effect=lambda items, guid: iter(items)),
              patch.object(guard.diagnose, "associated_https", return_value=False),
              patch.object(guard.remedy, "reconnect", side_effect=join)):
            worker = self.worker({"last_ok_ts": 9900})
            worker._cycle_once()
            clock.return_value += 10
            worker._cycle_once()
            self.assertEqual(self.switches, [BACKUP])
            worker = self.worker(worker._st)
            self.visible = {PRIMARY}
            for _ in range(6):
                clock.return_value += 10
                worker._cycle_once()
        self.assertEqual(self.switches, [BACKUP, PRIMARY])
        self.assertTrue(worker._st["last_https"]["verified"])
        self.assertIsNone(worker.incident)

    def test_offline_auto_join_tries_original_when_backup_is_missing(self):
        self.current = "other"
        self.status[PRIMARY] = NetStatus.OK
        attempted = []

        def connect(target, **kwargs):
            attempted.append(target)
            if target == BACKUP:
                return remedy.RemedyResult(False, "reconnect", reason="not_visible")
            return self.connect(target, **kwargs)

        with (
            patch.object(guard.events, "offline_auto_join", return_value=114),
            patch.object(guard.diagnose, "associated_https", return_value=False),
            patch.object(guard.remedy, "reconnect", side_effect=connect),
        ):
            worker = self.worker({"last_ok_ts": 990.0})
            worker._cycle_once()
            worker._cycle_once()
        self.assertEqual(attempted, [BACKUP, PRIMARY])
        self.assertEqual(self.switches, [PRIMARY])
        self.assertTrue(worker._st["last_https"]["verified"])
        self.assertEqual(self.repairs, [])

    def test_auto_join_never_operates_without_authorized_failover(self):
        self.current = "other"
        with (
            patch.object(guard.policy, "permits_failover", return_value=False),
            patch.object(guard.events, "offline_auto_join") as check,
        ):
            worker = self.worker({"last_ok_ts": 990.0})
            worker._cycle_once()
            worker._cycle_once()
        check.assert_not_called()
        self.assertEqual(self.switches, [])
        self.assertEqual(self.repairs, [])

    def test_disconnected_guard_rescans_both_networks_and_waits_when_neither_is_visible(self):
        self.current = ""
        self.status[PRIMARY] = NetStatus.OK
        attempted = []
        visible = False

        def sample(cfg):
            if self.current:
                return self.sample(cfg)
            return Diagnosis(status=NetStatus.OFF_TARGET, interface_guid=GUID, interface_name="WLAN")

        def connect(target, **kwargs):
            attempted.append(target)
            if target == PRIMARY and visible:
                self.current = target
                return remedy.RemedyResult(True, "reconnect")
            return remedy.RemedyResult(False, "reconnect", reason="not_visible")

        with (
            patch.object(guard.diagnose, "diagnose", side_effect=sample),
            patch.object(guard.remedy, "reconnect", side_effect=connect),
            patch.object(guard.time, "time", return_value=1000) as now,
        ):
            worker = self.worker()
            worker._cycle_once(force=True)
            self.assertEqual(worker.failover["phase"], "await_visibility")
            now.return_value = 1015
            worker._cycle_once(force=True)
            self.assertEqual(attempted, [BACKUP, PRIMARY])
            visible = True
            now.return_value = 1035
            worker._cycle_once()
            self.assertEqual(attempted, [BACKUP, PRIMARY, BACKUP, PRIMARY])
            self.assertTrue(worker._st["last_https"]["verified"])
            self.assertEqual(worker.ssid, PRIMARY)

    def test_explicit_credentials_rejection_does_not_retry_original_ssid(self):
        self.status = {PRIMARY: NetStatus.AUTH_FAILED, BACKUP: NetStatus.NO_IP}
        self.rejected.add(PRIMARY)
        worker = self.worker()
        worker._cycle_once(force=True)
        self.assertEqual(self.switches, [BACKUP])
        self.assertEqual(self.repairs, [])

    def test_healthy_unmanaged_and_observation_modes_do_not_switch(self):
        self.status[PRIMARY] = NetStatus.OK
        self.worker()._cycle_once(force=True)
        self.current = "Other-WiFi"
        self.worker()._cycle_once(force=True)
        self.current = PRIMARY
        self.status[PRIMARY] = NetStatus.NO_IP
        with patch.object(guard.policy, "permits_failover", return_value=False):
            self.worker()._cycle_once(force=True)
        self.assertEqual(self.switches, [])

    def test_interrupted_alternate_attempt_returns_to_original_once(self):
        self.current = BACKUP
        self.status[BACKUP] = NetStatus.NO_IP
        saved = {"retry": {"ssid": PRIMARY, "guid": GUID, "failover_scope": [PRIMARY, BACKUP, GUID],
                           "failover": {"from_ssid": PRIMARY, "phase": "alternate"}}}
        worker = self.worker(saved)
        worker._cycle_once(force=True)
        self.assertEqual(self.switches, [PRIMARY])
        self.assertEqual(self.repairs, [(PRIMARY, NetStatus.NO_IP)])

    def test_portal_trial_after_failed_failover_needs_bound_https(self):
        self.status = {PRIMARY: NetStatus.PORTAL, BACKUP: NetStatus.NO_IP}
        rejoined = []

        def connect(target, timeout, *, reassociate=False, **kwargs):
            if not reassociate:
                return self.connect(target, timeout, **kwargs)
            self.assertEqual((target, self.current, kwargs["interface_guid"]), (PRIMARY, PRIMARY, GUID))
            rejoined.append(target)
            self.status[target] = NetStatus.OK
            return remedy.RemedyResult(True, "reconnect")

        with (patch.object(guard.policy, "portal_trial_id", return_value="test-trial"),
              patch.object(guard.remedy, "reconnect", side_effect=connect)):
            worker = self.worker()
            worker._cycle_once(force=True)
            self.assertEqual(self.switches, [BACKUP, PRIMARY])
            self.assertEqual(rejoined, [PRIMARY])
            self.assertEqual(worker._st["native_portal_trial"]["status"], "verified")
            self.assertTrue(worker.last_diag.evidence["https_ok"])
            worker._cycle_once(force=True)
            self.assertEqual(rejoined, [PRIMARY])
            self.status[PRIMARY] = NetStatus.PORTAL
            restarted = self.worker(worker._st)
            restarted._cycle_once(force=True)
        self.assertEqual(rejoined, [PRIMARY, PRIMARY])
        self.assertTrue(restarted._st["native_portal_trial"]["qualified"])
        self.assertEqual(restarted._st["native_portal_recovery"]["status"], "verified")

    def test_failed_trial_is_consumed_across_restart(self):
        self.status = {PRIMARY: NetStatus.PORTAL, BACKUP: NetStatus.NO_IP}
        rejoined = []

        def connect(target, timeout, *, reassociate=False, **kwargs):
            if not reassociate:
                return self.connect(target, timeout, **kwargs)
            rejoined.append(target)
            return remedy.RemedyResult(True, "reconnect")

        with (patch.object(guard.policy, "portal_trial_id", return_value="test-trial"),
              patch.object(guard.remedy, "reconnect", side_effect=connect)):
            worker = self.worker()
            with patch.object(worker._stop, "wait", return_value=True):
                worker._cycle_once(force=True)
            self.assertEqual(worker._st["native_portal_trial"]["status"], "failed")
            self.worker(worker._st)._cycle_once(force=True)
        self.assertEqual(rejoined, [PRIMARY])

    def test_portal_trial_stays_pending_if_backup_passes_https(self):
        self.status[PRIMARY] = NetStatus.PORTAL
        with patch.object(guard.policy, "portal_trial_id", return_value="test-trial"):
            worker = self.worker()
            worker._cycle_once(force=True)
        self.assertEqual(self.switches, [BACKUP])
        self.assertNotIn("native_portal_trial", worker._st)

    def test_1x_outage_checks_return_before_trying_whut_wlan_native_auth(self):
        self.current = BACKUP
        self.status = {PRIMARY: NetStatus.PORTAL, BACKUP: NetStatus.NO_IP}

        def connect(target, timeout, *, reassociate=False, **kwargs):
            if timeout == 16:
                self.assertEqual(target, PRIMARY)
                self.assertTrue(reassociate)
                self.assertEqual(self.switches, [PRIMARY, BACKUP, PRIMARY])
                self.status[PRIMARY] = NetStatus.OK
                return remedy.RemedyResult(True, "reconnect")
            return self.connect(target, timeout, **kwargs)

        with (patch.object(guard.policy, "portal_trial_id", return_value="test-trial"),
              patch.object(guard.time, "time", return_value=1000) as clock,
              patch.object(guard.remedy, "reconnect", side_effect=connect)):
            worker = self.worker()
            worker._cycle_once(force=True)
            self.assertEqual(self.switches, [PRIMARY, BACKUP])
            self.assertNotIn("native_portal_trial", worker._st)
            clock.return_value += 10
            worker._cycle_once(force=True)
        self.assertEqual(worker.ssid, PRIMARY)
        self.assertEqual(worker._st["native_portal_trial"]["status"], "verified")
