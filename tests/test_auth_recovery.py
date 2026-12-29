"""Offline regression tests for scoped authentication and bounded recovery."""
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from campusnet import config, diagnose, events, guard, ipcfg, journal, probe, remedy, state, wlan
from campusnet.diagnose import Diagnosis, NetStatus

SSID = "WHUT-1X"
GUID = "{00000000-0000-4000-8000-000000000001}"
OTHER = "{00000000-0000-4000-8000-000000000002}"


def auth_xml(ssid, guid, record, event_id=12013):
    return f"""<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
    <System><EventID>{event_id}</EventID><EventRecordID>{record}</EventRecordID>
    <TimeCreated SystemTime="2025-01-01T07:00:00.1234567Z"/></System>
    <EventData><Data Name="SSID">{ssid}</Data><Data Name="DeviceGuid">{guid}</Data>
    <Data Name="ErrorCode">0x525</Data><Data Name="User">example-sensitive-identity</Data></EventData>
    </Event>"""


class ReauthEvidenceTests(unittest.TestCase):
    """Synthetic Windows XML, newest first as returned by wevtutil /rd:true."""
    now = 1735714832.0  # 2025-01-01 07:00:32 UTC
    # Synthetic, locally administered addresses in the two Windows event formats.
    source = bytes((2, 0, 0, 0, 0, 1))
    other = bytes((2, 0, 0, 0, 0, 2))

    @staticmethod
    def event(kind, second, number, **fields):
        data = "".join(f'<Data Name="{key}">{value}</Data>' for key, value in fields.items())
        return f"""<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
        <System><EventID>{kind}</EventID><EventRecordID>{number}</EventRecordID>
        <TimeCreated SystemTime="2025-01-01T07:00:{second:02d}.0000000Z"/></System>
        <EventData>{data}</EventData></Event>"""

    def setUp(self):
        shared = dict(SSID=SSID, ConnectionId="0x2a", DeviceGuid=GUID, LocalMac=self.source.hex(":"))
        v4 = dict(InterfaceGuid=GUID, Family=0, Capability=0)
        self.channels = {
            events.LOG: [
                self.event(12012, 3, 14, **shared, User="example-user"),
                self.event(12014, 2, 13, **shared, RestartReason="MSM 启动"),
                self.event(12011, 2, 12, **shared),
                self.event(8001, 1, 11, SSID=SSID, ConnectionId="0x2a", InterfaceGuid=GUID),
            ],
            events.DHCP_LOG: [
                self.event(1003, 29, 22, StatusCode=121, HWAddress=self.source.hex()),
                self.event(50067, 4, 21, NetworkHintString=SSID, HWAddress=self.source.hex()),
            ],
            events.NCSI_LOG: [
                self.event(4042, 31, 32, **v4, CapabilityChangeReason=5),
                self.event(4042, 30, 31, **v4, CapabilityChangeReason=1),
            ],
        }

    def read(self, channel, ids, limit, *, timeout):
        self.assertEqual(timeout, 1)
        return "<Events>" + "".join(self.channels[channel][:limit]) + "</Events>"

    def match(self, now=None):
        with patch.object(events, "_event_xml", side_effect=self.read):
            return events.reauth_renewal_timeout(GUID, now or self.now)

    def test_windows_chain_never_exports_hardware_address_or_identity(self):
        self.channels[events.NCSI_LOG].insert(0, self.event(4042, 32, 33, InterfaceGuid=OTHER, Capability=2))
        self.channels[events.DHCP_LOG].insert(0, self.event(1003, 32, 23, StatusCode=121, HWAddress=self.other.hex()))
        self.assertEqual(self.match(), {"auth_id": 14, "auth_ts": self.now - 29,
                                        "dhcp_id": 22, "dhcp_ts": self.now - 3,
                                        "no_address_id": 31, "no_address_ts": self.now - 2})

    def test_no_hint_for_wrong_network_interface_order_or_error(self):
        for channel, index, old, new in (
            (events.LOG, 0, SSID, "WHUT-WLAN"),
            (events.LOG, 0, GUID, OTHER),
            (events.LOG, 0, "12012", "12013"),
            (events.LOG, 1, "MSM 启动", "对等方启动"),
            (events.LOG, 1, "0x2a", "0x9"),
            (events.LOG, 2, self.source.hex(":"), self.other.hex(":")),
            (events.LOG, 3, "8001", "8003"),
            (events.DHCP_LOG, 0, ">121<", ">122<"),
            (events.DHCP_LOG, 0, self.source.hex(), self.other.hex()),
            (events.DHCP_LOG, 0, ":29.", ":26."),
            (events.DHCP_LOG, 1, SSID, "WHUT-WLAN"),
            (events.NCSI_LOG, 1, GUID, OTHER),
            (events.NCSI_LOG, 1, 'Family">0', 'Family">1'),
            (events.NCSI_LOG, 1, 'Reason">1', 'Reason">5'),
            (events.NCSI_LOG, 0, 'Capability">0', 'Capability">2'),
        ):
            with self.subTest(channel=channel, field=old):
                row = self.channels[channel][index]
                self.assertIn(old, row)
                self.channels[channel][index] = row.replace(old, new)
                self.assertIsNone(self.match())
                self.channels[channel][index] = row

    def test_rejects_stale_future_or_interrupted_association(self):
        self.assertIsNone(self.match(self.now + 32))
        self.assertIsNone(self.match(self.now - 4))
        for kind in (8000, 8001, 8003, 12011, 12013):
            with self.subTest(kind=kind):
                self.channels[events.LOG].insert(0, self.event(kind, 31, 15, InterfaceGuid=GUID, SSID=SSID))
                self.assertIsNone(self.match())
                self.channels[events.LOG].pop(0)

    def test_missing_or_unreadable_channels_preserve_normal_schedule(self):
        for channel in self.channels:
            with self.subTest(channel=channel), patch.dict(self.channels, {channel: []}):
                self.assertIsNone(self.match())
        with patch.object(events, "_event_xml", side_effect=OSError()):
            self.assertIsNone(events.reauth_renewal_timeout(GUID, self.now))
        with patch.object(events, "_event_xml", return_value="<malformed>"):
            self.assertIsNone(events.reauth_renewal_timeout(GUID, self.now))

    def test_real_diagnosis_requires_dhcp_and_8021x_evidence(self):
        link = wlan.WlanState(available=True, connected=True, onex_enabled=True, ssid=SSID, interface_guid=GUID)
        for enabled in (False, True):
            adapter = ipcfg.AdapterInfo(found=True, name="WLAN", if_index=2, dhcp_enabled=enabled)
            with (patch.object(wlan, "query", return_value=link),
                  patch.object(ipcfg, "wlan_adapter", return_value=adapter),
                  patch.object(events, "recent_auth_failure", return_value=None)):
                sample = diagnose.diagnose(config.DEFAULTS)
            self.assertEqual(sample.status, NetStatus.NO_IP)
            self.assertEqual(sample.evidence["dhcp_enabled"], enabled)
            self.assertTrue(sample.evidence["onex"])


class AuthenticationTests(unittest.TestCase):
    def test_only_target_interface_and_ssid_are_returned_without_identity(self):
        fixtures = auth_xml(SSID, OTHER, 5) + auth_xml("Other", GUID, 4) + auth_xml(SSID, GUID, 3)
        records = events._parse(fixtures, SSID, GUID.lower())
        self.assertEqual([item.record_id for item in records], [3])
        self.assertTrue(records[0].credentials_rejected)
        self.assertNotIn("example-sensitive-identity", str(records[0]))

    def test_newer_success_and_old_failure_are_not_live_authentication_failure(self):
        now = time.time()
        hit = events.WlanEvent(12013, now - 5, 10, error=1317)
        ok = events.WlanEvent(12012, now, 11)
        with patch.object(events, "query", return_value=[ok, hit]):
            self.assertIsNone(events.recent_auth_failure(SSID, GUID))
        with patch.object(events, "query", return_value=[events.WlanEvent(12013, now - 500, 9)]):
            self.assertIsNone(events.recent_auth_failure(SSID, GUID))

    def test_recent_event_explains_target_failure_separately_from_dhcp(self):
        link = wlan.WlanState(available=True, connected=True, onex_enabled=True, ssid=SSID, interface_guid=GUID)
        adapter = ipcfg.AdapterInfo(found=True, name="WLAN", if_index=2)
        failure = events.WlanEvent(12013, time.time(), 8, error=1317)
        with (
            patch.object(wlan, "query", return_value=link),
            patch.object(ipcfg, "wlan_adapter", return_value=adapter),
            patch.object(events, "recent_auth_failure", return_value=failure),
        ):
            observed = diagnose.diagnose(config.DEFAULTS)
        self.assertEqual(observed.status, NetStatus.AUTH_FAILED)
        self.assertEqual(observed.evidence["auth_record_id"], 8)

    def test_associated_ip_and_tcp_can_hide_an_8021x_failure(self):
        diagnosis = Diagnosis(status=NetStatus.OK, interface_guid=GUID, ssid=SSID, ipv4="192.0.2.10",
                              gateway_ok=True, dns_ok=True, internet_ok=True, evidence={"onex": True, "if_index": 2})
        failure = events.WlanEvent(12013, time.time(), 22, error=1317)
        with (
            patch.object(diagnose, "verify_public", return_value=False),
            patch.object(diagnose, "_same_wlan", return_value=True),
            patch.object(events, "recent_auth_failure", return_value=failure) as read,
        ):
            self.assertFalse(diagnose.diagnose_https(diagnosis, SSID))
        read.assert_called_once_with(SSID, GUID)
        self.assertEqual(diagnosis.status, NetStatus.AUTH_FAILED)
        self.assertEqual(diagnosis.evidence["auth_error"], 1317)

    def test_https_failure_without_auth_evidence_remains_an_outlet_fault(self):
        diagnosis = Diagnosis(status=NetStatus.OK, interface_guid=GUID, evidence={"onex": True})
        with (
            patch.object(diagnose, "verify_public", return_value=False),
            patch.object(diagnose, "_same_wlan", return_value=True),
            patch.object(events, "recent_auth_failure", return_value=None),
        ):
            self.assertFalse(diagnose.diagnose_https(diagnosis, SSID))
        self.assertEqual(diagnosis.status, NetStatus.UPSTREAM_DOWN)

    def test_roaming_during_https_probe_does_not_infer_auth_failure(self):
        diagnosis = Diagnosis(status=NetStatus.OK, interface_guid=GUID, evidence={"onex": True})
        with (
            patch.object(diagnose, "verify_public", return_value=False),
            patch.object(diagnose, "_same_wlan", return_value=False),
            patch.object(events, "recent_auth_failure") as read,
        ):
            self.assertIsNone(diagnose.diagnose_https(diagnosis, SSID))
        self.assertEqual(diagnosis.status, NetStatus.UNKNOWN)
        read.assert_not_called()

    def test_whut_wlan_can_redirect_to_portal_even_when_tcp_succeeds(self):
        sample = Diagnosis(status=NetStatus.OK, interface_guid=GUID, ssid="WHUT-WLAN",
                           ipv4="192.0.2.9", dns_ok=True, internet_ok=True, evidence={"if_index": 17})
        with (patch.object(diagnose, "verify_public", return_value=False),
              patch.object(diagnose, "_same_wlan", return_value=True),
              patch.object(diagnose, "_portal_probe", return_value="http://example.invalid/login") as portal):
            self.assertFalse(diagnose.diagnose_https(sample, "WHUT-WLAN"))
        portal.assert_called_once_with(interface_index=17, source_ip="192.0.2.9")
        self.assertEqual(sample.status, NetStatus.PORTAL)
        self.assertFalse(sample.evidence["https_ok"])

    def test_portal_probe_discards_network_change_and_never_discloses_redirect(self):
        sample = Diagnosis(status=NetStatus.OK, interface_guid=GUID, ssid="WHUT-WLAN",
                           ipv4="192.0.2.9", evidence={"if_index": 17})
        with (patch.object(diagnose, "verify_public", return_value=False),
              patch.object(diagnose, "_same_wlan", side_effect=[True, False]),
              patch.object(diagnose, "_portal_probe", return_value="http://example.invalid/?token=private")):
            self.assertIsNone(diagnose.diagnose_https(sample, "WHUT-WLAN"))
        self.assertEqual(sample.status, NetStatus.UNKNOWN)
        self.assertNotIn("private", str(sample))


class AutoJoinEvidenceTests(unittest.TestCase):
    def event(self, event_id, record, guid=GUID, **data):
        fields = "".join(f'<Data Name="{name}">{value}</Data>' for name, value in data.items())
        return f"""<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
            <System><EventID>{event_id}</EventID><EventRecordID>{record}</EventRecordID>
            <TimeCreated SystemTime="2025-01-02T00:00:{record:02d}.1234567Z"/></System>
            <EventData><Data Name="InterfaceGuid">{guid}</Data>{fields}</EventData></Event>"""

    def setUp(self):
        self.auto = {"SSID": "Fallback", "ConnectionMode": "使用配置文件自动连接"}
        self.wlan = (self.event(8001, 13, **self.auto) + self.event(8000, 12, **self.auto)
                     + self.event(8003, 11, SSID=SSID, ReasonCode=0))
        self.local_only = self.event(4042, 14, Family=0, Capability=1, CapabilityChangeReason=5)

    def check(self, link, ncsi, since=0):
        with patch.object(events, "run_hidden", side_effect=[link, ncsi]):
            return events.offline_auto_join("Fallback", GUID, SSID, since)

    def test_driver_loss_auto_join_and_local_only_must_match_one_interface(self):
        other = self.event(8001, 18, OTHER, SSID="Unrelated", ConnectionMode="manual")
        self.assertEqual(self.check(other + self.wlan, self.local_only), 13)
        self.assertIsNone(self.check(self.wlan, self.local_only.replace(GUID, OTHER)))
        self.assertIsNone(self.check(self.wlan, self.local_only, since=2000000000))

    def test_failed_automatic_campus_join_can_precede_offline_windows_fallback(self):
        attempt = {"SSID": SSID, "ConnectionMode": self.auto["ConnectionMode"]}
        link = (self.event(8001, 13, **self.auto) + self.event(8000, 12, **self.auto)
                + self.event(8002, 11, **attempt) + self.event(8000, 10, **attempt))
        self.assertEqual(self.check(link, self.local_only), 13)
        self.assertIsNone(self.check(link.replace(SSID, "Other"), self.local_only))
        self.assertIsNone(self.check(link.replace("自动连接", "手动连接"), self.local_only))
        self.assertIsNone(self.check(link.replace(self.event(8000, 10, **attempt), ""), self.local_only))

    def test_manual_selection_missing_event_or_non_driver_disconnect_blocks_recovery(self):
        for link in (
            self.wlan.replace("自动连接", "手动连接"),
            self.wlan.replace("自动连接", "未知"),
            self.wlan.replace('Name="ReasonCode">0', 'Name="ReasonCode">3'),
            self.event(8000, 15, SSID="Manual") + self.wlan,
            self.event(8001, 13, **self.auto),
            "<invalid",
        ):
            self.assertIsNone(self.check(link, self.local_only))

    def test_no_local_only_evidence_or_newer_internet_connection_blocks_recovery(self):
        for ncsi in (
            "",
            self.event(4042, 10, Family=0, Capability=1, CapabilityChangeReason=5),
            self.event(4042, 15, Family=0, Capability=2, CapabilityChangeReason=4) + self.local_only,
            self.event(4042, 15, Family=1, Capability=2, CapabilityChangeReason=4) + self.local_only,
        ):
            self.assertIsNone(self.check(self.wlan, ncsi))

    def test_local_state_refresh_after_probe_failure_preserves_offline_evidence(self):
        refreshed = self.event(4042, 17, Family=0, Capability=1, CapabilityChangeReason=13)
        self.assertEqual(self.check(self.wlan, refreshed + self.local_only), 13)
        online = self.event(4042, 15, Family=0, Capability=2, CapabilityChangeReason=4)
        self.assertIsNone(self.check(self.wlan, refreshed + online + self.local_only))
        self.assertIsNone(self.check(self.wlan, refreshed))

    def test_only_exact_guard_failure_can_extend_an_auto_join(self):
        terminal = self.event(8002, 16, SSID=SSID)
        start = self.event(8000, 15, SSID=SSID)
        history = terminal + start + self.wlan
        issued = list(events._interface_records(start, GUID))[0][1]
        with patch.object(events, "run_hidden", return_value=history):
            proof = events.confirm_failed_join(GUID, "Fallback", SSID, 13, issued, issued + 2)
            self.assertIsNotNone(proof)
            self.assertNotIn("Fallback", json.dumps(proof))
            self.assertIsNone(events.confirm_failed_join(GUID, "Fallback", SSID, 13, issued + .1, issued + 2))
            self.assertIsNone(events.confirm_failed_join(GUID, "Fallback", SSID, 13, issued, issued + .5))
            self.assertIsNone(events.confirm_failed_join(GUID, "Fallback", SSID, 99, issued, issued + 2))
            self.assertIsNone(events.confirm_failed_join(GUID, "Fallback", "Another", 13, issued, issued + 2))
            self.assertIsNone(events.confirm_failed_join(OTHER, "Fallback", SSID, 13, issued, issued + 2))

        def read(wlan, ncsi=self.local_only):
            with patch.object(events, "run_hidden", side_effect=[wlan, ncsi]):
                return events.offline_auto_join("Fallback", GUID, SSID, 0, failed_join=proof)

        self.assertEqual(read(history), 13)
        self.assertIsNone(self.check(history, self.local_only))
        self.assertIsNone(read(history, ""))
        self.assertIsNone(read(history, self.event(4042, 17, Family=0, Capability=2) + self.local_only))
        for invalid in (
            self.event(8000, 17, SSID="Manual") + history,
            self.event(8003, 17, SSID="Fallback") + history,
            self.event(8001, 17, SSID="Fallback", ConnectionMode="manual") + history,
            history.replace(terminal, self.event(8002, 18, SSID=SSID)),
            history.replace(start, self.event(8000, 14, SSID=SSID)),
            history.replace("自动连接", "手动连接"),
            history.replace(SSID, "Other"),
            terminal + start + self.event(8003, 14, SSID="Fallback") + self.wlan,
        ):
            self.assertIsNone(read(invalid))

    def test_long_chain_of_failed_guard_joins_requires_an_unbroken_association(self):
        history = self.wlan
        proof = None
        for start_id in range(15, 52, 2):
            start = self.event(8000, start_id, SSID=SSID)
            terminal = self.event(8002, start_id + 1, SSID=SSID)
            history = terminal + start + history
            issued = list(events._interface_records(start, GUID))[0][1]
            with patch.object(events, "run_hidden", return_value=history):
                proof = events.confirm_failed_join(GUID, "Fallback", SSID, 13, issued, issued + 2, proof)
            self.assertIsNotNone(proof)
        short = history.removesuffix(self.wlan)
        with patch.object(events, "run_hidden", side_effect=[short, self.wlan, self.local_only]):
            self.assertEqual(events.offline_auto_join("Fallback", GUID, SSID, 0, failed_join=proof), 13)
        with patch.object(events, "run_hidden", side_effect=[short, self.event(8003, 54, SSID="Fallback")]):
            self.assertIsNone(events.offline_auto_join("Fallback", GUID, SSID, 0, failed_join=proof))
        manual = self.event(8000, 53, SSID="Manual")
        later = self.event(8002, 55, SSID=SSID) + self.event(8000, 54, SSID=SSID)
        with patch.object(events, "run_hidden", return_value=later + manual + history):
            self.assertIsNone(events.confirm_failed_join(GUID, "Fallback", SSID, 13, issued, issued + 6, proof))


class StatePersistenceTests(unittest.TestCase):
    def test_temporary_file_lock_preserves_newest_retry_state_across_restart(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(state.paths, "data_dir", return_value=folder):
            path = state.paths.state_path()
            state.save({"retry": {"attempt": 1}})
            original = state.atomic_write_json

            def locked(filename, data):
                if str(filename) == path:
                    raise PermissionError("busy")
                original(filename, data)

            with patch.object(state, "atomic_write_json", side_effect=locked):
                state.save({"retry": {"attempt": 3}, "native_portal_trial": {"status": "started"}})
            restored = state.load()
            self.assertEqual(restored["retry"]["attempt"], 3)
            self.assertEqual(restored["native_portal_trial"]["status"], "started")
            state.save({"retry": {"attempt": 0}})
            self.assertEqual(state.load()["retry"]["attempt"], 0)
            self.assertEqual([item.name for item in Path(folder).iterdir()], ["state.json"])


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.failure = Diagnosis(status=NetStatus.NO_IP, interface_guid=GUID, interface_name="WLAN")
        self.healthy = Diagnosis(status=NetStatus.OK, interface_guid=GUID, interface_name="WLAN", ipv4="192.0.2.10",
                                 evidence={"if_index": 2})
        for mock in (
            patch.object(guard.state, "save"), patch.object(events, "last_success_ts", return_value=None),
            patch.object(journal, "record"), patch.object(guard.wlan, "query"),
        ):
            mock.start()
            self.addCleanup(mock.stop)

    def worker(self, cfg=config.DEFAULTS, state=None):
        with patch.object(guard.state, "load", return_value=state or {}):
            instance = guard.Guard(cfg)
        instance.retry_guid = GUID
        return instance

    def test_healthy_and_observation_mode_never_dispatch_automatically(self):
        active = self.worker()
        observe = self.worker({**config.DEFAULTS, "automatic_recovery": False})
        for worker, diagnosis in ((active, self.healthy), (observe, self.failure)):
            with patch.object(guard.diagnose, "diagnose", return_value=diagnosis), patch.object(worker, "_exec") as run:
                worker._cycle_once(force=True)
                worker._remediate(diagnosis)
                run.assert_not_called()
        self.assertFalse(observe.manual_reconnect())

    def test_failed_public_https_cannot_be_reported_as_a_recovery(self):
        worker = self.worker()
        with (
            patch.object(worker, "_exec", return_value=True),
            patch.object(guard.diagnose, "diagnose", return_value=self.healthy),
            patch.object(probe, "verify_https", return_value=False) as https,
        ):
            worker._remediate(self.failure)
        https.assert_called_once_with(2, "192.0.2.10")
        self.assertTrue(worker.next_attempt_ts > time.time())
        self.assertNotIn("last_recovery_ts", worker._st)

    def test_failed_https_after_formal_repair_does_not_leave_a_green_tray(self):
        worker = self.worker({**config.DEFAULTS, "_enforce_live_policy": True})
        self.healthy.ssid = SSID
        with (patch.object(guard.policy, "permits", return_value=True),
              patch.object(guard.policy, "current", return_value={}),
              patch.object(guard.diagnose, "diagnose", return_value=self.healthy),
              patch.object(guard.diagnose, "_same_wlan", return_value=True),
              patch.object(guard.diagnose, "verify_public", return_value=False),
              patch.object(worker, "_exec", return_value=True)):
            worker._remediate(self.failure)
        self.assertFalse(worker.snapshot().healthy)
        self.assertFalse(worker._st["last_https"]["verified"])
        self.assertEqual(worker._st["last_status"], "upstream_down")
        self.assertNotIn("last_verified_recovery_ts", worker._st)

    def test_skipped_renewal_does_not_spend_dhcp_budget_or_claim_a_repair(self):
        worker = self.worker({**config.DEFAULTS, "_enforce_live_policy": True})
        self.healthy.ssid = SSID
        worker.incident_ts = time.time() - 30
        with (patch.object(guard.policy, "permits", return_value=True),
              patch.object(guard.diagnose, "diagnose", return_value=self.healthy),
              patch.object(guard.diagnose, "verify_public", return_value=True),
              patch.object(remedy, "renew_ip", return_value=remedy.RemedyResult(False, "renew_ip", reason="address_present")),
              patch.object(worker, "_refresh_auth_time")):
            worker._remediate(self.failure)
        self.assertNotIn("last_verified_recovery_ts", worker._st)
        self.assertEqual(worker.fault_attempts, {})
        self.assertTrue(worker._st["last_https"]["verified"])
        self.assertIn("attempt_skipped", [call.args[0] for call in journal.record.call_args_list])

    def test_limit_enters_cooldown_and_persists_across_daemon_restart(self):
        worker = self.worker()
        worker.attempt = worker.max_attempts - 1
        with patch.object(worker, "_exec") as run, patch.object(guard.diagnose, "diagnose", return_value=self.failure):
            worker._remediate(self.failure)
        self.assertTrue(run.called)
        self.assertGreater(worker.next_attempt_ts - time.time(), worker.cooldown - 3)
        after_restart = self.worker(state=worker._st)
        with patch.object(after_restart, "_exec") as run:
            after_restart._remediate(self.failure)
            run.assert_not_called()

    def test_rejected_credentials_use_one_native_attempt_then_require_attention(self):
        worker = self.worker()
        bad = Diagnosis(status=NetStatus.AUTH_FAILED, interface_guid=GUID, evidence={"auth_credentials_rejected": True})
        with patch.object(worker, "_exec") as run, patch.object(guard.diagnose, "diagnose", return_value=bad):
            worker._remediate(bad)
            worker.next_attempt_ts = 0
            worker._remediate(bad)
        run.assert_called_once_with("reconnect", GUID)
        self.assertTrue(worker.operator_required)

    def test_formal_retry_budget_survives_cooldown_restart_and_fault_changes(self):
        cfg = {**config.DEFAULTS, "_enforce_live_policy": True}
        worker = self.worker(cfg)
        disconnected = Diagnosis(status=NetStatus.WIFI_DISCONNECTED, interface_guid=GUID)
        with (
            patch.object(guard.policy, "permits", return_value=True),
            patch.object(guard.diagnose, "diagnose", return_value=self.failure),
            patch.object(worker, "_exec") as run,
        ):
            for _ in range(worker.max_attempts):
                worker.next_attempt_ts = 0
                worker._remediate(self.failure)
            self.assertEqual(run.call_count, worker.max_attempts)

        after_restart = self.worker(cfg, worker._st)
        with (
            patch.object(guard.policy, "permits", return_value=True),
            patch.object(guard.diagnose, "diagnose", return_value=self.failure),
            patch.object(after_restart, "_exec") as run,
        ):
            for diagnosis in (self.failure, disconnected, self.failure):
                after_restart.next_attempt_ts = 0
                after_restart._remediate(diagnosis)
            run.assert_called_once_with("reconnect", GUID)

        after_restart.incident_ts = time.time() - 100
        with (
            patch.object(guard.diagnose, "diagnose", return_value=self.healthy),
            patch.object(guard.diagnose, "diagnose_https", return_value=True),
            patch.object(guard.journal, "archive"),
            patch.object(after_restart, "_refresh_auth_time"),
        ):
            after_restart._cycle_once()
        self.assertEqual(after_restart.fault_attempts, {})

    def test_formal_startup_keeps_legacy_retry_limit_for_open_incident(self):
        cfg = {**config.DEFAULTS, "_enforce_live_policy": True}
        state = {
            "retry": {"ssid": SSID, "guid": GUID, "attempt": 3},
            "open_incident": {"id": "legacy", "interface_guid": GUID, "started_ts": 100,
                              "windows_wlan_events": [], "actions": [{"actions": ["renew_ip"]}] * 3},
        }
        worker = self.worker(cfg, state)
        with (
            patch.object(guard.policy, "permits", return_value=True),
            patch.object(guard.diagnose, "diagnose", return_value=self.failure),
            patch.object(journal, "incident_file"), patch.object(events, "query", return_value=[]),
            patch.object(worker, "_exec") as run,
        ):
            worker._remediate(self.failure)
            run.assert_not_called()

    def test_tray_distinguishes_other_wifi_from_a_recovery_failure(self):
        worker = self.worker()
        worker.incident = {"attention": {"reason": "retry_limit", "message": "Old alert"}}
        for status in (NetStatus.WRONG_SSID, NetStatus.OFF_TARGET):
            worker.last_diag = Diagnosis(status=status, ssid="Alternate-WiFi")
            snap = worker.snapshot()
            self.assertTrue(snap.skipped)
            self.assertIn("Alternate-WiFi", snap.status)
            self.assertIn(SSID, snap.status)
            self.assertEqual(snap.attention, "")

    def test_public_egress_fault_stays_passive(self):
        worker = self.worker()
        public = Diagnosis(status=NetStatus.UPSTREAM_DOWN, interface_guid=GUID)
        with patch.object(worker, "_exec") as run:
            worker._remediate(public)
            run.assert_not_called()

    def test_formal_mode_rejects_an_unqualified_fault_even_when_forced(self):
        worker = self.worker({**config.DEFAULTS, "_enforce_live_policy": True})
        with patch.object(guard.policy, "permits", return_value=False) as permit, patch.object(worker, "_exec") as run:
            worker._remediate(self.failure)
        permit.assert_called_once_with(SSID, GUID, "no_ip")
        run.assert_not_called()

    def test_formal_mode_never_retries_explicitly_rejected_credentials(self):
        worker = self.worker({**config.DEFAULTS, "_enforce_live_policy": True})
        failure = Diagnosis(status=NetStatus.AUTH_FAILED, interface_guid=GUID,
                            evidence={"auth_credentials_rejected": True})
        with patch.object(guard.policy, "permits", return_value=True), patch.object(worker, "_exec") as run:
            worker._remediate(failure)
        run.assert_not_called()

    def test_pending_incident_stays_open_until_https_passes(self):
        worker = self.worker({**config.DEFAULTS, "_enforce_live_policy": True})
        worker.incident_ts = time.time() - 100
        worker.incident = {"id": "incident", "started_ts": worker.incident_ts, "interface_guid": GUID}
        def verify(sample, ssid):
            sample.status = NetStatus.UPSTREAM_DOWN
            sample.evidence["https_ok"] = False
            return False

        with (
            patch.object(worker, "_refresh_auth_time"),
            patch.object(guard.journal, "archive"),
            patch.object(guard.journal, "incident_file") as persist,
            patch.object(guard.policy, "permits", return_value=False),
            patch.object(guard.diagnose, "diagnose", return_value=self.healthy),
            patch.object(guard.diagnose, "diagnose_https", side_effect=verify),
            patch.object(events, "query", return_value=[]),
        ):
            worker._cycle_once()
            worker._alert("observe_only", "repeat", self.healthy)
        self.assertIsNotNone(worker.incident)
        self.assertEqual(len(worker.incident["alerts"]), 1)
        self.assertFalse(worker.incident["latest"]["public_https"])
        self.assertNotIn("ended_ts", worker.incident)
        persist.assert_called_once()

    def test_resume_triggers_immediate_check_before_normal_interval(self):
        worker = self.worker()
        worker.last_beat = 100.0
        with (
            patch.object(worker._stop, "is_set", side_effect=[False, False, True]),
            patch.object(worker._stop, "wait"),
            patch.object(guard.power, "awake_seconds", side_effect=[100.0, 101.0]),
            patch.object(guard.power, "sleep_seconds", side_effect=[20.0, 20.0, 120.0]),
            patch.object(worker, "_cycle_once") as cycle,
        ):
            worker._run()
        self.assertEqual(cycle.call_count, 2)
        self.assertEqual(journal.record.call_args_list[1].args[0], "resume")


class ReportTests(unittest.TestCase):
    def test_report_counts_actual_switches_separately_from_resolved_outages(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(journal.paths, "data_dir", return_value=folder):
            now = time.time()
            rows = [
                {"action": "not_visible", "verified": False},
                {"action": "connect_failed", "verified": False},
                {"action": "connected", "verified": False},
                {"action": "connected", "verified": True, "target_ssid": SSID},
            ]
            for number, row in enumerate(rows):
                row.update(kind="failover_check", check_id=str(number), time=now - 20 + number)
                journal.archive("failover-checks", row)
            logs = Path(folder, "logs")
            logs.mkdir()
            (logs / "guard.log").write_text(journal._MARKER + json.dumps(rows[-1]) + "\n", encoding="utf-8")
            closed = {"started_ts": now - 90, "ended_ts": now - 30, "duration_s": 60,
                      "latest": {"public_https": True, "ssid": SSID}}
            journal.incident_file(dict(closed, id="switch", failover_checks=rows))
            journal.incident_file(dict(closed, id="external", failover_checks=rows[:3]))
            journal.incident_file(dict(closed, id="slow", duration_s=60.01,
                                       actions=[{"verified": True, "actions": ["renew_ip"]}]))
            journal.incident_file(dict(closed, id="unverified", latest={"public_https": False}, failover_checks=rows))
            journal.incident_file({"id": "pending", "started_ts": now - 60})
            journal.incident_file(dict(closed, id="old", started_ts=now - 8000))
            Path(folder, "evidence", "incidents", "damaged.json").write_text("{", encoding="utf-8")
            report = journal.report(1)
        self.assertEqual(report["automatic_attempts"], 0)
        switches = report["failover_summary"]
        self.assertEqual((switches["checks"], switches["attempts"], switches["verified_successes"]), (4, 3, 1))
        self.assertEqual(switches["skipped_by_reason"], {"not_visible": 1})
        self.assertAlmostEqual(switches["verified_success_rate"], 1 / 3)
        outages = report["outage_summary"]
        self.assertEqual(outages["started"], 5)
        self.assertEqual(outages["outcomes"], {"failover": 1, "direct": 1, "observed": 1, "unverified": 1, "open": 1})
        self.assertEqual(outages["automatic_verified"], 2)
        self.assertEqual(outages["automatic_within_60s"], 1)

    def test_report_applies_the_same_gap_limit_as_live_acceptance(self):
        with tempfile.TemporaryDirectory() as folder:
            logs = Path(folder, "logs")
            logs.mkdir()
            start = time.time() - 90
            with (logs / "guard.log").open("w", encoding="utf-8") as output:
                for offset, period in ((0, 10), (10, 10), (52, 120), (62, 10)):
                    sample = {"kind": "sample", "time": start + offset, "interval_s": period,
                              "run": "same-worker", "mode": "automatic", "status": "ok"}
                    output.write(journal._MARKER + json.dumps(sample) + "\n")
            with patch.object(journal.paths, "data_dir", return_value=folder):
                report = journal.report(1)
        self.assertEqual(report["max_sample_gap_s"], 42)
        self.assertEqual(report["longest_continuous_seconds"], 10)

    def test_rotated_switch_records_can_be_recovered_without_double_counting(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(journal.paths, "data_dir", return_value=folder):
            now = time.time()
            prior = {"time": now - 9000, "action": "connected", "target_ssid": SSID, "verified": False}
            legacy = {"time": now - 100, "action": "connected", "target_ssid": SSID, "verified": False}
            missing = {"time": now - 90, "action": "connect_failed", "target_ssid": "Other", "verified": False}
            current = {"time": now - 5, "action": "connected", "target_ssid": SSID, "verified": True,
                       "check_id": "current"}
            journal.incident_file({"id": "spanning", "started_ts": now - 10000,
                                   "failover_checks": [prior, legacy, missing, current]})
            journal.archive("failover-checks", {**current, "kind": "failover_check"})
            logs = Path(folder, "logs")
            logs.mkdir()
            (logs / "guard.log.1").write_text(
                journal._MARKER + json.dumps({**legacy, "kind": "failover_check"}) + "\n", encoding="utf-8")
            report = journal.report(1)
        self.assertEqual([item["time"] for item in report["failover_checks"]], [now - 100, now - 90, now - 5])
        self.assertEqual(report["failover_summary"]["attempts"], 3)
        self.assertEqual(report["failover_summary"]["verified_successes"], 1)
        self.assertEqual(report["failover_summary"]["restored_from_incidents"], 1)
        self.assertEqual(report["outage_summary"]["started"], 0)

    def test_cancelled_repairs_are_excluded_from_actual_attempt_counts(self):
        with tempfile.TemporaryDirectory() as folder:
            logs = Path(folder, "logs")
            logs.mkdir()
            records = [
                {"kind": "attempt", "id": "cancelled", "fault": "no_ip"},
                {"kind": "attempt_skipped", "id": "cancelled", "fault": "no_ip"},
                {"kind": "attempt", "id": "sent", "fault": "no_ip"},
                {"kind": "result", "id": "sent", "verified": True},
            ]
            (logs / "guard.log").write_text("\n".join(
                journal._MARKER + json.dumps({"time": time.time(), **row}) for row in records
            ), encoding="utf-8")
            with patch.object(journal.paths, "data_dir", return_value=folder):
                report = journal.report(1)
        self.assertEqual(report["automatic_attempts"], 1)
        self.assertEqual(report["results"]["no_ip"]["verified_success_rate"], 1)

    def test_checkpoints_require_unrounded_continuous_observation_time(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(journal.paths, "data_dir", return_value=folder):
            evidence = Path(folder, "evidence")
            with patch.object(journal, "report", return_value={"longest_continuous_seconds": 24 * 3600 - 0.1}):
                journal.export_observation_checkpoints()
            self.assertFalse(evidence.exists())
            with patch.object(journal, "report", return_value={"longest_continuous_seconds": 24 * 3600}):
                journal.export_observation_checkpoints()
            self.assertTrue(Path(evidence, "observation-24h.json").is_file())
            self.assertFalse(Path(evidence, "observation-72h.json").exists())

    def test_observation_records_do_not_create_a_recovery_success_rate(self):
        with tempfile.TemporaryDirectory() as folder:
            directory = Path(folder, "logs")
            directory.mkdir()
            start = time.time() - 22
            with Path(directory, "guard.log").open("w", encoding="utf-8") as stream:
                for offset in (0, 10, 20):
                    sample = {"time": start + offset, "kind": "sample", "mode": "observe",
                              "interval_s": 10, "status": "ok", "run": "observation"}
                    stream.write("log " + journal._MARKER + json.dumps(sample) + "\n")
            with patch.object(journal.paths, "data_dir", return_value=folder):
                result = journal.report(1)
        self.assertEqual(result["samples"], 3)
        self.assertEqual(result["automatic_attempts"], 0)
        self.assertEqual(result["results"], {})
        self.assertEqual(result["max_sample_gap_s"], 10)


if __name__ == "__main__":
    unittest.main()

