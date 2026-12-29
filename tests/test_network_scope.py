"""Regression tests. All network and repair operations use mocks."""
import ctypes
import socket
import subprocess
import threading
import unittest
from contextlib import ExitStack
from ctypes import wintypes
from unittest.mock import ANY, MagicMock, patch

from campusnet import config, diagnose, guard, ipcfg, probe, remedy, util, wlan

SSID = "WHUT-1X"
GUID = "{00000000-0000-4000-8000-000000000001}"
WIFI = "Campus Wi-Fi"
SOURCE = "192.0.2.10"
GATEWAY = "192.0.2.1"
DNS = "192.0.2.53"


class ConnectivityTests(unittest.TestCase):
    def setUp(self):
        self.link = wlan.WlanState(available=True, connected=True, ssid=SSID, onex_enabled=True)
        self.link.interface_guid = GUID
        self.adapter = ipcfg.AdapterInfo(found=True, name=WIFI, if_index=17, ipv4=[SOURCE], gateway=GATEWAY, dns=[DNS])
        auth = patch.object(diagnose.events, "recent_auth_failure", return_value=None)
        auth.start()
        self.addCleanup(auth.stop)

    def test_tcp_success_does_not_hide_dns_failure(self):
        with (
            patch.object(wlan, "query", return_value=self.link),
            patch.object(ipcfg, "wlan_adapter", return_value=self.adapter),
            patch.object(probe, "tcp_probe", return_value=probe.ProbeResult(True, 5)) as tcp,
            patch.object(probe, "ping", return_value=True) as ping,
            patch.object(probe, "dns_query", return_value=[]) as dns,
        ):
            result = diagnose.diagnose(config.DEFAULTS)
        self.assertEqual(result.status, diagnose.NetStatus.DNS_FAIL)
        self.assertTrue(result.internet_ok)
        self.assertFalse(result.dns_ok)
        self.assertEqual(tcp.call_args.kwargs["interface_index"], 17)
        self.assertEqual(tcp.call_args.kwargs["source_ip"], SOURCE)
        dns.assert_called_once_with(DNS, config.DEFAULTS["dns_test_domain"], interface_index=17, source_ip=SOURCE)
        ping.assert_called_once_with(GATEWAY, source_ip=SOURCE, details=ANY)

    def test_gateway_can_ignore_ping_and_network_still_works(self):
        with (
            patch.object(wlan, "query", return_value=self.link),
            patch.object(ipcfg, "wlan_adapter", return_value=self.adapter),
            patch.object(probe, "tcp_probe", return_value=probe.ProbeResult(True, 5)),
            patch.object(probe, "ping", return_value=False),
            patch.object(probe, "dns_query", return_value=["198.51.100.10"]),
        ):
            result = diagnose.diagnose(config.DEFAULTS)
        self.assertTrue(result.healthy)
        self.assertFalse(result.gateway_ok)

    def test_stalled_tcp_target_does_not_block_the_other_bound_probes(self):
        backup = threading.Event()
        stalled = threading.Event()

        def tcp(address, port, timeout, *, interface_index, source_ip):
            self.assertEqual((interface_index, source_ip), (17, SOURCE))
            if address == "192.0.2.1":
                if not backup.wait(1.5):
                    stalled.set()
                return probe.ProbeResult(False)
            backup.set()
            return probe.ProbeResult(True, 4)

        with (patch.object(wlan, "query", return_value=self.link),
              patch.object(ipcfg, "wlan_adapter", return_value=self.adapter),
              patch.object(probe, "tcp_probe", side_effect=tcp),
              patch.object(probe, "ping", return_value=True),
              patch.object(probe, "dns_query", return_value=["198.51.100.10"])):
            sample = diagnose.diagnose({**config.DEFAULTS, "targets": ["192.0.2.1:443", "192.0.2.2:443"]})
        self.assertTrue(sample.healthy)
        self.assertTrue(backup.is_set())
        self.assertFalse(stalled.is_set())

    def test_stalled_https_endpoint_does_not_block_a_verified_second_endpoint(self):
        backup = threading.Event()
        stalled = threading.Event()

        def https(address, host, path, index, source, timeout):
            self.assertEqual((index, source), (17, SOURCE))
            if address == probe._HTTPS_TARGETS[0][0]:
                if not backup.wait(1.5):
                    stalled.set()
                return False
            backup.set()
            return True

        with patch.object(probe, "_https_response", side_effect=https):
            self.assertTrue(probe.verify_https(17, SOURCE))
        self.assertTrue(backup.is_set())
        self.assertFalse(stalled.is_set())

    def test_fast_https_keeps_the_second_endpoint_idle(self):
        with patch.object(probe, "_https_response", return_value=True) as backend:
            self.assertTrue(probe.verify_https(17, SOURCE))
        self.assertEqual(backend.call_count, 1)

    def test_one_dns_test_domain_cannot_force_a_switch_on_verified_https(self):
        sample = diagnose.Diagnosis(status=diagnose.NetStatus.DNS_FAIL, interface_guid=GUID, ssid=SSID,
                                    ipv4=SOURCE, dns_ok=False, internet_ok=True, evidence={"if_index": 17})
        with (patch.object(wlan, "query", return_value=self.link),
              patch.object(ipcfg, "wlan_adapter", return_value=self.adapter),
              patch.object(probe, "verify_https", return_value=True),
              patch.object(probe, "dns_query", return_value=["192.0.2.88"]) as dns):
            diagnose.crosscheck_failure(sample, config.DEFAULTS)
        dns.assert_called_once_with(DNS, "example.com", interface_index=17, source_ip=SOURCE)
        self.assertTrue(sample.healthy)
        self.assertTrue(sample.evidence["https_ok"])

    def test_public_https_alone_cannot_conceal_a_real_dns_outage(self):
        sample = diagnose.Diagnosis(status=diagnose.NetStatus.DNS_FAIL, interface_guid=GUID, ssid=SSID,
                                    ipv4=SOURCE, dns_ok=False, internet_ok=True, evidence={"if_index": 17})
        with (patch.object(wlan, "query", return_value=self.link),
              patch.object(ipcfg, "wlan_adapter", return_value=self.adapter),
              patch.object(probe, "verify_https", return_value=True),
              patch.object(probe, "dns_query", return_value=[])):
            diagnose.crosscheck_failure(sample, config.DEFAULTS)
        self.assertEqual(sample.status, diagnose.NetStatus.DNS_FAIL)
        self.assertFalse(sample.healthy)

    def test_crosscheck_discards_ip_changes_instead_of_rebinding_the_sample(self):
        sample = diagnose.Diagnosis(status=diagnose.NetStatus.LINK_FAIL, interface_guid=GUID, ssid=SSID,
                                    ipv4="192.0.2.89", dns_ok=True, evidence={"if_index": 17})
        with (patch.object(ipcfg, "wlan_adapter", return_value=self.adapter),
              patch.object(probe, "verify_https") as verify):
            diagnose.crosscheck_failure(sample, config.DEFAULTS)
        verify.assert_not_called()
        self.assertEqual(sample.status, diagnose.NetStatus.UNKNOWN)

    def test_no_ip_does_not_imply_authentication_failure(self):
        self.adapter.ipv4.clear()
        with patch.object(wlan, "query", return_value=self.link), patch.object(ipcfg, "wlan_adapter", return_value=self.adapter):
            self.assertEqual(diagnose.diagnose(config.DEFAULTS).status, diagnose.NetStatus.NO_IP)

    def test_dual_network_disconnect_is_not_hidden_by_a_stale_visibility_cache(self):
        cfg = {**config.DEFAULTS, "interface_guid": GUID, "fallback_ssid": "Second"}
        link = wlan.WlanState(available=True, connected=False, interface_guid=GUID)
        with (patch.object(wlan, "query", return_value=link), patch.object(ipcfg, "wlan_adapter", return_value=self.adapter),
              patch.object(wlan, "is_ssid_visible", return_value=None) as cached):
            self.assertEqual(diagnose.diagnose(cfg).status, diagnose.NetStatus.WIFI_DISCONNECTED)
        cached.assert_not_called()

    def test_off_target_connection_is_skipped_without_network_probes(self):
        self.link.ssid = "Other"
        with (
            patch.object(wlan, "query", return_value=self.link),
            patch.object(ipcfg, "wlan_adapter", return_value=self.adapter),
            patch.object(wlan, "is_ssid_visible", return_value=False) as visible,
            patch.object(probe, "tcp_probe") as tcp,
            patch.object(probe, "dns_query") as dns,
        ):
            result = diagnose.diagnose(config.DEFAULTS)
        self.assertEqual(result.status, diagnose.NetStatus.OFF_TARGET)
        self.assertIsNone(result.internet_ok)
        visible.assert_called_once_with(SSID, WIFI)
        tcp.assert_not_called()
        dns.assert_not_called()

    def test_probes_are_discarded_if_target_roams_during_the_check(self):
        other = wlan.WlanState(available=True, connected=True, ssid="Other", interface_guid=GUID)
        with (
            patch.object(wlan, "query", side_effect=[self.link, other]),
            patch.object(ipcfg, "wlan_adapter", return_value=self.adapter),
            patch.object(probe, "tcp_probe", return_value=probe.ProbeResult(True, 5)),
            patch.object(probe, "ping", return_value=True),
            patch.object(probe, "dns_query", return_value=["198.51.100.10"]),
        ):
            result = diagnose.diagnose(config.DEFAULTS)
        self.assertEqual(result.status, diagnose.NetStatus.UNKNOWN)
        self.assertIsNone(result.internet_ok)
        self.assertIsNone(result.dns_ok)

    def test_other_association_probe_verifies_bound_ip_and_discards_roaming(self):
        self.link.ssid = "Auto-WiFi"
        sample = diagnose.Diagnosis(ssid=self.link.ssid, interface_guid=GUID, evidence={"if_index": 17})
        manual = wlan.WlanState(available=True, connected=True, ssid="Manual", interface_guid=GUID)
        with (
            patch.object(ipcfg, "wlan_adapter", return_value=self.adapter),
            patch.object(wlan, "query", side_effect=[self.link, self.link, self.link, manual]),
            patch.object(probe, "verify_https", return_value=False) as https,
        ):
            self.assertFalse(diagnose.associated_https(sample))
            https.assert_called_once_with(17, SOURCE)
            self.assertIsNone(diagnose.associated_https(sample))

    def test_wlan_tcp_and_dns_choose_interface_before_sending(self):
        with patch.object(probe.socket, "socket") as factory:
            sock = factory.return_value.__enter__.return_value
            sock.recv.return_value = b""
            probe.tcp_probe("198.51.100.10", interface_index=17, source_ip=SOURCE)
            sock.setsockopt.assert_called_once_with(socket.IPPROTO_IP, 31, b"\x00\x00\x00\x11")
            sock.bind.assert_called_once_with((SOURCE, 0))
            sock.connect.assert_called_once_with(("198.51.100.10", 443))
            sock.reset_mock()
            probe.dns_query(DNS, "example.com", interface_index=17, source_ip=SOURCE)
            sock.setsockopt.assert_called_once_with(socket.IPPROTO_IP, 31, b"\x00\x00\x00\x11")
            sock.bind.assert_called_once_with((SOURCE, 0))
            sock.connect.assert_called_once_with((DNS, 53))
            self.assertTrue(sock.send.called)

    def test_binding_failure_cannot_fall_back_to_a_different_route(self):
        with patch.object(probe.socket, "socket") as factory:
            sock = factory.return_value.__enter__.return_value
            sock.setsockopt.side_effect = OSError("interface unavailable")
            self.assertFalse(probe.tcp_probe("198.51.100.10", interface_index=17, source_ip=SOURCE).ok)
            self.assertEqual(probe.dns_query(DNS, "example.com", interface_index=17, source_ip=SOURCE), [])
            sock.connect.assert_not_called()

    def test_portal_http_uses_the_same_bound_interface(self):
        with patch.object(probe.socket, "socket") as factory:
            sock = factory.return_value.__enter__.return_value
            sock.recv.side_effect = [b"HTTP/1.1 204 No Content\r\n\r\n", b""]
            result = probe.http_probe("198.51.100.10", "example.com", interface_index=17, source_ip=SOURCE)
        self.assertEqual(result.status, 204)
        sock.setsockopt.assert_called_once_with(socket.IPPROTO_IP, 31, b"\x00\x00\x00\x11")
        sock.bind.assert_called_once_with((SOURCE, 0))
        sock.connect.assert_called_once_with(("198.51.100.10", 80))

    def test_portal_redirect_does_not_require_server_to_close_connection(self):
        with patch.object(probe.socket, "socket") as factory:
            sock = factory.return_value.__enter__.return_value
            sock.recv.side_effect = [b"HTTP/1.1 302 Found\r\nLocation: /portal\r\n\r\n", socket.timeout()]
            result = probe.http_probe("198.51.100.10", "example.com", interface_index=17, source_ip=SOURCE)
        self.assertTrue(result.ok)
        self.assertEqual(result.location, "/portal")

    def test_unusable_ipv4_on_other_wifi_is_valid_only_for_a_stable_association(self):
        self.link.ssid = "Auto-WiFi"
        self.adapter.ipv4 = []
        sample = diagnose.Diagnosis(ssid=self.link.ssid, interface_guid=GUID, evidence={"if_index": 17})
        with (patch.object(ipcfg, "wlan_adapter", return_value=self.adapter),
              patch.object(wlan, "query", return_value=self.link), patch.object(probe, "verify_https") as https):
            self.assertIsNone(diagnose.associated_https(sample))
            self.assertTrue(sample.evidence.get("no_ipv4"))
            self.link.ssid = "Manual"
            self.assertIsNone(diagnose.associated_https(sample))
            self.assertFalse(sample.evidence.get("no_ipv4"))
        https.assert_not_called()


class InterfaceTests(unittest.TestCase):
    def test_second_wireless_interface_is_selected_by_ssid_or_explicit_guid(self):
        class InterfaceList(ctypes.Structure):
            _fields_ = [
                ("count", wintypes.DWORD), ("index", wintypes.DWORD),
                ("interfaces", wlan.WLAN_INTERFACE_INFO * 2),
            ]

        interfaces = InterfaceList(count=2)
        interfaces.interfaces[0].InterfaceGuid.Data1 = 1
        interfaces.interfaces[1].InterfaceGuid.Data1 = 2
        pointer_type = ctypes.POINTER(wlan.WLAN_INTERFACE_INFO_LIST)
        native = MagicMock()
        native.WlanOpenHandle.return_value = 0

        def enumerate_interfaces(handle, reserved, out):
            ctypes.cast(out, ctypes.POINTER(pointer_type))[0] = ctypes.cast(ctypes.byref(interfaces), pointer_type)
            return 0

        def read_state(handle, info):
            guid = wlan._guid_to_str(info.InterfaceGuid)
            if info.InterfaceGuid.Data1 == 1:
                return wlan.WlanState(available=True, connected=True, ssid="Other", interface_guid=guid)
            return wlan.WlanState(available=True, connected=True, ssid=SSID, interface_guid=guid)

        native.WlanEnumInterfaces.side_effect = enumerate_interfaces
        with patch.object(wlan, "_wlan", native), patch.object(wlan, "_connection_state", side_effect=read_state):
            expected = wlan._guid_to_str(interfaces.interfaces[1].InterfaceGuid)
            self.assertEqual(wlan.query(SSID).interface_guid, expected)
            self.assertEqual(wlan.query("Missing", expected.lower()).interface_guid, expected)
            self.assertFalse(wlan.query("Missing").interface_guid)

    def test_ip_config_never_falls_back_to_another_adapter(self):
        other = ipcfg.IP_ADAPTER_ADDRESSES(AdapterName=b"{other}", FriendlyName="Ethernet", IfIndex=8)
        target = ipcfg.IP_ADAPTER_ADDRESSES(
            AdapterName=GUID.encode("ascii"), FriendlyName=WIFI, IfIndex=17, Flags=ipcfg.IP_ADAPTER_DHCP_ENABLED,
        )
        with patch.object(ipcfg, "_get_adapters", return_value=[other, target]), patch.object(ipcfg, "_default_gateway"):
            self.assertFalse(ipcfg.wlan_adapter("{missing}").found)
            adapter = ipcfg.wlan_adapter(GUID.lower().strip("{}"))
        self.assertEqual(adapter.name, WIFI)
        self.assertEqual(adapter.if_index, 17)
        self.assertTrue(adapter.dhcp_enabled)

    def test_visibility_timeout_is_unknown_and_query_is_scoped(self):
        with patch.object(util, "run_hidden", side_effect=subprocess.TimeoutExpired("netsh", 20)) as cmd:
            self.assertIsNone(wlan.is_ssid_visible(SSID, WIFI))
        cmd.assert_called_once_with(["netsh", "wlan", "show", "networks", "interface=" + WIFI], timeout=20, check=True)


class RepairTests(unittest.TestCase):
    def setUp(self):
        self.wlan = wlan.WlanState(available=True, connected=True, ssid=SSID, profile=SSID, interface_guid=GUID)
        self.adapter = ipcfg.AdapterInfo(found=True, name=WIFI, if_index=17, ipv4=[SOURCE], dhcp_enabled=True)
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.object(wlan, "query", return_value=self.wlan))
        stack.enter_context(patch.object(ipcfg, "wlan_adapter", return_value=self.adapter))
        self.visible = stack.enter_context(patch.object(wlan, "is_ssid_visible", return_value=True))
        self.scan_visible = stack.enter_context(patch.object(wlan, "scan_ssid_visible", return_value=True))
        self.command = stack.enter_context(patch.object(remedy, "run_hidden"))
        stack.enter_context(patch.object(remedy.time, "sleep"))

    def test_formal_reconnect_is_cancelled_if_permission_changes_during_scan(self):
        self.wlan.connected = False
        self.wlan.ssid = ""
        cfg = {**config.DEFAULTS, "interface_guid": GUID, "_enforce_live_policy": True}
        denied = threading.Event()

        def scan(*args):
            denied.set()
            return True

        self.scan_visible.side_effect = scan
        with (patch.object(guard.state, "load", return_value={}), patch.object(guard.state, "save"),
              patch.object(guard.policy, "permits", side_effect=lambda *_: not denied.is_set()),
              patch.object(guard.events, "recent_auth_failure", return_value=None),
              patch.object(guard.journal, "record"), patch.object(remedy, "_wait_connected", return_value=False)):
            worker = guard.Guard(cfg)
            worker._remediate(diagnose.Diagnosis(status=diagnose.NetStatus.WIFI_DISCONNECTED, interface_guid=GUID))
        self.scan_visible.assert_called_once()
        self.command.assert_not_called()
        self.assertEqual(worker.fault_attempts, {})

    def test_formal_dhcp_rechecks_permission_and_current_ip_before_dispatch(self):
        self.adapter.ipv4.clear()
        for reason in ("permission", "ipv4", "manual", "renamed"):
            self.wlan.ssid = SSID
            self.adapter.ipv4.clear()
            self.adapter.name = WIFI

            def permit():
                if reason == "ipv4":
                    self.adapter.ipv4.append(SOURCE)
                if reason == "manual":
                    self.wlan.ssid = "Other"
                if reason == "renamed":
                    self.adapter.name = "New name"
                return reason != "permission"

            with self.subTest(reason=reason):
                result = remedy.renew_ip(SSID, interface_guid=GUID, only_without_ipv4=True, permit_renew=permit)
                self.assertFalse(result.ok)
                self.assertTrue(result.reason)
                self.command.assert_not_called()

    def test_fast_recheck_checks_dhcp_ip_and_interface_again_at_dispatch(self):
        self.wlan.ssid = SSID
        self.wlan.onex_enabled = True
        self.adapter.dhcp_enabled = True
        for reason in ("ipv4", "index", "static", "onex", "disconnected"):
            self.wlan.connected = self.wlan.onex_enabled = self.adapter.dhcp_enabled = True
            self.adapter.ipv4.clear()

            def confirm():
                if reason == "ipv4":
                    self.adapter.ipv4.append(SOURCE)
                if reason == "static":
                    self.adapter.dhcp_enabled = False
                if reason == "onex":
                    self.wlan.onex_enabled = False
                if reason == "disconnected":
                    self.wlan.connected = False
                return True

            with self.subTest(reason=reason):
                result = remedy.reconnect("WHUT-WLAN", interface_guid=GUID, switch_from=(SSID,),
                                          no_ip_if_index=self.adapter.if_index + int(reason == "index"),
                                          confirm_source=confirm)
                self.assertEqual(result.reason, "source_changed")
                self.command.assert_not_called()

    def test_reconnect_only_touches_selected_interface(self):
        self.assertTrue(remedy.reconnect(SSID, interface_guid=GUID).ok)
        self.assertEqual([call.args[0] for call in self.command.call_args_list], [
            ["netsh", "wlan", "disconnect", "interface=" + WIFI],
            ["netsh", "wlan", "connect", "name=" + SSID, "ssid=" + SSID, "interface=" + WIFI],
        ])
        self.assertTrue(all(call.kwargs["check"] for call in self.command.call_args_list))

    def test_failed_visibility_or_missing_adapter_cannot_disconnect(self):
        self.visible.return_value = None
        self.assertFalse(remedy.reconnect(SSID, interface_guid=GUID).ok)
        self.command.assert_not_called()
        self.adapter.found = False
        self.visible.return_value = True
        self.assertFalse(remedy.reconnect(SSID, interface_guid=GUID).ok)
        self.command.assert_not_called()

    def test_prohibited_ssid_switch_leaves_current_connection_alone(self):
        self.wlan.ssid = "Other"
        self.assertFalse(remedy.reconnect(SSID, interface_guid=GUID, allow_switch=False).ok)
        self.command.assert_not_called()

    def test_failover_switch_only_uses_native_connect_on_the_selected_interface(self):
        self.wlan.ssid = "Backup"
        with patch.object(remedy, "_wait_connected", return_value=True):
            self.assertTrue(remedy.reconnect(SSID, interface_guid=GUID, switch_from=("Backup",)).ok)
        self.command.assert_called_once_with(
            ["netsh", "wlan", "connect", "name=" + SSID, "ssid=" + SSID, "interface=" + WIFI], timeout=15, check=True,
        )

    def test_failover_rechecks_current_network_and_permission_before_connect(self):
        self.assertTrue(remedy.reconnect(SSID, interface_guid=GUID, switch_from=("Backup",)).ok)
        self.wlan.ssid = "Other"
        self.assertFalse(remedy.reconnect(SSID, interface_guid=GUID, switch_from=("Backup",)).ok)
        self.wlan.ssid = "Backup"
        self.assertFalse(remedy.reconnect(SSID, interface_guid=GUID, switch_from=("Backup",),
                                          permit_switch=lambda: False).ok)
        self.command.assert_not_called()

    def test_switch_aborts_if_the_auto_join_recovers_during_scan(self):
        self.wlan.ssid = "Auto-WiFi"
        self.visible.return_value = False
        with patch.object(wlan, "scan_ssid_visible", return_value=True):
            result = remedy.reconnect(SSID, interface_guid=GUID, switch_from=(self.wlan.ssid,),
                                      confirm_source=lambda: False)
        self.assertEqual(result.reason, "source_changed")
        self.command.assert_not_called()

    def test_failover_refreshes_visibility_and_keeps_current_connection_when_missing(self):
        self.wlan.ssid = "Backup"
        self.visible.return_value = False
        with patch.object(wlan, "scan_ssid_visible", return_value=False) as scan:
            result = remedy.reconnect(SSID, interface_guid=GUID, switch_from=("Backup",))
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "not_visible")
        scan.assert_called_once_with(SSID, GUID, WIFI)
        self.command.assert_not_called()

    def test_failover_can_connect_when_fresh_scan_finds_backup(self):
        self.wlan.ssid = "Backup"
        self.visible.return_value = False
        with patch.object(wlan, "scan_ssid_visible", return_value=True), patch.object(remedy, "_wait_connected", return_value=True):
            self.assertTrue(remedy.reconnect(SSID, interface_guid=GUID, switch_from=("Backup",)).ok)
        self.command.assert_called_once_with(
            ["netsh", "wlan", "connect", "name=" + SSID, "ssid=" + SSID, "interface=" + WIFI], timeout=15, check=True,
        )

    def test_discovery_never_uses_a_failed_scan_or_results_from_another_adapter(self):
        self.wlan.connected = False
        self.wlan.ssid = ""
        for scan in (wlan.ScanResult(GUID, "timeout", {SSID: None}),
                     wlan.ScanResult("other-guid", "complete", {SSID: wlan.ScannedNetwork(True, True)}),
                     wlan.ScanResult(GUID, "complete", {SSID: wlan.ScannedNetwork(True, False)})):
            result = remedy.reconnect(SSID, interface_guid=GUID, switch_from=("Backup",), scan=scan)
            self.assertFalse(result.ok)
        self.visible.assert_not_called()
        self.scan_visible.assert_not_called()
        self.command.assert_not_called()

    def test_portal_reassociation_reuses_only_current_saved_profile_and_interface(self):
        offline = wlan.WlanState(available=True, connected=False, interface_guid=GUID)
        with patch.object(wlan, "query", side_effect=[self.wlan, self.wlan, offline, self.wlan]):
            self.assertTrue(remedy.reconnect(SSID, interface_guid=GUID, switch_from=(SSID,),
                                             permit_switch=lambda: True, reassociate=True).ok)
        self.visible.assert_not_called()
        self.assertEqual([call.args[0] for call in self.command.call_args_list], [
            ["netsh", "wlan", "disconnect", "interface=" + WIFI],
            ["netsh", "wlan", "connect", "name=" + SSID, "ssid=" + SSID, "interface=" + WIFI],
        ])

    def test_new_manual_network_between_disconnect_and_connect_is_preserved(self):
        other = wlan.WlanState(available=True, connected=True, ssid="Manual", interface_guid=GUID)
        with patch.object(wlan, "query", side_effect=[self.wlan, self.wlan, other]):
            result = remedy.reconnect(SSID, interface_guid=GUID, switch_from=(SSID,),
                                      permit_switch=lambda: True, reassociate=True)
        self.assertFalse(result.ok)
        self.command.assert_called_once_with(["netsh", "wlan", "disconnect", "interface=" + WIFI], timeout=10, check=True)

    def test_formal_reconnect_leaves_newly_associated_interface_alone(self):
        self.assertFalse(remedy.reconnect(SSID, interface_guid=GUID, only_disconnected=True).ok)
        self.command.assert_not_called()

    def test_formal_renewal_leaves_newly_acquired_ipv4_alone(self):
        self.assertFalse(remedy.renew_ip(SSID, interface_guid=GUID, only_without_ipv4=True).ok)
        self.command.assert_not_called()

    def test_dhcp_only_renews_selected_interface(self):
        self.assertTrue(remedy.renew_ip(SSID, interface_guid=GUID).ok)
        self.command.assert_called_once_with(["ipconfig", "/renew", WIFI], timeout=40, check=True)

    def test_dhcp_skips_other_ssid_static_ip_and_wildcard_alias(self):
        self.wlan.ssid = "Other"
        self.assertFalse(remedy.renew_ip(SSID, interface_guid=GUID).ok)
        self.wlan.ssid = SSID
        self.adapter.dhcp_enabled = False
        self.assertFalse(remedy.renew_ip(SSID, interface_guid=GUID).ok)
        self.adapter.dhcp_enabled = True
        self.adapter.name = "Campus*"
        self.assertFalse(remedy.renew_ip(SSID, interface_guid=GUID).ok)
        self.command.assert_not_called()

    def test_command_rejection_does_not_report_success(self):
        self.command.side_effect = subprocess.CalledProcessError(1, "ipconfig")
        self.assertFalse(remedy.renew_ip(SSID, interface_guid=GUID).ok)

    def test_no_actions_for_unidentified_interface(self):
        with patch.object(guard.state, "load", return_value={}):
            worker = guard.Guard(config.DEFAULTS)
        worker._remediate(diagnose.Diagnosis(status=diagnose.NetStatus.NO_IP))
        self.command.assert_not_called()

    def test_guard_passes_diagnosed_guid_to_both_repair_actions(self):
        failure = diagnose.Diagnosis(status=diagnose.NetStatus.LINK_FAIL, interface_guid=GUID, interface_name=WIFI)
        healthy = diagnose.Diagnosis(
            status=diagnose.NetStatus.OK, interface_guid=GUID, interface_name=WIFI, ipv4=SOURCE,
            evidence={"if_index": 17},
        )
        with (
            patch.object(guard.state, "load", return_value={}),
            patch.object(guard.state, "save"),
            patch.object(guard.events, "last_success_ts", return_value=None),
            patch.object(diagnose, "diagnose", side_effect=[failure, healthy]),
            patch.object(probe, "verify_https", return_value=True),
        ):
            worker = guard.Guard(config.DEFAULTS)
            worker.attempt = 1
            worker._remediate(failure)
        self.assertEqual([call.args[0] for call in self.command.call_args_list], [
            ["netsh", "wlan", "disconnect", "interface=" + WIFI],
            ["netsh", "wlan", "connect", "name=" + SSID, "ssid=" + SSID, "interface=" + WIFI],
            ["ipconfig", "/renew", WIFI],
        ])
        self.assertEqual(worker.attempt, 0)


if __name__ == "__main__":
    unittest.main()

