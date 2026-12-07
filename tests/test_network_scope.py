"""Regression tests. All network and repair operations use mocks."""
import ctypes
import socket
import subprocess
import unittest
from contextlib import ExitStack
from ctypes import wintypes
from unittest.mock import MagicMock, patch

from campusnet import config, diagnose, guard, ipcfg, probe, remedy, util, wlan

SSID = "WHUT-1X"
GUID = "{92404A4F-FAD3-4CD9-9A88-E83452D16080}"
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
        ping.assert_called_once_with(GATEWAY, source_ip=SOURCE)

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

    def test_no_ip_does_not_imply_authentication_failure(self):
        self.adapter.ipv4.clear()
        with patch.object(wlan, "query", return_value=self.link), patch.object(ipcfg, "wlan_adapter", return_value=self.adapter):
            self.assertEqual(diagnose.diagnose(config.DEFAULTS).status, diagnose.NetStatus.NO_IP)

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
        self.command = stack.enter_context(patch.object(remedy, "run_hidden"))
        stack.enter_context(patch.object(remedy.time, "sleep"))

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

