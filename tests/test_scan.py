"""Offline checks for native scan completion, scope, evidence and cleanup."""
import ctypes
import json
import tempfile
import threading
import unittest
import uuid
from ctypes import wintypes
from pathlib import Path
from unittest.mock import patch

from campusnet import journal, wlan

GUID = "{00000000-0000-4000-8000-000000000001}"
OTHER_GUID = "{00000000-0000-4000-8000-000000000002}"
TARGETS = ("WHUT-WLAN", "WHUT-1X")


class NativeScanTests(unittest.TestCase):
    def setUp(self):
        for name, mock in (
            ("api", patch.object(wlan, "_wlan")),
            ("archive", patch.object(journal, "archive")),
            ("record", patch.object(journal, "record")),
        ):
            setattr(self, name, mock.start())
            self.addCleanup(mock.stop)
        self.api.WlanOpenHandle.return_value = 0
        self.api.WlanRegisterNotification.side_effect = self.register
        self.api.WlanScan.side_effect = self.request
        self.api.WlanGetAvailableNetworkList.side_effect = self.read
        self.entries = [(TARGETS[0], 45, True), ("private-neighbor", 97, True), (TARGETS[0], 78, True)]
        self.notifications = [(GUID, 7, 0)]
        self.call_order = []

    def register(self, handle, source, ignore_duplicates, callback, *args):
        self.call_order.append("register" if source else "unregister")
        if source:
            self.assertEqual(source, 8)
            self.callback = callback
        else:
            self.assertFalse(callback)
        return 0

    def notify(self, guid, code, reason=0, source=8):
        data = wlan.WLAN_NOTIFICATION_DATA()
        data.NotificationSource = source
        data.NotificationCode = code
        data.InterfaceGuid = wlan.GUID.from_buffer_copy(uuid.UUID(guid).bytes_le)
        error = wintypes.DWORD(reason)
        data.dwDataSize = ctypes.sizeof(error)
        data.pData = ctypes.addressof(error)
        self.callback(ctypes.pointer(data), None)

    def request(self, handle, guid, ssid, *args):
        self.call_order.append("request")
        self.assertIsNone(ssid)
        self.assertEqual(wlan._guid_to_str(ctypes.cast(guid, ctypes.POINTER(wlan.GUID)).contents), GUID)
        for notification in self.notifications:
            self.notify(*notification)
        return 0

    def read(self, handle, guid, flags, reserved, output):
        self.call_order.append("read")
        self.assertEqual(flags, 0)
        self.assertEqual(wlan._guid_to_str(ctypes.cast(guid, ctypes.POINTER(wlan.GUID)).contents), GUID)

        class NetworkList(ctypes.Structure):
            _fields_ = [("count", wintypes.DWORD), ("index", wintypes.DWORD),
                        ("entries", wlan.WLAN_AVAILABLE_NETWORK * len(self.entries))]

        self.buffer = NetworkList(count=len(self.entries))
        for entry, (name, strength, available) in zip(self.buffer.entries, self.entries):
            raw = name.encode("utf-8")
            entry.dot11Ssid.uSSIDLength = len(raw)
            entry.dot11Ssid.ucSSID[:len(raw)] = raw
            entry.uNumberOfBssids = 1
            entry.bNetworkConnectable = available
            entry.wlanSignalQuality = strength
            entry.wlanNotConnectableReason = 0 if available else 123
        ctypes.cast(output, ctypes.POINTER(ctypes.c_void_p))[0] = ctypes.addressof(self.buffer)
        return 0

    def scan(self, timeout=0.03):
        return wlan.scan_networks(GUID, TARGETS, timeout=timeout, run_id="test", incident_id="incident")

    def test_one_completion_for_both_ssids_and_no_unrelated_network_in_log(self):
        result = self.scan()
        self.assertEqual(self.call_order, ["register", "request", "read", "unregister"])
        self.assertEqual(result.status, "complete")
        self.assertEqual(result.notification_code, 7)
        self.assertTrue(result.can_connect(TARGETS[0]))
        self.assertFalse(result.can_connect(TARGETS[1]))
        self.assertEqual(result.networks[TARGETS[0]].signal, 78)
        self.assertFalse(result.networks[TARGETS[1]].visible)
        self.api.WlanFreeMemory.assert_called_once()
        self.api.WlanCloseHandle.assert_called_once()
        self.archive.assert_called_once()
        kind, row = self.archive.call_args.args
        self.assertEqual(kind, "wlan-scans")
        self.assertEqual(row["incident"], "incident")
        self.assertEqual(row["run"], "test")
        self.assertNotIn("private-neighbor", json.dumps(row))

    def test_no_read_before_completion_on_the_correct_interface(self):
        requested = threading.Event()
        self.notifications = [(OTHER_GUID, 7, 0), (GUID, 7, 0, 16), (GUID, 10, 0)]

        def pending(*args):
            self.request(*args)
            requested.set()
            return 0

        self.api.WlanScan.side_effect = pending
        results = []
        worker = threading.Thread(target=lambda: results.append(self.scan(timeout=2)))
        worker.start()
        try:
            self.assertTrue(requested.wait(1))
            self.api.WlanGetAvailableNetworkList.assert_not_called()
            self.notify(GUID, 7)
        finally:
            worker.join(3)
        self.assertFalse(worker.is_alive())
        self.assertEqual(results[0].status, "complete")

    def test_timeout_never_uses_cached_results(self):
        self.notifications = []
        result = self.scan()
        self.assertEqual(result.status, "timeout")
        self.assertIsNone(result.networks[TARGETS[0]])
        self.api.WlanGetAvailableNetworkList.assert_not_called()
        self.assertEqual(self.call_order[-1], "unregister")
        self.api.WlanCloseHandle.assert_called_once()
        self.assertEqual(self.archive.call_args.args[1]["status"], "timeout")

    def test_early_notification_before_request_and_wrong_guid_cannot_complete_scan(self):
        def early(*args):
            self.register(*args)
            if args[1]:
                self.notify(GUID, 7)
            return 0

        self.api.WlanRegisterNotification.side_effect = early
        self.notifications = [(OTHER_GUID, 7, 0), (OTHER_GUID, 8, 123)]
        result = self.scan()
        self.assertEqual(result.status, "timeout")
        self.assertIsNone(result.notification_code)
        self.api.WlanGetAvailableNetworkList.assert_not_called()

    def test_empty_result_is_confirmed_and_both_networks_are_absent(self):
        self.entries = []
        result = self.scan()
        self.assertEqual(result.status, "complete")
        self.assertEqual(result.network_count, 0)
        self.assertTrue(all(not target.visible for target in result.networks.values()))
        self.api.WlanFreeMemory.assert_called_once()

    def test_failure_notification_preserves_reason_and_first_terminal_result(self):
        self.notifications = [(GUID, 8, 0x1234), (GUID, 7, 0)]
        result = self.scan()
        self.assertEqual(result.status, "scan_failed")
        self.assertEqual(result.notification_code, 8)
        self.assertEqual(result.error_code, 0x1234)
        self.api.WlanGetAvailableNetworkList.assert_not_called()
        self.assertEqual(self.archive.call_args.args[1]["error_code"], 0x1234)

    def test_failure_to_request_or_read_is_not_an_empty_scan(self):
        for method, expected in [("WlanRegisterNotification", "register_error"), ("WlanScan", "request_error"),
                                 ("WlanGetAvailableNetworkList", "list_error")]:
            with self.subTest(method=method), patch.object(self.api, method, return_value=5):
                result = self.scan()
                self.assertEqual(result.status, expected)
                self.assertEqual(result.error_code, 5)
                self.assertIsNone(result.networks[TARGETS[1]])
        self.assertEqual(self.archive.call_count, 3)
        self.assertEqual(self.api.WlanCloseHandle.call_count, 3)

    def test_visible_but_blocked_network_is_distinct_from_absent(self):
        self.entries = [(TARGETS[1], 80, False)]
        result = self.scan()
        self.assertTrue(result.networks[TARGETS[1]].visible)
        self.assertFalse(result.can_connect(TARGETS[1]))
        self.assertEqual(result.networks[TARGETS[1]].reason_code, 123)


class ScanArchiveTests(unittest.TestCase):
    def test_report_includes_rotated_scans_once_and_tolerates_incomplete_tail(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(journal.paths, "data_dir", return_value=folder):
            with (patch.object(wlan, "_wlan") as api,
                  patch.object(wlan.time, "time", return_value=wlan.time.time() - 1)):
                api.WlanOpenHandle.return_value = 5
                first = wlan.scan_networks(GUID, TARGETS, run_id="test")
                second = wlan.scan_networks(GUID, TARGETS, run_id="test")
            archive = next(Path(folder, "evidence").glob("wlan-scans-*.jsonl"))
            lines = archive.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 2)
            with archive.open("a", encoding="utf-8") as f:
                f.write("{")
            logs = Path(folder, "logs")
            logs.mkdir()
            (logs / "guard.log").write_text(journal._MARKER + lines[-1] + "\n", encoding="utf-8")
            report = journal.report(1)
            self.assertEqual([item["scan_id"] for item in report["wlan_scans"]], [first.scan_id, second.scan_id])
            self.assertEqual(report["automatic_attempts"], 0)
