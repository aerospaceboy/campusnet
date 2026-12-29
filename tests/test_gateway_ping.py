"""Offline ICMP telemetry and network-policy invariants."""
import ctypes
import io
import json
import struct
import tempfile
import time
import unittest
from contextlib import ExitStack, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import main
from campusnet import config, diagnose, guard, ipcfg, journal, probe, wlan

GUID = "{00000000-0000-4000-8000-000000000001}"
SOURCE = "192.0.2.8"
GATEWAY = "192.0.2.1"
SSID = "WHUT-1X"


class GatewayPingTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.addCleanup(ctypes.set_last_error, ctypes.get_last_error())
        self.api = self.stack.enter_context(patch.object(probe, "_icmp"))
        self.api.IcmpCreateFile.return_value = 42
        self.api.IcmpSendEcho2Ex.side_effect = self.reply
        self.api.IcmpCloseHandle.side_effect = lambda handle: ctypes.set_last_error(123)
        self.address_matches = True
        self.status = 0
        self.rtt = 0
        self.error = None
        self.expected_timeout_ms = 1000

    def reply(self, handle, event, apc, context, source, destination, request, size, options,
              buffer, length, timeout):
        self.assertEqual((handle, event, apc, context), (42, None, None, None))
        self.assertEqual(source, int.from_bytes(bytes((192, 0, 2, 8)), "little"))
        self.assertEqual(destination, int.from_bytes(bytes((192, 0, 2, 1)), "little"))
        self.assertEqual(timeout, self.expected_timeout_ms)
        # Even a plausible header must not be trusted when Windows reports zero replies.
        address = destination if self.address_matches else source
        struct.pack_into("<III", buffer, 0, address, self.status, self.rtt)
        if self.error is not None:
            ctypes.set_last_error(self.error)
            return 0
        return 1

    def test_success_keeps_boolean_contract_and_separates_elapsed_from_rtt(self):
        data = {}
        with patch.object(probe.time, "perf_counter_ns", side_effect=[1000000, 2543000]):
            self.assertIs(probe.ping(GATEWAY, source_ip=SOURCE, details=data), True)
        self.assertEqual(data["elapsed_ms"], 1.543)
        self.assertEqual(data["timeout_ms"], 1000)
        self.assertEqual(data["rtt_ms"], 0)
        self.assertEqual(data["status"], 0)
        self.assertNotIn("win_error", data)
        self.assertNotIn(SOURCE, json.dumps(data))
        self.assertNotIn(GATEWAY, json.dumps(data))
        self.api.IcmpCloseHandle.assert_called_once_with(42)
        self.assertIs(probe.ping(GATEWAY, source_ip=SOURCE), True)

    def test_no_reply_preserves_last_error_before_cleanup_and_does_not_read_buffer(self):
        self.error = 11010
        data = {}
        with patch.object(probe.time, "perf_counter_ns", side_effect=[0, 936125000]):
            self.assertIs(probe.ping(GATEWAY, source_ip=SOURCE, details=data), False)
        self.assertEqual(data["win_error"], 11010)
        self.assertEqual(data["reason"], "timeout")
        self.assertEqual(data["timeout_ms"], 1000)
        self.assertEqual(data["elapsed_ms"], 936.125)
        self.assertGreater(data["started_ts"], 0)
        self.assertIsNone(data.get("status"))
        self.assertIsNone(data.get("rtt_ms"))
        self.api.IcmpCloseHandle.assert_called_once_with(42)

    def test_explicit_timeout_is_sent_and_recorded_for_both_outcomes(self):
        self.expected_timeout_ms = 1500
        for error in (None, 11010):
            self.error = error
            data = {}
            self.assertIs(probe.ping(GATEWAY, 1500, source_ip=SOURCE, details=data), error is None)
            self.assertEqual(data["timeout_ms"], 1500)
        self.assertEqual(self.api.IcmpSendEcho2Ex.call_count, 2)

    def test_early_timeout_preserves_actual_elapsed_and_does_not_send_a_second_ping(self):
        self.error = 11010
        data = {}
        with patch.object(probe.time, "perf_counter_ns", side_effect=[0, 2500000]):
            self.assertFalse(probe.ping(GATEWAY, source_ip=SOURCE, details=data))
        self.assertEqual((data["timeout_ms"], data["elapsed_ms"], data["win_error"]), (1000, 2.5, 11010))
        self.api.IcmpSendEcho2Ex.assert_called_once()

    def test_reply_error_and_unexpected_responder_are_not_timeouts(self):
        for status, matches, why in ((11003, True, "reply_error"), (0, False, "unexpected_reply"),
                                    (11010, False, "timeout")):
            with self.subTest(status=status, matches=matches):
                self.status, self.address_matches = status, matches
                data = {}
                ctypes.set_last_error(5)
                self.assertIs(probe.ping(GATEWAY, source_ip=SOURCE, details=data), False)
                self.assertEqual(data["reason"], why)
                self.assertEqual(data["status"], status)
                self.assertIsNone(data.get("win_error"))
                self.assertIsNone(data.get("rtt_ms"))
                self.assertGreaterEqual(data["elapsed_ms"], 0)
        self.assertEqual(self.api.IcmpCloseHandle.call_count, 3)

    def test_open_failure_and_invalid_input_do_not_send(self):
        def failed_open():
            ctypes.set_last_error(5)
            return ctypes.c_void_p(-1).value

        self.api.IcmpCreateFile.side_effect = failed_open
        data = {}
        self.assertFalse(probe.ping(GATEWAY, source_ip=SOURCE, details=data))
        self.assertEqual((data["reason"], data["win_error"]), ("open_error", 5))
        self.assertFalse(probe.ping("invalid", source_ip=SOURCE, details=data))
        self.assertEqual(data["reason"], "invalid_address")
        self.assertNotIn("win_error", data)
        self.api.IcmpCreateFile.assert_called_once()
        self.api.IcmpSendEcho2Ex.assert_not_called()
        self.api.IcmpCloseHandle.assert_not_called()

    def test_no_reply_does_not_inherit_a_previous_windows_error(self):
        data = {}
        self.api.IcmpSendEcho2Ex.side_effect = None
        self.api.IcmpSendEcho2Ex.return_value = 0
        ctypes.set_last_error(11010)
        self.assertFalse(probe.ping(GATEWAY, source_ip=SOURCE, details=data))
        self.assertEqual(data["reason"], "no_reply")
        self.assertIsNone(data.get("win_error"))

    def test_send_failure_captures_error_from_the_probe_worker(self):
        self.error = 87
        data = {}
        task = diagnose._PROBES.submit(probe.ping, GATEWAY, source_ip=SOURCE, details=data)
        self.assertFalse(task.result(timeout=2))
        self.assertEqual((data["reason"], data["win_error"]), ("send_error", 87))
        self.api.IcmpCloseHandle.assert_called_once_with(42)

    def simulated_wlan(self):
        self.link = wlan.WlanState(available=True, connected=True, ssid=SSID, interface_guid=GUID)
        self.adapter = ipcfg.AdapterInfo(found=True, name="Synthetic", if_index=17, ipv4=[SOURCE],
                                         gateway=GATEWAY, dns=["192.0.2.53"])
        self.stack.enter_context(patch.object(wlan, "query", return_value=self.link))
        self.stack.enter_context(patch.object(ipcfg, "wlan_adapter", return_value=self.adapter))
        self.stack.enter_context(patch.object(probe, "tcp_probe", return_value=probe.ProbeResult(True, 47)))
        self.stack.enter_context(patch.object(probe, "dns_query", return_value=["192.0.2.99"]))
        self.stack.enter_context(patch.object(probe, "verify_https", return_value=True))
        return {**config.DEFAULTS, "ssid": SSID, "fallback_ssid": "WHUT-WLAN", "interface_guid": GUID,
                "_enforce_live_policy": True}

    def test_gateway_failure_is_recorded_without_any_recovery_or_extra_probe(self):
        cfg = self.simulated_wlan()
        self.error = 11010
        with (patch.object(guard.state, "load", return_value={}), patch.object(guard.state, "save"),
              patch.object(guard.metrics, "current", return_value={}),
              patch.object(guard.events, "query", return_value=[]), patch.object(journal, "archive"),
              patch.object(journal, "record") as record, patch.object(guard.policy, "current", return_value={}),
              patch.object(guard.policy, "permits_failover", return_value=True),
              patch.object(wlan, "scan_networks") as scan, patch.object(guard.remedy, "reconnect") as connect,
              patch.object(guard.remedy, "renew_ip") as renew):
            worker = guard.Guard(cfg)
            for _ in range(4):
                worker._cycle_once()
            rows = [c.kwargs for c in record.call_args_list if c.args[0] == "sample"]
            self.assertEqual(len(rows), 4)
            self.assertEqual(self.api.IcmpSendEcho2Ex.call_count, 4)
            for row in rows:
                self.assertIs(row["gw"], False)
                self.assertEqual(row["status"], "ok")
                self.assertEqual(row["mode"], "automatic")
                self.assertEqual(row["gateway_ping"]["win_error"], 11010)
                self.assertEqual(row["gateway_ping"]["timeout_ms"], 1000)
                self.assertGreaterEqual(row["gateway_ping"]["elapsed_ms"], 0)
            self.assertEqual(worker.fail_streak, 0)
            self.assertIsNone(worker.incident)
            self.assertTrue(worker.snapshot().healthy)
            self.assertEqual(worker._poll_period, cfg["check_interval"])
            self.assertEqual(worker._incident_snapshot(worker.last_diag)["gateway_ping"], rows[-1]["gateway_ping"])
            scan.assert_not_called()
            connect.assert_not_called()
            renew.assert_not_called()

    def test_no_gateway_or_changed_connection_cannot_keep_misattributed_telemetry(self):
        cfg = self.simulated_wlan()
        self.adapter.gateway = ""
        result = diagnose.diagnose(cfg)
        self.api.IcmpSendEcho2Ex.assert_not_called()
        self.assertIsNone(result.gateway_ok)
        self.assertIsNone(result.evidence.get("gateway_ping"))
        self.adapter.gateway = GATEWAY
        other = wlan.WlanState(available=True, connected=True, ssid="Other", interface_guid=GUID)
        with patch.object(wlan, "query", side_effect=[self.link, other]):
            result = diagnose.diagnose(cfg)
        self.api.IcmpSendEcho2Ex.assert_called_once()
        self.assertEqual(result.status, diagnose.NetStatus.UNKNOWN)
        self.assertIsNone(result.gateway_ok)
        self.assertIsNone(result.evidence.get("gateway_ping"))

    def test_cli_shows_measured_time_and_code_even_if_the_network_is_healthy(self):
        cfg = self.simulated_wlan()
        self.error = 11010
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main.cmd_diagnose(cfg, verify=True), 0)
        self.assertIn("11010", output.getvalue())
        self.assertIn("耗时", output.getvalue())
        self.assertIn("等待上限 1000 ms", output.getvalue())
        self.assertNotIn("RTT", output.getvalue())

    def test_healthy_gateway_reports_the_native_timeout_and_preserves_the_cooldown(self):
        cfg = self.simulated_wlan()
        self.rtt = 3
        result = diagnose.diagnose(cfg)
        self.assertTrue(result.healthy)
        self.assertEqual(result.evidence["gateway_ping"]["timeout_ms"], 1000)
        self.assertEqual(result.evidence["gateway_ping"]["rtt_ms"], 3)
        self.assertEqual(cfg["backoff"]["cooldown"], 900)
        self.api.IcmpSendEcho2Ex.assert_called_once()

class GatewayReportTests(unittest.TestCase):
    def test_mixed_limits_count_early_11010_only_with_actual_measurements(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(journal.paths, "data_dir", return_value=folder):
            logs = Path(folder, "logs")
            logs.mkdir()
            start = time.time() - 120
            rows = [
                (True, None),
                (True, {"status": 0, "elapsed_ms": 3}),
                (False, {"win_error": 11010, "timeout_ms": 900, "elapsed_ms": 6}),
                (True, {"status": 0, "timeout_ms": 1000, "elapsed_ms": 4}),
                (False, {"status": 11010, "timeout_ms": 1000, "elapsed_ms": 1010}),
                (False, {"win_error": 5, "timeout_ms": 1000, "elapsed_ms": 1}),
            ]
            with (logs / "guard.log").open("w", encoding="utf-8") as stream:
                for n, (ok, ping) in enumerate(rows):
                    item = {"kind": "sample", "run": "test", "time": start + n, "mode": "automatic",
                            "status": "ok", "gw": ok, "gateway_ping": ping}
                    stream.write(journal._MARKER + json.dumps(item) + "\n")
            stats = journal.report(1)["gateway_ping"]
        self.assertEqual(stats["unknown_timeout_probes"], 2)
        self.assertEqual(stats["by_timeout_ms"]["900"],
                         {"probes": 1, "failed": 1, "reported_11010": 1, "early_11010": 1})
        self.assertEqual(stats["by_timeout_ms"]["1000"],
                         {"probes": 3, "failed": 2, "reported_11010": 1, "early_11010": 0})

    def test_report_distinguishes_old_and_new_timeouts_without_relabeling_history(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(journal.paths, "data_dir", return_value=folder):
            logs = Path(folder, "logs")
            logs.mkdir()
            start = time.time() - 40
            with (logs / "guard.log").open("w", encoding="utf-8") as stream:
                for n, limit in enumerate((900, 1000)):
                    ping = {"win_error": 11010, "reason": "timeout", "elapsed_ms": 2.5, "timeout_ms": limit}
                    row = {"kind": "sample", "run": "test", "time": start + n * 10, "mode": "automatic",
                           "status": "ok", "gw": False, "gateway_ping": ping}
                    stream.write(journal._MARKER + json.dumps(row) + "\n")
            summary = journal.report(1)["gateway_ping"]
        self.assertEqual([r["gateway_ping"]["timeout_ms"] for r in summary["recent_failures"]], [1000, 900])

    def test_report_keeps_the_latest_twenty_failures_in_timestamp_order(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(journal.paths, "data_dir", return_value=folder):
            logs = Path(folder, "logs")
            logs.mkdir()
            start = time.time() - 120
            for name, offsets in (("guard.log", range(15, 30)), ("guard.log.1", range(15))):
                with (logs / name).open("w", encoding="utf-8") as output:
                    for offset in offsets:
                        row = {"kind": "sample", "run": "same", "time": start + offset,
                               "mode": "automatic", "status": "ok", "gw": False,
                               "gateway_ping": {"reason": "reply_error", "status": 11003, "elapsed_ms": 3.5}}
                        output.write(journal._MARKER + json.dumps(row) + "\n")
            summary = journal.report(1)["gateway_ping"]
        self.assertEqual(summary["failed"], 30)
        self.assertEqual(summary["latest"]["time"], start + 29)
        self.assertEqual([r["time"] for r in summary["recent_failures"]], [start + i for i in range(29, 9, -1)])

    def test_old_and_new_rotated_samples_preserve_unknown_fields_and_report_context(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(journal.paths, "data_dir", return_value=folder):
            logs = Path(folder, "logs")
            logs.mkdir()
            start = time.time() - 120

            def line(offset, gw, **kwargs):
                data = dict(time=start + offset, run="test", kind="sample", status="ok", mode="automatic",
                            gw=gw, dns=True, tcp=True, tcp_ms=47, https=None)
                return journal._MARKER + json.dumps({**data, **kwargs}) + "\n"

            failed = {"win_error": 11010, "reason": "timeout", "elapsed_ms": 923.4, "timeout_ms": 900}
            passed = {"status": 0, "elapsed_ms": 1.5, "rtt_ms": 0}
            (logs / "guard.log.1").write_text(line(1, False) + line(11, None), encoding="utf-8")
            (logs / "guard.log").write_text(
                line(21, False, gateway_ping=failed) + line(31, True, gateway_ping=passed)
                + line(41, False, mode="observe") + journal._MARKER + "{", encoding="utf-8")
            report = journal.report(1, sample_mode="automatic")
        self.assertEqual(report["samples"], 4)
        ping = report["gateway_ping"]
        self.assertEqual((ping["probes"], ping["measured"], ping["failed"]), (3, 2, 2))
        self.assertEqual(ping["latest"]["gateway_ping"], passed)
        self.assertEqual(ping["recent_failures"][0]["gateway_ping"], failed)
        self.assertEqual(ping["recent_failures"][0]["tcp_ms"], 47)
        self.assertIsNone(ping["recent_failures"][0]["https"])
        self.assertIsNone(ping["recent_failures"][1]["gateway_ping"])
        self.assertEqual(report["automatic_attempts"], 0)
