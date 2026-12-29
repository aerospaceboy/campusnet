import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from campusnet import config, paths, util, wlan


class ReleaseConfigTests(unittest.TestCase):
    def test_missing_configuration_is_initialized_on_first_start(self):
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary, "config.json")
            with patch.object(paths, "config_path", return_value=str(target)):
                config.load()
                self.assertFalse(target.exists())
                self.assertEqual(config.ensure()["ssid"], "WHUT-1X")
                self.assertTrue(target.is_file())

    def test_invalid_configuration_is_preserved_and_reported(self):
        for raw in ('["wrong root"]', '{"check_interval": 0}', '{"backoff":false}', '{incomplete'):
            with self.subTest(raw=raw), tempfile.TemporaryDirectory() as temporary:
                target = Path(temporary, "config.json")
                target.write_text(raw, encoding="utf-8")
                with patch.object(paths, "config_path", return_value=str(target)):
                    with self.assertRaises(config.ConfigurationError):
                        config.ensure()
                self.assertEqual(target.read_text(encoding="utf-8"), raw)

    def test_partial_existing_configuration_keeps_user_values(self):
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary, "config.json")
            target.write_text('{"ssid":"Existing-WLAN", "backoff":{"cooldown":600}}', encoding="utf-8-sig")
            with patch.object(paths, "config_path", return_value=str(target)):
                cfg = config.ensure()
            self.assertEqual(cfg["ssid"], "Existing-WLAN")
            self.assertEqual(cfg["backoff"]["cooldown"], 600)
            self.assertEqual(cfg["backoff"]["attempts"], config.DEFAULTS["backoff"]["attempts"])

    def test_non_object_runtime_data_falls_back(self):
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary, "state.json")
            target.write_text("42", encoding="utf-8")
            self.assertEqual(util.read_json(str(target), {"ok": False}), {"ok": False})

    def test_dual_network_requires_distinct_names_and_explicit_interface(self):
        for settings in (
            {"fallback_ssid": 1},
            {"fallback_ssid": "WHUT-WLAN"},
            {"fallback_ssid": " WHUT-1X ", "interface_guid": "00000000-0000-4000-8000-000000000001"},
            {"fallback_ssid": "WHUT-WLAN", "interface_guid": "not-a-guid"},
            {"fallback_ssid": "超" * 11, "interface_guid": "00000000-0000-4000-8000-000000000001"},
        ):
            with self.subTest(settings=settings), patch.object(config, "_load_saved", return_value=settings):
                with self.assertRaises(config.ConfigurationError):
                    config.load()

    def test_dual_network_normalizes_guid_for_windows_and_policy(self):
        settings = {"fallback_ssid": " WHUT-WLAN ", "interface_guid": "00000000-0000-4000-8000-00000000000a"}
        with patch.object(config, "_load_saved", return_value=settings):
            cfg = config.load()
        self.assertEqual(cfg["interface_guid"], "{00000000-0000-4000-8000-00000000000A}")
        self.assertEqual(cfg["fallback_ssid"], "WHUT-WLAN")

    def test_missing_wlan_api_reports_unknown_visibility(self):
        guid = "{00000000-0000-4000-8000-000000000001}"
        with (patch.object(wlan, "_wlan", None), patch.object(wlan.journal, "record"),
              patch.object(wlan.journal, "archive")):
            self.assertTrue(wlan.query().error)
            self.assertIn("error", wlan.profile_audit(guid, "WHUT-1X"))
            result = wlan.scan_networks(guid, ("WHUT-1X",))
            self.assertEqual(result.status, "api_unavailable")
            self.assertIsNone(result.networks["WHUT-1X"])


if __name__ == "__main__":
    unittest.main()
