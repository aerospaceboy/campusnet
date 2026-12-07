import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from campusnet import config, paths, util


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


if __name__ == "__main__":
    unittest.main()
