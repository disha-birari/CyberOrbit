import os
import unittest
from unittest.mock import patch

from backend.config.settings import _load_json_env


class TestSettingsJsonEnv(unittest.TestCase):
    def test_valid_json_env_overrides_default(self):
        default = {"80": "edge-api-01"}
        with patch.dict(os.environ, {"CYBERORBIT_ASSET_MAP_JSON": '{"8443": "custom-gw"}'}):
            res = _load_json_env("CYBERORBIT_ASSET_MAP_JSON", default)
        self.assertEqual(res, {"8443": "custom-gw"})

    def test_malformed_json_env_logs_warning_and_falls_back(self):
        default = {"80": "edge-api-01"}
        with patch.dict(os.environ, {"CYBERORBIT_ASSET_MAP_JSON": "{bad json"}):
            with self.assertLogs("backend.config.settings", level="WARNING") as cm:
                res = _load_json_env("CYBERORBIT_ASSET_MAP_JSON", default)
        self.assertEqual(res, default)
        self.assertTrue(any("CYBERORBIT_ASSET_MAP_JSON" in msg for msg in cm.output))

    def test_non_dict_json_env_logs_warning_and_falls_back(self):
        default = {"80": "edge-api-01"}
        with patch.dict(os.environ, {"CYBERORBIT_ASSET_MAP_JSON": '["not", "a", "dict"]'}):
            with self.assertLogs("backend.config.settings", level="WARNING") as cm:
                res = _load_json_env("CYBERORBIT_ASSET_MAP_JSON", default)
        self.assertEqual(res, default)
        self.assertTrue(any("JSON object" in msg for msg in cm.output))


if __name__ == "__main__":
    unittest.main()
