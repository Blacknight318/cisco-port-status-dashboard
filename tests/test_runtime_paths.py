import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import app as dashboard


class RuntimePathTests(unittest.TestCase):
    def test_source_runtime_uses_source_directory_for_assets_and_state(self):
        with patch.object(dashboard.sys, "frozen", False, create=True):
            self.assertEqual(dashboard.bundle_dir(), dashboard.SOURCE_DIR)
            self.assertEqual(dashboard.application_dir(), dashboard.SOURCE_DIR)

    def test_frozen_runtime_separates_bundle_assets_from_writable_state(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            executable = root / "release" / "cisco-port-status-dashboard"
            bundle = root / "release" / "_internal"
            with patch.object(dashboard.sys, "frozen", True, create=True), patch.object(dashboard.sys, "executable", str(executable)), patch.object(dashboard.sys, "_MEIPASS", str(bundle), create=True):
                self.assertEqual(dashboard.bundle_dir(), bundle)
                self.assertEqual(dashboard.application_dir(), executable.parent.resolve())
                self.assertNotEqual(dashboard.bundle_dir(), dashboard.application_dir())

    def test_explicit_state_directory_overrides_source_or_frozen_defaults(self):
        with tempfile.TemporaryDirectory() as temp, patch.dict(dashboard.os.environ, {"CISCO_DASHBOARD_STATE_DIR": temp}):
            self.assertEqual(dashboard.application_dir(), Path(temp).resolve())


if __name__ == "__main__":
    unittest.main()
