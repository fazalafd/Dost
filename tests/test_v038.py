"""v0.3.8 full-bundle: engine + Tor next to Dost.exe are found with
no first-run download (frozen app_dir discovery)."""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from launcher import engine as engine_mod
from launcher.tor_manager import find_tor


class BundledDiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.app = Path(self.tmp.name)
        (self.app / "engine" / "camoucat").mkdir(parents=True)
        (self.app / "engine" / "camoucat" / "camoucat-bin.exe").touch()
        (self.app / "engine" / "tor").mkdir(parents=True)
        (self.app / "engine" / "tor" / "tor.exe").touch()
        self.home = self.app / "home"
        self.home.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def test_bundled_engine_found_next_to_exe(self):
        with mock.patch.object(engine_mod, "app_dir", return_value=self.app), \
             mock.patch.dict("os.environ", {}, clear=True):
            hit = engine_mod.find_camoufox(
                project_root=self.app / "meipass", home=self.home)
        self.assertEqual(hit, self.app / "engine" / "camoucat"
                         / "camoucat-bin.exe")

    def test_bundled_tor_found_next_to_exe(self):
        with mock.patch.object(engine_mod, "app_dir", return_value=self.app), \
             mock.patch("launcher.tor_manager.shutil.which",
                        return_value=None):
            hit = find_tor(project_root=self.app / "meipass",
                           home=self.home)
        self.assertEqual(hit, str(self.app / "engine" / "tor" / "tor.exe"))

    def test_app_dir_none_when_not_frozen(self):
        with mock.patch.object(sys, "frozen", False, create=True):
            self.assertIsNone(engine_mod.app_dir())


if __name__ == "__main__":
    unittest.main()
