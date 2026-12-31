import sys
import unittest
from unittest.mock import patch

from modules.Aria2Manager import Aria2Manager
from modules.mirrors.KaliLinux.KaliLinuxMirrorManager import KaliLinuxMirrorManager


class Aria2AvailabilityTests(unittest.TestCase):
    def test_prefers_aria2c_from_path(self):
        with (
            patch("modules.Aria2Manager.shutil.which", return_value="/opt/homebrew/bin/aria2c"),
            patch("modules.Aria2Manager.importlib.util.find_spec") as find_spec,
        ):
            self.assertEqual(Aria2Manager._get_command(), ["/opt/homebrew/bin/aria2c"])
        find_spec.assert_not_called()

    def test_falls_back_to_packaged_aria2c(self):
        with (
            patch("modules.Aria2Manager.shutil.which", return_value=None),
            patch("modules.Aria2Manager.importlib.util.find_spec", return_value=object()),
        ):
            self.assertEqual(Aria2Manager._get_command(), [sys.executable, "-m", "aria2c"])

    def test_missing_aria2c_gives_installation_hint(self):
        with (
            patch("modules.Aria2Manager.shutil.which", return_value=None),
            patch("modules.Aria2Manager.importlib.util.find_spec", return_value=None),
            self.assertRaisesRegex(RuntimeError, "brew install aria2"),
        ):
            Aria2Manager._start_daemon()


class KaliLinuxMirrorTests(unittest.TestCase):
    def test_without_aria2c_only_https_mirror_is_initialized(self):
        self.check_mirrors(aria2_available=False)

    def test_with_aria2c_both_mirrors_are_initialized(self):
        self.check_mirrors(aria2_available=True)

    def check_mirrors(self, *, aria2_available: bool):
        module = "modules.mirrors.KaliLinux.KaliLinuxMirrorManager"
        with (
            patch(f"{module}.Aria2Manager.is_available", return_value=aria2_available),
            patch(f"{module}.KaliLinuxHTTP") as https,
            patch(f"{module}.KaliLinuxTorrent") as torrent,
            patch(f"{module}.GenericMirrorManager.__init__", return_value=None) as initialize,
        ):
            KaliLinuxMirrorManager("arm64", "installer")
        https.assert_called_once_with("arm64", "installer")
        if aria2_available:
            torrent.assert_called_once_with("arm64", "installer")
            initialize.assert_called_once_with([torrent.return_value, https.return_value])
        else:
            torrent.assert_not_called()
            initialize.assert_called_once_with([https.return_value])
