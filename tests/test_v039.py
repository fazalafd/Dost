"""v0.3.9: Light (Firefox ESR) + Full (Camoucat) editions and the
double-download fix (no silent second download after mirror failure)."""
import hashlib
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from launcher import engine as engine_mod
from launcher import setup as setup_mod


class EditionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        env = mock.patch.dict(os.environ, {}, clear=False)
        env.start(); self.addCleanup(env.stop)
        os.environ.pop("DOST_EDITION", None)
        os.environ.pop("DOST_FIREFOX_PATH", None)

    def tearDown(self):
        self.tmp.cleanup()

    def test_edition_save_and_read(self):
        self.assertIsNone(engine_mod.get_edition(self.home))
        engine_mod.save_edition(self.home, "light")
        self.assertEqual(engine_mod.get_edition(self.home), "light")
        with self.assertRaises(ValueError):
            engine_mod.save_edition(self.home, "medium")

    def test_find_browser_light_uses_firefox(self):
        ff = self.home / "engine-light" / "firefox" / "firefox.exe"
        ff.parent.mkdir(parents=True); ff.write_bytes(b"x")
        self.assertEqual(
            engine_mod.find_browser(home=self.home, edition="light"), ff)
        self.assertIsNone(
            engine_mod.find_browser(home=self.home, edition="full"))

    def test_firefox_asset_windows_linux(self):
        rel, kind = setup_mod.firefox_asset("windows", "amd64")
        self.assertTrue(rel.startswith("win64/en-US/Firefox Setup "))
        self.assertEqual(kind, "installer")
        rel, kind = setup_mod.firefox_asset("linux", "x86_64")
        self.assertTrue(rel.endswith(".tar.xz"))
        with self.assertRaises(RuntimeError):
            setup_mod.firefox_asset("darwin", "arm64")


class DoubleDownloadFixTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_short_read_keeps_part_and_raises(self):
        class Resp(io.BytesIO):
            status = 200
            headers = {"Content-Length": "100"}
        dest = self.home / "a.bin"
        with self.assertRaises(RuntimeError):
            setup_mod.download_with_resume(
                "https://x/a", dest, log=lambda *a: None,
                opener=lambda url, headers=None: Resp(b"short"))
        self.assertTrue(Path(str(dest) + ".part").exists())
        self.assertFalse(dest.exists())

    def test_mirror_checksum_retries_once_keeps_bad(self):
        good = b"good-bytes"
        digest = hashlib.sha256(good).hexdigest()
        calls = {"n": 0}
        def opener(url, headers=None):
            if url.endswith(".sha256"):
                return io.BytesIO(f"{digest}  f.bin".encode())
            calls["n"] += 1
            return io.BytesIO(b"bad-bytes!" if calls["n"] == 1 else good)
        dest = self.home / "f.bin"
        out = setup_mod._mirror_fetch("f.bin", dest, log=lambda *a: None,
                                      opener=opener, base="https://m")
        self.assertEqual(out.read_bytes(), good)
        self.assertTrue(Path(str(dest) + ".bad").exists())

    def test_ensure_engine_no_pip_fallback_after_checksum(self):
        def boom(home, log=print, opener=None, progress=None):
            raise setup_mod.MirrorChecksumError("mismatch")
        with self.assertRaises(setup_mod.MirrorChecksumError):
            setup_mod.ensure_engine(home=self.home, frozen=True,
                                    downloader=boom, log=lambda *a: None)

    def test_ensure_engine_no_second_download_if_started(self):
        eng = self.home / "engine"; eng.mkdir()
        (eng / "camoucat-win64.tar.xz.part").write_bytes(b"x" * 10)
        def boom(home, log=print, opener=None, progress=None):
            raise RuntimeError("extract failed")
        with self.assertRaises(RuntimeError) as ctx:
            setup_mod.ensure_engine(home=self.home, frozen=True,
                                    downloader=boom, log=lambda *a: None)
        self.assertIn("Not starting a second download", str(ctx.exception))

    def test_setup_log_written(self):
        log = setup_mod.setup_log(self.home, log=lambda *a: None)
        log("hello setup")
        self.assertIn("hello setup",
                      (self.home / "setup.log").read_text())


if __name__ == "__main__":
    unittest.main()


class ImportEngineTests(unittest.TestCase):
    def test_import_zip_and_folder(self):
        import zipfile as zf_mod
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            archive = Path(tmp) / "camoucat-159.0-beta.48-win.x86_64.zip"
            with zf_mod.ZipFile(archive, "w") as zf:
                zf.writestr("camoucat/camoucat.exe", b"MZ")
            binary = setup_mod.import_engine(home, archive, "full",
                                             log=lambda *a: None)
            self.assertEqual(binary.name, "camoucat.exe")
            self.assertTrue(archive.exists())  # user's file kept
            # folder import (Light)
            src = Path(tmp) / "ff"; src.mkdir()
            (src / "firefox.exe").write_bytes(b"MZ")
            binary = setup_mod.import_engine(home, src, "light",
                                             log=lambda *a: None)
            self.assertEqual(binary.name, "firefox.exe")
            with self.assertRaises(RuntimeError):
                setup_mod.import_engine(home, Path(tmp) / "nope.zip",
                                        "full", log=lambda *a: None)
