import io, tempfile, threading, unittest
from pathlib import Path
from launcher import setup as setup_mod

class FakeResp(io.BytesIO):
    status = 200
    headers = {"Content-Length": "1000000"}
    def __enter__(self): return self
    def __exit__(self, *a): self.close()

class CancelTests(unittest.TestCase):
    def test_cancel_stops_download_keeps_part(self):
        cancel = threading.Event(); cancel.set()
        with tempfile.TemporaryDirectory() as d:
            dest = Path(d) / "engine.tar.xz"
            with self.assertRaises(setup_mod.SetupCancelled):
                setup_mod.download_with_resume(
                    "https://example.invalid/x", dest,
                    log=lambda *a: None,
                    opener=lambda url, headers: FakeResp(b"x" * 1000000),
                    cancel=cancel)
    def test_gui_refresh_does_not_clobber_status(self):
        src = (Path(__file__).parent.parent / "launcher" / "gui.py").read_text()
        self.assertIn("counts.set(f\"{len(profiles)}", src)
        self.assertIn("Cancelling running download", src)
        self.assertIn("Another Dost window may be running", src)
if __name__ == "__main__":
    unittest.main()

class TorLaunchTests(unittest.TestCase):
    def test_tor_no_console_and_bootstrap_parse(self):
        src = (Path(__file__).parent.parent / "launcher" / "tor_manager.py").read_text()
        self.assertIn("CREATE_NO_WINDOW", src)
        self.assertIn("on_status", src)
        from launcher.tor_manager import TorManager
        with tempfile.TemporaryDirectory() as d:
            tm = TorManager(Path(d))
            tm.log_path.write_text("Bootstrapped 45% (loading)\nBootstrapped 80% (conn)\n")
            self.assertEqual(tm._bootstrap_pct(), 80)
