"""Run after cargo build. No host units, privileges or real deployments."""
import json
import os
from pathlib import Path
import runpy
import socket
import subprocess
import tarfile
import tempfile
import time
import unittest
from unittest.mock import Mock


class Backups(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.data = self.root / "live"
        self.data.mkdir()
        self.target = self.root / "production"
        self.target.mkdir()
        self.c = {"keepBackups": 2, "unit": "test"}
        self.api = runpy.run_path("deploy/passman-deploy")["backup"].__globals__
        self.api.update(BACKUPS=self.root, state_dir=lambda c: self.root,
                        live_data=lambda *_: self.data, live=lambda *_: ("current","data"))

    def start(self):
        (self.data / "config.json").write_text('{"ServerAccessPassword":"test"}')
        (self.data / "policies.json").write_text("{}")
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = str(s.getsockname()[1])
        self.proc = subprocess.Popen(["target/debug/passman_ts_rs"], env=dict(
            os.environ, PORT=port, PASSMAN_DATA_DIR=str(self.data),
            PASSMAN_DIST_DIR=str(Path("dist").resolve()), PASSMAN_CAPTURE_DIR=str(self.root),
            PASSMAN_BOOT_REQUESTS_DIR=str(self.root / "boot-requests")))
        self.addCleanup(self.proc.wait, 10)
        self.addCleanup(self.proc.terminate)
        for _ in range(200):
            if (self.root / "capture.sock").exists():
                return
            time.sleep(.025)
        self.fail("capture server did not start")

    def test_capture(self):
        self.start()
        backup = self.api["backup"]
        original = self.api["archive_data"]
        marker = self.data / "server_data/.push/test-change"
        marker.write_bytes(b"before")

        def archive(env, c, data, token):
            marker.write_bytes(b"after")
            return original(env, c, data, token)

        self.api["archive_data"] = archive
        first = backup("production", self.c, True)
        self.assertIsNone(self.proc.poll())
        with tarfile.open(first) as tar:
            self.assertEqual(tar.extractfile("server_data/.push/test-change").read(), b"before")
            self.assertEqual(tar.extractfile("policies.json").read(), b"{}")
            self.assertNotIn("boot-requests", tar.getnames())
        self.api["archive_data"] = original
        self.assertEqual(backup("production", self.c, True), "not due")
        tracker = self.target / ".last-local.json"

        def advance():
            tracker.write_text(json.dumps(dict(json.loads(tracker.read_text()), time=0)))

        advance()
        second = backup("production", self.c, True)
        with tarfile.open(second) as tar:
            self.assertEqual(tar.extractfile("server_data/.push/test-change").read(), b"after")
        advance()
        self.assertEqual(backup("production", self.c, True), "unchanged")
        backup("production", self.c)
        self.assertEqual(len(list(self.target.glob("*.tar.zst"))), 2)
        self.assertIsNone(self.proc.poll())

    def test_unsigned(self):
        from contextlib import nullcontext
        from types import SimpleNamespace
        cfg = self.root / "config"
        cfg.touch()
        envs = {env: self.c for env in self.api["ENVS"]}
        fail = self.api["Fail"]
        self.api.update(RELEASES=self.root, LIB=self.root, tool_dir=lambda: self.root / "tool",
                        make_dir=Mock(), LOCK_FILE=cfg, Lock=lambda **_: nullcontext(),
                        CONFIG_FILE=cfg, INSTALLING=self.root / "installing",
                        load_config=lambda: envs, load_state=lambda: {}, reconcile=Mock(),
                        verify_release=Mock(side_effect=fail("unsigned")), run=Mock(), write_file=Mock())
        with self.assertRaisesRegex(fail, "unsigned"):
            self.api["cmd_install"](SimpleNamespace(config=None))
        self.api["verify_release"].assert_called_once_with(self.root / "current")
        with self.assertRaisesRegex(fail, "unsigned"):
            self.api["activate"]("production", envs, {}, "unsigned", "rollback")
        self.api["write_file"].assert_not_called()
        self.api["run"].assert_not_called()

    def test_predeploy(self):
        self.api["live"] = lambda *_: (None, "installed")
        self.assertEqual(self.api["backup"]("production", self.c, True), "nothing deployed")
        with socket.socket(socket.AF_UNIX) as control:
            control.bind(str(self.root / "capture.sock"))
        for env, old, emergency, blocked in [
            ("production", None, False, False), ("production", "existing", False, True),
            ("production", "existing", True, False), ("staging", "existing", False, False),
        ]:
            with self.subTest(env=env, old=old, emergency=emergency):
                archive = Mock(side_effect=OSError("disk full"))
                self.api.update(verify_release=Mock(), live=lambda *_: (old, "installed"), save_state=Mock(),
                    run=Mock(), set_live=Mock(), healthy=Mock(return_value=True), finish=Mock(),
                    go_back=Mock(), copy_version=Mock(), backup=archive)
                def deploy():
                    self.api["activate"](env, {env: self.c}, {}, "new",
                                         "promote" if env == "production" else "deploy", emergency=emergency)
                if blocked:
                    self.assertRaises(self.api["Fail"], deploy)
                    self.api["run"].assert_not_called()
                else:
                    deploy()
                self.assertEqual(archive.called, bool(old))
                self.api["go_back"].assert_not_called()
                self.assertEqual(self.api["set_live"].called, not blocked)


if __name__ == "__main__":
    unittest.main()
