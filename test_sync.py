"""Offline checks for history recovery and encrypted session renewal."""
import io
import json
import os
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

import sync


class SyncTests(TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.enter = stack.enter_context
        self.root = Path(self.enter(TemporaryDirectory())).resolve()
        self.history = self.root / sync.STATE_FILENAME
        self.url = sync.BASE_URL + "/pluginfile.php/1/sample.pdf"
        self.cache = self.root / ".env.session.dpapi"
        self.session = Mock()
        self.session.get.return_value.headers = {"Content-Type": "application/pdf"}
        self.session.get.return_value.status_code = 200
        self.session.get.return_value.url = self.url
        self.session.get.return_value.iter_content.return_value = [b"course material"]
        self.log = io.StringIO()
        self.enter(patch.dict(os.environ, {"DOWNLOAD_DIR": str(self.root), "MOODLE_SESSION": "fixture"}))
        self.enter(patch.multiple(sync, ENV_FILE=self.root / ".env", REQUEST_DELAY_SEC=0))
        self.enter(patch.object(sync, "load_dotenv"))
        self.enter(patch.object(sync, "create_http_session", return_value=self.session))
        self.login = self.enter(patch.object(sync, "fetch_sesskey_and_dashboard", return_value=("ok", "")))
        self.enter(patch.object(sync, "fetch_courses", return_value=[dict(id=1, name="Course", url="course")]))
        self.enter(patch.object(sync, "collect_course_resources", return_value=[dict(url=self.url, section="")]))

    def run_sync(self, *flags):
        with patch.object(sync.sys, "argv", ["sync.py", *flags]), redirect_stdout(self.log), redirect_stderr(self.log):
            return sync.main()

    def test_force_ignores_history_but_keeps_original_bytes(self):
        original = json.dumps({self.url: {}, "old": {}}).encode()
        self.history.write_bytes(original)
        with patch.object(sync, "load_state", side_effect=AssertionError("must not load")):
            self.assertEqual(self.run_sync("--force"), 0)
        self.assertEqual(next(self.root.glob(".downloaded.json.*.bak")).read_bytes(), original)
        state = sync.load_state(self.history)
        self.assertEqual(len(state), 1)
        self.assertTrue(next(iter(state)).startswith("sha256:"))
        self.assertNotIn(self.url, self.log.getvalue())
        self.assertEqual(self.run_sync(), 0)
        self.session.get.assert_called_once()

    def test_normal_sync_still_skips_legacy_keys(self):
        self.history.write_text(json.dumps({self.url: {}}), encoding="utf-8")
        self.assertEqual(self.run_sync(), 0)
        self.session.get.assert_not_called()

    def test_bad_json_recovers_without_hard_links(self):
        self.history.write_bytes(b"{")
        with patch.object(sync.os, "link", side_effect=OSError):
            self.assertEqual(self.run_sync(), 0)
        self.assertEqual(next(self.root.glob("*.bak")).read_bytes(), b"{")
        self.assertEqual(len(sync.load_state(self.history)), 1)

    def test_failed_backup_leaves_history_intact(self):
        self.history.write_bytes(b"{")
        with patch.object(sync.os, "link", side_effect=OSError), patch.object(sync.shutil, "copyfileobj", side_effect=OSError):
            self.assertEqual(self.run_sync("--force"), 1)
        self.assertEqual(self.history.read_bytes(), b"{")
        self.assertFalse(list(self.root.glob("*.bak")))
        self.assertFalse(list(self.root.glob("*.tmp")))

    def test_dry_run_does_not_change_history_or_create_files(self):
        self.history.write_bytes(b"{")
        self.assertEqual(self.run_sync("--force", "--dry-run"), 0)
        self.assertEqual(list(self.root.iterdir()), [self.history])
        self.assertEqual(self.history.read_bytes(), b"{")

    def test_failed_download_does_not_clear_old_history(self):
        self.history.write_bytes(b'{"old":{}}')
        self.session.get.return_value.headers["Content-Length"] = str(2**40)
        self.assertEqual(self.run_sync("--force"), 0)
        self.assertEqual(self.history.read_bytes(), b'{"old":{}}')

    def test_rejected_cached_session(self):
        self.enter(patch.object(sync.sys, "platform", "win32"))
        self.enter(patch.object(sync.sys, "stdin", Mock(isatty=Mock(return_value=True))))
        self.enter(patch.object(sync.getpass, "getpass", return_value="replacement"))
        self.enter(patch.object(sync, "protect_session", side_effect=lambda data, decrypt=False:
                               data[4:] if decrypt else b"test" + data))
        os.environ.pop("MOODLE_SESSION")
        for accepted, dry in [(False, False), (True, True), (True, False)]:
            with self.subTest(accepted=accepted, dry=dry):
                self.cache.write_bytes(b"testexpired")
                self.login.side_effect = [sync.SessionExpiredError(),
                                          ("ok", "") if accepted else sync.SessionExpiredError()]
                self.assertEqual(self.run_sync(*(["--dry-run"] if dry else [])), 0 if accepted else 1)
                expected = b"testreplacement" if accepted and not dry else b"testexpired"
                self.assertEqual(self.cache.read_bytes(), expected)
                self.assertNotIn("replacement", self.log.getvalue())
