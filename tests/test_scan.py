import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / name) for name in ("virus-scan", "discord")]
import check
import notify


class Policies(unittest.TestCase):
    def test_fallback_requires_persistent_throttling(self):
        client = check.VirusTotal("test")
        busy = HTTPError("https://example.invalid", 429, "busy", {}, None)
        with patch.object(check.time, "sleep"), patch.object(check.urllib.request, "urlopen", side_effect=busy) as call:
            with self.assertRaises(check.Throttled):
                client.request(check.API)
            self.assertEqual(call.call_count, 5)
        with patch.object(check.urllib.request, "urlopen", side_effect=HTTPError(check.API, 401, "auth", {}, None)):
            with self.assertRaises(RuntimeError):
                check.VirusTotal("invalid").request(check.API)

    def test_known_detection_wins_even_during_throttling(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(check, "clamav") as fallback:
            folder = Path(temp) / "files"
            folder.mkdir()
            for name in ("a", "b"):
                (folder / name).write_text(name)
            client = check.VirusTotal("mock")
            with patch.object(client, "inspect", side_effect=[check.Throttled(), ValueError("flagged")]):
                with self.assertRaisesRegex(ValueError, "flagged"):
                    check.scan(client, folder, check.manifest(folder), "clamav")
            fallback.assert_not_called()

    def test_zip_deduplication(self):
        with tempfile.TemporaryDirectory() as d, patch.object(check, "MIB", 1):
            extra = Path(d) / "programs"
            extra.mkdir()
            folder = Path(d) / "packages"
            folder.mkdir()
            with zipfile.ZipFile(folder / "sample.zip", "w") as z:
                z.writestr("../one.dll", b"same")
                z.writestr("two.dll", b"same")
            todo = check.targets(folder, check.manifest(folder), extra)
            self.assertEqual(list(todo), [hashlib.sha256(b"same").hexdigest()])
            self.assertFalse((folder.parent / "one.dll").exists())

    def test_no_publication_after_changed_download(self):
        digest = "sha256:" + hashlib.sha256(b"original").hexdigest()
        snapshot = dict(isDraft=True, publishedAt="date", assets=[dict(name="a",digest=digest)])
        env = dict(VERSION="v1", VT_KEY="test", RESTORE="true", STAGE="", GITHUB_EVENT_NAME="workflow_dispatch")
        with patch.dict(os.environ, env), patch.object(check, "release", return_value=snapshot), \
                patch.object(check, "gh") as cli, patch.object(check, "scan") as scan:
            cli.side_effect = lambda *args: (Path(args[-1]) / "a").write_bytes(b"different")
            with self.assertRaisesRegex(ValueError, "digests"):
                check.main()
            scan.assert_not_called()
            self.assertEqual(cli.call_count, 1)

    def test_include_renamed_program_and_archive(self):
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, INSPECT="true"):
            folder = Path(temp)
            with zipfile.ZipFile(folder / "release.zip", "w") as z:
                z.writestr("app.dat", b"MZprogram")
                z.writestr("description", "readme")
            files = check.manifest(folder)
            names = {name for path, name in check.targets(folder, files, folder).values()}
            self.assertEqual(names, {"release.zip", "release.zip/app.dat"})

    def test_discord_data(self):
        item = dict(name="release", html_url="https://github.com", draft=False, prerelease=False,
                    body="Highlights\n**Install:**\nInstructions")
        payload = notify.payload(dict(release=item), "test", "release", True)
        self.assertEqual(payload["embeds"][0]["description"], "Highlights")
        self.assertEqual(payload["allowed_mentions"]["parse"], [])
        item["draft"] = True
        self.assertIsNone(notify.payload(dict(release=item), "test", "release"))
