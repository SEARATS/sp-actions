import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
import unittest.mock
from unittest.mock import patch
from urllib.error import HTTPError
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / name) for name in ("virus-scan", "discord")]
import check
import notify


class DiscordDelivery(unittest.TestCase):
    hook = "https://example.invalid/secret"

    @patch.object(notify.time, "sleep")
    @patch.object(notify.urllib.request, "urlopen")
    def test_retry_after(self, post, sleep):
        busy = HTTPError(self.hook, 429, "busy", {"Retry-After": "1.5"}, None)
        post.side_effect = [busy, post.return_value]
        notify.send(self.hook, {"content": "test"})
        sleep.assert_called_once_with(1.5)
        self.assertEqual(post.call_count, 2)
        self.assertIn("SEARATS", post.call_args.args[0].get_header("User-agent"))

    def test_delivery_errors_do_not_leak_secrets_or_replay_ambiguous_sends(self):
        for error, detail in [
            (HTTPError(self.hook, 403, self.hook, {}, None), "HTTP 403"),
            (HTTPError(self.hook, 429, self.hook, {"Retry-After": "900"}, None), "HTTP 429"),
            (TimeoutError(self.hook), "TimeoutError"),
        ]:
            with patch.object(notify.urllib.request, "urlopen", side_effect=error) as post:
                with self.assertRaises(RuntimeError) as caught:
                    notify.send(self.hook, {})
                self.assertEqual(str(caught.exception), f"Discord notification failed ({detail})")
                self.assertTrue(caught.exception.__suppress_context__)
                post.assert_called_once()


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
                z.writestr("inner.zip", b"PKprograms")
            files = check.manifest(folder)
            names = {name for path, name in check.targets(folder, files, folder).values()}
            self.assertEqual(names, {"release.zip", "release.zip/app.dat", "release.zip/inner.zip"})

    def run_release(self, verdict=None, key="", uploader="struckl", event="release", assets=True, **extra):
        """check.main() on a published one-file release; returns (gh calls, outputs)."""
        digest = "sha256:" + hashlib.sha256(b"original").hexdigest()
        listed = [dict(name="a.dll", digest=digest)] if assets else []
        calls = []
        outputs = io.StringIO()

        def cli(*args, **kwargs):
            calls.append(args)
            if args[:2] == ("release", "view"):
                info = dict(databaseId=7, isDraft=False, publishedAt="date", tagName="v1", targetCommitish="main", assets=[dict(a) for a in listed])
                return unittest.mock.Mock(stdout=json.dumps(info))
            if args[0] == "api":
                saved = [dict(name=check.VERDICT, uploader=dict(login=uploader))] if verdict else []
                return unittest.mock.Mock(stdout=json.dumps(dict(assets=saved)))
            if args[:2] == ("release", "download"):
                folder = Path(args[-1])
                if verdict:
                    (folder / check.VERDICT).write_text(json.dumps(verdict))
                if check.VERDICT not in args:
                    (folder / "a.dll").write_bytes(b"original")
            if args[:2] == ("release", "upload"):
                outputs.write(Path(args[3]).read_text())

        def inspect(client, sha, path, name):
            client.results[sha] = (name, [], 60)

        with tempfile.TemporaryDirectory() as temp:
            env = dict(VERSION="v1", VT_KEY=key, GH_REPO="o/r", RESTORE="", STAGE="", WITHDRAW="true", ATTACH="true", GITHUB_EVENT_NAME=event,
                       GITHUB_OUTPUT=f"{temp}/out", GITHUB_STEP_SUMMARY=f"{temp}/sum", **extra)
            with patch.dict(os.environ, env), patch.object(check, "gh", side_effect=cli), patch.object(check.VirusTotal, "inspect", inspect):
                try:
                    check.main()
                    error = None
                except ValueError as exc:
                    error = str(exc)
        return calls, outputs.getvalue(), error

    def verdict(self, **changes):
        now = check.datetime.datetime.now(check.datetime.timezone.utc).isoformat()
        return dict(dict(schema=1, tag="v1", scanner="virustotal", checked=now, programs=[],
                         files={"a.dll": "sha256:" + hashlib.sha256(b"original").hexdigest()}), **changes)

    def test_scan_saves_its_verdict(self):
        calls, saved, error = self.run_release(key="k")
        self.assertIsNone(error)
        data = json.loads(saved)
        self.assertEqual(data["files"], self.verdict()["files"])
        self.assertEqual([(p["name"], p["flagged"], p["engines"]) for p in data["programs"]], [("a.dll", [], 60)])

    def test_repo_without_key_needs_a_verdict_about_the_same_files(self):
        calls, saved, error = self.run_release(self.verdict())
        self.assertIsNone(error)
        self.assertFalse(any("--draft=true" in call for call in calls))
        for bad in (None, self.verdict(files={"a.dll": "sha256:other"}), self.verdict(tag="v0")):
            calls, saved, error = self.run_release(bad)
            self.assertIn("No VT_API_KEY", error)
            self.assertIn(("release", "edit", "v1", "--draft=true"), calls)

    def test_with_a_key_only_a_recent_workflow_verdict_is_reused(self):
        reused = lambda *a, **k: not self.run_release(*a, key="k", **k)[1]
        bot = "github-actions[bot]"
        self.assertTrue(reused(self.verdict(), uploader=bot))
        self.assertFalse(reused(self.verdict(), uploader="someone"))
        self.assertFalse(reused(self.verdict(scanner="clamav"), uploader=bot))
        self.assertFalse(reused(self.verdict(checked="2020-01-01T00:00:00+00:00"), uploader=bot))
        self.assertFalse(reused(self.verdict(), uploader=bot, event="workflow_dispatch"))

    def test_a_scanned_release_can_be_scanned_again(self):
        calls, saved, error = self.run_release(self.verdict(scanner="clamav"), key="k", event="workflow_dispatch")
        self.assertIsNone(error)
        data = json.loads(saved)
        self.assertEqual((data["scanner"], data["files"]), ("virustotal", self.verdict()["files"]))

    def test_release_without_files(self):
        self.assertIsNone(self.run_release(assets=False, ALLOW_EMPTY="true")[2])
        calls, _, error = self.run_release(assets=False, key="k")
        self.assertIn("with files", error)
        self.assertNotIn(("release", "edit", "v1", "--draft=true"), calls)

    def test_discord_data(self):
        item = dict(name="release", html_url="https://github.com", draft=False, prerelease=False,
                    body="Highlights\n**Install:**\nInstructions")
        payload = notify.payload(dict(release=item), "test", "release", True)
        self.assertEqual(payload["embeds"][0]["description"], "Highlights")
        self.assertEqual(payload["allowed_mentions"]["parse"], [])
        item["draft"] = True
        self.assertIsNone(notify.payload(dict(release=item), "test", "release"))
