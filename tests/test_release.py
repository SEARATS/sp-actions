import hashlib
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / name) for name in ("verify-release", "package-mod")]
import verify
import package


class Distribution(unittest.TestCase):
    def test_only_selected_files_are_packaged_and_verified(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()
            (root / "Mod.dll").write_bytes(b"fixture")
            (root / "Seapower-Scripts.dll").write_bytes(b"private")
            (root / "_info.ini").write_text("metadata")
            with self.assertRaises(ValueError):
                package.package(root, "Bad", "Mod.dll", "Seapower-Scripts.dll", "")
            path = root / package.package(root, "Example", "Mod.dll", "_info.ini", "a"*64)
            with zipfile.ZipFile(path) as z:
                self.assertEqual(set(z.namelist()), {"Mod.dll", "_info.ini", "keel.ini"})
                self.assertIn(b"sha256:" + b"a"*64, z.read("keel.ini"))
            approved = {path.name: "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()}
            verify.verify(root, "release", approved)
            (path.parent / "extra").touch()
            with self.assertRaises(ValueError):
                verify.verify(root, "release", approved)
            path.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                verify.verify(root, path, approved)

    def test_publication_checks_remote_bytes_and_draft_identity(self):
        with patch.dict(verify.os.environ, GH_REPO="example/mod"), patch.object(verify.subprocess, "run") as cli, patch.object(verify, "gh") as gh:
            cli.return_value.returncode = 0
            draft = '{"isDraft":true,"targetCommitish":"sha","tagName":"v1","databaseId":1,"assets":[]}'
            ready = draft.replace("[]", '[{"name":"mod.zip","digest":"checked"}]')
            for result in (draft, ready.replace("checked", "changed"), ready.replace(":1,", ":2,")):
                gh.side_effect = ["sha", draft, "", "sha", result]
                with self.assertRaises(ValueError):
                    verify.publish(ROOT, {"mod.zip":"checked"}, "v1", "sha")
            gh.side_effect = ["sha", draft, "", "sha", ready, ""]
            verify.publish(ROOT, {"mod.zip":"checked"}, "v1", "sha")
            self.assertIn("draft=false", gh.call_args.args)
