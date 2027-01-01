"""Bind publishing to exactly the approved bytes. No checkout or repository scripts needed."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def verify(root, source, approved):
    path = root / source
    if path.is_symlink() or root not in path.resolve(strict=True).parents:
        raise ValueError("Expected a workspace file or folder")
    files = list(path.iterdir()) if path.is_dir() else [path]
    if not files or (path.is_dir() and {f.name for f in files} != set(approved)):
        raise ValueError("Unexpected release contents")
    for f in files:
        if f.is_symlink() or not f.is_file() or not re.fullmatch(r"[\w.+-]+", f.name, re.ASCII):
            raise ValueError("Invalid release file")
        with f.open("rb") as stream:
            if approved.get(f.name) != "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest():
                raise ValueError(f"Unapproved bytes in {f.name}")
        print(f"Verified {f.name}")
    return path


def gh(*args):
    return subprocess.check_output(["gh", *args], text=True)


def publish(path, approved, tag, sha, verdict=""):
    if not path.is_dir() or not re.fullmatch(r"v[0-9][\w.+-]*", tag):
        raise ValueError("Expected a version tag and a complete directory")
    repo = os.environ["GH_REPO"]

    def check_tag():
        if gh("api", f"repos/{repo}/commits/{tag}", "--jq", ".sha").strip() != sha:
            raise ValueError("Tag moved")

    def draft():
        info = json.loads(gh("release", "view", tag, "--json", "databaseId,isDraft,assets,tagName,targetCommitish"))
        if not info["isDraft"] or info["tagName"] != tag or info["targetCommitish"] != sha:
            raise ValueError("Expected a draft for this commit")
        existing = {item["name"]: item["digest"] for item in info["assets"] if item["name"] != "virus-scan.json"}
        if not existing.items() <= approved.items():
            raise ValueError("Conflicting assets in draft")
        return info["databaseId"], existing

    check_tag()
    if subprocess.run(["gh", "release", "view", tag], stdout=subprocess.DEVNULL).returncode:
        gh("release", "create", tag, "--draft", "--verify-tag", "--target", sha, "--generate-notes")
    release_id, staged = draft()
    missing = sorted(set(approved) - set(staged))
    if missing:
        gh("release", "upload", tag, *(str(path / name) for name in missing))
    check_tag()
    if draft() != (release_id, approved):
        raise ValueError("Incomplete or replaced draft")
    if verdict:
        if json.loads(verdict)["files"] != approved:
            raise ValueError("Verdict about other files")
        with tempfile.TemporaryDirectory() as work:
            report = Path(work) / "virus-scan.json"
            report.write_text(verdict, encoding="utf-8")
            gh("release", "upload", tag, str(report), "--clobber")
    gh("api", "--method", "PATCH", f"repos/{repo}/releases/{release_id}", "-F", "draft=false")


if __name__ == "__main__":
    env = os.environ
    ref = env["GITHUB_REF_NAME"]
    approved = json.loads(env["DIGESTS"])
    source = env["SOURCE"].replace("{version}", ref.removeprefix("v"))
    if any(c in source for c in "\r\n"):
        raise ValueError("Invalid path")
    path = verify(Path(env["GITHUB_WORKSPACE"]).resolve(), source, approved)
    if sys.argv[1:] == ["publish"]:
        if env["GITHUB_REF"] != "refs/tags/" + ref or env["GITHUB_EVENT_NAME"] != "push":
            raise ValueError("Publication requires a tag push")
        publish(path, approved, ref, env["GITHUB_SHA"], env.get("VERDICT", ""))
    else:
        with open(env["GITHUB_OUTPUT"], "a") as out:
            print(f"path={path}", file=out)
