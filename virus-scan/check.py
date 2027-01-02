"""Scan before publication, or recheck an exact GitHub release asset set."""
import concurrent.futures as futures
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid
import zipfile

MIB = 1024**2
API = "https://www.virustotal.com/api/v3"
MAJOR = set("Microsoft|Kaspersky|BitDefender|ESET-NOD32|Avast|AVG|McAfee|McAfee Scanner|Symantec|Sophos|TrendMicro|Malwarebytes|Avira (no cloud)|F-Secure|GData|Emsisoft|DrWeb|Fortinet|CrowdStrike|CrowdStrike Falcon|SentinelOne (Static ML)|Google|Panda|Norton|WithSecure".split("|"))
START = time.monotonic()
VERDICT = "virus-scan.json"  # the release asset every other tool reads, so only this script asks VirusTotal
REUSE_HOURS = 24


def log(message):
    print(f"[{time.monotonic()-START:.1f}s] {message}", flush=True)


def gh(*args, **kwargs):
    return subprocess.run(["gh", *args], check=True, **kwargs)


def release(tag):
    info = json.loads(gh("release", "view", tag, "--json",
                         "databaseId,isDraft,publishedAt,assets,tagName,targetCommitish",
                         stdout=subprocess.PIPE).stdout)
    # The saved verdict is about the other files and may be replaced during a scan.
    info["assets"] = [item for item in info["assets"] if item["name"] != VERDICT]
    if info["tagName"] != tag:
        raise ValueError("Expected a release for the requested tag")
    # Legitimate downloads increment counters while the scan runs.
    for item in info["assets"]:
        item.pop("downloadCount", None)
    info["assets"].sort(key=lambda item: item["name"])
    return info


def saved(tag, release_id, files, key, folder):
    """The verdict attached to the release if it is about exactly these files, else None.

    With a key only a recent VirusTotal verdict uploaded by a workflow counts. Without one the verdict of
    the maintainer's release tool is all there is."""
    assets = json.loads(gh("api", f"repos/{os.environ['GH_REPO']}/releases/{release_id}", stdout=subprocess.PIPE).stdout)["assets"]
    asset = next((item for item in assets if item["name"] == VERDICT), None)
    if not asset:
        return None
    gh("release", "download", tag, "--pattern", VERDICT, "--dir", str(folder))
    data = json.loads((folder / VERDICT).read_text(encoding="utf-8"))
    if data.get("schema") != 1 or data.get("tag") != tag or data.get("files") != files:
        log("The saved verdict is about other files")
        return None
    if key:
        age = datetime.datetime.now(datetime.timezone.utc) - datetime.datetime.fromisoformat(data["checked"])
        if asset["uploader"]["login"] != "github-actions[bot]" or data["scanner"] != "virustotal" \
                or age > datetime.timedelta(hours=REUSE_HOURS):
            return None
    return data


def verdict(tag, engine, files, client):
    """What the scan found, for other tools. Without a VirusTotal result flagged and engines are null."""
    programs = []
    for digest, (_, name) in client.targets.items():
        _, flagged, total = client.results.get(digest, (name, None, None))
        programs.append(dict(name=name, sha256=digest, flagged=flagged, engines=total))
    return dict(schema=1, tag=tag, scanner=engine,
                checked=datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
                files=files, programs=sorted(programs, key=lambda item: item["name"]))


def manifest(folder):
    items = {}
    for path in sorted(folder.iterdir()):
        if path.is_symlink() or not path.is_file() or not re.fullmatch(r"[\w.+-]+", path.name, re.ASCII):
            raise ValueError("Expected a flat directory of ordinary release files")
        if not path.stat().st_size:
            raise ValueError(f"Empty file {path.name}")
        with path.open("rb") as stream:
            items[path.name] = "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()
    if not items:
        raise ValueError("No release files")
    return items


def targets(folder, files, extracted):
    # Extract executable dependencies of large archives or when requested. The output names
    # never depend on a ZIP path. ClamAV also gets the complete original archive.
    unique = {}
    for name, digest in files.items():
        path = folder / name
        if path.suffix.lower() in {".txt", ".md", ".sha256", ".sha512"}:
            continue
        inspect = os.environ.get("INSPECT") == "true"
        large = path.stat().st_size > 200*MIB
        if path.suffix.lower() in {".zip", ".vsix"} and (large or inspect):
            with zipfile.ZipFile(path) as archive:
                binaries = [e for e in archive.infolist() if e.filename.lower().endswith((".exe", ".dll", ".bin"))]
                if inspect:
                    if sum(e.file_size for e in archive.infolist()) > 2048*MIB:
                        raise ValueError("Uncompressed archive exceeds 2 GiB")
                    for entry in archive.infolist():
                        if not entry.is_dir() and entry not in binaries:
                            with archive.open(entry) as data:
                                head = data.read(2)
                                if head == b"MZ" or (head == b"PK" and entry.filename.lower().endswith(".zip")):
                                    binaries.append(entry)
                if sum(e.file_size for e in binaries) > 2048*MIB:
                    raise ValueError("Archive program size exceeds 2 GiB")
                for entry in binaries:
                    target = extracted / uuid.uuid4().hex
                    with archive.open(entry) as source, target.open("xb") as dest:
                        shutil.copyfileobj(source, dest)
                    with target.open("rb") as stream:
                        key = hashlib.file_digest(stream, "sha256").hexdigest()
                    unique.setdefault(key, (target, name + "/" + entry.filename))
                if binaries and large:
                    continue
        unique.setdefault(digest.removeprefix("sha256:"), (path, name))
    if not unique:
        raise ValueError("Nothing to scan")
    return unique


class Throttled(Exception):
    pass


class VirusTotal:
    def __init__(self, key):
        if not key.strip():
            raise ValueError("Missing VirusTotal credential")
        self.key = key
        self.lock = threading.Lock()
        self.next_slot = 0
        self.limit = threading.Event()
        self.deadline = time.monotonic() + 42*60
        self.requests = 0
        self.streak = 0
        self.results = {}
        self.targets = {}

    def request(self, url, body=None, boundary=None):
        headers = {"x-apikey": self.key}
        if boundary:
            headers["Content-Type"] = f"multipart/form-data; boundary={boundary}"
        for attempt in range(6):
            with self.lock:
                if self.limit.is_set():
                    raise Throttled()
                time.sleep(max(0, self.next_slot-time.monotonic()))
                if self.limit.is_set():
                    raise Throttled()
                if time.monotonic() > self.deadline:
                    raise TimeoutError("VirusTotal deadline exceeded")
                self.next_slot = time.monotonic() + 16
                self.requests += 1
            req = urllib.request.Request(url, data=body, headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=120) as response:
                    data = json.load(response)["data"]
                self.streak = 0
                return data
            except urllib.error.HTTPError as exc:
                if exc.code == 429:
                    self.streak += 1
                    log(f"VirusTotal HTTP 429 ({self.streak}/5)")
                    if self.streak >= 5:
                        self.limit.set()
                        raise Throttled() from None
                else:
                    self.streak = 0
                    if exc.code == 404 and url.startswith(API + "/files/") and not body and not url.endswith("upload_url"):
                        return None
                    if exc.code < 500:
                        raise RuntimeError(f"VirusTotal HTTP {exc.code}") from None
                    log(f"VirusTotal HTTP {exc.code}, retry {attempt+1}")
        raise RuntimeError("VirusTotal request retries exhausted")

    def submit(self, path):
        size = path.stat().st_size
        if size > 650_000_000:
            raise ValueError("Package exceeds VirusTotal upload limit")
        url = self.request(API+"/files/upload_url") if size > 32*MIB else API+"/files"
        if not url.startswith("https://"):
            raise ValueError("Expected HTTPS upload")
        boundary = uuid.uuid4().hex
        data = (f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{path.name}"\r\n'
                'Content-Type: application/octet-stream\r\n\r\n').encode()
        self.request(url, data+path.read_bytes()+f"\r\n--{boundary}--\r\n".encode(), boundary)

    def inspect(self, digest, path, name):
        log(f"Checking {name!r} ({path.stat().st_size:,} bytes)")
        sent = False
        while True:
            report = self.request(API+"/files/"+digest)
            if report is None and not sent:
                log(f"Submitting {name!r} ({path.stat().st_size:,} bytes)")
                self.submit(path)
                sent = True
                continue
            results = report["attributes"].get("last_analysis_results", {}) if report else {}
            flags = {engine for engine, r in results.items() if r["category"] in ("malicious", "suspicious")}
            total = len(flags) + sum(r["category"] in ("undetected", "harmless") for r in results.values())
            log(f"{name!r} — {len(flags)}/{total} flagged {sorted(flags)} https://www.virustotal.com/gui/file/{digest}")
            if flags & MAJOR or len(flags) >= 3:
                raise ValueError(f"Blocking detection for {name!r} by {sorted(flags)}")
            if total >= 30:
                self.results[digest] = (name, sorted(flags), total)
                return
            if time.monotonic() >= self.deadline:
                raise TimeoutError(f"Incomplete report for {name!r}")


def clamav(folder):
    image = "clamav/clamav:stable"
    db = "sp-signatures-" + uuid.uuid4().hex
    base = ["docker", "run", "--rm", "--security-opt=no-new-privileges"]
    subprocess.run(["docker", "volume", "create", db], check=True)
    try:
        volume = db + ":/var/lib/clamav"
        subprocess.run([*base, "-v", volume, "--entrypoint", "freshclam", image], check=True, timeout=300)
        subprocess.run([*base, "--network=none", "-v", volume+":ro",
                        "--mount", f"type=bind,source={folder},target=/scan,readonly",
                        "--entrypoint", "clamscan", image, "-ri", "--max-filesize=1024M",
                        "--max-scansize=2048M", "--alert-exceeds-max=yes", "/scan"], check=True, timeout=600)
    finally:
        subprocess.run(["docker", "volume", "rm", db], check=True)


def scan(client, folder, files, fallback):
    log("Finding unique scanner targets")
    extra = folder.parent / "programs"
    extra.mkdir()
    todo = client.targets = targets(folder, files, extra)
    log(f"{len(files)} assets, {len(todo)} unique targets")
    # Join every in-flight request. A rate limit must never mask another failure.
    limited = False
    with futures.ThreadPoolExecutor(4) as pool:
        tasks = [pool.submit(client.inspect, sha, path, name) for sha, (path, name) in todo.items()]
        for task in futures.as_completed(tasks):
            try:
                task.result()
            except Throttled:
                limited = True
            except Exception:
                for pending in tasks:
                    pending.cancel()
                client.limit.set()
                raise
    if limited:
        if fallback != "clamav":
            raise Throttled("VirusTotal rate limited the scan")
        print("::warning::Persistent VirusTotal 429 responses. Checking all files with ClamAV.", flush=True)
        clamav(folder.parent)
        return "clamav"
    return "virustotal"


def output(files, found):
    with open(os.environ["GITHUB_OUTPUT"], "a") as out:
        print("digests="+json.dumps(files, separators=(",", ":")), file=out)
        print("scanner="+found["scanner"], file=out)
        print("verdict="+json.dumps(found, separators=(",", ":")), file=out)


def main():
    env = os.environ
    tag = env["VERSION"]
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._+-]*", tag):
        raise ValueError("Invalid version tag")
    local = env.get("STAGE")
    restore = env.get("RESTORE") == "true"
    withdraw = env.get("WITHDRAW") == "true"
    if (local and (restore or withdraw)) or (restore and withdraw):
        raise ValueError("Invalid release mode")
    key = env.pop("VT_KEY")
    snapshot = None
    with tempfile.TemporaryDirectory() as work:
        folder = Path(work) / "packages"
        folder.mkdir()
        if local:
            root = Path(env["GITHUB_WORKSPACE"]).resolve()
            source = Path(local).resolve(strict=True)
            if root not in source.parents:
                raise ValueError("Use a dedicated workspace subdirectory")
            before = manifest(source)
            for name in before:
                shutil.copyfile(source / name, folder / name)
        else:
            snapshot = release(tag)
            if restore and not (snapshot["isDraft"] and snapshot["publishedAt"] and env["GITHUB_EVENT_NAME"] == "workflow_dispatch"):
                raise ValueError("Restore requires a previously published draft and a manual run")
            before = {item["name"]: item["digest"] for item in snapshot["assets"]}
            if not before:
                if env.get("ALLOW_EMPTY") != "true":
                    raise ValueError("Expected a release with files")
                log(f"{tag} has no files, nothing to scan")
                return
        try:
            # A manual run always scans again when it can.
            if snapshot and not restore and (not key or env["GITHUB_EVENT_NAME"] == "release"):
                found = saved(tag, snapshot["databaseId"], before, key, Path(work))
                if found:
                    summary = f"{tag} passed with {found['scanner']} on {found['checked']} · {len(before)} assets · saved verdict"
                    log(summary)
                    with open(env["GITHUB_STEP_SUMMARY"], "a") as out:
                        print(summary, file=out)
                    output(before, found)
                    return
                if not key:
                    raise ValueError(f"No VT_API_KEY here and no {VERDICT} about these files")
            client = VirusTotal(key)
            if snapshot:
                log(f"Downloading {len(before)} assets for {tag}")
                gh("release", "download", tag, "--dir", str(folder))
                # An earlier verdict is on the release too. It is not one of the files it speaks about.
                (folder / VERDICT).unlink(missing_ok=True)
            if manifest(folder) != before:
                raise ValueError("Asset digests did not match")
            engine = scan(client, folder, before, env.get("ON_LIMIT"))
            if manifest(folder) != before or (local and manifest(source) != before):
                raise ValueError("Files changed during scan")
            if snapshot and snapshot != release(tag):
                raise ValueError("Release changed during scan")
        except Exception:
            if withdraw and not snapshot["isDraft"] and release(tag)["databaseId"] == snapshot["databaseId"]:
                gh("release", "edit", tag, "--draft=true")
            raise
        found = verdict(tag, engine, before, client)
        if env.get("ATTACH") == "true" and snapshot:
            path = Path(work) / VERDICT
            path.write_text(json.dumps(found, indent=1), encoding="utf-8")
            gh("release", "upload", tag, str(path), "--clobber")
        if restore:
            gh("release", "edit", tag, "--draft=false")
        summary = f"{tag} passed with {engine} · {len(before)} assets · {client.requests} VirusTotal requests"
        log(summary)
        with open(env["GITHUB_STEP_SUMMARY"], "a") as out:
            print(summary, file=out)
            if client.results:
                print("\n| File | Flagged / engines |\n|---|---|", file=out)
                for digest, (name, flagged, total) in sorted(client.results.items()):
                    safe = re.sub(r"[^a-zA-Z0-9_./+ -]", "_", name)
                    print(f"| `{safe}` | [{len(flagged)} / {total}](https://www.virustotal.com/gui/file/{digest}) |", file=out)
        output(before, found)


if __name__ == "__main__":
    main()
