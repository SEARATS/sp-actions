import json
import os
from pathlib import Path
import re
import subprocess
import urllib.request


def payload(event, repo, kind, compact=False):
    author = event.get("sender", {})
    color = 38912
    body = ""
    if kind == "release":
        item = event["release"]
        if item["draft"] or item["prerelease"]:
            return
        title = item["name"] or item["tag_name"]
        body = (item.get("body") or "").strip()
        if compact:
            checksums = "**Checksums and virus scans**" in body
            body = re.split(r"(?m)^\*\*(?:Install:|Checksums and virus scans)\*\*", body)[0].strip()
            if checksums:
                body += "\n\n[Checksums and VirusTotal results](" + item["html_url"] + ")"
        if not body:
            return
        if len(body) > 3900:
            body = body[:3900] + "\n\n[More on GitHub](" + item["html_url"] + ")"
    elif kind == "phase":
        item = event["issue"]
        title = "Build phase complete · " + item["title"]
        author = None
    elif kind == "feed":
        pr = "pull_request" in event
        item = event["pull_request" if pr else "issue"]
        label = "Pull request" if pr else "Issue"
        color = color if pr else 15426592
        title = f"{label} opened: #{item['number']} {item['title']}"
    else:
        raise ValueError("Unknown notification type")
    card = {"title": f"[{repo}] {title}"[:256], "url": item["html_url"], "color": color}
    if author:
        card["author"] = {"name": author["login"], "icon_url": author["avatar_url"]}
    if body:
        card["description"] = body[:4096]
    return {"username": "GitHub", "allowed_mentions": {"parse": []}, "embeds": [card]}


if __name__ == "__main__":
    env = os.environ
    hook = env.pop("HOOK")
    event = json.loads(Path(env["GITHUB_EVENT_PATH"]).read_text(encoding="utf8"))
    if env["KIND"] == "release" and env["GITHUB_EVENT_NAME"] == "workflow_dispatch":
        tag = env["VERSION"]
        if not re.fullmatch(r"[\w][\w.+-]*", tag):
            raise ValueError("Expected an existing release tag")
        event["release"] = json.loads(subprocess.check_output(
            ["gh", "api", f"repos/{env['GH_REPO']}/releases/tags/{tag}"]))
    message = payload(event, env["GH_REPO"], env["KIND"], env["COMPACT"] == "true")
    if message:
        if not hook.startswith("https://"):
            raise ValueError("Missing HTTPS webhook")
        req = urllib.request.Request(hook, json.dumps(message).encode(), {"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=20):
                print("Notification sent")
        except OSError:
            raise RuntimeError("Discord notification failed") from None
