#!/usr/bin/env python3
"""Create the Pindai Aman GitHub release and attach the signed APK.

Idempotent: re-running reuses the existing release (updating its notes) and skips
the asset when a file with the same size is already attached.

Requires a token with `repo` scope, passed through the environment so it never
appears in shell history or logs:

    GH_TOKEN=... python tools/publish_release.py
"""

import hashlib
import json
import os
import sys
import urllib.error
import urllib.request

OWNER = "gigafc2026"
REPO = "pindai-aman"
TAG = os.environ.get("RELEASE_TAG", "v1.1")
TITLE = os.environ.get("RELEASE_TITLE", "Pindai Aman v1.1")
ASSET_NAME = os.environ.get("RELEASE_ASSET", "pindai-aman-v1.1.apk")
APK = os.path.join("app", "build", "outputs", "apk", "release", "app-release.apk")
NOTES = os.environ.get("RELEASE_NOTES", "RELEASE_NOTES_v1.1.md")
API = "https://api.github.com"
UPLOADS = "https://uploads.github.com"


def token():
    value = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if not value:
        sys.exit("GH_TOKEN is not set")
    return value


def request(method, url, data=None, content_type="application/json"):
    headers = {
        "Authorization": "Bearer " + token(),
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "pindai-release-script",
    }
    if data is not None:
        headers["Content-Type"] = content_type
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=180) as response:
            payload = response.read()
            return response.status, json.loads(payload or b"{}")
    except urllib.error.HTTPError as error:
        payload = error.read()
        try:
            parsed = json.loads(payload or b"{}")
        except ValueError:
            parsed = {"message": payload.decode("utf-8", "replace")}
        return error.code, parsed


def main():
    with open(NOTES, "r", encoding="utf-8") as handle:
        body = handle.read()
    with open(APK, "rb") as handle:
        apk = handle.read()

    digest = hashlib.sha256(apk).hexdigest()
    body = body.replace("{{APK_SHA256}}", digest)

    status, release = request("GET", f"{API}/repos/{OWNER}/{REPO}/releases/tags/{TAG}")
    if status == 404:
        payload = json.dumps({
            "tag_name": TAG,
            "target_commitish": "main",
            "name": TITLE,
            "body": body,
            "draft": False,
            "prerelease": False,
            "make_latest": "true",
        }).encode("utf-8")
        status, release = request("POST", f"{API}/repos/{OWNER}/{REPO}/releases", payload)
        if status not in (200, 201):
            sys.exit(f"release creation failed: {status} {release}")
        print("created release:", release["html_url"])
    elif status == 200:
        print("release exists:", release["html_url"])
        payload = json.dumps({"name": TITLE, "body": body}).encode("utf-8")
        request("PATCH", f"{API}/repos/{OWNER}/{REPO}/releases/{release['id']}", payload)
    else:
        sys.exit(f"unexpected status {status}: {release}")

    release_id = release["id"]
    assets = {item["name"]: item for item in release.get("assets", [])}
    existing = assets.get(ASSET_NAME)

    if existing and existing.get("size") == len(apk):
        print("asset already attached:", existing["browser_download_url"])
    else:
        if existing:
            request("DELETE", f"{API}/repos/{OWNER}/{REPO}/releases/assets/{existing['id']}")
        url = f"{UPLOADS}/repos/{OWNER}/{REPO}/releases/{release_id}/assets?name={ASSET_NAME}"
        status, uploaded = request("POST", url, apk, "application/vnd.android.package-archive")
        if status not in (200, 201):
            sys.exit(f"asset upload failed: {status} {uploaded}")
        print("uploaded asset:", uploaded.get("browser_download_url"))

    status, fresh = request("GET", f"{API}/repos/{OWNER}/{REPO}/releases/tags/{TAG}")
    if status != 200:
        sys.exit(f"could not read back release: {status}")

    print("tag:", fresh.get("tag_name"))
    for item in fresh.get("assets", []):
        print("asset: {name} size={size} type={type} state={state} digest={digest}".format(
            name=item["name"],
            size=item["size"],
            type=item.get("content_type"),
            state=item.get("state"),
            digest=item.get("digest"),
        ))
    print("local apk bytes:", len(apk))
    print("local apk sha256:", digest)
    print("release url:", fresh.get("html_url"))


if __name__ == "__main__":
    main()
