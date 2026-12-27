"""Publish only the static playground and its Vercel configuration."""

import argparse
import base64
import http.client
import json
from pathlib import Path
import re
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
ENV = Path("/Users/apple/Desktop/my git/.env")
PROJECT = "shroudkey-playground"


def read_token():
    for line in ENV.read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(
            r"""\s*(?:export\s+)?VERCEL_TOKEN\s*=\s*(['"]?)([^'"\s#]+)\1\s*(?:#.*)?""",
            line,
        )
        if match:
            return match[2]
    sys.exit("VERCEL_TOKEN missing in the configured .env file.")


def deployment():
    files = []
    public = ROOT / "public"
    if public.is_symlink():
        sys.exit("Refusing a symlinked public directory.")
    for path in [ROOT / "vercel.json", *sorted(public.rglob("*"))]:
        if path.is_symlink() or any(
            p.startswith(".") for p in path.relative_to(ROOT).parts
        ):
            sys.exit("Refusing to upload hidden or linked files.")
        if path.is_dir():
            continue
        if path.suffix not in {
            ".json",
            ".html",
            ".woff2",
            ".js",
            ".css",
            ".txt",
            ".svg",
        }:
            sys.exit("Unexpected file type in public directory.")
        files.append(
            {
                "file": path.relative_to(ROOT).as_posix(),
                "encoding": "base64",
                "data": base64.b64encode(path.read_bytes()).decode("ascii"),
            }
        )
    if not (public / "main.js").stat().st_size:
        sys.exit("Build the playground bundle first.")
    return {
        "name": PROJECT,
        "target": "production",
        "files": files,
        "projectSettings": {"framework": None, "outputDirectory": "public"},
    }


def request(token, endpoint, payload=None):
    # No redirects, subprocess arguments, verbose HTTP logging or response-body diagnostics.
    conn = http.client.HTTPSConnection("api.vercel.com", timeout=45)
    try:
        conn.request(
            "POST" if payload else "GET",
            endpoint,
            json.dumps(payload) if payload else None,
            {"Authorization": "Bearer " + token, "Content-Type": "application/json"},
        )
        response = conn.getresponse()
        if response.status // 100 != 2:
            sys.exit(f"Vercel returned HTTP {response.status}.")
        return json.load(response)
    finally:
        conn.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    payload = deployment()
    if args.dry_run:
        print(PROJECT, *[f["file"] for f in payload["files"]], sep="\n")
        return
    token = read_token()
    result = request(token, "/v13/deployments", payload)
    identifier = result["id"]
    if not re.fullmatch(r"[a-zA-Z0-9_-]+", identifier):
        sys.exit("Invalid deployment identifier.")
    for _ in range(60):
        state = result.get("readyState")
        if state == "READY":
            url = result["url"]
            if not re.fullmatch(r"[A-Za-z0-9.-]+\.vercel\.app", url) or token in url:
                sys.exit("Ready. Check the production URL in Vercel.")
            print("https://" + url)
            return
        if state in {"ERROR", "CANCELED"}:
            sys.exit("Deployment unsuccessful. Check the Vercel project logs.")
        time.sleep(3)
        result = request(token, "/v13/deployments/" + identifier)
    sys.exit("Deployment still pending. Check the Vercel project.")


if __name__ == "__main__":
    try:
        main()
    except OSError as exc:
        sys.exit(f"Deployment I/O failed ({type(exc).__name__}, errno {exc.errno}).")
    except Exception as exc:
        sys.exit(f"Deployment failed ({type(exc).__name__}).")
