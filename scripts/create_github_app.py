"""Register the GitHub App from github-app/manifest.json (manifest flow) and store its credentials.

    uv run python scripts/create_github_app.py --base-url https://review.example.eu [--org my-org]

Opens a local page that POSTs the manifest to GitHub; after you confirm on github.com, GitHub redirects back
with a one-time code that this script exchanges for the app id, slug, webhook secret and private key
(POST /app-manifests/{code}/conversions). Credentials are written to ./secrets/ with 0600 permissions -
move them to your secret store (Coolify environment variables) and delete the files.
"""

from __future__ import annotations

import argparse
import html
import json
import os
import secrets
import sys
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import httpx

ROOT = Path(__file__).resolve().parents[1]
PLACEHOLDER = "https://REPLACE_WITH_PUBLIC_BASE_URL"


def build_manifest(base_url: str, port: int) -> dict:
    manifest = json.loads((ROOT / "github-app/manifest.json").read_text())
    base = base_url.rstrip("/")
    manifest["hook_attributes"]["url"] = f"{base}/webhooks/github"
    # The homepage must be public: the dashboard unless the manifest names another page.
    manifest["url"] = (manifest.get("url") or f"{PLACEHOLDER}/").replace(PLACEHOLDER, base)
    manifest["redirect_url"] = f"http://localhost:{port}/callback"
    return manifest


def form_page(manifest: dict, state: str, org: str | None) -> bytes:
    target = (
        f"https://github.com/organizations/{org}/settings/apps/new" if org else "https://github.com/settings/apps/new"
    )
    value = html.escape(json.dumps(manifest), quote=True)
    return f"""<!doctype html><html><body onload="document.forms[0].submit()">
<form action="{target}?state={state}" method="post"><input type="hidden" name="manifest" value="{value}">
<noscript><button type="submit">Create GitHub App</button></noscript></form></body></html>""".encode()


def exchange(code: str) -> dict:
    response = httpx.post(
        f"https://api.github.com/app-manifests/{code}/conversions",
        headers={"Accept": "application/vnd.github+json"},
        timeout=30,
    )
    response.raise_for_status()
    return response.json()


def store(credentials: dict, out_dir: Path) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    pem = out_dir / "github-app.private-key.pem"
    env = out_dir / "github-app.env"
    pem.write_text(credentials["pem"])
    env.write_text(
        f"PRREVIEW_GITHUB_APP_ID={credentials['id']}\n"
        f"PRREVIEW_GITHUB_APP_SLUG={credentials['slug']}\n"
        f"PRREVIEW_GITHUB_WEBHOOK_SECRET={credentials['webhook_secret']}\n"
        f"PRREVIEW_GITHUB_PRIVATE_KEY_PATH={pem}\n"
    )
    for path in (pem, env):
        os.chmod(path, 0o600)
    return [pem, env]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base-url", required=True, help="public URL of the api, e.g. https://review.example.eu")
    parser.add_argument("--org", default=None, help="create the app under this organisation")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--out", type=Path, default=ROOT / "secrets")
    args = parser.parse_args(argv)
    state = secrets.token_urlsafe(16)
    manifest = build_manifest(args.base_url, args.port)
    result: dict = {}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path == "/":
                body = form_page(manifest, state, args.org)
            elif parsed.path == "/callback":
                query = parse_qs(parsed.query)
                if query.get("state", [""])[0] != state or "code" not in query:
                    self.send_error(400, "state mismatch")
                    return
                credentials = exchange(query["code"][0])
                result["files"] = store(credentials, args.out)
                result["slug"] = credentials["slug"]
                body = f"<p>Created GitHub App <b>{html.escape(credentials['slug'])}</b>. You can close this tab.</p>".encode()
            else:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_: object) -> None:
            return

    server = HTTPServer(("127.0.0.1", args.port), Handler)
    url = f"http://localhost:{args.port}/"
    print(f"Open {url} to create the app (opening a browser)...")
    webbrowser.open(url)
    while "files" not in result:
        server.handle_request()
    print(f"App '{result['slug']}' created. Credentials written to: {', '.join(str(p) for p in result['files'])}")
    print("Next: install the app on a repository and allow-list the account (prreview allowlist <account>).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
