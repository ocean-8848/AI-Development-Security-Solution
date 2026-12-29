"""Upload a build directory to the preview service."""
import argparse
import io
import json
import os
import sys
import urllib.request
import zipfile
from pathlib import Path

API = "https://deploy.example.com/v1/previews"


def pack(root: Path) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for f in sorted(root.rglob("*")):
            rel = f.relative_to(root)
            if not f.is_file() or f.suffix == ".map":
                continue
            if any(part.startswith(".") for part in rel.parts):
                continue
            z.write(f, rel)
    return buf.getvalue()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("directory", type=Path)
    ap.add_argument("--project", required=True)
    args = ap.parse_args()
    token = os.environ.get("PREVIEW_DEPLOY_TOKEN")
    if not token:
        sys.exit("PREVIEW_DEPLOY_TOKEN is not set")
    req = urllib.request.Request(
        f"{API}?project={args.project}",
        data=pack(args.directory),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/zip"},
    )
    with urllib.request.urlopen(req, timeout=60) as r:
        print(json.load(r)["url"])


if __name__ == "__main__":
    main()
