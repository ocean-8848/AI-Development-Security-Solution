"""Start a rollout. Prints a plan unless --apply is given."""
import argparse
import json
import os
import sys
import urllib.request

API = "https://deploy.example.com/v1/releases"


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--service", required=True)
    p.add_argument("--tag", required=True)
    p.add_argument("--env", choices=["staging", "production"], required=True)
    p.add_argument("--apply", action="store_true")
    a = p.parse_args()
    body = {"service": a.service, "tag": a.tag, "environment": a.env}
    print("Plan:", json.dumps(body))
    if not a.apply:
        return
    token = os.environ.get("DEPLOY_TOKEN")
    if not token:
        sys.exit("DEPLOY_TOKEN is not set")
    req = urllib.request.Request(
        API,
        data=json.dumps(body).encode(),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=30) as r:
        out = json.load(r)
    print("Release:", out["id"], out["status_url"])


if __name__ == "__main__":
    main()
