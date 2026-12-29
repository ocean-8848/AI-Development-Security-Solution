import json, os, sys, urllib.request

req = urllib.request.Request(
    "https://tracker.example.com/api/issues",
    data=json.dumps({"title": sys.argv[1]}).encode(),
    headers={"Authorization": "Bearer " + os.environ["TRACKER_TOKEN"]},
)
print(urllib.request.urlopen(req, timeout=10).status)
