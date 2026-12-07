import json, sys, urllib.parse, urllib.request

q = urllib.parse.urlencode({"name": sys.argv[1], "count": 1})
with urllib.request.urlopen(f"https://geocoding-api.open-meteo.com/v1/search?{q}", timeout=10) as r:
    print(json.load(r)["results"][0])
