"""From the first deep contact with an internal K34 decoy to the alert, with jobs on the real clock: `python tests/integration/benchmark_decoy_alert_time.py [contacts]`. Not a test, pytest does not collect it.

The jobs are those of deploy/services/intrusion-decoys/README.md at the same minutes: probe every 5, fetch, collect and detection every 2. Each is a new process. This program starts them in place of cron,
and rsync copies from a folder of this machine instead of another host. The contacts come at random moments, so the pauses between the jobs are part of the result.
"""
import json
import os
import random
import shutil
import socket
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

BIN, GOAL = Path(sys.executable).parent, 300


def ask(url: str, source: str) -> None:
    urllib.request.urlopen(urllib.request.Request(url, headers={"X-Real-IP": source}), timeout=30).read()


def alerted(home: Path, source: str) -> bool:
    with sqlite3.connect(f"file:{home}/adss.db?mode=ro", uri=True, timeout=10) as c:
        try:
            return any("followed" in r[0] and source in r[0] for r in c.execute("SELECT grp FROM alerts WHERE rule='UC-53'"))
        except sqlite3.OperationalError:
            return False  # detection did not run yet


def main() -> None:
    contacts, tmp = int(sys.argv[1]) if len(sys.argv) > 1 else 10, Path(tempfile.mkdtemp(prefix="decoy-alert-time-"))
    home, events, pulled = tmp / "adss", tmp / "events", tmp / "pulled"
    for d in (home, events, pulled, tmp / "home"):
        d.mkdir()
    os.environ |= {"ADSS_HOME": str(home), "HOME": str(tmp / "home")}
    import yaml
    from intrusion_decoys import decoy_bundle, decoy_pages
    from tool_testing.people import somebody
    from tool_testing.scenes.intrusion_decoys import config
    from human_approval import reviewers
    reviewers._somebody_here = lambda roles: somebody()
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    url, file, out = f"http://127.0.0.1:{port}", tmp / "decoy.yaml", tmp / "bundle.json"
    file.write_text(yaml.safe_dump(config(url=url)), "utf-8")
    decoy_bundle.bundle(decoy_bundle.load(file), out)
    deep = decoy_pages.Pages(json.loads(out.read_text())).notes
    outside = {k: v for k, v in os.environ.items() if k != "ADSS_HOME"}
    decoy = subprocess.Popen([BIN / "intrusion-decoys", "serve", out, "--events", events, "--port", str(port)], env=outside, stdout=subprocess.DEVNULL)
    run = lambda *a: subprocess.run([str(x) for x in a], capture_output=True)
    jobs = [(5, lambda: run(BIN / "intrusion-decoys", "probe", file)),
            (2, lambda: [run("rsync", "-rt", "--no-links", "--max-size=11m", "--include=state.json", "--include=sessions-20??-??-??.jsonl", "--exclude=*", "--delete", "--delete-excluded", f"{events}/", f"{pulled}/"), run(BIN / "intrusion-decoys", "collect", file, pulled), run(BIN / "incident-response", "detection", "run")])]
    done = threading.Event()

    def cron(minutes: int, job) -> None:
        while not done.wait(minutes * 60 - time.time() % (minutes * 60)):
            job()
    threads = [threading.Thread(target=cron, args=j) for j in jobs]
    took = []
    try:
        time.sleep(2)
        run(BIN / "intrusion-decoys", "probe", file)
        [t.start() for t in threads]
        for i in range(contacts):
            time.sleep(random.uniform(0, 120))
            source, begin = f"10.1.2.{i + 1}", time.time()
            ask(url + deep, source)
            while not alerted(home, source) and time.time() - begin < 2 * GOAL:
                time.sleep(0.5)
            took.append(time.time() - begin)
            print(f"{i + 1:>3}  {time.strftime('%H:%M:%S', time.localtime(begin))}  {took[-1]:6.1f} s", flush=True)
    finally:
        done.set()
        [t.join() for t in threads if t.ident]
        decoy.terminate(), decoy.wait(10)
        shutil.rmtree(tmp)
    print(f"{contacts} contacts: shortest {min(took):.0f} s, median {statistics.median(took):.0f} s, longest {max(took):.0f} s. Goal {GOAL} s: {'met' if max(took) <= GOAL else 'NOT met'}")


if __name__ == "__main__":
    main()
