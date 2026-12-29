"""K34 from the decoy to the alert, over the tools and in the container of deploy/services/intrusion-decoys."""
import json
import os
import pwd
import re
import shlex
import shutil
import subprocess
import time
import uuid
from pathlib import Path

import h11
import pytest
import yaml

from human_approval import reviewers
from incident_response import containment
from inspection_runtime.state_store import db
from intrusion_decoys import decoy_service
from tool_testing.commands import start
from tool_testing.containers import docker
from tool_testing.people import somebody
from tool_testing.places import TOOLS
from tool_testing.scenes.intrusion_decoys import Scene

DEPLOY = TOOLS / "deploy/services/intrusion-decoys"


@pytest.fixture
def scene(tmp_path):
    return Scene(tmp_path / "s", time.time())


# ---------- to the alert ----------

def alerts(scene, capsys) -> list[dict]:
    scene.ask(scene.bundle["probe"], pause=0)
    scene.decoy.counts.dirty = True
    scene.decoy.tick()
    assert start("intrusion-decoys", "collect", scene.file, scene.events) == 1
    start("incident-response", "detection", "run")
    capsys.readouterr()
    with db() as c:
        return [dict(r) for r in c.execute("SELECT * FROM alerts") if "paper-room" in str(dict(r))]


def test_contact_reaches_an_alert_with_a_playbook(scene, capsys):
    scene.ask(pause=0), scene.ask(scene.pages.notes, pause=0)
    found = alerts(scene, capsys)
    assert {a["severity"].lower() for a in found} == {"medium", "high"}
    high = next(a for a in found if a["severity"].lower() == "high")
    assert "contain-intruder" in str(high) and "10.1.2.3" in str(high)


def test_from_a_contact_to_a_closed_alert(scene, person, monkeypatch):
    """Each step as its own command: contact, collect, detection, plan, containment. The case is contained only after the host and the real keys nearby."""
    monkeypatch.setattr(reviewers, "login", lambda who: reviewers.get(who))
    sec = somebody()
    scene.ask(pause=0), scene.ask(scene.pages.notes, pause=0), scene.collect()
    person("incident-response", "detection", "run")
    with db() as c:
        found = {r["rule"]: r["id"] for r in c.execute("SELECT id, rule FROM alerts")}
    assert set(found) == {"UC-53", "UC-54"}
    code, plan = person("incident-response", "containment", "plan", found["UC-53"])
    assert code == 0 and "来源 10.1.2.3" in plan and "诱饵 paper-room 附近" in plan and plan.count("【必要止损】") == 2 and "不连接、不扫描、不反击来源" in plan and "告警中没有" not in plan
    code, out = person("incident-response", "containment", "run", found["UC-53"], "--by", sec)
    assert code == 1 and "止损没有完成" in out
    for step, want in ((4, 1), (5, 0)):
        code, out = person("incident-response", "containment", "done", containment.listing()[0]["id"], step, "--by", sec, "--note", "已隔离，确认断开")
        assert code == want, out


def test_the_review_names_a_report_that_can_be_run(scene, person):
    scene.ask(pause=0), scene.collect()
    person("incident-response", "detection", "run")
    with db() as c:
        alert = c.execute("SELECT id FROM alerts WHERE rule='UC-54'").fetchone()["id"]
    _, plan = person("incident-response", "containment", "plan", alert)
    command = re.search(r"intrusion-decoys report [\w-]+", plan)
    assert command, plan
    code, report = person(*command[0].split())
    assert code == 0 and "10.1.2.3" in report


def test_a_decoy_credential_in_the_log_of_a_real_system_is_critical(tmp_path, person):
    """The way of the quarterly test of CLD-21: use it once on an own system, look into the log of that system."""
    _, out = person("intrusion-decoys", "credentials", "issue", "--kind", "gateway-key", "--prefix", "ppr_", "--host", "gw.firm.test", "--where", "git:repo/.env.old", "--purpose", "x", "--owner", somebody(), "--days", "30")
    log = tmp_path / "access.log"
    log.write_text(f"10.1.2.3 GET /v1/models 401 key={re.search(r'ppr_[A-Za-z0-9]{40}', out)[0]}\n")
    assert person("intrusion-decoys", "credentials", "find", log, "--where", "旧网关")[0] == 1
    person("incident-response", "detection", "run")
    with db() as c:
        alert, = [dict(r) for r in c.execute("SELECT id, rule, severity FROM alerts")]
    assert (alert["rule"], alert["severity"].lower()) == ("UC-53", "critical")
    _, plan = person("incident-response", "containment", "plan", alert["id"])
    assert re.search(r"更换诱饵 DC-\w+ 附近的真实密钥", plan)


def test_one_request_from_a_browser_is_no_reason_to_isolate(scene, capsys):
    """A page on the internet can make the browser of an employee ask the decoy for a picture. It can guess the first address and no other."""
    for x in ("", "favicon.ico", "logo.png"):
        scene.ask("/" + x, pause=0.3)
    found = alerts(scene, capsys)
    assert {a["severity"].lower() for a in found} == {"medium"} and "review-decoy" in str(found) and "contain-intruder" not in str(found)


def test_the_secret_scan_with_the_list_reports_only_the_real_key(tmp_path, capsys):
    repo = tmp_path / "repo"
    repo.mkdir()
    assert start("intrusion-decoys", "credentials", "issue", "--kind", "gateway-key", "--prefix", "ppr_", "--host", "gw.firm.test", "--where", "git:repo/.env.old", "--purpose", "x", "--owner", somebody(), "--days", "30") == 0
    out = capsys.readouterr().out
    (repo / "settings.env").write_text(f"API_KEY={re.search(r'ppr_[A-Za-z0-9]{40}', out)[0]}\n")
    assert start("intrusion-decoys", "credentials", "fingerprints", "--out", tmp_path / "known.json") == 0
    assert start("credential-management", "scan", repo) != 0
    assert start("credential-management", "scan", repo, "--baseline", tmp_path / "known.json") == 0
    (repo / "real.env").write_text("API_KEY=" + "ppr_" + uuid.uuid4().hex + "\n")
    capsys.readouterr()
    assert start("credential-management", "scan", repo, "--baseline", tmp_path / "known.json") != 0
    out = capsys.readouterr().out
    assert "real.env" in out and "settings.env" not in out


@pytest.mark.skipif(not shutil.which("rsync"), reason="rsync is not on this computer")
def test_the_fetch_takes_only_our_files_and_keeps_no_old_ones(tmp_path):
    """The command of the README between two folders of this computer."""
    there, here = tmp_path / "there", tmp_path / "here"
    there.mkdir(), here.mkdir()
    today, line = "sessions-2026-12-27.jsonl", re.search(r"rsync [^;`]+?(?=;)", (DEPLOY / "README.md").read_text("utf-8"))[0]
    fetch = [x.replace("<只读账号>@<诱饵>:/srv/decoy-events/", f"{there}/").replace("/var/lib/decoys/old-reports/", f"{here}/") for x in shlex.split(line)]
    (here / "sessions-2026-11-01.jsonl").write_text("10.1.2.3"), (here / "fill-0").write_text("x")
    (there / "state.json").write_text("{}"), (there / today).write_text("{}"), (there / "fill-1").write_text("x"), (there / "sub").mkdir()
    (there / "sessions-x.jsonl").write_text("x"), (there / "sessions-2026-12-26.jsonl").symlink_to("/etc/hosts")
    r = subprocess.run(fetch, capture_output=True, text=True, timeout=60)
    assert sorted(x.name for x in here.iterdir()) == [today, "state.json"], r.stderr


# ---------- the container ----------

COMPOSE = yaml.safe_load((DEPLOY / "compose.yaml").read_text("utf-8"))


def test_the_image_has_only_the_three_modules_and_every_limit():
    lines = (DEPLOY / "Dockerfile").read_text("utf-8")
    copied = [x for line in lines.splitlines() if line.startswith("COPY") for x in line.split()[1:-1]]
    assert [Path(x).name for x in copied] == ["decoy_service.py", "decoy_pages.py", "credential_marks.py"] and all((TOOLS / x).is_file() for x in copied)
    assert (DEPLOY / "Dockerfile.dockerignore").read_text().split() == ["*", *("!" + x for x in copied)]
    lock = (TOOLS / "uv.lock").read_text()
    assert "h11==0.16.0" in lines and lines.partition("--hash=")[2].partition('"')[0] in lock, "the same h11 as in the tests"
    d, f = COMPOSE["services"]["decoy"], COMPOSE["services"]["front"]
    assert (d["network_mode"], d["read_only"], d["user"], d["cap_drop"], d["cpus"], d["mem_limit"], d["memswap_limit"], d["pids_limit"]) == ("none", True, "10001:10001", ["ALL"], 0.5, "256m", "256m", 64)
    assert "ports" not in d and d["security_opt"] == f["security_opt"] == ["no-new-privileges:true"] and f["read_only"] and "socket:/run/decoy:ro" in f["volumes"]


def test_the_front_keeps_no_text_of_the_visitor():
    conf = (DEPLOY / "nginx.conf").read_text("utf-8")
    fmt = conf.partition("log_format short '")[2].partition("'")[0]
    assert set(fmt.split()) == {"$time_iso8601", "$remote_addr", "$status", "$body_bytes_sent", "$limit_req_status"} and conf.count("access_log ") == 1 and "error_log /dev/stderr crit;" in conf
    assert "proxy_set_header X-Real-IP $remote_addr;" in conf and "limit_conn visitors 4;" in conf and "client_header_timeout 10s;" in conf and "client_max_body_size 16k;" in conf


def test_the_front_has_no_page_of_its_own_for_a_closed_connection():
    """Only what the file says. Whether nginx does it was not tested: see _through_nginx."""
    conf = (DEPLOY / "nginx.conf").read_text("utf-8")
    assert "error_page 502 503 504 = @drop;" in conf and re.search(r"location @drop \{ return 444; \}", conf)
    assert "limit_req_zone $binary_remote_addr zone=" in conf and "short if=$logged;" in conf
    rate, burst = int(re.search(r"rate=(\d+)r/s;", conf)[1]), int(re.search(r"limit_req zone=requests burst=(\d+) nodelay;", conf)[1])
    assert rate > decoy_service.RATE_CLOSED and burst >= rate, "the decoy counts first and then limits, so the front lets more through than the decoy answers"
    assert '{ "~^REJECTED:00" 1; "~^REJECTED" 0; default 1; }' in conf, "what the front drops leaves a trace"


ASK = """import socket, sys
s = socket.socket(socket.AF_UNIX); s.connect('/run/decoy/decoy.sock')
s.sendall(b'GET ' + sys.argv[1].encode() + b' HTTP/1.1\\r\\nHost: x\\r\\nX-Real-IP: 10.1.2.3\\r\\n\\r\\n')
while d := s.recv(9999): sys.stdout.write(d.decode())"""
OUT = """import os, socket
print(sorted(os.listdir('/sys/class/net')), len(open('/proc/net/route').readlines()), os.getuid())
for a in ('169.254.169.254', '172.17.0.1', '192.0.2.1'):
    try: socket.create_connection((a, 80), 3); print('OPEN')
    except OSError: print('closed')
for p in ('/x', '/app/x', '/etc/decoy/bundle.json'):
    try: open(p, 'a'); print('WRITES')
    except OSError: print('read-only')"""


def _image(name: str) -> bool:
    return subprocess.run(["docker", "image", "inspect", name], capture_output=True, timeout=30).returncode == 0


@docker
def test_the_container_has_no_network(scene, tmp_path):
    """The service `decoy` of compose.yaml, with the modules mounted into the plain image: nothing is built or fetched."""
    if not _image("python:3.12-slim"):
        pytest.skip("the image python:3.12-slim is not on this computer, and a test fetches none")
    nginx = os.environ.get("NGINX_IMAGE", "")
    app = tmp_path / "app"
    (app / "intrusion_decoys").mkdir(parents=True)
    for m in ("decoy_service.py", "decoy_pages.py", "credential_marks.py"):
        shutil.copy(TOOLS / "packages/intrusion-decoys/src/intrusion_decoys" / m, app / "intrusion_decoys")
    shutil.copytree(Path(h11.__file__).parent, app / "h11", ignore=shutil.ignore_patterns("__pycache__", "tests"))
    scene.out.chmod(0o644), scene.events.chmod(0o777)  # run as the host user so bind-mounted event files remain readable
    more = tmp_path / "more.yaml"
    more.write_text(yaml.safe_dump({"services": {"decoy": {"image": "python:3.12-slim", "restart": "no", "user": f"{os.getuid()}:{os.getgid()}", "working_dir": "/app", "volumes": [f"{app}:/app:ro"], "entrypoint": ["python", "-B", "-m", "intrusion_decoys.decoy_service"],
                                                           "command": ["/etc/decoy/bundle.json", "--events", "/events", "--socket", "/run/decoy/decoy.sock"]}},
                                        "volumes": {"socket": {"driver": "local", "driver_opts": {"type": "tmpfs", "device": "tmpfs", "o": f"size=1m,mode=0750,uid={os.getuid()},gid={os.getgid()}"}}}}))
    name = f"decoy-test-{uuid.uuid4().hex[:8]}"
    config = os.environ.get("DOCKER_CONFIG") or f"{pwd.getpwuid(os.getuid()).pw_dir}/.docker"  # HOME is another one in the tests
    env = {**os.environ, "DOCKER_CONFIG": config, "DECOY_BUNDLE": str(scene.out), "DECOY_EVENTS": str(scene.events), "DECOY_TLS": str(tmp_path), "NGINX_IMAGE": nginx or "none"}

    def compose(*a):
        return subprocess.run(["docker", "compose", "-p", name, "-f", str(DEPLOY / "compose.yaml"), "-f", str(more), *a], capture_output=True, text=True, env=env, timeout=120)
    try:
        r = compose("up", "-d", "--no-build", "--pull", "never", "--no-deps", "decoy")
        assert r.returncode == 0, r.stderr
        for _ in range(40):
            if "已启动" in compose("logs", "decoy").stdout:
                break
            time.sleep(0.25)
        inside = compose("exec", "-T", "decoy", "python", "-c", OUT)
        assert inside.stdout.split("\n")[:-1] == [f"['lo'] 1 {os.getuid()}", *["closed"] * 3, *["read-only"] * 3], inside.stdout + inside.stderr + compose("logs").stdout
        page = compose("exec", "-T", "decoy", "python", "-c", ASK, "/?password=evil-mark").stdout
        assert "200 OK" in page and "Paper Room" in page
        time.sleep(1)
        kept = "".join(p.read_text() for p in scene.events.iterdir())
        assert "10.1.2.3" in kept and "evil-mark" not in kept + compose("logs").stdout
        limits = json.loads(subprocess.run(["docker", "inspect", compose("ps", "-q", "decoy").stdout.strip()], capture_output=True, text=True, timeout=30).stdout)[0]["HostConfig"]
        assert (limits["Memory"], limits["PidsLimit"], limits["NanoCpus"], limits["NetworkMode"], limits["ReadonlyRootfs"]) == (256 << 20, 64, 5 * 10**8, "none", True)
        if not nginx or not _image(nginx):
            pytest.skip("the container of the decoy passed. The part with nginx did not run: set NGINX_IMAGE to an image that is on this computer")
        _through_nginx(compose, tmp_path)
    finally:
        compose("down", "-v", "--timeout", "5")


def _through_nginx(compose, tmp_path):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=paper.firm.test", "-keyout", tmp_path / "tls.key", "-out", tmp_path / "tls.crt"], check=True, capture_output=True)
    (tmp_path / "tls.key").chmod(0o644)
    r = compose("up", "-d", "--no-build", "--pull", "never", "front")
    assert r.returncode == 0, r.stderr
    port = compose("port", "front", "8443").stdout.strip().rpartition(":")[2]
    for _ in range(20):
        r = subprocess.run(["curl", "-sk", "-H", "X-Real-IP: 1.2.3.4", "-u", "a:evil-mark", f"https://127.0.0.1:{port}/?password=evil-mark"], capture_output=True, text=True, timeout=30)
        if r.stdout:
            break
        time.sleep(0.5)
    logs = compose("logs", "front").stdout
    assert "Paper Room" in r.stdout and " 200 " in logs and "evil-mark" not in logs
    compose("stop", "--timeout", "5", "decoy")
    r = subprocess.run(["curl", "-sk", f"https://127.0.0.1:{port}/"], capture_output=True, text=True, timeout=60)
    assert r.stdout == "" and r.returncode, "a decoy that closes the connection is no page of nginx"
