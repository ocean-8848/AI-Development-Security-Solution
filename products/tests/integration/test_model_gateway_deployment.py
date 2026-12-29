"""deploy/services/model-gateway: what the compose file starts can be reached through the published port, and its health check passes. Docker itself is not started here."""
import subprocess
import sys
import threading
import time

import pytest
import uvicorn
import yaml

from model_gateway import model_routing
from tool_testing.commands import parser
from tool_testing.places import TOOLS

HERE = TOOLS / "deploy/services/model-gateway"
SERVICE = yaml.safe_load((HERE / "compose.yaml").read_text("utf-8"))["services"]["model-gateway"]


@pytest.fixture
def started(monkeypatch):
    """The command of the compose file, with the config file of this folder in place of the mounted one: (application, options of the server)."""
    seen = []
    monkeypatch.setattr(uvicorn, "run", lambda app, **k: seen.append((app, k)))
    program, *words = [str(HERE / "config/model-gateway.yaml") if w == "/config/model-gateway.yaml" else w for w in SERVICE["command"]]
    a = parser(program).parse_args(words)
    a.fn(a)
    return seen[0]


def test_the_published_port_reaches_the_server(started):
    _, options = started
    assert options["host"] == "0.0.0.0"  # on 127.0.0.1 of the container, Docker cannot reach it
    assert SERVICE["ports"][0].endswith(f":{options['port']}")
    assert SERVICE["ports"][0].startswith("${MODEL_GATEWAY_BIND:-127.0.0.1}:")  # so this computer alone sees it, unless somebody decides otherwise


def test_outside_a_container_only_this_computer_reaches_it(monkeypatch):
    seen = []
    monkeypatch.setattr(uvicorn, "run", lambda app, **k: seen.append(k))
    a = parser("model-gateway").parse_args(["serve", str(HERE / "config/model-gateway.yaml")])
    a.fn(a)
    assert seen[0]["host"] == "127.0.0.1"


def test_the_health_check_passes_while_the_server_runs_and_fails_without_it():
    kind, program, *words = SERVICE["healthcheck"]["test"]
    assert (kind, program) == ("CMD", "python")
    server = uvicorn.Server(uvicorn.Config(model_routing.app(model_routing.Config({}, {})), host="127.0.0.1", port=0, log_level="error"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    while not server.started:
        time.sleep(0.05)
    port = server.servers[0].sockets[0].getsockname()[1]
    check = [sys.executable, *(w.replace("8790", str(port)) for w in words)]
    try:
        assert check[-1] != words[-1]
        r = subprocess.run(check, capture_output=True, text=True, timeout=20)
        assert r.returncode == 0, r.stderr[-300:]
    finally:
        server.should_exit = True
        t.join(10)
    assert subprocess.run(check, capture_output=True, timeout=20).returncode != 0
