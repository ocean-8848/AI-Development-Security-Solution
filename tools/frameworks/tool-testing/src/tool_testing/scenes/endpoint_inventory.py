"""Three computers that report to the central service."""
import json
import time
from argparse import ArgumentParser

import pytest
from starlette.testclient import TestClient

from endpoint_inventory import collector_health, device_registry, endpoint_collector, inventory_command, report_service
from human_approval import reviewers
from inspection_runtime.state_store import db, now_iso
from tool_testing.people import seed

H = 3600
PLACE = "Claude Code:~/.claude.json"
OURS = {"version": "1.1.0", "digest": "c0" * 32}  # the collector that is registered in `fleet`
OK = {"state": "read", "reason": ""}
READ = {k: OK for k in endpoint_collector.fixed_sources("darwin", False)}  # what the collector names on every computer
SHARED = dict(account="shared", items=[], sources={k: OK for k in endpoint_collector.fixed_sources("darwin", True)}, standard=None)


def item(name="npm:postmark-mcp", version="1.0.16", kind="mcp", **more):
    return dict(account="a1", client="Claude Code", kind=kind, name=name, version=version, digest="", config="", scope="user", place="~/.claude.json", source="", installed="2026-12-01T08:00:00Z",
                installed_basis="file", modified="", problem="") | {"from": "Claude Code:~/.claude.json"} | more


def data(device, items, ago=0.0, sources=None, **more):
    return dict(report_version=1, device=device, collected=now_iso(time.time() - ago * H), platform="darwin", collector=OURS,
                accounts=[dict(account="a1", items=items, sources=READ if sources is None else sources, standard=None), SHARED]) | more


@pytest.fixture
def fleet(tmp_path, monkeypatch):
    monkeypatch.setattr(reviewers, "login", reviewers.get)  # a person at a terminal, see test_reviewers.py
    for pid, role in (("adm", "admin"), ("ann", "employee")):
        seed(pid, pid, role, "1", "correct horse battery")
    with db(collector_health.SCHEMA) as c:
        c.execute("INSERT INTO approved_collectors VALUES(?,?,'adm',0)", (OURS["digest"], OURS["version"]))

    class F:
        web = TestClient(report_service.app())
        config = {}

        def enroll(self, device, person):
            self.config[device] = json.loads(device_registry.enroll(device, person, "https://inv.corp.example", tmp_path / "out", "adm").read_text())

        def send(self, d, path="/v1/reports", sign_as=None):
            body = endpoint_collector.canonical(d).encode()
            c = self.config[sign_as or d["device"]]
            return self.web.post(path, content=body, headers={"X-Device": d["device"], "X-Signature": endpoint_collector.signature(c["credential"], body)})
    f = F()
    for d, p in (("M-1", "wang"), ("M-2", "li"), ("M-3", "zhao")):
        f.enroll(d, p)
    return f


def run(*argv):
    p = ArgumentParser()
    inventory_command.arguments(p)
    a = p.parse_args([str(x) for x in argv])
    return a.fn(a)
