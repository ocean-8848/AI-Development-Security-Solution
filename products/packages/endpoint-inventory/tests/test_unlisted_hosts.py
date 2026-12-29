"""A host that nobody knows is not left out of the report: a relay for model calls has a name like any other."""
import json
from argparse import ArgumentParser

import pytest

from endpoint_inventory import inventory_command, service_discovery

LOG = """user,host,bytes_up
ann,relay.example.net,5000000
bob,relay.example.net,3000000
ann,news.example.org,10
ann,news.example.org,10
ann,chatgpt.com,100
bob,magic-ai.example,9
bob,wiki.corp.example,900000000
"""


def test_unlisted_hosts_by_upload():
    r = service_discovery.report(service_discovery.parse(LOG), known=["corp.example"])
    assert [(x["host"], x["bytes_up"], x["requests"], x["users"]) for x in r["unlisted"]] == [
        ("relay.example.net", 8000000, 2, ["ann", "bob"]), ("news.example.org", 20, 2, ["ann"]), ("magic-ai.example", 9, 1, ["bob"])]


@pytest.fixture
def report(tmp_path, capsys):
    log = tmp_path / "log.csv"

    def go(text, *args):
        log.write_text(text)
        p = ArgumentParser()
        inventory_command.arguments(p)
        a = p.parse_args(["report", str(log), *args])
        return a.fn(a), capsys.readouterr().out
    return go


def test_the_command_shows_them_and_stops_at_a_large_upload(report, tmp_path):
    only = "user,host,bytes_up\n" + "".join(f"u,h{i}.example.org,{i}\n" for i in range(40))
    code, out = report(only)
    assert code == 0 and "h39.example.org" in out and "h1.example.org" not in out and "还有 10 个" in out
    code, out = report("user,host,bytes_up\nu,relay.example.net,8000000\n")
    assert code == 1 and "relay.example.net" in out
    known = tmp_path / "known.txt"
    known.write_text("# ours\nexample.net\n")
    assert report("user,host,bytes_up\nu,relay.example.net,8000000\n", "--known", str(known))[0] == 0
    assert report("user,host,bytes_up\nu,relay.example.net,8000000\n", "--upload-limit", "9")[0] == 0
    assert json.loads(report(only, "--format", "json")[1])["unlisted"][0]["host"] == "h39.example.org"
