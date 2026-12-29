"""The nightly jobs of the inventory, with the identity that an admin gave them. As they run: no terminal, and nobody logged in."""
import pytest

from endpoint_inventory import device_registry
from human_approval import reviewers, task_identity
from tool_testing import commands
from tool_testing.people import seed, signed_out


@pytest.fixture
def job(monkeypatch, tmp_path):
    signed_out(monkeypatch)
    seed("boss", "B", "admin", "1", "correct horse battery")

    def make(line):
        reviewers._enter_login("boss")
        f = task_identity.issue("nightly", line, "0-23", 30, tmp_path / "id.json", "boss")
        reviewers.sign_out()
        program, *rest = line.split()
        return lambda *more: commands.start(program, *rest, *more, "--task-identity", f)
    return make


def test_the_list_of_computers_is_updated_without_a_person(job, tmp_path, capsys):
    csv = tmp_path / "mdm.csv"
    csv.write_text("device,person\nC-1,wang\n")
    run = job(f"endpoint-inventory expected-devices {csv}")
    assert run() == 0 and device_registry.devices()["C-1"]["expected"]
    csv.write_text("device,person\nC-1,wang\nC-2,li\n")
    assert run() == 0 and len(device_registry.devices()) == 2
    assert run("--token-path", "/x") == 3 and "参数与签发时不同" in capsys.readouterr().err


def test_tokens_for_new_computers_and_no_more(job, tmp_path):
    reviewers._enter_login("boss")
    device_registry.expect("device,person\nC-1,wang\n", "boss")
    run = job(f"endpoint-inventory enrollment-tokens --out {tmp_path / 't.csv'} --hours 24")
    assert run() == 0 and "C-1," in (tmp_path / "t.csv").read_text()
    assert run("--device", "C-1") == 3
    who = task_identity.use(tmp_path / "id.json", task_identity.TOKENS, ["--out", str(tmp_path / "t.csv"), "--hours", "24"])
    with pytest.raises(reviewers.PeopleError):
        device_registry.issue_tokens(tmp_path / "x", 24, who, ("C-1",))
    with pytest.raises(reviewers.PeopleError):
        device_registry.issue_batch("b", 1, 1, who)


def test_the_contacts(job, tmp_path):
    csv = tmp_path / "contacts.csv"
    csv.write_text("person,contact\nwang,wang@corp.example\n")
    assert job(f"endpoint-inventory contacts {csv}")() == 0
