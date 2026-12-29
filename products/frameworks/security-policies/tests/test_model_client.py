"""What leaves this computer in a call to a model. redaction.py and model_client.py do not know each other; llm.py puts one before the other."""
import json
import subprocess
from json import dumps
from types import SimpleNamespace

import httpx2
import pytest
from pydantic import BaseModel

from inspection_runtime import model_client
from security_policies import model_review

KEY, ID, PHONE = "AKIAIOSFODNN7EXAMPLE", "11010519491231002X", "13800138000"
TEXT = f"key {KEY} person {ID} phone {PHONE}"


class Answer(BaseModel):
    ok: bool


@pytest.fixture
def sent(monkeypatch):
    """Every request body, as the text that goes over the network."""
    out = []

    def post(url, json=None, **_):
        out.append(dumps(json, ensure_ascii=False))
        said = '{"ok": true, "verdict": "benign", "summary": "", "findings": []}'
        return SimpleNamespace(status_code=200, json=lambda: {"choices": [{"message": {"content": said}}]})
    monkeypatch.setattr(httpx2, "post", post)
    monkeypatch.setenv("ADSS_LLM_BACKEND", "openai")
    monkeypatch.setenv("ADSS_LLM_BASE_URL", "http://model.test/v1")
    monkeypatch.setenv("ADSS_LLM_MODELS", "m")
    return out


def clean(bodies):
    # judge() writes its payload in ASCII, so the mark can be there as an escape
    assert len(bodies) == 1 and ("已脱敏" in bodies[0] or "u5df2" in bodies[0])
    return not any(x in bodies[0] for x in (KEY, ID, PHONE))


@pytest.mark.parametrize("call", [
    lambda: model_review.ask("system", TEXT, Answer),
    lambda: model_review.judge("skill", {"a.md": TEXT}),
    lambda: model_review.judge("skill", {f"{KEY}.md": "text"}),
    lambda: model_review.judge_content(TEXT)], ids=["ask", "judge", "file name", "judge_content"])
def test_secrets_and_personal_data_are_removed_before_the_request(sent, call):
    call()
    assert clean(sent)


def test_they_are_removed_for_the_claude_command_too(monkeypatch):
    seen = []

    def run(cmd, input="", **_):
        seen.append(json.dumps(cmd) + input)
        return SimpleNamespace(stdout='{"structured_output": {"verdict": "benign", "summary": "", "findings": []}}', returncode=0)
    monkeypatch.setattr(model_client.shutil, "which", lambda n: "/bin/claude")
    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setenv("ADSS_LLM_BACKEND", "claude-cli")
    assert model_review.judge("skill", {"a.md": TEXT})[0].verdict == "benign"
    assert len(seen) == 1 and not any(x in seen[0] for x in (KEY, ID, PHONE))
