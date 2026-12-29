"""Guards for controls that a product page lists under 完全做到的控制. Each test breaks when one requirement of the control is taken out of the code.

tests/claims.json says which tests guard which control. handbook/site/checks/check.mjs compares it with the product pages."""
import pytest

from execution_isolation import disposable_sandbox


@pytest.fixture
def started(monkeypatch):
    """Programs that the sandbox module tried to start."""
    seen = []

    def popen(cmd, *a, **k):
        seen.append(cmd)
        raise AssertionError(f"started {cmd}")
    monkeypatch.setattr(disposable_sandbox.subprocess, "Popen", popen)
    return seen


# ---------- K14 ----------

@pytest.mark.parametrize("docker", [None, "stopped"])
def test_cld16_aud08_without_a_backend_nothing_starts(monkeypatch, started, docker):
    monkeypatch.delenv("ADSS_SANDBOX", raising=False)
    monkeypatch.setattr(disposable_sandbox.shutil, "which", lambda n: "/bin/docker" if n == "docker" and docker else None)
    monkeypatch.setattr(disposable_sandbox.subprocess, "run", lambda *a, **k: type("R", (), {"returncode": 1})())
    with pytest.raises(disposable_sandbox.SandboxError, match="没有可用的沙箱后端"):
        disposable_sandbox.backend()
    with pytest.raises(disposable_sandbox.SandboxError, match="没有可用的沙箱后端"):
        disposable_sandbox.run(["true"])
    assert started == []


@pytest.mark.parametrize("name", ["none", "host", "off"])
def test_cld16_aud08_an_unknown_backend_is_refused(monkeypatch, started, name):
    monkeypatch.setenv("ADSS_SANDBOX", name)
    with pytest.raises(disposable_sandbox.SandboxError, match="未知的沙箱后端"):
        disposable_sandbox.run(["true"])
    assert started == []
