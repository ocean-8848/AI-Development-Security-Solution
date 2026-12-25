"""The package as a user installs it: built, put into an empty environment, and started from another folder. The other tests use the source folder, where a file that is missing in the package is still found."""
import os
import subprocess
import sys
import sysconfig
import zipfile
from pathlib import Path

import pytest

from tool_commands import SCRIPTS

TOOLS = Path(__file__).resolve().parents[1]


def run(*cmd, **more):
    return subprocess.run([str(c) for c in cmd], capture_output=True, text=True, **more)


@pytest.fixture(scope="module")
def installed(tmp_path_factory):
    """(folder of the programs, names in the wheel). The build tool comes from the cache of uv; only when it is not there, uv downloads it. The other packages come from this environment."""
    top = tmp_path_factory.mktemp("installed")
    build = ["uv", "build", "--wheel", "--out-dir", top / "dist", TOOLS]
    r = run(*build, "--offline")
    r = r if r.returncode == 0 else run(*build)
    assert r.returncode == 0, r.stderr
    wheel, = (top / "dist").glob("*.whl")
    for cmd in (["uv", "venv", "--offline", "--python", sys.executable, top / "venv"], ["uv", "pip", "install", "--offline", "--no-deps", "--python", top / "venv", wheel]):
        r = run(*cmd)
        assert r.returncode == 0, r.stderr
    site, = (top / "venv").glob("lib/python*/site-packages")
    (site / "other_packages.pth").write_text(sysconfig.get_path("purelib") + "\n")
    return top / "venv/bin", zipfile.ZipFile(wheel).namelist()


def source_files() -> set[str]:
    return {p.relative_to(TOOLS / "src").as_posix() for p in (TOOLS / "src").rglob("*") if p.is_file() and p.suffix != ".pyc"}


def test_every_file_of_the_source_is_in_the_package(installed):
    files = {f for f in installed[1] if ".dist-info/" not in f}
    assert files == source_files()
    assert {f for f in files if f.endswith((".yaml", ".json"))} >= {"security_policies/resources/instruction_files.json", "incident_response/resources/event_detection_rules.yaml"} and "configuration_checks/environment_probe.py" in files


def test_every_program_starts_from_another_folder(installed, tmp_path):
    env = {"PATH": os.defpath, "HOME": str(tmp_path), "ADSS_HOME": str(tmp_path / "state"), "ADSS_LLM_BACKEND": "disabled-in-tests"}
    for program in SCRIPTS:
        r = run(installed[0] / program, "--help", cwd=tmp_path, env=env)
        assert (r.returncode, r.stderr) == (0, "") and program in r.stdout, program
    # These read the data files of four tools, and one goes through the old command
    good = TOOLS / "samples/benign/changelog"
    for words, said in ((("component-trust", "scan", good, "--llm", "off"), "PASS"), (("adss", "scan", good, "--llm", "off"), "PASS"), (("incident-response", "detection", "run"), "0 条新告警"),
                        (("development-review", "coding-standard", "compile", "--out", tmp_path / "out"), ""), (("configuration-checks", "runtime"), "")):
        r = run(installed[0] / words[0], *words[1:], cwd=tmp_path, env=env)
        assert "Traceback" not in r.stderr and r.returncode in (0, 1, 2) and said in r.stdout, (words, r.stderr)
    where = run(installed[0] / "python", "-c", "import tool_gateway, security_policies; print(tool_gateway.__file__, security_policies.__file__)", cwd=tmp_path, env=env).stdout
    assert str(TOOLS) not in where and where.count("site-packages") == 2, "the source folder was used"
