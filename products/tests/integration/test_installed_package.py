"""The tools as a user installs them all: built, put into an empty environment, and started from another folder. The other tests use the source folder, where a file that is missing in the package is still found."""
import os
import shutil
import subprocess
import sys
import sysconfig
import zipfile

import pytest

from tool_testing.commands import SCRIPTS
from tool_testing.places import TOOLS, source_folders


def run(*cmd, **more):
    return subprocess.run([str(c) for c in cmd], capture_output=True, text=True, **more)


@pytest.fixture(scope="module")
def installed(tmp_path_factory):
    """(folder of the programs, wheel -> its files). The build tool comes from the cache of uv; only when it is not there, uv downloads it. The packages of others come from this environment.
    ci/check_isolation.py installs each tool alone."""
    top = tmp_path_factory.mktemp("installed")
    build = ["uv", "build", "--wheel", "--all-packages", "--out-dir", top / "dist", TOOLS]
    r = run(*build, "--offline")
    r = r if r.returncode == 0 else run(*build)
    assert r.returncode == 0, r.stderr
    wheels = sorted(w for w in (top / "dist").glob("*.whl") if not w.name.startswith("tool_testing-"))
    for cmd in (["uv", "venv", "--offline", "--python", sys.executable, top / "venv"], ["uv", "pip", "install", "--offline", "--no-deps", "--python", top / "venv", *wheels]):
        r = run(*cmd)
        assert r.returncode == 0, r.stderr
    site, = (top / "venv").glob("lib/python*/site-packages")
    (site / "other_packages.pth").write_text(sysconfig.get_path("purelib") + "\n")
    return top / "venv/bin", {w.name.split("-")[0]: zipfile.ZipFile(w).namelist() for w in wheels}


@pytest.fixture
def env(tmp_path):
    return {"PATH": os.defpath, "HOME": str(tmp_path), "ADSS_HOME": str(tmp_path / "state"), "ADSS_LLM_BACKEND": "disabled-in-tests"}


def test_every_file_of_the_source_is_in_its_package(installed):
    folders = {f.name: f for f in source_folders() if f.name != "tool_testing"}
    assert installed[1].keys() == folders.keys()
    for name, folder in folders.items():
        source = {p.relative_to(folder.parent).as_posix() for p in folder.rglob("*") if p.is_file() and p.suffix != ".pyc"}
        assert {f for f in installed[1][name] if ".dist-info/" not in f} == source, name
    assert "security_policies/resources/instruction_files.json" in installed[1]["security_policies"] and "configuration_checks/agent_runtime/environment_probe.py" in installed[1]["configuration_checks"]


def test_every_program_starts_from_another_folder(installed, tmp_path, env):
    assert {p.name for p in installed[0].iterdir()} >= set(SCRIPTS) and not (installed[0] / "adss").exists()
    for program in SCRIPTS:
        r = run(installed[0] / program, "--help", cwd=tmp_path, env=env)
        assert (r.returncode, r.stderr) == (0, "") and program in r.stdout, program
    # These read the data files of several packages
    good = TOOLS / "samples/benign/changelog"
    for words, said in ((("component-trust", "scan", good, "--llm", "off"), "没有让大模型判断"), (("incident-response", "detection", "run"), "0 条新告警"),
                        (("development-review", "coding-standard", "compile", "--out", tmp_path / "out"), ""), (("configuration-checks", "runtime"), "")):
        r = run(installed[0] / words[0], *words[1:], cwd=tmp_path, env=env)
        assert "Traceback" not in r.stderr and r.returncode in (0, 1, 2) and said in r.stdout, (words, r.stderr)
    where = run(installed[0] / "python", "-c", "import tool_gateway, security_policies; print(tool_gateway.__file__, security_policies.__file__)", cwd=tmp_path, env=env).stdout
    assert str(TOOLS) not in where and where.count("site-packages") == 2, "the source folder was used"


def test_the_example_baseline_works_without_the_repository(installed, tmp_path, env):
    """Only the file is copied: the coding standard comes from the package, not from a path beside the file."""
    shutil.copy(TOOLS / "examples/baseline.yaml", tmp_path / "baseline.yaml")
    r = run(installed[0] / "configuration-checks", "baseline", "compile", "baseline.yaml", "--out", "out", cwd=tmp_path, env=env)
    assert r.returncode == 0, r.stderr
    assert len([p for p in (tmp_path / "out").rglob("*") if p.is_file()]) == 15


@pytest.mark.parametrize("old", ["adss/coding_standard.yaml", "development_review/resources/secure_coding_standard.yaml"])
def test_the_place_of_an_older_version_gets_the_new_spelling(installed, tmp_path, env, old):
    old = f"../src/{old}"
    text = (TOOLS / "examples/baseline.yaml").read_text("utf-8")
    assert "coding_standard: default" in text
    (tmp_path / "baseline.yaml").write_text(text.replace("coding_standard: default", f"coding_standard: {old}"), "utf-8")
    r = run(installed[0] / "configuration-checks", "baseline", "compile", "baseline.yaml", "--out", "out", cwd=tmp_path, env=env)
    assert r.returncode == 3 and "baseline.yaml" in r.stderr and "改为 coding_standard: default" in r.stderr
    r = run(installed[0] / "development-review", "coding-standard", "compile", "--out", "out", cwd=tmp_path, env=env | {"ADSS_STANDARD": old})
    assert r.returncode == 3 and "ADSS_STANDARD" in r.stderr and "coding_standard: default" in r.stderr
