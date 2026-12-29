"""K26: AI component versions against the local copy of the OSV data. The matching tests use their own small export, so an update of the shipped data cannot break them."""
import itertools
import json
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from configuration_checks import version_order
from configuration_checks.deployment import deployment_boundary
from configuration_checks.vulnerabilities import component_versions, component_vulnerabilities, vulnerability_records, vulnerability_update
from inspection_runtime import state_files
from inspection_runtime.finding_output import CRIT, MED
from inspection_runtime.state_store import Audit
from tool_testing.places import TOOLS

SAMPLES = TOOLS / "samples"
GHSA = {"severity": "HIGH"}
span = lambda low, fixed=None, last=None, kind="ECOSYSTEM": {"type": kind, "events": [{"introduced": low}] + ([{"fixed": fixed}] if fixed else []) + ([{"last_affected": last}] if last else [])}
pkg = lambda eco, name, *ranges, **more: {"package": {"ecosystem": eco, "name": name}, "ranges": list(ranges), **more}
git = lambda repo, *events, versions=(): {"versions": list(versions), "ranges": [{"type": "GIT", "repo": f"https://github.com/{repo}", "events": [{"introduced": "0"}, {"fixed": "a" * 40}],
                                                                                  "database_specific": {"extracted_events": [{"range": e} for e in events]}}]}
EXPORT = {
    "PyPI": [
        {"id": "GHSA-aaaa", "aliases": ["CVE-2026-1"], "summary": "vLLM RCE", "database_specific": {"severity": "CRITICAL"}, "affected": [pkg("PyPI", "vllm", span("0.5.0", "0.6.4"), span("0.7.0rc1", "0.7.2"))]},
        {"id": "PYSEC-1", "aliases": ["GHSA-aaaa", "CVE-2026-1"], "summary": "the same", "affected": [pkg("PyPI", "vllm", span("0.5.0", "0.6.4"), span("0.7.0rc1", "0.7.2"))]},
        {"id": "GHSA-ray", "aliases": ["CVE-2026-9"], "summary": "ray", "database_specific": GHSA, "affected": [pkg("PyPI", "ray", span("2.49.0", "2.55.0"))]},
        {"id": "PYSEC-9", "aliases": ["CVE-2026-9"], "summary": "ray", "affected": [pkg("PyPI", "ray", span("0", last="2.54.0"))]},
        {"id": "GHSA-gone", "withdrawn": "2026-01-01T00:00:00Z", "database_specific": GHSA, "affected": [pkg("PyPI", "vllm", span("0"))]},
        {"id": "GHSA-bbbb", "summary": "still in 0.8.0", "database_specific": {"severity": "LOW"}, "affected": [pkg("PyPI", "vllm", span("0.6.3", last="0.8.0"))]},
        {"id": "MAL-2026-1", "summary": "Malicious code in litellm", "affected": [pkg("PyPI", "litellm", versions=["1.82.7"])]},
        {"id": "GHSA-cccc", "summary": "two branches", "database_specific": GHSA, "affected": [pkg("PyPI", "litellm", span("0", "1.90.0"), span("1.80.0", "1.80.5"))]},
        {"id": "GHSA-gradio", "summary": "x", "database_specific": GHSA, "affected": [pkg("PyPI", "gradio", span("0", "5.0.0"))]}],
    "npm": [{"id": "GHSA-n8n", "summary": "n8n", "database_specific": GHSA, "affected": [pkg("npm", "n8n", span("0", "1.99.0-rc.1", kind="SEMVER"))]},
            {"id": "GHSA-mcp", "summary": "mcp", "database_specific": GHSA, "affected": [pkg("npm", "@modelcontextprotocol/sdk", span("0", "1.24.0", kind="SEMVER"))]}],
    "Go": [{"id": "GO-1", "summary": "new-api", "affected": [pkg("Go", "github.com/QuantumNous/new-api", span("0", kind="SEMVER"),
                                                                ecosystem_specific={"custom_ranges": [span("0", "0.9.6")]})]},
           {"id": "GHSA-ollama", "summary": "ollama", "database_specific": GHSA, "affected": [pkg("Go", "github.com/ollama/ollama", span("0", "0.7.0", kind="SEMVER"))]}],
    "GIT": [
        {"id": "CVE-2026-2", "summary": "Dify", "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
         "affected": [git("langgenius/dify", [{"introduced": "0"}, {"last_affected": "0.9.1"}], [{"fixed": "4" * 40}])]},
        {"id": "CVE-2026-3", "summary": "Dify, one version", "severity": [{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}],
         "affected": [git("LangGenius/Dify", [{"introduced": "0.15.3"}, {"last_affected": "0.15.3"}])]},
        {"id": "CVE-2026-4", "summary": "only commits", "affected": [git("langgenius/dify", [{"introduced": "0"}, {"fixed": "5" * 40}])]},
        {"id": "CVE-2026-5", "summary": "release series", "affected": [git("vllm-project/vllm", *([{"introduced": v}, {"last_affected": v}] for v in ("0.1", "0.2", "0.3", "0.4.0")))]},
        {"id": "CVE-2026-6", "summary": "tags only", "affected": [git("ggml-org/llama.cpp", [{"fixed": "6" * 40}], versions=["b100", "b101"])]}]}


def export(folder: Path, data=EXPORT) -> Path:
    folder.mkdir(exist_ok=True)
    for eco, records in data.items():
        with zipfile.ZipFile(folder / f"{eco}.zip", "w") as z:
            for r in records:
                z.writestr(r["id"] + ".json", json.dumps({"modified": "2026-12-20T00:00:00.5Z", **r}))
    return folder


@pytest.fixture
def data(tmp_path):
    return vulnerability_update.update(str(export(tmp_path / "osv")), tmp_path / "vulns.json", force=True)


NOW = datetime(2026, 12, 26, tzinfo=timezone.utc)
ids = lambda c, v, d: [x["id"] for x in vulnerability_records.match(c, v, d)]


def scan(tmp_path, data, **files):
    root = tmp_path / "repo"
    for name, text in files.items():
        p = root / name.replace("__", ".").replace("_IN_", "/")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return component_vulnerabilities.check(root, data, NOW)


# ---------- version order ----------

def test_pep440_order_is_the_order_of_pip():
    version = pytest.importorskip("packaging.version").Version
    vs = ["1.0", "1.0.0", "1.0a1", "1.0.dev1", "1.0a1.dev1", "1.0b2", "1.0rc1", "1.0.post1", "1.0.post1.dev2", "1.1.dev3", "1!0.5", "0.9.10", "0.9.9", "1.0-rc.1", "v1.0", "1.0-1", "1.0b2.post1",
          "1.0b2.post1.dev1", "2.0.0rc10", "2.0.0rc9", "1.0a1.post1"]
    for a, b in itertools.product(vs, vs):
        ka, kb = version_order.key(a, "pep440"), version_order.key(b, "pep440")
        assert (ka < kb, ka == kb) == (version(a) < version(b), version(a) == version(b)), (a, b)
    assert version_order.key("0.6.0+cu121", "pep440") == version_order.key("0.6.0", "pep440")  # else "last affected 0.6.0" misses the build


def test_semver_order_is_the_example_in_the_specification():
    vs = ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.0.1", "1.10.0"]
    keys = [version_order.key(v, "semver") for v in vs]
    assert keys == sorted(keys) and len(set(keys)) == len(vs)
    assert version_order.key("b4719", "semver") > version_order.key("b999", "semver") and version_order.key("1.0.0+build", "semver") == version_order.key("v1.0.0", "semver")


@pytest.mark.parametrize("tag, order, version", [
    ("v0.6.0-cu121", "pep440", "0.6.0"), ("main-v1.83.7-stable", "pep440", "1.83.7"), ("v0.9.0rc1", "pep440", "0.9.0rc1"), ("v0.4.1.post3-cu124", "pep440", "0.4.1.post3"),
    ("2.9.0-py310-cu121", "pep440", "2.9.0"), ("v1.55.8-nightly", "pep440", "1.55.8-dev0"), ("server-b4719", "semver", "b4719"), ("0.10.8-alpha.9", "semver", "0.10.8-alpha.9"),
    ("0.19.0-rc1-rocm", "semver", "0.19.0-rc1"), ("1.0.0-alpine", "semver", "1.0.0"), ("0.6.12-fix1", "semver", "0.6.12"), ("0.8.5.2", "semver", "0.8.5.2"),
    ("", "semver", None), ("latest", "semver", None), ("1", "semver", None), ("1.70", "semver", None), ("main", "pep440", None), ("sha-ab12345", "semver", None), ("20240901", "semver", None),
    ("python3.10.2", "pep440", None)])
def test_the_version_in_an_image_tag(tag, order, version):
    assert version_order.tag_version(tag, order) == version


# ---------- the data ----------

def test_affected_fixed_and_between_two_ranges(data):
    assert [ids("vLLM", v, data) for v in ("0.4.9", "0.5.0", "0.6.3", "0.6.4", "0.6.10", "0.7.0rc1", "0.7.2", "0.8.1")] == \
        [[], ["GHSA-aaaa"], ["GHSA-aaaa", "GHSA-bbbb"], ["GHSA-bbbb"], ["GHSA-bbbb"], ["GHSA-aaaa", "GHSA-bbbb"], ["GHSA-bbbb"], []]
    assert [ids("n8n", v, data) for v in ("1.98.0", "1.99.0-beta.1", "1.99.0-rc.1", "1.99.0")] == [["GHSA-n8n"], ["GHSA-n8n"], [], []]


def test_records_of_one_vulnerability_are_joined_and_withdrawn_ones_dropped(data):
    assert [v["id"] for v in data["vulns"] if v["component"] == "vLLM"] == ["GHSA-aaaa", "GHSA-bbbb", "CVE-2026-5"]


def test_the_go_database_keeps_real_versions_in_custom_ranges(data):
    assert ids("New API", "0.9.5", data) == ["GO-1"] and ids("New API", "0.9.6", data) == []


def test_versions_beside_git_commits(data):
    assert ids("Dify", "0.9.1", data) == ["CVE-2026-2"] and ids("Dify", "0.9.2", data) == [] and ids("Dify", "0.15.3", data) == ["CVE-2026-3"]
    assert ids("vLLM", "0.2.7", data) == ["CVE-2026-5"]  # the record says "0.2", which is a series
    assert ids("llama.cpp", "b101", data) and not ids("llama.cpp", "b102", data)
    assert data["unusable"] == {"Dify": ["CVE-2026-4"]}  # commits only: said, not taken as "no vulnerability"


def test_severity_from_words_or_vectors(data):
    assert {v["id"]: v["severity"] for v in data["vulns"] if v["component"] in ("Dify", "vLLM")} == {"GHSA-aaaa": 4, "GHSA-bbbb": 1, "CVE-2026-2": 4, "CVE-2026-3": 4, "CVE-2026-5": 0}
    assert vulnerability_update.cvss3("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N") == 5.4 and vulnerability_update.cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == 0
    assert vulnerability_update.cvss4("CVSS:4.0/AV:L/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N") == 1 and vulnerability_update.cvss4("CVSS:4.0/broken") == 0


def test_an_advisory_that_contradicts_itself_goes_to_a_person(tmp_path, data):
    f, _ = scan(tmp_path, data, requirements__txt="litellm==1.80.9\n")
    assert [(x.rule, x.severity) for x in f] == [("V001", MED)] and "1.80.5 已经修复" in f[0].evidence
    assert vulnerability_records.match("LiteLLM", "1.80.4", data)[0]["severity"] == 3 and vulnerability_records.match("LiteLLM", "1.81.0", data)[0]["severity"] == 3


def test_two_databases_that_disagree_go_to_a_person(tmp_path, data):
    f, _ = scan(tmp_path, data, requirements__txt="ray==2.6.0\n")
    assert [(x.rule, x.severity) for x in f] == [("V001", MED)] and "PYSEC-9 说受影响，GHSA-ray 说不受影响" in f[0].evidence
    assert vulnerability_records.match("Ray", "2.50.0", data)[0]["severity"] == 3 and ids("Ray", "2.55.0", data) == []


# ---------- reading versions ----------

FILES = {
    "compose.yml": ('services: {a: {image: "vllm/vllm-openai:v0.6.0"}}', "vLLM", "0.6.0"),
    "registry-port.yml": ('services: {a: {image: "registry.corp:5000/ai/vllm-openai:v0.6.0@sha256:' + "0" * 64 + '"}}', "vLLM", "0.6.0"),
    "default.yml": ('services: {a: {image: "langgenius/dify-api:${TAG:-0.9.0}"}}', "Dify", "0.9.0"),
    "pod.yaml": ("apiVersion: v1\nkind: Pod\nspec:\n  containers:\n  - {name: a, image: 'ghcr.io/berriai/litellm:main-v1.82.7-stable'}\n", "LiteLLM", "1.82.7"),
    "cronjob.yaml": ("kind: CronJob\napiVersion: batch/v1\nspec: {jobTemplate: {spec: {template: {spec: {initContainers: [{image: 'ollama/ollama:0.6.0-rocm'}]}}}}}", "Ollama", "0.6.0"),
    "values.yaml": ("image: {repository: n8nio/n8n, tag: 1.98.0}", "n8n", "1.98.0"),
    "Dockerfile": ("ARG V=0.6.0\nFROM --platform=linux/amd64 vllm/vllm-openai:v$V AS base\nFROM base\n", "vLLM", "0.6.0"),
    "pip.Dockerfile": ('FROM python:3.12\nRUN apt-get update \\\n && uv pip install --system "vllm[audio] == 0.6.0"\n', "vLLM", "0.6.0"),
    "npm.Dockerfile": ("FROM node:22\nRUN npm install -g @modelcontextprotocol/sdk@1.20.0\n", "MCP TypeScript SDK", "1.20.0"),
    "requirements-gpu.txt": ("# pinned\nvllm==0.6.0 ; python_version > '3.9' \\\n    --hash=sha256:00\n", "vLLM", "0.6.0"),
    "constraints.txt": ("https://example.com/vllm-0.6.0-cp38-abi3-manylinux1_x86_64.whl\n", "vLLM", "0.6.0"),
    "uv.lock": ('version = 1\n[[package]]\nname = "litellm"\nversion = "1.82.7"\n', "LiteLLM", "1.82.7"),
    "poetry.lock": ('[[package]]\nname = "Gradio"\nversion = "4.0.0"\n', "Gradio", "4.0.0"),
    "Pipfile.lock": ('{"default": {"gradio": {"version": "==4.0.0"}}, "develop": {}}', "Gradio", "4.0.0"),
    "package-lock.json": ('{"packages": {"": {"name": "me"}, "node_modules/x/node_modules/n8n": {"version": "1.98.0"}}}', "n8n", "1.98.0"),
    "npm-shrinkwrap.json": ('{"dependencies": {"x": {"version": "1.0.0", "dependencies": {"n8n": {"version": "1.98.0"}}}}}', "n8n", "1.98.0"),
    "yarn.lock": ('# yarn lockfile v1\n\n"@modelcontextprotocol/sdk@^1.0.0", "@modelcontextprotocol/sdk@^1.2.0":\n  version "1.20.0"\n  resolved "x"\n', "MCP TypeScript SDK", "1.20.0"),
    "pnpm-lock.yaml": ("lockfileVersion: '9.0'\npackages:\n  '@modelcontextprotocol/sdk@1.20.0(zod@3.0.0)':\n    resolution: {}\n", "MCP TypeScript SDK", "1.20.0"),
    "go.mod": ("module x\nrequire (\n\tgithub.com/ollama/ollama v0.6.0 // indirect\n)\n", "Ollama", "0.6.0"),
    "package.json": ('{"dependencies": {"n8n": "1.98.0"}}', "n8n", "1.98.0"),
    "pyproject.toml": ('[project]\nname="x"\ndependencies = ["gradio==4.0.0"]\n', "Gradio", "4.0.0")}


@pytest.mark.parametrize("name", FILES)
def test_each_file_type_is_read_and_matched(tmp_path, data, name):
    text, component, version = FILES[name]
    (tmp_path / name).write_text(text)
    for target in (tmp_path / name, tmp_path):
        found = [(u.component.name, (u.version or "").removeprefix("v")) for u in component_versions.uses(target)[0]]
        assert found == [(component, version)]
    f, _ = component_vulnerabilities.check(tmp_path / name, data, NOW)
    assert {x.rule for x in f} <= {"V001", "V005"} and f


@pytest.mark.parametrize("name, text", {
    "a.yml": 'services: {a: {image: "ollama/ollama:latest"}}', "b.yml": 'services: {a: {image: ollama/ollama}}', "c.yml": 'services: {a: {image: "n8nio/n8n:1.98"}}',
    "d.yml": 'services: {a: {image: "langgenius/dify-api:${TAG}"}}', "e.yml": 'services: {a: {image: "ollama/ollama@sha256:' + "0" * 64 + '"}}',
    "f.yml": "services: {a: {image: '${IMAGE}'}}", "helm.yaml": "{{- if .Values.on }}\nimage: ollama/ollama:{{ .Values.tag }}\n{{- end }}\n", "g.Dockerfile": "FROM python:3.12\nRUN pip install vllm\n",
    "requirements.txt": "vllm>=0.6.0\n", "requirements-any.txt": "vllm==0.6.*\n", "requirements-git.txt": "vllm @ git+https://github.com/vllm-project/vllm@main\n",
    "package.json": '{"dependencies": {"n8n": "^1.98.0"}}', "uv.lock": '[[package]]\nname = "vllm"\nsource = {git = "x"}\n', "v.Dockerfile": "FROM vllm/vllm-openai:${V}\n"}.items())
def test_a_version_that_moves_or_cannot_be_read_does_not_pass(tmp_path, data, name, text):
    (tmp_path / name).write_text(text)
    f, _ = component_vulnerabilities.check(tmp_path, data, NOW)
    assert [(x.rule, x.severity) for x in f] == [("V002", MED)]


def test_a_broken_file_does_not_pass_beside_a_good_one(tmp_path, data):
    f, _ = scan(tmp_path, data, uv__lock="not toml [", compose__yml='services: {a: {image: "ollama/ollama:0.7.0"}}')
    assert [(x.rule, x.file) for x in f] == [("V002", "uv.lock")]


def test_clean_versions_and_other_software_pass(tmp_path, data):
    f, notes = scan(tmp_path, data, compose__yml='services: {a: {image: "ollama/ollama:0.7.0"}, b: {image: "nginx:latest"}, c: {image: "langgenius/dify-api:1.0.0"}}', requirements__txt="requests>=2\n")
    assert f == [] and any("CVE-2026-4" in n for n in notes)  # and says which advisory could not be compared


def test_no_data_and_old_data_do_not_pass(tmp_path, data):
    f, _ = scan(tmp_path, data, compose__yml='services: {a: {image: "langgenius/dify-sandbox:0.2.1"}}')
    assert [(x.rule, x.severity) for x in f] == [("V003", MED)]
    f, _ = component_vulnerabilities.check(tmp_path / "repo", data, NOW + timedelta(days=60))
    assert "V004" in {x.rule for x in f}


def test_a_malicious_release_is_first_and_critical(tmp_path, data):
    f, _ = scan(tmp_path, data, requirements__txt="litellm==1.82.7\n")
    assert (f[0].rule, f[0].severity) == ("V005", CRIT) and "V001" == f[1].rule


def test_env_file_lock_file_and_included_requirements(tmp_path, data):
    f, _ = scan(tmp_path, data, compose__yml='services: {a: {image: "ollama/ollama:${TAG:-0.6.0}"}}', __env="TAG=0.7.0 # new\n")
    assert f == []
    (tmp_path / "repo/.env").unlink()
    assert {x.rule for x in component_vulnerabilities.check(tmp_path / "repo", data, NOW)[0]} == {"V001"}
    f, _ = scan(tmp_path / "2", data, requirements__txt="-r more/base.list\n", more_IN_base__list="-r ../requirements.txt\nvllm==0.6.0\n",
                package__json='{"dependencies": {"n8n": "^1.0.0"}}', **{"package-lock__json": '{"packages": {"node_modules/n8n": {"version": "1.99.0"}}}'})
    assert [(x.rule, x.file) for x in f] == [("V001", "more/base.list")]


def test_yaml_anchors_cannot_stop_the_check(tmp_path, data):
    bomb = "a0: &a0 {image: 'ollama/ollama:0.6.0'}\n" + "".join(f"a{i}: &a{i} [{', '.join([f'*a{i - 1}'] * 9)}]\n" for i in range(1, 30))
    f, _ = scan(tmp_path, data, compose__yml=bomb)
    assert [x.rule for x in f] == ["V001"]


def test_nothing_to_check_is_an_error(tmp_path, data):
    with pytest.raises(ValueError, match="没有找到"):
        component_vulnerabilities.check(tmp_path, data, NOW)


# ---------- report and update ----------

def test_the_report_has_id_range_fix_and_target(tmp_path, data):
    f, notes = scan(tmp_path, data, requirements__txt="\nvllm==0.6.0\n")
    assert (f[0].severity, f[0].line, f[0].control) == (CRIT, 2, "CLD-13") and all(x in f[0].evidence for x in ("GHSA-aaaa", "CVE-2026-1", ">=0.5.0 <0.6.4", "修复版本 0.6.4"))
    # 0.6.4 fixes the first advisory and is inside another one that names no fix.
    assert any("升级目标 0.6.4" in n and "还有 1 条" in n for n in notes)


def test_deploy_check_reports_the_component_once(tmp_path, data, monkeypatch):
    monkeypatch.setattr(component_vulnerabilities, "load", lambda path=None: data)
    (tmp_path / "compose.yml").write_text('services: {a: {image: "vllm/vllm-openai:v0.6.3"}, b: {image: "ollama/ollama:0.7.0"}, c: {image: "n8nio/n8n:1.70"}}')
    f, notes = deployment_boundary.check(tmp_path)
    assert [(x.title, x.severity) for x in f if x.rule == "V001"] == [("vLLM 0.6.3 有 2 条公开漏洞（严重 1、低 1）", CRIT)]
    assert any("没有比较漏洞：n8n" in n for n in notes)


def test_deploy_check_still_accepts_any_file_it_accepted_before(tmp_path):
    for name, text in (("pod.json", '{"apiVersion": "v1", "kind": "Pod", "spec": {"containers": [{"image": "ollama/ollama:0.3.0"}]}}'), ("compose.conf", "services: {}")):
        (tmp_path / name).write_text(text)
        assert ("V001" in {x.rule for x in deployment_boundary.check(tmp_path / name)[0]}) == (name == "pod.json")


def test_update_replaces_the_file_only_when_everything_was_read(tmp_path, data, person):
    out = tmp_path / "vulns.json"
    before = out.read_text()
    with pytest.raises(ValueError, match="缺少 npm"):
        vulnerability_update.update(str(export(tmp_path / "part", {k: v for k, v in EXPORT.items() if k != "npm"})), out)
    broken = export(tmp_path / "broken")
    (broken / "npm.zip").write_bytes(b"half a file")
    with pytest.raises(ValueError, match="损坏"):
        vulnerability_update.update(str(broken), out)
    with pytest.raises(ValueError, match="减少了一半以上.*n8n"):
        vulnerability_update.update(str(export(tmp_path / "less", {**EXPORT, "npm": []})), out)
    assert out.read_text() == before
    code, text = person("configuration-checks", "component-vulnerabilities", "update", "--source", str(tmp_path / "osv"), "--out", str(tmp_path / "new.json"), "--force")
    assert code == 0 and "Dify Sandbox：没有数据" in text and (tmp_path / "new.json").read_text() == before


def test_update_for_every_check_is_logged_with_the_source(tmp_path, data, person):
    code, text = person("configuration-checks", "component-vulnerabilities", "update", "--source", str(tmp_path / "osv"), "--force")
    assert code == 0 and str(state_files.path("ai_vulns.json")) in text and json.loads(state_files.path("ai_vulns.json").read_text())["vulns"] == json.loads((tmp_path / "vulns.json").read_text())["vulns"]
    e = [x for x in Audit().read() if x["event"] == "vulnerability_data_updated"][-1]
    assert e["source"] == str(tmp_path / "osv") and e["records"] == len(data["vulns"]) and e["user"] and "vLLM" in e["fewer"]


def test_the_newer_of_two_data_files_is_used(tmp_path, data):
    mine, target = json.loads((tmp_path / "vulns.json").read_text()), state_files.path("ai_vulns.json")
    target.write_text(json.dumps(mine | {"date": "2020-01-01T00:00:00+00:00"}))
    assert len(vulnerability_records.load_osv()["vulns"]) > 1000
    target.write_text(json.dumps(mine | {"date": datetime.now(timezone.utc).isoformat()}))
    assert len(vulnerability_records.load_osv()["vulns"]) == len(mine["vulns"])
    target.write_text("{}")
    with pytest.raises(ValueError, match="无效"):
        vulnerability_records.load()


def test_data_from_the_future_does_not_win_for_ever(tmp_path, data):
    target = state_files.path("ai_vulns.json")
    target.write_text((tmp_path / "vulns.json").read_text().replace(data["date"], "2099-01-01T00:00:00+00:00"))
    with pytest.raises(ValueError, match="在将来"):
        vulnerability_records.load()
    vulnerability_update.update(str(tmp_path / "osv"), force=True)
    assert vulnerability_records.load()


def test_a_download_has_a_limit(tmp_path, monkeypatch):
    class Endless:
        raise_for_status = staticmethod(lambda: None)
        __enter__ = lambda self: self
        __exit__ = lambda *_: None
        iter_bytes = staticmethod(lambda: itertools.repeat(b"x" * 1000))
    monkeypatch.setattr("httpx2.stream", lambda *a, **k: Endless())
    monkeypatch.setattr(vulnerability_update, "MAX_ARCHIVE", 10_000)
    with pytest.raises(ValueError, match="超过"):
        vulnerability_update.update("https://example.com", tmp_path / "out.json", say=lambda x: None)
    assert not (tmp_path / "out.json").exists()


def test_the_shipped_data_is_small_and_complete(person):
    d = vulnerability_records.load()
    assert vulnerability_records.SHIPPED.stat().st_size < 1_000_000 and "CC-BY 4.0" in d["licence"] and d["source"] == vulnerability_update.SOURCE
    assert set(d["by"]) <= set(vulnerability_records.components())
    for v in d["vulns"]:  # every version in the file can be compared
        order = vulnerability_records.components()[v["component"]].order
        assert v.get("ranges") or v.get("versions")
        assert all(x == "0" or version_order.key(x, order) for r in v.get("ranges", []) for x in r if x), v["id"]
    assert "MAL-2026-2144" in ids("LiteLLM", "1.82.7", d) and "CVE-2026-151060" in ids("Higress", "2.2.7", d) and "CVE-2026-151060" not in ids("Higress", "2.2.8", d)
    code, text = person("configuration-checks", "component-vulnerabilities", "check", str(SAMPLES / "aivuln/bad"))
    assert code == 2 and all(x in text for x in ("vLLM 0.6.0", "Dify 0.6.8", "New API 0.4.0", "n8n 1.0.0", "Gradio 4.0.0", "V002", "V003", "V005", "另有"))
    assert not [x for x in component_vulnerabilities.check(SAMPLES / "aivuln/good", d, datetime.fromisoformat(d["date"]))[0] if x.rule != "V001"]
