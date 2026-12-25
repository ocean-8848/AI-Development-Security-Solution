"""A command loads its own module and what that needs. Everything else may be broken."""
import json
import os
import subprocess
import sys
from pathlib import Path

import code_map
import pytest

from adss import cli

SRC = code_map.sources()
SAMPLES = Path(__file__).parents[2] / "samples"
# Runs `adss …` in a new process in which the modules named in BROKEN cannot be imported
BREAK = """import importlib.abc, json, os, sys
class Broken(importlib.abc.MetaPathFinder):
    names = set(json.loads(os.environ["BROKEN"]))
    def find_spec(self, name, path=None, target=None):
        if name in self.names:
            raise ImportError("broken on purpose: " + name)
sys.meta_path.insert(0, Broken())
from adss import cli
cli.main()"""


def needs(command: str) -> set[str]:
    todo, seen, graph = [f"adss.{cli.COMMANDS[command][0]}"], {"adss", "adss.cli", "adss.models"}, code_map.imports(SRC)
    while todo:
        if (m := todo.pop()) not in seen:
            seen.add(m)
            todo += graph[m]
    return seen


def adss(*argv, broken=(), **env):
    return subprocess.run([sys.executable, "-c", BREAK, *map(str, argv)], capture_output=True, text=True, env={**os.environ, "BROKEN": json.dumps(sorted(broken)), **env})


@pytest.mark.parametrize("argv,code,said", [
    (["deploy-check", "--help"], 0, "usage: adss deploy-check"),
    (["deploy-check", SAMPLES / "deploy/bad"], 2, "B014"),
    (["people", "list"], 0, ""),
    (["siem", "run"], 0, "0 条新告警")])
def test_a_command_works_while_every_module_that_it_does_not_need_is_broken(argv, code, said):
    others = set(SRC) - needs(argv[0])
    assert len(others) > 30
    r = adss(*argv, broken=others)
    assert (r.returncode, r.stderr) == (code, "") and said in r.stdout


def test_the_other_command_is_really_broken():
    r = adss("redteam", "--help", broken={"adss.redteam"})
    assert r.returncode == 1 and "broken on purpose" in r.stderr
    assert adss("--help", broken=set(SRC) - {"adss", "adss.cli", "adss.models"}).returncode == 0


@pytest.mark.parametrize("argv,code", [(["deploy-check", "--help"], 0), (["people", "list"], 0), (["scan", "--help"], 0), (["guard", "--help"], 0),
                                       (["scan", SAMPLES / "benign/changelog", "--llm", "off"], 0)])
def test_a_wrong_model_setting_does_not_stop_a_command_that_asks_no_model(argv, code):
    r = adss(*argv, ADSS_LLM_TIMEOUT="invalid")
    assert (r.returncode, r.stderr) == (code, "")


def test_a_wrong_model_setting_counts_as_no_answer(monkeypatch):
    from adss import llm
    monkeypatch.setenv("ADSS_LLM_TIMEOUT", "invalid")
    monkeypatch.setenv("ADSS_LLM_BACKEND", "openai")
    monkeypatch.setenv("ADSS_LLM_BASE_URL", "http://127.0.0.1:9/v1")
    monkeypatch.setenv("ADSS_LLM_MODELS", "m")
    with pytest.raises(llm.JudgeUnavailable, match="ADSS_LLM_TIMEOUT"):
        llm.judge("skill", {"a": "text"})
    assert llm.judge_content("text") == "unavailable"


def test_the_table_says_what_the_modules_register():
    """The names, the help and the order. --help shows the table; the arguments come from the module."""
    import argparse
    import importlib
    said, real = {}, {}
    for command, (module, text) in cli.COMMANDS.items():
        said.setdefault(module, []).append((command, text))
    for module in said:
        sub = argparse.ArgumentParser().add_subparsers()
        importlib.import_module(f"adss.{module}").register(sub)
        real[module] = [(c.dest, c.help) for c in sub._choices_actions]
        assert list(sub.choices) == [c for c, _ in real[module]], "a command without a help line"
    assert said == real
