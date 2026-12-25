"""Every tool alone: build the wheels, put one tool and only its required packages into an empty environment, start it, do its core task, run its own tests.

    uv run python ci/check_isolation.py [tool …] [--jobs 4]

The other packages come in the versions of uv.lock, from the cache of uv or from the index. Exit code 1 when a tool fails."""
from __future__ import annotations

import argparse
import json
import os
import pty
import select
import subprocess
import sys
import tempfile
import time
import tomllib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
FOUND = {tomllib.loads(p.read_text("utf-8"))["project"]["name"]: p.parent for d in ("frameworks", "packages") for p in sorted((TOOLS / d).glob("*/pyproject.toml"))}
NAMES = [n for n, p in FOUND.items() if p.parent.name == "packages"]


def described(name: str) -> dict:
    return tomllib.loads((FOUND[name] / "pyproject.toml").read_text("utf-8"))


def required(name: str) -> set[str]:
    """The packages of this project that this one cannot do without, through all levels."""
    todo, seen = [name], set()
    while todo:
        if (n := todo.pop()) not in seen:
            seen.add(n)
            todo += [d for d in described(n)["project"]["dependencies"] if d in FOUND]
    return seen


def run(cmd: list, **more) -> subprocess.CompletedProcess:
    return subprocess.run([str(c) for c in cmd], capture_output=True, text=True, **more)


def must(cmd: list, **more) -> str:
    r = run(cmd, **more)
    if r.returncode:
        raise RuntimeError(f"{' '.join(map(str, cmd))[:300]}\n{(r.stdout + r.stderr)[-3000:]}")
    return r.stdout


def at_terminal(cmd: list, answers: list[str], cwd: Path, env: dict) -> subprocess.CompletedProcess:
    """A step that a person does in a terminal: each question gets the next answer."""
    pid, fd = pty.fork()
    if not pid:
        os.chdir(cwd)
        os.execve(str(cmd[0]), [str(c) for c in cmd], env)
    out, new, left, limit = b"", b"", list(answers), time.time() + 60
    while time.time() < limit:
        if not select.select([fd], [], [], 1)[0]:
            continue
        try:
            more = os.read(fd, 4096)
        except OSError:  # Linux says so at the end
            break
        if not more:
            break
        out, new = out + more, new + more
        if left and new.rstrip().endswith("：".encode()):
            os.write(fd, (left.pop(0) + "\n").encode())
            new = b""
    else:
        os.kill(pid, 9)
    return subprocess.CompletedProcess(cmd, os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), out.decode("utf-8", "replace"), "")


# The people of the examples. In a company, a person registers them in a terminal: reviewer-directory add
PASS = "example passphrase of the check"
PEOPLE = f"from human_approval import reviewers as r\nfor p, role in (('own', 'business'), ('dev', 'employee')): r._enter(p, p, role, '010-1', {PASS!r})"


def install(venv: Path, wheels: list[Path], versions: Path) -> None:
    """Files, not names: a package of the same name on an index can never be taken."""
    cmd = ["uv", "pip", "install", "--python", venv, "--constraint", versions, *wheels]
    if run([*cmd, "--offline"]).returncode:
        must(cmd)


def alone(name: str, dist: Path, versions: Path, top: Path) -> dict:
    start, out = time.time(), {"tool": name, "steps": 0, "tests": "", "error": ""}
    try:
        venv, work, want = top / name, top / f"{name}-work", required(name)
        work.mkdir()
        wheel = lambda n: next(dist.glob(f"{n.replace('-', '_')}-*.whl"))
        must(["uv", "venv", "--python", sys.executable, venv])
        install(venv, [wheel(n) for n in sorted(want)], versions)
        have = {x["name"] for x in json.loads(must(["uv", "pip", "list", "--python", venv, "--format", "json"]))} & set(FOUND)
        if have != want:
            raise RuntimeError(f"安装了 {sorted(have)}，声明的是 {sorted(want)}")
        env = {"PATH": f"{venv / 'bin'}:{os.environ['PATH']}", "HOME": str(work), "ADSS_HOME": str(work / "state"), "ADSS_LLM_BACKEND": "disabled-in-tests", "LANG": "en_US.UTF-8"}
        program, task = venv / "bin" / name, described(name)["tool"]["tool-map"]
        if task.get("people"):
            must([venv / "bin/python", "-c", PEOPLE], cwd=work, env=env)
        for step in [{"run": ["--help"], "says": f"usage: {name}"}, *task["steps"]]:
            cmd = [program, *(a.replace("{tools}", str(TOOLS)) for a in step["run"])]
            r = at_terminal(cmd, [PASS] * step["passphrase"], work, env) if "passphrase" in step else run(cmd, cwd=work, env=env, input=step.get("stdin", ""), timeout=120)
            if r.returncode != step.get("exit", 0) or step.get("says", "") not in r.stdout or "Traceback" in r.stderr:
                raise RuntimeError(f"{name} {' '.join(step['run'])} → 退出码 {r.returncode}\n{r.stdout[-1500:]}{r.stderr[-1500:]}")
            out["steps"] += 1
        install(venv, [wheel(n) for n in sorted(want | {"tool-testing"})], versions)
        r = run([venv / "bin/python", "-m", "pytest", "-q", "-p", "no:cacheprovider", "--import-mode=importlib", "-c", TOOLS / "pyproject.toml", "--rootdir", TOOLS, FOUND[name] / "tests"], cwd=work, env={**env, "PYTHONDONTWRITEBYTECODE": "1", "TOOLS_FOLDER": str(TOOLS)}, timeout=1500)
        out["tests"] = next((x for x in reversed(r.stdout.splitlines()) if " in " in x), "").strip("= ")
        if r.returncode:
            raise RuntimeError(f"测试没有通过\n{r.stdout[-4000:]}{r.stderr[-1500:]}")
        where = must([venv / "bin/python", "-c", f"import {name.replace('-', '_')} as m; print(m.__file__)"], cwd=work)
        if "site-packages" not in where:
            raise RuntimeError(f"用的是源码目录：{where}")
    except (RuntimeError, OSError, subprocess.SubprocessError, StopIteration) as e:
        out["error"] = str(e) or type(e).__name__
    return out | {"seconds": round(time.time() - start)}


def main() -> int:
    p = argparse.ArgumentParser(description="逐个检查每个工具能不能单独安装、运行和测试")
    p.add_argument("tool", nargs="*", help="默认是全部工具")
    p.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 2) // 2))
    a = p.parse_args()
    if unknown := set(a.tool) - set(NAMES):
        p.error(f"没有这些工具：{'、'.join(sorted(unknown))}")
    with tempfile.TemporaryDirectory() as d:
        top = Path(d).resolve()
        must(["uv", "build", "--wheel", "--all-packages", "--out-dir", top / "dist", TOOLS])
        names = [f"{n}==" for n in FOUND]
        lines = must(["uv", "export", "--project", TOOLS, "--frozen", "--no-hashes", "--no-emit-workspace", "--no-header"]).splitlines()
        (top / "versions.txt").write_text("\n".join(x for x in lines if "==" in x and not x.startswith(tuple(names))))
        failed = 0
        with ThreadPoolExecutor(a.jobs) as pool:
            for r in pool.map(lambda n: alone(n, top / "dist", top / "versions.txt", top), a.tool or NAMES):
                failed += bool(r["error"])
                print(f"{'⛔' if r['error'] else '✅'} {r['tool']:<22} 启动和核心任务 {r['steps']} 步  测试 {r['tests'] or '-'}  用时 {r['seconds']} 秒", flush=True)
                if r["error"]:
                    print("   " + r["error"].replace("\n", "\n   "), flush=True)
        print(f"{len(a.tool or NAMES)} 个工具，{failed} 个没有通过", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
