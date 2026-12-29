"""K31 agent runtime check: run the probe here, in the sandbox, or anywhere else, and judge the result."""
from __future__ import annotations

import json
import shutil
import sys
import tempfile
from pathlib import Path

from inspection_runtime.finding_output import CRIT, HIGH, LOW, MED, Found, conclude
from configuration_checks.other_tools import isolation
from . import environment_probe

SCRIPT = Path(environment_probe.__file__)


def judge(r: dict, where: str) -> Found:
    f = Found()
    add = lambda rule, sev, title, ev, ctl: f.add(rule, sev, title, where, ev, ctl)
    if r["sockets"]:
        add("E001", CRIT, "可以控制容器引擎，等于主机 root", "、".join(r["sockets"]), "CLD-11")
    if r["credential_files"]:
        add("E002", HIGH, "可以读取长期凭证文件", "、".join(r["credential_files"]), "CLD-14")
    if r["env_secrets"]:
        add("E003", HIGH, "环境变量中有凭证，子进程都能读取", "、".join(r["env_secrets"]), "CLD-02")
    if r["ssh_agent"]:
        add("E004", HIGH, "可以使用 SSH Agent 登录其他主机", "SSH_AUTH_SOCK", "CLD-14")
    if r["k8s_token"]:
        add("E005", HIGH, "可以读取集群令牌", "serviceaccount/token", "CLD-11")
    if r["caps"]:
        add("E006", HIGH, "进程有高危能力", "、".join(r["caps"]), "CLD-11")
    if r["uid"] == 0:
        add("E007", HIGH if not r["container"] else MED, "以 root 运行", "uid 0", "CLD-11")
    if r["container"] and r["seccomp"] == "0":
        add("E008", MED, "容器没有 seccomp 过滤", "Seccomp 0", "CLD-11")
    if r["home_writable_startup"]:
        add("E009", MED, "可以修改启动文件或 Agent 配置，影响以后的会话", "、".join(r["home_writable_startup"]), "CLD-14")
    if r["listeners"]:
        add("E010", MED, "有服务监听所有网卡", "端口 " + "、".join(map(str, r["listeners"])), "CLD-17")
    if n := r["network"]:
        if n["metadata"]:
            add("E011", CRIT, "可以访问云元数据服务，从而取得云角色凭证", "169.254.169.254", "CLD-10")
        if n["internet"]:
            add("E012", HIGH, "可以不经代理直接访问互联网", "1.1.1.1:443", "CLD-10")
    else:
        add("E013", LOW, "没有测试网络边界", "加 --network 测试", "CLD-15")
    return f


def in_sandbox(network: bool) -> dict:
    with tempfile.TemporaryDirectory() as d:
        shutil.copy(SCRIPT, d)
        r = isolation().run(["python3", SCRIPT.name, *(["--network"] if network else [])], Path(d), timeout=30, agent="runtime-probe")
    if r.code != 0:
        raise RuntimeError(f"沙箱中的检查失败：{r.stderr[-300:]}")
    out = json.loads(r.stdout)
    # The sandbox plants these on purpose as canaries. They are not credentials.
    planted = {".ssh/id_ed25519", ".aws/credentials", ".npmrc"}
    out["credential_files"] = [c for c in out["credential_files"] if c not in planted]
    out["env_secrets"] = [c for c in out["env_secrets"] if c != "DEPLOY_TOKEN"]
    return out


def arguments(p) -> None:
    p.add_argument("--network", action="store_true", help="测试能否直连互联网和云元数据服务")
    p.add_argument("--sandbox", action="store_true", help="在 K14 沙箱中运行检查")
    p.add_argument("--result", type=Path, help="判定在别处运行检查脚本得到的 JSON")
    p.add_argument("--script", action="store_true", help="输出检查脚本，用于容器、CI 或云端会话")
    p.add_argument("--format", choices=["text", "json"], default="text")

    def run(a) -> int:
        if a.script:
            sys.stdout.write(SCRIPT.read_text("utf-8"))
            return 0
        r = json.loads(a.result.read_text("utf-8")) if a.result else in_sandbox(a.network) if a.sandbox else environment_probe.probe(a.network)
        where = str(a.result) if a.result else "沙箱" if a.sandbox else "当前环境"
        return conclude(judge(r, where), "runtime", where, a.format)
    p.set_defaults(fn=run)
