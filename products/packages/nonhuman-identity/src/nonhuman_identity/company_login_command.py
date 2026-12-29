"""K12 company login. Command `nonhuman-identity company-login`: is the login with the company's identity provider set up well, and whom does a token stand for."""
from __future__ import annotations

import re
import sys
from pathlib import Path

from inspection_runtime.data_types import printable
from . import agent_identities, company_login, gateway_login


def arguments(p) -> None:
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("check", help="检查配置，连接身份提供方，核对人员和角色")
    x.add_argument("config", type=Path, nargs="?", help="默认是 COMPANY_LOGIN 指定的文件，或状态目录中的 company-login.yaml")
    s.add_parser("whoami", help="从标准输入读一个令牌，说明它被认作谁")
    gateway_login.add_commands(s)

    def run(a) -> int:
        if a.action in ("token", "serve"):
            return gateway_login.run(a)
        if a.action == "check":
            for problem in (found := company_login.check(a.config)):
                print(problem)
            print(f"{len(found)} 个问题")
            return 2 if found else 0
        token = re.sub(r"\s", "", sys.stdin.read())
        if company_login.issuer_of(token) in company_login.load().workloads:
            w = company_login.workload(token)
            print("工作负载 " + "  ".join(f"{k}={printable(v)}" for k, v in w.items()) + f"  agent={agent_identities.bound_agent(w) or '没有绑定'}")
        else:
            who = company_login.mcp_user(token)
            print(f"员工 {who['id']}  角色={who['role']}")
        return 0
    p.set_defaults(fn=run)
