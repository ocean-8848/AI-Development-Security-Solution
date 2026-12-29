"""K03 command `verdicts`: give the verdicts of this computer to others as one signed file, and take in such a file. Git or the device management carries it, there is no server."""
from __future__ import annotations

import base64
import json
import sys
import time
from pathlib import Path

from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from human_approval import reviewers
from inspection_runtime import local_keys
from inspection_runtime.data_types import printable
from inspection_runtime.state_store import canonical, emit, now_iso
from . import component_scan, imported_verdicts, package_check


NEVER = "这份文件从不包括：模型文件、MCP 工具列表、MCP Server 安装检查、写入前检查的片段、component-trust registry 的拒绝和撤销、其他扫描器的发现，以及从别处导入的结论。它们在其他电脑上不生效。结论按内容的指纹生效：那台电脑上的内容改过一个字符、换行符不同、多一个或少一个文件，就是另一份内容，要重新检查"


def own_key() -> str:
    return local_keys.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


def export(person: str | None) -> str:
    """The text of the file. A person does it: other computers refuse what stands in it. Imported verdicts are not in it, each computer signs only what it found itself."""
    reviewers.require(person, "导出结论", *imported_verdicts.ROLES)
    packages, suspended, packages_wait = package_check.own_verdicts()
    components, missing, left_out, components_wait = component_scan.own_verdicts()
    verdicts = packages + components
    # Said here and not by the command, so that no caller gets the file without it. The names are for this computer only; the file has the number
    for x in [f"⚠️  在其他电脑上不生效，或者可能不生效的不通过：{m}" for m in missing] + [f"⚠️  没有写进文件的禁用：{s}，由人暂停" for s in suspended]:
        print(x, file=sys.stderr)
    if n := packages_wait + components_wait:
        print(f"⚠️  另有 {n} 条需要人工评审的结论没有写进文件：没有检查完，只等大模型判断，规则已经更新，或原因只在 .git 目录中。重新检查后再导出", file=sys.stderr)
    print(NEVER, file=sys.stderr)
    if not verdicts:
        raise ValueError("这台电脑还没有可以导出的结论。先运行 component-trust package check <包@版本> 或 component-trust scan <路径>")
    payload = canonical({"made": time.time(), "verdicts": verdicts, "left_out": left_out})
    signature = base64.b64encode(local_keys.signing_key().sign(imported_verdicts.signed_bytes(payload))).decode()
    emit("verdicts_exported", "registry", person=person, count=len(verdicts))
    return json.dumps({"format": imported_verdicts.FORMAT, "payload": payload, "signature": signature}, ensure_ascii=False)


def arguments(p) -> None:
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("export", help="把本机的结论签名后写到标准输出。其中有包名和禁用原因，没有本机路径")
    x.add_argument("--by", required=True, metavar="PERSON")
    x = s.add_parser("import", help="导入一份签名的结论。只会让结论变严；旧的、没有签名的和不完整的文件被拒绝")
    x.add_argument("file", type=Path)
    x.add_argument("--public-key", required=True, metavar="HEX", help="导出方的公钥，从另一个渠道得到，不要从文件旁边取")
    x.add_argument("--from", required=True, dest="name", metavar="NAME", help="这是谁的结论，例如 安全组。它出现在每条结论中")
    s.add_parser("public-key", help="显示本机的公钥")
    s.add_parser("list", help="列出导入的结论")
    x = s.add_parser("forget", help="由人在终端撤下一方的全部结论。之后可以再导入它最新的文件")
    x.add_argument("who", help="导入时写的名称，或公钥"), x.add_argument("--by", required=True, metavar="PERSON"), reviewers.change_option(x)

    def run(a) -> int:
        if a.action == "export":
            reviewers.login(a.by)
            print(export(a.by))
        elif a.action == "public-key":
            print(own_key())
        elif a.action == "import":  # a damaged character breaks the signature, and take() says so
            r = imported_verdicts.take(a.file.read_text("utf-8", "replace"), a.public_key, a.name)
            print(f"已导入 {a.name} 的结论：不通过 {r['reject']} 条，需要评审 {r['review']} 条，通过 {r['pass']} 条（只作参考，本机仍要检查）" + (f"。较早的 {r['kept']} 条继续有效" if r["kept"] else ""))
            if r["left_out"]:
                print(f"⚠️  {printable(a.name)} 还有 {r['left_out']} 条不通过没有写进这份文件，或者只写进了一部分，在这里可能不生效。向对方核对：导出时的提示中有名称和原因", file=sys.stderr)
        elif a.action == "forget":
            reviewers.login(a.by)
            print(f"已撤下 {imported_verdicts.forget(a.who, a.by, a.change)} 条")
        else:
            for r in imported_verdicts.listing():
                what = f"{r['package']}@{r['version']}" if r["package"] else f"SHA-256 {r['digest']}"
                print(r["verdict"].lower(), printable(what), now_iso(r["at"])[:16], r["name"], r["issuer"][:16], sep="\t")
        return 0
    p.set_defaults(fn=run)
