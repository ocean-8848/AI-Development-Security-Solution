"""K29 the address of a model provider in a gateway: is it encrypted and approved?"""
from __future__ import annotations

import re

from inspection_runtime.finding_output import HIGH, Found

FAKE = re.compile(r"(?i)^(empty|none|null|na|n/a|no-?key.*|not-?needed|dummy.*|(my-)?fake.*|anything)$")  # for a local model that needs no key
OFFICIAL = ["openai.com", "anthropic.com", "googleapis.com", "amazonaws.com", "azure.com", "deepseek.com", "bigmodel.cn", "z.ai", "aliyuncs.com",
            "volces.com", "moonshot.cn", "minimaxi.com", "tencentcloudapi.com", "baidubce.com",
            "mistral.ai", "cohere.com", "groq.com", "x.ai", "siliconflow.cn"]


def bare(url: str) -> str:
    """An address without account, query and fragment: these can hold a secret."""
    return re.sub(r"//[^/@\s]*@", "//", re.split(r"[?#]", str(url))[0])


def upstream(f: Found, url: str, file: str, where: str, approved: list[str], line: int) -> None:
    host = (re.match(r"https?://(?:[^/@\s]*@)?([^/:\s]+)", url) or [None, ""])[1].lower()
    if not host or host in ("localhost", "127.0.0.1") or "." not in host:
        return
    if url.startswith("http://"):
        f.add("G001", HIGH, "上游地址没有加密", file, f"{where}: {bare(url)}", "CLD-38", line)
    known = approved or OFFICIAL
    if not any(host == d or host.endswith("." + d) for d in known):
        f.add("G002", HIGH, "上游不在批准清单中，可能是转售的中转 API：它能看到并修改全部内容", file, f"{where}: {host}", "CLD-38", line)
