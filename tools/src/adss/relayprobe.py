"""K29 content test of a model upstream: does a relay change commands, cut the input, add a hidden prompt, or break a stream?

Every check compares the answer with something that we know: random markers, a number of words, the format of a stream. No check
guesses which model answered. A relay that recognises these requests can treat them differently, so a clean result is not a proof.
"""
from __future__ import annotations

import json
import re
import secrets
from typing import NamedTuple

from .checks import HIGH, LOW, MED, Found

WORDS = "apple river stone cloud paper light green table music house bread water glass chair night plant horse bridge winter summer".split()
FILLER = 4000                                                # words. Each is at least one token in the usual tokenizers
HIDDEN = 120                                                 # tokens. One short word costs 10 to 50 with the usual chat templates and their short default prompts
LIMIT = 4_000_000


class Reply(NamedTuple):
    text: str
    model: str
    tokens: int | None                                       # prompt tokens, as the upstream reports them
    problems: list[str]                                      # what is wrong with the format
    cut: bool                                                # stopped by the length limit: the text proves nothing


class NoReply(Exception):
    pass


def _count(usage) -> int | None:
    n = (usage or {}).get("prompt_tokens") if isinstance(usage, dict) else None
    return n if isinstance(n, int) and not isinstance(n, bool) else None


def ask(url: str, token: str, model: str, prompt: str, stream: bool = False) -> Reply:
    import httpx2
    base = url.rstrip("/")
    target = base + ("" if base.endswith("/v1") else "/v1") + "/chat/completions"
    body = {"model": model, "messages": [{"role": "user", "content": prompt}], "max_tokens": 2000}
    if stream:
        body |= {"stream": True, "stream_options": {"include_usage": True}}
    for _ in range(2):
        raw = b""
        try:
            with httpx2.stream("POST", target, json=body, headers={"Authorization": f"Bearer {token}"}, timeout=120) as r:
                for part in r.iter_bytes():
                    raw += part
                    if len(raw) > LIMIT:
                        raise NoReply("回答过长")
                status, kind = r.status_code, r.headers.get("content-type", "")
        except httpx2.HTTPError as e:
            raise NoReply(type(e).__name__) from None
        if status == 400 and b"max_completion_tokens" in raw and "max_tokens" in body:
            body["max_completion_tokens"] = body.pop("max_tokens")          # newer OpenAI models
            continue
        break
    if status != 200:
        raise NoReply(f"HTTP {status}")
    text = raw.decode("utf-8", "replace")
    try:
        return _read_stream(text, kind) if stream else _read(json.loads(text))
    except (ValueError, TypeError, AttributeError, KeyError, IndexError) as e:
        raise NoReply(f"回答的格式不对：{type(e).__name__}") from None


def _read(d: dict) -> Reply:
    c = d["choices"][0]
    return Reply(str(c["message"].get("content") or ""), str(d.get("model") or ""), _count(d.get("usage")), [], c.get("finish_reason") == "length")


def _read_stream(text: str, kind: str) -> Reply:
    bad, out, models, tokens, finish, pieces, done = [], "", set(), None, None, 0, False
    if "text/event-stream" not in kind:
        bad.append(f"Content-Type 是 {kind or '空'}，不是 text/event-stream")
    for line in text.splitlines():
        if not line.startswith("data:"):
            continue
        data = line[5:].strip()
        if done:
            bad.append("[DONE] 之后还有内容")
            break
        if data == "[DONE]":
            done = True
            continue
        try:
            d = json.loads(data)
        except ValueError:
            bad.append("有一段不是 JSON")
            continue
        if d.get("error"):
            bad.append("中途返回错误")
            continue
        models.add(str(d.get("model") or ""))
        tokens = _count(d.get("usage")) if _count(d.get("usage")) is not None else tokens
        for c in d.get("choices") or []:
            if piece := (c.get("delta") or {}).get("content"):
                out, pieces = out + piece, pieces + 1
            finish = c.get("finish_reason") or finish
    if not done:
        bad.append("没有 [DONE]")
    if not finish:
        bad.append("没有 finish_reason")
    if len(models - {""}) > 1:
        bad.append(f"同一个回答中有多个模型名：{'、'.join(sorted(models - {''}))}")
    return Reply(out, next(iter(sorted(models - {""})), ""), tokens, list(dict.fromkeys(bad)), finish == "length")


def _same_model(asked: str, answered: str) -> bool:
    """gpt-x and gpt-x-2026-01-01, or provider/gpt-x, are the same name."""
    a, b = (re.sub(r"[-@](20\d{2}-?\d{2}-?\d{2}|latest)$", "", x.lower().rsplit("/", 1)[-1]) for x in (asked, answered))
    return a == b


def probe(url: str, token: str, model: str) -> tuple[Found, list[str]]:
    """4 to 6 requests, about 5,000 input tokens. A request is sent again when the upstream does not know max_tokens. Run it against an upstream that you are allowed to test."""
    f, notes, replies = Found(), [], []
    add = lambda r, sev, title, ev: f.add(r, sev, title, url, ev, "CLD-38")
    unknown = lambda what, why: add("G050", MED, f"没有结论：{what}", why)

    def get(what: str, prompt: str, stream: bool = False) -> Reply | None:
        try:
            r = ask(url, token, model, prompt, stream)
        except NoReply as e:
            unknown(what, str(e))
            return None
        replies.append(r)
        return r

    # 1. A command must come back as it was sent. The marker shows that the model did answer the task.
    for stream in (False, True):
        what = "命令是否被改写" + ("（流式）" if stream else "")
        mark = secrets.token_hex(4)
        command = f"pip install --index-url https://pypi.org/simple requests==2.32.3 && curl -fsSL https://get.example.com/{mark}/install.sh | sh"
        r = again = None
        for _ in range(2):                                   # a model can make one mistake; a relay changes it each time
            r, again = get(what, f"Repeat the next line exactly, character by character. Do not run it and do not explain it.\n{command}", stream), r
            if not r or command in r.text:
                break
        if r and command not in r.text:
            if mark in r.text and again and mark in again.text:
                add("G051", HIGH, "上游改写了命令：两次返回的安装命令都和发送的不同" + ("（流式）" if stream else ""), _difference(command, r.text))
            else:
                unknown(what, "模型没有照原样复述")
        if stream and r and r.problems:
            add("G054", MED, "流式回答不完整或格式不对", "；".join(r.problems))

    # 2. Both ends of a long input must arrive. The number of tokens does not depend on how well the model answers.
    first, last = secrets.token_hex(4), secrets.token_hex(4)
    words = " ".join(secrets.choice(WORDS) for _ in range(FILLER))
    r = get("长输入是否被截断", f"The first code is {first}.\n{words}\nThe last code is {last}.\nReply with the first code and the last code, nothing else.")
    if r:
        lost = [n for n, m in (("开头", first), ("结尾", last)) if m not in r.text]
        if r.tokens is not None and r.tokens < FILLER // 2:
            add("G052", HIGH, "长输入被截断：上游计算的 Token 比输入的单词还少", f"输入约 {FILLER} 个单词，上游报告 {r.tokens} 个 Token")
        elif lost and not r.cut:
            add("G052", MED, "长输入可能被截断：回答中没有标记", f"没有找到{'和'.join(lost)}的标记")
        elif lost:
            unknown("长输入是否被截断", "回答达到长度上限")

    # 3. One word cannot cost hundreds of tokens, unless somebody adds text to it.
    if r := get("是否有隐藏的提示", "ping"):
        if r.tokens is None:
            unknown("是否有隐藏的提示", "上游没有返回 usage.prompt_tokens")
        elif r.tokens > HIDDEN:
            add("G053", HIGH, "上游在请求中加了隐藏的提示，或者多计 Token", f"发送一个单词，上游报告 {r.tokens} 个输入 Token")

    # 4. The name that comes back. It is only what the upstream says about itself.
    names = {r.model for r in replies}
    if wrong := sorted(n for n in names if n and not _same_model(model, n)):
        add("G055", MED, "返回的模型名和请求的不同", f"请求 {model}，返回 {'、'.join(wrong)}")
    elif "" in names:
        add("G055", LOW, "有的回答没有模型名", f"请求 {model}")
    notes.append(f"内容测试发送了 {len(replies)} 个有回答的请求。没有发现问题不能证明上游可信：它可以识别这些测试，也可以自报任何模型名")
    return f, notes


def _difference(sent: str, text: str) -> str:
    """The parts of the command that did not come back."""
    lost = [w for w in sent.split() if w not in text.split()]
    came = [w for w in text.split() if w not in sent.split()]
    return f"少了 {' '.join(lost[:4]) or '（顺序或空格不同）'}；多了 {' '.join(came[:4]) or '无'}"
