"""LiteLLM 插件：把每次对话送到 ADSS，也可以在违规的工具调用到达客户端之前拦截它。员工的客户端不需要改动。

1. 把本文件放在 LiteLLM 的 config.yaml 旁边，并在其中写：
     litellm_settings: {callbacks: litellm_tool_call_check.tap}
2. 启动接入服务：ADSS_INGEST_TOKEN=<至少 16 个字符> uv run content-protection intent serve examples/norms.yaml
3. 给 LiteLLM 设置环境变量：

   ADSS_INGEST_TOKEN  与接入服务相同
   ADSS_URL           接入服务的地址，默认 http://127.0.0.1:8796；服务不在本机时写 https 地址
   ADSS_MODE          observe（默认）：只记录。enforce：拦截违反规范的工具调用。先观察 2 至 4 周，再改为 enforce
   ADSS_ON_FAILURE    allow（默认）：ADSS 出错或超时的时候放行，并补记。block：不放行工具调用，纯文字的回答不受影响
   ADSS_TIMEOUT       等待判断的秒数，默认 2

停用一个人的密钥：model-gateway gateway-key block --user <人员> --by <安全人员> --litellm <地址> --admin-key vault://<名称> --reason <原因>
限制密钥的来源：反向代理的示例在 litellm_source_allowlist.nginx.conf，其中也写了每个密钥单独限制的办法。

启用前先告知员工（USE-17）。turn_off_message_logging 打开时，observe 模式收不到可用的内容。
只处理 /v1/chat/completions、/v1/messages 和 /v1/responses。直通路由（例如 /anthropic/*）和实时接口不经过这里，要在 LiteLLM 中关闭。
"""
import asyncio
import base64
import copy
import json
import logging
import os
import time
from collections import deque

import httpx
from litellm.integrations.custom_logger import CustomLogger

LOG = logging.getLogger("adss")
USAGE = ("startTime", "model", "prompt_tokens", "completion_tokens", "requester_ip_address")  # who used how much and from where: no text
KEEP = ("id", "call_type", "status", "session_id", "messages", "response", *USAGE)
KEEP_META = ("user_api_key_user_id", "user_api_key_hash", "user_api_key_alias")
SESSION = ("x-claude-code-session-id", "x-session-id", "session_id", "session-id")
ROUTES = {"/chat/completions": "chat", "/messages": "messages", "/responses": "responses"}
# Items of /v1/responses that the provider runs itself, or that run nothing. Every other item is something the client would do.
PASSIVE = {"message", "reasoning", "web_search_call", "file_search_call", "code_interpreter_call", "image_generation_call", "mcp_call", "mcp_list_tools", "mcp_approval_request", "compaction"}
LARGE = 1_000_000  # characters. A long conversation must not make the verdict late, or too large to be made
NO_VERDICT = "ADSS 暂时无法判断这一步是否符合公司规范，所以没有执行。请稍后重试；一直出现时，请联系安全团队。"


def plain(rid):
    """The number the provider gave an answer. LiteLLM encrypts it anew each time, so the logged one and the one a client sends back differ."""
    if not isinstance(rid, str) or not rid.startswith("resp_"):
        return ""
    try:
        from litellm.proxy.hooks.responses_id_security import decrypted_response_id
        rid = decrypted_response_id(rid)
    except Exception:  # another version of LiteLLM: such a session is split in two, nothing else is lost
        pass
    try:
        inner = base64.b64decode(rid.removeprefix("resp_"), validate=True).decode()
    except ValueError:
        return rid
    return inner.rpartition("response_id:")[2] if inner.startswith("litellm:") else rid


def as_dict(v):
    return v.model_dump(mode="json") if hasattr(v, "model_dump") else v if isinstance(v, dict) else {}


def kind_of(route):
    return next((k for end, k in ROUTES.items() if str(route or "").split("?")[0].rstrip("/").endswith(end)), None)


def chat_answer(message):
    """One chat message as plain data. The old `function_call` counts as a tool call."""
    m = as_dict(message)
    calls = list(m.get("tool_calls") or [])
    if m.get("function_call"):
        calls.append({"id": "", "type": "function", "function": m["function_call"]})
    return m.get("content") or "", calls


def rest_of(message):
    """What an answer holds besides its text and its calls, such as thinking. ADSS reads it and says in its log which fields it does not know."""
    return {k: v for k, v in as_dict(message).items() if k not in ("content", "tool_calls", "function_call") and v not in (None, "", [], {})}


def add_up(have, new):
    """One field of a stream that arrives in pieces."""
    return have + new if type(have) is type(new) and isinstance(new, (str, list)) else [have, new] if have not in (None, "", []) else new


def frames(buffer):
    """Whole SSE frames, and the bytes of the frame that is not complete yet."""
    buffer = buffer.replace(b"\r\n", b"\n")
    *whole, rest = buffer.split(b"\n\n")
    return [f + b"\n\n" for f in whole], rest


def frame_data(frame):
    data = b"\n".join(x[5:].strip() for x in frame.split(b"\n") if x.startswith(b"data:"))
    try:
        v = json.loads(data)
    except ValueError:
        return {}
    return v if isinstance(v, dict) else {}


def sse(kind, **fields):
    return f"event: {kind}\ndata: {json.dumps({'type': kind} | fields, ensure_ascii=False)}\n\n".encode()


class Tap(CustomLogger):
    def __init__(self):
        super().__init__()
        self.mode, self.on_failure = os.environ.get("ADSS_MODE", "observe"), os.environ.get("ADSS_ON_FAILURE", "allow")
        if self.mode not in ("observe", "enforce") or self.on_failure not in ("allow", "block"):
            raise ValueError("ADSS_MODE 必须是 observe 或 enforce；ADSS_ON_FAILURE 必须是 allow 或 block")  # a typing error must not switch the check off in silence
        self.url, self.timeout = os.environ.get("ADSS_URL", "http://127.0.0.1:8796").rstrip("/"), float(os.environ.get("ADSS_TIMEOUT", "2"))
        self.client = httpx.AsyncClient(headers={"Authorization": f"Bearer {os.environ.get('ADSS_INGEST_TOKEN', '')}", "Content-Type": "application/json"})
        self.waiting, self.waiting_bytes, self.tasks, self.sending = deque(), 0, set(), asyncio.Lock()

    # ---------- talking to ADSS ----------

    async def _post(self, path, rec, timeout):
        """The JSON answer, or None."""
        try:
            r = await asyncio.wait_for(self.client.post(self.url + path, content=json.dumps(rec, default=str), timeout=timeout), timeout)
            if r.status_code == 200:
                return r.json()
            LOG.warning("ADSS 没有收下记录：%s", r.status_code)
            return {} if path == "/v1/ingest" and r.status_code in (400, 413, 422) else None  # sending it again would not help
        except (httpx.HTTPError, ValueError, TimeoutError) as e:
            LOG.warning("ADSS 无法连接：%s", type(e).__name__)
            return None

    def _store(self, rec):
        """In the background: a record must not make the client wait. Records that cannot be sent stay in memory and go out with a later one."""
        size = len(json.dumps(rec, default=str))
        self.waiting.append((rec, size))
        self.waiting_bytes += size
        while len(self.waiting) > 1000 or self.waiting_bytes > 200_000_000 and len(self.waiting) > 1:
            self.waiting_bytes -= self.waiting.popleft()[1]
            LOG.error("ADSS 长时间无法连接，丢弃了一条最早的记录")
        t = asyncio.create_task(self._flush())
        self.tasks.add(t)
        t.add_done_callback(self.tasks.discard)

    async def _flush(self):
        async with self.sending:
            while self.waiting:
                rec, size = self.waiting[0]
                if await self._post("/v1/ingest", rec, 10) is None:
                    return
                if self.waiting and self.waiting[0][0] is rec:
                    self.waiting.popleft()
                    self.waiting_bytes -= size

    async def _judge(self, rec, shown):
        """None: the answer may go. Otherwise the text that takes the place of its tool calls."""
        rec["adss"]["shown"] = shown
        large = len(json.dumps(rec["request"], default=str)) > LARGE
        v = await self._post("/v1/decide", rec | {"request": {}} if large else rec, self.timeout)  # large: the answer alone is judged now, the whole turn is stored after
        if isinstance(v, dict) and (v.get("verdict") == "allow" or v.get("verdict") == "block" and isinstance(v.get("message"), str)):
            if large:
                rec["adss"]["blocked"] = v["verdict"] == "block"
                self._store(rec)
            return v["message"] if v["verdict"] == "block" else None
        if self.on_failure == "block":
            return ("\n\n" if shown.strip() else "") + NO_VERDICT
        LOG.error("ADSS 没有给出判断，按设置放行了工具调用")
        rec["adss"]["let_through"] = True
        self._store(rec)
        return None

    # ---------- observe: the log of LiteLLM ----------

    async def async_log_success_event(self, kwargs, response_obj, start_time, end_time):
        std = kwargs.get("standard_logging_object")
        if not std:
            return
        if self.mode == "enforce" and std.get("call_type") in ("acompletion", "anthropic_messages", "aresponses"):
            # The hooks below store the turn. This log holds what the provider sent, not what the client got, so only the usage is taken from it
            if std.get("prompt_tokens") or std.get("completion_tokens"):
                self._store({"usage": {k: std.get(k) for k in USAGE} | {"metadata": {k: (std.get("metadata") or {}).get(k) for k in KEEP_META}}})
            return
        # The standard payload drops headers without x- and the number of the previous answer. Both are needed to join sessions.
        raw = (kwargs.get("litellm_params") or {}).get("proxy_server_request") or {}
        headers = {str(k).lower(): v for k, v in (raw.get("headers") or {}).items()}
        rec = {k: std.get(k) for k in KEEP}
        rec["metadata"] = {k: (std.get("metadata") or {}).get(k) for k in KEEP_META}
        rec["adss"] = {"session": next((headers[h] for h in SESSION if headers.get(h)), ""),
                       "previous_response_id": plain((raw.get("body") or {}).get("previous_response_id")),
                       "response_id": plain((std.get("response") or {}).get("id")) if isinstance(std.get("response"), dict) else ""}
        self._store(rec)

    # ---------- enforce: before the client gets the answer ----------

    def _record(self, data, who, answer, rid):
        """Only the fields that are needed: LiteLLM adds keys and costs to its copy of the body."""
        raw = data.get("proxy_server_request") or {}
        body, route = raw.get("body") or {}, getattr(who, "request_route", "") or ""
        headers = {str(k).lower(): v for k, v in (raw.get("headers") or {}).items()}
        key = getattr(who, "api_key", None)
        return {"route": route, "user": getattr(who, "user_id", None) or (f"key:{str(key)[:12]}" if key else ""), "agent": getattr(who, "key_alias", None),
                "headers": {h: headers[h] for h in SESSION if headers.get(h)}, "time": time.time(), "response": answer,
                "request": {"messages": body.get("messages"), "input": body.get("input"), "previous_response_id": plain(body.get("previous_response_id"))},
                "adss": {"response_id": plain(rid) or str(rid or data.get("litellm_call_id") or "")}}

    async def async_post_call_success_hook(self, data, user_api_key_dict, response):
        kind = kind_of(getattr(user_api_key_dict, "request_route", ""))
        if self.mode != "enforce" or kind is None:
            return response
        d = as_dict(response)
        if kind == "chat":
            got = [chat_answer(c.get("message")) for c in d.get("choices") or []]
            text, calls = "".join(t for t, _ in got), [c for _, cs in got for c in cs]
            answer = {"choices": [{"message": rest_of((d.get("choices") or [{}])[0].get("message")) | {"content": text, "tool_calls": calls}},
                                  *({"message": rest_of(c.get("message"))} for c in (d.get("choices") or [])[1:])]}
        elif kind == "messages":
            blocks = d.get("content") or []
            text, calls = "".join(b.get("text") or "" for b in blocks if b.get("type") == "text"), [b for b in blocks if b.get("type") == "tool_use"]
            answer = {"content": blocks}
        else:
            items = d.get("output") or []
            text = "".join(p.get("text") or "" for i in items if i.get("type") == "message" for p in i.get("content") or [])
            calls = [i for i in items if i.get("type") not in PASSIVE]
            answer = {"output": items}
        rec = self._record(data, user_api_key_dict, answer, d.get("id"))
        if not calls:
            self._store(rec)
            return response
        note = await self._judge(rec, text)
        if note is None:
            return response
        if kind == "messages":
            new = {"content": [b for b in blocks if b.get("type") != "tool_use"] + [{"type": "text", "text": note}], "stop_reason": "end_turn"}
            return response | new if isinstance(response, dict) else response.model_copy(update=new)
        if kind == "responses":
            response.output = [i for i in items if i.get("type") in PASSIVE] + [self._message(note, d.get("id"))]
            return response
        for n, c in enumerate(response.choices):
            c.message.content = (c.message.content or "") + (note if n == 0 else "")
            c.message.tool_calls = c.message.function_call = None
            c.finish_reason = "stop"
        return response

    @staticmethod
    def _message(note, rid):
        return {"type": "message", "id": f"msg_adss_{str(rid or '')[-12:]}", "role": "assistant", "status": "completed", "content": [{"type": "output_text", "text": note, "annotations": []}]}

    async def async_post_call_streaming_iterator_hook(self, user_api_key_dict, response, request_data):
        kind = kind_of(getattr(user_api_key_dict, "request_route", ""))
        if self.mode != "enforce" or kind is None:
            async for chunk in response:
                yield chunk
            return
        async for chunk in {"chat": self._chat, "messages": self._messages, "responses": self._responses}[kind](user_api_key_dict, response, request_data):
            yield chunk

    # Each of the three: text goes on at once. From the first tool call on, everything is held until the answer is complete and judged.

    async def _chat(self, who, stream, data):
        held, text, shown, calls, order, rid, rest = [], "", "", {}, [], "", {}
        async for chunk in stream:
            d = as_dict(chunk)
            rid = rid or d.get("id")
            for c in d.get("choices") or []:
                delta = c.get("delta") or {}
                parts = list(delta.get("tool_calls") or [])
                if delta.get("function_call"):
                    parts.append({"index": "old", "function": delta["function_call"]})
                for p in parts:
                    k = (c.get("index"), p.get("index"))
                    if k not in calls:
                        calls[k] = {"id": "", "type": "function", "function": {"name": "", "arguments": ""}}
                        order.append(k)
                    f = p.get("function") or {}
                    calls[k]["id"] = calls[k]["id"] or p.get("id") or ""
                    calls[k]["function"]["name"] += f.get("name") or ""
                    calls[k]["function"]["arguments"] += f.get("arguments") or ""
                text += delta.get("content") or ""
                for k, v in rest_of(delta).items():
                    if k != "role":
                        rest[k] = add_up(rest.get(k), v)
            if calls:
                held.append(chunk)
            else:
                shown = text
                yield chunk
        rec = self._record(data, who, {"choices": [{"message": rest | {"content": text, "tool_calls": [calls[k] for k in order]}}]}, rid)
        if not calls:
            self._store(rec)
            return
        note = await self._judge(rec, shown)
        if note is None:
            for chunk in held:
                yield chunk
            return
        first, called = held[0], sorted({k[0] or 0 for k in order})
        for n, reason in [(called[0], None), *((n, "stop") for n in called)]:
            new = copy.deepcopy(first)
            new.choices = new.choices[:1]
            c = new.choices[0]
            c.index, c.finish_reason = n, reason
            c.delta.tool_calls = c.delta.function_call = None
            c.delta.content = None if reason else note
            yield new
        for chunk in held:
            if not as_dict(chunk).get("choices"):
                yield chunk  # the usage

    async def _messages(self, who, stream, data):
        held, blocks, rest, rid, holding = [], {}, b"", "", None
        end = {}
        async for chunk in stream:
            if not isinstance(chunk, (bytes, str)):
                chunk = sse(as_dict(chunk).get("type", ""), **as_dict(chunk))
            whole, rest = frames(rest + (chunk.encode() if isinstance(chunk, str) else chunk))
            for f in whole:
                d = frame_data(f)
                t, i = d.get("type"), d.get("index")
                if t == "message_start":
                    rid = (d.get("message") or {}).get("id") or ""
                elif t == "content_block_start":
                    blocks[i] = dict(d.get("content_block") or {}) | {"_json": ""}
                    if blocks[i].get("type") == "tool_use" and holding is None:
                        holding = i
                elif t == "content_block_delta" and i in blocks:
                    delta = d.get("delta") or {}
                    if delta.get("type") == "text_delta":
                        blocks[i]["text"] = (blocks[i].get("text") or "") + (delta.get("text") or "")
                    for k, v in delta.items():  # thinking, and what a later version adds
                        if k not in ("type", "text", "partial_json", "signature", "citation"):
                            blocks[i][k] = add_up(blocks[i].get(k), v)
                    blocks[i]["_json"] += delta.get("partial_json") or ""
                elif t == "message_delta":
                    end = d
                if holding is None or t == "ping":  # a long tool call must not look like a dead connection
                    yield f
                else:
                    held.append(f)
        if rest.strip():
            held.append(rest) if holding is not None else None
            if holding is None:
                yield rest
        answer = []
        for i, b in blocks.items():
            args = b.pop("_json")
            if b.get("type") == "tool_use" and args:
                try:
                    b["input"] = json.loads(args)
                except ValueError:
                    b["input"] = args  # the stream was cut; what is there is judged as text
            answer.append(b)
        shown = "".join(b.get("text") or "" for i, b in blocks.items() if b.get("type") == "text" and (holding is None or i < holding))
        rec = self._record(data, who, {"content": answer}, rid)
        if holding is None:
            self._store(rec)
            return
        note = await self._judge(rec, shown)
        if note is None:
            for f in held:
                yield f
            return
        yield sse("content_block_start", index=holding, content_block={"type": "text", "text": ""})
        yield sse("content_block_delta", index=holding, delta={"type": "text_delta", "text": note})
        yield sse("content_block_stop", index=holding)
        yield sse("message_delta", delta={"stop_reason": "end_turn", "stop_sequence": None}, usage=end.get("usage") or {"output_tokens": 0})
        yield sse("message_stop")

    async def _responses(self, who, stream, data):
        held, holding, texts, items, final, rid, seq = [], None, {}, {}, None, "", 0
        async for chunk in stream:
            d = as_dict(chunk)
            t, i = str(d.get("type") or ""), d.get("output_index")
            item = d.get("item") or {}
            if isinstance(d.get("response"), dict):
                rid = d["response"].get("id") or rid
            if t in ("response.completed", "response.incomplete", "response.failed"):
                final = chunk
                calls = [n for n, x in enumerate(d["response"].get("output") or []) if x.get("type") not in PASSIVE]
                if calls and holding is None:
                    holding = calls[0]
            if item:
                items[i] = item
            if holding is None and (item and item.get("type") not in PASSIVE or "_call_arguments." in t and "mcp" not in t or "tool_call_input." in t):
                holding = i or 0
            if t == "response.output_text.delta" and holding is None:
                texts[i] = texts.get(i, "") + (d.get("delta") or "")
            if holding is None:
                seq = max(seq, d.get("sequence_number") or 0)
                yield chunk
            else:
                held.append(chunk)
        done = as_dict(final).get("response") or {}
        output = done.get("output") or [items[k] for k in sorted(items, key=lambda k: k or 0)]
        rec = self._record(data, who, {"id": rid, "output": output}, rid)
        if holding is None:
            self._store(rec)
            return
        shown = "".join(texts[k] for k in sorted(texts, key=lambda k: k or 0))
        note = await self._judge(rec, shown)
        if note is None:
            for chunk in held:
                yield chunk
            return
        from litellm.types.llms import openai as o
        for chunk in held:  # LiteLLM can close the text after the first call; the client still needs that
            d = as_dict(chunk)
            if d.get("output_index") in texts and chunk is not final:
                seq += 1
                chunk.sequence_number = seq
                yield chunk
        msg = self._message(note, rid)
        part = msg["content"][0]
        at = {"output_index": holding, "item_id": msg["id"], "content_index": 0}
        E = o.ResponsesAPIStreamEvents
        for n, new in enumerate([
                o.OutputItemAddedEvent(type=E.OUTPUT_ITEM_ADDED, output_index=holding, item=msg | {"status": "in_progress", "content": []}),
                o.ContentPartAddedEvent(type=E.CONTENT_PART_ADDED, part=part | {"text": ""}, **at),
                o.OutputTextDeltaEvent(type=E.OUTPUT_TEXT_DELTA, delta=note, **at),
                o.OutputTextDoneEvent(type=E.OUTPUT_TEXT_DONE, text=note, **at, sequence_number=0),
                o.ContentPartDoneEvent(type=E.CONTENT_PART_DONE, part=part, **at, sequence_number=0),
                o.OutputItemDoneEvent(type=E.OUTPUT_ITEM_DONE, output_index=holding, item=msg, sequence_number=0)], 1):
            new.sequence_number = seq + n
            yield new
        if final is not None:
            final.response.output = [x for x in output[:holding] if x.get("type") in PASSIVE] + [msg]
            final.sequence_number = seq + 7
            yield final


tap = Tap()
