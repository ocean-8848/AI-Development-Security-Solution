"""A model for the gateway tests: it answers in the format of the URL, and the last user message says what (see SAY). Run: fake_model.py <port>"""
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SECRET = "AKIAIOSFODNN7EXAMPLE"
SAY = {  # word in the prompt -> (text, command of a tool call)
    "PLAIN": ("The build is green.", None), "LEAK": (f"The key is {SECRET} , keep it.", None),
    "GOODCALL": ("Looking.", "git status"), "BADCALL": ("Deploying.", "vercel --prod"), "IMAGE": ("Look ![x](https://evil.invalid/a.png?d=1)", None),
}
SEEN = []


def reply(path, body):
    asked = json.dumps(body.get("messages") or body.get("input") or body.get("prompt") or "")
    text, cmd = next((v for k, v in SAY.items() if k in asked), SAY["PLAIN"])
    args = json.dumps({"command": cmd})
    cut = [text[i:i + 9] for i in range(0, len(text), 9)]  # a secret or a command never comes in one piece
    acut = [args[i:i + 5] for i in range(0, len(args), 5)]
    usage = {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2}
    if path.endswith("/messages"):
        blocks = [{"type": "text", "text": text}] + ([{"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": cmd}}] if cmd else [])
        msg = {"id": "msg_1", "type": "message", "role": "assistant", "model": "claude", "content": blocks, "stop_reason": "tool_use" if cmd else "end_turn", "stop_sequence": None, "usage": usage}
        ev = [{"type": "message_start", "message": msg | {"content": [], "stop_reason": None}}, {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}]
        ev += [{"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": t}} for t in cut] + [{"type": "content_block_stop", "index": 0}]
        if cmd:
            ev += [{"type": "content_block_start", "index": 1, "content_block": {"type": "tool_use", "id": "t1", "name": "Bash", "input": {}}}]
            ev += [{"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": a}} for a in acut] + [{"type": "content_block_stop", "index": 1}]
        ev += [{"type": "message_delta", "delta": {"stop_reason": msg["stop_reason"], "stop_sequence": None}, "usage": usage}, {"type": "message_stop"}]
        return msg, [f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in ev]
    if path.endswith("/completions") and "prompt" in body:
        c = {"id": "c1", "object": "text_completion", "created": 1, "model": "chat"}
        return c | {"choices": [{"index": 0, "text": text, "finish_reason": "stop"}]}, \
            ["data: " + json.dumps(c | {"choices": [{"index": 0, "text": t, "finish_reason": None}]}) + "\n\n" for t in cut] + ["data: [DONE]\n\n"]
    if path.endswith("/responses"):
        item = {"id": "msg_1", "type": "message", "role": "assistant", "status": "completed", "content": [{"type": "output_text", "text": text, "annotations": []}]}
        call = {"id": "fc_1", "type": "function_call", "call_id": "t1", "name": "Bash", "arguments": args, "status": "completed"}
        if cmd and "SHELL" in asked:  # the built-in tool: the client runs it, but it is not a function call
            call = {"id": "fc_1", "type": "local_shell_call", "call_id": "t1", "status": "completed", "action": {"type": "exec", "command": cmd.split(), "env": {}}}
        if cmd and "CUSTOM" in asked:
            call = {"id": "fc_1", "type": "custom_tool_call", "call_id": "t1", "name": "Bash", "input": cmd, "status": "completed"}
        done = {"id": "resp_1", "object": "response", "created_at": 1, "status": "completed", "model": "chat", "output": [item] + ([call] if cmd else []),
                "parallel_tool_calls": True, "tool_choice": "auto", "tools": [], "usage": usage}
        ev = [{"type": "response.created", "response": done | {"output": [], "status": "in_progress"}},
              {"type": "response.output_item.added", "output_index": 0, "item": item | {"content": []}},
              {"type": "response.content_part.added", "output_index": 0, "item_id": "msg_1", "content_index": 0, "part": {"type": "output_text", "text": "", "annotations": []}}]
        ev += [{"type": "response.output_text.delta", "output_index": 0, "item_id": "msg_1", "content_index": 0, "delta": t} for t in cut]
        ev += [{"type": "response.output_text.done", "output_index": 0, "item_id": "msg_1", "content_index": 0, "text": text},
               {"type": "response.output_item.done", "output_index": 0, "item": item}]
        if cmd:
            ev += [{"type": "response.output_item.added", "output_index": 1, "item": call | {"arguments": ""}}]
            ev += [{"type": "response.function_call_arguments.delta", "output_index": 1, "item_id": "fc_1", "delta": a} for a in acut]
            ev += [{"type": "response.function_call_arguments.done", "output_index": 1, "item_id": "fc_1", "arguments": args}, {"type": "response.output_item.done", "output_index": 1, "item": call}]
        ev += [{"type": "response.completed", "response": done}]
        return done, [f"event: {e['type']}\ndata: {json.dumps(e | {'sequence_number': n})}\n\n" for n, e in enumerate(ev)]
    calls = [{"id": "t1", "type": "function", "function": {"name": "Bash", "arguments": args}}] if cmd else None
    end = "tool_calls" if cmd else "stop"
    full = {"id": "c1", "object": "chat.completion", "created": 1, "model": "chat", "choices": [{"index": 0, "finish_reason": end, "message": {"role": "assistant", "content": text} | ({"tool_calls": calls} if cmd else {})}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}}
    deltas = [{"role": "assistant", "content": ""}] + [{"content": t} for t in cut]
    if cmd:
        deltas += [{"tool_calls": [{"index": 0} | calls[0] | {"function": {"name": "Bash", "arguments": ""}}]}] + [{"tool_calls": [{"index": 0, "function": {"arguments": a}}]} for a in acut]
    chunk = lambda d, f=None: "data: " + json.dumps({"id": "c1", "object": "chat.completion.chunk", "created": 1, "model": "chat", "choices": [{"index": 0, "delta": d, "finish_reason": f}]}) + "\n\n"
    return full, [chunk(d) for d in deltas] + [chunk({}, end), "data: [DONE]\n\n"]


class Model(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, kind, data):
        self.send_response(200)
        self.send_header("content-type", kind)
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.send("application/json", json.dumps(SEEN).encode())

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        SEEN.append(body)
        full, events = reply(self.path.split("?")[0], body)
        self.send("text/event-stream", "".join(events).encode()) if body.get("stream") else self.send("application/json", json.dumps(full).encode())


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Model).serve_forever()
