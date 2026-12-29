"""A model stand-in for the weekly scale run's agents step (tests/scale/). Not for installs.

An OpenAI-compatible chat server that Bifrost routes to as its `openai` provider, so
every agent call takes the real path through the gateway and costs nothing. stdlib
only; runs in python:3.12-slim.

- POST /v1/chat/completions, streamed or whole: answers after STANDIN_DELAY_MS. A
  request offering tools gets STANDIN_TURNS tool-call turns (counted from the
  assistant turns already in its messages), each calling one of the tools it was
  offered, then its final answer: `conclude` when offered, plain text otherwise. A
  forced tool_choice or a json_schema response_format is answered in that shape,
  with arguments built from the schema it was handed.
- GET /v1/models lists the one model, STANDIN_MODEL.
- GET /stats: requests answered and the most held at once, since the last read.
"""

from __future__ import annotations

import json
import os
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DELAY_S = int(os.environ.get("STANDIN_DELAY_MS", "2000")) / 1000
TURNS = int(os.environ.get("STANDIN_TURNS", "4"))
MODEL = os.environ.get("STANDIN_MODEL", "standin")
# The estate reads a turn calls, first offered first; any other tool after these.
READS = ("findings_search", "search_findings", "list_findings", "telemetry_search",
         "get_finding", "entity_recall")
# Enum picks that end a run without the guard's second look (benign is reviewed).
PREFERRED = ("inconclusive", "needs_review", "suspicious", "unknown")
LOCK = threading.Lock()
STATS = {"requests": 0, "in_flight": 0, "in_flight_max": 0}


def example(schema: dict, depth: int = 0):
    """The smallest value that honours ``schema``: required keys, first fitting choice."""
    if not isinstance(schema, dict) or depth > 8:
        return "stand-in"
    for key in ("anyOf", "oneOf", "allOf"):
        if schema.get(key):
            return example(schema[key][0], depth + 1)
    if "const" in schema:
        return schema["const"]
    if schema.get("enum"):
        return next((v for v in PREFERRED if v in schema["enum"]), schema["enum"][0])
    kind = schema.get("type")
    if isinstance(kind, list):
        kind = next((k for k in kind if k != "null"), "string")
    if kind == "object" or "properties" in schema:
        props = schema.get("properties") or {}
        return {k: example(props.get(k, {}), depth + 1) for k in schema.get("required") or []}
    if kind == "array":
        return [example(schema.get("items") or {}, depth + 1)] * int(schema.get("minItems") or 0)
    if kind in ("integer", "number"):
        low = schema.get("minimum", 1)
        return int(low) if kind == "integer" else float(low)
    if kind == "boolean":
        return False
    return "x" * int(schema.get("minLength") or 0) or "stand-in"


def reply(body: dict) -> tuple[str, list[dict]]:
    """(text, tool calls) for one request."""
    tools = {t["function"]["name"]: t["function"].get("parameters") or {}
             for t in body.get("tools") or [] if t.get("type") == "function"}
    choice = body.get("tool_choice")
    if isinstance(choice, dict) and choice.get("function", {}).get("name") in tools:
        name = choice["function"]["name"]
        return "", [call(name, tools[name])]
    fmt = body.get("response_format") or {}
    if fmt.get("type") == "json_schema":
        return json.dumps(example((fmt.get("json_schema") or {}).get("schema") or {})), []
    if not tools or choice == "none":
        return "The stand-in has nothing further to add.", []
    turns = sum(1 for m in body.get("messages") or []
                if m.get("role") == "assistant" and m.get("tool_calls"))
    if turns < TURNS:
        reads = [n for n in READS if n in tools] or [n for n in tools if n != "conclude"]
        if reads:
            name = reads[turns % len(reads)]
            return "", [call(name, tools[name])]
    if "conclude" in tools:
        return "", [call("conclude", tools["conclude"])]
    return "The stand-in looked and has nothing further to add.", []


def call(name: str, schema: dict) -> dict:
    args = example(schema) if schema.get("properties") else {}
    # A search with something to search for, where the tool takes one.
    for key in ("query", "search", "q"):
        if key in (schema.get("properties") or {}):
            args[key] = "host-0042"
    return {"id": "call_" + uuid.uuid4().hex[:12], "type": "function",
            "function": {"name": name, "arguments": json.dumps(args)}}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args) -> None:  # one line per call is noise at 100 runs
        pass

    def send(self, status: int, payload: dict) -> None:
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        if self.path.rstrip("/") in ("/v1/models", "/models"):
            self.send(200, {"object": "list", "data": [
                {"id": MODEL, "object": "model", "created": 0, "owned_by": "stand-in"}]})
        elif self.path == "/stats":  # read and reset, so each level reads its own
            with LOCK:
                held = dict(STATS)
                STATS.update(requests=0, in_flight_max=STATS["in_flight"])
            self.send(200, held)
        else:
            self.send(200, {"status": "ok"})

    def do_POST(self) -> None:
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if not self.path.rstrip("/").endswith("/chat/completions"):
            return self.send(404, {"error": {"message": "not served"}})
        with LOCK:
            STATS["in_flight"] += 1
            STATS["in_flight_max"] = max(STATS["in_flight_max"], STATS["in_flight"])
        try:
            body = json.loads(raw or b"{}")
            time.sleep(DELAY_S)
            text, calls = reply(body)
            usage = {"prompt_tokens": max(1, len(raw) // 4),
                     "completion_tokens": max(1, len(text + json.dumps(calls)) // 4)}
            usage["total_tokens"] = usage["prompt_tokens"] + usage["completion_tokens"]
            finish = "tool_calls" if calls else "stop"
            head = {"id": "chatcmpl-" + uuid.uuid4().hex[:16], "created": int(time.time()),
                    "model": body.get("model") or MODEL}
            if body.get("stream"):
                self.stream(head, text, calls, finish, usage)
            else:
                message = {"role": "assistant", "content": text or None,
                           **({"tool_calls": calls} if calls else {})}
                self.send(200, {**head, "object": "chat.completion", "usage": usage, "choices": [
                    {"index": 0, "message": message, "finish_reason": finish}]})
        finally:
            with LOCK:
                STATS["in_flight"] -= 1
                STATS["requests"] += 1

    def stream(self, head: dict, text: str, calls: list, finish: str, usage: dict) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True

        def chunk(choices: list, **extra) -> None:
            data = {**head, "object": "chat.completion.chunk", "choices": choices, **extra}
            self.wfile.write(b"data: " + json.dumps(data).encode() + b"\n\n")

        delta: dict = {"role": "assistant", "content": text if text else ""}
        if calls:
            delta["tool_calls"] = [{"index": i, **c} for i, c in enumerate(calls)]
        chunk([{"index": 0, "delta": delta, "finish_reason": None}])
        chunk([{"index": 0, "delta": {}, "finish_reason": finish}])
        chunk([], usage=usage)
        self.wfile.write(b"data: [DONE]\n\n")
        self.wfile.flush()


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 512  # listen()'s backlog: 100 runs connect at once


if __name__ == "__main__":
    Server(("0.0.0.0", 8000), Handler).serve_forever()
