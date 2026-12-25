"""ACP agent hosted over stdio (Agent Client Protocol).

Clients such as T3 Code launch `python -m hx acp`, negotiate protocol v1, open
a session in a working directory, then send prompts. Each prompt runs the
normal hacktop loop in that directory: scope lives at <cwd>/.hx/scope.json
(create it first with `hx init`), evidence and ledger persist between prompts,
and per-turn text/tool activity streams back as session/update notifications.

Only the baseline methods are implemented: initialize, authenticate (no-op),
session/new, session/prompt, session/cancel. Load/resume/list are not
advertised. MCP servers sent by the client are accepted and ignored.
"""

from __future__ import annotations

import json
import os
import queue
import sys
import threading

from .config import configured_steps
from .evidence import Evidence
from .ledger import Ledger
from .loop import run_agent
from .provider import build
from .scope import Scope
from .surface import Surface

VERSION = "0.1.0"


class _Cancelled(Exception):
    pass


class AcpServer:
    def __init__(self, in_stream=None, out_stream=None, provider_factory=None,
                 max_steps: int | None = None, max_minutes: float = 30.0):
        self.in_stream = in_stream or sys.stdin
        self.out_stream = out_stream or sys.stdout
        self.provider_factory = provider_factory or (lambda: build())
        self.max_steps = max_steps
        self.max_minutes = max_minutes
        self.sessions: dict[str, dict] = {}
        self.cancel_events: dict[str, threading.Event] = {}
        self.out_lock = threading.Lock()
        self.counter = 0

    # ---------- transport ----------

    def send(self, payload: dict) -> None:
        line = json.dumps(payload)
        with self.out_lock:
            self.out_stream.write(line + "\n")
            self.out_stream.flush()

    def reply(self, req_id, result=None, error=None) -> None:
        msg = {"jsonrpc": "2.0", "id": req_id}
        if error is not None:
            msg["error"] = error
        else:
            msg["result"] = result if result is not None else {}
        self.send(msg)

    def notify_update(self, session_id: str, update: dict) -> None:
        self.send({"jsonrpc": "2.0", "method": "session/update",
                   "params": {"sessionId": session_id, "update": update}})

    def message(self, session_id: str, text: str, tag: str) -> None:
        if text:
            self.notify_update(session_id, {
                "sessionUpdate": "agent_message_chunk",
                "messageId": f"{session_id}-{tag}",
                "content": {"type": "text", "text": text},
            })

    def cancel_event(self, session_id: str) -> threading.Event:
        return self.cancel_events.setdefault(session_id, threading.Event())

    # ---------- main loop ----------

    def serve(self) -> int:
        incoming: queue.Queue = queue.Queue()

        def reader() -> None:
            try:
                for line in self.in_stream:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        msg = json.loads(line)
                    except ValueError:
                        continue
                    if msg.get("method") == "session/cancel" and isinstance(msg.get("params"), dict):
                        sid = msg["params"].get("sessionId")
                        if sid:
                            self.cancel_event(sid).set()
                        continue
                    incoming.put(msg)
            finally:
                incoming.put(None)

        thread = threading.Thread(target=reader, daemon=True)
        thread.start()
        while True:
            msg = incoming.get()
            if msg is None:
                return 0
            self.handle(msg)

    def handle(self, msg: dict) -> None:
        method = msg.get("method")
        req_id = msg.get("id")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        if method is None:  # a response to something we sent; we send no requests
            return
        handler = {
            "initialize": self._initialize,
            "authenticate": lambda p: {},
            "session/new": self._session_new,
            "session/prompt": self._session_prompt,
        }.get(method)
        if handler is None:
            if req_id is not None:
                self.reply(req_id, error={"code": -32601, "message": f"method not found: {method}"})
            return
        try:
            result = handler(params)
        except Exception as e:  # noqa: BLE001 - one bad turn must not kill the connection
            print(f"acp: {method} failed: {e}", file=sys.stderr)
            if req_id is not None:
                self.reply(req_id, error={"code": -32603, "message": str(e)})
            return
        if req_id is not None:
            self.reply(req_id, result=result)

    # ---------- methods ----------

    def _initialize(self, params: dict) -> dict:
        version = params.get("protocolVersion")
        return {
            "protocolVersion": version if version == 1 else 1,
            "agentCapabilities": {
                "loadSession": False,
                "promptCapabilities": {"image": False, "audio": False, "embeddedContext": False},
                "mcpCapabilities": {"http": False, "sse": False},
            },
            "agentInfo": {"name": "hacktop", "title": "hacktop", "version": VERSION},
            "authMethods": [],
        }

    def _session_new(self, params: dict) -> dict:
        cwd = params.get("cwd") or os.getcwd()
        if not os.path.isabs(cwd):
            cwd = os.path.abspath(cwd)
        self.counter += 1
        session_id = f"hx-{self.counter}"
        self.sessions[session_id] = {"cwd": cwd, "root": os.path.join(cwd, ".hx")}
        self.cancel_event(session_id)
        return {"sessionId": session_id}

    def _prompt_text(self, params: dict) -> str:
        parts = []
        for block in params.get("prompt") or []:
            if not isinstance(block, dict):
                continue
            if block.get("type") == "text" and block.get("text"):
                parts.append(block["text"])
            elif block.get("type") == "resource_link" and block.get("uri"):
                parts.append(f"[resource: {block['uri']}]")
            elif block.get("type") == "resource" and isinstance(block.get("resource"), dict):
                text = block["resource"].get("text")
                if text:
                    parts.append(text)
        return "\n".join(parts).strip()

    def _session_prompt(self, params: dict) -> dict:
        session_id = params.get("sessionId")
        session = self.sessions.get(session_id or "")
        if session is None:
            return {"stopReason": "refusal"}
        text = self._prompt_text(params)
        if not text:
            self.message(session_id, "Empty prompt.", "empty")
            return {"stopReason": "end_turn"}
        root = session["root"]
        scope_path = os.path.join(root, "scope.json")
        if not os.path.exists(scope_path):
            self.message(
                session_id,
                f"No signed scope at {scope_path}. Run `hx init --target <host:port>` "
                "in this directory first, then send the prompt again.",
                "noscope",
            )
            return {"stopReason": "refusal"}
        try:
            provider = self.provider_factory()
        except Exception as e:  # noqa: BLE001
            self.message(session_id, f"Provider unavailable: {e}", "provider")
            return {"stopReason": "refusal"}

        cancel = self.cancel_event(session_id)
        seen_calls: list[str] = []

        def on_step(step, resp) -> None:
            if cancel.is_set():
                raise _Cancelled()
            if resp.text:
                self.message(session_id, resp.text, f"s{step}")
            for call in resp.tool_calls:
                seen_calls.append(call.id)
                self.notify_update(session_id, {
                    "sessionUpdate": "tool_call", "toolCallId": call.id,
                    "title": str(call.input.get("cmd") or call.name)[:120],
                    "kind": "execute", "status": "pending", "rawInput": call.input,
                })

        cap = self.max_steps or configured_steps(root) or _env_steps() or 100
        scope = Scope.load(scope_path)
        try:
            result = run_agent(
                text,
                scope=scope,
                evidence=Evidence(root),
                ledger=Ledger(os.path.join(root, "ledger.jsonl")),
                provider=provider,
                max_steps=cap,
                max_minutes=self.max_minutes,
                cwd=session["cwd"],
                on_step=on_step,
                surface=Surface(os.path.join(root, "surface.jsonl")),
            )
        except _Cancelled:
            cancel.clear()
            return {"stopReason": "cancelled"}
        for call_id in seen_calls:
            self.notify_update(session_id, {
                "sessionUpdate": "tool_call_update", "toolCallId": call_id, "status": "completed",
            })
        claims = result.get("claims") or {}
        summary = (
            f"run {result.get('run')}: stop={result.get('stop')} steps={result.get('steps')} "
            f"claims={claims}"
        )
        self.message(session_id, summary, "summary")
        cancel.clear()
        if result.get("stop") == "max_steps":
            return {"stopReason": "max_turn_requests"}
        return {"stopReason": "end_turn"}


def _env_steps() -> int | None:
    try:
        value = int(os.environ.get("HX_MAX_STEPS") or 0)
    except ValueError:
        return 0 or None
    return value or None


def serve(provider_name: str | None = None, model: str = "", max_steps: int | None = None,
          max_minutes: float = 30.0, in_stream=None, out_stream=None) -> int:
    server = AcpServer(
        in_stream=in_stream,
        out_stream=out_stream,
        provider_factory=lambda: build(provider_name, model or None),
        max_steps=max_steps,
        max_minutes=max_minutes,
    )
    return server.serve()
