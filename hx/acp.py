"""ACP agent hosted over stdio (Agent Client Protocol).

Clients such as T3 Code launch `python -m hx acp`, negotiate protocol v1, open
a session in a working directory, then send prompts. Each prompt runs the
normal hacktop loop in that directory: scope lives at <cwd>/.hx/scope.json
(create it first with `hx init`), evidence and ledger persist between prompts,
and per-turn text/tool activity streams back as session/update notifications.

Implemented: initialize, authenticate (no-op), session/new, session/load
(history persisted in <cwd>/.hx/acp-history.jsonl and replayed),
session/prompt, session/cancel. MCP servers sent by the client are accepted
and ignored.
"""

from __future__ import annotations

import glob
import json
import os
import queue
import re
import sys
import tempfile
import threading

from . import cvss
from .config import configured_steps
from .evidence import Evidence
from .ledger import Ledger
from .loop import run_agent
from .provider import build
from .scope import Scope, default_scope_doc, scope_from_proposal
from .surface import Surface

VERSION = "0.1.0"

SCOPE_SYSTEM = """You draft the signed scope for a proof-first security harness from the user's request only.
Return ONLY one JSON object, no prose:
{"targets":[{"host":"...","port":443,"paths":["/*"],"methods":["*"]}],
 "deny":[{"host":"*.example.com","paths":["/logout"],"methods":["POST"]}]}
Rules:
- Only include hosts explicitly named in the request, or a wildcard *.domain when the request names
  the base domain, the wildcard itself, or at least two of its subdomains.
- Preserve ports from the request; use 443 for https and 80 for http when no port is given.
- Use deny for exclusions the user asks for: paths, methods, hosts or networks. Deny only narrows.
- Never use host "*" as an allow target, never invent unrelated hosts, and never include signatures,
  identities, credentials, or safety deny networks; the harness adds those.
- Return JSON only."""


def _extract_json(text: str) -> dict:
    raw = (text or "").strip()
    if raw.startswith("```"):
        raw = re.sub(r"^```[A-Za-z0-9_-]*\s*", "", raw)
        raw = re.sub(r"\s*```$", "", raw)
    start, end = raw.find("{"), raw.rfind("}")
    if start == -1 or end <= start:
        raise ValueError("no JSON object in scope proposal")
    proposal = json.loads(raw[start:end + 1])
    if not isinstance(proposal, dict):
        raise ValueError("scope proposal must be a JSON object")
    return proposal


class _Cancelled(Exception):
    pass


class AcpServer:
    def __init__(self, in_stream=None, out_stream=None, provider_factory=None,
                 max_steps: int | None = None, max_minutes: float = 30.0,
                 stall_steps: int | None = None, cvss_version: str = "4.0"):
        self.in_stream = in_stream or sys.stdin
        self.out_stream = out_stream or sys.stdout
        self.provider_factory = provider_factory or (lambda: build())
        self.max_steps = max_steps
        self.max_minutes = max_minutes
        self.stall_steps = stall_steps
        self.cvss_version = cvss.normalize_version(cvss_version)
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
            "session/load": self._session_load,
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
                "loadSession": True,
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
        self.sessions[session_id] = {
            "cwd": cwd, "root": os.path.join(cwd, ".hx"), "target": None, "auto": False,
            "cvss_version": self.cvss_version,
        }
        self.cancel_event(session_id)
        return {"sessionId": session_id}

    @staticmethod
    def _target_workdir(host: str, port: int) -> tuple[str, str]:
        safe = re.sub(r"[^A-Za-z0-9_.\-]+", "-", host)
        work = os.path.join(tempfile.gettempdir(), "hacktop-acp", f"{safe}-{port}")
        return work, os.path.join(work, ".hx")

    @staticmethod
    def _history_path(root: str) -> str:
        return os.path.join(root, "acp-history.jsonl")

    def _record(self, root: str, session_id: str, role: str, text: str) -> None:
        if not text:
            return
        try:
            os.makedirs(root, exist_ok=True)
            with open(self._history_path(root), "a") as f:
                f.write(json.dumps({"session_id": session_id, "role": role, "text": text}) + "\n")
        except OSError:
            pass

    def _history(self, root: str, session_id: str) -> list[dict]:
        try:
            with open(self._history_path(root)) as f:
                rows = [json.loads(line) for line in f if line.strip()]
        except (OSError, ValueError):
            return []
        return [r for r in rows if r.get("session_id") == session_id and r.get("text")]

    def _find_root(self, cwd: str, session_id: str) -> tuple[str, str]:
        candidates = [os.path.join(cwd, ".hx")]
        candidates += sorted(glob.glob(os.path.join(tempfile.gettempdir(), "hacktop-acp", "*", ".hx")))
        for root in candidates:
            if self._history(root, session_id):
                return root, os.path.dirname(root)
        return candidates[0], cwd

    @staticmethod
    def _core_request(text: str) -> str:
        """Strip T3's instruction wrapper so scope and target parsing see the user's request."""
        start, end = text.find("<user_request>"), text.find("</user_request>")
        if start != -1 and end > start:
            text = text[start + len("<user_request>"):end]
        return text.replace(
            "[T3 Code: this message came through T3 Code's tools, not from the user typing in this chat.]", ""
        ).strip()

    def _history_context(self, root: str, session_id: str) -> str:
        """Trimmed prior turns for the model. T3 wraps every prompt in a large
        instruction block; keep only the <user_request> core, capped."""
        parts = []
        for row in self._history(root, session_id):
            body = self._core_request(row["text"])
            parts.append(f"[{row.get('role')}] {body[:1500]}")
        joined = "\n".join(parts)
        return joined[-12000:] if len(joined) > 12000 else joined

    def _session_load(self, params: dict) -> dict:
        session_id = params.get("sessionId") or ""
        cwd = params.get("cwd") or os.getcwd()
        if not os.path.isabs(cwd):
            cwd = os.path.abspath(cwd)
        root, work_cwd = self._find_root(cwd, session_id)
        session = {"cwd": work_cwd, "root": root, "target": None, "targets": [],
                   "auto": work_cwd != cwd, "cvss_version": self.cvss_version}
        if session["auto"]:
            try:
                loaded = Scope.load(os.path.join(root, "scope.json")).targets
                session["targets"] = [(t.host, int(t.port or 80)) for t in loaded]
                session["target"] = session["targets"][0] if session["targets"] else None
            except Exception:  # noqa: BLE001 - history replay must not fail on a bad scope
                pass
        self.sessions[session_id] = session
        self.cancel_event(session_id)
        for i, row in enumerate(self._history(root, session_id)):
            kind = "user_message_chunk" if row.get("role") == "user" else "agent_message_chunk"
            self.notify_update(session_id, {
                "sessionUpdate": kind, "messageId": f"{session_id}-replay-{i}",
                "content": {"type": "text", "text": row["text"]},
            })
        return {}

    @staticmethod
    def _prompt_targets(text: str) -> list[tuple[str, int]]:
        import re

        found: list[tuple[str, int]] = []

        def add(host: str, port: int) -> None:
            item = (host.rstrip(".").lower(), int(port))
            if item not in found and len(found) < 8:
                found.append(item)

        for m in re.finditer(r"(https?)://([A-Za-z0-9_.\-]+)(?::(\d{1,5}))?", text):
            add(m.group(2), int(m.group(3) or (443 if m.group(1).lower() == "https" else 80)))
        for m in re.finditer(r"target[:\s]+([A-Za-z0-9_.\-]+)(?::(\d{1,5}))?", text, re.I):
            add(m.group(1), int(m.group(2) or 80))
        if found:
            return found
        m = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3}|localhost)(?::(\d{1,5}))?\b", text)
        if m:
            add(m.group(1), int(m.group(2) or 80))
            return found
        m = re.search(r"\b([A-Za-z0-9_\-]+(?:\.[A-Za-z0-9_\-]+)+\.(?:com|net|org|io|dev|app|local|test|internal))(?::(\d{1,5}))?\b", text)
        if m:
            add(m.group(1), int(m.group(2) or 80))
        return found

    @staticmethod
    def _prompt_target(text: str) -> tuple[str, int] | None:
        targets = AcpServer._prompt_targets(text)
        return targets[0] if targets else None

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

    @staticmethod
    def _deterministic_scope(parsed_targets: list[tuple[str, int]]) -> dict:
        host, port = parsed_targets[0]
        doc = default_scope_doc(host, port)
        for extra_host, extra_port in parsed_targets[1:]:
            doc["targets"].append({
                "host": extra_host, "port": extra_port, "paths": ["/*"], "methods": ["*"],
            })
        return doc

    @staticmethod
    def _add_loopback_origin(doc: dict, parsed_targets: list[tuple[str, int]]) -> str | None:
        if len(parsed_targets) != 1:
            return None
        host, _port = parsed_targets[0]
        if host not in ("127.0.0.1", "localhost", "::1"):
            return None
        other = "127.0.0.1" if host == "localhost" else "localhost"
        if any(t.get("host") == other for t in doc.get("targets", [])):
            return None
        first = next((t for t in doc.get("targets", []) if t.get("host") == host), None)
        if not first:
            return None
        extra = dict(first)
        extra["host"] = other
        doc.setdefault("targets", []).append(extra)
        return other

    def _propose_scope(self, provider, core_text: str, parsed_targets: list[tuple[str, int]]) -> dict:
        hints = "\n".join(f"- {host}:{port}" for host, port in parsed_targets)
        message = f"User request:\n{core_text}\n\nExplicit targets detected:\n{hints}"
        resp = provider.complete(SCOPE_SYSTEM, [{"role": "user", "content": message}], [])
        proposal = _extract_json(resp.text)
        return scope_from_proposal(proposal, parsed_targets, core_text)

    def _session_prompt(self, params: dict) -> dict:
        session_id = params.get("sessionId")
        session = self.sessions.get(session_id or "")
        if session is None:
            return {"stopReason": "refusal"}
        text = self._prompt_text(params)
        if not text:
            self.message(session_id, "Empty prompt.", "empty")
            return {"stopReason": "end_turn"}
        core_text = self._core_request(text)
        if core_text.startswith("/cvss"):
            parts = core_text.split()
            current = session.get("cvss_version", self.cvss_version)
            if len(parts) == 1:
                self.message(session_id, f"CVSS version for this thread: {current}. "
                                         "Use `/cvss 4.0` or `/cvss 3.1`.", "cvss")
            elif len(parts) == 2:
                try:
                    version = cvss.normalize_version(parts[1])
                except ValueError as e:
                    self.message(session_id, f"CVSS error: {e}", "cvss")
                else:
                    session["cvss_version"] = version
                    self.message(session_id, f"CVSS version set to {version} for this thread.", "cvss")
            else:
                self.message(session_id, "Usage: /cvss 4.0 | /cvss 3.1", "cvss")
            return {"stopReason": "end_turn"}
        if core_text.startswith("/report"):
            from . import report as report_mod

            try:
                text = report_mod.acp_report(
                    session["root"], cvss_version=session.get("cvss_version", self.cvss_version)
                )
            except Exception as e:  # noqa: BLE001
                text = f"Report unavailable: {e}"
            self.message(session_id, text, "report")
            return {"stopReason": "end_turn"}
        root = session["root"]
        scope_path = os.path.join(root, "scope.json")
        parsed_targets = self._prompt_targets(core_text)
        parsed_target = parsed_targets[0] if parsed_targets else None
        switching = False
        if session.get("auto") and parsed_targets and os.path.exists(scope_path):
            try:
                switching = not all(Scope.load(scope_path).covers(host, port)
                                    for host, port in parsed_targets)
            except Exception:  # noqa: BLE001
                switching = True
        provider = None
        if switching or not os.path.exists(scope_path):
            if parsed_target is None:
                self.message(
                    session_id,
                    f"No signed scope at {scope_path}. Hacktop will not run without one. "
                    f"Run this first, then send the prompt again: "
                    f"cd {session['cwd']} && hx init --target HOST:PORT",
                    "noscope",
                )
                return {"stopReason": "refusal"}
            host, port = parsed_target
            work, root = self._target_workdir(host, port)
            scope_path = os.path.join(root, "scope.json")
            source = "deterministic fallback"
            doc = None
            try:
                provider = self.provider_factory()
                doc = self._propose_scope(provider, core_text, parsed_targets)
                source = f"model proposal: {len(doc['targets'])} target(s), {len(doc['deny'])} deny rule(s)"
            except Exception as e:  # noqa: BLE001 - model scope is advisory; deterministic scope is the fallback
                doc = self._deterministic_scope(parsed_targets)
                if provider is not None:
                    source = f"deterministic fallback ({str(e)[:160]})"
            extra_origin = self._add_loopback_origin(doc, parsed_targets)
            Scope(doc, scope_path).save(scope_path)
            session.update(cwd=work, root=root, target=parsed_target, targets=parsed_targets, auto=True)
            second = f" (plus {extra_origin} for cross-origin browser proofs)" if extra_origin else ""
            count = f", {len(parsed_targets)} hosts" if len(parsed_targets) > 1 else ""
            self.message(session_id, f"Created signed scope for {host}:{port}{second}{count} at {scope_path}. "
                                     f"Working in {work}. Scope source: {source}.", "scope")
        try:
            if provider is None:
                provider = self.provider_factory()
        except Exception as e:  # noqa: BLE001
            self.message(session_id, f"Provider unavailable: {e}", "provider")
            return {"stopReason": "refusal"}

        cancel = self.cancel_event(session_id)
        agent_texts: list[str] = []
        history_context = self._history_context(root, session_id)
        self._record(root, session_id, "user", text)
        if history_context:
            text = f"Previous thread history:\n{history_context}\n---\nCurrent request:\n{text}"

        def on_step(step, resp) -> None:
            if cancel.is_set():
                raise _Cancelled()
            if resp.text:
                agent_texts.append(resp.text)
                self.message(session_id, resp.text, f"s{step}")
            for call in resp.tool_calls:
                self.notify_update(session_id, {
                    "sessionUpdate": "tool_call", "toolCallId": call.id,
                    "title": str(call.input.get("cmd") or call.name)[:120],
                    "kind": "execute", "status": "pending", "rawInput": call.input,
                })

        def on_tool_result(step, call, result) -> None:
            if cancel.is_set():
                raise _Cancelled()
            output = str(result.get("output") or "")[:2000]
            self.notify_update(session_id, {
                "sessionUpdate": "tool_call_update", "toolCallId": call.id, "status": "completed",
                "content": [{"type": "content", "content": {"type": "text", "text": output}}],
                "rawOutput": {"exit_code": result.get("exit_code"), "denied": bool(result.get("denied"))},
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
                # An interactive thread is bounded by its step cap. A short quiet window would
                # kill a long run that is still debugging or collecting a control.
                stall_steps=self.stall_steps if self.stall_steps is not None else cap,
                cwd=session["cwd"],
                on_step=on_step,
                on_tool_result=on_tool_result,
                surface=Surface(os.path.join(root, "surface.jsonl")),
            )
        except _Cancelled:
            cancel.clear()
            return {"stopReason": "cancelled"}
        claims = result.get("claims") or {}
        summary = (
            f"run {result.get('run')}: stop={result.get('stop')} steps={result.get('steps')} "
            f"claims={claims}"
        )
        from . import report as report_mod

        try:
            report_text = report_mod.acp_report(
                root, run=result.get("run"),
                cvss_version=session.get("cvss_version", self.cvss_version),
            )
        except Exception as e:  # noqa: BLE001
            report_text = f"Report unavailable: {e}"
        final_message = summary + ("\n\n" + report_text if report_text else "")
        self.message(session_id, final_message, "summary")
        self._record(root, session_id, "agent", "\n\n".join(agent_texts + [final_message]).strip())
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


def print_t3_config(provider: str = "", model: str = "", cvss_version: str = "4.0") -> None:
    """Print the exact T3 Code Local ACP fields to copy, one argument per row."""
    import shutil
    import sys

    if os.name == "nt":
        command, args = sys.executable, ["-m", "hx", "acp"]
    else:
        command, args = shutil.which("hx") or "hx", ["acp"]
    if provider:
        args += ["--provider", provider]
    if model:
        args += ["--model", model]
    if cvss_version and cvss.normalize_version(cvss_version) != cvss.DEFAULT_VERSION:
        args += ["--cvss", cvss.normalize_version(cvss_version)]
    print("T3 Code > Settings > Providers > Add provider > Local ACP command\n")
    print("Command:")
    print(f"  {command}\n")
    print("Arguments (one row each):")
    for i, arg in enumerate(args, 1):
        print(f"  {i}. {arg}")
    print("\nEnvironment rows: OPENAI_API_KEY, OPENAI_BASE_URL (if your provider needs them)")


def serve(provider_name: str | None = None, model: str = "", max_steps: int | None = None,
          max_minutes: float = 30.0, stall_steps: int | None = None,
          cvss_version: str = "4.0", in_stream=None, out_stream=None) -> int:
    server = AcpServer(
        in_stream=in_stream,
        out_stream=out_stream,
        provider_factory=lambda: build(provider_name, model or None),
        max_steps=max_steps,
        max_minutes=max_minutes,
        stall_steps=stall_steps,
        cvss_version=cvss_version,
    )
    return server.serve()
