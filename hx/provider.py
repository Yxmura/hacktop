"""Providers: neutral message format in, tool calls out. Two real adapters + a stub for tests."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass, field


@dataclass
class ToolCall:
    id: str
    name: str
    input: dict


@dataclass
class Resp:
    text: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    usage: dict = field(default_factory=lambda: {"in": 0, "out": 0})
    stop: str = ""


def bash_tool_schema() -> dict:
    return {
        "name": "bash",
        "description": (
            "Run a shell command. This is your only tool: python3, curl, jq and the `hx` CLI are available. "
            "State is a persistent shell session on the target host. Long output is captured to an artifact; "
            "read it with `hx artifact cat <id>`. Network access is scope-enforced: a denial is final."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "cmd": {"type": "string", "description": "Command to run. Use heredocs/files for payloads, never huge inline strings."},
                "timeout": {"type": "number", "description": "Seconds, default 120."},
            },
            "required": ["cmd"],
        },
    }


def _post(url: str, payload: dict, headers: dict, timeout: float = 180.0) -> dict:
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST")
    req.add_header("content-type", "application/json")
    for k, v in headers.items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        body = e.read().decode(errors="replace")[:900]
        raise RuntimeError(f"{e.code} {e.reason} from {url}: {body}") from None


def openai_tools(tools: list[dict]) -> list[dict]:
    """Anthropic spells it input_schema; OpenAI-compatible APIs require parameters."""
    return [
        {
            "type": "function",
            "function": {
                "name": t["name"],
                "description": t["description"],
                "parameters": t.get("input_schema") or {"type": "object", "properties": {}},
            },
        }
        for t in tools
    ]


def openai_messages(system: str, messages: list[dict]) -> list[dict]:
    out = [{"role": "system", "content": system}]
    for m in messages:
        if m["role"] == "tool":
            out.append({"role": "tool", "tool_call_id": m["tool_call_id"], "content": m["content"]})
        elif m["role"] == "assistant":
            entry = {"role": "assistant", "content": m.get("content") or ""}
            if m.get("tool_calls"):
                entry["tool_calls"] = [
                    {
                        "id": tc["id"],
                        "type": "function",
                        "function": {"name": tc["name"], "arguments": json.dumps(tc["input"])},
                    }
                    for tc in m["tool_calls"]
                ]
            out.append(entry)
        else:
            out.append({"role": "user", "content": m["content"]})
    return out


class Provider:
    name = "base"

    def complete(self, system: str, messages: list[dict], tools: list[dict]) -> Resp:
        raise NotImplementedError


class AnthropicProvider(Provider):
    name = "anthropic"

    def __init__(self, model: str, api_key: str | None = None, base: str | None = None):
        self.model = model
        self.key = api_key or os.environ.get("ANTHROPIC_API_KEY", "")
        self.base = (base or os.environ.get("ANTHROPIC_BASE_URL") or "https://api.anthropic.com").rstrip("/")

    def _messages(self, messages: list[dict]) -> list[dict]:
        out: list[dict] = []
        for m in messages:
            if m["role"] == "user":
                out.append({"role": "user", "content": [{"type": "text", "text": m["content"]}]})
            elif m["role"] == "assistant":
                blocks = [{"type": "text", "text": m["content"]}] if m.get("content") else []
                for tc in m.get("tool_calls", []):
                    blocks.append({"type": "tool_use", "id": tc["id"], "name": tc["name"], "input": tc["input"]})
                out.append({"role": "assistant", "content": blocks})
            elif m["role"] == "tool":
                block = {"type": "tool_result", "tool_use_id": m["tool_call_id"], "content": m["content"]}
                if out and out[-1]["role"] == "user" and isinstance(out[-1]["content"], list) and all(
                    b.get("type") == "tool_result" for b in out[-1]["content"]
                ):
                    out[-1]["content"].append(block)
                else:
                    out.append({"role": "user", "content": [block]})
        return out

    def complete(self, system: str, messages: list[dict], tools: list[dict]) -> Resp:
        payload = {
            "model": self.model,
            "max_tokens": 8192,
            "system": system,
            "messages": self._messages(messages),
        }
        if tools:
            payload["tools"] = [
                {"name": t["name"], "description": t["description"], "input_schema": t["input_schema"]}
                for t in tools
            ]
        data = _post(
            self.base + "/v1/messages",
            payload,
            {"x-api-key": self.key, "anthropic-version": "2023-06-01"},
        )
        text, calls = "", []
        for block in data.get("content", []):
            if block.get("type") == "text":
                text += block.get("text", "")
            elif block.get("type") == "tool_use":
                calls.append(ToolCall(block["id"], block["name"], block.get("input") or {}))
        u = data.get("usage", {})
        return Resp(text, calls, {"in": u.get("input_tokens", 0), "out": u.get("output_tokens", 0)}, data.get("stop_reason", ""))


class OpenAIProvider(Provider):
    name = "openai"

    def __init__(self, model: str, api_key: str | None = None, base: str | None = None):
        self.model = model
        self.key = api_key or os.environ.get("OPENAI_API_KEY", "")
        self.base = (base or os.environ.get("OPENAI_BASE_URL") or "https://api.openai.com/v1").rstrip("/")

    def complete(self, system: str, messages: list[dict], tools: list[dict]) -> Resp:
        payload = {
            "model": self.model,
            "messages": openai_messages(system, messages),
        }
        if tools:
            payload["tools"] = openai_tools(tools)
        data = _post(self.base + "/chat/completions", payload, {"authorization": f"Bearer {self.key}"})
        choice = (data.get("choices") or [{}])[0]
        msg = choice.get("message") or {}
        calls = [
            ToolCall(tc["id"], tc["function"]["name"], json.loads(tc["function"].get("arguments") or "{}"))
            for tc in (msg.get("tool_calls") or [])
        ]
        content = msg.get("content") or ""
        if isinstance(content, list):  # some gateways return content blocks
            content = "".join(part.get("text", "") for part in content if isinstance(part, dict))
        u = data.get("usage", {})
        return Resp(
            content,
            calls,
            {"in": u.get("prompt_tokens", 0), "out": u.get("completion_tokens", 0)},
            choice.get("finish_reason", ""),
        )


class StubProvider(Provider):
    """Scripted responses. Used by tests so nothing touches the network."""

    name = "stub"

    def __init__(self, script: list[Resp]):
        self.script = list(script)
        self.calls: list[list[dict]] = []

    def complete(self, system: str, messages: list[dict], tools: list[dict]) -> Resp:
        self.calls.append(list(messages))
        if not self.script:
            return Resp("done", [], {"in": 1, "out": 1}, "end_turn")
        return self.script.pop(0)


def stub_from_script(path: str) -> StubProvider:
    """Hermetic loop: JSON list of {"text": str, "cmd": str} - cmd becomes one bash call."""
    with open(path) as f:
        script = json.load(f)
    out = []
    for i, step in enumerate(script):
        calls = [ToolCall(f"stub{i}", "bash", {"cmd": step["cmd"]})] if step.get("cmd") else []
        out.append(Resp(step.get("text", ""), calls, {"in": 1, "out": 1}))
    return StubProvider(out)


def build(name: str | None = None, model: str | None = None) -> Provider:
    name = (name or os.environ.get("HX_PROVIDER") or "").lower()
    model = model or os.environ.get("HX_MODEL")
    if name in ("", "auto"):
        name = "anthropic" if os.environ.get("ANTHROPIC_API_KEY") else "openai"
    if name in ("anthropic", "claude"):
        return AnthropicProvider(model or "claude-sonnet-4-6")
    if name in ("mistral", "mistralai", "la-plateforme"):
        return OpenAIProvider(
            model or "deepseek-v4-1-flash-1017",
            os.environ.get("MISTRAL_API_KEY"),
            os.environ.get("MISTRAL_BASE_URL") or "https://api.mistral.ai/v1",
        )
    if name == "stub":
        return stub_from_script(os.environ.get("HX_STUB_SCRIPT", "stub.json"))
    if name in ("openai", "compat", "openai-compatible", "ollama", "vllm", "openrouter"):
        return OpenAIProvider(model or "gpt-5.1")
    raise ValueError(f"unknown provider {name!r}")
