"""The loop. Small on purpose: model, one tool, hard stops, everything logged."""

from __future__ import annotations

import os
import re
import time

from .config import configured_steps
from .exec import run_bash
from .prompt import system_prompt
from .provider import bash_tool_schema


def _price() -> tuple[float, float]:
    try:
        return float(os.environ.get("HX_PRICE_IN", "0")), float(os.environ.get("HX_PRICE_OUT", "0"))
    except ValueError:
        return 0.0, 0.0


def run_agent(
    task: str,
    *,
    scope,
    evidence,
    ledger,
    provider,
    model: str = "",
    pack: str = "offense",
    max_steps: int = 100,
    max_usd: float | None = None,
    max_minutes: float | None = 30.0,
    stall_steps: int = 10,
    env_extra: dict | None = None,
    cwd: str = ".",
    canary=None,
    timeout: float = 120.0,
    on_step=None,
    surface=None,
    on_tool_result=None,
) -> dict:
    system = system_prompt(
        scope.engagement,
        pack,
        {"steps": max_steps, "usd": max_usd, "canary": canary.url() if canary else None},
    )
    messages: list[dict] = [{"role": "user", "content": task}]
    tools = [bash_tool_schema()]
    evidence.emit("run.start", task=task, model=model or getattr(provider, "model", provider.name), pack=pack,
                  provider=provider.name, max_steps=max_steps, max_usd=max_usd)
    pin, pout = _price()
    usage = {"in": 0, "out": 0}
    cost = 0.0
    stop_reason = "max_steps"
    final = ""
    started = time.time()
    last_progress = 1
    step = 0
    seen_cmds: set[str] = set()

    def pressure(now_step: int, cmd: str, streak: int) -> str:
        parts = [f"steps_left={effective_max - now_step}", f"verdictless={streak}"]
        if surface is not None:
            try:
                entries = surface.all()
                untested = [e for e in entries if not e.tested]
                parts.append(f"untested={len(untested)}")
                if untested:
                    parts.append(f"next={untested[0].method} {untested[0].template}")
            except Exception:  # noqa: BLE001 - pressure text must never kill the run
                pass
        shape = re.sub(r"\s+", " ", re.sub(r"[0-9a-f]{8,}|\d+", "#", cmd.lower())).strip()
        if shape in seen_cmds:
            parts.append("REPEAT: same command shape already tried, pivot now")
        seen_cmds.add(shape)
        return "[" + " | ".join(parts) + "]"

    def progress() -> set:
        """Distinct verdict/claim states seen so far.

        A repeated oracle call with the same finding and outcome is not progress; a new verdict,
        a new finding key or a claim advancing to proven is.
        """
        marks = set()
        for e in evidence.events():
            if e["type"] == "oracle.result":
                marks.add(("verdict", e.get("oracle"), e.get("status"), e.get("grade"),
                           e.get("finding_key"), e.get("reason")))
        for c in ledger.all():
            marks.add(("claim", c.get("id"), c.get("status")))
        return marks

    seen = progress()
    effective_max = max_steps

    def configured_cap() -> int | None:
        for root in (evidence.root, os.path.join(cwd, ".hx")):
            cap = configured_steps(root)
            if cap is not None:
                return cap
        return None

    while step < effective_max:
        configured = configured_cap()
        if configured is not None:
            effective_max = configured
        if step >= effective_max:
            break
        step += 1
        if max_minutes and (time.time() - started) / 60.0 > max_minutes:
            stop_reason = "time_budget"
            break
        resp = provider.complete(system, messages, tools)
        usage["in"] += resp.usage.get("in", 0)
        usage["out"] += resp.usage.get("out", 0)
        cost = (usage["in"] * pin + usage["out"] * pout) / 1_000_000
        evidence.emit("model.turn", step=step, text_head=(resp.text or "")[:1200],
                      tool_calls=[{"name": c.name, "input": c.input} for c in resp.tool_calls],
                      usage=resp.usage, cost_usd=round(cost, 6))
        if on_step:
            on_step(step, resp)

        messages.append(
            {
                "role": "assistant",
                "content": resp.text or "",
                "tool_calls": [{"id": c.id, "name": c.name, "input": c.input} for c in resp.tool_calls],
            }
        )
        if not resp.tool_calls:
            stop_reason, final = "model_done", resp.text
            break

        for call in resp.tool_calls:
            if call.name != "bash":
                messages.append({"role": "tool", "tool_call_id": call.id, "name": call.name,
                                 "content": f"unknown tool {call.name!r}; the only tool is bash"})
                continue
            raw = call.input
            cmd = str(raw.get("cmd") or raw.get("command") or raw.get("script") or raw.get("code") or "").strip()
            if not cmd:
                evidence.emit("tool.error", reason="empty-cmd", keys=sorted(call.input))
                messages.append({"role": "tool", "tool_call_id": call.id, "name": "bash",
                                 "content": "NOTHING RAN: bash needs {\"cmd\": \"<shell command>\"}. "
                                            f"You sent keys {sorted(call.input)}. Send the command as a string in `cmd`."})
                continue
            result = run_bash(
                cmd,
                scope=scope,
                evidence=evidence,
                cwd=cwd,
                timeout=float(call.input.get("timeout") or timeout),
                run_id=evidence.run_id,
                extra_env=env_extra,
            )
            streak = 0 if progress() != seen else step - last_progress
            if on_tool_result:
                on_tool_result(step, call, result)
            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": call.id,
                    "name": "bash",
                    "content": _as_tool_text(result, step, effective_max, pressure(step, cmd, streak)),
                }
            )
        now = progress()
        if now != seen:
            last_progress, seen = step, now
        if max_usd and cost > max_usd:
            stop_reason = "budget"
            break
        if stall_steps > 0 and step - last_progress >= stall_steps:
            stop_reason = "no_progress"
            break

    summary = ledger.summary()
    wall_ms = int((time.time() - started) * 1000)
    evidence.emit("run.end", stop_reason=stop_reason, usage=usage, cost_usd=round(cost, 6), claims=summary,
                  steps=step, wall_ms=wall_ms, final_head=(final or "")[:2000])
    return {"run": evidence.run_id, "stop": stop_reason, "steps": step, "wall_s": round(wall_ms / 1000, 1),
            "usage": usage, "cost_usd": round(cost, 6), "claims": summary, "final": final}


def _as_tool_text(result: dict, step: int = 0, max_steps: int = 0, pressure: str = "") -> str:
    pace = f"[step {step}/{max_steps}] " if max_steps else ""
    tail = f" {pressure}" if pressure else ""
    if result.get("denied"):
        return pace + result["output"] + tail
    head = f"exit={result.get('exit_code')} time={result.get('elapsed_ms')}ms bytes={result.get('bytes')}"
    return f"{pace}{head}{tail}\n{result.get('output', '')}"


def claims_table(ledger) -> str:
    rows = ledger.all()
    if not rows:
        return "no claims yet"
    out = []
    for c in rows:
        verdict = c["verdicts"][-1] if c["verdicts"] else None
        tag = f"{verdict['status']}/{verdict['grade']}" if verdict else "-"
        out.append(f"{c['id']}  {c['status']:<10} {tag:<12} {c['subject'][:60]}")
    return "\n".join(out)

