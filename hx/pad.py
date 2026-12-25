"""Durable scratchpad: a checklist the model can exhaust instead of remembering in prose."""

from __future__ import annotations

import json
import os

from .surface import compact_plan, plan_commands
from .util import read_jsonl, utcnow

MARKS = {"open": "[ ]", "done": "[x]", "skipped": "[-]"}


def _next_id(items: list[dict]) -> str:
    used = {item.get("id") for item in items}
    n = 1
    while f"p{n}" in used:
        n += 1
    return f"p{n}"


def _proposal_item(p: dict) -> tuple[str, str, str] | None:
    if not p.get("oracle"):
        return None
    params = p.get("params") or {}
    target = (
        params.get("act_url") or params.get("path_other") or params.get("path")
        or params.get("url_template") or params.get("read_url") or ""
    )
    if isinstance(target, str) and not target.startswith("http") and params.get("base"):
        target = params["base"].rstrip("/") + "/" + target.lstrip("/")
    kind = params.get("kind") or params.get("class") or ""
    label = f"{p['oracle']}{' ' + str(kind) if kind else ''} {target}".strip()
    if p["oracle"] == "xss.execute" and params.get("view_path"):
        label += f" -> {params['view_path']}" + (" (auth)" if params.get("login_url") else "")
    command = plan_commands([p], short_subject=True)[0]
    return label, label, command


class Pad:
    def __init__(self, path: str = ".hx/pad.jsonl"):
        self.path = path
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)

    def all(self) -> list[dict]:
        return read_jsonl(self.path)

    def get(self, item_id: str) -> dict | None:
        return next((item for item in self.all() if item.get("id") == item_id), None)

    def _rewrite(self, items: list[dict]) -> None:
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            for item in items:
                f.write(json.dumps(item, sort_keys=True) + "\n")
        os.replace(tmp, self.path)

    def add(self, text: str, *, key: str = "", status: str = "open", note: str = "",
            command: str = "") -> dict:
        items = self.all()
        if key:
            existing = next((item for item in items if item.get("key") == key), None)
            if existing:
                return existing
        item = {
            "id": _next_id(items), "key": key, "text": text.strip(), "status": status,
            "note": note, "command": command, "created": utcnow(), "updated": utcnow(),
        }
        with open(self.path, "a") as f:
            f.write(json.dumps(item, sort_keys=True) + "\n")
        return item

    def update(self, item_id: str, *, status: str | None = None, note: str | None = None) -> dict | None:
        items = self.all()
        item = next((row for row in items if row.get("id") == item_id), None)
        if not item:
            return None
        if status is not None:
            item["status"] = status
        if note is not None:
            item["note"] = note[:600]
        item["updated"] = utcnow()
        self._rewrite(items)
        return item

    def seed(self, proposals: list[dict], *, compact: bool = True, exhaustive: bool = False) -> tuple[int, int]:
        """Add plan probes as open checklist items. Returns (added, total)."""
        items = self.all()
        existing = {item.get("key") for item in items if item.get("key")}
        ordered: list[tuple[str, str, str]] = []
        seen_keys: set[str] = set()

        def collect(rows: list[dict]) -> None:
            for p in rows:
                pair = _proposal_item(p)
                if not pair or pair[1] in seen_keys:
                    continue
                seen_keys.add(pair[1])
                ordered.append(pair)

        if compact:
            collect(compact_plan(proposals))
        if exhaustive or not compact:
            collect(proposals)
        added = 0
        for label, key, command in ordered:
            if key in existing:
                continue
            items.append({
                "id": _next_id(items), "key": key, "text": label, "status": "open",
                "note": "", "command": command, "created": utcnow(), "updated": utcnow(),
            })
            existing.add(key)
            added += 1
        if added:
            self._rewrite(items)
        return added, len(items)

    def next_open(self) -> dict | None:
        return next((item for item in self.all() if item.get("status", "open") == "open"), None)


def render_next(item: dict | None) -> str:
    if not item:
        return "no open items; run `hx pad ls`, `hx pad add <text>`, or `hx pad reopen <id>`"
    item_id = item.get("id", "?")
    command = item.get("command") or ""
    lines = [f"next: {item_id}  {item.get('text', '')}"]
    if command:
        lines.append(f"run: {command} --pad {item_id}")
        lines.append(f"running it scratches {item_id} off automatically; or `hx pad skip {item_id} --note <reason>`")
    else:
        lines.append(f"manual item: do it, then `hx pad done {item_id} --note <result>` or `hx pad skip {item_id} --note <reason>`")
    return "\n".join(lines)


def render(items: list[dict]) -> str:
    if not items:
        return "scratchpad empty; run `hx pad seed` or `hx pad add <text>`"
    lines = []
    counts = {name: sum(1 for item in items if item.get("status") == name) for name in MARKS}
    if counts["open"]:
        first = next(item for item in items if item.get("status", "open") == "open")
        lines.append(render_next(first))
        lines.append("")
    for item in items:
        mark = MARKS.get(item.get("status", "open"), "[?]")
        note = f"  -- {item['note']}" if item.get("note") else ""
        lines.append(f"{mark} {item.get('id', '?'):<4} {item.get('text', '')}{note}")
    lines.append(
        f"{len(items)} items: {counts['open']} open, {counts['done']} done, {counts['skipped']} skipped"
    )
    return "\n".join(lines)
