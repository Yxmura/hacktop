"""Operator config stored beside scope/evidence: <root>/config.json.

Only max_steps for now. Written by `hx config set`, read by the CLI at launch
and by the loop every turn, so changing it mid-run takes effect next turn.
"""

from __future__ import annotations

import json
import os


def path(root: str) -> str:
    return os.path.join(root, "config.json")


def load(root: str) -> dict:
    try:
        with open(path(root)) as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def configured_steps(root: str) -> int | None:
    value = load(root).get("max_steps")
    return value if isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 100000 else None


def set_value(root: str, key: str, value) -> dict:
    data = load(root)
    data[key] = value
    os.makedirs(root, exist_ok=True)
    with open(path(root), "w") as f:
        json.dump(data, f, indent=2, sort_keys=True)
    return data


def unset_value(root: str, key: str) -> dict:
    data = load(root)
    data.pop(key, None)
    if data:
        with open(path(root), "w") as f:
            json.dump(data, f, indent=2, sort_keys=True)
    elif os.path.exists(path(root)):
        os.unlink(path(root))
    return data
