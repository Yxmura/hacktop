"""Two killable HTTP workers for race.limit; stdlib only, no shared evidence writers."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

from .exec import scrub


def _error(spec: dict, message: str) -> dict:
    return {
        "url": spec.get("url", ""), "method": spec.get("method", "POST"),
        "status": 0, "error": message[:300], "headers": {}, "body": "",
        "request_headers": dict(spec.get("headers") or {}),
    }


def run_pair(specs: list[dict], timeout: float) -> list[dict]:
    """Run two requests concurrently and kill both at one total deadline."""
    if len(specs) != 2:
        raise ValueError("run_pair requires exactly two request specs")
    if timeout <= 0:
        raise ValueError("run_pair timeout must be positive")
    env = scrub(os.environ)
    package = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    env["PYTHONPATH"] = package + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    now = time.monotonic()
    deadline = now + timeout
    start_at = now + min(1.0, timeout / 4)
    processes: list[subprocess.Popen] = []
    results: list[dict] = []
    try:
        for _spec in specs:
            processes.append(subprocess.Popen(
                [sys.executable, "-m", "hx.race"],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, encoding="utf-8", errors="replace", env=env,
            ))
        for process, spec in zip(processes, specs):
            process.stdin.write(json.dumps({**spec, "start_at": start_at}))
            process.stdin.close()
        for process, spec in zip(processes, specs):
            remaining = deadline - time.monotonic()
            try:
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(process.args, timeout)
                process.wait(timeout=remaining)
                out, err = process.stdout.read(), process.stderr.read()
                try:
                    result = json.loads(out)
                    if not isinstance(result, dict) or "status" not in result:
                        raise ValueError("missing status")
                    results.append(result)
                except (json.JSONDecodeError, ValueError):
                    results.append(_error(spec, f"worker output: {err[-300:] or out[-300:]}"))
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                process.stdout.read()
                process.stderr.read()
                results.append(_error(spec, f"worker exceeded total deadline {timeout}s"))
    except OSError as e:
        results = [_error(spec, f"worker launch: {type(e).__name__}: {e}") for spec in specs]
    finally:
        for process in processes:
            if process.poll() is None:
                process.kill()
            try:
                process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                pass
            for pipe in (process.stdin, process.stdout, process.stderr):
                if pipe and not pipe.closed:
                    pipe.close()
    return results


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


def main() -> None:
    spec = json.load(sys.stdin)
    url, method = spec["url"], spec.get("method", "POST").upper()
    body = spec.get("body")
    data = body.encode() if isinstance(body, str) else body
    request = urllib.request.Request(url, data=data, method=method)
    for key, value in (spec.get("headers") or {}).items():
        request.add_header(key, value)
    start_at = float(spec.get("start_at", time.monotonic()))
    delay = start_at - time.monotonic()
    if delay > 0:
        time.sleep(delay)
    started = time.monotonic()
    try:
        with urllib.request.build_opener(_NoRedirect).open(
            request, timeout=float(spec.get("timeout", 10))
        ) as response:
            raw = response.read(4001)
            result = {
                "url": url, "method": method, "status": response.status,
                "headers": {key.lower(): value for key, value in response.headers.items()},
                "body": raw[:4000].decode("utf-8", "replace"), "body_truncated": len(raw) > 4000,
            }
    except urllib.error.HTTPError as e:
        try:
            raw = e.read(4001)
        finally:
            e.close()
        result = {
            "url": url, "method": method, "status": e.code,
            "headers": {key.lower(): value for key, value in (e.headers or {}).items()},
            "body": raw[:4000].decode("utf-8", "replace"), "body_truncated": len(raw) > 4000,
        }
    except Exception as e:  # noqa: BLE001 - transport failure is evidence, not a crash
        result = _error(spec, f"{type(e).__name__}: {e}")
    result["elapsed_ms"] = int((time.monotonic() - started) * 1000)
    result["request_headers"] = {
        key.lower(): value for key, value in request.header_items()
    }
    sys.stdout.write(json.dumps(result))


if __name__ == "__main__":
    main()
