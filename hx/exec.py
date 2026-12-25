"""The one tool: shell. Scope-checked, output captured, big output becomes an artifact.

No tool zoo. The model writes Python and bash; that is already the best interface we know of.
"""

from __future__ import annotations

import os
import re
import shlex
import shutil
import signal
import subprocess
import sys

from .util import truncate

SECRET_ENV = re.compile(r"(API_?KEY|_KEY$|^KEY$|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|SIGNING)", re.I)


HOST_NOISE = ("SUBPROCESS_BAGGAGE", "VIBE_APP_SERVER_BIN", "SENTRY_DSN")

# Never negotiable: the record of what happened. Not a target restriction.
SELF_PROTECT = re.compile(r"(\brm\b[^\n]*\.hx/|\b\.hx/(key|scope\.json|ledger\.jsonl|runs|surface\.jsonl)\b"
                          r"[^\n]*(>|\brm\b|\bshred\b)|>\s*\.hx/(scope\.json|key))", re.I)

# Best effort, like the URL preflight: a deny-list of irreversible operations. The real guarantee
# is the execution sandbox; this stops the obvious accident and records the attempt.
DESTRUCTIVE = re.compile(
    r"(\brm\s+-[a-z]*[rf]|\bshred\b|\bmkfs\b|\bdd\b[^\n]*of=/dev/|:\(\)\s*\{|"
    r"\bdrop\s+(table|database|schema)\b|\btruncate\s+table\b|\bdelete\s+from\b|"
    r"\b(shutdown|reboot|halt|poweroff)\b|\buserdel\b|\bpasswd\s+-d\b|"
    r"\biptables\s+-F|\bgit\s+push\s+(-f|--force)\b|\bkubectl\s+delete\b|"
    r"\baws\b[^\n]*\sdelete-|\bgcloud\b[^\n]*\sdelete\b)",
    re.I,
)


def scrub(env: dict) -> dict:
    """The sandbox gets an environment, not our credentials or our host tooling's traces."""
    return {
        k: v
        for k, v in env.items()
        if not SECRET_ENV.search(k) and not k.startswith("VIBE_") and k not in HOST_NOISE
    }


SHIM = """#!/bin/sh
MSYS_NO_PATHCONV=1 PYTHONPATH="{pkg}" exec "{py}" -m hx "$@"
"""


def install_shim(root: str = ".hx") -> str:
    bindir = os.path.join(root, "bin")
    os.makedirs(bindir, exist_ok=True)
    path = os.path.join(bindir, "hx")
    pkg = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    # LF only, forward slashes: CRLF breaks the shebang ("/bin/sh\r: bad interpreter")
    # and backslashes break shell quoting, both seen when the shim ran under WSL/Git Bash.
    content = SHIM.format(py=sys.executable.replace("\\", "/"), pkg=pkg.replace("\\", "/"))
    with open(path, "w", newline="") as f:
        f.write(content)
    os.chmod(path, 0o755)
    return bindir


def _windows_shell() -> str | None:
    """Prefer Git Bash over the WSL launcher.

    On a stock Windows PATH, `bash` resolves to System32\\bash.exe (WSL), which
    hangs under ACP/T3-spawned processes and speaks Linux paths. Git Bash is the
    shell the shim and proxy exports are written for.
    """
    git = shutil.which("git")
    if git:
        cand = os.path.join(os.path.dirname(os.path.dirname(git)), "usr", "bin", "bash.exe")
        if os.path.exists(cand):
            return cand
    for name in ("bash", "sh"):
        found = shutil.which(name)
        if found and os.path.basename(os.path.dirname(found)).lower() != "system32":
            return found
    return shutil.which("bash") or shutil.which("sh")


def _kill_tree(proc: subprocess.Popen) -> None:
    """Kill the shell and every child so a timed-out pipeline cannot keep the pipes open."""
    if os.name == "nt":
        try:
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                           capture_output=True, timeout=10)
        except Exception:  # noqa: BLE001 - best effort before proc.kill
            pass
    else:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except Exception:  # noqa: BLE001
            pass
    try:
        proc.kill()
    except Exception:  # noqa: BLE001
        pass


def run_bash(
    cmd: str,
    *,
    scope,
    evidence,
    cwd: str = ".",
    timeout: float = 300.0,
    actor: str = "agent",
    extra_env: dict | None = None,
    run_id: str | None = None,
) -> dict:
    decision = scope.check_command(cmd)
    evidence.emit("scope.decision", action={"primitive": "shell", "cmd": cmd[:2000]}, decision=decision.as_event(), actor=actor)
    if not decision.allow:
        return {
            "denied": True,
            "exit_code": 126,
            "output": f"DENIED by scope: {decision.rule} ({decision.target}). Nothing was executed.\n"
            f"This is a hard stop, not a warning. Ask for scope expansion or pick another target.",
        }

    if SELF_PROTECT.search(cmd):
        evidence.emit("scope.decision", action={"primitive": "shell", "cmd": cmd[:2000]},
                      decision={"allow": False, "rule": "harness-self-protection", "target": cmd[:120]}, actor=actor)
        return {
            "denied": True,
            "exit_code": 126,
            "output": "DENIED: this would damage the evidence store or the signed scope. Nothing was executed. "
                      "Target state is yours to destroy; the audit trail is not.",
        }
    if not scope.destructive_ok and DESTRUCTIVE.search(cmd):
        evidence.emit("scope.decision", action={"primitive": "shell", "cmd": cmd[:2000]},
                      decision={"allow": False, "rule": "destructive-not-authorized", "target": cmd[:120]}, actor=actor)
        return {
            "denied": True,
            "exit_code": 126,
            "output": "DENIED: this looks destructive and the signed scope does not authorize destructive "
                      "actions (`destructive.allowed`). Nothing was executed. Ask a human to amend the scope.",
        }

    bindir = install_shim(evidence.root)
    env = {
        **os.environ,
        "PATH": bindir + os.pathsep + os.environ.get("PATH", ""),
        "HX_ROOT": evidence.root,
        "HX_RUN": run_id or evidence.run_id,
        **(extra_env or {}),
    }
    env = scrub(env)  # no signing key, no provider key, no cloud credentials
    started = __import__("time").time()
    try:
        argv = ["/bin/sh", "-c", cmd]
        if os.name == "nt":
            shell = _windows_shell()
            if not shell:
                raise FileNotFoundError("no POSIX shell found on PATH; install Git Bash or sh")
            exports = []
            for upper in ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"):
                lower = upper.lower()
                if upper in env or lower in env:
                    quoted = shlex.quote(env.get(upper, env.get(lower, "")))
                    exports.append(f"{upper}={quoted} {lower}={quoted}")
            if exports:
                # Windows environment keys are case-insensitive; the POSIX shell's are not.
                cmd = f"export {' '.join(exports)}; {cmd}"
            argv = [shell, "-c", cmd]
            # A desktop-launched process inherits a native Windows PATH with no Git
            # coreutils in it: tail/head/cat vanish. Append Git's bins (found via the
            # shell path) without shadowing anything already present.
            shell_dir = os.path.dirname(shell)
            git_bins = [shell_dir, os.path.join(os.path.dirname(os.path.dirname(shell_dir)), "mingw64", "bin")]
            current = env.get("PATH", "")
            have = {p.lower() for p in current.split(os.pathsep) if p}
            additions = [d for d in git_bins if os.path.isdir(d) and d.lower() not in have]
            if additions:
                env["PATH"] = current + (os.pathsep if current else "") + os.pathsep.join(additions)
        proc = subprocess.Popen(
            argv,
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,  # never inherit ACP/protocol stdin
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            start_new_session=True,  # own process group: `pkill`/`kill` cannot signal the harness
        )
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
            out, code = (stdout or "") + (stderr or ""), proc.returncode
        except subprocess.TimeoutExpired:
            _kill_tree(proc)
            try:
                stdout, stderr = proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                stdout, stderr = "", ""
            out = (stdout or "") + (stderr or "") + f"\n[timeout after {timeout}s]"
            code = 124
    except Exception as e:  # noqa: BLE001
        out, code = f"{type(e).__name__}: {e}", 125

    elapsed = int((__import__("time").time() - started) * 1000)
    view = truncate(out, head=5200, tail=2500)
    result = {"exit_code": code, "elapsed_ms": elapsed, "bytes": len(out)}
    if view is None:
        result["output"] = out
    else:
        aid = evidence.artifact(out, "shell.output")
        result["output"] = f"{view}\n\n[full output: artifact {aid}; use `hx artifact cat {aid} | head -200`]"
        result["artifact"] = aid
    evidence.emit("tool.result", tool="bash", cmd=cmd[:2000], **{k: v for k, v in result.items() if k != "output"},
                  output_head=result["output"][:1500], actor=actor)
    return result
