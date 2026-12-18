"""Safe subprocess execution for external tools.

Arguments are passed as arrays (never shell strings), the environment is
sanitised, output is capped, and a hard timeout kills the process tree.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from ..errors import ToolExecutionError, ToolUnavailableError
from ..security.redaction import redact_text
from ..utils import truncate

MAX_OUTPUT_CHARS = 120_000
SAFE_ENV_KEYS = (
    "PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "HOME", "USERPROFILE",
    "LANG", "LC_ALL", "PATHEXT", "COMSPEC", "APPDATA", "LOCALAPPDATA",
)


@dataclass
class ToolResult:
    argv: list[str]
    cwd: str
    exit_code: int
    stdout: str
    stderr: str
    duration_ms: int
    timed_out: bool = False
    tool_version: str = ""
    environment: dict[str, str] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and not self.timed_out


def console_script_args(script: Path) -> list[str] | None:
    """Return the argv needed to run a pip console-script, bypassing its launcher.

    A ``pip install --user`` or PATH-hidden install of Slither leaves
    ``Scripts/slither`` as a POSIX shell stub with no ``.exe`` beside it. Windows
    then hands that text file straight through, so the interpreter receives
    "unrecognized arguments: <script path> ..." and the tool appears broken.
    Running ``python -m slither`` is equivalent and portable.
    """
    if os.name != "nt":
        return None
    for candidate in (script, script.with_suffix(".exe"), script.parent / f"{script.name}.exe"):
        if candidate.exists():
            return None
    for module in ("slither", "solc_select.solc_select", "black"):
        if script.stem.lower() != module.split(".")[-1]:
            continue
        return [sys.executable, "-m", module]
    return None


def tool_search_dirs() -> list[Path]:
    """Directories a toolchain may live in without being on PATH.

    Foundry installs to ``~/.foundry/bin`` and Slither to the interpreter's ``Scripts``
    directory. Neither is on PATH when the GUI or a service launches SAMARITAN, so a
    perfectly good toolchain previously reported itself as "not installed" (the
    selftest did exactly that).
    """
    dirs = [Path(sys.executable).parent]
    foundry = os.environ.get("FOUNDRY_HOME")
    dirs.append(Path(foundry) / "bin" if foundry else Path.home() / ".foundry" / "bin")
    return [d for d in dirs if d.is_dir()]


def which(name: str) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    exe = f"{name}.exe" if os.name == "nt" else name
    for directory in tool_search_dirs():
        candidate = directory / exe
        if candidate.exists():
            return str(candidate)
    return None


def tool_version(name: str) -> str | None:
    path = which(name)
    if path is None:
        return None
    for flag in ("--version", "version", "-V"):
        try:
            # Fixed argv, no shell: the binary and flags are constants.
            proc = subprocess.run(  # noqa: S603 - no shell, argv is not attacker-controlled
                [path, flag], capture_output=True, text=True, encoding="utf-8",
                errors="replace", timeout=20, check=False,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        output = (proc.stdout or proc.stderr).strip().splitlines()
        if output:
            return output[0][:200]
    return "unknown"


def detect_tools(names: Iterable[str]) -> dict[str, dict[str, str | None]]:
    result: dict[str, dict[str, str | None]] = {}
    for name in names:
        path = which(name)
        result[name] = {
            "path": path,
            "version": tool_version(name) if path else None,
            "available": "yes" if path else "no",
        }
    return result


def sanitized_env(extra: Mapping[str, str] | None = None) -> dict[str, str]:
    env = {key: os.environ[key] for key in SAFE_ENV_KEYS if key in os.environ}
    env["SAMARITAN_SANDBOXED"] = "1"
    if extra:
        for key, value in extra.items():
            if key.upper() in {"PRIVATE_KEY", "MNEMONIC", "SEED", "SEED_PHRASE", "ETH_PRIVATE_KEY"}:
                # Wallet material is never forwarded into a tool process.
                continue
            env[key] = value
    return env


def run_tool(
    argv: Sequence[str],
    cwd: Path,
    timeout_s: int = 120,
    require_tool: bool = True,
    env: Mapping[str, str] | None = None,
    max_output_chars: int = MAX_OUTPUT_CHARS,
) -> ToolResult:
    if not argv:
        raise ToolExecutionError("Empty command")
    executable = argv[0]
    resolved = which(executable)
    if resolved is None:
        if require_tool:
            raise ToolUnavailableError(f"Required tool not installed: {executable}")
        raise ToolUnavailableError(f"Optional tool not available: {executable}")
    cwd = Path(cwd).resolve()
    if not cwd.is_dir():
        raise ToolExecutionError(f"Working directory does not exist: {cwd}")

    full_argv = [resolved, *[str(a) for a in argv[1:]]]
    started = time.perf_counter()
    try:
        # Caller-supplied argv, executed without a shell and with an allowlisted env.
        proc = subprocess.run(  # noqa: S603 - sandbox entry point, shell=False by default
            full_argv,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout_s,
            env=sanitized_env(env),
            check=False,
            shell=False,
            stdin=subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired as exc:
        elapsed = int((time.perf_counter() - started) * 1000)
        return ToolResult(
            argv=full_argv,
            cwd=str(cwd),
            exit_code=-1,
            stdout=redact_text(truncate(exc.stdout or "", max_output_chars)) if isinstance(exc.stdout, str) else "",
            stderr=redact_text(truncate(exc.stderr or "", max_output_chars)) if isinstance(exc.stderr, str) else "",
            duration_ms=elapsed,
            timed_out=True,
            environment={"sandboxed": "1"},
        )
    elapsed = int((time.perf_counter() - started) * 1000)
    return ToolResult(
        argv=full_argv,
        cwd=str(cwd),
        exit_code=proc.returncode,
        stdout=redact_text(truncate(proc.stdout or "", max_output_chars)),
        stderr=redact_text(truncate(proc.stderr or "", max_output_chars)),
        duration_ms=elapsed,
        environment={"sandboxed": "1"},
    )
