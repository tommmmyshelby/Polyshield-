"""Running an analyser in a separate, resource-limited child process.

Why: opening a hostile file with a parser is the riskiest thing the analysis
host does. A crafted file can make a parser loop forever, use all memory
(decompression bombs) or crash. Running the analyser in a child process with
hard limits means the worst a file can do is get that child killed; the
worker, the database and the web app are unaffected, and the stage is
recorded as failed with the reason.

Limits applied to the child (Linux setrlimit):
  memory      RLIMIT_AS     (ISOLATION_MEMORY_MB)
  CPU time    RLIMIT_CPU    (ISOLATION_CPU_SECONDS)
  wall clock  timeout       (ISOLATION_WALL_SECONDS)
  file writes RLIMIT_FSIZE = 0, so it cannot write any data to disk
  open files  RLIMIT_NOFILE = 64
  core dumps  disabled
It runs in an empty temporary folder, with a minimal environment, in Python's
isolated mode (-I), and its output is size-limited and must be valid JSON.

Known limit: this does not block network access. The analysers Polyshield
uses (hashing and file-format parsers) do not use the network; full network
isolation is the job of the sandbox VM in build step 4.
"""

import json
import os
import resource
import signal
import subprocess
import sys
import tempfile
from dataclasses import dataclass

CHILD_MODULE = "polyshield.pipeline.isolated_child"


class IsolationError(Exception):
    """The analyser failed, crashed or hit a limit. The message is safe to show users."""


@dataclass(frozen=True)
class Limits:
    memory_mb: int
    cpu_seconds: int
    wall_seconds: int
    max_output_mb: int


def _apply_limits(limits: Limits):
    memory = limits.memory_mb * 1024 * 1024

    def apply() -> None:  # runs in the child just before the analyser starts
        os.setsid()  # own process group, so a timeout can kill everything it started
        resource.setrlimit(resource.RLIMIT_AS, (memory, memory))
        resource.setrlimit(resource.RLIMIT_CPU, (limits.cpu_seconds, limits.cpu_seconds + 5))
        resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
        resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

    return apply


def run_isolated(analyser: str, path: str, limits: Limits, context: dict | None = None) -> dict:
    request = json.dumps(
        {"analyser": analyser, "path": str(path), "context": context or {}}
    ).encode()
    with tempfile.TemporaryDirectory(prefix="polyshield-iso-") as workdir:
        try:
            completed = subprocess.run(  # noqa: S603 - fixed command, no shell, no user input
                [sys.executable, "-I", "-B", "-m", CHILD_MODULE],
                input=request,
                capture_output=True,
                timeout=limits.wall_seconds,
                cwd=workdir,
                env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
                preexec_fn=_apply_limits(limits),  # workers are processes, not threads
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            _kill_group(exc)
            raise IsolationError(
                f"The analyser took longer than {limits.wall_seconds} seconds and was stopped."
            ) from None

    if completed.returncode < 0:
        raise IsolationError(_describe_signal(-completed.returncode, limits))
    if len(completed.stdout) > limits.max_output_mb * 1024 * 1024:
        raise IsolationError(
            f"The analyser produced more than {limits.max_output_mb} MB of output."
        )

    try:
        reply = json.loads(completed.stdout)
    except ValueError:
        # No JSON reply: the child died before it could answer. Some Python builds
        # abort with a message instead of raising MemoryError, so check stderr.
        if b"memory" in completed.stderr[-2000:].lower():
            raise IsolationError(
                f"The analyser ran out of memory (limit {limits.memory_mb} MB) and was stopped."
            ) from None
        raise IsolationError(
            f"The analyser exited unexpectedly (code {completed.returncode})."
        ) from None
    if not reply.get("ok"):
        raise IsolationError(f"The analyser failed: {reply.get('error', 'unknown error')}")
    return reply["result"]


def _describe_signal(signum: int, limits: Limits) -> str:
    if signum == signal.SIGXCPU:
        return (
            f"The analyser used more than {limits.cpu_seconds} seconds of CPU time and was stopped."
        )
    if signum == signal.SIGKILL:
        return "The analyser was killed (it probably exceeded the CPU or memory limit)."
    return f"The analyser crashed (signal {signal.Signals(signum).name})."


def _kill_group(exc: subprocess.TimeoutExpired) -> None:
    """subprocess.run already killed the child; also stop anything it started."""
    pid = getattr(getattr(exc, "process", None), "pid", None)
    if pid:
        try:
            os.killpg(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
