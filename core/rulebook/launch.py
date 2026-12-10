"""Launching one step as the paper has it (S3.2, S4.2): its own process in its own session, the
frozen settings and the step's seed in the environment, standard input closed, output and errors
into one transcript, and the whole group stopped at the step's cap (paper 3.6). The author's run
engine (author_program.steps) and the re-execution check (rulebook.reexecute) launch through
here, so a step runs the same way at certification and at re-execution.

Where a step runs is a `Runner`: this machine (`HOST`), or a deposited container image
(`ContainerRunner`, paper S2.1: the closure runs, the certified run and a reader's re-execution
execute inside the image, whose digest kappa records). A container run mounts the step's folders
at the same paths inside, so every path in the process settings stays valid, leaves the machine's
own launch variables out so the image's apply, and has no network, since dependencies were fetched
before the run."""

from __future__ import annotations

import os
import secrets
import signal
import subprocess
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from . import constants
from . import windows_jobs
from .settings import INHERITED

TIMED_OUT_EXIT = -1                 # a stopped script counts as a non-zero exit (paper 3.6)
WINDOWS = os.name == "nt"
REMAINING_OUTPUT_WAIT_SECONDS = 2   # after a stop: how long the step's output is given to close
EXPORT_TIMEOUT_SECONDS = 1800       # exporting an image archive (`docker save`), which can be gigabytes


class RunnerError(Exception):
    """The container runtime could not do what the runner asked of it."""


@dataclass(frozen=True)
class Launched:
    exit_code: int
    transcript: bytes
    timed_out: bool
    start: int
    end: int
    exited_itself: bool     # stopped at the cap, but the step's own process had already exited: what it started kept the step going


@dataclass(frozen=True)
class Launch:
    """A command as it is launched: the argument list, the environment the launching process gets,
    and the container's name when the command runs inside one."""
    argv: list[str]
    environment: dict[str, str]
    container: str | None = None


class Runner(Protocol):
    def wrap(self, command: Sequence[str], cwd: Path, environment: Mapping[str, str], mounts: Iterable[Path] = (),
             share_cwd: bool = True) -> Launch: ...

    def stop(self, launch: Launch) -> None: ...

    def platform(self) -> dict[str, Any] | None: ...

    def digest(self) -> str | None: ...


class HostRunner:
    """This machine: the command as given, under the environment as given."""

    def wrap(self, command: Sequence[str], cwd: Path, environment: Mapping[str, str], mounts: Iterable[Path] = (),
             share_cwd: bool = True) -> Launch:
        return Launch(list(command), dict(environment))

    def stop(self, launch: Launch) -> None:
        return None

    def platform(self) -> dict[str, Any] | None:
        return None                 # the capsule reads this machine itself

    def digest(self) -> str | None:
        return None


HOST = HostRunner()
PROBE_TIMEOUT_SECONDS = 120


@dataclass(frozen=True)
class ContainerRunner:
    """A container image, run with Docker's command line (or a compatible one): the folders a
    step needs mounted at the same paths, the image's own launch variables, no network."""
    image: str
    docker: str = "docker"

    def wrap(self, command: Sequence[str], cwd: Path, environment: Mapping[str, str], mounts: Iterable[Path] = (),
             share_cwd: bool = True) -> Launch:
        name = "certified-" + secrets.token_hex(6)
        argv = [self.docker, "run", "--rm", "--network", "none", "--name", name]
        folders = list(dict.fromkeys([Path(cwd), *mounts] if share_cwd else list(mounts)))
        for folder in folders:
            argv += ["-v", f"{folder}:{folder}"]
        argv += ["-w", str(cwd) if share_cwd else "/tmp"]
        for key, value in environment.items():
            if key not in INHERITED:
                argv += ["-e", f"{key}={value}"]
        argv += [self.image, *command]
        return Launch(argv, _client_environment(), name)

    def stop(self, launch: Launch) -> None:
        """The container outlives a stopped client, so it is stopped by name."""
        if launch.container is None:
            return
        subprocess.run([self.docker, "kill", launch.container], env=_client_environment(), capture_output=True, timeout=30, check=False)

    def platform(self) -> dict[str, Any] | None:
        """The image's operating system, architecture and C library, read inside it."""
        system = self._inside(["uname", "-s", "-m"])
        if system is None:
            return None
        parts = system.split()
        libc = self._inside(["getconf", "GNU_LIBC_VERSION"])
        c_library = {"name": libc.split()[0], "version": libc.split()[-1]} if libc and len(libc.split()) == 2 else {"name": None, "version": None}
        return {"os_name": parts[0] if parts else None, "os_version": None, "arch": parts[1] if len(parts) > 1 else None, "c_math_library": c_library}

    def save(self, path: Path) -> None:
        """Export the image as an image archive (`docker save`), the file the archive stores by the
        image's id and serves to readers (paper S2.1); `docker load` brings it back."""
        try:
            completed = subprocess.run([self.docker, "image", "save", "-o", str(path), self.image], env=_client_environment(),
                                       capture_output=True, text=True, timeout=EXPORT_TIMEOUT_SECONDS, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise RunnerError(f"the container runtime could not export {self.image}: {exc}") from exc
        if completed.returncode != 0:
            raise RunnerError(f"the container runtime could not export {self.image}: {completed.stderr.strip() or 'no reason given'}")

    def digest(self) -> str | None:
        """The image's content digest, the OCI image id (DRAFT: the id of the image's configuration, which every
        copy of the same image shares; a registry's manifest digest is another candidate)."""
        try:
            completed = subprocess.run([self.docker, "image", "inspect", "--format", "{{.Id}}", self.image], env=_client_environment(),
                                       capture_output=True, text=True, timeout=60, check=False)
        except (OSError, subprocess.TimeoutExpired):
            return None
        return completed.stdout.strip() or None if completed.returncode == 0 else None

    def _inside(self, command: Sequence[str]) -> str | None:
        launch = self.wrap(command, Path("/tmp"), {}, share_cwd=False)
        try:
            completed = subprocess.run(launch.argv, env=launch.environment, capture_output=True, text=True, timeout=PROBE_TIMEOUT_SECONDS, check=False)
        except (OSError, subprocess.TimeoutExpired):
            return None
        return completed.stdout.strip() if completed.returncode == 0 else None


def _client_environment() -> dict[str, str]:
    """What the container client itself needs from this machine: its path and home (its settings
    and the socket it talks to), and the socket's address when one is set."""
    return {name: os.environ[name] for name in ("PATH", "HOME", "DOCKER_HOST", "DOCKER_CONFIG", "DOCKER_CONTEXT") if name in os.environ}


def step_cap_ms(longest_ms: int) -> int:
    """The cap on a step from the longest run of it seen so far (paper 3.6; schema timeout_default)."""
    return max(constants.STEP_CAP_FACTOR * longest_ms, constants.STEP_CAP_FLOOR_MS)


def start_step(command: Sequence[str], cwd: Path, environment: Mapping[str, str]) -> subprocess.Popen:
    """The step's process, in a session of its own so that it and what it starts can be stopped as one group."""
    process = subprocess.Popen(list(command), cwd=cwd, env=dict(environment), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, **_own_group())
    process.certified_job = windows_jobs.enclose(process)        # Windows: the tree held in a job object, ended as one (None elsewhere)
    return process


def _own_group() -> dict[str, Any]:
    """A session of its own on a Mac and Linux; a process group of its own on Windows, which has no sessions (2026-10-19)."""
    if WINDOWS:
        return {"creationflags": getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)}
    return {"start_new_session": True}


@dataclass(frozen=True)
class Waited:
    transcript: bytes
    timed_out: bool
    exited_before_stop: bool     # at the cap the step's own process had already exited: what it started kept the step going


def wait_step(process: subprocess.Popen, timeout_s: float) -> Waited:
    """What the step did by its cap. At the cap the whole process group is stopped; the transcript is
    then read afterwards with remaining_output(), once anything else holding it has been dealt with.
    Whether the step's own process had exited is asked before the stop: a stopped process's exit code
    tells nothing of that on Windows, where it is 1 either way (2026-10-19)."""
    try:
        transcript, _ = process.communicate(timeout=timeout_s)
        return Waited(transcript, False, False)
    except subprocess.TimeoutExpired:
        exited = process.poll() is not None
        stop_group(process)
        return Waited(b"", True, exited)


def stop_group(process: subprocess.Popen, windows: bool = WINDOWS, run: Callable[..., Any] = subprocess.run) -> None:
    """Stop the step's process and everything it started that stayed in its session; on Windows,
    which has no process groups to signal, the process tree by `taskkill` (2026-10-19)."""
    if windows:
        if not windows_jobs.end(getattr(process, "certified_job", None)):      # no job: the tree by its parent links, as far as they reach
            try:
                run(["taskkill", "/F", "/T", "/PID", str(process.pid)], capture_output=True, timeout=30, check=False)
            except (OSError, subprocess.TimeoutExpired):
                pass
    else:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            pass
    try:
        process.kill()
    except OSError:
        pass


def remaining_output(process: subprocess.Popen) -> bytes:
    """After a stop: what the step wrote. A process that left the session may still hold the
    output open; it is given a moment, then left, and the transcript is what had arrived."""
    try:
        transcript, _ = process.communicate(timeout=REMAINING_OUTPUT_WAIT_SECONDS)
        return transcript
    except subprocess.TimeoutExpired as exc:
        if process.stdout is not None and not WINDOWS:     # Windows reads the output through a thread holding the file's lock: closing would wait for the survivor
            process.stdout.close()
        process.wait()
        return exc.output or b""                            # on Windows nothing of a held-open output has arrived by then


def run_step(command: Sequence[str], cwd: Path, environment: Mapping[str, str], timeout_s: float, runner: Runner = HOST,
             mounts: Iterable[Path] = ()) -> Launched:
    """One step run to its end or its cap, with nothing observed in between (the re-execution check)."""
    launch = runner.wrap(command, cwd, environment, mounts)
    start = int(time.time())
    process = start_step(launch.argv, cwd, launch.environment)
    waited = wait_step(process, timeout_s)
    transcript = waited.transcript
    if waited.timed_out:
        runner.stop(launch)
        transcript = remaining_output(process)
    end = int(time.time())
    exit_code = TIMED_OUT_EXIT if waited.timed_out else process.returncode
    return Launched(exit_code, transcript, waited.timed_out, start, end, waited.timed_out and waited.exited_before_stop)
