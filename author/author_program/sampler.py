"""Observing the programs a step runs (paper 3.2): every delta (50 ms) the processes descended
from the step's process, never the whole machine, each recorded as
[pid, ppid, executable path, H(executable), command line, first seen, last seen]. Records are
labeled observed: a process that starts and exits between samples is missed. A process that
replaces its program (Rscript becoming R, a Python launcher becoming the interpreter, a shell
becoming the command it ran) is recorded with the program it last ran, so that a fork of it is
recognized by the same executable and command line (rulebook.marks)."""

from __future__ import annotations

import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import psutil

from rulebook import constants
from rulebook.hashing import sha256_hex

SAMPLER_NAME = "psutil-poll"


@dataclass
class ObservedProcess:
    """One process as the step record lists it, in the schema's field order."""
    pid: int
    ppid: int
    executable: str
    executable_hash: str | None
    command_line: str
    first_seen: int
    last_seen: int
    started: float | None = None       # the process's own start time: tells it from a later process with the same pid; not in the record

    def as_list(self) -> list[Any]:
        return [self.pid, self.ppid, self.executable, self.executable_hash, self.command_line, self.first_seen, self.last_seen]


class ProcessSampler:
    """Polls the processes descended from one root process until stopped."""

    def __init__(self, root_pid: int, delta_ms: int = constants.PROCESS_SAMPLE_MS):
        self.root_pid = root_pid
        self.delta_ms = delta_ms
        self._seen: dict[int, ObservedProcess] = {}
        self._hashes: dict[str, str | None] = {}
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def start(self) -> None:
        self.sample()                      # once at launch, so a script that finishes within one delta is still observed
        self._thread.start()

    def stop(self) -> list[list[Any]]:
        self._stop.set()
        self._thread.join()
        self.sample()
        return [record.as_list() for _, record in sorted(self._seen.items())]

    def seen_at_the_end(self) -> list[ObservedProcess]:
        """The observed processes, the step's own aside, present in the last sample that saw anything
        of them: what was running when the step was stopped at its cap (2026-10-22), whether or not
        the stop has already ended them."""
        others = [record for pid, record in sorted(self._seen.items()) if pid != self.root_pid]
        if not others:
            return []
        latest = max(record.last_seen for record in others)
        return [record for record in others if record.last_seen >= latest]

    def survivors(self) -> list[ObservedProcess]:
        """The observed processes, the step's own aside, still running once it has exited: the
        same pid with the same start time, so a later process that reused the pid is not one."""
        alive = []
        for pid, record in sorted(self._seen.items()):
            if pid == self.root_pid:
                continue
            try:
                process = psutil.Process(pid)
                if process.create_time() == record.started and process.status() != psutil.STATUS_ZOMBIE:
                    alive.append(record)
            except psutil.Error:
                continue
        return alive

    def _loop(self) -> None:
        while not self._stop.is_set():
            self.sample()
            self._stop.wait(self.delta_ms / 1000)

    def sample(self) -> None:
        try:
            root = psutil.Process(self.root_pid)
            processes = [root, *root.children(recursive=True)]
        except psutil.Error:
            return
        now = int(time.time())
        for process in processes:
            self._observe(process, now)

    def _observe(self, process: psutil.Process, now: int) -> None:
        try:
            pid, ppid = process.pid, process.ppid()
            exe = self._executable(process)
            command_line = " ".join(process.cmdline())
            record = self._seen.get(pid)
            if record is None:
                self._seen[pid] = ObservedProcess(pid, ppid, exe, self._hash(exe), command_line, now, now, _started(process))
                return
            record.last_seen = now
            if (exe, command_line) != (record.executable, record.command_line) and (exe or command_line):
                record.executable, record.executable_hash, record.command_line = exe, self._hash(exe), command_line
        except psutil.Error:
            return

    def _executable(self, process: psutil.Process) -> str:
        try:
            return process.exe()
        except psutil.Error:
            return ""

    def _hash(self, exe: str) -> str | None:
        if exe not in self._hashes:
            try:
                self._hashes[exe] = sha256_hex(Path(exe).read_bytes()) if exe else None
            except OSError:
                self._hashes[exe] = None
        return self._hashes[exe]


def _started(process: psutil.Process) -> float | None:
    try:
        return process.create_time()
    except psutil.Error:
        return None


CONTAINER_SAMPLER_NAME = "docker-top"


class ContainerSampler:
    """The processes inside a step's container, polled through `docker top` every delta: the
    container's own process tree, which ends with the step's process, so nothing survives it. The
    executable's path and hash are not read from outside the container; the command line is."""

    def __init__(self, container: str, docker: str = "docker", delta_ms: int = constants.PROCESS_SAMPLE_MS, environment: dict[str, str] | None = None):
        self.container = container
        self.docker = docker
        self.delta_ms = delta_ms
        self.environment = environment
        self._seen: dict[int, ObservedProcess] = {}
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> list[list[Any]]:
        self._stop.set()
        self._thread.join()
        self.sample()
        return [record.as_list() for _, record in sorted(self._seen.items())]

    def survivors(self) -> list[ObservedProcess]:
        return []                              # the container ends with the step's process

    def _loop(self) -> None:
        while not self._stop.is_set():
            self.sample()
            self._stop.wait(self.delta_ms / 1000)

    def sample(self) -> None:
        try:
            completed = subprocess.run([self.docker, "top", self.container, "-eo", "pid,ppid,args"], env=self.environment,
                                       capture_output=True, text=True, timeout=10, check=False)
        except (OSError, subprocess.TimeoutExpired):
            return
        if completed.returncode != 0:
            return
        now = int(time.time())
        for line in completed.stdout.splitlines()[1:]:
            parts = line.split(None, 2)
            if len(parts) < 2 or not parts[0].isdigit() or not parts[1].isdigit():
                continue
            pid, ppid, command_line = int(parts[0]), int(parts[1]), parts[2] if len(parts) > 2 else ""
            record = self._seen.get(pid)
            if record is None:
                self._seen[pid] = ObservedProcess(pid, ppid, "", None, command_line, now, now)
            else:
                record.last_seen = now
                if command_line and command_line != record.command_line:
                    record.command_line = command_line
