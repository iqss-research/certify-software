"""A Linux syscall filter that denies a process, and everything it starts, every socket but a
local one (2026-10-21): the means of last resort where no network
namespace can be made (a kernel or a container that refuses user namespaces), before the proxy
settings alone. The filter is the kernel's own seccomp with a hand-assembled BPF program, so it
needs no privilege and no library, and it is inherited by every descendant and can never be
removed. Installed by this module run as a program (`python -I -m rulebook.syscall_filter --
command args`) in the process that then becomes the command. What it does: `socket()` for any
family but AF_UNIX (a process's own pipes) and AF_NETLINK (read-only listings of interfaces)
fails with EPERM; `io_uring_setup()`, which can open sockets of its own, fails with EPERM; a
process of another architecture, or of the x32 ABI, is ended at its first syscall; everything
else runs as before. This computer's own addresses are denied with the rest: a socket is a
socket to the filter, and the certificate records the means (isolation.py). Nothing here runs
on another platform."""

from __future__ import annotations

import ctypes
import errno
import os
import platform
import socket
import struct
import subprocess
import sys
from collections.abc import Sequence

MODULE = "rulebook.syscall_filter"
PROBE_FLAG, COMMAND_FLAG = "--probe", "--"
# the kernel's numbers for the machines supported (asm/unistd.h, audit.h)
ARCHITECTURES = {"x86_64": 0xC000003E, "aarch64": 0xC00000B7}
SECCOMP_SYSCALL = {"x86_64": 317, "aarch64": 277}
SOCKET_SYSCALL = {"x86_64": 41, "aarch64": 198}
IO_URING_SETUP_SYSCALL = 425
X32_SYSCALL_BIT = 0x40000000
ALLOWED_FAMILIES = (1, 16)                        # AF_UNIX, AF_NETLINK
PR_SET_NO_NEW_PRIVS, SECCOMP_SET_MODE_FILTER = 38, 1
# BPF: the instruction codes used, the return values, and the offsets into struct seccomp_data
LD_W_ABS, JEQ_K, JGE_K, RET_K = 0x20, 0x15, 0x35, 0x06
RET_ALLOW, RET_KILL_PROCESS, RET_EPERM = 0x7FFF0000, 0x80000000, 0x00050000 | errno.EPERM
NR_AT, ARCH_AT, ARG0_AT = 0, 4, 16                # nr; arch; the low word of args[0] (little-endian, as both machines are)
INSTRUCTION = struct.Struct("HBBI")               # code, jt, jf, k


def supported(system: str = platform.system(), machine: str = platform.machine()) -> bool:
    """Whether this is a Linux machine the filter knows the numbers for."""
    return system == "Linux" and machine in ARCHITECTURES


def program(machine: str) -> bytes:
    """The BPF program for `machine`: every instruction packed as the kernel reads it."""
    arch, socket_nr = ARCHITECTURES[machine], SOCKET_SYSCALL[machine]
    code = [_load(ARCH_AT), _jump(JEQ_K, arch, 1, 0), _ret(RET_KILL_PROCESS), _load(NR_AT)]
    if machine == "x86_64":
        code += [_jump(JGE_K, X32_SYSCALL_BIT, 0, 1), _ret(RET_KILL_PROCESS)]
    code += [_jump(JEQ_K, IO_URING_SETUP_SYSCALL, 0, 1), _ret(RET_EPERM)]
    families = len(ALLOWED_FAMILIES)
    code += [_jump(JEQ_K, socket_nr, 0, families + 2), _load(ARG0_AT)]            # not socket(): straight to allow
    code += [_jump(JEQ_K, family, families - i, 0) for i, family in enumerate(ALLOWED_FAMILIES, 1)]   # an allowed family: to allow
    code += [_ret(RET_EPERM), _ret(RET_ALLOW)]
    return b"".join(code)


def _load(offset: int) -> bytes:
    return INSTRUCTION.pack(LD_W_ABS, 0, 0, offset)


def _jump(code: int, k: int, jt: int, jf: int) -> bytes:
    return INSTRUCTION.pack(code, jt, jf, k)


def _ret(value: int) -> bytes:
    return INSTRUCTION.pack(RET_K, 0, 0, value)


def install(machine: str = platform.machine()) -> None:
    """Put the filter on this process; OSError when the kernel refuses."""

    class Fprog(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]

    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "PR_SET_NO_NEW_PRIVS was refused")
    code = program(machine)
    buffer = ctypes.create_string_buffer(code)
    prog = Fprog(len(code) // INSTRUCTION.size, ctypes.addressof(buffer))
    if libc.syscall(SECCOMP_SYSCALL[machine], SECCOMP_SET_MODE_FILTER, 0, ctypes.byref(prog)) != 0:
        raise OSError(ctypes.get_errno(), "the seccomp filter was refused")


def command(argv: Sequence[str]) -> list[str]:
    """`argv` run under the filter: this module as a program, which installs it and becomes the command."""
    return [sys.executable, "-I", "-m", MODULE, COMMAND_FLAG, *argv]


def works(timeout: float = 30) -> bool:
    """Whether the filter can be installed here and then denies a socket: tried in a process of its own."""
    if not supported():
        return False
    try:
        return subprocess.run([sys.executable, "-I", "-m", MODULE, PROBE_FLAG], capture_output=True, timeout=timeout, check=False).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _probe() -> int:
    """0 when, under the filter, an internet socket is refused and a local pair still works."""
    install()
    try:
        socket.socket(socket.AF_INET, socket.SOCK_STREAM).close()
        return 1
    except PermissionError:
        pass
    left, right = socket.socketpair()
    left.close()
    right.close()
    return 0


def main(args: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if args is None else args)
    if args == [PROBE_FLAG]:
        return _probe()
    if len(args) < 2 or args[0] != COMMAND_FLAG:
        sys.stderr.write(f"usage: python -I -m {MODULE} {PROBE_FLAG} | {COMMAND_FLAG} command [args...]\n")
        return 2
    install()
    os.execvpe(args[1], args[1:], os.environ)
    return 1                                                            # not reached


if __name__ == "__main__":
    sys.exit(main())
