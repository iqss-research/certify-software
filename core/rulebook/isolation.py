"""Run isolation (paper S2.3 and Step 1b of the website's instructions; 17 October 2026): a step
sees the deposited libraries and nothing of the author's installation, reads no
settings file of the author's, and reaches no network.

Four means, each the plainest the platform offers. Python runs in a private virtual environment
over the author's interpreter, made by that interpreter's own `venv` module without pip (on a Mac
and Linux `bin/python` as a link, on Windows `Scripts\\python.exe` as a copy, 2026-10-19): the
standard library and nothing else, so a library the tree does not carry does not import, and
`python3` by name resolves to it. R's library paths point at
folders that do not exist (`settings.frozen_settings`: an empty value means "the default" to R,
which is how the author's library came back). HOME is a private empty folder. The network is
denied by the platform's own means where it has one, the first that works of: the macOS sandbox
(`sandbox-exec`, with this machine's own addresses still reachable so local workers talk); a
Linux network namespace with its loopback raised (`unshare -rn`, where an unprivileged user may
map a user namespace); a Linux network namespace without one (`unshare -Un`: Ubuntu 24.04 and
later let an unprivileged user make the namespaces but not raise the loopback, so the runs reach
not even this machine's own addresses; 2026-10-21); the kernel's
syscall filter (`syscall_filter`, where no namespace can be made); and, always, by proxy settings
pointing at a closed port, which on Windows, which has none of the others, are the only means. A
container runner has no network of its own already. The means is recorded in kappa, and
`network_advice` says what it leaves open, for `certify targets` and the closing's warnings. What the runs loaded is recorded by the
capture code (loading-line.md, duty 10) into a file outside the tree, and `loaded_outside` names
every library that came from outside the deposited files: the arbiter the static audit cannot be.

A discovery run (`certify vendor`, 2026-10-19) is the one run meant to see the author's
installation: the interpreters as given, the author's own home and library settings, the network
still denied, and the record on, so that what the scripts load from the author's machine is what
gets copied into the tree.
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from . import constants, syscall_filter
from .languages import PYTHON, STATA, Language
from .launch import HOST, PROBE_TIMEOUT_SECONDS, ContainerRunner, Runner
from .settings import PROXY_SETTINGS

NETWORK_SANDBOX, NETWORK_NAMESPACE, NETWORK_NAMESPACE_NO_LOOPBACK = "sandbox", "namespace", "namespace-no-loopback"
NETWORK_SECCOMP, NETWORK_PROXY, NETWORK_CONTAINER = "seccomp", "proxy", "container"
NAMESPACE_FLAGS = {NETWORK_NAMESPACE: "-rn", NETWORK_NAMESPACE_NO_LOOPBACK: "-Un"}      # in order of preference
LOCAL_ADDRESSES_DENIED = (NETWORK_NAMESPACE_NO_LOOPBACK, NETWORK_SECCOMP)               # the means that deny this machine's own addresses too
MAC_SANDBOX = "/usr/bin/sandbox-exec"
MAC_PROFILE = ('(version 1)(allow default)(deny network*)(allow network-outbound (remote ip "localhost:*"))'
               '(allow network-inbound (local ip "localhost:*"))(allow network-bind (local ip "localhost:*"))')
NAMESPACE_SHELL = 'ip link set lo up 2>/dev/null; exec "$@"'      # a new namespace's loopback is down until raised
HOME_NAME, PYTHON_ENV_NAME = "home", "python-env"
WINDOWS = os.name == "nt"
MACOS = platform.system() == "Darwin"
# matplotlib's settings inside the private home: figures draw to files, and the ids inside an SVG figure are
# derived with a fixed salt (unset, matplotlib salts them with a fresh random value per figure, so two honest
# runs differed on every id; 2026-10-19); the font cache lives there too
MATPLOTLIB_DIR = ".matplotlib"
MATPLOTLIB_RC = "backend: Agg\nsvg.hashsalt: certified\n"
R_RUNTIME_PRIORITIES = ("base", "recommended")                     # the runtime root (schema audit-patterns/README.md)
AUTHOR_LIBRARY_SETTINGS = ("R_LIBS_USER", "R_LIBS_SITE", "R_ENVIRON_USER", "PYTHONNOUSERSITE", "S_ADO")   # the frozen settings a discovery run lifts (S_ADO: Stata's own ado-path, PERSONAL and PLUS included; 2026-11-06)
AUTHOR_LIBRARY_VARIABLES = ("R_LIBS", "R_LIBS_USER", "R_LIBS_SITE", "S_ADO")                     # the author's own, inherited by a discovery run (S_ADO: an ado-path the author set, 2026-11-06)
SKIPPED_IN_DISCOVERY = ("--no-environ", "-s")                       # launch flags that hide the author's settings and user site


class IsolationError(Exception):
    """The private interpreter could not be made."""


@dataclass(frozen=True)
class LoadedLibrary:
    """One line of the capture code's record of what a run loaded (duty 10): the language, the
    library, its version if the runtime said, where it was loaded from, and R's priority word."""
    language: str
    name: str
    version: str | None
    path: str
    priority: str = ""

    @classmethod
    def from_row(cls, row: object) -> LoadedLibrary | None:
        if not isinstance(row, list) or len(row) < 4 or not all(isinstance(x, (str, type(None))) for x in row[:5]):
            return None
        return cls(str(row[0]), str(row[1]), row[2] or None, str(row[3]), str(row[4]) if len(row) > 4 and row[4] else "")

    def inside(self, tree_root: Path) -> bool:
        """Whether the library was loaded from under the tree root, both paths resolved: R reports
        the real path (/private/var/... on a Mac) where the program knows the folder by its given
        name (/var/...), and a symbolic link in either must not make the tree's own library look
        outside (2026-10-19, found by replaying an xtable case on a Mac)."""
        root, path = (os.path.normcase(os.path.realpath(str(p))) for p in (tree_root, self.path))   # normcase: Windows ignores letter case and R writes forward slashes
        return path.startswith(root + os.sep) or path == root

    @property
    def runtime_own(self) -> bool:
        """R's base and recommended packages are the runtime's; Python's standard library never reaches the record."""
        return self.language == "R" and self.priority in R_RUNTIME_PRIORITIES


@dataclass
class Isolation:
    """One run's isolation: its folder outside the tree (the private home, the private Python
    environments, the loaded-library record), how the network is denied, and whether this is a
    discovery run, which sees the author's installation on purpose."""
    folder: Path
    network: str
    container: bool = False
    discovery: bool = False
    _python_envs: dict[str, Path] = field(default_factory=dict)

    @property
    def home(self) -> Path:
        return self.folder / HOME_NAME

    @property
    def loaded_records(self) -> Path:
        return self.folder / constants.LOADED_RECORDS_FILE

    def environment(self) -> dict[str, str]:
        """The private home folder (and the settings folders under it), so no file of the author's
        settings reaches a step or a probe. Inside a container the image's own home applies."""
        if self.container:
            return {}
        if self.discovery:
            return author_library_settings()                   # the author's own library settings
        return private_user_folders(self.home)

    def interpreter(self, language: Language, interpreter: str) -> str:
        """The interpreter a step or a probe runs: Python's private environment over the author's
        interpreter; R and a container's runtimes as given."""
        if language is not PYTHON or self.container or self.discovery:
            return interpreter
        return str(env_python(self.python_env(interpreter)))

    def python_env(self, interpreter: str) -> Path:
        base = base_executable(interpreter)
        if str(base) not in self._python_envs:
            self._python_envs[str(base)] = write_python_env(self.folder / f"{PYTHON_ENV_NAME}-{len(self._python_envs)}", base)
        return self._python_envs[str(base)]

    def launch(self, language: Language, interpreter: str, script: str, environment: dict[str, str],
               allow_network: bool = False) -> tuple[list[str], dict[str, str]]:
        """A step's command and settings as launched in isolation: the private interpreter, its
        flags and the script, wrapped as `wrap` does."""
        flags = [flag for flag in language.flags if not (self.discovery and flag in SKIPPED_IN_DISCOVERY)]
        return self.wrap(language, interpreter, [self.interpreter(language, interpreter), *flags, script], environment, allow_network)

    def wrap(self, language: Language, interpreter: str, argv: Sequence[str], environment: dict[str, str],
             allow_network: bool = False) -> tuple[list[str], dict[str, str]]:
        """A command already built on the private interpreter, and its settings, as launched in
        isolation: the private interpreter's folder first on PATH, the private home, the record's
        path, and the network denied, unless the run is a recording (certify record), which sends
        service calls live by design."""
        env = dict(environment)
        if self.discovery:
            for name in AUTHOR_LIBRARY_SETTINGS:
                env.pop(name, None)                     # R's defaults and the user site: what the author's own python3 and Rscript see
        env.update(self.environment())
        if self.discovery and language is STATA and MACOS:
            # A setting an author writes `permanently` goes to $HOME/.stata19/, while Stata's PLUS and PERSONAL folders come
            # from the account, not from $HOME (checked 2026-11-09): so a Mac's discovery run gives Stata the
            # private home and still sees the author's add-ons, and nothing outlives the run. Elsewhere PLUS follows $HOME.
            self.home.mkdir(parents=True, exist_ok=True)
            env.update(private_user_folders(self.home))
        env[constants.LOADED_ENV_VAR] = str(self.loaded_records)
        if language is PYTHON and not self.container and not self.discovery:
            env["PATH"] = os.pathsep.join([str(env_python(self.python_env(interpreter)).parent), env.get("PATH", "")])
        if allow_network:
            for name in PROXY_SETTINGS:
                env.pop(name, None)
            return list(argv), env
        return self.network_command(argv), env

    def network_command(self, argv: Sequence[str]) -> list[str]:
        """`argv` under the means that denies the network here; as given under the proxy settings alone."""
        if self.network == NETWORK_SANDBOX:
            return [MAC_SANDBOX, "-p", MAC_PROFILE, *argv]
        if self.network == NETWORK_NAMESPACE:
            return ["unshare", NAMESPACE_FLAGS[self.network], "sh", "-c", NAMESPACE_SHELL, "sh", *argv]
        if self.network == NETWORK_NAMESPACE_NO_LOOPBACK:
            return ["unshare", NAMESPACE_FLAGS[self.network], *argv]
        if self.network == NETWORK_SECCOMP:
            return syscall_filter.command(argv)
        return list(argv)

    def loaded(self) -> list[LoadedLibrary]:
        return read_loaded_records(self.loaded_records)


def author_library_settings() -> dict[str, str]:
    """The author's own library settings, as the author's shell has them: what a discovery run and the vendoring's questions to R run under."""
    return {name: os.environ[name] for name in AUTHOR_LIBRARY_VARIABLES if name in os.environ}


def private_user_folders(home: Path, windows: bool = WINDOWS) -> dict[str, str]:
    """The settings that make `home` the user's folder for every tool: HOME and the XDG folders
    everywhere, matplotlib's folder under it; on Windows also USERPROFILE, the two AppData folders
    and R_USER, which Python, R and the tools they load read there instead (2026-10-19)."""
    folders = {"HOME": str(home), "XDG_CONFIG_HOME": str(home / ".config"), "XDG_CACHE_HOME": str(home / ".cache"),
               "XDG_DATA_HOME": str(home / ".local" / "share"), "MPLCONFIGDIR": str(home / MATPLOTLIB_DIR)}
    if windows:
        folders.update({"USERPROFILE": str(home), "APPDATA": str(home / "AppData" / "Roaming"), "LOCALAPPDATA": str(home / "AppData" / "Local"),
                        "R_USER": str(home)})
    return folders


def env_python(env: Path, windows: bool = WINDOWS) -> Path:
    """The private environment's interpreter, where the platform's venv puts it."""
    return env / "Scripts" / "python.exe" if windows else env / "bin" / "python"


def isolate(folder: Path, runner: Runner = HOST, discovery: bool = False) -> Isolation:
    """The isolation of one run, in `folder` (outside the tree): the private home made empty, the
    record file made empty, the network means chosen for this machine (or the container); with
    `discovery`, the run that is meant to see the author's installation."""
    folder.mkdir(parents=True, exist_ok=True)
    (folder / HOME_NAME).mkdir(exist_ok=True)
    (folder / HOME_NAME / MATPLOTLIB_DIR).mkdir(exist_ok=True)
    (folder / HOME_NAME / MATPLOTLIB_DIR / "matplotlibrc").write_text(MATPLOTLIB_RC, encoding="utf-8")
    (folder / constants.LOADED_RECORDS_FILE).write_bytes(b"")
    container = isinstance(runner, ContainerRunner)
    return Isolation(folder, network_isolation(container), container, discovery)


def network_isolation(container: bool = False) -> str:
    """How this machine denies a run the network: the container's own lack of one, else the first
    means that works here (the module's docstring), else the proxy settings alone (recorded in
    kappa, so a reader knows)."""
    if container:
        return NETWORK_CONTAINER
    return (available_network_means() or [NETWORK_PROXY])[0]


def available_network_means() -> list[str]:
    """Every means of denying the network that works on this machine, the preferred first; [] where
    only the proxy settings are left."""
    system = platform.system()
    if system == "Darwin":
        return [NETWORK_SANDBOX] if os.access(MAC_SANDBOX, os.X_OK) else []
    if system != "Linux":
        return []
    means = [name for name, flags in NAMESPACE_FLAGS.items() if shutil.which("unshare") and _namespace_works(flags)]
    return means + ([NETWORK_SECCOMP] if syscall_filter.works() else [])


def _namespace_works(flags: str) -> bool:
    try:
        return subprocess.run(["unshare", flags, "true"], capture_output=True, timeout=30, check=False).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def network_advice(means: str) -> list[str]:
    """What the means leaves open, for the author (2026-10-21): the proxy settings alone let a
    program that ignores them reach the network; a namespace without loopback, or the syscall
    filter, denies this machine's own addresses too, so local worker sockets cannot open."""
    if means == NETWORK_PROXY:
        return ["the runs on this computer are denied the network by proxy settings alone (it has no sandbox, and no network namespace or "
                "syscall filter could be made): a program that ignores proxy settings can still reach the internet, and the certificate "
                "records 'proxy' as the means"]
    if means in LOCAL_ADDRESSES_DENIED:
        return ["the runs on this computer reach no address at all, this computer's own included (an unprivileged user here may make a "
                "network namespace but not raise its loopback), so worker processes that talk over local sockets cannot start: R's "
                "makeCluster() and future's multisession need forked workers instead (mclapply, makeForkCluster, future's multicore), "
                "or the work runs sequentially; the certificate records the means"]
    return []


def base_executable(interpreter: str) -> Path:
    """The interpreter's own executable, asked of the interpreter itself: a shim answers for the
    runtime behind it, and a virtual environment's python for its base, so the author's own
    environment, like the author's library, stays out of reach."""
    code = "import sys; print(getattr(sys, 'base_executable', None) or sys.executable)"
    try:
        completed = subprocess.run([interpreter, "-s", "-c", code], capture_output=True, text=True, timeout=PROBE_TIMEOUT_SECONDS, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise IsolationError(f"the Python runtime {interpreter} could not be asked where it lives: {exc}") from exc
    answer = completed.stdout.strip()
    if completed.returncode != 0 or not answer:
        raise IsolationError(f"the Python runtime {interpreter} did not say where it lives: {completed.stderr.strip()[-200:] or 'no answer'}")
    return Path(answer)


def write_python_env(folder: Path, base: Path, windows: bool = WINDOWS) -> Path:
    """A private virtual environment over `base`, made by `base`'s own venv module without pip, so
    the layout is the platform's: `pyvenv.cfg` naming the base's folder and refusing its
    site-packages, and the interpreter as a link under `bin/` (a Mac, Linux) or a copy under
    `Scripts\\` (Windows, where a link needs rights an author may not have; 2026-10-19). Python
    finds the file beside the interpreter it was started through and takes the standard library
    from the base alone."""
    command = [str(base), "-m", "venv", "--without-pip", "--clear", *([] if windows else ["--symlinks"]), str(folder)]
    try:
        completed = subprocess.run(command, capture_output=True, text=True, timeout=PROBE_TIMEOUT_SECONDS * 4, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise IsolationError(f"the private Python environment could not be made with {base}: {exc}") from exc
    if completed.returncode != 0 or not env_python(folder, windows).exists():
        raise IsolationError(f"the private Python environment could not be made with {base}: {completed.stderr.strip()[-300:] or 'no answer'}")
    return folder


def read_loaded_records(path: Path) -> list[LoadedLibrary]:
    """The capture code's record of what the run loaded, one JSON array per line, in order of
    appearance; a line that is not such an array is left out, never a stop."""
    if not path.is_file():
        return []
    found: list[LoadedLibrary] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        library = LoadedLibrary.from_row(row)
        if library is not None:
            found.append(library)
    return found


def loaded_outside(records: Iterable[LoadedLibrary], tree_root: Path) -> list[LoadedLibrary]:
    """The libraries a run loaded from outside the deposited files: not under the tree root, and
    not the runtime's own. Each once, in order of first appearance."""
    seen: set[tuple[str, str, str]] = set()
    outside: list[LoadedLibrary] = []
    for record in records:
        key = (record.language, record.name, record.path)
        if key in seen or record.inside(tree_root) or record.runtime_own:
            continue
        seen.add(key)
        outside.append(record)
    return outside
