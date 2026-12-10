"""The frozen settings and the launch of a step's process (paper 2.2 and Appendix C, "Frozen
settings, by name"; constants.json).

Clocks and formatting: timezone UTC, locale C with UTF-8 text, SOURCE_DATE_EPOCH at the schema's
value. Cores: every setting on the threading list at 1, the dispatch switch on its fixed branch.
Hash randomization: PYTHONHASHSEED at the step's seed. Python's bytecode cache off; the machine's
user startup files skipped; R's user and site libraries and user environment file pointed at
folders that do not exist (2026-10-19: an empty value means "the default" to R, and the author's
library came back); every proxy setting pointed at a closed port, with this machine's own
addresses excepted (rulebook.isolation has the rest of the isolation). The seed travels as the
two schema-named settings.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path

from . import constants
from .seeds import step_seed

from .hooks import Hooks, hook_environment
from .languages import Language

THREADING_VARS = constants.THREADING_VARS                           # the schema's list, one place (rulebook.constants)
# the machine's own, needed to launch anything: a Mac's and Linux's, then Windows's (its system folder, shell, temporary folder and
# program folders; the user folders among them are overridden by the isolation's private home), each only when present (2026-10-19)
WINDOWS_INHERITED = ("SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "COMSPEC", "PATHEXT", "TEMP", "TMP", "USERPROFILE", "HOMEDRIVE", "HOMEPATH",
                     "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMW6432", "COMMONPROGRAMFILES",
                     "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "OS", "USERNAME")
INHERITED = ("PATH", "HOME", "TMPDIR", "USER", "LOGNAME", "SHELL") + WINDOWS_INHERITED
NO_LIBRARY_PATH = "/nonexistent/certified-no-library"               # R's user and site libraries: a folder that does not exist is nothing (an empty value is "the default")
NO_ENVIRON_PATH = "/nonexistent/certified-no-renviron"              # R's user environment file, likewise
LOCALE = "C" if os.name == "nt" else "C.UTF-8"                   # Windows knows no C.UTF-8 (R: "Setting LC_COLLATE=C.UTF-8 failed"); its R and Python are UTF-8 natively (2026-10-19)
DEAD_PROXY = "http://127.0.0.1:9"                                   # the discard port: nothing listens, a connection is refused at once
LOCAL_HOSTS = "localhost,127.0.0.1,::1"                             # no proxy for this machine's own addresses: a script's local workers and services stay reachable
PROXY_SETTINGS = {**{name: DEAD_PROXY for name in ("http_proxy", "https_proxy", "ftp_proxy", "all_proxy", "HTTP_PROXY", "HTTPS_PROXY", "FTP_PROXY", "ALL_PROXY")},
                  "no_proxy": LOCAL_HOSTS, "NO_PROXY": LOCAL_HOSTS}


def frozen_settings() -> dict[str, str]:
    """The settings every step runs under, apart from the per-step seed; the capsule records them."""
    settings = {
        "TZ": "UTC", "LC_ALL": LOCALE, "LANG": LOCALE,            # the C locale's fixed sorting and formatting, with UTF-8 text (2026-10-18; "C" broke scripts reading UTF-8 text)
        "SOURCE_DATE_EPOCH": str(constants.SOURCE_DATE_EPOCH),
        "PYTHONDONTWRITEBYTECODE": "1", "PYTHONNOUSERSITE": "1",
        "PYTHONUTF8": "1",           # Python reads and writes text as UTF-8 on every platform, as it already does under C.UTF-8; Windows would otherwise use its code page (2026-10-19)
        "MPLBACKEND": "Agg",         # matplotlib draws to files only: plt.show() opened a window on a Mac and the run waited for it to be closed (2026-10-19); savefig writes the same files
        constants.MKL_REPRODUCIBILITY_SWITCH[0]: constants.MKL_REPRODUCIBILITY_SWITCH[1],
        "R_ENVIRON_USER": NO_ENVIRON_PATH, "R_LIBS_USER": NO_LIBRARY_PATH, "R_LIBS_SITE": NO_LIBRARY_PATH,
    }
    settings.update({name: "1" for name in THREADING_VARS})
    settings.update(PROXY_SETTINGS)
    return settings


def launch_environment() -> dict[str, str]:
    """The machine's own launch variables, the only ones a step or a probe inherits."""
    return {name: os.environ[name] for name in INHERITED if name in os.environ}


def vendored_library(root: Path) -> Path | None:
    """The tree's own library root, when it has one (the schema's LIBRARY_ROOT)."""
    library = root / constants.LIBRARY_ROOT
    return library if library.is_dir() else None


def probe_environment(root: Path, private: Mapping[str, str] | None = None) -> dict[str, str]:
    """What the capsule's probes run under: the launch variables, the frozen settings, the
    isolation's private home when given (rulebook.isolation), and the tree's vendored library when
    it has one, so each runtime answers for the libraries a step would load (the user's own
    library is out of reach, as it is for a step). No seed, no step index, no hooks and not the
    tree itself on the search path: a probe runs no analysis."""
    env = launch_environment()
    env.update(frozen_settings())
    env.update(private or {})
    env["R_PROFILE_USER"] = os.devnull
    env[constants.ADO_PATH_ENV_VAR] = ado_path(root)
    library = vendored_library(root)
    if library is not None:
        env["R_LIBS"] = str(library)
        env["PYTHONPATH"] = str(library)
    return env


def step_environment(run_seed: int, step_index: int, scratch_root: Path, hooks: Hooks | None = None) -> dict[str, str]:
    """The process settings of one step: the machine's launch variables, the frozen settings, the
    run's seed and the step's index, PYTHONHASHSEED = s_i, the startup hooks (loading-line.md duty
    8) when the run has them, and the language search paths pointed at the vendored library root
    when the tree has one."""
    env = launch_environment()
    env.update(frozen_settings())
    env[constants.SEED_ENV_VAR] = str(run_seed)
    env[constants.STEP_ENV_VAR] = str(step_index)
    env["PYTHONHASHSEED"] = str(step_seed(run_seed, step_index))
    env[constants.STEP_SEED_ENV_VAR] = str(step_seed(run_seed, step_index))   # for Stata's capture file and hook, which cannot derive it (2026-11-06)
    env[constants.ROOT_ENV_VAR] = str(scratch_root)                          # a Stata step starts outside the tree and changes to the root itself
    env[constants.ADO_PATH_ENV_VAR] = ado_path(scratch_root, hooks.folder if hooks is not None else None)
    search_path = []
    env["R_PROFILE_USER"] = os.devnull          # R reads this file in place of the machine's profile: nothing, or the run's hook
    if hooks is not None:
        env.update(hook_environment(hooks))
        search_path.append(str(hooks.folder))   # first, so the run's own site hook precedes anything in the tree
    search_path.append(str(scratch_root))       # so `import certified_capture` resolves from the tree root for a target in any folder
    library = vendored_library(scratch_root)
    if library is not None:
        env["R_LIBS"] = str(library)
        search_path.append(str(library))
    env["PYTHONPATH"] = os.pathsep.join(search_path)
    return env


def ado_path(root: Path, hooks_folder: Path | None = None) -> str:
    """Stata's ado-path (S_ADO) for a step or a probe: the hooks folder first, where every Stata the run
    starts finds profile.do (loading-line.md duty 8), Stata's own BASE and SITE, the working directory,
    and the tree's vendored ado files when it has any; never the author's PERSONAL and PLUS folders, so
    an add-on the tree does not carry is not found (refusal i). Semicolons separate the entries on
    every platform."""
    parts = ([str(hooks_folder)] if hooks_folder is not None else []) + ["BASE", "SITE", "."]
    library = root / constants.STATA_LIBRARY_ROOT
    if library.is_dir():
        parts.append(str(library))
    return ";".join(parts)


def launch_command(language: Language, interpreter: str, script: str) -> list[str]:
    """The command line of a step: the interpreter, its skip-the-startup-files flags, the script."""
    return [interpreter, *language.flags, script]
