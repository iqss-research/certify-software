"""The environment capsule kappa (paper 2.1 and Appendix C; schema-v1/fields/capsule.json),
assembled at closing from the machine's stated versions through each runtime's own probe
commands (capsule.json probe_commands, DRAFT-1). No analysis is executed; a probe that fails
leaves its field null rather than guessing.

Each language asks its runtime through a probe object of its own (`RProbe`, `PythonProbe`); a
language this program does not run has the base probe, which knows nothing.
"""

from __future__ import annotations

import json
import os
import platform
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import Any

from .audit import without_comment_lines
from . import constants
from .languages import PYTHON, R, Language, interpreter_for, STATA
from .stata import command_names, resolve_add_ons, resolve_add_ons_deep
from .launch import HOST, PROBE_TIMEOUT_SECONDS, Launch, Runner
from . import spellings
from .objects import ToolBuild
from .settings import INHERITED


NUMERIC_CRITICAL_FIELDS = ("os_name", "arch", "languages", "numerical_library", "c_math_library", "dispatch_setting", "container_digest", "gpu")
GPU_QUERY = ("nvidia-smi", "--query-gpu=name,driver_version", "--format=csv,noheader")      # the schema's probe command (capsule.json), ours DRAFT
GPU_SOFTWARE_QUERY = ("nvidia-smi",)                                                      # its header names the CUDA version
GPU_SOFTWARE_NAME = "CUDA"


class GPUUnavailable(Exception):
    """The author declared graphics-processor use, but no processor could be read on this machine."""


def probe_gpu(run: Callable[..., Any] = subprocess.run) -> dict[str, Any]:
    """The graphics processor's model, its driver's version and the version of its numerical
    software (paper S2.1, S9; 12 October 2026), read through the schema's probe command when the
    author declares at closing that the analysis uses one. GPUUnavailable when nothing answers."""
    try:
        answer = run(list(GPU_QUERY), capture_output=True, text=True, timeout=60, check=False)
        header = run(list(GPU_SOFTWARE_QUERY), capture_output=True, text=True, timeout=60, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise GPUUnavailable(f"the graphics processor could not be read ({GPU_QUERY[0]}): {exc}") from exc
    first = next((line for line in (answer.stdout or "").splitlines() if line.strip()), "")
    if answer.returncode != 0 or "," not in first:
        raise GPUUnavailable(f"{GPU_QUERY[0]} reported no graphics processor: {(answer.stderr or answer.stdout or '').strip()[:200]}")
    model, driver = (part.strip() for part in first.split(",", 1))
    found = re.search(r"CUDA Version:\s*([0-9][0-9.]*)", header.stdout or "")
    return {"model": model, "driver_version": driver, "numerical_software": {"name": GPU_SOFTWARE_NAME, "version": found.group(1) if found else None}}


def environment_capsule(languages: Sequence[Language], interpreters: Mapping[str, str], code: Mapping[str, bytes],
                        frozen_settings: Mapping[str, str], tool: ToolBuild, probe_environment: Mapping[str, str] | None = None,
                        runner: Runner = HOST, mounts: Sequence[Path] = (), gpu: bool = False,
                        network_isolation: str | None = None) -> dict[str, Any]:
    """kappa for the languages the targets run, with the add-on libraries the scripts load. The
    probes run under `probe_environment` (settings.probe_environment: the frozen settings, the
    tree's vendored library), so they answer for what a step would load; without one, under the
    program's own settings. With a container runner they run inside the image, and kappa records
    the image's platform and digest (paper S2.1). `network_isolation` is how the runs were denied
    the network (rulebook.isolation; 2026-10-19), recorded for the reader."""
    probes = probes_for(languages, interpreters, probe_environment, runner, mounts)
    capsule = machine_capsule(probes, frozen_settings, runner, probe_gpu() if gpu else None, network_isolation)
    capsule.update({
        "libraries": libraries_loaded(probes, code),
        "frozen_settings_in_force": dict(frozen_settings),
        "v_tool": tool.version,
        "h_tool": tool.hash,
        spellings.FIELD: spellings.CURRENT.as_list(),       # the spellings this certificate is written under (2026-10-21)
    })
    return capsule


def probes_for(languages: Sequence[Language], interpreters: Mapping[str, str], probe_environment: Mapping[str, str] | None = None,
               runner: Runner = HOST, mounts: Sequence[Path] = ()) -> list[RuntimeProbe]:
    return [probe_for(language, interpreters, probe_environment, runner, mounts) for language in languages]


def machine_capsule(probes: Sequence[RuntimeProbe], frozen_settings: Mapping[str, str], runner: Runner = HOST,
                    gpu: Mapping[str, Any] | None = None, network_isolation: str | None = None) -> dict[str, Any]:
    """The machine's part of kappa, through the schema's probe commands: the platform, each
    runtime's version and numerical library, the first runtime's numerical library as the one
    field too, the C mathematics library, the reproducibility switch, the generator kinds, the
    container digest. The numeric-critical fields (capsule.json) are among
    them; the re-execution check probes the reader's machine the same way (paper S4.2). Under a
    container runner the platform and the digest are the image's."""
    where = runner.platform() or {
        "os_name": platform.system(),
        "os_version": platform.mac_ver()[0] if platform.system() == "Darwin" else platform.release(),
        "arch": platform.machine(),
        "c_math_library": _c_math_library(),
    }
    numerical = [probe.numerical_library() for probe in probes]        # asked once per runtime: each language's own, and the first answer as the one field
    return {
        "os_name": where["os_name"],
        "os_version": where["os_version"],
        "arch": where["arch"],
        "languages": [{"name": probe.language.name, "version": probe.version(), "build": probe.build(), "numerical_library": library}
                      for probe, library in zip(probes, numerical)],
        "numerical_library": _first_answer(numerical, {"name": None, "version": None}),
        "c_math_library": where["c_math_library"],
        "dispatch_setting": {"MKL_CBWR": frozen_settings.get("MKL_CBWR"), "OPENBLAS_CORETYPE": frozen_settings.get("OPENBLAS_CORETYPE")},
        "rng_kind": _first_answer((probe.rng_kind() for probe in probes), None),
        "container_digest": runner.digest(),
        "gpu": dict(gpu) if gpu is not None else None,       # the processor's model, driver and numerical software when the author declared GPU use (paper S2.1)
        "network_isolation": network_isolation,              # how the runs were denied the network: sandbox, namespace, proxy or container (2026-10-19, DRAFT)
    }


def environment_mismatches(recorded: Mapping[str, Any], present: Mapping[str, Any], language: str) -> list[str]:
    """The numeric-critical fields on which the re-executing machine differs from kappa, for a
    step of `language` (paper S4.2, the precondition): the platform, the step's runtime version,
    the libraries, the switch, the image. Empty when the machine may judge the step."""
    differences = []
    for name in NUMERIC_CRITICAL_FIELDS:
        if name == "languages":
            here, there = language_version(present, language), language_version(recorded, language)
            if here != there:
                differences.append(f"{language} version {here!r} here, {there!r} recorded")
        elif name == "numerical_library":
            here, there = numerical_library(present, language), numerical_library(recorded, language)
            if here != there:
                differences.append(f"{language} numerical library {here!r} here, {there!r} recorded")
        elif present.get(name) != recorded.get(name):
            differences.append(f"{name} {present.get(name)!r} here, {recorded.get(name)!r} recorded")
    return differences


def language_version(capsule: Mapping[str, Any], language: str) -> str | None:
    return _language_field(capsule, language, "version")


def numerical_library(capsule: Mapping[str, Any], language: str) -> Any:
    """The numerical library kappa records for one language's runtime (languages[].numerical_library,
    2026-10-18: a Python step is judged on Python's library, not on R's), or, on a capsule from
    before, the one field it recorded, which holds the first runtime's answer."""
    entries = [e for e in capsule.get("languages") or [] if isinstance(e, Mapping) and e.get("name") == language]
    if entries and "numerical_library" in entries[0]:
        return entries[0]["numerical_library"]
    return capsule.get("numerical_library")


def language_build(capsule: Mapping[str, Any], language: str) -> str | None:
    """The runtime's exact build as the capsule records it (paper S4.2), or None on a capsule from before 9 October 2026."""
    return _language_field(capsule, language, "build")


def _language_field(capsule: Mapping[str, Any], language: str, field: str) -> str | None:
    return next((entry.get(field) for entry in capsule.get("languages") or [] if isinstance(entry, Mapping) and entry.get("name") == language), None)


def hash_compared_mismatches(recorded: Mapping[str, Any], present: Mapping[str, Any], language: str) -> list[str]:
    """What an output the schema does not parse, compared by hash, also needs before it is judged
    (paper S4.2): the runtime's exact build and the version of every add-on library kappa records
    for the step's language, each as the present machine answers it. The differences, or [] when
    none; a judged file whose precondition fails is unevaluated, never failed."""
    differences: list[str] = []
    here, there = language_build(present, language), language_build(recorded, language)
    if here != there:
        differences.append(f"{language} build {here!r} here, {there!r} recorded")
    present_versions = {entry.get("name"): entry.get("version") for entry in present.get("libraries") or [] if isinstance(entry, Mapping)}
    for entry in recorded_libraries(recorded, language):
        name, there = entry.get("name"), entry.get("version")
        here = present_versions.get(name)
        if here != there:
            differences.append(f"{name} {here!r} here, {there!r} recorded")
    return differences


def recorded_libraries(capsule: Mapping[str, Any], language: str) -> list[Mapping[str, Any]]:
    """The add-on libraries kappa records for one language (an entry from before 9 October 2026 names no language and counts for every one)."""
    return [entry for entry in capsule.get("libraries") or [] if isinstance(entry, Mapping) and entry.get("language") in (None, language)]


def libraries_loaded(probes: Sequence[RuntimeProbe], code: Mapping[str, bytes]) -> list[dict[str, Any]]:
    """Each add-on library the scripts load, with its version as the runtime reports it (Appendix C)."""
    found: list[dict[str, Any]] = []
    for probe in probes:
        texts = [data.decode("utf-8", errors="replace") for path, data in code.items() if path.endswith(probe.language.extensions)]
        for name in sorted(probe.loaded_names(texts)):
            found.append({"name": name, "version": probe.library_version(name), "language": probe.language.name})
    return found


def _first_answer(answers: Iterable[Any], otherwise: Any) -> Any:
    """The first runtime's answer, in the languages' fixed order; `otherwise` when none answers."""
    return next((answer for answer in answers if answer is not None), otherwise)


def _c_math_library() -> dict[str, Any]:
    if platform.system() == "Darwin":
        return {"name": "libSystem", "version": platform.mac_ver()[0] or None}
    name, version = platform.libc_ver()
    return {"name": name or None, "version": version or None}


def _run_probe(command: Sequence[str], environment: Mapping[str, str] | None, runner: Runner = HOST, mounts: Sequence[Path] = ()) -> str | None:
    """A probe's output, run in an empty folder of its own: from the current folder (perhaps the
    author's), Python would import the author's files ahead of the ones it asks about. Under a
    container runner the probe runs inside the image, in its own /tmp, with the tree's folders
    mounted so a vendored library answers."""
    try:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as empty:
            if environment is None:
                launch = runner.wrap(command, Path(empty), {name: os.environ[name] for name in INHERITED if name in os.environ}, mounts, share_cwd=False)
                launch = Launch(launch.argv, launch.environment if runner is not HOST else None, launch.container)   # the host keeps its own
            else:
                launch = runner.wrap(command, Path(empty), environment, mounts, share_cwd=False)
            completed = subprocess.run(launch.argv, cwd=empty, env=launch.environment, capture_output=True, text=True, timeout=PROBE_TIMEOUT_SECONDS)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return completed.stdout.strip() if completed.returncode == 0 else None


# ---- one probe per language -----------------------------------------------------------------------------

class RuntimeProbe:
    """What the capsule asks one runtime. The base answers nothing: a language not run here."""

    def __init__(self, language: Language, interpreter: str, environment: Mapping[str, str] | None = None, runner: Runner = HOST,
                 mounts: Sequence[Path] = ()):
        self.language = language
        self.interpreter = interpreter
        self.environment = environment
        self.runner = runner
        self.mounts = tuple(mounts)

    def version(self) -> str | None:
        return None

    def build(self) -> str | None:
        """The runtime's exact build, as it describes itself (paper S4.2, for outputs compared by hash)."""
        return None

    def numerical_library(self) -> dict[str, Any] | None:
        """The linear-algebra library the runtime links, or None when it does not say."""
        return None

    def rng_kind(self) -> list[str] | None:
        """The generator kinds the capsule records, or None when the language records none."""
        return None

    def loaded_names(self, texts: Iterable[str]) -> set[str]:
        """The add-on libraries the scripts' texts load."""
        return set()

    def library_version(self, name: str) -> str | None:
        return None


class RProbe(RuntimeProbe):
    """R, asked with its startup files skipped."""

    LIBRARY_CALL = re.compile(r"""\b(?:library|require|requireNamespace|loadNamespace)\s*\(\s*["']?([A-Za-z][A-Za-z0-9._]*)""")
    P_LOAD = re.compile(r"""\bp_load\s*\(([^()]*)\)""")                                  # pacman::p_load(a, b, "c"): each name
    NAMESPACE_USE = re.compile(r"""\b([A-Za-z][A-Za-z0-9.]*)::""")                           # pkg::f, beside library(pkg) (2026-10-19: kappa lists these too)
    NAME = re.compile(r"""^["']?([A-Za-z][A-Za-z0-9._]*)["']?$""")

    def ask(self, expression: str) -> str | None:
        return _run_probe([self.interpreter, "--no-init-file", "--no-environ", "-e", expression], self.environment, self.runner, self.mounts)

    def version(self) -> str | None:
        return self.ask('cat(R.version$major, R.version$minor, sep=".")')

    def build(self) -> str | None:
        return self.ask("cat(R.version$version.string)")

    def numerical_library(self) -> dict[str, Any] | None:
        """La_library and La_version."""
        answer = self.ask('cat(basename(La_library()), La_version(), sep="\\n")')     # R's own escape: a newline inside the expression is cut by Windows's Rscript
        if not answer:
            return None
        name, _, version = answer.partition("\n")
        return {"name": name, "version": version or None}

    def rng_kind(self) -> list[str] | None:
        """RNGkind()'s triple (capsule.json)."""
        answer = self.ask('cat(RNGkind(), sep="\\n")')
        return answer.split("\n") if answer else None

    def loaded_names(self, texts: Iterable[str]) -> set[str]:
        names: set[str] = set()
        for text in (without_comment_lines(t) for t in texts):
            names |= set(self.LIBRARY_CALL.findall(text)) | set(self.NAMESPACE_USE.findall(text))
            for arguments in self.P_LOAD.findall(text):
                names |= {m.group(1) for part in arguments.split(",") if (m := self.NAME.match(part.strip())) and "=" not in part}
        return names

    def library_version(self, name: str) -> str | None:
        return self.ask(f'cat(as.character(tryCatch(packageVersion("{name}"), error=function(e) "")))') or None


class PythonProbe(RuntimeProbe):
    """Python, asked with the user's site folder skipped. Its generators have one kind each, so it
    records no generator kind."""

    IMPORT = re.compile(r"""^\s*(?:from\s+([A-Za-z_][\w]*)|import\s+([^#\r\n]+))""", re.MULTILINE)      # `import a, b as c, d.e`: every top-level name
    FIRST_NAME = re.compile(r"""^\s*([A-Za-z_]\w*)""")
    NOT_ADD_ONS = frozenset(sys.stdlib_module_names) | {"certified_capture"}

    def ask(self, code: str) -> str | None:
        return _run_probe([self.interpreter, "-s", "-c", code], self.environment, self.runner, self.mounts)

    def version(self) -> str | None:
        return self.ask("import platform; print(platform.python_version())")

    def build(self) -> str | None:
        return self.ask("import sys; print(' '.join(sys.version.split()))")

    def numerical_library(self) -> dict[str, Any] | None:
        """numpy's build record of its BLAS."""
        answer = self.ask("import numpy, json\nc = numpy.show_config(mode='dicts')\nb = c.get('Build Dependencies', {}).get('blas', {})\n"
                          "print(json.dumps([b.get('name'), b.get('version')]))")
        if not answer:
            return None
        name, version = _json_pair(answer)
        return {"name": name, "version": version}

    def loaded_names(self, texts: Iterable[str]) -> set[str]:
        names: set[str] = set()
        for text in (without_comment_lines(t) for t in texts):
            for from_name, imported in self.IMPORT.findall(text):
                if from_name:
                    names.add(from_name)
                else:
                    names |= {m.group(1) for part in imported.split(",") if (m := self.FIRST_NAME.match(part))}
        return names - self.NOT_ADD_ONS

    def library_version(self, name: str) -> str | None:
        return self.ask("import importlib.metadata as m, sys\n"
                        f"name = {name!r}\n"
                        "d = m.packages_distributions().get(name, [name])[0]\n"
                        "try:\n    print(m.version(d))\nexcept m.PackageNotFoundError:\n    pass") or None


class StataProbe(RuntimeProbe):
    """Stata, asked through a do-file in batch mode: its command-line form prints nothing, so the do-file
    writes the answers to a file in the probe's empty folder (2026-11-06). Only on this machine: Stata
    inside a container image is not run (a licence question; reexecution-check-v1.md)."""

    def ask(self, *expressions: str) -> list[str] | None:
        """One line per expression (each as a do-file would display it, macros expanded), or None."""
        if self.runner is not HOST:
            return None
        lines = "\n".join(f'    file write `fh\' "{expression}" _n' for expression in expressions)
        do_file = f'quietly {{\n    tempname fh\n    file open `fh\' using "certified_probe.txt", write text replace\n{lines}\n    file close `fh\'\n}}\n'
        env = dict(self.environment) if self.environment is not None else {name: os.environ[name] for name in INHERITED if name in os.environ}
        env.setdefault(constants.ADO_PATH_ENV_VAR, "BASE;SITE;.")
        try:
            with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as empty:
                (Path(empty) / "certified_probe.do").write_text(do_file, encoding="utf-8")
                subprocess.run([self.interpreter, *STATA.flags, '"certified_probe.do"'], cwd=empty, env=env, capture_output=True, timeout=PROBE_TIMEOUT_SECONDS)
                answer = Path(empty) / "certified_probe.txt"
                return answer.read_text(encoding="utf-8").splitlines() if answer.is_file() else None
        except (OSError, subprocess.TimeoutExpired):
            return None

    def facts(self) -> dict[str, str] | None:
        if not hasattr(self, "_facts"):
            answers = self.ask("`c(stata_version)'", "`c(born_date)'", "`c(MP)'", "`c(SE)'", "`c(machine_type)'", "`c(os)'", "`c(rng_current)'")
            names = ("version", "born", "mp", "se", "machine", "os", "rng")
            self._facts = dict(zip(names, answers)) if answers and len(answers) == len(names) else None
        return self._facts

    def version(self) -> str | None:
        facts = self.facts()
        return facts["version"] if facts else None

    def build(self) -> str | None:
        """The edition, version, build date and machine, as the capsule records a runtime's build."""
        facts = self.facts()
        if not facts:
            return None
        edition = "MP" if facts["mp"] == "1" else "SE" if facts["se"] == "1" else "BE"
        return f"Stata/{edition} {facts['version']} born {facts['born']}, {facts['machine']}"

    def numerical_library(self) -> dict[str, Any] | None:
        """Stata's own: the schema records the Stata version string (fields/capsule.json)."""
        facts = self.facts()
        return {"name": "Stata", "version": facts["version"]} if facts else None

    def rng_kind(self) -> list[str] | None:
        facts = self.facts()
        return [facts["rng"]] if facts and facts["rng"] else None

    def loaded_names(self, texts: Iterable[str]) -> set[str]:
        """The add-on commands the do-files use, as Stata resolves them on the probe's ado-path (the
        tree's vendored ado files when it has any): a built-in or official command is not one."""
        if self.runner is not HOST:
            return set()
        environment = dict(self.environment) if self.environment is not None else {name: os.environ[name] for name in INHERITED if name in os.environ}
        environment.setdefault(constants.ADO_PATH_ENV_VAR, "BASE;SITE;.")
        self._add_ons = resolve_add_ons_deep(self.interpreter, command_names(texts), environment)     # with the add-ons those call (2026-11-09)
        return set(self._add_ons)

    def library_version(self, name: str) -> str | None:
        add_on = getattr(self, "_add_ons", {}).get(name)
        return add_on.version if add_on is not None else None


PROBES: dict[str, type[RuntimeProbe]] = {R.name: RProbe, PYTHON.name: PythonProbe, STATA.name: StataProbe}


def probe_for(language: Language, interpreters: Mapping[str, str], environment: Mapping[str, str] | None = None,
              runner: Runner = HOST, mounts: Sequence[Path] = ()) -> RuntimeProbe:
    return PROBES.get(language.name, RuntimeProbe)(language, interpreter_for(language, interpreters), environment, runner, mounts)


def _json_pair(text: str) -> tuple[Any, Any]:
    try:
        pair = json.loads(text)
        return pair[0], pair[1]
    except (ValueError, IndexError, TypeError, KeyError):
        return None, None
