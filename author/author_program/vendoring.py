"""Vendoring (paper S2.3; the schema's library_root): the add-on libraries the scripts load,
copied with their dependencies from the author's installation into the prepared copy's library
root, `.certified/lib/`, so that the closure runs and the certified run load them from inside
the tree. A step's search path points at that root alone (rulebook.isolation): the author's own
library is out of reach by design, so a library that is not vendored is a library the run does
not have. R's base and recommended packages are the runtime's own and are never copied; Python's
standard library likewise. The command is `certify vendor <prepared copy>`; `certify targets`
says which loaded libraries are not vendored yet.

What to copy is decided by running the scripts once (2026-10-19: the
code scan missed comma imports, pacman, loops and the libraries other libraries load, and misread
loop variables and comments): a discovery run of the approved targets, with the author's own
installation in view and the capture code's record of what each process loaded (duty 10). The
code scan stays as a hint: a name it finds that the run did not load and the runtime does not have
is reported, not refused. Without the run (`--no-run`), the scan decides as before.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from collections.abc import Iterable, Mapping, Sequence
from typing import Any
from dataclasses import dataclass, field
from pathlib import Path

from rulebook import constants
from rulebook.audit import is_capture_code
from rulebook.ceilings import Ceilings
from rulebook.capsule import PythonProbe, RProbe
from rulebook.isolation import LoadedLibrary, author_library_settings, loaded_outside
from rulebook.languages import PYTHON, R, STATA, Language, interpreter_for, languages_in
from rulebook.settings import launch_environment
from rulebook.stata import command_names

from .tree import list_tree
from .vendoring_stata import StataPackage, copy_stata_package, stata_plan, stata_unvendored

R_RUNTIME_PRIORITIES = ("base", "recommended")                          # the runtime root (schema audit-patterns/README.md)
PROBE_TIMEOUT_SECONDS = 600


class VendoringError(Exception):
    """A runtime that could not be asked what it has installed."""


@dataclass(frozen=True)
class VendoredLibrary:
    language: str
    name: str
    version: str | None
    source: str                 # the folder it was copied from
    files: int
    size: int                   # bytes


@dataclass
class Vendoring:
    """What one vendoring did: the libraries copied, the ones the scripts load that the runtime
    does not have, the reason nothing was copied when the copies would not fit the tree, and
    what the discovery run found: the libraries it loaded from outside the tree, the names the
    code scan found that the run never loaded, and the run's failure if it did not complete."""
    copied: list[VendoredLibrary] = field(default_factory=list)
    missing: list[tuple[str, str]] = field(default_factory=list)     # (language, name): named in the code, installed nowhere, and not loaded by the run
    too_large: str | None = None                                       # the size refusal, before any copy (2026-10-18)
    discovered: list[LoadedLibrary] = field(default_factory=list)      # what the discovery run loaded from outside the tree (2026-10-19)
    unloaded: list[tuple[str, str]] = field(default_factory=list)    # (language, name): named in the code, never loaded by the run (a variable, a comment, an unused call)
    run_failure: str | None = None                                     # why the discovery run did not complete; the code scan then decided alone


@dataclass(frozen=True)
class Discovery:
    """The discovery run's findings: the libraries loaded from outside the tree, and the run's
    failure when it did not complete."""
    loaded: list[LoadedLibrary]
    failure: str | None = None

    def names(self, language: Language) -> set[str]:
        return {import_name(lib) for lib in self.loaded if lib.language == language.name}

    def loaded_folders(self, language: Language) -> dict[str, str]:
        """Each library the run loaded, by the name it is vendored under, with the library folder it was
        loaded from (R: the folder holding the package; Python: the site-packages folder), in order of
        first appearance: the plan copies that copy, not whichever the author's search path lists first
        (2026-10-21: the user library's newer ggplot2 was copied over the
        project library's older one the run had loaded, and closing then failed)."""
        folders: dict[str, str] = {}
        for library in self.loaded:
            folder = library_folder(library)
            if library.language == language.name and folder is not None:
                folders.setdefault(import_name(library), folder)
        return folders

    @property
    def size(self) -> int:
        return sum(library.size for library in self.copied)


def vendor(dataset: Path, interpreters: Mapping[str, str] | None = None, discovery: Discovery | None = None,
           ceilings: Ceilings | None = None) -> Vendoring:
    """Copy every add-on library the dataset's scripts load, with its dependencies, into the
    dataset's library root. With a `discovery` (discovery.discover(), the run of the scripts
    against the author's installation) what the run loaded decides and the code scan is the hint;
    without one, the scan decides. Already-vendored copies are refreshed; nothing else changes.
    `ceilings` are the archive's (rulebook.ceilings; the former constants when none are given):
    copies that would carry the dataset above its size ceiling are refused before a byte moves."""
    interpreters = interpreters or {}
    ceilings = ceilings or Ceilings.former()
    root = dataset / constants.LIBRARY_ROOT
    ran = discovery is not None and discovery.failure is None
    result = Vendoring(discovered=list(discovery.loaded) if discovery else [], run_failure=discovery.failure if discovery else None)
    plans: list[tuple[Language, list[RPackage] | list[PythonDistribution]]] = []
    listing = list_tree(dataset)
    for language in languages_in(listing):
        scanned = set(loaded_names(dataset, language))
        found = discovery.names(language) if ran else set()
        names = sorted(scanned | found)
        if not names:
            continue
        loaded = discovery.loaded_folders(language) if ran else {}
        if language is R:
            plan, missing = _r_plan(interpreter_for(language, interpreters), names, loaded)
        elif language is PYTHON:
            plan, missing = _python_plan(interpreter_for(language, interpreters), names, loaded)
        elif language is STATA:
            plan, missing = stata_plan(interpreter_for(language, interpreters), names)      # the scan decides: Stata keeps no record of what a run loaded
        else:
            plan, missing = [], []
        plans.append((language, plan))
        if ran:
            result.unloaded += [(language.name, name) for name in missing if name not in found]      # the scan's word alone: a note
            result.missing += [(language.name, name) for name in missing if name in found]           # loaded by the run, yet found nowhere the plan looked
        else:
            result.missing += [(language.name, name) for name in missing]
    result.too_large = _too_large(listing, plans, ceilings)
    if result.too_large:
        return result                                   # the size is known before a byte is copied: no seven-gigabyte copy that closing then refuses
    for language, plan in plans:
        if language is R:
            result.copied += [_copy_r_package(entry, root) for entry in plan]
        elif language is STATA:
            result.copied += [_copy_stata_package(entry, root) for entry in plan]
        else:
            result.copied += [_copy_python_distribution(entry, root) for entry in plan]
    return result


def _copy_stata_package(entry: StataPackage, root: Path) -> VendoredLibrary:
    copied, size = copy_stata_package(entry, root)
    return VendoredLibrary(STATA.name, entry.name, entry.version, str(entry.source), copied, size)


def _too_large(listing: Mapping[str, int], plans: Sequence[tuple[Language, Sequence[Any]]], ceilings: Ceilings) -> str | None:
    """The refusal when the dataset with the planned copies would pass the archive's size ceiling, or None."""
    tree = sum(size for path, size in listing.items() if not path.startswith(constants.LIBRARY_ROOT))
    planned = sum(_plan_bytes(language, plan) for language, plan in plans)
    if tree + planned <= ceilings.size_bytes:
        return None
    return (f"the libraries to copy take {planned} bytes and the dataset's own files {tree}, together above the size ceiling of "
            f"{ceilings.size_bytes} ({ceilings.whose}); nothing was copied. An analysis whose libraries do not fit runs inside a container "
            "image that holds them instead (certify close --image <image>, Step 2b of the instructions), with no library root in the tree.")


def _plan_bytes(language: Language, plan: Sequence[Any]) -> int:
    if language is R:
        return sum(_measure(entry.library / entry.name)[1] for entry in plan)
    return sum(source.stat().st_size for entry in plan for _relative, source in entry.files if source.is_file())


def loaded_names(dataset: Path, language: Language) -> list[str]:
    """The libraries the dataset's scripts of one language name, as the code scan reads them: the
    capsule's own reading of library(), require(), requireNamespace(), loadNamespace(), p_load()
    and import lines, plus R's pkg:: uses; a line that is only a comment is not read."""
    texts = [path.read_text(encoding="utf-8", errors="replace") for relative in list_tree(dataset)
             for path in [dataset / relative]
             if relative.endswith(language.extensions) and not relative.startswith(constants.LIBRARY_ROOT) and not is_capture_code(relative)]
    if language is STATA:
        return sorted(command_names(texts))              # every command name; the plan asks Stata which are add-ons
    probe = (RProbe if language is R else PythonProbe)(language, "")
    return sorted(probe.loaded_names(texts))


def import_name(library: LoadedLibrary) -> str:
    """The name a loaded library is vendored under: for Python, the top-level package its file lies in
    when it was loaded from a site-packages folder, since a compiled submodule may register under a bare
    name of its own (scipy's _csparsetools, _cyutility; 2026-10-19, a python_stack case); else
    the library's own name."""
    if library.language != PYTHON.name:
        return library.name
    parts = Path(library.path).parts
    for marker in ("site-packages", "dist-packages"):
        if marker in parts and parts.index(marker) + 1 < len(parts):
            top = parts[parts.index(marker) + 1]
            return top.split(".")[0]                 # six.py and _cffi_backend.cpython-313-darwin.so are modules; a folder keeps its name
    return library.name


def library_folder(library: LoadedLibrary) -> str | None:
    """The library folder a loaded library came from: for R the folder holding the package, for
    Python the site-packages (or dist-packages) folder its file lies under; None for a Python
    module loaded from anywhere else."""
    if library.language != PYTHON.name:
        return os.path.dirname(library.path)                      # the record's own spelling (R writes forward slashes on Windows too)
    for marker in ("site-packages", "dist-packages"):
        for separator in ("/", "\\"):
            at = library.path.find(separator + marker + separator)
            if at >= 0:
                return library.path[:at + 1 + len(marker)]
    return None


def _planned_names(names: Sequence[str], loaded: Mapping[str, str]) -> list[str]:
    """The plan's arguments: each name, with `=folder` after it when the run loaded it from there."""
    return [f"{name}={loaded[name]}" if name in loaded else name for name in names]


def discovered_libraries(loaded: Iterable[LoadedLibrary], tree_root: Path) -> list[LoadedLibrary]:
    """The libraries a discovery run loaded from outside the tree: what vendoring copies."""
    return loaded_outside(loaded, tree_root)


def unvendored(dataset: Path, interpreters: Mapping[str, str] | None = None) -> dict[str, list[str]]:
    """Per language, the add-on libraries the scripts load that the library root does not hold yet
    (R's base and recommended packages and Python's standard library are not add-ons)."""
    interpreters = interpreters or {}
    root = dataset / constants.LIBRARY_ROOT
    found: dict[str, list[str]] = {}
    for language in languages_in(list_tree(dataset)):
        names = loaded_names(dataset, language)
        if not names:
            continue
        if language is R:
            add_ons = [name for name in names if name not in _r_runtime_packages(interpreter_for(language, interpreters))]
            missing = [name for name in add_ons if not (root / name / "DESCRIPTION").is_file()]
        elif language is PYTHON:
            missing = [name for name in names if not _python_vendored(root, name)]
        elif language is STATA:
            missing = stata_unvendored(interpreter_for(language, interpreters), names, root)
        else:
            missing = []
        if missing:
            found[language.name] = missing
    return found


# ---- R -------------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class RPackage:
    name: str
    version: str
    library: Path


# each argument is a package name, or `name=folder` for one the discovery run loaded from that library folder:
# that copy is the one planned; a package the run did not load (a dependency it never touched) comes from
# the first library on the search path that has it, the run's own folders first
_R_PLAN = r'''
args <- commandArgs(TRUE)
given <- sub("=.*$", "", args)
folders <- ifelse(grepl("=", args, fixed = TRUE), sub("^[^=]*=", "", args), NA_character_)
names(folders) <- given
norm <- function(p) normalizePath(p, winslash = "/", mustWork = FALSE)
ip <- installed.packages()
chosen <- !duplicated(ip[, "Package"])
for (p in given[!is.na(folders)]) {
  rows <- which(ip[, "Package"] == p & norm(ip[, "LibPath"]) == norm(folders[[p]]))
  if (length(rows)) { chosen[ip[, "Package"] == p] <- FALSE; chosen[rows[1]] <- TRUE }
}
ip <- ip[chosen, , drop = FALSE]
rownames(ip) <- ip[, "Package"]
known <- rownames(ip)
runtime <- known[ip[, "Priority"] %in% c("base", "recommended")]
wanted <- setdiff(intersect(given, known), runtime)
missing <- setdiff(given, known)
deps <- unique(c(wanted, unlist(tools::package_dependencies(wanted, db = ip, which = c("Depends", "Imports", "LinkingTo"), recursive = TRUE))))
deps <- setdiff(intersect(deps, known), runtime)
for (p in sort(deps)) cat(paste("PACKAGE", p, ip[p, "Version"], ip[p, "LibPath"], sep = "\t"), "\n", sep = "")
for (m in sort(missing)) cat(paste("MISSING", m, sep = "\t"), "\n", sep = "")
'''


def _r_plan(rscript: str, names: Sequence[str], loaded: Mapping[str, str] | None = None) -> tuple[list[RPackage], list[str]]:
    """The add-on packages to copy for these names (their recursive dependencies included, the
    runtime's own left out), as R itself reports them: a package the discovery run loaded from
    the copy in `loaded`'s folder for it, the rest from the author's libraries with the run's own
    folders first on the search path (a library named in ~/.Renviron, which this probe's
    --no-environ would otherwise not see)."""
    loaded = loaded or {}
    folders = list(dict.fromkeys(loaded.values()))
    with tempfile.NamedTemporaryFile("w", suffix=".R", delete=False, encoding="utf-8") as script:
        script.write(_R_PLAN)
    try:
        answer = _ask([rscript, "--no-init-file", "--no-environ", script.name, *_planned_names(names, loaded)], R.name,
                      {"R_LIBS": os.pathsep.join(folders)} if folders else None)
    finally:
        Path(script.name).unlink(missing_ok=True)
    plan, missing = [], []
    for line in answer.splitlines():
        parts = line.rstrip("\n").split("\t")
        if parts[0] == "PACKAGE" and len(parts) >= 4:
            plan.append(RPackage(parts[1], parts[2], Path(parts[3].strip())))
        elif parts[0] == "MISSING" and len(parts) >= 2:
            missing.append(parts[1].strip())
    return plan, missing


def _r_runtime_packages(rscript: str) -> set[str]:
    answer = _ask([rscript, "--no-init-file", "--no-environ", "-e", 'ip <- installed.packages(); cat(ip[ip[, "Priority"] %in% c("base", "recommended"), "Package"], sep = "\\n")'], R.name)   # no newline inside the expression: Windows's Rscript cuts the line there
    return {line.strip() for line in answer.splitlines() if line.strip()}


def _copy_r_package(entry: RPackage, root: Path) -> VendoredLibrary:
    source = entry.library / entry.name
    target = root / entry.name
    if target.exists():
        shutil.rmtree(target)
    shutil.copytree(source, target, symlinks=False)
    _prune_empty_folders(target)
    files, size = _measure(target)
    return VendoredLibrary(R.name, entry.name, entry.version, str(source), files, size)


def _prune_empty_folders(folder: Path) -> None:
    """Packing carries only files, so an installed package's empty folders (countrycode's
    help/figures; eight packages in a library of a thousand) are not carried over (2026-10-18)."""
    for path in sorted((p for p in folder.rglob("*") if p.is_dir()), key=lambda p: -len(p.parts)):
        if not any(path.iterdir()):
            path.rmdir()


# ---- Python --------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class PythonDistribution:
    name: str
    version: str
    files: tuple[tuple[str, Path], ...]      # (path under the library root, the installed file)


# each argument is a module name, or `name=folder` for one the discovery run loaded from that site-packages
# folder: the distribution in that folder is the one planned, and a dependency on it resolves to that copy;
# the search path has the run's own folders first, in the order given
_PYTHON_PLAN = r'''
import importlib.metadata as m, re, sys
given = [arg.partition("=") for arg in sys.argv[1:]]
sys.path[:0] = list(dict.fromkeys(folder for _name, _sep, folder in given if folder))
by_module = m.packages_distributions()
def exact(name, folder):
    for dist in m.distributions(path=[folder]):
        if dist.metadata["Name"] in by_module.get(name, []):
            return dist
    return None
def key(name):
    return name.lower().replace("_", "-")
wanted, missing, known = [], [], {}
for name, _sep, folder in given:
    dist = exact(name, folder) if folder else None
    if dist is not None:
        known[key(dist.metadata["Name"])] = dist
    elif by_module.get(name):
        dist = m.distribution(by_module[name][0])
    else:
        try:
            dist = m.distribution(name)
        except m.PackageNotFoundError:
            missing.append(name)
            continue
    wanted.append(dist)
seen, order = set(), []
def visit(dist):
    if key(dist.metadata["Name"]) in seen:
        return
    seen.add(key(dist.metadata["Name"]))
    for req in dist.requires or []:
        if ";" in req and "extra" in req.split(";", 1)[1]:
            continue
        dep = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)", req)
        if not dep:
            continue
        dependency = known.get(key(dep.group(1)))
        if dependency is None:
            try:
                dependency = m.distribution(dep.group(1))
            except m.PackageNotFoundError:
                continue
        visit(dependency)
    order.append(dist)
for dist in wanted:
    visit(dist)
for dist in order:
    print("DIST", dist.metadata["Name"], dist.version, sep="\t")
    for f in dist.files or []:
        if str(f).startswith(".."):
            continue
        print("FILE", str(f), str(dist.locate_file(f)), sep="\t")
for name in missing:
    print("MISSING", name, sep="\t")
'''


def _python_plan(python: str, names: Sequence[str], loaded: Mapping[str, str] | None = None) -> tuple[list[PythonDistribution], list[str]]:
    """The distributions to copy for these module names, their dependencies included: a module the
    discovery run loaded from the distribution in `loaded`'s folder for it, the rest as the author's
    interpreter finds them with the run's own folders first."""
    answer = _ask([python, "-c", _PYTHON_PLAN, *_planned_names(names, loaded or {})], PYTHON.name)
    plan: list[PythonDistribution] = []
    missing: list[str] = []
    current: tuple[str, str] | None = None
    files: list[tuple[str, Path]] = []
    for line in answer.splitlines():
        parts = line.split("\t")
        if parts[0] == "DIST":
            if current is not None:
                plan.append(PythonDistribution(current[0], current[1], tuple(files)))
            current, files = (parts[1], parts[2]), []
        elif parts[0] == "FILE" and len(parts) >= 3:
            files.append((parts[1], Path(parts[2])))
        elif parts[0] == "MISSING":
            missing.append(parts[1])
    if current is not None:
        plan.append(PythonDistribution(current[0], current[1], tuple(files)))
    return plan, missing


def _copy_python_distribution(entry: PythonDistribution, root: Path) -> VendoredLibrary:
    copied = 0
    size = 0
    for relative, source in entry.files:
        if not source.is_file():
            continue
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
        copied += 1
        size += target.stat().st_size
    return VendoredLibrary(PYTHON.name, entry.name, entry.version, str(entry.files[0][1].parent) if entry.files else "", copied, size)


def _python_vendored(root: Path, module: str) -> bool:
    """Whether the library root holds the module (a package folder, a module file, or a distribution naming it)."""
    if (root / module).is_dir() or (root / f"{module}.py").is_file():
        return True
    for record in root.glob("*.dist-info/top_level.txt"):
        if module in record.read_text(encoding="utf-8", errors="replace").split():
            return True
    return False


# ---- shared ---------------------------------------------------------------------------------------------------

def _ask(command: Sequence[str], language: str, extra: Mapping[str, str] | None = None) -> str:
    """Run the author's own runtime, with the author's own libraries in reach (the library settings of
    the author's shell included, 2026-10-19), and return what it printed."""
    env = {**launch_environment(), **author_library_settings()}
    for name, value in (extra or {}).items():
        env[name] = os.pathsep.join([value, env[name]]) if name == "R_LIBS" and env.get(name) else value     # the discovery run's folders first, the author's after
    try:
        completed = subprocess.run(command, env=env, capture_output=True, text=True, timeout=PROBE_TIMEOUT_SECONDS, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise VendoringError(f"{language} could not be asked what it has installed: {exc}") from exc
    if completed.returncode != 0:
        raise VendoringError(f"{language} could not list its installed libraries: {completed.stderr.strip()[-400:]}")
    return completed.stdout


def _measure(folder: Path) -> tuple[int, int]:
    files = [p for p in folder.rglob("*") if p.is_file()]
    return len(files), sum(p.stat().st_size for p in files)


def describe(result: Vendoring) -> Iterable[str]:
    """The report in plain words: what the run found, one line per language copied, one per
    missing library, the scan's names the run never loaded, the run's failure; the size refusal
    when nothing was copied."""
    if result.too_large:
        yield result.too_large
    if result.run_failure:
        repair = "give the held files with --held and vendor again" if "--held" in result.run_failure else "fix the script (Step 2) and vendor again"
        yield (f"The scripts were run once to see what they load, and the run did not complete: {result.run_failure} "
               f"The code scan decided alone; {repair}.")
    elif result.discovered:
        folders = sorted({str(Path(lib.path).parent) for lib in result.discovered})
        yield (f"Running the scripts loaded {len(result.discovered)} librar{'y' if len(result.discovered) == 1 else 'ies'} from this computer's "
               f"installation ({', '.join(folders[:3])}{', …' if len(folders) > 3 else ''}): " + ", ".join(sorted({lib.name for lib in result.discovered})))
    for language, name in result.unloaded:
        yield (f"{language}: the code names the library {name!r}, which the run never loaded and the runtime does not have: a variable, "
               "a comment or an unused call, left alone.")
    for language in sorted({library.language for library in result.copied}):
        libraries = [library for library in result.copied if library.language == language]
        yield (f"{language}: {len(libraries)} librar{'y' if len(libraries) == 1 else 'ies'} copied into {constants.LIBRARY_ROOT} "
               f"({sum(l.size for l in libraries) / 1_000_000:.1f} MB): " + ", ".join(f"{l.name} {l.version or ''}".strip() for l in libraries))
    for language, name in result.missing:
        yield f"{language} here has no library {name!r}, which the scripts load: install it where the scripts expect it, then vendor again."
