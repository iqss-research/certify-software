"""Vendoring Stata's add-on commands (paper S2.3; the schema's library_root; 2026-11-06). An add-on
command is an ado file outside Stata's own BASE and SITE folders, installed by `ssc install` or
`net install` into PLUS or PERSONAL, where Stata's tracking file (stata.trk) names the files of each
package. Stata itself resolves each command name the do-files use to its file (rulebook.stata); the
package that file belongs to is copied whole, flat, into the tree's Stata library root (Stata searches
no letter subfolder off a plain ado-path entry), and the add-ons its ado files call in turn follow.
A name Stata finds nowhere is a built-in command or a mistake, which the run tells apart (r(199)),
so Stata vendoring reports nothing as missing.
"""

from __future__ import annotations

import shutil
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

from rulebook import constants
from rulebook.isolation import author_library_settings
from rulebook.settings import launch_environment
from rulebook.stata import AddOn, command_names, resolve_add_ons

TRACKING_FILE = "stata.trk"
DEPENDENCY_ROUNDS = 5                      # how deep the add-ons an ado file calls are followed
COMPANION_SUFFIXES = (".ado", ".sthlp", ".hlp", ".mlib", ".dlg", ".idlg", ".ihlp", ".class", ".scheme", ".style", ".mata")


@dataclass(frozen=True)
class StataPackage:
    name: str                                # the package's name (estout), or the command's for an ado file tracked in no package
    version: str | None                      # the `*! version` line of the command's ado file
    source: Path                             # the folder it was found in
    files: tuple[tuple[str, Path], ...]      # each file as (its name in the library root, its source)


def stata_plan(interpreter: str, names: Iterable[str], environment: Mapping[str, str] | None = None) -> tuple[list[StataPackage], list[str]]:
    """The packages to copy for these command names, with the add-ons their ado files call in turn,
    as Stata finds them on the author's own ado-path; and the names missing, always none (see above)."""
    env = dict(environment) if environment is not None else {**launch_environment(), **author_library_settings()}
    planned: dict[str, StataPackage] = {}
    asked: set[str] = set()
    pending = set(names)
    for _round in range(DEPENDENCY_ROUNDS):
        pending -= asked
        if not pending:
            break
        asked |= pending
        found = resolve_add_ons(interpreter, pending, env)
        pending = set()
        for add_on in found.values():
            package = package_of(add_on)
            if package.name in planned:
                continue
            planned[package.name] = package
            pending |= command_names(source.read_text(encoding="utf-8", errors="replace") for _name, source in package.files if source.suffix == ".ado")
    return [planned[name] for name in sorted(planned)], []


def package_of(add_on: AddOn) -> StataPackage:
    """The package an add-on's ado file belongs to, by the tracking file of the folder it was installed
    into (the file lies in a letter subfolder of it, or in it); an untracked ado file makes a package
    of its own with its companion files (help, Mata library, dialog) of the same name."""
    for tracked in (add_on.path.parent, add_on.path.parent.parent):
        track = tracked / TRACKING_FILE
        if not track.is_file():
            continue
        for name, files in packages_in(track):
            if any(_same_file(tracked / relative, add_on.path) for relative in files):
                sources = tuple((Path(relative).name, tracked / relative) for relative in files if (tracked / relative).is_file())
                return StataPackage(name, add_on.version, tracked, sources)
    # untracked: the ado file and its companions, matched without regard to case (Stata finds MS_COMPILE_MATA.ado as
    # ms_compile_mata.ado on a Mac, whose file system ignores case), under the names the files really have
    companions = sorted(p for p in add_on.path.parent.iterdir()
                        if p.is_file() and p.stem.lower() == add_on.path.stem.lower() and p.suffix in COMPANION_SUFFIXES)
    name = next((p.stem for p in companions if p.suffix == ".ado"), add_on.name)
    return StataPackage(name, add_on.version, add_on.path.parent, tuple((p.name, p) for p in companions))


def packages_in(track: Path) -> list[tuple[str, list[str]]]:
    """The tracking file's packages: each name (its .pkg taken off) with its files, as paths relative
    to the tracked folder with forward slashes (Stata writes backslashes)."""
    packages: list[tuple[str, list[str]]] = []
    name: str | None = None
    files: list[str] = []
    for line in track.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("N "):
            name, files = line[2:].strip().removesuffix(".pkg"), []
        elif line.startswith("f ") and name is not None:
            files.append(line[2:].strip().replace("\\", "/"))
        elif line.strip() == "e" and name is not None:
            packages.append((name, files))
            name = None
    return packages


def copy_stata_package(entry: StataPackage, library_root: Path) -> tuple[int, int]:
    """The package's files copied flat into the Stata library root under the tree's library root;
    returns how many files and bytes."""
    target_folder = library_root / Path(constants.STATA_LIBRARY_ROOT).name
    target_folder.mkdir(parents=True, exist_ok=True)
    copied = size = 0
    for name, source in entry.files:
        if not source.is_file():
            continue
        target = target_folder / name
        shutil.copy2(source, target)
        copied += 1
        size += target.stat().st_size
    return copied, size


def stata_unvendored(interpreter: str, names: Iterable[str], library_root: Path) -> list[str]:
    """The add-on commands among the names whose ado file the tree's Stata library root does not hold yet."""
    add_ons = resolve_add_ons(interpreter, names, {**launch_environment(), **author_library_settings()})
    folder = library_root / Path(constants.STATA_LIBRARY_ROOT).name
    return sorted(name for name in add_ons if not (folder / f"{name}.ado").is_file())


def _same_file(a: Path, b: Path) -> bool:
    """The same file on disk, however its name is spelled (a Mac's file system ignores case)."""
    try:
        return a.samefile(b)
    except OSError:
        return False
