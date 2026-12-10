"""Reading the author's folder as a tree of files, and the preflight list (paper 2.1, 2.2;
Appendix C, "Paths" and "Preflight list")."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unicodedata
from collections.abc import Sequence, Iterable, Mapping
from pathlib import Path

from rulebook import constants
from rulebook.ceilings import Ceilings
from rulebook.classify import is_code, is_runtime_cache
from rulebook.packed import PackedListError, check_packed_list, entry_count
from rulebook.pack import PackError, check_paths

from rulebook.languages import Language, interpreter_for
from rulebook.launch import HOST, ContainerRunner, Runner

EXCLUDED_FOLDERS = (".git",)           # version control's own store: the source state records it instead
# an installation or an unpacking's leftovers inside the author's folder, not the analysis: never proposed as targets, named as advice (2026-10-19)
INSTALLATION_FOLDERS = ("renv/", ".venv/", "venv/", "env/", "node_modules/", "__MACOSX/")


def list_tree(folder: Path) -> dict[str, int]:
    """The files `read_tree` would read, by path, with their sizes from the file system; nothing is read."""
    return {relative: path.stat().st_size for relative, path in _tree_files(folder)}


def read_tree(folder: Path) -> dict[str, bytes]:
    """Every regular file under the folder by its path in the protocol's style (relative, `/`,
    Unicode form C). Symbolic links are not followed and not listed; version control's store
    and the runtime-cache paths are left out, as closing deletes them from the copy."""
    return {relative: path.read_bytes() for relative, path in _tree_files(folder)}


def _tree_files(folder: Path) -> list[tuple[str, Path]]:
    files = []
    for path in sorted(folder.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        relative = unicodedata.normalize("NFC", path.relative_to(folder).as_posix())
        if not _excluded(relative) and not is_runtime_cache(relative):
            files.append((relative, path))
    return files


def _excluded(relative: str) -> bool:
    """Inside version control's store, which the tree leaves out everywhere."""
    return relative.split("/")[0] in EXCLUDED_FOLDERS


def under_installation_folder(path: str) -> bool:
    """Whether a path lies in one of the installation folders, at any depth."""
    return any(("/" + folder) in ("/" + path) for folder in INSTALLATION_FOLDERS)


def folder_advice(listing: Mapping[str, int]) -> list[str]:
    """The installation folders the tree holds, each with its weight: deposited as they stand unless
    the prepared copy leaves them out (2026-10-19: renv projects, virtual
    environments, a Mac's __MACOSX leftovers after unzipping)."""
    advice = []
    for folder in INSTALLATION_FOLDERS:
        inside = {path: size for path, size in listing.items() if ("/" + folder) in ("/" + path)}
        if not inside:
            continue
        megabytes = f"{sum(inside.values()) / 1_000_000:.1f} MB"
        if folder == "__MACOSX/":
            advice.append(f"{folder} holds {len(inside)} files ({megabytes}): a Mac's leftovers from unzipping, not the dataset; leave it out of the prepared copy")
        else:
            advice.append(f"{folder} holds {len(inside)} files ({megabytes}): an installed library, not the analysis; leave it out of the prepared copy "
                          f"(certify vendor copies the libraries the scripts need into {constants.LIBRARY_ROOT})")
    return advice


def symbolic_links(folder: Path) -> list[str]:
    links = (p.relative_to(folder).as_posix() for p in folder.rglob("*") if p.is_symlink())
    return sorted(link for link in links if not _excluded(link))


def empty_folders(folder: Path) -> list[str]:
    empty = []
    for root, dirs, names in os.walk(folder):
        relative = Path(root).relative_to(folder).as_posix()
        if _excluded(relative):
            continue
        if not dirs and not names and relative != ".":
            empty.append(relative)
    return sorted(empty)


LARGEST_NAMED = 3


def size_ceiling_problem(listing: Mapping[str, int], ceilings: Ceilings) -> str:
    """The refusal for a tree above the archive's size ceiling, with its largest entries and the two routes an author
    has (2026-10-18): vendored libraries can run from a container image instead of the tree, and a
    large data file can be declared, fetched from a public address or held, instead of deposited."""
    size = sum(listing.values())
    library = sum(bytes_ for path, bytes_ in listing.items() if path.startswith(constants.LIBRARY_ROOT))
    largest = sorted(((path, bytes_) for path, bytes_ in listing.items() if not path.startswith(constants.LIBRARY_ROOT)),
                     key=lambda item: -item[1])[:LARGEST_NAMED]
    parts = [f"the tree is {size} bytes, above the size ceiling of {ceilings.size_bytes} ({ceilings.whose})"]
    if library:
        parts.append(f"the vendored libraries under {constants.LIBRARY_ROOT} take {library} bytes: an analysis whose libraries do not fit runs "
                     f"inside a container image that holds them instead (certify close --image <image>, Step 2b), and the tree carries no library root")
    if largest:
        parts.append("the largest files are " + ", ".join(f"{path} ({bytes_} bytes)" for path, bytes_ in largest)
                     + "; a large data file can be declared instead of deposited (certify declare, fetched from a public address or held)")
    return "; ".join(parts)


def preflight(folder: Path, listing: Mapping[str, int], languages: Iterable[Language], interpreters: Mapping[str, str],
              scratch_parent: Path, runner: Runner = HOST, packed: Sequence[str] = (), ceilings: Ceilings | None = None) -> list[str]:
    """Every reason the tree cannot be closed (paper S9, "Preflight list"); empty when it can.
    `listing` is `list_tree(folder)`: the paths and sizes, so a tree above the size ceiling is
    refused before a byte of it is read. `packed` is the author's packed-folder list (paper S2.1),
    whose rules and the entry ceiling are checked here. `ceilings` are the archive's (the ones it
    publishes, read by the caller; rulebook.ceilings), the former constants when none are given."""
    if not folder.is_dir():
        return ["the replication dataset is not a folder"]
    ceilings = ceilings or Ceilings.former()
    problems: list[str] = []
    if not any(is_code(p) and not p.startswith(constants.LIBRARY_ROOT) for p in listing):
        problems.append("no script to run: only .R, .r, .py (and .do) files count as code; a notebook or an R Markdown document must first be "
                        "turned into a script (the instructions' Step 1 says how)")
    try:
        check_paths(listing.keys())
    except PackError as exc:
        problems.append(str(exc))
    for name in empty_folders(folder):
        problems.append(f"the folder {name!r} is empty: packing carries only files, so put a placeholder file in it (an empty .keep) or let the script "
                        "make the folder (R: dir.create(path, recursive = TRUE); Python: os.makedirs(path, exist_ok=True); Stata: capture mkdir path), "
                        "since png(), ggsave() and export delimited do not")
    for link in symbolic_links(folder):
        problems.append(f"{link!r} is a symbolic link: not followed and not listed; an undeclared reference if its target is outside")
    size = sum(listing.values())
    if size > ceilings.size_bytes:
        problems.append(size_ceiling_problem(listing, ceilings))
    try:
        check_packed_list(listing.keys(), packed)
        entries = entry_count(listing.keys(), packed)
        if entries > ceilings.entries:
            problems.append(f"the tree has {entries} entries, above the entry ceiling of {ceilings.entries} ({ceilings.whose}); list large "
                            f"folders as packed folders (certify targets proposes them)")
    except PackedListError as exc:
        problems.append(f"the packed-folder list breaks a rule: {exc}")
    for language in languages:
        if not language.runnable:
            problems.append(f"{language.name} scripts are present; running {language.name} is not built yet")
        elif _runtime_missing(language, interpreters, runner):
            where = f" inside the image {runner.image}" if isinstance(runner, ContainerRunner) else ""
            problems.append(f"the {language.name} runtime ({interpreter_for(language, interpreters)}) is missing{where}")
    if not _writable(scratch_parent):
        problems.append(f"no writable scratch space under {scratch_parent}")
    return problems


def _writable(parent: Path) -> bool:
    try:
        parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True, dir=parent):
            return True
    except OSError:
        return False


def _runtime_missing(language: Language, interpreters: Mapping[str, str], runner: Runner) -> bool:
    """Whether the language's runtime cannot be found where the steps will run: on this machine's
    path, or, for a container image, by asking the image for the runtime's version."""
    interpreter = interpreter_for(language, interpreters)
    if runner is HOST:
        return shutil.which(interpreter) is None
    launch = runner.wrap([interpreter, "--version"], Path("/tmp"), {}, share_cwd=False)
    try:
        return subprocess.run(launch.argv, env=launch.environment, capture_output=True, timeout=120, check=False).returncode != 0
    except (OSError, subprocess.TimeoutExpired):
        return True
