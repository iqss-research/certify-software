"""The certificate software's own build, the pair (v_tool, h_tool) (paper 3.1).

The hash is a group hash over the installed source files of the author's program and of the rule
book, by their paths under each package's name, the language's scratch files excluded (the
schema's runtime-cache list), so two installs of one release hash alike. The rule book is part of
the build since 21 October 2026: a change to a rule is then a new build, so the spellings a
certificate was written under are its build's (rulebook.spellings). The archive recognizes builds
by this pair.
"""

from __future__ import annotations

from pathlib import Path

import rulebook
from rulebook.classify import is_runtime_cache
from rulebook.hashing import group_hash
from rulebook.objects import ToolBuild

from . import __version__

PACKAGE_FOLDER = Path(__file__).resolve().parent
RULEBOOK_FOLDER = Path(rulebook.__file__).resolve().parent
PACKAGES = (("author_program", PACKAGE_FOLDER), ("rulebook", RULEBOOK_FOLDER))


def source_files(folder: Path | None = None) -> dict[str, bytes]:
    """One package's own files by relative path, without the runtime's scratch files; with no
    folder, both packages' files under their names: what the build's hash is taken over."""
    if folder is not None:
        return _files_of(folder)
    return {f"{name}/{path}": data for name, package in PACKAGES for path, data in _files_of(package).items()}


def _files_of(folder: Path) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    for path in sorted(folder.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        relative = path.relative_to(folder).as_posix()
        if not is_runtime_cache(relative):
            files[relative] = path.read_bytes()
    return files


def source_hash() -> str:
    return group_hash(source_files())


def tool_build() -> ToolBuild:
    return ToolBuild(__version__, source_hash())
