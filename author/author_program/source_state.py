"""The source state (paper 2.3): a snapshot of which version of the files the author had
recorded, when the folder is under Git. Declared evidence, recorded at closing, never re-derived."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any


def source_state(folder: Path) -> dict[str, Any] | None:
    """The commit, the branch, and the counts of changed and untracked files; None outside Git."""
    if _git(folder, "rev-parse", "--is-inside-work-tree") != "true":
        return None
    commit = _git(folder, "rev-parse", "HEAD")
    branch = _git(folder, "rev-parse", "--abbrev-ref", "HEAD")
    dirty = _git(folder, "status", "--porcelain", "--untracked-files=no")
    untracked = _git(folder, "ls-files", "--others", "--exclude-standard")
    return {
        "system": "git",
        "commit": commit or None,
        "branch": branch or None,
        "dirty_files": _count(dirty),
        "untracked_files": _count(untracked),
    }


def _git(folder: Path, *arguments: str) -> str | None:
    """One read-only Git command. --no-optional-locks keeps `git status` from refreshing the
    index file, which lives inside the author's folder and must not be written."""
    try:
        completed = subprocess.run(["git", "--no-optional-locks", *arguments], cwd=folder, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return completed.stdout.strip() if completed.returncode == 0 else None


def _count(listing: str | None) -> int | None:
    if listing is None:
        return None
    return len([line for line in listing.splitlines() if line.strip()])
