"""The author's files shown beneath the packed file (2026-10-29: a draft holding one packed file did
not look like a dataset): at deposit the service also puts each file of
pack(P*) into the draft as an ordinary file, when the package is small enough, grouped by what
the file is (file_roles.py): the README at the top beside the packed file, the scripts in the
folder code, the data in data, saved results and figures in results, the files the program
placed in support, the author's own folders kept inside those (16 November
2026: the packed file, the README, then the scripts and the data as folders of their own;
Dataverse lists the top level first, by name, then the folders, and its Tree view opens them);
and the publish check refuses a version that shows, under one of those places, bytes other than
the certified ones. The packed file stays the certified copy (paper, "Packed replication
dataset": a repository's own handling can change an ordinary upload); the shown copies are for
reading, and Dataverse is told not to convert them."""
from __future__ import annotations

import hashlib
import mimetypes
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .file_roles import Role

HIDDEN_PREFIX = "."          # closing's own bookkeeping (.certified/...) and other hidden entries are not shown
FOLDERS = {"readme": "", "entry_script": "code", "script": "code", "data": "data", "result": "results", "figure": "results",
           "document": "documents", "program": "support", "other": "other"}    # a role's kind -> the folder its copies are shown in
FOLDER_ORDER = ("", "code", "data", "results", "documents", "support", "other")    # the order the words name them in
FOLDER_WORDS = {"": "the README at the top", "code": "the scripts in the folder code", "data": "the data in data",
                "results": "the saved results and figures in results", "documents": "the notes and other documents in documents",
                "support": "the files the program placed in support", "other": "the other files in other"}


@dataclass(frozen=True)
class Limits:
    enabled: bool
    max_count: int
    max_bytes: int


@dataclass(frozen=True)
class Entry:
    path: str            # as the pack spells it
    folder: str          # the folder Dataverse shows it in (shown_folder), "" at the top level
    filename: str
    size: int
    sha256: str
    md5: str


def shown_folder(path: str, kind: str) -> str:
    """The folder a copy is shown in: by what the file is (FOLDERS), the author's own folder kept
    inside it unless it already is that folder; a file of the top level goes straight into its
    kind's folder, and a README of the top level stays there, beside the packed file."""
    top = FOLDERS.get(kind, "other")
    own, _, _ = path.rpartition("/")
    if not own:
        return top
    if not top or own == top or own.startswith(top + "/"):
        return own
    return f"{top}/{own}"


def plan(files: Mapping[str, bytes], limits: Limits, roles: Mapping[str, Role]) -> tuple[list[Entry], str | None]:
    """The files to show, in the pack's order, each in the folder its role puts it in, or none
    and the reason: "off", "over_count" or "over_bytes"."""
    if not limits.enabled:
        return [], "off"
    paths = [path for path in files if not hidden(path)]
    if len(paths) > limits.max_count:
        return [], "over_count"
    if sum(len(files[path]) for path in paths) > limits.max_bytes:
        return [], "over_bytes"
    entries = []
    for path in paths:
        _, _, filename = path.rpartition("/")
        kind = roles[path].kind if path in roles else "other"
        data = files[path]
        entries.append(Entry(path, shown_folder(path, kind), filename, len(data), hashlib.sha256(data).hexdigest(), hashlib.md5(data).hexdigest()))
    return entries, None


def folders_used(entries: Sequence[Entry]) -> list[str]:
    """The top-level places the entries are shown in, in FOLDER_ORDER: "" for the top level."""
    tops = {entry.folder.split("/", 1)[0] for entry in entries}
    return [folder for folder in FOLDER_ORDER if folder in tops]


def hidden(path: str) -> bool:
    """A hidden file or folder, by the usual rule: its name starts with a dot."""
    return any(part.startswith(HIDDEN_PREFIX) for part in path.split("/"))


def content_type(filename: str) -> str:
    guessed, _ = mimetypes.guess_type(filename)
    return guessed or "application/octet-stream"


def record(entry: Entry, datafile: Mapping[str, Any]) -> dict[str, Any]:
    """What the deposit keeps about one shown file: the path as certified, the place Dataverse
    gave it (it may spell the folder differently), and both fingerprints, so the publish check
    compares whichever kind the installation computes without downloading anything."""
    return {"path": entry.path, "folder": str(datafile.get("directoryLabel") or ""), "filename": str(datafile.get("filename") or entry.filename),
            "file_id": datafile.get("id"), "size": entry.size, "sha256": entry.sha256, "md5": entry.md5}


def place(entry: Mapping[str, Any]) -> tuple[str, str]:
    """A version's file entry (or a record) by where it is shown: (folder, filename)."""
    datafile = entry.get("dataFile", entry)
    folder = entry.get("directoryLabel") or entry.get("folder") or datafile.get("directoryLabel") or ""
    filename = entry.get("label") or entry.get("filename") or datafile.get("filename") or ""
    return str(folder), str(filename)


def verify(version_files: list[dict[str, Any]], recorded: list[dict[str, Any]]) -> str | None:
    """None when every file the version shows at a recorded place still carries the certified
    bytes; otherwise why not, in words for the depositor. A shown copy the author removed is
    fine: the packed file remains, and it is what the certificate names."""
    shown = {place(entry): entry.get("dataFile", entry) for entry in version_files}
    for rec in recorded:
        datafile = shown.get(place(rec))
        if datafile is None:
            continue
        if datafile.get("id") == rec.get("file_id"):
            continue                               # the very file the service stored; Dataverse never changes a stored file's bytes
        checksum = datafile.get("checksum") or {}
        kind = str(checksum.get("type", "")).upper().replace("_", "-")
        expected = {"SHA-256": rec.get("sha256"), "MD5": rec.get("md5")}.get(kind)
        where = "/".join(p for p in place(rec) if p)
        if not expected:
            return f"the file shown at {where} replaced the certified copy and cannot be compared with it (checksum type {kind or 'unknown'})"
        if str(checksum.get("value", "")).lower() != expected:
            return f"the file shown at {where} is not the certified copy; restore it, remove it, or certify again"
    return None
