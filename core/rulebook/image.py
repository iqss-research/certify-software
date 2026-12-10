"""A container image as it travels (paper S2.1, S3.6, Appendix B "Storage"): an image archive, the
file `docker save` writes (and `docker load` reads back). Kappa records the image's digest as the
author's runtime reports it, `sha256:` and the hex digits, and runtimes report one of two things:
the hash of the image's configuration (the classic image id), or the digest of the OCI manifest or
index the image was pulled as (runtimes with the containerd image store). An exported archive
carries both: `manifest.json` names the configuration, and `index.json` lists the manifest or index
digests whose blobs travel inside. The archive stores a deposited file under the id the deposit
declares, after checking that the file carries that id; this module reads the ids out of the file."""

from __future__ import annotations

import hashlib
import json
import re
import tarfile
from pathlib import Path
from typing import Any

IMAGE_ID_PREFIX = "sha256:"
_HEX64 = re.compile(r"^[0-9a-f]{64}\Z")
_MANIFEST = "manifest.json"
_INDEX = "index.json"


class ImageArchiveError(Exception):
    """A file that is not an image archive, or one whose named configuration does not hash to its name."""


def normalized_image_id(text: str) -> str | None:
    """An image id as kappa spells it, from either spelling (`sha256:<hex>` or the hex digits); None otherwise."""
    value = text.strip().lower()
    if value.startswith(IMAGE_ID_PREFIX):
        value = value[len(IMAGE_ID_PREFIX):]
    return IMAGE_ID_PREFIX + value if _HEX64.match(value) else None


def image_ids_of(path: Path) -> set[str]:
    """The ids an image archive vouches for: the hash of the configuration its manifest names (the
    classic image id), and each digest `index.json` lists whose blob the archive holds and which
    hashes to that digest (the OCI manifest or index digest). The configuration is required; a
    name carrying the hex digits must agree with the hash."""
    try:
        with tarfile.open(path, mode="r:*") as archive:
            members = _members(archive)
            manifest = _read(archive, members, _MANIFEST)
            if manifest is None:
                raise ImageArchiveError(f"{path.name} holds no {_MANIFEST}: not an image archive")
            config_name = _config_name(manifest)
            config = _read(archive, members, config_name)
            if config is None:
                raise ImageArchiveError(f"{path.name}: the manifest names the configuration {config_name!r}, which the archive does not hold")
            ids = {IMAGE_ID_PREFIX + _checked_hash(config, config_name)}
            index = _read(archive, members, _INDEX)
            for digest in _index_digests(index):
                blob = _read(archive, members, f"blobs/{digest.replace(':', '/')}")
                if blob is not None and IMAGE_ID_PREFIX + hashlib.sha256(blob).hexdigest() == digest:
                    ids.add(digest)
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise ImageArchiveError(f"{path.name} cannot be read as an image archive: {exc}") from exc
    return ids


def _checked_hash(data: bytes, name: str) -> str:
    digest = hashlib.sha256(data).hexdigest()
    named = re.search(r"([0-9a-f]{64})", name)
    if named is not None and named.group(1) != digest:
        raise ImageArchiveError("the configuration does not hash to the id its name carries")
    return digest


def _config_name(manifest: bytes) -> str:
    try:
        entries = json.loads(manifest)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ImageArchiveError(f"{_MANIFEST} is not JSON: {exc}") from exc
    if not isinstance(entries, list) or not entries or not isinstance(entries[0], dict) or not isinstance(entries[0].get("Config"), str):
        raise ImageArchiveError(f"{_MANIFEST} does not name an image's configuration")
    return entries[0]["Config"]


def _index_digests(index: bytes | None) -> list[str]:
    """The digests `index.json` lists, as spelled; an unreadable index lists none."""
    if index is None:
        return []
    try:
        parsed: Any = json.loads(index)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return []
    manifests = parsed.get("manifests") if isinstance(parsed, dict) else None
    digests = []
    for entry in manifests or []:
        digest = normalized_image_id(str(entry.get("digest", ""))) if isinstance(entry, dict) else None
        if digest is not None:
            digests.append(digest)
    return digests


def _members(archive: tarfile.TarFile) -> dict[str, tarfile.TarInfo]:
    return {member.name[2:] if member.name.startswith("./") else member.name: member for member in archive.getmembers() if member.isfile()}


def _read(archive: tarfile.TarFile, members: dict[str, tarfile.TarInfo], name: str) -> bytes | None:
    member = members.get(name)
    if member is None:
        return None
    extracted = archive.extractfile(member)
    return extracted.read() if extracted is not None else None
