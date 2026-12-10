"""Durable, content-addressed storage (paper Appendix B, "Storage").

A stored file's name is the hash of its bytes. Writing goes to a temporary file, is flushed
to disk, re-read and re-hashed, then moved into place read-only; a mismatch is a storage
failure. Before a file is served it is re-hashed; one whose bytes no longer match its name is
quarantined. Small JSON records (deposits, submissions) use the same durable write.
"""

from __future__ import annotations

import contextlib
import json
import os
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from rulebook.hashing import is_hex64, sha256_hex

READ_ONLY = 0o444


class StorageError(Exception):
    """Bytes that did not land on disk as written, or a stored file that no longer matches its name."""


def write_durably(path: Path, data: bytes, mode: int = 0o644) -> None:
    """Write a file so that either the old contents or the new ones exist, never a mixture, through
    a temporary file of this writer's own, so that two writers of one path never share one (on
    10 November 2026 a deposit's stamp and the later pass's stamp wrote one receipt's proof through
    one temporary name, and the file that landed was one proof with the tail of the other); `mode`
    0o600 for a file that holds secrets or their hashes (accounts, the operator secret)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".", suffix=".writing")
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temporary)
        raise
    _fsync_folder(path.parent)


def _fsync_folder(folder: Path) -> None:
    if os.name == "nt":
        return                  # Windows cannot open a folder to fsync it; the file's own fsync is what it offers (2026-10-19)
    descriptor = os.open(folder, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


class ContentStore:
    """Files named by their SHA-256; satisfies the rule book's BlobStore protocol. A restricted
    deposit's blob is named by its hiding commitment instead (paper S9), under `put_named`, and a sidecar
    `<name>.sha256` then keeps the plain hash the store checks on every read."""

    SIDECAR = ".sha256"

    def __init__(self, folder: Path):
        self.folder = folder
        self.quarantine = folder.with_name(folder.name + "-quarantine")
        folder.mkdir(parents=True, exist_ok=True)

    def put(self, data: bytes) -> str:
        digest = sha256_hex(data)
        self._write(digest, data)
        return digest

    def put_named(self, name: str, data: bytes) -> str:
        """Store bytes under a 64-character name that is not their plain hash (a hiding commitment)."""
        if not is_hex64(name):
            raise StorageError(f"a blob's name must be 64 hexadecimal characters, not {name!r}")
        plain = sha256_hex(data)
        if name == plain:
            return self.put(data)
        self._write(name, data, plain)
        return name

    def _write(self, name: str, data: bytes, plain: str | None = None) -> None:
        """Write once; a file already there must hold these very bytes."""
        target = self.folder / name
        expected = plain or name
        if target.exists():
            if sha256_hex(target.read_bytes()) != expected:
                raise StorageError(f"the stored file {name} does not match its name")
            return
        if plain is not None:
            write_durably(self._sidecar(name), plain.encode("ascii"))
        write_durably(target, data)
        if sha256_hex(target.read_bytes()) != expected:
            target.unlink(missing_ok=True)
            self._sidecar(name).unlink(missing_ok=True)
            raise StorageError(f"the bytes written for {name} did not read back identically")
        os.chmod(target, READ_ONLY)

    def _sidecar(self, name: str) -> Path:
        return self.folder / (name + self.SIDECAR)

    def _expected_plain_hash(self, name: str) -> str:
        sidecar = self._sidecar(name)
        return sidecar.read_text().strip() if sidecar.is_file() else name

    def has(self, digest: str) -> bool:
        return is_hex64(digest) and (self.folder / digest).is_file()

    def path(self, digest: str) -> Path:
        """Where the stored file lives, for a hard link to it (bundles.py); the file is read-only."""
        if not self.has(digest):
            raise KeyError(digest)
        return self.folder / digest

    def read(self, digest: str) -> bytes:
        if not self.has(digest):
            raise KeyError(digest)
        data = (self.folder / digest).read_bytes()
        if sha256_hex(data) != self._expected_plain_hash(digest):
            self._quarantine(digest)
            raise StorageError(f"the stored file {digest} no longer matches its name and was quarantined")
        return data

    def names(self) -> list[str]:
        return sorted(p.name for p in self.folder.iterdir() if p.is_file() and is_hex64(p.name))

    def _quarantine(self, digest: str) -> None:
        self.quarantine.mkdir(parents=True, exist_ok=True)
        source = self.folder / digest
        os.chmod(source, 0o644)
        os.replace(source, self.quarantine / digest)


class BytesFiles:
    """Small binary files by name (timestamp proofs), written durably."""

    def __init__(self, folder: Path):
        self.folder = folder
        folder.mkdir(parents=True, exist_ok=True)

    def put(self, name: str, data: bytes) -> None:
        write_durably(self.folder / name, data)

    def get(self, name: str) -> bytes | None:
        path = self.folder / name
        return path.read_bytes() if path.is_file() else None


class JsonRecords:
    """Small records kept as one JSON file each, by key."""

    def __init__(self, folder: Path):
        self.folder = folder
        folder.mkdir(parents=True, exist_ok=True)

    def put(self, key: str, record: Mapping[str, Any]) -> None:
        write_durably(self.folder / f"{key}.json", json.dumps(record, indent=1, sort_keys=True).encode("utf-8"))

    def get(self, key: str) -> dict[str, Any] | None:
        path = self.folder / f"{key}.json"
        return json.loads(path.read_text()) if path.is_file() else None

    def exists(self, key: str) -> bool:
        return (self.folder / f"{key}.json").is_file()

    def keys(self) -> list[str]:
        return sorted(p.stem for p in self.folder.glob("*.json"))
