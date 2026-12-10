"""The store of container images (paper S2.1, S3.6; Appendix B "Storage"): a deposited image is
kept beside P*, addressed by its id (kappa's `container_digest`), outside the dataset's size
ceiling, and served to readers who re-execute. The file is the image archive the author's runtime
exported; it is received into a file of its own, checked to carry the id the deposit declares (the
author's runtime reports the configuration's hash or the OCI manifest digest; the file vouches for
both), hashed, moved into place read-only with a record beside it, and hashed again before it is
served; a file whose bytes no longer match is quarantined. An image is served to anyone once a deposit that is not restricted
names it; until then it is part of a restricted deposit's withheld evidence set (paper S3.5).

    <state>/store/images/<hex>        the image archive, by the image id's hex digits
    <state>/store/images/<hex>.json   {image_id, file_sha256, size, received_unix, uploader, public}
    <state>/store/images-incoming/    uploads in progress
    <state>/store/images-quarantine/  files that no longer matched their record
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
from pathlib import Path
from typing import Any

from rulebook.image import ImageArchiveError, image_ids_of, normalized_image_id

from .storage import READ_ONLY, StorageError, write_durably

IMAGE_CEILING_BYTES = 16 * 2**30          # a service limit, not the protocol's (DRAFT): the image is outside the archive's size ceiling
CHUNK = 1 << 20


class ImageError(Exception):
    """An upload that is not an image archive, or an image this archive does not hold."""


class ImageStore:
    def __init__(self, folder: Path):
        self.folder = folder
        self.incoming = folder.with_name(folder.name + "-incoming")
        self.quarantine = folder.with_name(folder.name + "-quarantine")
        folder.mkdir(parents=True, exist_ok=True)
        self.incoming.mkdir(parents=True, exist_ok=True)

    # ---- receiving ----------------------------------------------------------------------------------

    def receive(self) -> Path:
        """A fresh path under the incoming folder for an upload to stream into."""
        return self.incoming / secrets.token_hex(8)

    def put(self, path: Path, uploader: str, received_unix: int, declared_id: str) -> dict[str, Any]:
        """Take an uploaded image archive into the store under the id the deposit declares, once the
        file is seen to carry it; the file is moved (or, when the store already holds that image,
        discarded). The record comes back."""
        image_id = normalized_image_id(declared_id)
        try:
            if image_id is None:
                raise ImageError(f"the image id must be spelled as kappa records it, sha256: and 64 hex digits, not {declared_id!r}")
            carried = image_ids_of(path)
            if image_id not in carried:
                raise ImageError(f"the uploaded archive does not carry the image {image_id}: it carries {', '.join(sorted(carried))}")
        except (ImageArchiveError, ImageError) as exc:
            path.unlink(missing_ok=True)
            raise ImageError(str(exc)) from exc
        existing = self.record(image_id)
        if existing is not None:
            path.unlink(missing_ok=True)                 # another export of the same image; the one held stays
            return existing
        file_sha256, size = _hash_file(path)
        target = self._path(image_id)
        os.replace(path, target)
        if _hash_file(target)[0] != file_sha256:
            target.unlink(missing_ok=True)
            raise StorageError(f"the bytes written for the image {image_id} did not read back identically")
        os.chmod(target, READ_ONLY)
        record = {"image_id": image_id, "file_sha256": file_sha256, "size": size, "received_unix": received_unix,
                  "uploader": uploader, "public": False}
        self._write_record(record)
        return record

    # ---- reading ------------------------------------------------------------------------------------

    def has(self, image_id: str) -> bool:
        normalized = normalized_image_id(image_id)
        return normalized is not None and self._path(normalized).is_file() and self._record_path(normalized).is_file()

    def record(self, image_id: str) -> dict[str, Any] | None:
        normalized = normalized_image_id(image_id)
        if normalized is None or not self.has(normalized):
            return None
        return _read_json(self._record_path(normalized))

    def mark_public(self, image_id: str) -> None:
        """A deposit that is not restricted names this image: from now on anyone may fetch it."""
        record = self.record(image_id)
        if record is not None and not record["public"]:
            record["public"] = True
            self._write_record(record)

    def path_for_serving(self, image_id: str) -> Path:
        """The stored file, hashed again first; a file that no longer matches its record is quarantined."""
        record = self.record(image_id)
        if record is None:
            raise ImageError(f"this archive does not hold the image {image_id}")
        path = self._path(record["image_id"])
        if _hash_file(path)[0] != record["file_sha256"]:
            self._quarantine(path)
            raise StorageError(f"the stored image {record['image_id']} no longer matches its record and was quarantined")
        return path

    def image_ids(self) -> list[str]:
        return sorted(_read_json(p)["image_id"] for p in self.folder.glob("*.json"))

    # ---- the pieces ---------------------------------------------------------------------------------

    def _path(self, image_id: str) -> Path:
        return self.folder / image_id.split(":", 1)[1]

    def _record_path(self, image_id: str) -> Path:
        return self._path(image_id).with_name(self._path(image_id).name + ".json")

    def _write_record(self, record: dict[str, Any]) -> None:
        write_durably(self._record_path(record["image_id"]), json.dumps(record, indent=1, sort_keys=True).encode("utf-8"))

    def _quarantine(self, path: Path) -> None:
        self.quarantine.mkdir(parents=True, exist_ok=True)
        os.chmod(path, 0o644)
        os.replace(path, self.quarantine / path.name)


def _hash_file(path: Path) -> tuple[str, int]:
    """The SHA-256 and the size of a file, read in pieces (an image can be gigabytes)."""
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        while piece := handle.read(CHUNK):
            digest.update(piece)
            size += len(piece)
    return digest.hexdigest(), size


def _read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text())
