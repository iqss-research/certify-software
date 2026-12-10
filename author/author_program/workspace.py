"""The author's working folder for one certification: what each command leaves for the next
(close, deposit, run, submit). Plain files, so the author can look at every piece.

    package.pack            pack(P*)
    fetched.pack            the declared dependencies, packed under their dependency-root paths
    closure-report.json     the closure report's exact bytes
    closing.json            everything else closing learned
    receipt.json            the archive's answer to the deposit: the signed receipt and its proof
    run/outcome.json        the certified run: seed, manifests, step records, oversize paths, durations
    run/transcripts/step-<i>.txt, run/blobs/<hash>
    run/seed-sensitivity.json  a restricted deposit's seed sensitivity with its rows (evidence, not in the certificate)
    certificate.json        enc(rho) exactly
    estimates.json          a restricted deposit's standalone or redacted Q, as submitted for publication
    submission.json         the archive's answer to the submission

Held files (paper S3.5) are never here: closing.json names where the author keeps them.
"""

from __future__ import annotations

import json
from dataclasses import MISSING, fields
from pathlib import Path
from typing import Any

from rulebook.isolation import LoadedLibrary
from rulebook.bundle.common import manifest_from, manifest_pairs
from rulebook.pack import pack, unpack

from .closing import Closed
from .steps import RunOutcome

PACKAGE, FETCHED, REPORT, CLOSING = "package.pack", "fetched.pack", "closure-report.json", "closing.json"
RECEIPT, CERTIFICATE, SUBMISSION = "receipt.json", "certificate.json", "submission.json"
TRANSCRIPTS, BLOBS, OUTCOME = "run/transcripts", "run/blobs", "run/outcome.json"
SENSITIVITY, PUBLIC_ESTIMATES = "run/seed-sensitivity.json", "estimates.json"
IMAGE = "image.tar"                                                   # the container image exported for deposit (paper S2.1)

CLOSED_KEPT_APART = ("files", "fetched", "packed", "report")        # in the pack files and the report's own bytes; the rest in closing.json
RUN_KEPT_APART = ("transcripts", "blobs")                             # in files of their own under run/


class WorkspaceError(Exception):
    """A piece a command needs that an earlier command has not left."""


class Workspace:
    """The working folder, readable by the author's account alone: it holds the unpublished data.
    Only `certify close` makes it (`Workspace.create`); the later commands find it there."""

    def __init__(self, folder: Path):
        self.folder = Path(folder)

    @classmethod
    def create(cls, folder: Path) -> Workspace:
        """The folder, made (or tightened) so no other account on this computer can read it."""
        workspace = cls(folder)
        workspace.folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        workspace.folder.chmod(0o700)
        return workspace

    @property
    def image_file(self) -> Path:
        """Where `certify deposit` exports the container image before sending it."""
        return self.folder / IMAGE

    # ---- closing -------------------------------------------------------------------------------------

    def save_report(self, report: bytes) -> Path:
        """The closure report alone: what a closing that stopped at T2 leaves for the author to read (2026-10-18)."""
        (self.folder / REPORT).write_bytes(report)
        return self.folder / REPORT

    def save_closed(self, closed: Closed) -> None:
        (self.folder / PACKAGE).write_bytes(closed.packed)
        (self.folder / FETCHED).write_bytes(pack(closed.fetched))
        (self.folder / REPORT).write_bytes(closed.report)
        self._write_json(CLOSING, {name: getattr(closed, name) for name in _names(Closed, CLOSED_KEPT_APART)})

    def load_closed(self) -> Closed:
        record = self._read_json(CLOSING, "close")
        packed = self._read_bytes(PACKAGE, "close")
        values = self._fields_of(record, Closed, CLOSED_KEPT_APART, CLOSING, "close")
        values["group_hashes"] = tuple(values["group_hashes"])
        return Closed(files=unpack(packed), fetched=unpack(self._read_bytes(FETCHED, "close")), packed=packed,
                      report=self._read_bytes(REPORT, "close"), **values)

    # ---- the receipt, the run, the certificate, the submission ---------------------------------------

    def save_receipt(self, answer: dict[str, Any]) -> None:
        self._write_json(RECEIPT, answer)

    def load_receipt(self) -> dict[str, Any]:
        return self._read_json(RECEIPT, "deposit")

    def save_run(self, outcome: RunOutcome) -> None:
        (self.folder / TRANSCRIPTS).mkdir(parents=True, exist_ok=True)
        (self.folder / BLOBS).mkdir(exist_ok=True)
        record = {name: getattr(outcome, name) for name in _names(RunOutcome, RUN_KEPT_APART)}
        record["manifests"] = [manifest_pairs(m) for m in outcome.manifests]
        record["loaded"] = [[lib.language, lib.name, lib.version, lib.path, lib.priority] for lib in outcome.loaded]   # duty 10's rows, not objects (2026-10-19: a run that loaded any add-on library could not be saved)
        self._write_json(OUTCOME, record)
        for index, transcript in outcome.transcripts.items():
            (self.folder / TRANSCRIPTS / f"step-{index}.txt").write_bytes(transcript)
        for digest, data in outcome.blobs.items():
            (self.folder / BLOBS / digest).write_bytes(data)

    def load_run(self) -> RunOutcome:
        record = self._read_json(OUTCOME, "run")
        values = self._fields_of(record, RunOutcome, RUN_KEPT_APART, OUTCOME, "run")
        values["manifests"] = [manifest_from(m, "a manifest") for m in values.get("manifests", [])]
        values["loaded"] = [lib for lib in (LoadedLibrary.from_row(row) for row in values.get("loaded", [])) if lib is not None]
        outcome = RunOutcome(**values)
        for path in (self.folder / TRANSCRIPTS).glob("step-*.txt"):
            outcome.transcripts[int(path.stem.removeprefix("step-"))] = path.read_bytes()
        for path in (self.folder / BLOBS).iterdir():
            outcome.blobs[path.name] = path.read_bytes()
        return outcome

    def save_certificate(self, data: bytes) -> None:
        (self.folder / CERTIFICATE).write_bytes(data)

    def load_certificate(self) -> bytes:
        return self._read_bytes(CERTIFICATE, "run")

    def save_sensitivity(self, data: bytes) -> None:
        (self.folder / SENSITIVITY).parent.mkdir(parents=True, exist_ok=True)
        (self.folder / SENSITIVITY).write_bytes(data)

    def load_sensitivity(self) -> bytes | None:
        path = self.folder / SENSITIVITY
        return path.read_bytes() if path.is_file() else None

    def save_public_estimates(self, data: bytes) -> None:
        (self.folder / PUBLIC_ESTIMATES).write_bytes(data)

    def save_submission(self, answer: dict[str, Any]) -> None:
        self._write_json(SUBMISSION, answer)

    # ---- plumbing -------------------------------------------------------------------------------------

    def _write_json(self, name: str, value: Any) -> None:
        (self.folder / name).write_text(json.dumps(value, indent=1))

    def _read_json(self, name: str, command: str) -> Any:
        return json.loads(self._read_bytes(name, command))

    def _read_bytes(self, name: str, command: str) -> bytes:
        path = self.folder / name
        if not path.is_file():
            raise WorkspaceError(f"{name} is not in {self.folder}; run `certify {command}` first")
        return path.read_bytes()

    def _fields_of(self, record: dict[str, Any], cls: type, kept_apart: tuple[str, ...], name: str, command: str) -> dict[str, Any]:
        """The record's values for the dataclass's fields; a field with a default may be absent (an older record)."""
        wanted = [f for f in fields(cls) if f.name not in kept_apart]
        missing = [f.name for f in wanted if f.name not in record and f.default is MISSING and f.default_factory is MISSING]
        if missing:
            raise WorkspaceError(f"{name} in {self.folder} lacks {', '.join(missing)}, so another version wrote it; "
                                 f"run `certify {command}` again")
        return {f.name: record[f.name] for f in wanted if f.name in record}


def _names(cls: type, kept_apart: tuple[str, ...]) -> list[str]:
    """The dataclass's fields that live in its JSON record."""
    return [f.name for f in fields(cls) if f.name not in kept_apart]
