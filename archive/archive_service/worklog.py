"""The work log for crash recovery (paper Appendix B, "Crash recovery").

Every deposit or seal writes a note of work in progress before making its record permanent
and removes the note when the record is durable. On startup the service compares the notes
left behind with the ledger: a note whose line the ledger already has is leftover and is
cleared; one with no ledger line is unfinished and its upload is discarded.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .storage import write_durably


@dataclass(frozen=True)
class WorkNote:
    note_id: str
    kind: str
    details: dict[str, Any]


class WorkLog:
    def __init__(self, folder: Path):
        self.folder = folder
        folder.mkdir(parents=True, exist_ok=True)

    def begin(self, kind: str, details: dict[str, Any]) -> str:
        note_id = uuid.uuid4().hex
        write_durably(self.folder / f"{note_id}.json", json.dumps({"kind": kind, "details": details}).encode("utf-8"))
        return note_id

    def finish(self, note_id: str) -> None:
        (self.folder / f"{note_id}.json").unlink(missing_ok=True)

    def pending(self) -> list[WorkNote]:
        notes = []
        for path in sorted(self.folder.glob("*.json")):
            data = json.loads(path.read_text())
            notes.append(WorkNote(path.stem, data["kind"], data["details"]))
        return notes
