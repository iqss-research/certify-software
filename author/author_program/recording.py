"""Recording service calls before closing (paper S3.2): the targets run once in a fresh scratch
copy of the closed tree, under s0, with the capture code's recording switched on, so each
request the code sends through the schema's listed web libraries is written, with its response
and with credentials removed, to the recording file; the file then goes into the author's folder
at the schema's path, where closing takes it into P*. The closure runs, the certified run and
every re-execution answer those requests from it and send nothing to the service.
"""

from __future__ import annotations

import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from rulebook import constants
from rulebook.languages import languages_in
from rulebook.spot import parse_recording

from .closing import ClosingOptions, ClosingRefused, chosen_targets, closed_copy, fetched_of, held_of, packed_entries, refuse_if
from .steps import Recording, run_targets
from .tree import list_tree, preflight, read_tree

RECORDING_FILE = "service-recording.jsonl"


class RecordingError(Exception):
    """A recording run that could not be made."""


@dataclass(frozen=True)
class Recorded:
    path: Path          # the recording inside the author's folder
    calls: int          # requests recorded


def record_services(folder: Path, options: ClosingOptions | None = None, environment: Mapping[str, str] | None = None) -> Recorded:
    """`environment`: variables the scripts need to reach the service live (a credential), set for
    the recording run alone."""
    options = options or ClosingOptions()
    scratch_parent = options.scratch_parent or Path(tempfile.gettempdir())
    listing = list_tree(folder)
    languages = languages_in(listing)
    try:
        refuse_if(preflight(folder, listing, languages, options.interpreters, scratch_parent, options.runner, packed_entries(options.packed),
                            options.ceilings))   # --packed as closing takes it (2026-10-21); the ceilings too
        original = read_tree(folder)
        targets = chosen_targets(original, options.targets)
        closed, _ = closed_copy(original, targets, languages)
        closed[constants.TARGET_ORDER_PATH] = ("\n".join(targets) + "\n").encode("utf-8")
        fetched = fetched_of(closed)
        held = held_of(closed, options)
    except ClosingRefused as exc:
        raise RecordingError("; ".join(exc.problems)) from exc
    caps = {t: options.every_script_timeout_ms or options.closure_timeout_ms for t in targets}
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True, dir=scratch_parent, prefix="certified-recording-") as keep:
        recording = Path(keep) / RECORDING_FILE
        outcome = run_targets(closed, targets, options.s0, interpreters=options.interpreters, timeouts_ms=caps, scratch_parent=scratch_parent,
                              fetched=fetched.files, held=held, runner=options.runner, recording=Recording(recording, environment or {}),
                              discovery=True, blob_bytes=options.ceilings.blob_bytes)          # a preparation run, like certify vendor's: the author's own libraries and home, since vendoring may come after (2026-10-19)
        if not outcome.completed:
            raise RecordingError(f"the recording run did not complete: {outcome.failure}")
        data = recording.read_bytes() if recording.is_file() else b""
    calls = parse_recording(data)
    target = folder / constants.SERVICE_RECORDING_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    return Recorded(target, len(calls))
