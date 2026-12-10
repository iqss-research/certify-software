"""The discovery run (certify vendor, 2026-10-19): the approved scripts run once, against the
author's own installation, with the capture code's record of what each process loaded (duty 10),
so that vendoring copies what the scripts load rather than what a scan of their text suggests.
Built like the recording run (recording.py): the closed copy, the chosen targets, the declared
dependencies and held files, one run under s0; the network denied as in every run; the author's
library settings and home in force, which no other run has.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from rulebook import constants
from rulebook.languages import languages_in

from .closing import ClosingOptions, ClosingRefused, chosen_targets, closed_copy, fetched_of, held_of, packed_entries, refuse_if
from .steps import run_targets
from .tree import list_tree, preflight, read_tree
from .vendoring import Discovery, discovered_libraries


class DiscoveryError(Exception):
    """The dataset could not be run for discovery: what the preflight found."""


def discover(folder: Path, options: ClosingOptions | None = None) -> Discovery:
    """What the scripts load from the author's installation: the libraries outside the tree that
    the discovery run's processes had loaded, or the run's failure when it did not complete."""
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
    except ClosingRefused as exc:
        raise DiscoveryError("; ".join(exc.problems)) from exc
    try:
        held = held_of(closed, options)
    except ClosingRefused as exc:                     # a declared held file not named: the run cannot happen, the scan decides (2026-10-19)
        return Discovery(loaded=[], failure="; ".join(exc.problems) + "; name each held file with --held PATH=FILE so the run can place it")
    caps = {t: options.every_script_timeout_ms or options.closure_timeout_ms for t in targets}
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True, dir=scratch_parent, prefix="certified-discovery-") as scratch:
        outcome = run_targets(closed, targets, options.s0, interpreters=options.interpreters, timeouts_ms=caps, scratch_parent=Path(scratch),
                              fetched=fetched.files, held=held, runner=options.runner, discovery=True, blob_bytes=options.ceilings.blob_bytes)
        if not outcome.completed:
            return Discovery(loaded=[], failure=outcome.failure or "the run did not complete")
        return Discovery(loaded=discovered_libraries(outcome.loaded, Path(scratch)))     # the scratch copy's own files are the tree's
