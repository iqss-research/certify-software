"""Noticing a release nobody reported (29 October 2026). Where the installation runs no
post-publish workflow and the author pressed Dataverse's own Publish button, the service hears
nothing of the release, and the archive's publication line is never written. So the later pass
looks, a few datasets at a time, for a released version of a dataset that has a sealed
certificate and no recorded publication, and records the line through the same verdict the
workflow's notice and the service's own publish watch use. A released version is public, so the
look needs no permission from the author."""
from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

from archive_service import records
from archive_service.service import Archive
from certify_shared.lookups import archive_state
from certify_shared.store import Store

from .access import DatasetAccess
from .dataverse import DataverseError
from .verdicts import Verdicts

LIVE_STATES = (records.SEALED, records.CONFIRMED)


def version_of(published: dict[str, Any] | None) -> str | None:
    """Dataverse's latest released version as "major.minor", or None when nothing is released."""
    if not published:
        return None
    return f"{published.get('versionNumber')}.{published.get('versionMinorNumber') or 0}"


class ReleaseChecks:
    def __init__(self, *, store: Store, archive: Archive, verdicts: Verdicts, reader: Callable[[], DatasetAccess],
                 log: Callable[..., None], interval_seconds: float, batch: int, clock: Callable[[], float] = time.time) -> None:
        self.store = store
        self.archive = archive
        self.verdicts = verdicts
        self.reader = reader                 # how the pass reads Dataverse: the service's account, or no credentials
        self.log = log
        self.interval = interval_seconds
        self.batch = batch
        self.clock = clock
        self._looked: dict[str, float] = {}          # dataset -> when the pass last looked at it
        self._judged: dict[str, str] = {}            # dataset -> the released version the verdict last judged

    def waiting(self) -> list[str]:
        """Datasets with a sealed or confirmed certificate whose publication is not recorded, the
        least recently looked at first."""
        by_dataset: dict[str, list[dict[str, Any]]] = {}
        for deposit in self.store.all_deposits():
            by_dataset.setdefault(str(deposit.get("dataset_pid") or ""), []).append(deposit)
        waiting = [pid for pid, deposits in by_dataset.items() if pid and any(self._unrecorded(d) for d in deposits)]
        waiting.sort(key=lambda pid: self._looked.get(pid, 0.0))
        return waiting

    def _unrecorded(self, deposit: dict[str, Any]) -> bool:
        return (deposit.get("published_version") is None and deposit.get("state") != "reissued"
                and archive_state(self.archive, deposit) in LIVE_STATES)

    def run(self) -> list[str]:
        """One pass's share: the waiting datasets due for a look, at most `batch` of them, each at
        most once an interval. Returns the datasets looked at."""
        now = self.clock()
        due = [pid for pid in self.waiting() if now - self._looked.get(pid, 0.0) >= self.interval][: self.batch]
        for pid in due:
            self._look(pid, now)
        return due

    def _look(self, pid: str, now: float) -> None:
        self._looked[pid] = now
        try:
            released = self.reader().latest_published(pid)
        except DataverseError as exc:
            self.log("release_check_failed", dataset_pid=pid, error=exc.message)
            return
        version = version_of(released)
        if version is None or version == self._judged.get(pid):
            return                                                    # nothing released, or a version judged already
        if any(d.get("published_version") == version for d in self.store.deposits_for_dataset(pid)):
            self._judged[pid] = version                               # the workflow's notice or the publish watch recorded it
            return
        try:
            ok, message = self.verdicts.publication(pid, version, released=released)
        except DataverseError as exc:
            self.log("release_check_failed", dataset_pid=pid, version=version, error=exc.message)
            return                                      # judged again at the next look
        self._judged[pid] = version                                   # judged once per released version, whatever the verdict
        self.log("release_noticed", dataset_pid=pid, version=version, ok=ok, message=message)
