"""The verdicts Dataverse's two workflows get (paper Appendix B): before a version publishes,
whether the certified file and the certificate fields are in place; after it publishes, the
archive's publication line."""
from __future__ import annotations

import threading
import time
from collections.abc import Callable
from typing import Any

from archive_service import records
from archive_service.service import Archive, ArchiveError

from certify_shared.fields import publication_document
from certify_shared.lookups import archive_state
from certify_shared.store import Store

from .access import DatasetAccess
from .certificate_fields import certificate_values_from_dataset
from .dataverse import DataverseError
from .lookups import certified_file
from .loose_files import verify as shown_files_verify

LIVE_STATES = (records.SEALED, records.CONFIRMED)
Verdict = tuple[bool, str]


UNREGISTERED_OK = "no certification claimed; published without a certificate"


class Verdicts:
    def __init__(self, *, store: Store, archive: Archive, block: str, access_for_dataset: Callable[[str], DatasetAccess],
                 unregistered_ok: bool = True) -> None:
        self.store = store
        self.archive = archive
        self.block = block
        self.access_for_dataset = access_for_dataset
        self.unregistered_ok = unregistered_ok
        self._publication_lock = threading.Lock()        # the workflow's notice and the service's own watch may both arrive

    def gate(self, pid: str) -> Verdict:
        """The paper's rule: the version may publish only if a sealed certificate's receipt names
        exactly the packed file in this version, and the fields name that file and that certificate.
        The paper constrains only versions that link a certificate, so a dataset that never
        registered here and carries no certificate fields publishes as it always did (5 October
        2026), unless the installation asked otherwise."""
        deposits = self.store.deposits_for_dataset(pid)
        live = [d for d in deposits if archive_state(self.archive, d) in LIVE_STATES]
        if not live:
            if not deposits and not self.store.registrations_for_dataset(pid):
                return self._unregistered(pid)
            return False, "no sealed certificate is recorded for this dataset"
        access = self.access_for_dataset(pid)
        files = access.draft_files(pid)
        found = certified_file(access, files, {d["package_hash"]: d for d in live})
        if found is None:
            return False, (f"none of the {len(files)} files in this version is a certified packed file; "
                           "the files changed after certification, so this is a new deposit")
        deposit, datafile, digest = found
        values = certificate_values_from_dataset(access.dataset(pid), self.block)
        tree = (values.get("certificateTreeHash") or "").lower()
        if not tree:
            return False, "the Replication Certificate fields are missing from this version"
        if tree != digest:
            return False, "the Replication Certificate fields name a different packed file than the one in this version"
        if (values.get("certificateHash") or "").lower() != deposit["certificate_hash"]:
            return False, "the Replication Certificate fields name a different certificate than the sealed one for this file"
        problem = shown_files_verify(files, deposit.get("loose_files") or [])     # the copies shown for reading must be the certified bytes
        if problem:
            return False, problem
        return True, f"certificate {deposit['certificate_hash']} covers {datafile.get('filename')} sha256 {digest}"

    def _unregistered(self, pid: str) -> Verdict:
        """A dataset this service never saw: fine to publish, unless its version claims a
        certificate anyway (fields this service did not write) or the installation wants every
        publication certified."""
        if not self.unregistered_ok:
            return False, "no sealed certificate is recorded for this dataset, and this installation publishes certified versions only"
        access = self.access_for_dataset(pid)
        try:
            claims = access.has_auth and bool(certificate_values_from_dataset(access.dataset(pid), self.block))
        except DataverseError:
            claims = False          # a draft the service's account may not read (demo, 2026-10-30): every field this
                                    # service writes is recorded here, so a version it cannot read claims nothing of its
        if claims:
            return False, "the version carries Replication Certificate fields this service did not write"
        return True, UNREGISTERED_OK

    def publication(self, pid: str, version: str, released: dict[str, Any] | None = None) -> Verdict:
        """Append the archive's publication line (kind P) for the certificate the published
        version carries: its document is the field's contents, the mutable state excluded. The
        released version's own record may be given (the pass's release check reads it as the
        public sees it, releases.py); otherwise the dataset's latest version is read. A dataset this
        service never saw gets the gate's answer for one, and nothing is read for it (2026-10-30)."""
        if not self.store.deposits_for_dataset(pid) and not self.store.registrations_for_dataset(pid):
            return True, UNREGISTERED_OK
        access = self.access_for_dataset(pid)
        record = released if released is not None else (access.dataset(pid).get("latestVersion") or {})
        values = certificate_values_from_dataset(record, self.block)
        deposit = self.store.deposit_for_certificate((values.get("certificateHash") or "").lower())
        if deposit is None:
            return False, "the published version carries no certificate fields this service wrote"
        files = record.get("files") or []
        if certified_file(access, files, {deposit["package_hash"]: deposit}) is None:
            return False, "the published version does not hold the certified packed file"
        with self._publication_lock:
            deposit = self.store.deposit_for_certificate(deposit["certificate_hash"]) or deposit     # re-read under the lock
            if deposit.get("publication_line") is not None and deposit.get("published_version") == version:
                return True, f"publication line {deposit['publication_line']} was already recorded for version {version}"
            try:
                position = self.archive.publish(deposit["certificate_hash"], publication_document(values, dataset_pid=pid, version=version))
            except ArchiveError as exc:
                return False, str(exc)
            self.store.update_deposit(deposit["receipt_hash"], publication_line=position, published_version=version, published_unix=int(time.time()))
            self.store.log("publication_recorded", receipt_hash=deposit["receipt_hash"], certificate_hash=deposit["certificate_hash"],
                           dataset_pid=pid, version=version, ledger_position=position)
        return True, f"publication line {position} for {pid} version {version}"
