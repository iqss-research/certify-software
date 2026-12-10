"""Writing the Replication Certificate fields onto a draft, from the archive's own records
(paper Appendix B, "The certification metadata field").

The inputs are read from the archive, never from the author's request: the receipt always; the
certificate, the archive's own exception marks, the state and the witness once submitted. The
fields are written at submit and again on every state change while the dataset is still a
draft; a released version is never edited (Dataverse would open a new draft), and the archive's
record carries the current state. Without the block, the same values go into ordinary fields
and the certificate's documents into one JSON file in the draft.
"""
from __future__ import annotations

import json
import time
from collections.abc import Callable
from typing import Any

from archive_service import records
from archive_service.service import Archive

from certify_shared.evidence import author_emitted_count
from certify_shared.fields import certificate_values
from certify_shared.lookups import archive_state
from certify_shared.store import Store

from .access import DatasetAccess
from .certificate_fields import CERTIFICATE_FILE_NAME, certificate_fields, standard_fields
from .config import Config
from .dataverse import DataverseError
from .errors import ServiceError


class FieldWriter:
    def __init__(self, *, store: Store, archive: Archive, config: Config, access_for: Callable[[dict[str, Any] | None], DatasetAccess],
                 fields_mode: Callable[[], str], bundle_url: Callable[[str], str]) -> None:
        self.store = store
        self.archive = archive
        self.config = config
        self.access_for = access_for
        self.fields_mode = fields_mode
        self.bundle_url = bundle_url

    def inputs(self, deposit: dict[str, Any]) -> dict[str, Any]:
        """What certificate_values() needs, read from the archive's records."""
        archive_deposit = self.archive.deposits.get(deposit["receipt_hash"])
        if archive_deposit is None:
            raise ServiceError(500, f"the archive holds no deposit {deposit['receipt_hash']}")
        inputs: dict[str, Any] = {"receipt": archive_deposit["receipt"]["statement"], "receipt_hash": deposit["receipt_hash"]}
        certificate_hash = deposit.get("certificate_hash")
        submission = self.archive.submissions.get(certificate_hash) if certificate_hash else None
        if submission is None or submission["state"] == records.REFUSED:
            return inputs
        certificate = json.loads(self.archive.blobs.read(certificate_hash))
        inputs.update(
            certificate=certificate, certificate_hash=certificate_hash, certificate_url=self.bundle_url(certificate_hash),
            state=submission["state"], exception_mark=submission["exception_mark"],
            witness=(submission["witness"] or {}).get("statement"),
            emitted_count=author_emitted_count(certificate, self.archive.blobs.read),
            custody=submission.get("custody"), held=archive_deposit.get("held") or [],
        )
        return inputs

    def write(self, receipt_hash: str) -> tuple[bool, str | None]:
        """Write (or rewrite) the fields on the draft; (written, error in plain words)."""
        deposit = self.store.deposit(receipt_hash)
        if deposit is None:
            return False, f"unknown deposit {receipt_hash}"
        pid = deposit["dataset_pid"]
        access = self.access_for(self.store.registration_for_deposit(deposit))
        if not access.has_auth:
            return False, "no Dataverse credentials are available for this dataset"
        inputs = self.inputs(deposit)
        mode = self.fields_mode()
        try:
            if mode == "block":
                access.edit_metadata(pid, certificate_fields(**inputs), self.config.metadata_block, self.config.system_metadata_key)
            else:
                access.edit_metadata(pid, standard_fields(certificate_values(**inputs), access.dataset(pid)), None, None)
                if inputs.get("witness") is not None:
                    self._store_certificate_file(deposit, access)
        except DataverseError as exc:
            self.store.update_deposit(receipt_hash, metadata_written=False, metadata_error=exc.message)
            self.store.log("metadata_failed", receipt_hash=receipt_hash, dataset_pid=pid, error=exc.message, mode=mode)
            return False, exc.message
        self.store.update_deposit(receipt_hash, metadata_written=True, metadata_error=None, metadata_written_unix=int(time.time()),
                                  metadata_mode=mode, state=inputs.get("state"))
        self.store.log("metadata_written", receipt_hash=receipt_hash, dataset_pid=pid, mode=mode, state=inputs.get("state"))
        return True, None

    def refresh(self, deposit: dict[str, Any]) -> None:
        """After the archive's state changed: rewrite the fields if the dataset is still a draft."""
        state = archive_state(self.archive, deposit)
        self.store.update_deposit(deposit["receipt_hash"], state=state)
        access = self.access_for(self.store.registration_for_deposit(deposit))
        try:
            latest = (access.dataset(deposit["dataset_pid"]).get("latestVersion") or {}).get("versionState")
        except DataverseError as exc:
            self.store.update_deposit(deposit["receipt_hash"], metadata_error=exc.message)    # tried again each pass; the page says why
            self.store.log("refresh_failed", receipt_hash=deposit["receipt_hash"], dataset_pid=deposit["dataset_pid"], error=exc.message)
            return
        if latest == "DRAFT":
            self.write(deposit["receipt_hash"])
        else:
            if deposit.get("metadata_error"):
                self.store.update_deposit(deposit["receipt_hash"], metadata_error=None)      # nothing more can be written into a released version
            self.store.log("fields_not_rewritten", receipt_hash=deposit["receipt_hash"], dataset_pid=deposit["dataset_pid"], state=state,
                           reason="the latest version is released; the archive's own record carries the current state")

    def document(self, deposit: dict[str, Any]) -> dict[str, Any]:
        """Everything a reader needs to check the certificate away from the archive: the signed
        receipt and witness, rho, the key-log entry and public key of the signing key, the field
        values, and where the full bundle is."""
        inputs = self.inputs(deposit)
        archive_deposit = self.archive.deposits.get(deposit["receipt_hash"])
        submission = self.archive.submissions.get(deposit["certificate_hash"]) if deposit.get("certificate_hash") else None
        key_id = inputs["receipt"]["protocol_context"]["key_id"]
        return {
            "dataset_pid": deposit["dataset_pid"],
            "receipt": archive_deposit["receipt"], "receipt_hash": deposit["receipt_hash"],
            "certificate": inputs.get("certificate"), "certificate_hash": inputs.get("certificate_hash"),
            "witness": submission["witness"] if submission else None,
            "state": inputs.get("state"), "exception_mark": inputs.get("exception_mark"),
            "keylog_entry": self.archive.keylog.latest_signed_for(key_id),
            "archive_public_key_pem": self.archive.keys.public_key_file.pem.decode("ascii"),
            "bundle_url": inputs.get("certificate_url"),
            "fields": certificate_values(**inputs),
        }

    def _store_certificate_file(self, deposit: dict[str, Any], access: DatasetAccess) -> None:
        """Standard mode only: the certificate's documents in the draft as replication-certificate.json,
        replacing an earlier copy, so the record rides with the data if the archive's address changes."""
        pid = deposit["dataset_pid"]
        content = json.dumps(self.document(deposit), indent=2, sort_keys=True).encode("utf-8")
        for entry in access.draft_files(pid):
            datafile = entry.get("dataFile", entry)
            if datafile.get("filename") == CERTIFICATE_FILE_NAME and datafile.get("id") is not None:
                access.delete_file(datafile["id"])
        made = access.add_file(pid, CERTIFICATE_FILE_NAME, content,
                               "The replication certificate: who certified this dataset, when, with what repeatability grade, and how anyone "
                               "can check it (the signed receipt and witness, the certificate and the archive's key, as the archive's "
                               "certification service recorded them). Readers need not open it; the dataset's certificate fields and the "
                               "archive's page say the same in words.", content_type="application/json")
        file_id = made[0].get("id") if made else None
        self.store.update_deposit(deposit["receipt_hash"], certificate_file_id=file_id)
        self.store.log("certificate_file_stored", receipt_hash=deposit["receipt_hash"], dataset_pid=pid, file_id=file_id)
