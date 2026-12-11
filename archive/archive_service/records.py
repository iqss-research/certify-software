"""What the service remembers about each deposit and each submission, and the five states of a
submission (paper Appendix B, "After the certified run").

Records are plain JSON documents; the signed objects inside them are stored again, content-
addressed, on the ledger. A deposit record is keyed by its receipt's ledger document hash
H(enc({statement, signature})); a submission record by the certificate's hash H(enc(rho)).
"""

from __future__ import annotations

from typing import Any

SUBMITTED = "submitted"      # received; the gate passed what it could, D's proof not yet confirmed
REFUSED = "refused"          # the gate failed a finding, named in the record
SEALED = "sealed"            # W signed, pi pending
CONFIRMED = "confirmed"      # pi confirmed and the ledger proofs attached and checked
FAILED = "failed"            # the later pass found a proof or a ledger proof failing
STATES = (SUBMITTED, REFUSED, SEALED, CONFIRMED, FAILED)

PROOF_NONE = "none"          # the timestamp service could not be reached at issue; the pass retries
PROOF_PENDING = "pending"
PROOF_CONFIRMED = "confirmed"

ATTESTATION_NONE = "none"            # no transaction of the archive's own yet (paper S3.1, the attestation deadline)
ATTESTATION_REQUESTED = "requested"  # the archive's own transaction is out, unconfirmed; the reference is its id, and it is watched
ATTESTATION_REPLACED = "replaced"    # the transaction lagged and was replaced by one with a higher fee; the earlier ids are kept, all watched
ATTESTATION_CONFIRMED = "confirmed"  # one of them is in a block; its proof is grafted into the receipt's
ATTESTATION_WATCHED = (ATTESTATION_REQUESTED, ATTESTATION_REPLACED)
# An archive with no attestor does not wait at the deadline: it starts over (REISSUE_FOR_DEADLINE below);
# the state "overdue" of 6 October to 10 December 2026 is gone with it.

REISSUE_FOR_WINDOW = "window"        # why a receipt was reissued for cause: its proof confirmed outside the coherence window
REISSUE_FOR_DEADLINE = "deadline"    # ... or the attestation deadline passed with no block and no wallet to pay: the archive started over


def deposit_record(*, receipt: dict[str, Any], receipt_hash: str, statement_hash: str, deposit_id: str, predecessor: str | None,
                   predecessor_known_here: bool, package_hash: str, closure_hash: str, uploader: str, identity_assurance: str,
                   tool_build: list[str], data_paths: list[str], pulse_block_time: int, pulse_tip_height: int,
                   ledger_position: int, arrival_unix: int, restricted: bool = False,
                   held: list[dict[str, str]] | None = None, supersedes_receipt_hash: str | None = None,
                   container_digest: str | None = None) -> dict[str, Any]:
    return {
        "receipt": receipt, "receipt_hash": receipt_hash, "statement_hash": statement_hash, "id": deposit_id,
        "restricted": restricted, "access_request": None,          # a restricted deposit (paper S3.5) and where a reader asks for access
        "held": list(held or []),                                   # the held files declared: path, custodian, source, version
        "container_digest": container_digest,                       # the image the capsule names, held in the image store (paper S2.1)
        "predecessor": predecessor, "predecessor_known_here": predecessor_known_here, "package_hash": package_hash,
        "closure_hash": closure_hash, "uploader": uploader, "identity_assurance": identity_assurance, "tool_build": list(tool_build),
        "data_paths": list(data_paths), "pulse_block_time": pulse_block_time, "pulse_tip_height": pulse_tip_height,
        "ledger_position": ledger_position, "arrival_unix": arrival_unix, "authorized": [],
        "proof": {"status": PROOF_NONE, "height": None, "confirmed_time": None},
        "attestation": {"status": ATTESTATION_NONE, "reference": None, "unix": None},
        "superseded_by": None, "superseded_cause": None,            # set on a receipt reissued for cause (paper S3.1)
        "supersedes_receipt_hash": supersedes_receipt_hash,         # on the replacement: the dead receipt, kept beside it
        "certificate_hash": None, "durable": False,
    }


def submission_record(*, certificate_hash: str, receipt_hash: str, submitter: str, manifests_hash: str,
                      transcripts: dict[str, str], blobs: list[str], received_at: int) -> dict[str, Any]:
    return {
        "certificate_hash": certificate_hash, "receipt_hash": receipt_hash, "submitter": submitter,
        "manifests_hash": manifests_hash, "transcripts": transcripts, "blobs": list(blobs), "received_at": received_at,
        "state": SUBMITTED, "refusal": None, "failed_parts": [], "witness": None, "witness_hash": None,
        "ledger_position": None, "exception_mark": None, "sealed_at": None,
        "custody": None, "public_estimates_hash": None,             # a facility's statement; a restricted deposit's published Q
        "seed_sensitivity_hash": None,                                # a restricted deposit's per-estimate rows, kept with the evidence
        "proof": {"status": PROOF_NONE, "height": None, "confirmed_time": None}, "gate": None, "later_pass": None,
    }


def mark_proof(record: dict[str, Any], status: str, height: int | None = None, confirmed_time: int | None = None) -> None:
    record["proof"] = {"status": status, "height": height, "confirmed_time": confirmed_time}


def attestation_requested(record: dict[str, Any], reference: str, now: int) -> None:
    """The archive's own transaction is out: watched from now, replaced if it lags."""
    record["attestation"] = {"status": ATTESTATION_REQUESTED, "reference": reference, "unix": now, "earlier": []}


def attestation_replaced(record: dict[str, Any], reference: str, now: int) -> None:
    """A replacement with a higher fee is out; the earlier ids stay, since either may be the one a block takes."""
    before = record["attestation"]
    record["attestation"] = {"status": ATTESTATION_REPLACED, "reference": reference, "unix": now,
                             "earlier": [*before.get("earlier", []), before["reference"]]}


def attestation_confirmed(record: dict[str, Any], reference: str, height: int, block_time: int, now: int) -> None:
    before = record["attestation"]
    record["attestation"] = {"status": ATTESTATION_CONFIRMED, "reference": reference, "unix": now, "height": height, "block_time": block_time,
                             "earlier": [r for r in [*before.get("earlier", []), before["reference"]] if r != reference]}


def attestation_references(record: dict[str, Any]) -> list[str]:
    """Every transaction id the record's attestation names, the current one first."""
    attestation = record.get("attestation") or {}
    return [r for r in [attestation.get("reference"), *attestation.get("earlier", [])] if r]


def proof_confirmed(record: dict[str, Any]) -> bool:
    return record["proof"]["status"] == PROOF_CONFIRMED
