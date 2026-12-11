"""The archive's interface as plain functions (paper Appendix B, "Interface";
docs/design/archive-interface.md): how a request body becomes a deposit or a submission, how an
outcome is answered, and the public reads by route.

The archive's own HTTP server and the Dataverse connector, which runs the archive inside its own
process, both speak through this module, so the two cannot drift apart.

    POST /deposit   {package, closure_report, tool_build, predecessor}         Authorization: Bearer <secret>
    POST /submit    {certificate, manifests, transcripts, blobs, custody?, public_estimates?, seed_sensitivity?}
                                                                                 Authorization: Bearer <secret>
    POST /images    the exported container image as the raw body (application/x-tar), the id kappa records in the
                    X-Image-Id header                                                           Authorization: Bearer <secret>
    POST /authorize {receipt_hash, pseudonym}      the depositing account lets another submit    Authorization: Bearer <secret>
    POST /accounts  {pseudonym, identity_assurance}                 Authorization: Bearer <operator secret>
    POST /publish   {certificate_hash, field_contents}              Authorization: Bearer <operator secret>
    GET  /receipt/<hash>  /submission/<hash>  /bundle/<hash>  /heads  /heads/<size>
         /ledger/inclusion/<position>?head=<size>  /ledger/consistency?from=<size>&to=<size>
         /keylog  /snapshot  /pubkey  /rootkey  /health  /counters/<receipt hash>
         /headers  (the stored block-header chain, whole)   /headers?from=<height>&to=<height>  (a range of it)
         /images/<image id>  (the record)   /image/<image id>  (the file, once a deposit that is not restricted names it)
"""

from __future__ import annotations

import base64
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from http import HTTPStatus
from pathlib import Path
from typing import TYPE_CHECKING, Any

from rulebook import constants
from rulebook.bundle.common import manifest_from
from rulebook.objects import ToolBuild

from .deposit import DepositOutcome, DepositRequest
from .renewal import renewal_json
from .seal import SubmissionRequest

if TYPE_CHECKING:
    from .service import Archive

HEX64 = re.compile(r"^[0-9a-f]{64}\Z")


@dataclass(frozen=True)
class Read:
    """One answer to a public read: the status, the body, and its content type; a large file (a
    container image) is named instead of held in memory, and the carrier streams it."""
    status: HTTPStatus
    body: bytes
    content_type: str
    file: Path | None = None


def json_read(value: Any, status: HTTPStatus = HTTPStatus.OK) -> Read:
    return Read(status, json.dumps(value).encode("utf-8"), "application/json")


# ---- the smaller writes: authorization and the operator's actions -----------------------------------------

def authorize_request(body: Mapping[str, Any]) -> tuple[str, str]:
    receipt_hash, pseudonym = body.get("receipt_hash"), body.get("pseudonym")
    if not isinstance(receipt_hash, str) or not HEX64.match(receipt_hash):
        raise ValueError("receipt_hash must be the receipt's hash as 64 hex characters")
    if not isinstance(pseudonym, str) or not pseudonym:
        raise ValueError("pseudonym must be the other account's pseudonym")
    return receipt_hash, pseudonym


def account_request(body: Mapping[str, Any]) -> tuple[str, str]:
    pseudonym, assurance = body.get("pseudonym"), body.get("identity_assurance")
    if not isinstance(pseudonym, str) or not pseudonym or not isinstance(assurance, str):
        raise ValueError("an account needs a pseudonym and an identity_assurance")
    return pseudonym, assurance


def publish_request(body: Mapping[str, Any]) -> tuple[str, dict[str, Any]]:
    certificate_hash, contents = body.get("certificate_hash"), body.get("field_contents")
    if not isinstance(certificate_hash, str) or not HEX64.match(certificate_hash) or not isinstance(contents, Mapping):
        raise ValueError("a publication needs the certificate_hash (64 hex characters) and the field_contents (an object)")
    return certificate_hash, dict(contents)


# ---- base64 and the bearer secret ------------------------------------------------------------------

def b64(data: bytes | None) -> str | None:
    return base64.b64encode(data).decode("ascii") if data is not None else None


def unb64(text: Any, what: str) -> bytes:
    if not isinstance(text, str):
        raise ValueError(f"{what} must be base64 text")
    try:
        return base64.b64decode(text, validate=True)
    except (ValueError, TypeError) as exc:
        raise ValueError(f"{what} is not valid base64") from exc


def bearer_secret(authorization: str | None) -> str:
    """The uploader secret from an Authorization header; ValueError when there is none."""
    header = authorization or ""
    if not header.startswith("Bearer "):
        raise ValueError("an uploader secret is required: Authorization: Bearer <secret>")
    return header[len("Bearer "):].strip()


# ---- the two writes --------------------------------------------------------------------------------------

def deposit_request(body: Mapping[str, Any], secret: str) -> DepositRequest:
    """A deposit from its JSON body; ValueError names a malformed field."""
    return DepositRequest(
        packed=unb64(body.get("package"), "package"),
        closure_report=unb64(body.get("closure_report"), "closure_report"),
        tool=ToolBuild.from_pair(body.get("tool_build"), "tool_build"),
        uploader_secret=secret,
        predecessor=body.get("predecessor"),
    )


def deposit_answer(archive: "Archive", outcome: DepositOutcome) -> dict[str, Any]:
    record = outcome.record
    return {"receipt": record["receipt"], "receipt_hash": record["receipt_hash"], "seed": record["receipt"]["statement"]["seed"],
            "replayed": outcome.replayed, "proof": b64(archive.proofs.get(f"receipt-{record['receipt_hash']}.ots"))}


def submission_request(body: Mapping[str, Any], secret: str) -> SubmissionRequest:
    """A submission from its JSON body; manifests may arrive as [path, hash] pairs or as objects."""
    transcripts = body.get("transcripts") or {}
    blobs = body.get("blobs") or {}
    return SubmissionRequest(
        certificate=unb64(body.get("certificate"), "certificate"),
        manifests=[manifest_from(m, f"manifest {i}") for i, m in enumerate(body.get("manifests") or [])],
        transcripts={int(i): unb64(data, f"transcript {i}") for i, data in transcripts.items()},
        blobs={digest: unb64(data, f"blob {digest[:8]}") for digest, data in blobs.items()},
        uploader_secret=secret,
        custody=body.get("custody"),
        public_estimates=unb64(body["public_estimates"], "public_estimates") if body.get("public_estimates") is not None else None,
        seed_sensitivity=unb64(body["seed_sensitivity"], "seed_sensitivity") if body.get("seed_sensitivity") is not None else None,
    )


def image_answer(record: Mapping[str, Any]) -> dict[str, Any]:
    """The image store's record as it is told: the id, the file's size and hash, whether anyone may fetch it."""
    return {name: record[name] for name in ("image_id", "size", "file_sha256", "public", "received_unix")}


def submission_answer(record: Mapping[str, Any]) -> dict[str, Any]:
    return {"certificate_hash": record["certificate_hash"], "state": record["state"], "witness": record["witness"],
            "refusal": record["refusal"], "exception_mark": record["exception_mark"]}


# ---- the public reads ------------------------------------------------------------------------------------

def public_read(archive: "Archive", parts: list[str], query: Mapping[str, list[str]]) -> Read | None:
    """The answer to a public read by its path parts, or None when no route matches. A missing
    thing answers 404; a malformed query raises ValueError; LedgerError passes through."""
    if parts == ["health"]:
        chain = archive.keys.seed_chain
        return json_read({"archive": archive.name, "ledger_size": archive.ledger.size, "protocol_version": constants.PROTOCOL_VERSION,
                          "signing_key": archive.keys.key_id, "retiring_keys": [e["key_id"] for e in archive.keylog.retiring()],
                          "chain_links_remaining": None if chain is None else chain.remaining,
                          "oldest_readable_build": archive.config.oldest_readable_build,
                          "ceilings": archive.config.ceilings.to_mapping(),
                          "headers": archive.headers.status(),
                          "renewal": archive.renewal_status()})
    if parts == ["pubkey"]:
        return Read(HTTPStatus.OK, archive.keys.public_key_file.pem, "text/plain")
    if parts == ["rootkey"]:
        if archive.root_public is None:
            return Read(HTTPStatus.NOT_FOUND, b"this archive's state folder does not hold the root's public key yet\n", "text/plain")
        return Read(HTTPStatus.OK, archive.root_public.pem, "text/plain")
    if parts == ["headers"]:
        return headers_read(archive, query)
    if parts == ["renewals"]:
        return json_read([renewal_json(archive, record) for record in archive.renewals.entries()])
    if len(parts) in (2, 3) and parts[0] == "renewals" and parts[1].isdigit() and parts[2:] in ([], ["leaves"]):
        record = archive.renewals.get(int(parts[1]))
        if record is None:
            return _missing("no such renewal")
        return json_read(archive.renewals.leaves(record["position"]) if len(parts) == 3 else renewal_json(archive, record))
    if parts == ["heads"]:
        return json_read([head_json(h) for h in archive.ledger.heads()])
    if len(parts) == 2 and parts[0] == "heads" and parts[1].isdigit():
        head = archive.ledger.head(int(parts[1]))
        return json_read(head_json(head)) if head else _missing("no such head")
    if parts == ["keylog"]:
        return json_read([entry.to_mapping() for entry in archive.keylog.entries()])
    if parts == ["snapshot"]:
        return json_read(archive.snapshot())
    if len(parts) == 2 and parts[0] == "counters" and HEX64.match(parts[1]):
        counts = archive.counters(parts[1])
        return json_read(counts) if counts else _missing("no such receipt")
    if len(parts) == 2 and parts[0] == "receipt" and HEX64.match(parts[1]):
        record = archive.receipt(parts[1])
        return json_read(dict(record, proof=b64(record["proof"]))) if record else _missing("no such receipt")
    if len(parts) == 2 and parts[0] == "submission" and HEX64.match(parts[1]):
        state = archive.submission_state(parts[1])
        return json_read(state) if state else _missing("no such submission")
    if len(parts) == 2 and parts[0] == "bundle" and HEX64.match(parts[1]):
        file = archive.bundle_zip_file(parts[1])          # streamed from the written zip, whole (2026-10-18)
        if file is not None:
            return Read(HTTPStatus.OK, b"", "application/zip", file=file)
        if archive.sealed_without_bundle(parts[1]):       # sealed, the bundle still being written: not a 404 (2026-10-21)
            return json_read({"error": "the certificate is sealed and its bundle is being written; ask again in a minute"}, HTTPStatus.ACCEPTED)
        return _missing("no bundle for that certificate")
    if len(parts) == 3 and parts[:2] == ["ledger", "inclusion"] and parts[2].isdigit():
        size = int(query.get("head", [archive.ledger.size])[0])
        return json_read(archive.ledger.inclusion(int(parts[2]), size).to_mapping())
    if parts == ["ledger", "consistency"]:
        old, new = int(query["from"][0]), int(query["to"][0])
        return json_read({"from_size": old, "to_size": new, "path": archive.ledger.consistency(old, new)})
    if len(parts) == 2 and parts[0] == "images":
        record = archive.image_record(parts[1])
        return json_read(image_answer(record)) if record else _missing("no such image")
    if len(parts) == 2 and parts[0] == "image":
        record = archive.image_record(parts[1])
        if record is None:
            return _missing("no such image")
        if not record["public"]:
            return json_read({"error": "this image is part of a restricted deposit's evidence set; ask the repository for access"}, HTTPStatus.FORBIDDEN)
        return Read(HTTPStatus.OK, b"", "application/x-tar", file=archive.images.path_for_serving(record["image_id"]))
    return None


def headers_read(archive: "Archive", query: Mapping[str, list[str]]) -> Read:
    """The stored block-header chain as 80-byte records in height order (headers.py): the whole file,
    streamed, or with `from` and `to` the headers of those heights inclusive, clipped at the tip (the
    reader asked for `from`, so knows where the answer starts); 404 while the archive holds none."""
    if archive.headers.count == 0:
        return _missing("this archive holds no block headers yet")
    if "from" in query or "to" in query:
        first = int(query.get("from", ["0"])[0])
        last = int(query.get("to", [archive.headers.tip_height])[0])
        return Read(HTTPStatus.OK, archive.headers.range_bytes(first, last), "application/octet-stream")
    return Read(HTTPStatus.OK, b"", "application/octet-stream", file=archive.headers.file)


def head_json(head: Any) -> dict[str, Any]:
    """A signed head as served: its statement and signatures as stored, with its proof."""
    return {**head.signed, "proof": b64(head.proof)}


def _missing(what: str) -> Read:
    return json_read({"error": what}, HTTPStatus.NOT_FOUND)
