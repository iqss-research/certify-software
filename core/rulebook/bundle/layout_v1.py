"""This project's own bundle layout (protocol version "1"; schema bundle.json lists the contents; the
file names are this layout's own, DRAFT):

    certificate.json           enc(rho) exactly: the bytes W and pi cover
    receipt.json               {"statement": D, "signatures": {"ed25519": hex, "mldsa87": hex}}   (the double signatures of
                               December 2026, DRAFT; every signed document of version 1 is spelled so)
    receipt-superseded.json    the dead receipt a receipt reissued for cause names in `supersedes` (paper S3.1; optional)
    witness.json               {"statement": W, "signatures": ...}      (absent until the archive seals)
    ledger.json                {"heads": [{"statement": head, "signatures": ...}, ...],
                                "inclusions": {"D": {"entry": [...], "path": [hex, ...], "head_size": n},
                                               "W": {...}}}          (a line's proof absent until attached)
    keylog.json                [{"statement": K, "signature": hex}, ...]  the key-log entries governing the keys that
                               signed D, W and the heads (a single object is read as one entry: bundles before 5 October 2026)
    proofs/receipt.ots, proofs/certificate.ots, proofs/head-<size>.ots   (as available)
    proofs/receipt-superseded.ots   the dead receipt's own proof, beside it (optional)
    package.pack               pack(P*)                                    (optional: --package)
    custody.json               {"statement": custody, "signature": hex}   (a secure facility's statement, paper S3.5; optional)
    container-image.json       {"image_id": "sha256:<hex>", "size": n, "file_sha256": hex, "route": "/image/<id>", "public": bool}
                               the archive's note of the container image it stores for this deposit, which kappa
                               names and the archive serves at the route (paper S2.1; optional)
    estimates.json             a restricted deposit's standalone or redacted Q, public (optional)
    estimates.salt             the standalone Q's salt as 64 hex characters, beside a Q released in full only, so
                               anyone can check it against H(Q) (optional; never beside a redacted Q)
    access.json                {"restricted": true, "withheld": [...], "request_access": text}
                               (only when the archive withheld the files: a restricted deposit's
                               public bundle, paper S3.5; the whole evidence set is then absent)
    evidence/manifests.json    [M_0, ..., M_n], each a path-sorted array of [path, hash] (manifest.json)
    evidence/transcripts/step-<i>.txt
    evidence/blobs/<hash>
    evidence/closure-report.json                                          (optional)
    evidence/hook-records.jsonl  the startup hook's records, one [pid, parent pid, seated seed] per line,
                               bound by the certificate's hook_records_hash (since 5 October 2026)
    evidence/seed-sensitivity.json  a restricted deposit's seed sensitivity with its per-estimate rows, which
                               the certificate then leaves out (paper S3.5; optional)
    renewals/<position>.json   {"position": n, "statement": renewal, "signatures": ..., "objects": [{"role", "kind", "name",
                               "digest", "index", "path"}, ...]}: a renewal under a successor hash function this bundle is
                               under, with this bundle's objects and their paths to its root (paper S8; renewal.md; optional)
    proofs/renewal-<position>.timestamp   its timestamp, headerless (as a calendar serves one), from the statement's digest

A restricted deposit (certified_salt.bin in P*, paper S3.5 and S9) names every blob by its salted
hash, the one its manifest entry carries; the checker verifies a blob under that rule.

The layout is known in one place: `BundleParts` names everything a bundle holds, `read_v1`
reads a folder into it, `write_bundle` writes one from it, and `assemble` turns it into the
model the findings check. The archive's gate assembles from memory, before anything is written.
Every signed object is validated by `objects` before it is viewed.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .. import constants
from ..ceilings import Ceilings
from ..objects import (
    Certificate,
    CustodyStatement,
    KeyLogEntry,
    LedgerEntry,
    LedgerHead,
    Receipt,
    RenewalStatement,
    SignedStatement,
    ValidationError,
    Witness,
    validate_object_entry,
    written_files_as_mapping,
)
from ..pack import PackError, unpack
from ..signatures import Signatures
from .common import (
    BundleError,
    hex_list,
    integer_at,
    list_at,
    load_json,
    manifest_from,
    manifest_pairs,
    object_at,
    parse_json,
    read_optional,
    tool_build_of_capsule,
)
from .model import (
    V1_PROFILE,
    AccessView,
    AuditView,
    CustodyView,
    BlobStore,
    Bundle,
    CertificateView,
    ClosureView,
    CoverageView,
    EstimatesView,
    FolderBlobStore,
    HeadView,
    InclusionView,
    KeyLogEntryView,
    OutputsView,
    ReceiptView,
    RenewalObject,
    RenewalView,
    StepView,
    WitnessView,
)

V1_FILES = ("certificate.json", "receipt.json", "ledger.json")
RENEWALS_FOLDER = "renewals"
RENEWAL_PROOF_PATTERN = "renewal-{position}.timestamp"


@dataclass
class SignedHead:
    signed: Mapping[str, Any]              # {"statement": head, "signature": hex}
    proof: bytes | None = None


@dataclass
class Inclusion:
    entry: list[Any]
    path: list[str]                        # sibling hashes as 64-character hex
    head_size: int

    def to_mapping(self) -> dict[str, Any]:
        return {"entry": list(self.entry), "path": list(self.path), "head_size": self.head_size}


@dataclass
class RenewalPart:
    """A renewal this bundle is under, as renewals/<position>.json carries it."""
    position: int
    signed: Mapping[str, Any]              # {"statement": renewal, "signatures": {...}}
    objects: list[Mapping[str, Any]]       # [{"role", "kind", "name", "digest", "index", "path"}, ...]
    proof: bytes | None = None             # proofs/renewal-<position>.timestamp


@dataclass
class BundleParts:
    """Everything a version-1 bundle holds, in memory."""
    certificate_bytes: bytes
    receipt: Mapping[str, Any]             # {"statement": D, "signature": hex}
    witness: Mapping[str, Any] | None      # None before the archive has signed W
    heads: list[SignedHead]
    inclusions: dict[str, Inclusion]       # by kind, "D" and "W"
    manifests: list[dict[str, str]]
    transcripts: dict[int, bytes]
    blobs: BlobStore
    keylog_entries: list[Mapping[str, Any]] = field(default_factory=list)
    access: Mapping[str, Any] | None = None   # access.json, when the archive withheld the files
    custody: Mapping[str, Any] | None = None  # custody.json, a secure facility's signed statement
    container_image: Mapping[str, Any] | None = None   # container-image.json, the archive's note of the stored image (paper S2.1)
    public_estimates: bytes | None = None     # estimates.json, a restricted deposit's standalone or redacted Q
    public_estimates_salt: bytes | None = None   # estimates.salt, the 32-byte salt of a Q released in full
    receipt_proof: bytes | None = None
    certificate_proof: bytes | None = None
    closure_report: bytes | None = None
    hook_records: bytes | None = None      # the hook-record file (constants.HOOK_RECORDS_FILE), when carried
    seed_sensitivity: bytes | None = None  # the per-estimate rows (constants.SEED_SENSITIVITY_FILE), when carried
    packed: bytes | None = None            # pack(P*), when the bundle carries it
    superseded_receipt: Mapping[str, Any] | None = None   # receipt-superseded.json: the dead receipt of a reissue for cause
    superseded_receipt_proof: bytes | None = None         # proofs/receipt-superseded.ots
    renewals: list[RenewalPart] = field(default_factory=list)   # renewals/<position>.json, each with its timestamp
    notes: list[str] = field(default_factory=list)


# ---- reading ------------------------------------------------------------------------------------------

def read_v1(folder: Path) -> Bundle:
    return assemble(read_parts(folder), folder)


def read_parts(folder: Path) -> BundleParts:
    raw = read_optional(folder / "certificate.json")
    if raw is None:
        raise BundleError("the certificate is missing: certificate.json")
    ledger = load_json(folder / "ledger.json", "the ledger proofs")
    evidence = folder / "evidence"
    return BundleParts(
        certificate_bytes=raw,
        receipt=load_json(folder / "receipt.json", "the receipt"),
        witness=_optional_json(folder / "witness.json", "the witness"),
        heads=_heads(folder, ledger),
        inclusions=_inclusions(ledger),
        manifests=_manifests(load_json(evidence / "manifests.json", "the manifests")) if (evidence / "manifests.json").is_file() else [],
        transcripts=_read_transcripts(evidence / "transcripts"),
        blobs=FolderBlobStore(evidence / "blobs"),
        keylog_entries=_keylog_entries(folder / "keylog.json"),
        access=_optional_json(folder / "access.json", "the access note"),
        custody=_optional_json(folder / constants.CUSTODY_FILE, "the custodian statement"),
        container_image=_optional_json(folder / constants.CONTAINER_IMAGE_FILE, "the container image note"),
        public_estimates=read_optional(folder / constants.PUBLIC_ESTIMATES_FILE),
        public_estimates_salt=_salt_file(folder / constants.PUBLIC_ESTIMATES_SALT_FILE),
        receipt_proof=read_optional(folder / "proofs" / "receipt.ots"),
        certificate_proof=read_optional(folder / "proofs" / "certificate.ots"),
        superseded_receipt=_optional_json(folder / "receipt-superseded.json", "the superseded receipt"),
        superseded_receipt_proof=read_optional(folder / "proofs" / "receipt-superseded.ots"),
        closure_report=read_optional(evidence / "closure-report.json"),
        hook_records=read_optional(evidence / constants.HOOK_RECORDS_FILE),
        seed_sensitivity=read_optional(evidence / constants.SEED_SENSITIVITY_FILE),
        packed=read_optional(folder / "package.pack"),
        renewals=_renewals(folder),
    )


def _renewals(folder: Path) -> list[RenewalPart]:
    """renewals/<position>.json, each with proofs/renewal-<position>.timestamp, in position order;
    a file whose name is not a position is not a renewal and is left alone."""
    sub = folder / RENEWALS_FOLDER
    if not sub.is_dir():
        return []
    parts = []
    for path in sorted((p for p in sub.glob("*.json") if p.stem.isdigit()), key=lambda p: int(p.stem)):
        position = int(path.stem)
        what = f"{RENEWALS_FOLDER}/{path.name}"
        raw = load_json(path, f"the renewal at ledger line {position}")
        if not isinstance(raw, Mapping):
            raise BundleError(f"{what} is not an object")
        parts.append(RenewalPart(position, {key: raw.get(key) for key in ("statement", "signatures")}, list_at(raw, "objects", what=what),
                                 read_optional(folder / "proofs" / RENEWAL_PROOF_PATTERN.format(position=position))))
    return parts


def _optional_json(path: Path, what: str) -> Any:
    return load_json(path, what) if path.is_file() else None


def _salt_file(path: Path) -> bytes | None:
    """estimates.salt: 64 hexadecimal characters, the salt's 32 bytes; anything else is a bundle error."""
    raw = read_optional(path)
    if raw is None:
        return None
    text = raw.decode("ascii", errors="replace").strip()
    if len(text) != 64 or any(c not in "0123456789abcdef" for c in text):
        raise BundleError(f"{path.name} is not a salt of 64 lowercase hexadecimal characters")
    return bytes.fromhex(text)


def _keylog_entries(path: Path) -> list[Mapping[str, Any]]:
    """keylog.json: a list of signed entries; a single object (the layout before 5 October 2026)
    is read as one entry."""
    if not path.is_file():
        return []
    data = load_json(path, "the key-log entries")
    if isinstance(data, Mapping):
        return [data]
    if isinstance(data, list):
        return list(data)
    raise BundleError("keylog.json is neither a list of signed entries nor one signed entry")


def _heads(folder: Path, ledger: Any) -> list[SignedHead]:
    """The signed heads, each with its timestamp proof when the bundle carries one; the size is
    read first because it names the proof's file."""
    heads = []
    for i, signed in enumerate(list_at(ledger, "heads", what="ledger.json")):
        size = integer_at(signed, "statement", "size", what=f"ledger.json head {i}")
        heads.append(SignedHead(signed, read_optional(folder / "proofs" / f"head-{size}.ots")))
    return heads


def _inclusions(ledger: Any) -> dict[str, Inclusion]:
    inclusions = {}
    for kind, raw_inclusion in object_at(ledger, "inclusions", what="ledger.json").items():
        what = f"the {kind} inclusion proof"
        inclusions[kind] = Inclusion(list_at(raw_inclusion, "entry", what=what), list_at(raw_inclusion, "path", what=what),
                                     integer_at(raw_inclusion, "head_size", what=what))
    return inclusions


def _manifests(raw: Any) -> list[dict[str, str]]:
    if not isinstance(raw, list) or not raw:
        raise BundleError("evidence/manifests.json is not a non-empty list of manifests")
    return [manifest_from(m, f"manifest {i}") for i, m in enumerate(raw)]


def _read_transcripts(folder: Path) -> dict[int, bytes]:
    transcripts: dict[int, bytes] = {}
    if not folder.is_dir():
        return transcripts
    for path in folder.glob("step-*.txt"):
        number = path.stem.removeprefix("step-")
        if number.isdigit():
            transcripts[int(number)] = path.read_bytes()
    return transcripts


# ---- writing ------------------------------------------------------------------------------------------

def write_bundle(folder: Path, parts: BundleParts) -> None:
    """Write a bundle folder in the layout above. Optional pieces are written when present."""
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "certificate.json").write_bytes(parts.certificate_bytes)
    _write_json(folder / "receipt.json", parts.receipt)
    if parts.superseded_receipt is not None:
        _write_json(folder / "receipt-superseded.json", parts.superseded_receipt)
    if parts.witness is not None:
        _write_json(folder / "witness.json", parts.witness)
    _write_json(folder / "ledger.json", {"heads": [h.signed for h in parts.heads],
                                         "inclusions": {kind: inc.to_mapping() for kind, inc in parts.inclusions.items()}})
    if parts.keylog_entries:
        _write_json(folder / "keylog.json", list(parts.keylog_entries))
    if parts.access is not None:
        _write_json(folder / "access.json", parts.access)
    if parts.custody is not None:
        _write_json(folder / constants.CUSTODY_FILE, parts.custody)
    if parts.container_image is not None:
        _write_json(folder / constants.CONTAINER_IMAGE_FILE, parts.container_image)
    _write_optional(folder / constants.PUBLIC_ESTIMATES_FILE, parts.public_estimates)
    if parts.public_estimates_salt is not None:
        (folder / constants.PUBLIC_ESTIMATES_SALT_FILE).write_text(parts.public_estimates_salt.hex() + "\n")
    proofs = folder / "proofs"
    proofs.mkdir(exist_ok=True)
    _write_optional(proofs / "receipt.ots", parts.receipt_proof)
    _write_optional(proofs / "receipt-superseded.ots", parts.superseded_receipt_proof)
    _write_optional(proofs / "certificate.ots", parts.certificate_proof)
    for head in parts.heads:
        _write_optional(proofs / f"head-{head.signed['statement']['size']}.ots", head.proof)
    if parts.renewals:
        (folder / RENEWALS_FOLDER).mkdir(exist_ok=True)
        for renewal in parts.renewals:
            _write_json(folder / RENEWALS_FOLDER / f"{renewal.position}.json",
                        {"position": renewal.position, **renewal.signed, "objects": [dict(o) for o in renewal.objects]})
            _write_optional(proofs / RENEWAL_PROOF_PATTERN.format(position=renewal.position), renewal.proof)
    _write_optional(folder / "package.pack", parts.packed)
    if not parts.manifests:
        return                                  # a withheld evidence set: nothing of it is written
    evidence = folder / "evidence"
    (evidence / "transcripts").mkdir(parents=True, exist_ok=True)
    (evidence / "blobs").mkdir(exist_ok=True)
    _write_json(evidence / "manifests.json", [manifest_pairs(m) for m in parts.manifests])
    for i, transcript in parts.transcripts.items():
        (evidence / "transcripts" / f"step-{i}.txt").write_bytes(transcript)
    for digest in parts.blobs.names():
        (evidence / "blobs" / digest).write_bytes(parts.blobs.read(digest))
    _write_optional(evidence / "closure-report.json", parts.closure_report)
    _write_optional(evidence / constants.HOOK_RECORDS_FILE, parts.hook_records)
    _write_optional(evidence / constants.SEED_SENSITIVITY_FILE, parts.seed_sensitivity)


def _write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, indent=1))


def _write_optional(path: Path, data: bytes | None) -> None:
    if data is not None:
        path.write_bytes(data)


# ---- assembling the model ------------------------------------------------------------------------------

def assemble(parts: BundleParts, folder: Path) -> Bundle:
    """The model the findings check, from the parts; every signed object validated on the way."""
    try:
        certificate = Certificate.from_mapping(parse_json(parts.certificate_bytes, "the certificate"))
        receipt_signed = SignedStatement.from_mapping(parts.receipt, "receipt.json")
        receipt = Receipt.from_mapping(receipt_signed.statement)
        superseded = None
        if parts.superseded_receipt is not None:
            dead_signed = SignedStatement.from_mapping(parts.superseded_receipt, "receipt-superseded.json")
            superseded = _receipt_view(Receipt.from_mapping(dead_signed.statement), dead_signed.signatures)
        witness_view = None
        if parts.witness is not None:
            witness_signed = SignedStatement.from_mapping(parts.witness, "witness.json")
            witness_view = _witness_view(Witness.from_mapping(witness_signed.statement), witness_signed.signatures)
        heads = [_head_view(h) for h in parts.heads]
        inclusions = {kind: _inclusion_view(kind, inc, heads) for kind, inc in parts.inclusions.items()}
        access = _access_view(parts.access)
        container_image = _image_note_view(parts.container_image)
        custody = None
        if parts.custody is not None:
            custody_signed = SignedStatement.from_mapping(parts.custody, constants.CUSTODY_FILE)
            custody = CustodyView(custody_signed.statement, custody_signed.signatures, CustodyStatement.from_mapping(custody_signed.statement))
        keylog_entries = []
        for i, raw_entry in enumerate(parts.keylog_entries):
            signed_entry = SignedStatement.from_mapping(raw_entry, f"keylog.json entry {i}")
            keylog_entries.append(KeyLogEntryView(signed_entry.statement, signed_entry.signatures,
                                                  KeyLogEntry.from_mapping(signed_entry.statement)))
        renewals = [_renewal_view(r) for r in sorted(parts.renewals, key=lambda r: r.position)]
    except ValidationError as exc:
        raise BundleError(str(exc)) from exc
    steps = _step_views(certificate)
    return Bundle(
        folder=folder,
        profile=V1_PROFILE,
        certificate=_certificate_view(certificate, parts.certificate_bytes, steps),
        receipt=_receipt_view(receipt, receipt_signed.signatures),
        witness=witness_view,
        inclusions=inclusions,
        heads=heads,
        keylog_entries=keylog_entries,
        access=access,
        custody=custody,
        container_image=container_image,
        receipt_proof=parts.receipt_proof,
        certificate_proof=parts.certificate_proof,
        manifests=parts.manifests,
        transcripts=dict(parts.transcripts),
        blobs=parts.blobs,
        closure_report=parts.closure_report,
        hook_records=parts.hook_records,
        public_estimates=parts.public_estimates,
        public_estimates_salt=parts.public_estimates_salt,
        seed_sensitivity=parts.seed_sensitivity,
        package_files=_unpack(parts.packed),
        notes=list(parts.notes),
        superseded_receipt=superseded,
        superseded_receipt_proof=parts.superseded_receipt_proof,
        renewals=renewals,
    )


def _renewal_view(part: RenewalPart) -> RenewalView:
    what = f"{RENEWALS_FOLDER}/{part.position}.json"
    signed = SignedStatement.from_mapping(part.signed, what)
    renewal = RenewalStatement.from_mapping(signed.statement)
    objects = []
    for i, raw in enumerate(part.objects):
        entry = validate_object_entry(raw, f"{what} object {i}", renewal.hash_name, renewal.size)
        objects.append(RenewalObject(entry["role"], entry["kind"], entry["name"], entry["digest"], entry["index"],
                                     [bytes.fromhex(p) for p in entry["path"]]))
    return RenewalView(part.position, signed.statement, signed.signatures, renewal, objects, part.proof)


def _unpack(packed: bytes | None) -> dict[str, bytes] | None:
    if packed is None:
        return None
    try:
        return unpack(packed)
    except PackError as exc:
        raise BundleError(f"package.pack is not a packed replication dataset: {exc}") from exc


def _head_view(head: SignedHead) -> HeadView:
    signed = SignedStatement.from_mapping(head.signed, "a ledger head")
    statement = LedgerHead.from_mapping(signed.statement)
    return HeadView(signed.statement, signed.signatures, statement["size"], statement["root"], statement["tree_hash"],
                    statement["time"], statement.key_id, statement.protocol_version, head.proof)


def _inclusion_view(kind: str, inclusion: Inclusion, heads: list[HeadView]) -> InclusionView:
    what = f"the {kind} inclusion proof"
    entry = LedgerEntry.from_array(inclusion.entry, f"the {kind} ledger entry")
    path = hex_list(inclusion.path, f"{what}'s path")
    matching = [h for h in heads if h.size == inclusion.head_size]
    if not matching:
        raise BundleError(f"{what} names a head of size {inclusion.head_size} that the bundle does not carry")
    return InclusionView(kind, entry.to_array(), path, matching[0])


def _step_views(certificate: Certificate) -> list[StepView]:
    return [StepView(index=s["index"], script=s["script"], language=s["language"], completed=s["completed"], exit_code=s["exit"],
                     pre_state_root=s["pre_state_root"], written_files=written_files_as_mapping(s), transcript_hash=s["transcript_hash"],
                     capture_file_hash=s["capture_file_hash"], processes=list(s["processes"]), sampler=s["sampler"],
                     delta_ms=s["delta_ms"], record=s)
            for s in certificate.steps]


def _certificate_view(certificate: Certificate, raw: bytes, steps: list[StepView]) -> CertificateView:
    m = certificate.mapping
    audit = m["dependency_audit"]
    return CertificateView(
        mapping=m, raw_bytes=raw, protocol_version=m["protocol_version"], schema=m["schema"],
        commitment=list(m["commitment"]), commitment_hash=m["commitment_hash"],
        final_manifest_root=m["final_manifest_root"], predecessor=m["predecessor"],
        environment=m["environment_capsule"], capture_code=m["capture_code"],
        closure=ClosureView(m["closure"]["tier"], m["closure"]["report_hash"]),
        exception_mark=list(m["exception_mark"]), seed=m["seed"], nonce=m["nonce"], targets=list(m["targets"]),
        steps=steps, trace_root=m["trace"]["root"],
        outputs=OutputsView(dict(m["outputs"]["files"]), m["outputs"]["normalized_hash"], dict(m["outputs"]["inventory"])),
        estimates=EstimatesView(m["estimates"]["count"], m["estimates"]["hash"]),
        audit=AuditView(audit["undeclared"], list(audit["reseeds"]), list(audit["external"]), list(audit["reached"]), list(audit.get("artifacts") or [])),
        coverage=CoverageView((m["reexecution_coverage"][0], m["reexecution_coverage"][1]), None),
        oversize=list(m["oversize"]), tool_build=tool_build_of_capsule(m["environment_capsule"]),
        hook_records_hash=m.get("hook_records_hash"), spot_check=m.get("spot_check"),
    )


def _receipt_view(receipt: Receipt, signatures: Signatures) -> ReceiptView:
    r = receipt.mapping
    return ReceiptView(
        statement=r, signatures=signatures, id=r["id"], package_hash=r["package_hash"], group_hashes=receipt.group_hashes,
        arrival_unix=r["arrival_unix"], uploader=r["uploader"], identity_assurance=r["identity_assurance"],
        predecessor=r["predecessor"], protocol_version=receipt.protocol_version, schema=receipt.schema, key_id=receipt.key_id,
        tool_build=(r["tool_build"][0], r["tool_build"][1]), ledger_position=r["ledger_position"], freshness_pulse=r["freshness_pulse"],
        pulse_asserted_time=None, nonce=r["nonce"], seed=r["seed"], closure_hash=r["closure_hash"], supersedes=r["supersedes"],
        seed_proof=receipt.seed_proof, chain_index=receipt.chain_index, chain_link=receipt.chain_link,
        ceilings=None if receipt.ceilings is None else Ceilings.from_mapping(receipt.ceilings),
    )


def _witness_view(witness: Witness, signatures: Signatures) -> WitnessView:
    w = witness.mapping
    return WitnessView(w, signatures, w["H_enc_rho"], witness.protocol_version, witness.schema, witness.key_id,
                       w["ledger_position"], w["submitter"], w["signature_time"])


def _image_note_view(raw: Mapping[str, Any] | None) -> Mapping[str, Any] | None:
    """container-image.json validated: an object naming `image_id` as text; the rest is kept as written."""
    if raw is None:
        return None
    if not isinstance(raw, Mapping) or not isinstance(raw.get("image_id"), str):
        raise BundleError(f"{constants.CONTAINER_IMAGE_FILE}: must be an object naming 'image_id' as text")
    return dict(raw)


def _access_view(raw: Mapping[str, Any] | None) -> AccessView | None:
    """access.json validated: `restricted` true or false, `withheld` a list of texts (optional),
    `request_access` a text or null (optional). Anything else is a bundle error."""
    if raw is None:
        return None
    where = "access.json"
    if not isinstance(raw, Mapping) or not isinstance(raw.get("restricted"), bool):
        raise BundleError(f"{where}: 'restricted' must be true or false")
    withheld = raw.get("withheld", [])
    if not isinstance(withheld, list) or not all(isinstance(w, str) for w in withheld):
        raise BundleError(f"{where}: 'withheld' must be a list of texts")
    request = raw.get("request_access")
    if request is not None and not isinstance(request, str):
        raise BundleError(f"{where}: 'request_access' must be a text or null")
    return AccessView(bool(raw["restricted"]), list(withheld), request)
