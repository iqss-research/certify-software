"""Renewal under a successor hash function (paper S8, "Renewal"; renewal.md): while SHA-256
still stands, the archive hashes every object it keeps under a successor function, builds a
Merkle tree over the records [kind, SHA-256 name, successor digest], signs a renewal statement
naming the tree's root, appends it to the ledger as a line of kind R, and timestamps the
statement's digest under the successor function. A bundle served afterwards carries, for each of
its objects, the leaf and the path to the renewal's root (bundles.py), so a reader after SHA-256
falls can still tie the bytes in hand to a public date.

    <state>/renewals/<position>.json           the renewal's record: its statement and signatures, its proof's status, the problems met
    <state>/renewals/<position>.leaves.json    its leaves, [kind, name, digest] in tree order
    <state>/proofs/renewal-<position>.timestamp   its timestamp, headerless (rulebook.proofs.read_bare_proof)

The objects: every ledger document and key-log entry (kind document), every signed head (head),
every confirmed timestamp (proof: receipts', certificates', heads', earlier renewals'), every
packed replication dataset (package), every evidence blob (blob), every custodian statement
(custody) and every container image (image). A stored file that no longer matches its name is
left out and named among the problems (the store quarantines it); the renewal goes on.

A renewal is written as pending-<document hash> first and settled under its position once the
ledger line is durable; at start, a pending renewal whose document the ledger holds is settled and
one it does not is discarded. The archive renews on its own at the interval in its settings
(default a year, counted from the last renewal or the archive's creation), or by hand.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import TYPE_CHECKING, Any

from rulebook.bundle import BundleParts, RenewalPart
from rulebook.constants import DEFAULT_SUCCESSOR_HASH, RENEWAL_RECORDS, SUCCESSOR_HASHES
from rulebook.enc import enc
from rulebook.hashing import digest_under, file_digests, hash_function, sha256_hex
from rulebook.merkle import MerkleTree, renewal_leaf, renewal_root
from rulebook.objects import RenewalStatement, SignedStatement
from rulebook.objects.renewal import (
    ROLE_BLOB,
    ROLE_CERTIFICATE,
    ROLE_CERTIFICATE_PROOF,
    ROLE_CLOSURE_REPORT,
    ROLE_CONTAINER_IMAGE,
    ROLE_CUSTODY,
    ROLE_HEAD,
    ROLE_HEAD_PROOF,
    ROLE_KEYLOG_ENTRY,
    ROLE_MANIFESTS,
    ROLE_PACKAGE,
    ROLE_PUBLIC_ESTIMATES,
    ROLE_RECEIPT,
    ROLE_RECEIPT_PROOF,
    ROLE_RENEWAL_PROOF,
    ROLE_SEED_SENSITIVITY,
    ROLE_SUPERSEDED_RECEIPT,
    ROLE_SUPERSEDED_RECEIPT_PROOF,
    ROLE_TRANSCRIPT,
    ROLE_WITNESS,
)
from rulebook.objects.snapshot import signed_part
from rulebook.proofs import ProofError

from . import records
from .images import ImageError
from .storage import ContentStore, StorageError, write_durably
from .timestamps import TimestampUnavailable

if TYPE_CHECKING:
    from .later_pass import PassSummary
    from .service import Archive

DEFAULT_INTERVAL_SECONDS = 365 * 86_400
PROOF_NAME = "renewal-{position}.timestamp"
PENDING_PREFIX = "pending-"
LEAVES_SUFFIX = ".leaves.json"


class RenewalError(Exception):
    """A renewal the archive cannot make, or a setting it cannot take."""


# ---- the settings (archive.json "renewal") ---------------------------------------------------------

def default_settings() -> dict[str, Any]:
    return {"hash": DEFAULT_SUCCESSOR_HASH, "interval_seconds": DEFAULT_INTERVAL_SECONDS}


def checked_settings(m: Any) -> dict[str, Any]:
    """The settings as archive.json carries them, checked; an archive.json from before 11 December
    2026 names none and has the defaults."""
    if m is None:
        return default_settings()
    if not isinstance(m, dict):
        raise RenewalError("the renewal settings are not an object")
    settings = default_settings() | {key: m[key] for key in ("hash", "interval_seconds") if key in m}
    if settings["hash"] not in SUCCESSOR_HASHES:
        raise RenewalError(f"the renewal hash function must be one of {', '.join(SUCCESSOR_HASHES)}, not {settings['hash']!r}")
    interval = settings["interval_seconds"]
    if isinstance(interval, bool) or not isinstance(interval, int) or interval < 0:
        raise RenewalError("the renewal interval must be a whole number of seconds (0: renew by hand only)")
    return {"hash": settings["hash"], "interval_seconds": interval}


# ---- the store ---------------------------------------------------------------------------------------

class RenewalStore:
    """The renewals by ledger position, each with its leaves; the trees are built on first use and kept."""

    def __init__(self, folder: Path):
        self.folder = folder
        folder.mkdir(parents=True, exist_ok=True)
        self._leaves: dict[int, list[list[str]]] = {}
        self._trees: dict[int, MerkleTree] = {}
        self._indexes: dict[int, dict[tuple[str, str], tuple[int, str]]] = {}

    def positions(self) -> list[int]:
        return sorted(int(p.stem) for p in self.folder.glob("*.json") if p.stem.isdigit())

    def get(self, position: int) -> dict[str, Any] | None:
        path = self.folder / f"{position}.json"
        return json.loads(path.read_text()) if path.is_file() else None

    def put(self, record: dict[str, Any]) -> None:
        write_durably(self.folder / f"{record['position']}.json", _dumps(record))

    def entries(self) -> list[dict[str, Any]]:
        return [record for record in (self.get(p) for p in self.positions()) if record is not None]

    def latest(self) -> dict[str, Any] | None:
        positions = self.positions()
        return self.get(positions[-1]) if positions else None

    def confirmed(self) -> list[dict[str, Any]]:
        return [record for record in self.entries() if records.proof_confirmed(record)]

    def leaves(self, position: int) -> list[list[str]]:
        if position not in self._leaves:
            self._leaves[position] = json.loads((self.folder / f"{position}{LEAVES_SUFFIX}").read_text())
        return self._leaves[position]

    def tree(self, position: int) -> MerkleTree:
        if position not in self._trees:
            record = self.get(position)
            if record is None:
                raise KeyError(position)
            hash = hash_function(record["hash"])
            self._trees[position] = MerkleTree([renewal_leaf(leaf, hash) for leaf in self.leaves(position)], hash)
        return self._trees[position]

    def index(self, position: int) -> dict[tuple[str, str], tuple[int, str]]:
        """(kind, name) -> (leaf index, digest) for one renewal."""
        if position not in self._indexes:
            self._indexes[position] = {(kind, name): (i, digest) for i, (kind, name, digest) in enumerate(self.leaves(position))}
        return self._indexes[position]

    # ---- the two-step write ----------------------------------------------------------------------

    def write_pending(self, document_hash: str, record: dict[str, Any], leaves: list[list[str]]) -> None:
        write_durably(self.folder / f"{PENDING_PREFIX}{document_hash}{LEAVES_SUFFIX}", _dumps(leaves))
        write_durably(self.folder / f"{PENDING_PREFIX}{document_hash}.json", _dumps(record))

    def settle_pending(self, document_hash: str, position: int) -> dict[str, Any]:
        pending = self.folder / f"{PENDING_PREFIX}{document_hash}.json"
        record = json.loads(pending.read_text())
        record["position"] = position
        (self.folder / f"{PENDING_PREFIX}{document_hash}{LEAVES_SUFFIX}").replace(self.folder / f"{position}{LEAVES_SUFFIX}")
        self.put(record)
        pending.unlink()
        return record

    def recover(self, ledger: Any) -> list[str]:
        """Finish a renewal whose ledger line was durable, discard one whose line never was."""
        actions = []
        for pending in sorted(self.folder.glob(f"{PENDING_PREFIX}*.json")):
            if pending.name.endswith(LEAVES_SUFFIX):
                continue
            document_hash = pending.stem.removeprefix(PENDING_PREFIX)
            position = ledger.position_of_document(document_hash)
            if position is not None:
                self.settle_pending(document_hash, position)
                actions.append(f"finished the renewal at ledger line {position}")
            else:
                pending.unlink()
                (self.folder / f"{PENDING_PREFIX}{document_hash}{LEAVES_SUFFIX}").unlink(missing_ok=True)
                actions.append(f"discarded an unfinished renewal ({document_hash[:8]}…, no ledger line)")
        return actions


def _dumps(value: Any) -> bytes:
    return json.dumps(value, indent=1, sort_keys=True).encode("utf-8")


# ---- the leaves -----------------------------------------------------------------------------------------

def renewal_leaves(archive: "Archive", hash_name: str) -> tuple[list[list[str]], list[str]]:
    """Every object the archive keeps, as [kind, SHA-256 name, digest under the successor function],
    sorted by kind and name, and the problems met (a stored file that no longer matches its name)."""
    hash = hash_function(hash_name)
    leaves: dict[tuple[str, str], str] = {}
    problems: list[str] = []

    def add(kind: str, data: bytes) -> None:
        leaves[(kind, sha256_hex(data))] = hash(data).hex()

    def add_proof(name: str) -> None:
        proof = archive.proofs.get(name)
        if proof is not None:
            add("proof", proof)

    documents = archive.ledger.documents
    for name in documents.names():
        try:
            add("document", documents.read(name))
        except StorageError as exc:
            problems.append(str(exc))
    for entry in archive.keylog.entries():
        add("document", enc(entry.to_mapping()))
    for head in archive.ledger.heads():
        add("head", signed_bytes(signed_part(head.signed)))
        if head.proof is not None and archive.head_confirmation(head.signed["statement"]["size"]) is not None:
            add("proof", head.proof)
    for receipt_hash in archive.deposits.keys():
        record = archive.deposits.get(receipt_hash)
        if record is not None and records.proof_confirmed(record):
            add_proof(f"receipt-{receipt_hash}.ots")
    for certificate_hash in archive.submissions.keys():
        record = archive.submissions.get(certificate_hash)
        if record is None:
            continue
        if records.proof_confirmed(record):
            add_proof(f"certificate-{certificate_hash}.ots")
        if record.get("custody"):
            add("custody", signed_bytes(record["custody"]))
    for earlier in archive.renewals.confirmed():
        add_proof(PROOF_NAME.format(position=earlier["position"]))
    for name in archive.packages.names():
        _add_stored_file("package", name, archive.packages, hash_name, leaves, problems)
    for name in archive.blobs.names():
        try:
            add("blob", archive.blobs.read(name))            # a restricted deposit's blob is filed under a salted name; the leaf names its plain hash
        except StorageError as exc:
            problems.append(str(exc))
    for image_id in archive.images.image_ids():
        try:
            plain, digest = file_digests(archive.images.path_for_serving(image_id), hash_name)
        except (ImageError, StorageError, OSError) as exc:
            problems.append(f"image {image_id}: {exc}")
            continue
        leaves[("image", plain)] = digest
    return [[kind, name, digest] for (kind, name), digest in sorted(leaves.items())], problems


def _add_stored_file(kind: str, name: str, store: ContentStore, hash_name: str, leaves: dict[tuple[str, str], str], problems: list[str]) -> None:
    """A large stored file, hashed in one streaming read under both functions; one that no longer
    hashes to its name is read through the store, which quarantines it, and named among the problems."""
    try:
        plain, digest = file_digests(store.path(name), hash_name)
    except (KeyError, OSError) as exc:
        problems.append(f"{kind} {name}: {exc}")
        return
    if plain != name:
        try:
            store.read(name)
        except StorageError as exc:
            problems.append(str(exc))
            return
        problems.append(f"{kind} {name} does not hash to its name")
        return
    leaves[(kind, name)] = digest


def signed_bytes(signed: dict[str, Any]) -> bytes:
    """enc({statement, signatures}) of a signed document, as the ledger stores one and the checker rebuilds it."""
    return enc(SignedStatement.from_mapping(signed, "a signed statement").to_mapping())


# ---- making one --------------------------------------------------------------------------------------------

def renew(archive: "Archive", hash_name: str | None = None) -> dict[str, Any]:
    """Hash everything, sign the statement, append the R line, timestamp the statement's digest."""
    hash_name = hash_name or archive.config.renewal["hash"]
    if hash_name not in SUCCESSOR_HASHES:
        raise RenewalError(f"the successor hash function must be one of {', '.join(SUCCESSOR_HASHES)}, not {hash_name!r}")
    if archive.ledger.size == 0:
        raise RenewalError("the ledger is empty: there is nothing to renew")
    leaves, problems = renewal_leaves(archive, hash_name)
    hash = hash_function(hash_name)
    tree = MerkleTree([renewal_leaf(leaf, hash) for leaf in leaves], hash)
    root = renewal_root(tree.size, tree.top(), hash)
    latest = archive.renewals.latest()
    now = archive.clock.now()
    statement = RenewalStatement.build(archive_identity=archive.identity(), protocol_context=archive.protocol_context(), hash=hash_name,
                                       record=RENEWAL_RECORDS[0], time=now, size=tree.size, root=root,
                                       previous=None if latest is None else latest["document_hash"])
    signed = archive.keys.sign(dict(statement.mapping))
    document_hash = signed.document_hash()
    record = {"position": None, "document_hash": document_hash, "hash": hash_name, "record": RENEWAL_RECORDS[0], "time": now,
              "size": tree.size, "root": root, "previous": statement.previous, "statement": signed.statement,
              "signatures": signed.signatures.to_mapping(), "problems": problems}
    records.mark_proof(record, records.PROOF_NONE)
    archive.renewals.write_pending(document_hash, record, leaves)
    appended = archive.ledger.append("R", signed, now)
    record = archive.renewals.settle_pending(document_hash, appended.entry.index)
    _stamp(archive, record)
    return record


def _digest(record: dict[str, Any]) -> bytes:
    return digest_under(record["hash"], enc(record["statement"]))


def _stamp(archive: "Archive", record: dict[str, Any]) -> bool:
    try:
        proof = archive.timestamps.stamp_bare(_digest(record))
    except TimestampUnavailable:
        return False
    archive.proofs.put(PROOF_NAME.format(position=record["position"]), proof)
    records.mark_proof(record, records.PROOF_PENDING)
    archive.renewals.put(record)
    return True


# ---- the pass's share -------------------------------------------------------------------------------------

def renew_if_due(archive: "Archive", summary: "PassSummary") -> None:
    settings = archive.config.renewal
    if settings["interval_seconds"] <= 0 or archive.ledger.size == 0:
        return
    latest = archive.renewals.latest()
    since = archive.config.created if latest is None else latest["time"]
    if archive.clock.now() - since < settings["interval_seconds"]:
        return
    try:
        record = renew(archive)
    except RenewalError as exc:
        summary.renewal_problems.append(str(exc))
        return
    summary.renewed.append(record["position"])
    summary.renewal_problems.extend(f"renewal {record['position']}: {problem}" for problem in record["problems"])


def pass_over_renewals(archive: "Archive", summary: "PassSummary") -> None:
    """Stamp a renewal the calendars refused, upgrade a pending one, record its confirmation. A
    stored timestamp that does not read back is set aside and stamped afresh at the next pass."""
    for record in archive.renewals.entries():
        status = record["proof"]["status"]
        if status == records.PROOF_NONE:
            _stamp(archive, record)
            continue
        if status != records.PROOF_PENDING:
            continue
        name = PROOF_NAME.format(position=record["position"])
        proof = archive.proofs.get(name)
        if proof is None:
            records.mark_proof(record, records.PROOF_NONE)
            archive.renewals.put(record)
            continue
        try:
            upgraded, confirmation = archive.timestamps.upgrade_bare(proof, _digest(record), record["hash"])
        except ProofError:
            summary.unreadable_proofs.append(name)
            archive.proofs.put(name + ".unreadable", proof)
            records.mark_proof(record, records.PROOF_NONE)
            archive.renewals.put(record)
            continue
        except TimestampUnavailable:
            continue
        if confirmation is None:
            continue
        archive.proofs.put(name, upgraded)
        records.mark_proof(record, records.PROOF_CONFIRMED, confirmation.height, confirmation.time)
        archive.renewals.put(record)
        summary.renewals_confirmed.append(record["position"])


def renewal_status(archive: "Archive") -> dict[str, Any]:
    """What /health says: the settings, how many renewals there are, the latest, and when the next is due."""
    settings = archive.config.renewal
    latest = archive.renewals.latest()
    since = archive.config.created if latest is None else latest["time"]
    return {"hash": settings["hash"], "interval_seconds": settings["interval_seconds"], "count": len(archive.renewals.positions()),
            "latest": None if latest is None else {key: latest[key] for key in ("position", "time", "hash", "size", "root", "proof")},
            "next_due_unix": None if settings["interval_seconds"] <= 0 else since + settings["interval_seconds"]}


def renewal_json(archive: "Archive", record: dict[str, Any]) -> dict[str, Any]:
    """A renewal as /renewals serves it: the signed statement, what it names, its timestamp."""
    proof = archive.proofs.get(PROOF_NAME.format(position=record["position"]))
    return {"position": record["position"], "statement": record["statement"], "signatures": record["signatures"], "hash": record["hash"],
            "record": record["record"], "time": record["time"], "size": record["size"], "root": record["root"], "previous": record["previous"],
            "document_hash": record["document_hash"], "proof": None if proof is None else base64.b64encode(proof).decode("ascii"),
            "proof_status": record["proof"], "problems": record["problems"]}


# ---- a bundle's share ---------------------------------------------------------------------------------------

def bundle_object_names(parts: BundleParts, deposit: dict[str, Any], submission: dict[str, Any]) -> list[tuple[str, str, str]]:
    """Every object of a bundle as (role, kind, SHA-256 name): the role the checker finds it by, the
    kind and name of its renewal leaf. Only what the parts carry is named, so a restricted
    deposit's public bundle names neither its files nor its evidence."""
    names: list[tuple[str, str, str]] = [(ROLE_CERTIFICATE, "blob", submission["certificate_hash"]),
                                         (ROLE_RECEIPT, "document", deposit["receipt_hash"])]
    if parts.witness is not None and submission.get("witness_hash"):
        names.append((ROLE_WITNESS, "document", submission["witness_hash"]))
    if parts.superseded_receipt is not None:
        names.append((ROLE_SUPERSEDED_RECEIPT, "document", sha256_hex(signed_bytes(parts.superseded_receipt))))
    if parts.superseded_receipt_proof is not None:
        names.append((ROLE_SUPERSEDED_RECEIPT_PROOF, "proof", sha256_hex(parts.superseded_receipt_proof)))
    if parts.custody is not None:
        names.append((ROLE_CUSTODY, "custody", sha256_hex(signed_bytes(parts.custody))))
    for entry in parts.keylog_entries:
        names.append((ROLE_KEYLOG_ENTRY, "document", sha256_hex(signed_bytes(entry))))
    for head in parts.heads:
        size = head.signed["statement"]["size"]
        names.append((ROLE_HEAD.format(size=size), "head", sha256_hex(signed_bytes(signed_part(head.signed)))))
        if head.proof is not None:
            names.append((ROLE_HEAD_PROOF.format(size=size), "proof", sha256_hex(head.proof)))
    if parts.receipt_proof is not None:
        names.append((ROLE_RECEIPT_PROOF, "proof", sha256_hex(parts.receipt_proof)))
    if parts.certificate_proof is not None:
        names.append((ROLE_CERTIFICATE_PROOF, "proof", sha256_hex(parts.certificate_proof)))
    if parts.packed is not None:
        names.append((ROLE_PACKAGE, "package", deposit["package_hash"]))
    if parts.manifests:
        names.append((ROLE_MANIFESTS, "blob", submission["manifests_hash"]))
    for index, digest in submission["transcripts"].items():
        if int(index) in parts.transcripts:
            names.append((ROLE_TRANSCRIPT.format(index=int(index)), "blob", digest))
    for name in parts.blobs.names():
        names.append((ROLE_BLOB, "blob", sha256_hex(parts.blobs.read(name))))
    if parts.closure_report is not None:
        names.append((ROLE_CLOSURE_REPORT, "blob", deposit["closure_hash"]))
    if parts.seed_sensitivity is not None and submission.get("seed_sensitivity_hash"):
        names.append((ROLE_SEED_SENSITIVITY, "blob", submission["seed_sensitivity_hash"]))
    if parts.public_estimates is not None and submission.get("public_estimates_hash"):
        names.append((ROLE_PUBLIC_ESTIMATES, "blob", submission["public_estimates_hash"]))
    if parts.container_image is not None:
        names.append((ROLE_CONTAINER_IMAGE, "image", parts.container_image["file_sha256"]))
    return names


def renewal_parts_for(archive: "Archive", names: list[tuple[str, str, str]]) -> list[RenewalPart]:
    """For every confirmed renewal that covers at least one of the named objects: the signed statement,
    those objects with their leaves' indexes and paths, and the timestamp. A carried renewal's own
    timestamp is an object of the renewals after it."""
    parts: list[RenewalPart] = []
    carried_proofs: list[tuple[str, str, str]] = []
    for record in archive.renewals.confirmed():
        position = record["position"]
        index = archive.renewals.index(position)
        objects = []
        for role, kind, name in [*names, *carried_proofs]:
            hit = index.get((kind, name))
            if hit is None:
                continue
            leaf_index, digest = hit
            objects.append({"role": role, "kind": kind, "name": name, "digest": digest, "index": leaf_index,
                            "path": [node.hex() for node in archive.renewals.tree(position).path(leaf_index)]})
        if not objects:
            continue
        proof = archive.proofs.get(PROOF_NAME.format(position=position))
        parts.append(RenewalPart(position, {"statement": record["statement"], "signatures": record["signatures"]}, objects, proof))
        if proof is not None:
            carried_proofs.append((ROLE_RENEWAL_PROOF.format(position=position), "proof", sha256_hex(proof)))
    return parts
