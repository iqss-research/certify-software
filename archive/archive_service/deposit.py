"""Deposit, then the receipt D (paper 3.1; Appendix B, "Draft until the certificate is linked").

The archive hashes what it received itself, runs the dependency audit to split data from other
inputs and recomputes the group hashes, refuses an unrecognized build, reads the public random value,
computes the identifier, the nonce and the seed, reserves the next ledger position under the
lock, signs D, appends its line, and only then returns D; the timestamp submission follows. The
same bytes with the same declared predecessor replay the stored receipt.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from rulebook import constants
from rulebook.audit import audit
from rulebook.ceilings import Ceilings
from rulebook.classify import Partition, partition
from rulebook.closure_report import problems_with_report
from rulebook.declarations import DeclarationError, declarations, held_salt_hash, held_summary
from rulebook.enc import enc
from rulebook.hashing import deposit_id, group_hash, salt_of, sha256, sha256_hex
from rulebook.image import normalized_image_id
from rulebook.objects import Pulse, Receipt, SignedStatement, ToolBuild
from rulebook.pack import PackError, unpack
from rulebook.packed import PackedListError, entry_count, packed_folders
from rulebook.seeds import vrf_nonce, nonce_context, seed_from_nonce

from . import readable, records
from .pulse import PulseUnavailable
from .seedchain import ChainExhausted
from .stamping import stamp_receipt

if TYPE_CHECKING:
    from .service import Archive


class DepositRefused(Exception):
    """The deposit is refused, with the cause in plain words."""


def _next_chain_link(archive: "Archive") -> tuple[int, bytes]:
    """The next link of the signing key's one-way chain with its index, consumed now. A used-up
    chain refuses the deposit: the operator rotates the key, and deposits resume under the new one
    (paper S7.2)."""
    try:
        return archive.keys.next_chain_link()
    except ChainExhausted as exc:
        raise DepositRefused("the archive's signing key has used every link of its one-way chain and must be rotated before it "
                             f"can issue another receipt ({exc})") from exc


@dataclass
class DepositRequest:
    packed: bytes
    closure_report: bytes
    tool: ToolBuild
    uploader_secret: str
    predecessor: str | None = None


@dataclass
class DepositOutcome:
    record: dict[str, Any]
    replayed: bool

    @property
    def receipt(self) -> SignedStatement:
        return SignedStatement.from_mapping(self.record["receipt"])

    @property
    def receipt_hash(self) -> str:
        return self.record["receipt_hash"]


def deposit(archive: "Archive", request: DepositRequest) -> DepositOutcome:
    account = archive.accounts.resolve(request.uploader_secret)
    if account is None:
        raise DepositRefused("the uploader secret is not one this archive knows")
    now = archive.clock.now()
    if not archive.keylog.build_recognized(request.tool, now):
        raise DepositRefused(f"the certificate software build {request.tool.version} ({request.tool.hash[:8]}…) is not recognized")
    floor = archive.config.oldest_readable_build
    if floor is not None and readable.is_older(request.tool.version, floor):
        raise DepositRefused(readable.refusal(request.tool.version, floor))
    files = _unpacked(request.packed, archive.config.ceilings)
    package_hash = sha256_hex(request.packed)
    identifier = deposit_id(package_hash, constants.PROTOCOL_VERSION)
    existing = archive.find_deposit(identifier, request.predecessor)
    if existing is not None:
        return DepositOutcome(existing, replayed=True)
    predecessor_known = _check_predecessor(archive, request.predecessor, account.pseudonym)
    _check_ceilings_and_packed_folders(files, archive.config.ceilings)
    _check_declarations(files)
    image_id = _container_image(archive, files)
    groups = _partition(files)
    salt = salt_of(files)                                  # a restricted deposit salts every per-file hash (paper S3.5, S9)
    hashes = (group_hash(groups.code, salt), group_hash(groups.data, salt), group_hash(groups.inputs, salt), group_hash(groups.environment, salt))
    closure_hash = _checked_closure_report(request.closure_report, package_hash)
    try:
        reading = archive.pulse.read()
    except PulseUnavailable as exc:
        raise DepositRefused(f"the public source of the public random value is unreachable: {exc}") from exc
    pulse = Pulse.from_mapping(reading.as_pulse())

    with archive.ledger.lock:
        position = archive.ledger.next_position()
        nu, phi = vrf_nonce(archive.keys.seed_secret, nonce_context(identifier, package_hash, archive.keys.key_id, pulse.to_mapping()))
        index, link = _next_chain_link(archive)
        receipt = Receipt.build(
            archive=archive.name, id=identifier, package_hash=package_hash, group_hashes=hashes, arrival_unix=now,
            uploader=account.pseudonym, identity_assurance=account.identity_assurance, predecessor=request.predecessor,
            protocol_context=archive.protocol_context(), tool_build=request.tool, ledger_position=position,
            freshness_pulse=pulse, nonce=nu.hex(), seed_proof=phi.hex(), seed=seed_from_nonce(nu, link), supersedes=None, closure_hash=closure_hash,
            chain_index=index, chain_link=None if link is None else link.hex(),
            ceilings=archive.config.ceilings.to_mapping(),            # the values applied to this deposit (8 December 2026)
        )
        signed = archive.keys.sign(dict(receipt.mapping))
        record = records.deposit_record(
            receipt=signed.to_mapping(), receipt_hash=signed.document_hash(), statement_hash=signed.statement_hash(),
            deposit_id=identifier, predecessor=request.predecessor, predecessor_known_here=predecessor_known,
            package_hash=package_hash, closure_hash=closure_hash, uploader=account.pseudonym,
            identity_assurance=account.identity_assurance, tool_build=request.tool.to_pair(), data_paths=sorted(groups.data or {}),
            pulse_block_time=reading.block_time, pulse_tip_height=reading.tip_height, ledger_position=position, arrival_unix=now,
            restricted=salt is not None, held=held_summary(files), container_digest=image_id,
        )
        note = archive.worklog.begin("deposit", {"receipt_hash": record["receipt_hash"], "id": identifier,
                                                 "predecessor": request.predecessor})
        archive.packages.put(request.packed)
        archive.blobs.put(request.closure_report)
        archive.deposits.put(record["receipt_hash"], record)
        archive.index_deposit(identifier, request.predecessor, record["receipt_hash"])
        archive.ledger.append("D", signed, now)
        record["durable"] = True
        archive.deposits.put(record["receipt_hash"], record)
        if image_id is not None and salt is None:
            archive.images.mark_public(image_id)          # a deposit that is not restricted names it: anyone may fetch it now
        archive.worklog.finish(note)

    stamp_receipt(archive, record)
    return DepositOutcome(record, replayed=False)


def reissue(archive: "Archive", dead: dict[str, Any], cause: str) -> dict[str, Any] | None:
    """A receipt reissued for cause (paper S3.1; Appendix B): its proof confirmed outside the
    coherence window, or the attestation deadline passed with no block recording it and no wallet
    to pay for one (later_pass.py), so the archive signs a replacement under a fresh pulse, nonce
    and seed for the same deposit, naming the dead receipt and its confirmed time (null at the
    deadline) in `supersedes`, and keeps the dead receipt with whatever proof it has beside it. A
    repeat deposit is then served the replacement.
    None when the pulse cannot be read now, or still names the dead receipt's block; the next pass
    tries again."""
    try:
        reading = archive.pulse.read()
    except PulseUnavailable:
        return None
    pulse = Pulse.from_mapping(reading.as_pulse())
    now = archive.clock.now()
    old = dead["receipt"]["statement"]
    if pulse.to_mapping() == old["freshness_pulse"]:
        return None            # the same pulse would give the same nonce and seed (the nonce rule); the next pass sees a newer block
    with archive.ledger.lock:
        position = archive.ledger.next_position()
        nu, phi = vrf_nonce(archive.keys.seed_secret, nonce_context(old["id"], old["package_hash"], archive.keys.key_id, pulse.to_mapping()))
        try:
            index, link = archive.keys.next_chain_link()
        except ChainExhausted:
            return None        # the chain is used up: the replacement waits for the operator's rotation, like a new deposit would
        receipt = Receipt.build(
            archive=archive.name, id=old["id"], package_hash=old["package_hash"], group_hashes=tuple(old["group_hashes"]), arrival_unix=now,
            uploader=old["uploader"], identity_assurance=old["identity_assurance"], predecessor=old["predecessor"],
            protocol_context=archive.protocol_context(), tool_build=ToolBuild(old["tool_build"][0], old["tool_build"][1]),
            ledger_position=position, freshness_pulse=pulse, nonce=nu.hex(), seed_proof=phi.hex(), seed=seed_from_nonce(nu, link),
            supersedes=[dead["receipt_hash"], dead["proof"]["confirmed_time"]], closure_hash=old["closure_hash"],
            chain_index=index, chain_link=None if link is None else link.hex(),
            ceilings=old.get("ceilings"),                              # the deposit keeps the ceilings it was accepted under
        )
        signed = archive.keys.sign(dict(receipt.mapping))
        record = records.deposit_record(
            receipt=signed.to_mapping(), receipt_hash=signed.document_hash(), statement_hash=signed.statement_hash(),
            deposit_id=old["id"], predecessor=old["predecessor"], predecessor_known_here=dead["predecessor_known_here"],
            package_hash=old["package_hash"], closure_hash=old["closure_hash"], uploader=old["uploader"],
            identity_assurance=old["identity_assurance"], tool_build=list(old["tool_build"]), data_paths=dead["data_paths"],
            pulse_block_time=reading.block_time, pulse_tip_height=reading.tip_height, ledger_position=position, arrival_unix=now,
            restricted=dead.get("restricted", False), held=dead.get("held"), supersedes_receipt_hash=dead["receipt_hash"],
            container_digest=dead.get("container_digest"),
        )
        note = archive.worklog.begin("reissue", {"receipt_hash": record["receipt_hash"], "id": old["id"], "predecessor": old["predecessor"],
                                                 "supersedes": dead["receipt_hash"], "cause": cause})
        archive.deposits.put(record["receipt_hash"], record)
        archive.index_deposit(old["id"], old["predecessor"], record["receipt_hash"])
        archive.ledger.append("D", signed, now)
        record["durable"] = True
        archive.deposits.put(record["receipt_hash"], record)
        dead["superseded_by"] = record["receipt_hash"]
        dead["superseded_cause"] = cause
        archive.deposits.put(dead["receipt_hash"], dead)
        archive.worklog.finish(note)
    stamp_receipt(archive, record)
    return record


def _unpacked(packed: bytes, ceilings: Ceilings) -> dict[str, bytes]:
    if len(packed) > ceilings.size_bytes:
        raise DepositRefused(f"the packed replication dataset is larger than this archive's size ceiling of {ceilings.size_bytes} bytes")
    try:
        files = unpack(packed)
    except PackError as exc:
        raise DepositRefused(f"the upload is not a packed replication dataset: {exc}") from exc
    if constants.CAPSULE_PATH not in files:
        raise DepositRefused(f"the deposit carries no environment capsule ({constants.CAPSULE_PATH})")
    if not partition(files, []).code:
        raise DepositRefused("the deposit carries no code file")
    return files


def _check_declarations(files: dict[str, bytes]) -> None:
    """The declaration file parses; held files (paper S3.5) are declared with the second salt
    file's hash and lie outside P*: nothing under the dependency root is deposited."""
    try:
        declarations(files)
        held_salt_hash(files)
    except DeclarationError as exc:
        raise DepositRefused(str(exc)) from exc
    inside = sorted(p for p in files if p.startswith(constants.DEPENDENCY_ROOT))
    if inside:
        raise DepositRefused(f"the deposit holds files under the dependency root, which declared files occupy at run time: {inside[:3]}")


def _container_image(archive: "Archive", files: dict[str, bytes]) -> str | None:
    """The container image the capsule names (paper S2.1), which the archive must already hold
    (refusal vi: the image kappa names is neither deposited nor declared); None for a run on a machine."""
    try:
        capsule = json.loads(files[constants.CAPSULE_PATH])
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DepositRefused(f"the environment capsule is not valid JSON: {exc}") from exc
    digest = capsule.get("container_digest") if isinstance(capsule, dict) else None
    if digest is None:
        return None
    image_id = normalized_image_id(str(digest))
    if image_id is None:
        raise DepositRefused(f"the environment capsule names a container image in a form the rules do not know: {digest!r}")
    if not archive.images.has(image_id):
        raise DepositRefused(f"(vi) the environment capsule names the container image {image_id}, which this archive does not hold; "
                             "deposit the image first (certify deposit sends it before the files), or, where the image's license forbids "
                             "depositing it, close again without --image: the capsule's exact versions are then the list of what to install (paper S2.1)")
    return image_id


def _check_predecessor(archive: "Archive", predecessor: str | None, uploader: str) -> bool:
    """A predecessor held here must belong to the same uploader; one held elsewhere is an
    unresolved link the landing page shows as unconfirmed (paper 3.4)."""
    if predecessor is None:
        return False
    earlier = archive.deposits_with_id(predecessor)
    if not earlier:
        return False
    if any(record["uploader"] != uploader for record in earlier):
        raise DepositRefused("the declared predecessor belongs to another uploader")
    return True


def _check_ceilings_and_packed_folders(files: dict[str, bytes], ceilings: Ceilings) -> None:
    """Refuse a P* larger than this archive's size ceiling or with more entries than its entry
    ceiling (rulebook.ceilings; the archive's own since 8 December 2026), or one whose packed-folder
    list breaks the rules of paper S2.1 (paper S8, "Draft until the certificate is linked")."""
    try:
        folders = packed_folders(files)
    except PackedListError as exc:
        raise DepositRefused(f"the packed-folder list breaks a rule: {exc}") from exc
    entries, size = entry_count(files, folders), sum(len(b) for b in files.values())
    if size > ceilings.size_bytes:
        raise DepositRefused(f"the closed copy is {size} bytes, above this archive's size ceiling of {ceilings.size_bytes}")
    if entries > ceilings.entries:
        raise DepositRefused(f"the closed copy has {entries} entries, above this archive's entry ceiling of {ceilings.entries} (pack large folders)")


def _partition(files: dict[str, bytes]) -> Partition:
    """The four groups (paper 2.1): code by extension; data as the dependency audit finds the
    scripts read it; the capsule alone as the environment; everything else as other inputs."""
    groups = partition(files, audit(files).data_paths)
    assert groups.data is not None and groups.inputs is not None
    return groups


def _checked_closure_report(report_bytes: bytes, package_hash: str) -> str:
    try:
        report = json.loads(report_bytes)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DepositRefused(f"the closure report is not valid JSON: {exc}") from exc
    if not isinstance(report, dict):
        raise DepositRefused("the closure report is not a JSON object")
    problems = problems_with_report(report, package_hash)
    if problems:
        raise DepositRefused("the closure report does not fit the deposit: " + "; ".join(problems))
    return sha256_hex(report_bytes)


