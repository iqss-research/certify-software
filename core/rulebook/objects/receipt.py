"""D, the archive's signed receipt for one deposit (paper 3.1; Appendix C; schema-v1/fields/receipt.json)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .. import constants
from ..ceilings import Ceilings, CeilingsError
from ..hashing import is_hex64
from .pieces import Pulse, ToolBuild, validate_protocol_context
from .validation import ValidationError, as_object, field_of, hex64, hex_bytes, integer, is_int, listing, no_extra, no_floats, text
from .validation import seed as seed_field
from ..seeds import NONCE_LENGTHS, PROOF_LENGTH

RECEIPT_FIELDS = (
    "statement_type", "archive", "id", "package_hash", "group_hashes", "arrival_unix", "uploader", "identity_assurance",
    "predecessor", "protocol_context", "tool_build", "ledger_position", "freshness_pulse", "nonce", "seed_proof", "seed", "supersedes",
    "closure_hash", "chain_index", "chain_link", "ceilings",
)


@dataclass(frozen=True)
class Receipt:
    mapping: Mapping[str, Any]

    @classmethod
    def from_mapping(cls, m: object) -> "Receipt":
        where = "the receipt"
        m = as_object(m, where)
        no_extra(m, RECEIPT_FIELDS, where)
        text(m, "statement_type", where, choices=("deposit",))
        text(m, "archive", where)
        hex64(m, "id", where)
        hex64(m, "package_hash", where)
        _validate_group_hashes(listing(m, "group_hashes", where), where)
        integer(m, "arrival_unix", where)
        text(m, "uploader", where)
        text(m, "identity_assurance", where, choices=constants.IDENTITY_ASSURANCE)
        hex64(m, "predecessor", where, nullable=True)
        validate_protocol_context(field_of(m, "protocol_context", where), f"{where}'s protocol context")
        ToolBuild.from_pair(field_of(m, "tool_build", where), f"{where}'s tool build")
        integer(m, "ledger_position", where)
        Pulse.from_mapping(field_of(m, "freshness_pulse", where), f"{where}'s public random value")
        hex_bytes(m, "nonce", where, lengths=NONCE_LENGTHS)
        if "seed_proof" in m:                       # absent in receipts issued before 12 October 2026
            hex_bytes(m, "seed_proof", where, lengths=(PROOF_LENGTH,), nullable=True)
        _validate_chain_fields(m, where)
        _validate_ceilings(m, where)
        seed_field(m, where)
        _validate_supersedes(field_of(m, "supersedes", where), where)
        hex64(m, "closure_hash", where)
        no_floats(m, where)
        return cls(dict(m))

    @classmethod
    def build(cls, *, archive: str, id: str, package_hash: str, group_hashes: Sequence[str], arrival_unix: int, uploader: str,
              identity_assurance: str, predecessor: str | None, protocol_context: Mapping[str, Any], tool_build: ToolBuild,
              ledger_position: int, freshness_pulse: Pulse, nonce: str, seed: int, supersedes: Sequence[Any] | None,
              closure_hash: str, chain_index: int, chain_link: str, seed_proof: str | None = None,
              ceilings: Mapping[str, int] | None = None) -> "Receipt":
        """D from its parts, spelled as receipt.json says and validated on the way: the one place
        the receipt's key names are written down. Every version-1 receipt carries its chain index
        and link (the one-way chain, December 2026). The ceilings are the archive's three values
        applied to this deposit (8 December 2026); a receipt from before the field carries none."""
        mapping = {
            "statement_type": "deposit", "archive": archive, "id": id, "package_hash": package_hash,
            "group_hashes": list(group_hashes), "arrival_unix": arrival_unix, "uploader": uploader,
            "identity_assurance": identity_assurance, "predecessor": predecessor, "protocol_context": dict(protocol_context),
            "tool_build": tool_build.to_pair(), "ledger_position": ledger_position, "freshness_pulse": freshness_pulse.to_mapping(),
            "nonce": nonce, "seed_proof": seed_proof, "seed": seed, "supersedes": list(supersedes) if supersedes is not None else None,
            "closure_hash": closure_hash, "chain_index": chain_index, "chain_link": chain_link,
        }
        if ceilings is not None:
            mapping["ceilings"] = dict(ceilings)
        return cls.from_mapping(mapping)

    def __getitem__(self, key: str) -> Any:
        return self.mapping[key]

    @property
    def group_hashes(self) -> tuple[str, str, str, str]:
        h_c, h_d, h_u, h_e = self.mapping["group_hashes"]
        return (h_c, h_d, h_u, h_e)

    @property
    def seed_proof(self) -> str | None:
        return self.mapping.get("seed_proof")

    @property
    def chain_index(self) -> int:
        """l, the receipt's index in its key's one-way chain; None for a receipt under a key without one."""
        return self.mapping["chain_index"]

    @property
    def chain_link(self) -> str:
        """chi_l, the link the seed took, 32 raw bytes as hex."""
        return self.mapping["chain_link"]

    @property
    def ceilings(self) -> Mapping[str, int] | None:
        """The archive's size, entry and blob ceilings applied to this deposit; None for a receipt
        from before the field (8 December 2026), which the former constants govern."""
        return self.mapping.get("ceilings")

    @property
    def pulse(self) -> Pulse:
        return Pulse.from_mapping(self.mapping["freshness_pulse"])

    @property
    def protocol_version(self) -> str:
        return self.mapping["protocol_context"]["version"]

    @property
    def schema(self) -> str | None:
        return self.mapping["protocol_context"]["schema"]

    @property
    def key_id(self) -> str:
        return self.mapping["protocol_context"]["key_id"]


def _validate_chain_fields(m: Mapping[str, Any], where: str) -> None:
    """The chain index l and the link chi_l (the one-way chain, December 2026): every version-1
    receipt carries both, since every version-1 key has a chain from its first entry."""
    index = integer(m, "chain_index", where, minimum=1)
    hex64(m, "chain_link", where)
    if index > constants.SEED_CHAIN_LENGTH:
        raise ValidationError(f"{where}: chain_index {index} is beyond the chain's length {constants.SEED_CHAIN_LENGTH}")


def _validate_ceilings(m: Mapping[str, Any], where: str) -> None:
    """The archive's three ceilings, when the receipt names them (8 December 2026): an object of
    three positive integers under size_bytes, entries and blob_bytes, nothing else."""
    if "ceilings" not in m:
        return
    try:
        Ceilings.from_mapping(m["ceilings"], where=f"{where}'s ceilings")
    except CeilingsError as exc:
        raise ValidationError(str(exc)) from exc


def _validate_group_hashes(hashes: list[Any], where: str) -> None:
    """[h_c, h_d, h_u, h_e], four 64-character hashes in that order."""
    if len(hashes) != 4 or not all(is_hex64(h) for h in hashes):
        raise ValidationError(f"{where}: group_hashes is not four 64-character hashes")


def _validate_supersedes(value: object, where: str) -> None:
    """Null, or for a receipt reissued for cause the pair [ledger document hash of the dead
    receipt, its confirmed time] (receipt.json supersedes); the time is null for a receipt the
    archive abandoned at the attestation deadline, when no block had yet recorded it (DRAFT
    spelling, 2026-12-11)."""
    if value is None:
        return
    if not isinstance(value, list) or len(value) != 2 or not is_hex64(value[0]) or not _confirmed_time_or_null(value[1]):
        raise ValidationError(f"{where}: supersedes is neither null nor [document hash, confirmed time or null]")


def _confirmed_time_or_null(value: object) -> bool:
    return value is None or (is_int(value) and value >= 0)
