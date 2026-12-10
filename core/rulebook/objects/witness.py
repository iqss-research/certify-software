"""W: the archive's later signature over H(enc(rho)) (paper 3.3.1; schema-v1/fields/witness.json).

The schema lists the witness's fields by name: statement type, H_enc_rho, the archive's identity,
the protocol context, the ledger position, the submitter, the signature time. Nothing rho holds
is restated.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from .pieces import validate_archive_identity, validate_protocol_context
from .validation import as_object, field_of, hex64, integer, no_extra, no_floats, text

WITNESS_FIELDS = ("statement_type", "H_enc_rho", "archive_identity", "protocol_context", "ledger_position", "submitter",
                  "signature_time")


@dataclass(frozen=True)
class Witness:
    mapping: Mapping[str, Any]

    @classmethod
    def from_mapping(cls, m: object) -> "Witness":
        where = "the witness"
        m = as_object(m, where)
        no_extra(m, WITNESS_FIELDS, where)
        text(m, "statement_type", where, choices=("witness",))
        hex64(m, "H_enc_rho", where)
        validate_archive_identity(field_of(m, "archive_identity", where), f"{where}'s archive identity")
        validate_protocol_context(field_of(m, "protocol_context", where), f"{where}'s protocol context")
        integer(m, "ledger_position", where)
        text(m, "submitter", where)
        integer(m, "signature_time", where)
        no_floats(m, where)
        return cls(dict(m))

    @classmethod
    def build(cls, *, H_enc_rho: str, archive_identity: Mapping[str, Any], protocol_context: Mapping[str, Any], ledger_position: int,
              submitter: str, signature_time: int) -> "Witness":
        """W from its parts, spelled as witness.json says and validated on the way."""
        return cls.from_mapping({
            "statement_type": "witness", "H_enc_rho": H_enc_rho, "archive_identity": dict(archive_identity),
            "protocol_context": dict(protocol_context), "ledger_position": ledger_position, "submitter": submitter,
            "signature_time": signature_time,
        })

    def __getitem__(self, key: str) -> Any:
        return self.mapping[key]

    @property
    def certificate_hash(self) -> str:
        return self.mapping["H_enc_rho"]

    @property
    def protocol_version(self) -> str:
        return self.mapping["protocol_context"]["version"]

    @property
    def schema(self) -> str | None:
        return self.mapping["protocol_context"]["schema"]

    @property
    def key_id(self) -> str:
        return self.mapping["protocol_context"]["key_id"]
