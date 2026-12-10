"""The custodian statement: a secure facility's signed word that it ran findings 1 to 5 over the
held files of one certificate (paper S3.5; statement type `custody`). The archive verifies it under
the custodian key its key log lists before signing W, and finding 7 checks it again.

Fields (ours, DRAFT, until the schema names them): statement type, H_enc_rho, the custodian (name
and key id), the five findings each with its state and reason code, the date until which the
facility keeps the held files and the software environment, the signature time, and the protocol
context, whose key id is the custodian's.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .pieces import validate_protocol_context
from .validation import ValidationError, as_object, field_of, hex64, integer, listing, no_extra, no_floats, text

CUSTODY_FIELDS = ("statement_type", "H_enc_rho", "custodian", "findings", "retention_until", "signature_time", "protocol_context")
CUSTODIAN_FIELDS = ("name", "key_id")
FINDING_FIELDS = ("finding", "state", "reason")
FINDING_STATES = ("passed", "failed", "unevaluated")
FINDINGS_OVER_THE_FILES = (1, 2, 3, 4, 5)


@dataclass(frozen=True)
class CustodyStatement:
    mapping: Mapping[str, Any]

    @classmethod
    def from_mapping(cls, m: object) -> "CustodyStatement":
        where = "the custodian statement"
        m = as_object(m, where)
        no_extra(m, CUSTODY_FIELDS, where)
        text(m, "statement_type", where, choices=("custody",))
        hex64(m, "H_enc_rho", where)
        custodian = as_object(field_of(m, "custodian", where), f"{where}'s custodian")
        no_extra(custodian, CUSTODIAN_FIELDS, f"{where}'s custodian")
        text(custodian, "name", f"{where}'s custodian")
        key_id = hex64(custodian, "key_id", f"{where}'s custodian")
        _validate_findings(listing(m, "findings", where), where)
        integer(m, "retention_until", where)
        integer(m, "signature_time", where)
        context = validate_protocol_context(field_of(m, "protocol_context", where), f"{where}'s protocol context")
        if context["key_id"] != key_id:
            raise ValidationError(f"{where}: the protocol context's key id is not the custodian's")
        no_floats(m, where)
        return cls(dict(m))

    @classmethod
    def build(cls, *, H_enc_rho: str, custodian_name: str, custodian_key_id: str, findings: Sequence[Mapping[str, Any]],
              retention_until: int, signature_time: int, protocol_context: Mapping[str, Any]) -> "CustodyStatement":
        return cls.from_mapping({
            "statement_type": "custody", "H_enc_rho": H_enc_rho, "custodian": {"name": custodian_name, "key_id": custodian_key_id},
            "findings": [dict(f) for f in findings], "retention_until": retention_until, "signature_time": signature_time,
            "protocol_context": dict(protocol_context),
        })

    def __getitem__(self, key: str) -> Any:
        return self.mapping[key]

    @property
    def certificate_hash(self) -> str:
        return self.mapping["H_enc_rho"]

    @property
    def custodian_name(self) -> str:
        return self.mapping["custodian"]["name"]

    @property
    def key_id(self) -> str:
        return self.mapping["custodian"]["key_id"]

    @property
    def retention_until(self) -> int:
        return self.mapping["retention_until"]

    @property
    def failed_findings(self) -> list[int]:
        return [f["finding"] for f in self.mapping["findings"] if f["state"] == "failed"]


def custody_finding(number: int, state: str, reason: str) -> dict[str, Any]:
    """One entry of a custodian statement's findings list."""
    return {"finding": number, "state": state, "reason": reason}


def _validate_findings(findings: list[Any], where: str) -> None:
    seen: set[int] = set()
    for i, f in enumerate(findings):
        inner = f"{where}'s finding {i}"
        f = as_object(f, inner)
        no_extra(f, FINDING_FIELDS, inner)
        number = integer(f, "finding", inner, minimum=1)
        if number not in FINDINGS_OVER_THE_FILES:
            raise ValidationError(f"{inner}: a custodian reports findings 1 to 5 only, not {number}")
        text(f, "state", inner, choices=FINDING_STATES)
        text(f, "reason", inner)
        seen.add(number)
    if seen != set(FINDINGS_OVER_THE_FILES):
        raise ValidationError(f"{where}: the findings must be exactly 1 to 5, once each; got {sorted(seen)}")
