"""The archive's own attestation at the deadline (paper S3.1; S8, "Draft until the certificate is
linked"): twelve hours after a receipt is issued with no Bitcoin block yet recording its hash, the
archive broadcasts a transaction of its own, or a purchased one, and watches it. This module names
that duty. A real attestor needs a funded wallet, which is the operator's to provide (6 October
2026); until one exists the later pass records the receipt as overdue, and tests use the
stand-in."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Protocol


class Attestor(Protocol):
    def attest(self, digest: bytes) -> str:
        """Commit the digest to the public record; returns a reference, such as a transaction id."""


class StandInAttestor:
    """Records what it was asked to attest; for tests and local trials."""

    def __init__(self) -> None:
        self.requests: list[bytes] = []

    def attest(self, digest: bytes) -> str:
        self.requests.append(digest)
        return "stand-in:" + digest.hex()[:16]


def attestor_from_config(config: Mapping[str, Any]) -> Attestor | None:
    """The attestor the config names: none (the default: overdue receipts are recorded and the
    operator told) or stand_in. A real one is not built yet."""
    kind = config.get("kind", "none")
    if kind == "none":
        return None
    if kind == "stand_in":
        return StandInAttestor()
    raise ValueError(f"unknown attestor kind {kind!r}; this version knows 'none' and 'stand_in'")
