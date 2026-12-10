"""Which key verifies which signature: the trust anchors a reader pins, and the key log (paper
S4.1, findings 6, 7 and 10; S7.2; S8, "Operator change and the key log").

A reader pins one of two things away from the files being checked: the archive's root public
key, which signs the key log, or, as a shortcut, the archive's signing key itself. A key named
by a key id is taken from the bundle's key log only when that entry's own signature verifies
under the pinned root; a key that merely arrived with the files is never trusted on its own.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..bundle import Bundle, KeyLogEntryView
from ..report import Finding
from ..signatures import ArchiveKey, KeyFileError
from .context import short

ROOT_SOURCE = "the key log, signed by the pinned root"
PINNED_SOURCE = "the pinned archive key"
KEYLOG_TITLE = "Every key-log entry the bundle carries is signed by the pinned root"


@dataclass(frozen=True)
class TrustAnchors:
    """What the reader pinned: the root key, the signing key, or both."""
    archive_key: ArchiveKey | None = None
    root_key: ArchiveKey | None = None

    def __post_init__(self) -> None:
        if self.archive_key is None and self.root_key is None:
            raise ValueError("a reader pins the archive's root key or its signing key; neither was given")

    def describe(self) -> str:
        pinned = []
        if self.root_key is not None:
            pinned.append(f"root key {short(self.root_key.key_id)}")
        if self.archive_key is not None:
            pinned.append(f"archive key {short(self.archive_key.key_id)}")
        return " and ".join(pinned)


@dataclass(frozen=True)
class NamedKey:
    """The key a key id resolved to, and where it came from."""
    key: ArchiveKey
    source: str


def entries_under_root(bundle: Bundle, root: ArchiveKey) -> dict[str, KeyLogEntryView]:
    """The bundle's key-log entries whose signature verifies under the pinned root, the newest
    per key id."""
    chosen: dict[str, KeyLogEntryView] = {}
    for entry in bundle.keylog_entries:
        if entry.root_key_id == root.key_id and root.verifies(entry.statement, entry.signatures, doubled=bundle.profile.signatures_doubled):
            current = chosen.get(entry.key_id)
            if current is None or entry.valid_from > current.valid_from:
                chosen[entry.key_id] = entry
    return chosen


def key_named(bundle: Bundle, key_id: str, anchors: TrustAnchors) -> NamedKey | None:
    """The key a signature's key id names, from the root-signed key log first, else the pinned
    archive key when its id is that one; None when nothing pinned answers to the id."""
    if anchors.root_key is not None:
        entry = entries_under_root(bundle, anchors.root_key).get(key_id)
        if entry is not None:
            try:
                return NamedKey(ArchiveKey.from_hex(entry.public_key, entry.mldsa_public_key), ROOT_SOURCE)
            except KeyFileError:
                return None
    if anchors.archive_key is not None and bundle.profile.archive_key_id(anchors.archive_key) == key_id:
        return NamedKey(anchors.archive_key, PINNED_SOURCE)
    return None


def half_key_note(bundle: Bundle, key: ArchiveKey, what: str) -> str:
    """Why a pinned key verifies nothing: it carries no ML-DSA-87 half, and version 1 holds every
    document to both signatures under both halves (signatures.py); empty when the key has both."""
    if key.has_both_halves or not bundle.profile.signatures_doubled:
        return ""
    return (f"; {what} carries the Ed25519 half alone, and version 1 verifies nothing under half a key "
            "(pin the key file with both halves, as the archive serves it)")


def no_key_reason(bundle: Bundle, key_id: str, anchors: TrustAnchors) -> str:
    reasons = []
    if anchors.root_key is not None:
        reasons.append(("no key-log entry for it in the bundle verifies under the pinned root"
                        if not entries_under_root(bundle, anchors.root_key) else "the root-signed key log has no entry for it")
                       + half_key_note(bundle, anchors.root_key, "the pinned root key"))
    if anchors.archive_key is not None:
        reasons.append(f"the pinned archive key's id is {short(bundle.profile.archive_key_id(anchors.archive_key))}")
    return f"no pinned key answers to key id {short(key_id)}: " + "; ".join(reasons)


def governing_entry(bundle: Bundle, key_id: str, anchors: TrustAnchors) -> tuple[KeyLogEntryView | None, str]:
    """The key-log entry to read a key's interval and recognized builds from: the root-verified
    one when a root is pinned, else the bundle's own copy, named as unverified."""
    if anchors.root_key is not None:
        return entries_under_root(bundle, anchors.root_key).get(key_id), ROOT_SOURCE
    return bundle.keylog_entry_for(key_id), "the bundle's key-log entry, not verified (no root pinned)"


def check_key_log(finding: Finding, code: str, bundle: Bundle, anchors: TrustAnchors) -> None:
    """One part: the bundle's key-log entries verify under the pinned root (unevaluated without a root)."""
    if anchors.root_key is None:
        finding.unevaluated(code, KEYLOG_TITLE, "no root key pinned; signatures were checked under the pinned archive key")
        return
    entries = bundle.keylog_entries
    if not entries:
        finding.failed(code, KEYLOG_TITLE, "the bundle carries no key-log entry")
        return
    bad = [e for e in entries if e.root_key_id != anchors.root_key.key_id
           or not anchors.root_key.verifies(e.statement, e.signatures, doubled=bundle.profile.signatures_doubled)]
    finding.check(not bad, code, KEYLOG_TITLE, f"{len(entries)} entr{'y' if len(entries) == 1 else 'ies'}",
                  f"{len(bad)} of {len(entries)} entries do not verify under the pinned root {short(anchors.root_key.key_id)}"
                  + half_key_note(bundle, anchors.root_key, "the pinned root key"))


def custodian_key_named(bundle: Bundle, key_id: str, anchors: TrustAnchors) -> NamedKey | None:
    """A secure facility's key, which only the root-signed key log can vouch for (paper S3.5):
    the public key the recognized-custodian list names for this key id, or None."""
    if anchors.root_key is None:
        return None
    for entry in entries_under_root(bundle, anchors.root_key).values():
        keys = entry.custodian_keys(key_id)
        if keys is not None:
            try:
                return NamedKey(ArchiveKey.from_hex(*keys), ROOT_SOURCE)
            except KeyFileError:
                return None
    return None
