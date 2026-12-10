"""Signatures and key ids (paper A.2; signatures.md): Ed25519, and since version 1's double
signatures (the supplement's revision of 4 December 2026, after the NSA's post-quantum guidance; the
spellings DRAFT until signatures.md names them) ML-DSA-87 beside it.

The signed bytes are always enc(statement) exactly. A key id is H(k_pub) over the 32 raw bytes of
the Ed25519 public key (the key itself, not a PEM or DER container around it); the ML-DSA key
rides beside it under the same id, so nothing that references key ids changes.

Double signatures: every signed object carries two signatures over the same bytes, Ed25519 as
before and ML-DSA-87 (FIPS 204, pure, empty context: statement_type already separates object
kinds), and every key (the signing key, the root, a custodian's) carries both public halves. A
document verifies only when both signatures verify under both halves; a missing part fails (paper
S7.2, "Vrfy returns 1 exactly when both parts are valid"), so nobody can strip the post-quantum
signature and fall back to Ed25519 alone, and a key file without its ML-DSA-87 half verifies
nothing under version 1. There is no key from before: version 1 starts with keys that carry both
halves from their first key-log entry (8 December 2026 to start the
production archive fresh; the beta's single-signature keys and certificates are not version 1).
The one reader of single signatures is the profile of the earlier implementation's certificates
(bundle/layout_legacy.py), which verifies Ed25519 alone through `doubled=False`.

Verification criteria: signatures.md adopts ZIP 215 for Ed25519. This module verifies through the
`cryptography` library (OpenSSL underneath), whose treatment of the edge cases ZIP 215 names
(non-canonical point encodings, cofactored verification) is not pinned here: open until the schema's
conformance vectors exist (21 September 2026).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey, MLDSA87PublicKey

from .enc import enc
from .hashing import sha256_hex

SIGNATURE_BYTES = 64                 # an Ed25519 signature
MLDSA_PUBLIC_KEY_BYTES = 2592        # an ML-DSA-87 public key (FIPS 204)
MLDSA_SIGNATURE_BYTES = 4627         # an ML-DSA-87 signature
MLDSA_CONTEXT = b""                  # pure ML-DSA with the empty context string
SIGNATURE_NAMES = ("ed25519", "mldsa87")     # the signatures object's keys, in the order written (DRAFT)

_PEM_BLOCK = re.compile(rb"-----BEGIN PUBLIC KEY-----.*?-----END PUBLIC KEY-----\n?", re.DOTALL)


class KeyFileError(ValueError):
    """A key file or key value that cannot be read as a key of the expected kind."""


# ---- Ed25519 keys ---------------------------------------------------------------------------------

def generate_private_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def public_key_raw(public_key: Ed25519PublicKey) -> bytes:
    return public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def public_key_hex(public_key: Ed25519PublicKey) -> str:
    return public_key_raw(public_key).hex()


def public_key_from_hex(hex_key: str) -> Ed25519PublicKey:
    try:
        raw = bytes.fromhex(hex_key)
        if len(raw) != 32:
            raise ValueError
        return Ed25519PublicKey.from_public_bytes(raw)
    except (ValueError, TypeError) as exc:
        raise KeyFileError("a public key is 64 hexadecimal characters (32 bytes)") from exc


def _pem_public(key: Ed25519PublicKey | MLDSA87PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def public_key_to_pem(public_key: Ed25519PublicKey, mldsa_public_key: MLDSA87PublicKey | None = None) -> bytes:
    """The public key file: the Ed25519 key's PEM block, followed by the ML-DSA-87 key's when the
    key has one. A reader of either kind of file takes the blocks it knows."""
    pem = _pem_public(public_key)
    return pem if mldsa_public_key is None else pem + _pem_public(mldsa_public_key)


def private_key_to_pem(private_key: Ed25519PrivateKey | MLDSA87PrivateKey) -> bytes:
    return private_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


def load_public_keys(pem: bytes) -> tuple[Ed25519PublicKey, MLDSA87PublicKey | None]:
    """Every public-key block of a key file: the Ed25519 key (required) and the ML-DSA-87 key (when
    the file carries one). Any other key, or none, is refused."""
    blocks = _PEM_BLOCK.findall(pem)
    if not blocks:
        raise KeyFileError("the file is not a PEM public key")
    ed25519: Ed25519PublicKey | None = None
    mldsa: MLDSA87PublicKey | None = None
    for block in blocks:
        try:
            key = serialization.load_pem_public_key(block)
        except (ValueError, TypeError) as exc:
            raise KeyFileError("the file is not a PEM public key") from exc
        if isinstance(key, Ed25519PublicKey) and ed25519 is None:
            ed25519 = key
        elif isinstance(key, MLDSA87PublicKey) and mldsa is None:
            mldsa = key
        else:
            raise KeyFileError("the key file holds a key that is neither the Ed25519 key nor its ML-DSA-87 companion")
    if ed25519 is None:
        raise KeyFileError("the key is not an Ed25519 key")
    return ed25519, mldsa


def load_public_key(pem: bytes) -> Ed25519PublicKey:
    """The Ed25519 public key of a key file (the ML-DSA-87 companion, if any, left aside)."""
    return load_public_keys(pem)[0]


def load_private_key(pem: bytes) -> Ed25519PrivateKey:
    try:
        key = serialization.load_pem_private_key(pem, password=None)
    except (ValueError, TypeError) as exc:
        raise KeyFileError("the file is not an unencrypted PEM private key") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise KeyFileError("the key is not an Ed25519 key")
    return key


def key_id(public_key: Ed25519PublicKey) -> str:
    """H(k_pub): the SHA-256 of the 32 raw public-key bytes, as 64 lowercase hex."""
    return sha256_hex(public_key_raw(public_key))


# ---- ML-DSA-87 keys ------------------------------------------------------------------------------

def generate_mldsa_private_key() -> MLDSA87PrivateKey:
    return MLDSA87PrivateKey.generate()


def mldsa_public_key_raw(public_key: MLDSA87PublicKey) -> bytes:
    return public_key.public_bytes_raw()


def mldsa_public_key_hex(public_key: MLDSA87PublicKey) -> str:
    """The ML-DSA-87 public key as the key log spells it: its 2,592 raw bytes in lowercase hex."""
    return mldsa_public_key_raw(public_key).hex()


def mldsa_public_key_from_hex(hex_key: str) -> MLDSA87PublicKey:
    try:
        raw = bytes.fromhex(hex_key)
        if len(raw) != MLDSA_PUBLIC_KEY_BYTES:
            raise ValueError
        return MLDSA87PublicKey.from_public_bytes(raw)
    except (ValueError, TypeError) as exc:
        raise KeyFileError(f"an ML-DSA-87 public key is {2 * MLDSA_PUBLIC_KEY_BYTES} hexadecimal characters ({MLDSA_PUBLIC_KEY_BYTES} bytes)") from exc


def load_mldsa_private_key(pem: bytes) -> MLDSA87PrivateKey:
    try:
        key = serialization.load_pem_private_key(pem, password=None)
    except (ValueError, TypeError) as exc:
        raise KeyFileError("the file is not an unencrypted PEM private key") from exc
    if not isinstance(key, MLDSA87PrivateKey):
        raise KeyFileError("the key is not an ML-DSA-87 key")
    return key


# ---- signing and checking ---------------------------------------------------------------------------

def sign(private_key: Ed25519PrivateKey, message: bytes) -> bytes:
    return private_key.sign(message)


def verify(public_key: Ed25519PublicKey, message: bytes, signature: bytes) -> bool:
    if len(signature) != SIGNATURE_BYTES:
        return False
    try:
        public_key.verify(signature, message)
        return True
    except InvalidSignature:
        return False


def sign_statement(private_key: Ed25519PrivateKey, statement: Mapping[str, object]) -> str:
    """Sign enc(statement) with Ed25519; the signature as 128 lowercase hexadecimal characters."""
    return sign(private_key, enc(statement)).hex()


def verify_statement(public_key: Ed25519PublicKey, statement: Mapping[str, object], signature_hex: str) -> bool:
    try:
        signature = bytes.fromhex(signature_hex)
    except (ValueError, TypeError):
        return False
    return verify(public_key, enc(statement), signature)


def mldsa_sign(private_key: MLDSA87PrivateKey, message: bytes) -> bytes:
    return private_key.sign(message, context=MLDSA_CONTEXT)


def mldsa_verify(public_key: MLDSA87PublicKey, message: bytes, signature: bytes) -> bool:
    if len(signature) != MLDSA_SIGNATURE_BYTES:
        return False
    try:
        public_key.verify(signature, message, context=MLDSA_CONTEXT)
        return True
    except InvalidSignature:
        return False


def mldsa_sign_statement(private_key: MLDSA87PrivateKey, statement: Mapping[str, object]) -> str:
    """Sign enc(statement) with ML-DSA-87; the signature as 9,254 lowercase hexadecimal characters."""
    return mldsa_sign(private_key, enc(statement)).hex()


def mldsa_verify_statement(public_key: MLDSA87PublicKey, statement: Mapping[str, object], signature_hex: str) -> bool:
    try:
        signature = bytes.fromhex(signature_hex)
    except (ValueError, TypeError):
        return False
    return mldsa_verify(public_key, enc(statement), signature)


@dataclass(frozen=True)
class Signatures:
    """The signatures a document carries over its enc(statement): under version 1 both, Ed25519
    and ML-DSA-87; the earlier implementation's documents (layout_legacy) carry the first alone,
    which is why the second may be None here. A version-1 signer always makes both (SigningPair)."""
    ed25519: str
    mldsa87: str | None = None

    def to_mapping(self) -> dict[str, str]:
        """The `signatures` object of a signed document (DRAFT spelling)."""
        if self.mldsa87 is None:
            raise ValueError("a signatures object spells both signatures; this document carries Ed25519 alone")
        return {"ed25519": self.ed25519, "mldsa87": self.mldsa87}

    @property
    def doubled(self) -> bool:
        return self.mldsa87 is not None


@dataclass(frozen=True)
class SigningPair:
    """A signer's private keys: Ed25519 and ML-DSA-87, always both. The archive's signing key, its
    root key and a custodian's key are each such a pair."""
    ed25519: Ed25519PrivateKey
    mldsa: MLDSA87PrivateKey

    @classmethod
    def generate(cls) -> "SigningPair":
        return cls(generate_private_key(), generate_mldsa_private_key())

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self.ed25519.public_key()

    @property
    def mldsa_public(self) -> MLDSA87PublicKey:
        return self.mldsa.public_key()

    @property
    def key_id(self) -> str:
        return key_id(self.public_key)

    @property
    def mldsa_public_hex(self) -> str:
        return mldsa_public_key_hex(self.mldsa.public_key())

    @property
    def public(self) -> "ArchiveKey":
        return ArchiveKey.from_public_keys(self.public_key, self.mldsa_public)

    def sign(self, statement: Mapping[str, object]) -> Signatures:
        """Both signatures over enc(statement)."""
        return Signatures(sign_statement(self.ed25519, statement), mldsa_sign_statement(self.mldsa, statement))


# ---- the archive key as the reader pinned it ------------------------------------------------------------

@dataclass(frozen=True)
class ArchiveKey:
    """A signer's public key, kept together with the key file it was read from or would be written
    to: the Ed25519 key, and the ML-DSA-87 key beside it. A version-1 key carries both; a key file
    with the Ed25519 half alone (the earlier implementation's key files, or the beta archive's)
    still reads, and verifies nothing under version 1 (`verifies`).

    The file bytes are kept because the earlier implementation spelled its key id as the hash of
    the PEM text; the version-1 key id is `key_id`, over the raw Ed25519 key.
    """
    public_key: Ed25519PublicKey
    pem: bytes
    mldsa_public: MLDSA87PublicKey | None = None

    @classmethod
    def from_pem(cls, pem: bytes) -> "ArchiveKey":
        ed25519, mldsa = load_public_keys(pem)
        return cls(ed25519, pem, mldsa)

    @classmethod
    def from_file(cls, path: str | Path) -> "ArchiveKey":
        return cls.from_pem(Path(path).read_bytes())

    @classmethod
    def from_public_key(cls, public_key: Ed25519PublicKey) -> "ArchiveKey":
        """The Ed25519 half alone (32 raw bytes), given the one-block PEM text it would have: the
        earlier implementation's key files have this form; under version 1 such a key verifies nothing."""
        return cls(public_key, public_key_to_pem(public_key))

    @classmethod
    def from_public_keys(cls, public_key: Ed25519PublicKey, mldsa_public: MLDSA87PublicKey | None) -> "ArchiveKey":
        """A key as a key-log entry carries it: the Ed25519 key and the ML-DSA-87 key, given the key
        file they make together (a key with one half, for the earlier implementation's reader only)."""
        return cls(public_key, public_key_to_pem(public_key, mldsa_public), mldsa_public)

    @classmethod
    def from_hex(cls, public_key: str, mldsa_public_key: str | None = None) -> "ArchiveKey":
        return cls.from_public_keys(public_key_from_hex(public_key),
                                    None if mldsa_public_key is None else mldsa_public_key_from_hex(mldsa_public_key))

    @property
    def key_id(self) -> str:
        return key_id(self.public_key)

    @property
    def pem_text_hash(self) -> str:
        return sha256_hex(self.pem)

    @property
    def mldsa_public_hex(self) -> str | None:
        """The ML-DSA-87 half as the key log spells it, or None for a key that has none."""
        return None if self.mldsa_public is None else mldsa_public_key_hex(self.mldsa_public)

    @property
    def has_both_halves(self) -> bool:
        """Whether the key carries its ML-DSA-87 half, as every version-1 key does."""
        return self.mldsa_public is not None

    def verifies(self, statement: Mapping[str, object], signatures: Signatures | str, *, doubled: bool = True) -> bool:
        """Whether the signatures verify under this key. Under version 1 (`doubled`, the default)
        both signatures must be present and verify under both halves, so a key without its
        ML-DSA-87 half verifies nothing and a document with one signature fails (paper S7.2: a
        missing part fails). With `doubled=False`, the earlier implementation's profile
        (bundle/layout_legacy.py), the Ed25519 signature alone decides. A bare hexadecimal text is
        an Ed25519 signature alone."""
        if isinstance(signatures, str):
            signatures = Signatures(signatures)
        if not verify_statement(self.public_key, statement, signatures.ed25519):
            return False
        if not doubled:
            return True
        return (self.mldsa_public is not None and signatures.mldsa87 is not None
                and mldsa_verify_statement(self.mldsa_public, statement, signatures.mldsa87))
