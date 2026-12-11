"""The archive's keys (paper S7.2 and S8, "Keys and the trust root").

One signing key pair, since the double signatures of December 2026 an Ed25519 key and an
ML-DSA-87 key under one key id (the supplement's revision of 4 December 2026, after the NSA's post-quantum
guidance; signatures.py), and one seed key pair for the verifiable random function (RFC 9381; an
Ed25519 key pair serves, by that suite's own rule), drawn from a cryptographically secure
generator when the service first starts and again at each rotation; all stay on the device that
holds them. A root key, kept offline in production, signs only key-log entries; it too is a pair.
Private halves are written with owner-only permission and never inside the repository tree.

Every version-1 key has all of its parts from the day it is made: the Ed25519 key, the ML-DSA-87
key, the seed key, and (seedchain.py; paper S7.2, December 2026) the one-way chain's secret last
link with the counter of the next link to hand out. A key's halves are fixed for its life, because
the key log names them per key id, and a half added later would hold every document the key signed
earlier to a signature it does not carry (found 4 December 2026); no part is ever
made after the fact. A keys folder or a root folder that lacks a part is from before version 1 (the
beta archive, whose keys carried Ed25519 alone) and is refused: the production archive starts fresh,
with keys that carry both halves from their first key-log entry (8 December
2026), and `generate_root_key` makes such a root for it.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey, MLDSA87PublicKey
from rulebook import constants
from rulebook.objects import SignedStatement
from rulebook.signatures import (
    ArchiveKey,
    SigningPair,
    generate_mldsa_private_key,
    generate_private_key,
    key_id,
    load_mldsa_private_key,
    load_private_key,
    mldsa_public_key_hex,
    private_key_to_pem,
)

from .seedchain import CHAIN_FILE, COUNTER_FILE, SeedChain

SIGNING_KEY_FILE = "signing.key.pem"
SIGNING_MLDSA_KEY_FILE = "signing.mldsa.key.pem"
SEED_KEY_FILE = "seed.key.pem"
ROOT_KEY_FILE = "root.key.pem"
ROOT_MLDSA_KEY_FILE = "root.mldsa.key.pem"
ROOT_PUBLIC_FILE = "root.pub.pem"
IGNORED_STATE_FOLDER = "state"        # the one folder name .gitignore keeps out of the repository


class KeyStorageError(Exception):
    """A key that cannot be written where asked, or read from where expected."""


@dataclass(frozen=True)
class SigningKeys:
    private: Ed25519PrivateKey
    seed_private: Ed25519PrivateKey          # k_seed,priv: used for the seed proofs and nothing else
    mldsa_private: MLDSA87PrivateKey         # the ML-DSA-87 half beside the Ed25519 key under the same key id
    seed_chain: SeedChain                    # the one-way chain beside the seed key (December 2026)

    @property
    def public(self) -> Ed25519PublicKey:
        return self.private.public_key()

    @property
    def key_id(self) -> str:
        return key_id(self.public)

    @property
    def mldsa_public(self) -> MLDSA87PublicKey:
        return self.mldsa_private.public_key()

    @property
    def mldsa_public_hex(self) -> str:
        """The ML-DSA-87 public key as the key log spells it: its 2,592 raw bytes in lowercase hex."""
        return mldsa_public_key_hex(self.mldsa_public)

    @property
    def pair(self) -> SigningPair:
        return SigningPair(self.private, self.mldsa_private)

    @property
    def public_key_file(self) -> ArchiveKey:
        """Both public keys as the archive serves them (/pubkey) and as a reader pins them."""
        return self.pair.public

    def sign(self, statement) -> SignedStatement:
        """The statement with both signatures over enc(statement)."""
        return SignedStatement.signed(statement, self.pair)

    @property
    def seed_secret(self) -> bytes:
        """The 32-byte secret key the verifiable random function takes."""
        return self.seed_private.private_bytes_raw()

    @property
    def seed_public_hex(self) -> str:
        """k_seed,pub as the key log spells it: the 32-byte point in lowercase hex."""
        return self.seed_private.public_key().public_bytes_raw().hex()

    @property
    def seed_chain_anchor_hex(self) -> str:
        """chi_0 of the one-way chain as the key log spells it."""
        return self.seed_chain.anchor_hex

    def next_chain_link(self) -> tuple[int, bytes]:
        """The next link of the chain with its index, consumed now. ChainExhausted when every link
        has been used."""
        return self.seed_chain.next_link()


def generate_signing_keys(chain_length: int = constants.SEED_CHAIN_LENGTH) -> SigningKeys:
    """Fresh keys: Ed25519, the seed key, the ML-DSA-87 half, and a one-way chain of the protocol's
    length (a shorter one only in tests, whose rule does not depend on the length)."""
    return SigningKeys(generate_private_key(), generate_private_key(), generate_mldsa_private_key(), SeedChain.generate(chain_length))


def generate_root_key() -> SigningPair:
    return SigningPair.generate()


def refuse_inside_repository(folder: Path) -> None:
    """Keys may live outside any git repository, or under a folder named `state`, which the
    repository's .gitignore excludes. Anywhere else inside a repository is refused."""
    folder = folder.resolve()
    if IGNORED_STATE_FOLDER in folder.parts:
        return
    for ancestor in (folder, *folder.parents):
        if (ancestor / ".git").exists():
            raise KeyStorageError(f"{folder} is inside the repository {ancestor}; keys must live outside it or under a state/ folder")


def write_private(path: Path, data: bytes) -> None:
    """A private file: created with owner-only permission, never overwritten (the wallet's key too, wallet.py)."""
    if path.exists():
        raise KeyStorageError(f"{path} already exists; keys are never overwritten")
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())


def save_signing_keys(folder: Path, keys: SigningKeys) -> None:
    refuse_inside_repository(folder)
    write_private(folder / SIGNING_KEY_FILE, private_key_to_pem(keys.private))
    write_private(folder / SEED_KEY_FILE, private_key_to_pem(keys.seed_private))
    write_private(folder / SIGNING_MLDSA_KEY_FILE, private_key_to_pem(keys.mldsa_private))
    write_private(folder / CHAIN_FILE, keys.seed_chain.secret_json())
    write_private(folder / COUNTER_FILE, f"{keys.seed_chain.next_index}\n".encode("ascii"))
    keys.seed_chain.folder = folder


BEFORE_VERSION_1 = ("a keys folder from before version 1, which no part is ever added to after the fact; a version-1 "
                    "archive starts fresh with keys that carry every part (the module note)")


def load_signing_keys(folder: Path) -> SigningKeys:
    """The keys of the folder, every part required: the signing key, the seed key, the ML-DSA-87 key
    and the one-way chain. A folder lacking one is from before version 1 and is refused."""
    try:
        private = load_private_key((folder / SIGNING_KEY_FILE).read_bytes())
    except OSError as exc:
        raise KeyStorageError(f"the signing keys are not in {folder}: {exc}") from exc
    if not (folder / SEED_KEY_FILE).exists():
        raise KeyStorageError(f"{folder} holds no seed key ({SEED_KEY_FILE}): {BEFORE_VERSION_1}")
    try:
        seed_private = load_private_key((folder / SEED_KEY_FILE).read_bytes())
    except OSError as exc:
        raise KeyStorageError(f"the seed key cannot be read from {folder}: {exc}") from exc
    return SigningKeys(private, seed_private, _required_mldsa(folder, SIGNING_MLDSA_KEY_FILE), _required_chain(folder))


def _required_chain(folder: Path) -> SeedChain:
    """The one-way chain of a keys folder, derived from its stored last link, with its counter."""
    path = folder / CHAIN_FILE
    if not path.exists():
        raise KeyStorageError(f"{folder} holds no one-way chain ({CHAIN_FILE}): {BEFORE_VERSION_1}")
    counter = folder / COUNTER_FILE
    try:
        secret = json.loads(path.read_bytes())
        next_index = int(counter.read_text().strip()) if counter.exists() else None     # None: the service derives it from the receipts
        return SeedChain(bytes.fromhex(secret["last_link"]), int(secret["length"]), folder=folder, next_index=next_index)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise KeyStorageError(f"the one-way chain cannot be read from {folder}: its secret file and its counter, as saved ({exc})") from exc


def _required_mldsa(folder: Path, name: str) -> MLDSA87PrivateKey:
    """The ML-DSA-87 private key of a keys folder or a root folder; a folder without one is from
    before version 1 and is refused (the module note says why none is made after the fact)."""
    path = folder / name
    if not path.exists():
        raise KeyStorageError(f"{folder} holds no ML-DSA-87 key ({name}): {BEFORE_VERSION_1}")
    try:
        return load_mldsa_private_key(path.read_bytes())
    except OSError as exc:
        raise KeyStorageError(f"the ML-DSA-87 key cannot be read from {folder}: {exc}") from exc


def save_root_key(folder: Path, root: SigningPair) -> None:
    refuse_inside_repository(folder)
    write_private(folder / ROOT_KEY_FILE, private_key_to_pem(root.ed25519))
    write_private(folder / ROOT_MLDSA_KEY_FILE, private_key_to_pem(root.mldsa))
    (folder / ROOT_PUBLIC_FILE).write_bytes(root.public.pem)


def load_root_private(folder: Path) -> SigningPair:
    """The root's private keys as the folder holds them: Ed25519 and ML-DSA-87, both required. A
    root folder without its ML-DSA-87 key is from before version 1 (the beta's root) and is refused;
    a root's halves never change (the module note says why)."""
    try:
        ed25519 = load_private_key((folder / ROOT_KEY_FILE).read_bytes())
    except OSError as exc:
        raise KeyStorageError(f"the root key is not in {folder}: {exc}") from exc
    return SigningPair(ed25519, _required_mldsa(folder, ROOT_MLDSA_KEY_FILE))


def load_root_public(folder: Path) -> ArchiveKey:
    try:
        return ArchiveKey.from_file(folder / ROOT_PUBLIC_FILE)
    except OSError as exc:
        raise KeyStorageError(f"the root public key is not in {folder}: {exc}") from exc
