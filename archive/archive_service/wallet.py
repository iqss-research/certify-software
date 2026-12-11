"""The archive's own Bitcoin wallet (paper S3.1, the attestation deadline): one key, held under
the state folder's keys/ beside the signing keys, that pays for the archive's own transaction
when twelve hours pass with no block recording a receipt's hash.

    <state>/keys/wallet.signet.key     the key for the signet test network (trials)
    <state>/keys/wallet.mainnet.key    the key for Bitcoin itself (a funded wallet is the operator's decision)

The key is 32 random bytes, made on first use, written with owner-only permission and never
printed; what an operator funds is its address, a native segwit pay-to-witness-public-key-hash
address (bc1q… on Bitcoin, tb1q… on signet). A transaction spends the wallet's coins back to its
own address, carries the 32-byte digest in an OP_RETURN output (the standard way to write data
into a block, 32 bytes being within what the network relays), pays the fee asked, and marks its
inputs replaceable (BIP 125), so that a transaction that lags can be replaced by one spending
the same coins at a higher fee. Nothing here touches the network: the attestor (attest.py) reads
the coins and the fee rate from the explorer and broadcasts what this module signs.
"""

from __future__ import annotations

import math
import secrets
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from bitcoin import segwit_addr
from bitcoin.core import CMutableTransaction, CMutableTxIn, CMutableTxOut, COutPoint, CScriptWitness, CTxInWitness, CTxWitness, Hash160, b2lx, lx
from bitcoin.core.script import (OP_0, OP_CHECKSIG, OP_DUP, OP_EQUALVERIFY, OP_HASH160, OP_RETURN, SIGHASH_ALL, SIGVERSION_WITNESS_V0, CScript,
                                 SignatureHash)
from bitcoin.wallet import CKey

from .keys import write_private

NETWORKS = {"mainnet": "bc", "signet": "tb"}                                      # each known network and its address prefix
KEY_FILES = {"mainnet": "wallet.mainnet.key", "signet": "wallet.signet.key"}
DUST_LIMIT_SATS = 294                 # the smallest change output the network relays for this kind of address
MIN_FEE_RATE = 1.0                    # satoshis per virtual byte: the network's floor
REPLACEABLE_SEQUENCE = 0xFFFFFFFD     # the input sequence that says a replacement may follow (BIP 125)
MAX_COINS_PER_TRANSACTION = 20        # the largest coins first; keeps the transaction, its fee and its proof small
ONE_INPUT_VSIZE = 153                 # a one-input transaction of this shape, for the amount an empty wallet needs


class WalletError(Exception):
    """The wallet cannot do what was asked."""


class WalletEmpty(WalletError):
    """The wallet holds too little for a transaction; the message names the address and the amount."""

    def __init__(self, address: str, needed_sats: int, held_sats: int, fee_rate: float):
        self.address, self.needed_sats, self.held_sats, self.fee_rate = address, needed_sats, held_sats, fee_rate
        super().__init__(f"the archive's wallet at {address} holds {held_sats} satoshis confirmed; one attestation needs about "
                         f"{needed_sats} satoshis at the fee rate now ({fee_rate:.1f} sat/vB: the fee plus the smallest change output)")


@dataclass(frozen=True)
class Coin:
    """An unspent output of the wallet's address, as the explorer lists it."""
    txid: str
    vout: int
    value: int            # satoshis
    confirmed: bool


@dataclass(frozen=True)
class Transaction:
    """A signed transaction committing one digest."""
    txid: str
    raw: bytes            # with its witness: what is broadcast
    stripped: bytes       # without it: what the id hashes, and what a timestamp proof climbs through
    fee_sats: int
    fee_rate: float       # satoshis per virtual byte, as paid
    vsize: int
    coins: tuple[Coin, ...]


def needed_sats(fee_rate: float) -> int:
    """What an empty wallet needs for one attestation: a one-input transaction's fee plus the smallest change."""
    return math.ceil(ONE_INPUT_VSIZE * max(fee_rate, MIN_FEE_RATE)) + DUST_LIMIT_SATS


class Wallet:
    """The key of one network under a keys folder, made on first use."""

    def __init__(self, keys_folder: Path, network: str):
        if network not in NETWORKS:
            raise WalletError(f"unknown network {network!r}; the wallet knows {', '.join(NETWORKS)}")
        self.network = network
        self.path = Path(keys_folder) / KEY_FILES[network]
        self._key = CKey(self._secret(), compressed=True)

    def _secret(self) -> bytes:
        if not self.path.exists():
            write_private(self.path, secrets.token_bytes(32).hex().encode("ascii") + b"\n")
        try:
            secret = bytes.fromhex(self.path.read_text().strip())
        except (OSError, ValueError) as exc:
            raise WalletError(f"the wallet key cannot be read from {self.path}: {exc}") from exc
        if len(secret) != 32:
            raise WalletError(f"{self.path} does not hold a 32-byte key")
        return secret

    @property
    def public_key(self) -> bytes:
        return bytes(self._key.pub)

    @property
    def key_hash(self) -> bytes:
        return Hash160(self.public_key)

    @property
    def address(self) -> str:
        return segwit_addr.encode(NETWORKS[self.network], 0, self.key_hash)

    @property
    def script_pubkey(self) -> CScript:
        return CScript([OP_0, self.key_hash])

    def commit(self, digest: bytes, coins: Sequence[Coin], fee_rate: float) -> Transaction:
        """A signed transaction committing the digest: the coins given (the largest first, at most
        MAX_COINS_PER_TRANSACTION) spent back to this wallet less the fee at `fee_rate` (satoshis per
        virtual byte, at least the floor), the digest in an OP_RETURN output, every input replaceable.
        WalletEmpty when the coins do not cover the fee and the smallest change output."""
        if len(digest) != 32:
            raise WalletError("a commitment is 32 bytes")
        rate = max(float(fee_rate), MIN_FEE_RATE)
        chosen = tuple(sorted(coins, key=lambda c: c.value, reverse=True)[:MAX_COINS_PER_TRANSACTION])
        total = sum(c.value for c in chosen)
        if not chosen or total < needed_sats(rate):
            raise WalletEmpty(self.address, needed_sats(rate), total, rate)
        fee = 0
        for _ in range(6):                                 # a signature's length can move the size by a byte: settle the fee on the
            tx = self._signed(digest, chosen, total - fee)  # transaction returned, never on an earlier signing
            vsize = _vsize(tx)
            needed = math.ceil(vsize * rate)
            if needed <= fee:
                break
            fee = needed
        if total - fee < DUST_LIMIT_SATS:
            raise WalletEmpty(self.address, fee + DUST_LIMIT_SATS, total, rate)
        return Transaction(b2lx(tx.GetTxid()), tx.serialize(), tx.serialize(params={"include_witness": False}), fee, fee / vsize, vsize, chosen)

    def _signed(self, digest: bytes, coins: Sequence[Coin], change: int) -> CMutableTransaction:
        inputs = [CMutableTxIn(COutPoint(lx(coin.txid), coin.vout), nSequence=REPLACEABLE_SEQUENCE) for coin in coins]
        outputs = [CMutableTxOut(0, CScript([OP_RETURN, digest])), CMutableTxOut(change, self.script_pubkey)]
        tx = CMutableTransaction(inputs, outputs, nLockTime=0, nVersion=2)
        code = CScript([OP_DUP, OP_HASH160, self.key_hash, OP_EQUALVERIFY, OP_CHECKSIG])      # what a segwit v0 key-hash input signs over
        witnesses = []
        for index, coin in enumerate(coins):
            sighash = SignatureHash(code, tx, index, SIGHASH_ALL, amount=coin.value, sigversion=SIGVERSION_WITNESS_V0)
            witnesses.append(CTxInWitness(CScriptWitness([self._key.sign(sighash) + bytes([SIGHASH_ALL]), self.public_key])))
        tx.wit = CTxWitness(witnesses)
        return tx


def _vsize(tx: CMutableTransaction) -> int:
    """The transaction's size as the fee counts it: three quarters of the witness is free."""
    stripped = len(tx.serialize(params={"include_witness": False}))
    return math.ceil((3 * stripped + len(tx.serialize())) / 4)
