"""The archive's own attestation at the deadline (paper S3.1; S8, "Draft until the certificate is
linked"): twelve hours after a receipt is issued with no Bitcoin block yet recording its hash,
the archive records the hash in a transaction of its own, watches it until it confirms, raising
the fee if it lags, and builds the proof from the block.

Three attestors: none (the default: at the deadline the archive starts over, reissuing the
receipt under a new seed, later_pass.py), a stand-in the tests control, and `bitcoin`, which
pays instead of starting over, spending from the archive's own wallet
(wallet.py) through an Esplora-style explorer, on Bitcoin itself or on the signet test network.
The later pass (later_pass.py) asks `attest` at the deadline, `status` at every pass after,
`bump` when the transaction has waited longer than the configured time, and `proof` once a
block holds it; the proof is grafted into the receipt's stored proof (timestamps.graft).

The explorer is trusted for nothing it can be checked on: the transaction's bytes must hash to
the id, the Merkle path must reach the Merkle root of a header that hashes to the block's
hash (the stored header chain's when it reaches the height), and the broadcast must answer with
the id of what was sent.
"""

from __future__ import annotations

import json
import math
import urllib.error
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol

from opentimestamps.core.notary import BitcoinBlockHeaderAttestation
from opentimestamps.core.timestamp import Timestamp
from rulebook.headers import parse_header

from .blockproof import ProofBuildError, merkle_root_reached, proof_to_block, strip_witness, txid_of
from .headers import Esplora, ExplorerUnavailable
from .wallet import MIN_FEE_RATE, Coin, Wallet, WalletEmpty, needed_sats

if TYPE_CHECKING:
    from .headers import HeaderStore

DEFAULT_EXPLORERS = {"mainnet": "https://blockstream.info/api", "signet": "https://mempool.space/signet/api"}
DEFAULT_FEE_TARGET_BLOCKS = 6           # the fee estimate asked for: confirmation within this many blocks
DEFAULT_BUMP_AFTER_SECONDS = 7_200      # a transaction unconfirmed this long is replaced at a higher fee
DEFAULT_FEE_CEILING = 100.0             # satoshis per virtual byte the archive will not pay above
FEE_STEP = 1.0                          # a replacement pays at least this much more per virtual byte (the relay rule)
OP_RETURN_32 = "6a20"                   # the output script carrying a 32-byte digest, as explorers spell it


class AttestationUnavailable(Exception):
    """The attestor could not do what was asked now: the explorer unreachable, the wallet empty,
    the fee ceiling reached, or an answer that did not check out. The pass tries again later."""


@dataclass(frozen=True)
class AttestationStatus:
    """Where a transaction stands on the public record."""
    confirmed: bool
    height: int | None = None
    block_hash: str | None = None
    block_time: int | None = None
    known: bool = True                   # False: the explorer does not know the id (a replaced transaction gone from its pool)


@dataclass(frozen=True)
class Attested:
    """A confirmed attestation: the branch from the digest to the block, and the block's height and time."""
    branch: Timestamp
    height: int
    block_time: int


@dataclass(frozen=True)
class Balance:
    """What `archive-service wallet balance` prints."""
    address: str
    confirmed_sats: int
    unconfirmed_sats: int
    fee_rate: float
    needed_sats: int


class Attestor(Protocol):
    bump_after_seconds: int

    def attest(self, digest: bytes) -> str:
        """Commit the digest to the public record; returns the transaction's id."""

    def status(self, reference: str) -> AttestationStatus: ...

    def bump(self, reference: str, digest: bytes) -> str:
        """Replace an unconfirmed transaction by one at a higher fee; returns the new id."""

    def proof(self, reference: str, digest: bytes) -> Attested:
        """The branch from the digest to the block holding the transaction, once it has confirmed."""


class StandInAttestor:
    """Records what it was asked; the test confirms a reference by hand. For tests and local trials."""

    def __init__(self, bump_after_seconds: int = DEFAULT_BUMP_AFTER_SECONDS) -> None:
        self.requests: list[bytes] = []
        self.bumps: list[tuple[str, str]] = []
        self.confirmations: dict[str, tuple[int, int]] = {}
        self.bump_after_seconds = bump_after_seconds

    def attest(self, digest: bytes) -> str:
        self.requests.append(digest)
        return "stand-in:" + digest.hex()[:16]

    def confirm(self, reference: str, height: int, block_time: int) -> None:
        self.confirmations[reference] = (height, block_time)

    def status(self, reference: str) -> AttestationStatus:
        if reference in self.confirmations:
            height, block_time = self.confirmations[reference]
            return AttestationStatus(True, height, "00" * 32, block_time)
        return AttestationStatus(False)

    def bump(self, reference: str, digest: bytes) -> str:
        replacement = reference + "+"
        self.bumps.append((reference, replacement))
        return replacement

    def proof(self, reference: str, digest: bytes) -> Attested:
        height, block_time = self.confirmations[reference]
        branch = Timestamp(digest)
        branch.attestations.add(BitcoinBlockHeaderAttestation(height))       # no climb: only a stand-in reads it
        return Attested(branch, height, block_time)


class BitcoinExplorer(Esplora):
    """The explorer as the attestor reads it, the same Esplora interface the header fetch uses:
    coins by address, the fee estimates, a transaction's status, bytes, description and Merkle
    path, and the broadcast."""

    def coins(self, address: str) -> list[Coin]:
        try:
            listed = json.loads(self._get(f"/address/{address}/utxo").decode("utf-8"))
            return [Coin(c["txid"], int(c["vout"]), int(c["value"]), bool(c["status"]["confirmed"])) for c in listed]
        except (ValueError, KeyError, TypeError) as exc:
            raise ExplorerUnavailable(f"{self.base_url}: the coins of {address} did not read: {exc}") from exc

    def fee_rate(self, target_blocks: int) -> float:
        """The estimate for confirmation within `target_blocks`, in satoshis per virtual byte: the
        explorer's own for that target, else its nearest shorter target's; at least the floor."""
        try:
            estimates = {int(k): float(v) for k, v in json.loads(self._get("/fee-estimates").decode("utf-8")).items()}
        except (ValueError, AttributeError, TypeError) as exc:
            raise ExplorerUnavailable(f"{self.base_url}: the fee estimates did not read: {exc}") from exc
        if not estimates:
            return MIN_FEE_RATE
        nearest = max((t for t in estimates if t <= target_blocks), default=min(estimates))
        return max(estimates[nearest], MIN_FEE_RATE)

    def transaction_status(self, txid: str) -> AttestationStatus:
        body = self._get(f"/tx/{txid}/status", missing_ok=True)
        if body is None:
            return AttestationStatus(False, known=False)
        try:
            status = json.loads(body.decode("utf-8"))
            if not status.get("confirmed"):
                return AttestationStatus(False)
            return AttestationStatus(True, int(status["block_height"]), str(status["block_hash"]), int(status["block_time"]))
        except (ValueError, KeyError, TypeError) as exc:
            raise ExplorerUnavailable(f"{self.base_url}: the status of {txid} did not read: {exc}") from exc

    def transaction_bytes(self, txid: str) -> bytes:
        try:
            return bytes.fromhex(self._get(f"/tx/{txid}/hex").decode("utf-8").strip())
        except ValueError as exc:
            raise ExplorerUnavailable(f"{self.base_url}: the bytes of {txid} are not hex") from exc

    def transaction(self, txid: str) -> dict[str, Any]:
        """The explorer's description: inputs with their values, outputs, fee, weight, status."""
        try:
            return json.loads(self._get(f"/tx/{txid}").decode("utf-8"))
        except ValueError as exc:
            raise ExplorerUnavailable(f"{self.base_url}: the description of {txid} did not read") from exc

    def merkle_path(self, txid: str) -> tuple[int, list[bytes], int]:
        """The block's height, the path's siblings as the chain carries them (bytes reversed from
        the explorer's spelling), and the transaction's position in the block."""
        try:
            answer = json.loads(self._get(f"/tx/{txid}/merkle-proof").decode("utf-8"))
            return int(answer["block_height"]), [bytes.fromhex(h)[::-1] for h in answer["merkle"]], int(answer["pos"])
        except (ValueError, KeyError, TypeError) as exc:
            raise ExplorerUnavailable(f"{self.base_url}: the Merkle path of {txid} did not read: {exc}") from exc

    def broadcast(self, raw: bytes) -> str:
        """POST the transaction; the explorer answers with its id, or refuses with the node's reason."""
        request = urllib.request.Request(self.base_url + "/tx", data=raw.hex().encode("ascii"), method="POST",
                                         headers={"User-Agent": "archive-service", "Content-Type": "text/plain"})
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return response.read().decode("utf-8").strip()
        except urllib.error.HTTPError as exc:
            reason = exc.read().decode("utf-8", errors="replace")[:300]
            raise ExplorerUnavailable(f"{self.base_url}/tx refused the transaction: {exc.code} {reason}") from exc
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise ExplorerUnavailable(f"cannot reach {self.base_url}/tx: {exc}") from exc
        finally:
            if self.pause_seconds > 0:
                self.sleep(self.pause_seconds)


class BitcoinAttestor:
    """The archive's own transactions from its wallet, on the network the wallet is for."""

    def __init__(self, wallet: Wallet, explorer: BitcoinExplorer, *, fee_target_blocks: int = DEFAULT_FEE_TARGET_BLOCKS,
                 bump_after_seconds: int = DEFAULT_BUMP_AFTER_SECONDS, fee_ceiling: float = DEFAULT_FEE_CEILING,
                 headers: "HeaderStore | None" = None):
        self.wallet = wallet
        self.explorer = explorer
        self.fee_target_blocks = fee_target_blocks
        self.bump_after_seconds = bump_after_seconds
        self.fee_ceiling = fee_ceiling
        self.headers = headers

    @property
    def network(self) -> str:
        return self.wallet.network

    def fee_rate(self) -> float:
        """The rate to pay now: the explorer's estimate for the target, under the ceiling."""
        return min(self.explorer.fee_rate(self.fee_target_blocks), self.fee_ceiling)

    def balance(self) -> Balance:
        coins = self.explorer.coins(self.wallet.address)
        rate = self.fee_rate()
        return Balance(self.wallet.address, sum(c.value for c in coins if c.confirmed), sum(c.value for c in coins if not c.confirmed),
                       rate, needed_sats(rate))

    def attest(self, digest: bytes) -> str:
        """One transaction committing the digest, from the wallet's confirmed coins; refused plainly
        when they do not cover it, naming the address and the amount."""
        try:
            coins = self.explorer.coins(self.wallet.address)
            waiting = sum(c.value for c in coins if not c.confirmed)
            try:
                transaction = self.wallet.commit(digest, [c for c in coins if c.confirmed], self.fee_rate())
            except WalletEmpty as exc:
                aside = f"; {waiting} satoshis at the address are waiting for confirmation" if waiting else ""
                raise AttestationUnavailable(f"{exc}{aside}; fund the address (network {self.network})") from exc
            return self._broadcast(transaction.raw, transaction.txid)
        except ExplorerUnavailable as exc:
            raise AttestationUnavailable(str(exc)) from exc

    def status(self, reference: str) -> AttestationStatus:
        try:
            return self.explorer.transaction_status(reference)
        except ExplorerUnavailable as exc:
            raise AttestationUnavailable(str(exc)) from exc

    def bump(self, reference: str, digest: bytes) -> str:
        """A replacement spending the same coins at a higher rate: the estimate now, and at least a
        step above what the lagging transaction pays; refused at the ceiling."""
        try:
            described = self.explorer.transaction(reference)
            if described.get("status", {}).get("confirmed"):
                raise AttestationUnavailable(f"transaction {reference} has confirmed; nothing to replace")
            if not any(out.get("scriptpubkey") == OP_RETURN_32 + digest.hex() for out in described.get("vout", [])):
                raise AttestationUnavailable(f"transaction {reference} does not carry the digest; it is not this receipt's")
            coins = [Coin(vin["txid"], int(vin["vout"]), int(vin["prevout"]["value"]), True) for vin in described["vin"]]
            paid = int(described["fee"]) / math.ceil(int(described["weight"]) / 4)
            rate = max(self.fee_rate(), paid + FEE_STEP)
            if rate > self.fee_ceiling:
                raise AttestationUnavailable(f"replacing {reference} would pay {rate:.1f} sat/vB, above this archive's ceiling of "
                                             f"{self.fee_ceiling:.1f}; it stays as it is until the ceiling is raised")
            transaction = self.wallet.commit(digest, coins, rate)
            return self._broadcast(transaction.raw, transaction.txid)
        except (ExplorerUnavailable, WalletEmpty, KeyError, ValueError, TypeError) as exc:
            raise AttestationUnavailable(f"cannot replace {reference}: {exc}") from exc

    def proof(self, reference: str, digest: bytes) -> Attested:
        """The branch from the digest to the block: the transaction's bytes (checked against the
        id), the Merkle path (checked to reach the root of a header that hashes to the block's hash)."""
        try:
            status = self.explorer.transaction_status(reference)
            if not status.confirmed or status.height is None or status.block_hash is None:
                raise AttestationUnavailable(f"transaction {reference} has not confirmed")
            stripped = strip_witness(self.explorer.transaction_bytes(reference))
            if txid_of(stripped) != reference:
                raise AttestationUnavailable(f"the bytes the explorer served for {reference} hash to another id")
            height, path, position = self.explorer.merkle_path(reference)
            if height != status.height:
                raise AttestationUnavailable(f"the explorer places {reference} at height {height} and at {status.height}")
            header = self._header(height, status.block_hash)
            branch = proof_to_block(digest, stripped, path, position, height)
            if merkle_root_reached(branch) != parse_header(header).merkle_root:
                raise AttestationUnavailable(f"the Merkle path the explorer served for {reference} does not reach block {height}'s root")
            return Attested(branch, height, parse_header(header).time)
        except (ExplorerUnavailable, ProofBuildError) as exc:
            raise AttestationUnavailable(str(exc)) from exc

    def _header(self, height: int, block_hash: str) -> bytes:
        """The block's header: the stored chain's when it reaches the height under that hash, else
        the explorer's, which must hash to the hash the status named."""
        if self.headers is not None and self.headers.has(height) and self.headers.block_hash(height) == block_hash:
            return self.headers.header(height)
        header = self.explorer.header_at(height)
        if parse_header(header) is None or _hash_of(header) != block_hash:
            raise AttestationUnavailable(f"the header the explorer served for height {height} is not block {block_hash[:16]}…")
        return header

    def _broadcast(self, raw: bytes, txid: str) -> str:
        answer = self.explorer.broadcast(raw)
        if answer != txid:
            raise AttestationUnavailable(f"the explorer answered the broadcast of {txid} with {answer!r}")
        return txid


def _hash_of(header: bytes) -> str:
    from rulebook.headers import block_hash
    return block_hash(header)


def bitcoin_config(network: str, explorer_url: str | None = None, *, fee_target_blocks: int = DEFAULT_FEE_TARGET_BLOCKS,
                   bump_after_seconds: int = DEFAULT_BUMP_AFTER_SECONDS, fee_ceiling: float = DEFAULT_FEE_CEILING) -> dict[str, Any]:
    """The config entry `attestor` for a Bitcoin attestor on `network` (mainnet or signet)."""
    if network not in DEFAULT_EXPLORERS:
        raise ValueError(f"unknown network {network!r}; the attestor knows {', '.join(DEFAULT_EXPLORERS)}")
    return {"kind": "bitcoin", "network": network, "explorer_url": (explorer_url or DEFAULT_EXPLORERS[network]).rstrip("/"),
            "fee_target_blocks": int(fee_target_blocks), "bump_after_seconds": int(bump_after_seconds),
            "fee_ceiling_sat_per_vbyte": float(fee_ceiling)}


def attestor_from_config(config: Mapping[str, Any], keys_folder: Path | None = None, headers: "HeaderStore | None" = None) -> Attestor | None:
    """The attestor the config names: none (the default), stand_in, or bitcoin (the wallet under
    `keys_folder`, the explorer and the limits the config gives)."""
    kind = config.get("kind", "none")
    if kind == "none":
        return None
    if kind == "stand_in":
        return StandInAttestor()
    if kind == "bitcoin":
        if keys_folder is None:
            raise ValueError("a Bitcoin attestor needs the keys folder its wallet lives in")
        settings = bitcoin_config(config.get("network", "signet"), config.get("explorer_url"),
                                  fee_target_blocks=config.get("fee_target_blocks", DEFAULT_FEE_TARGET_BLOCKS),
                                  bump_after_seconds=config.get("bump_after_seconds", DEFAULT_BUMP_AFTER_SECONDS),
                                  fee_ceiling=config.get("fee_ceiling_sat_per_vbyte", DEFAULT_FEE_CEILING))
        return BitcoinAttestor(Wallet(keys_folder, settings["network"]), BitcoinExplorer(settings["explorer_url"]),
                               fee_target_blocks=settings["fee_target_blocks"], bump_after_seconds=settings["bump_after_seconds"],
                               fee_ceiling=settings["fee_ceiling_sat_per_vbyte"], headers=headers)
    raise ValueError(f"unknown attestor kind {kind!r}; this version knows 'none', 'stand_in' and 'bitcoin'")
