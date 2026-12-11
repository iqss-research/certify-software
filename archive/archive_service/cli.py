"""The commands: `archive-service <command> <state folder> ...`.

    root-key <folder>                       make the offline root key pair in a folder of its own
    init <state> --name N --root-key <folder> [--build VERSION HASH ...] [--stand-in]
    account <state> --pseudonym P --assurance shared|account|orcid [--secret S]
    serve <state> [--host H] [--port P]
    anchor <state>                          sign a head over the whole ledger now (unless its size already has one)
    pass <state>                            run the later pass once
    snapshot <state> [--out FILE]           write the ledger snapshot
    rotate <state> --root-key <folder> [--build VERSION HASH ...]
    recognize <state> --root-key <folder> --build VERSION HASH [--build ...]
    headers fetch <state> [--limit N] [--explorer URL]   extend the stored chain of Bitcoin block headers (resumable)
    headers status <state>                where the stored chain stands
    wallet enable <state> --network signet|mainnet [--explorer URL] [--fee-target-blocks N] [--bump-after SECONDS] [--fee-ceiling RATE]
                                          turn the archive's own Bitcoin attestation on and make its wallet
    wallet address <state>                the address to fund
    wallet balance <state>                what the wallet holds, the fee now, what one attestation needs

The state folder must lie outside the repository or under a folder named `state`. `--stand-in`
configures an archive that touches no live source (a fixed pulse, proofs that stay pending),
for local trials only.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from . import __version__
from .accounts import AccountError
from .http import ArchiveHTTPServer
from .timers import Repeating
from rulebook.hashing import sha256_hex
from rulebook.signatures import ArchiveKey, mldsa_public_key_hex, public_key_hex

from .headers import ExplorerUnavailable
from .keylog import recognized_build, recognized_custodian
from .keys import KeyStorageError, generate_root_key, load_root_private, save_root_key
from .service import Archive, ArchiveError, stand_in_configs
from rulebook.constants import SUCCESSOR_HASHES

EXIT_OK = 0
EXIT_ERROR = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="archive-service", description="The archive service for replication certification.")
    parser.add_argument("--version", action="version", version=f"archive-service {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    root = commands.add_parser("root-key", help="make the offline root key pair")
    root.add_argument("folder", type=Path)

    init = commands.add_parser("init", help="create an archive state folder")
    init.add_argument("state", type=Path)
    init.add_argument("--name", required=True)
    init.add_argument("--root-key", type=Path, required=True, help="the folder holding the root key")
    init.add_argument("--stand-in", action="store_true", help="touch no live source; for local trials only")
    _add_builds(init)

    account = commands.add_parser("account", help="create an uploader account and print its secret")
    account.add_argument("state", type=Path)
    account.add_argument("--pseudonym", required=True)
    account.add_argument("--assurance", required=True, choices=("shared", "account", "orcid"))
    account.add_argument("--secret", help="use this secret instead of a fresh one (at least sixteen characters)")

    serve = commands.add_parser("serve", help="answer requests over HTTP, running the later pass and the anchoring on its own")
    serve.add_argument("state", type=Path)
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8910)
    serve.add_argument("--pass-interval", type=int, default=300, metavar="SECONDS", help="how often the later pass runs (0: never)")
    serve.add_argument("--anchor-interval", type=int, default=3600, metavar="SECONDS", help="how often a ledger head is signed (0: never)")
    serve.add_argument("--headers-interval", type=int, default=600, metavar="SECONDS",
                       help="how often the stored block-header chain is extended from the explorer, a few thousand headers a round (0: never)")
    serve.add_argument("--verbose", action="store_true")

    operator = commands.add_parser("operator-secret", help="set the operator's secret for the interface's operator actions, printed once")
    operator.add_argument("state", type=Path)

    for name, help_text in (("anchor", "sign a head over the whole ledger now, unless its size already has one"), ("pass", "run the later pass once")):
        commands.add_parser(name, help=help_text).add_argument("state", type=Path)

    snapshot = commands.add_parser("snapshot", help="write the ledger snapshot")
    snapshot.add_argument("state", type=Path)
    snapshot.add_argument("--out", type=Path, help="a file to write; otherwise printed")

    custodian = commands.add_parser("recognize-custodian", help="recognize a secure facility whose custodian statements the archive accepts")
    custodian.add_argument("state", type=Path)
    custodian.add_argument("--root-key", type=Path, required=True)
    custodian.add_argument("--name", required=True, help="the facility's name as the metadata field will show it")
    custodian.add_argument("--public-key", required=True, type=Path,
                           help="the facility's public key file: a PEM with both halves, Ed25519 and ML-DSA-87, as every version-1 key has")
    for name, help_text in (("rotate", "rotate the signing key and the seed key (stop the service first; the old key closes once every "
                                       "statement signed under it has its public date, here or by close-keys later)"),
                            ("recognize", "recognize certificate-software builds")):
        command = commands.add_parser(name, help=help_text)
        command.add_argument("state", type=Path)
        command.add_argument("--root-key", type=Path, required=True)
        _add_builds(command)
        if name == "rotate":
            command.add_argument("--oldest-readable-build", metavar="VERSION",
                                 help="also set the oldest certify version the archive accepts deposits from (kept in the config; "
                                      "oldest-readable-build sets it at any time)")
    closing = commands.add_parser("close-keys", help="write the closing entry of every retiring key whose statements all have their public dates")
    closing.add_argument("state", type=Path)
    closing.add_argument("--root-key", type=Path, required=True)
    floor = commands.add_parser("oldest-readable-build", help="set the oldest certify version the archive accepts deposits from")
    floor.add_argument("state", type=Path)
    floor.add_argument("version")
    ceilings = commands.add_parser("ceilings", help="show or set this archive's three ceilings: the closed copy's size, its entries, "
                                                    "and the largest written file kept in full (the former protocol constants until set)")
    ceilings.add_argument("state", type=Path)
    ceilings.add_argument("--size-bytes", type=int, help="the closed copy's size ceiling, in bytes")
    ceilings.add_argument("--entries", type=int, help="the closed copy's entry ceiling (each packed folder counts once)")
    ceilings.add_argument("--blob-bytes", type=int, help="the largest written file kept in full as a blob, in bytes")
    headers = commands.add_parser("headers", help="the stored chain of Bitcoin block headers: fetch it from the explorer, or show where it stands")
    headers_commands = headers.add_subparsers(dest="headers_command", required=True)
    fetching = headers_commands.add_parser("fetch", help="extend the stored chain towards the explorer's tip; resumable, ten headers a request, "
                                                       "about a hundred thousand requests for the whole chain")
    fetching.add_argument("state", type=Path)
    fetching.add_argument("--limit", type=int, metavar="N", help="add at most N headers in this run (the default is to catch up)")
    fetching.add_argument("--explorer", metavar="URL", help="an Esplora-style explorer to fetch from instead of the archive's own "
                                                           "(for the one-time fetch, when the archive's throttles); the headers are checked the same")
    headers_commands.add_parser("status", help="the stored chain's tip").add_argument("state", type=Path)
    renew = commands.add_parser("renew", help="renew now under the successor hash function: hash every stored object, sign the renewal "
                                              "statement, append it to the ledger and timestamp it (stop the service first)")
    renew.add_argument("state", type=Path)
    renew.add_argument("--hash", choices=SUCCESSOR_HASHES, help="the successor function for this renewal (the archive's setting otherwise)")
    schedule = commands.add_parser("renewal-schedule", help="show or set how often the archive renews on its own, and under which function")
    schedule.add_argument("state", type=Path)
    schedule.add_argument("--every", type=int, metavar="DAYS", help="renew this many days after the last renewal (0: by hand only)")
    schedule.add_argument("--hash", choices=SUCCESSOR_HASHES, help="the successor function (sha3-256 unless set)")
    wallet = commands.add_parser("wallet", help="the archive's own Bitcoin wallet, for its transaction at the attestation deadline")
    wallet_commands = wallet.add_subparsers(dest="wallet_command", required=True)
    enabling = wallet_commands.add_parser("enable", help="turn the Bitcoin attestor on: name the network and the explorer, make the wallet's "
                                                        "key under keys/, print the address to fund (restart the service afterwards)")
    enabling.add_argument("state", type=Path)
    enabling.add_argument("--network", required=True, choices=("signet", "mainnet"), help="signet (test coins, for trials) or mainnet (real bitcoin)")
    enabling.add_argument("--explorer", metavar="URL", help="an Esplora-style explorer for that network (the default is the usual public one)")
    enabling.add_argument("--fee-target-blocks", type=int, metavar="N", help="ask the fee estimate for confirmation within N blocks (default 6)")
    enabling.add_argument("--bump-after", type=int, metavar="SECONDS", help="replace a transaction unconfirmed this long at a higher fee (default 7200)")
    enabling.add_argument("--fee-ceiling", type=float, metavar="RATE", help="the most to pay, in satoshis per virtual byte (default 100)")
    for name, help_text in (("address", "the wallet's address, to fund"), ("balance", "what the wallet holds, the fee now and what one attestation needs")):
        wallet_commands.add_parser(name, help=help_text).add_argument("state", type=Path)
    return parser


def _timer_failed(name: str, exc: Exception) -> None:
    print(f"[archive-service] the {name} failed: {exc!r}", file=sys.stderr)


def _add_builds(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--build", nargs=2, action="append", metavar=("VERSION", "HASH"), default=[],
                        help="a recognized certificate-software build (repeatable)")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return _run(args)
    except (ArchiveError, KeyStorageError, AccountError, OSError, ValueError) as exc:
        print(f"Cannot {args.command}: {exc}", file=sys.stderr)
        return EXIT_ERROR


def _run(args: argparse.Namespace) -> int:
    if args.command == "root-key":
        save_root_key(args.folder, generate_root_key())
        print(f"Root key pair written to {args.folder} (keep the private half offline).")
        return EXIT_OK
    if args.command == "init":
        return _init(args)
    archive = Archive(args.state)
    if args.command == "account":
        secret = archive.accounts.create(args.pseudonym, args.assurance, args.secret)
        print(f"Account {args.pseudonym} created. Its secret (show it once, store it nowhere here): {secret}")
    elif args.command == "serve":
        hold = archive.hold_as_service()
        server = ArchiveHTTPServer(archive, args.host, args.port, verbose=args.verbose)
        timers = [Repeating("later pass", args.pass_interval, archive.run_pass, _timer_failed),
                  Repeating("anchor", args.anchor_interval, archive.anchor, _timer_failed),
                  Repeating("header chain", args.headers_interval, archive.update_headers, _timer_failed)]
        for timer in timers:
            timer.start()
        print(f"Archive '{archive.name}' answering at {server.url}; later pass every {args.pass_interval} s, a head every {args.anchor_interval} s")
        try:
            server.serve_forever()
        finally:
            for timer in timers:
                timer.stop()
            hold.release()
    elif args.command == "operator-secret":
        print(f"Operator secret set. Show it once, store it nowhere here: {archive.operator.set()}")
    elif args.command == "anchor":
        print(f"A signed head covers all {archive.anchor()} ledger lines (signed now if the size had none).")
    elif args.command == "pass":
        print(json.dumps(archive.run_pass().__dict__, indent=1))
    elif args.command == "snapshot":
        _snapshot(archive, args.out)
    elif args.command == "rotate":
        new_key = archive.rotate(load_root_private(args.root_key), _builds(args), oldest_readable_build=args.oldest_readable_build)
        print(f"New signing key id {new_key}.")
        _print_retiring(archive)
    elif args.command == "close-keys":
        reports = archive.close_retired_keys(load_root_private(args.root_key))
        if not reports:
            print("No key is retiring.")
        for report in reports:
            _print_closing(report)
    elif args.command == "oldest-readable-build":
        archive.set_oldest_readable_build(args.version)
        print(f"Deposits from certify programs older than {archive.config.oldest_readable_build} are turned away from now on (restart the service).")
    elif args.command == "ceilings":
        if any(value is not None for value in (args.size_bytes, args.entries, args.blob_bytes)):
            ceilings = archive.set_ceilings(args.size_bytes, args.entries, args.blob_bytes)
            print(f"Ceilings set (restart the service): a closed copy of at most {ceilings.size_bytes} bytes and {ceilings.entries} entries; "
                  f"a written file kept in full up to {ceilings.blob_bytes} bytes.")
        else:
            ceilings = archive.config.ceilings
            print(f"Ceilings in force: a closed copy of at most {ceilings.size_bytes} bytes and {ceilings.entries} entries; "
                  f"a written file kept in full up to {ceilings.blob_bytes} bytes.")
    elif args.command == "headers":
        _headers(archive, args)
    elif args.command == "renew":
        record = archive.renew(args.hash)
        print(f"Renewal at ledger line {record['position']} under {record['hash']}: {record['size']} objects, root {record['root'][:16]}…; "
              f"timestamp {record['proof']['status']}.")
        for problem in record["problems"]:
            print(f"  left out: {problem}")
    elif args.command == "renewal-schedule":
        if args.every is not None or args.hash is not None:
            settings = archive.set_renewal(hash_name=args.hash, interval_seconds=None if args.every is None else args.every * 86_400)
            print(f"Renewal settings (restart the service): under {settings['hash']}, "
                  + ("by hand only." if settings["interval_seconds"] == 0 else f"every {settings['interval_seconds'] // 86_400} day(s)."))
        else:
            status = archive.renewal_status()
            latest = status["latest"]
            print(f"Renewal settings: under {status['hash']}, "
                  + ("by hand only; " if status["interval_seconds"] == 0 else f"every {status['interval_seconds'] // 86_400} day(s); ")
                  + f"{status['count']} renewal(s) so far"
                  + ("." if latest is None else f", the latest at ledger line {latest['position']} ({latest['size']} objects, timestamp {latest['proof']['status']})."))
    elif args.command == "wallet":
        _wallet(archive, args)
    elif args.command == "recognize":
        archive.recognize_builds(load_root_private(args.root_key), _builds(args))
        print(f"{len(args.build)} build(s) recognized.")
    elif args.command == "recognize-custodian":
        key = ArchiveKey.from_file(args.public_key)
        if not key.has_both_halves:
            raise ArchiveError(f"{args.public_key} carries the Ed25519 half alone; a version-1 custodian signs with both keys, so "
                               "the facility's key file must hold its ML-DSA-87 public key as well")
        public_key = public_key_hex(key.public_key)
        archive.recognize_custodians(load_root_private(args.root_key),
                                     [recognized_custodian(args.name, public_key, archive.clock.now(),
                                                           mldsa_public_key=mldsa_public_key_hex(key.mldsa_public))])
        print(f"custodian {args.name!r} recognized (key id {sha256_hex(bytes.fromhex(public_key))[:8]}…, with both of its keys).")
    return EXIT_OK


def _headers(archive: Archive, args: argparse.Namespace) -> None:
    status = archive.headers.status()
    if args.headers_command == "fetch":
        if archive.explorer_url is None and args.explorer is None:
            raise ArchiveError("this archive reads no block explorer (stand-in sources), so there is no chain to fetch; --explorer URL names one")
        started = time.time()
        summary = archive.update_headers(limit=args.limit, log=lambda line: print(f"[{time.time() - started:7.0f} s] {line}"),
                                         explorer_url=args.explorer)
        print(f"{summary.added} header(s) added in {time.time() - started:.0f} s with {summary.requests} request(s); the stored chain "
              f"ends at height {summary.tip_height} (the explorer's tip is {summary.explorer_tip}).")
        if summary.stopped:
            print(f"Stopped early: {summary.stopped}. Run the command again to continue.")
    else:
        if status["tip_height"] is None:
            print("No block headers stored yet (archive-service headers fetch).")
        else:
            print(f"The stored chain ends at height {status['tip_height']} (hash {status['tip_hash']}), last extended at {status['updated_unix']}.")


def _wallet(archive: Archive, args: argparse.Namespace) -> None:
    if args.wallet_command == "enable":
        address = archive.enable_wallet(args.network, args.explorer, fee_target_blocks=args.fee_target_blocks,
                                        bump_after_seconds=args.bump_after, fee_ceiling=args.fee_ceiling)
        settings = archive.config.attestor
        print(f"The Bitcoin attestor is on for {settings['network']} through {settings['explorer_url']} (restart the service). Fund the "
              f"wallet's address: {address}")
        return
    attestor = archive.bitcoin_attestor()
    if args.wallet_command == "address":
        print(f"{attestor.wallet.address} ({attestor.network})")
    else:
        try:
            balance = attestor.balance()
        except ExplorerUnavailable as exc:
            raise ArchiveError(f"the explorer could not be read: {exc}") from exc
        print(f"The wallet at {balance.address} ({attestor.network}) holds {balance.confirmed_sats} satoshis confirmed and "
              f"{balance.unconfirmed_sats} waiting for confirmation. The fee now is {balance.fee_rate:.1f} sat/vB; one attestation needs "
              f"about {balance.needed_sats} satoshis.")


def _init(args: argparse.Namespace) -> int:
    pulse_config, timestamps_config = stand_in_configs(int(time.time())) if args.stand_in else (None, None)
    archive = Archive.initialize(args.state, args.name, load_root_private(args.root_key), _builds(args),
                                 pulse_config=pulse_config, timestamps_config=timestamps_config)
    print(f"Archive '{archive.name}' created in {args.state}; signing key id {archive.keys.key_id}.")
    return EXIT_OK


def _print_retiring(archive: Archive) -> None:
    retiring = archive.keylog.retiring()
    if not retiring:
        print("The old key is closed.")
    for entry in retiring:
        waiting, _ = archive.settlement(entry["key_id"])
        _print_closing({"key_id": entry["key_id"], "closed": False, "valid_to": None, "waiting": waiting})


def _print_closing(report: dict) -> None:
    key = report["key_id"][:8] + "…"
    if report["closed"]:
        print(f"Key {key} closed; valid to {report['valid_to']}.")
        return
    print(f"Key {key} stays open until these have their public dates ({len(report['waiting'])}); run close-keys then:")
    for line in report["waiting"][:5]:
        print(f"  {line}")
    if len(report["waiting"]) > 5:
        print(f"  … and {len(report['waiting']) - 5} more")


def _snapshot(archive: Archive, out: Path | None) -> None:
    text = json.dumps(archive.snapshot(), indent=1)
    if out is None:
        print(text)
    else:
        out.write_text(text)
        print(f"Snapshot written to {out}.")


def _builds(args: argparse.Namespace) -> list[dict]:
    since = int(time.time())
    return [recognized_build(version, hash_, since) for version, hash_ in args.build]


if __name__ == "__main__":
    sys.exit(main())
