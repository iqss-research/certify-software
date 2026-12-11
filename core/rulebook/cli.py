"""The commands: `rulebook verify <certificate folder> --root-key <pem>` (or `--archive-key <pem>`;
`--headers <chain file> --pin-block <hash>` for the dates check offline),
and `rulebook unpack <packed file> <folder>` for a reader who received a restricted deposit's
evidence as one packed file.

`verify` prints what passed, what failed and what could not be evaluated, in plain words, and
exits with status 1 when any finding failed, 0 otherwise, and 2 when the folder or the key could
not be read at all. `unpack` writes the packed tree's files under the folder and exits 0, or 2
when the file is not a packed tree.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import licence
from . import __version__
from .bundle import BundleError, read_bundle
from .headers import HeaderChainError
from .languages import LANGUAGES
from .objects import ValidationError
from .pack import PackError, unpack
from .reexecute import Plan
from .registry import PublicRegistries
from .report import render
from .signatures import ArchiveKey, KeyFileError
from .verify import ReferenceHead, StoredChain, verify_bundle

try:                                     # a python.org Python ships no root certificates; the author's program depends on
    import truststore                    # truststore, so a reader who installed it from the site has it in the same environment
    truststore.inject_into_ssl()
except ImportError:                      # the rule book alone: the interpreter's own certificate store
    pass

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_UNREADABLE = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="rulebook", description="The rule book code and the checker for replication certification.",
                                     epilog=licence.NOTICE)
    parser.add_argument("--version", action="version", version=f"rulebook {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    verify = commands.add_parser("verify", help="check a certificate folder against the archive's public key")
    verify.add_argument("folder", type=Path, help="the certificate folder (the bundle the archive serves)")
    verify.add_argument("--root-key", type=Path,
                        help="the archive's root public key (the one that signs its key log), a PEM file obtained away from the files being checked")
    verify.add_argument("--archive-key", type=Path,
                        help="the archive's signing key as a PEM file, pinned the same way; a shortcut when the root is not at hand")
    verify.add_argument("--package", type=Path,
                        help="the closed replication dataset P*: a packed file or a folder (when the bundle does not carry it)")
    verify.add_argument("--reference-head", type=Path,
                        help="a newer signed ledger head with a consistency proof, as JSON (a ledger snapshot's head)")
    verify.add_argument("--headers", type=Path, metavar="FILE",
                        help="the stored chain of Bitcoin block headers (80-byte records in height order from height 0, as the archive serves "
                             "at /headers): the blocks the proofs and the public random value name are then read offline (findings 8, 9 and 10)")
    verify.add_argument("--pin-block", metavar="HASH",
                        help="the hash of one Bitcoin block, pinned beside the trust root and obtained away from the files; the stored chain "
                             "is evidence through it, and blocks after it are provisional")
    verify.add_argument("--re-execute", type=int, default=0, metavar="K",
                        help="also re-execute K steps drawn at random from the replayable ones and judge them at the tier (paper S4.2); "
                             "0, the default, is the record check alone")
    verify.add_argument("--interpreter", action="append", default=[], metavar="LANGUAGE=PATH",
                        help="the program to run a language with when re-executing (R=/usr/local/bin/Rscript, python=/usr/bin/python3); "
                             "the default is the one on PATH")
    verify.add_argument("--decline-over", type=float, metavar="SECONDS",
                        help="decline a drawn step that took longer than this at certification; it is reported unevaluated, not replaced")
    verify.add_argument("--draw-seed", type=int, metavar="N",
                        help="your own seed for the draw, to repeat it; the certificate never supplies one")
    verify.add_argument("--fetch", action="store_true",
                        help="when re-executing, fetch the declared dependencies again (https) and accept them by their declared hash, "
                             "so a step reading a dependency too large to store can be drawn")
    verify.add_argument("--registry", action="store_true",
                        help="ask the public package registries (PyPI, CRAN) about the compiled files the certificate's artifact manifest "
                             "records as matching a published file (finding 5.9a; unevaluated without it)")
    verify.add_argument("--held", action="append", default=[], metavar="PATH=FILE",
                        help="a held file (confidential data outside the archive, paper S3.5): its declared path and your copy, "
                             "so the steps that read it can be re-executed")
    verify.add_argument("--held-salt", type=Path, metavar="FILE", help="the held salt file, to check your copies against their declarations")
    verify.add_argument("--image", metavar="IMAGE",
                        help="run the drawn steps inside this container image (the one the certificate's capsule names; needs Docker); "
                             "the scratch folder then has to be one the container runtime can mount (--scratch)")
    verify.add_argument("--scratch", type=Path, metavar="DIR", help="where the re-run's temporary copies go (default: the system's temporary folder)")
    verify.add_argument("--closure-seed", action="store_true",
                        help="also re-run each drawn step under the closure seed s0 and compare with the closure report's first run, "
                             "which tests that the report is a run of these files (earlier steps are re-run first when they wrote its inputs)")
    verify.add_argument("--json", action="store_true", help="print the report as JSON instead of plain words")
    verify.add_argument("--verbose", action="store_true", help="also list the parts that passed")
    unpacking = commands.add_parser("unpack", help="write a packed tree's files under a folder (a restricted deposit's evidence, or P*)")
    unpacking.add_argument("file", type=Path, help="the packed file (the format of pack.md)")
    unpacking.add_argument("folder", type=Path, help="the folder to write under, made if absent (a certificate folder, for its evidence)")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "unpack":
        return _unpack(args.file, args.folder)
    if args.root_key is None and args.archive_key is None:
        return _unreadable("Pin a key obtained away from the files: --root-key (the archive's root) or --archive-key (its signing key).")
    try:
        root_key = ArchiveKey.from_file(args.root_key) if args.root_key is not None else None
        archive_key = ArchiveKey.from_file(args.archive_key) if args.archive_key is not None else None
    except (OSError, KeyFileError) as exc:
        return _unreadable(f"Cannot read the pinned key: {exc}")
    try:
        bundle = read_bundle(args.folder, args.package)
    except (BundleError, OSError) as exc:
        return _unreadable(f"Cannot read the certificate folder: {exc}")
    reference = None
    if args.reference_head is not None:
        try:
            reference = ReferenceHead.from_file(args.reference_head)
        except (OSError, ValidationError) as exc:
            return _unreadable(f"Cannot read the reference head {args.reference_head}: {exc}")
    chain = None
    if args.pin_block is not None and args.headers is None:
        return _unreadable("--pin-block goes with --headers: the pinned block hash is read in the stored chain of block headers.")
    if args.headers is not None:
        try:
            chain = StoredChain.from_file(args.headers, args.pin_block)
        except (OSError, HeaderChainError) as exc:
            return _unreadable(f"Cannot read the header chain {args.headers}: {exc}")

    plan = None
    if args.re_execute:
        try:
            interpreters = _interpreters(args.interpreter)
        except ValueError as exc:
            return _unreadable(str(exc))
        try:
            held = _held_pairs(args.held)
            held_salt = args.held_salt.read_bytes() if args.held_salt is not None else None
        except (ValueError, OSError) as exc:
            return _unreadable(str(exc))
        plan = Plan(k=args.re_execute, interpreters=interpreters, decline_over_s=args.decline_over, draw_seed=args.draw_seed,
                    fetch=args.fetch, held=held, held_salt=held_salt, closure_seed=args.closure_seed, image=args.image, scratch_parent=args.scratch)
    report = verify_bundle(bundle, archive_key, reference, root_key=root_key, reexecution=plan,
                           registry=PublicRegistries() if args.registry else None, chain=chain)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"Checking {args.folder}")
        print("Pinned: " + ", ".join(f"{name} {value}" for name, value in (("root key", args.root_key), ("archive key", args.archive_key),
                                                                 ("block hash", args.pin_block)) if value is not None))
        print("")
        print(render(report, verbose=args.verbose))
    return EXIT_FAILED if report.failed else EXIT_OK


def _interpreters(pairs: list[str]) -> dict[str, str]:
    """--interpreter LANGUAGE=PATH, for the languages this software runs."""
    interpreters: dict[str, str] = {}
    known = {language.name for language in LANGUAGES if language.runnable}
    for pair in pairs:
        name, equals, path = pair.partition("=")
        if not equals or name not in known or not path:
            raise ValueError(f"--interpreter takes LANGUAGE=PATH with LANGUAGE one of {sorted(known)}, not {pair!r}")
        interpreters[name] = path
    return interpreters


def _held_pairs(pairs: list[str]) -> dict[str, Path]:
    """--held PATH=FILE: the declared path and the reader's copy."""
    held: dict[str, Path] = {}
    for pair in pairs:
        path, equals, file = pair.partition("=")
        if not equals or not path or not file:
            raise ValueError(f"--held takes PATH=FILE, the declared path and your copy, not {pair!r}")
        held[path] = Path(file)
    return held


def _unpack(packed: Path, folder: Path) -> int:
    """The packed tree's files written under the folder; the path rules of pack.md keep every
    file inside it."""
    try:
        files = unpack(packed.read_bytes())
    except (OSError, PackError) as exc:
        return _unreadable(f"Cannot unpack {packed}: {exc}")
    for path, data in files.items():
        target = folder / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    print(f"Unpacked {len(files)} file(s) under {folder}")
    return EXIT_OK


def _unreadable(message: str) -> int:
    print(message, file=sys.stderr)
    return EXIT_UNREADABLE


if __name__ == "__main__":
    sys.exit(main())
