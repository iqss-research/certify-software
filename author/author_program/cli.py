"""The commands: `certify <command> ...`, the terminal path of the author's program.

    certify targets DATASET [--interpreter LANG=PATH ...]
    certify restrict DATASET
    certify declare DATASET PATH --url URL
    certify declare DATASET PATH --items FIELD --script SCRIPT --seed N
    certify record DATASET [--target PATH ...] [--env-stdin NAME]
    certify declare DATASET PATH --held FILE --custodian NAME --source TEXT --version TEXT [--held-salt FILE]
    certify close DATASET [--work DIR] [--target PATH ...] [--seed N] [--timeout-ms N] [--interpreter LANG=PATH ...]
                  [--disclose-t2] [--attempt N] [--archive URL] [--held PATH=FILE ...] [--held-salt FILE] [--image IMAGE]
    certify deposit --work DIR --archive URL --secret-file FILE [--predecessor ID]
    certify run --work DIR [--interpreter LANG=PATH ...] [--held PATH=FILE ...] [--held-salt FILE] [--image IMAGE]
    certify estimates --work DIR
    certify submit --work DIR --archive URL --secret-file FILE [--custody FILE]
                   [--publish-estimates | --withhold SPEC ... | --no-public-estimates]
    certify status --work DIR --archive URL
    certify build

The working folder (default: a sibling of the dataset named `<dataset>-certified`) carries the
state from one command to the next. Exit status 0 when the command did its work, 1 when the
protocol refused, 2 when something could not be read or reached.

Confidential data (paper 3.5): `restrict` adds the salt file that makes a deposit restricted, so
every published hash of its files is salted; `declare --held` declares a file the archive may not
hold, by its hiding commitment alone; `close` and `run` place held files from the author's copies;
`estimates` lists what the certified run captured, for the author's disclosure review; `submit`
then publishes all of it, all but the values withheld, or none.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from rulebook.licence import NOTICE as LICENCE_NOTICE
from rulebook import constants
from rulebook.ceilings import Ceilings
from rulebook.isolation import network_advice, network_isolation
from rulebook.advisories import advisories
from rulebook.hashing import salt_of
from rulebook.hashing import sha256_hex
from rulebook.held import HeldError, HeldFiles, held_files
from rulebook.launch import HOST, ContainerRunner, RunnerError
from rulebook.languages import languages_in
from rulebook.objects import SignedStatement
from rulebook.packed import propose
from rulebook.registry import PublicRegistries
from rulebook.spot import SpotError

from . import __version__

from .build import tool_build
from .certificate import CertificateError, certificate, sensitivity_rows
from .client import ArchiveClient, ArchiveRefused, ArchiveUnreachable, ArchiveUnreadable
from .closing import Closed, ClosingOptions, ClosingRefused, close, default_targets
from .declare import DeclareError, declare_fetched, declare_held, declare_items, default_held_salt_path, write_salt_file
from .disclosure import DisclosureError, listing, parse_withholding, published_estimates, withheld_count
from .qcapture import CaptureError, capture_of
from .recording import RecordingError, record_services
from .registering import TOKEN_PLACEHOLDER, RegistrationError, describe as describe_registration, register
from .spotcheck import check_items, check_services, item_refusals, spot_blobs, spot_record
from .steps import RunError, RunOutcome, run_targets
from .tls import enable_system_certificates
from .tree import folder_advice, list_tree, preflight, read_tree
from .vendoring import VendoringError, describe, unvendored, vendor
from .discovery import DiscoveryError, discover
from .workspace import Workspace, WorkspaceError

EXIT_OK, EXIT_REFUSED, EXIT_ERROR = 0, 1, 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="certify", description="The author's program for replication certification.",
                                     epilog=LICENCE_NOTICE)
    parser.add_argument("--version", action="version", version=f"certify {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    targets = commands.add_parser("targets", help="show the entry scripts closing would run, in order, without running anything")
    targets.add_argument("dataset", type=Path)
    _ceilings_option(targets)
    _interpreter_option(targets)
    targets.set_defaults(handler=_targets)

    vendoring = commands.add_parser("vendor", help="run the scripts once to see which add-on libraries they load, and copy those, with their dependencies, into the dataset's library root (.certified/lib/), where the runs find them")
    vendoring.add_argument("dataset", type=Path)
    vendoring.add_argument("--target", action="append", help="a script to run, in order (repeatable); the default order otherwise")
    vendoring.add_argument("--timeout-ms", type=int, help="a cap for every script of the run (default one hour)")
    vendoring.add_argument("--no-run", action="store_true", help="do not run the scripts; copy what the code scan names, as before 19 October 2026")
    vendoring.add_argument("--packed", action="append", default=[], metavar="FOLDER", help="a folder to hash as one entry (repeatable; certify targets proposes them), as certify close takes it (2026-10-21)")
    _ceilings_option(vendoring)
    _interpreter_option(vendoring)
    _held_options(vendoring)
    vendoring.set_defaults(handler=_vendor)

    registration = commands.add_parser("register", help="register with the certification service: the author's repository API token, piped in on standard input, for the uploader secret the other commands read from a file")
    registration.add_argument("--service", required=True, help="the certification service's address (the repository's tool list or the form names it)")
    registration.add_argument("--body", type=Path, required=True, metavar="FILE",
                              help=f"the registration body: the draft's details, with {TOKEN_PLACEHOLDER} where the token goes")
    registration.add_argument("--secret-file", type=Path, required=True, metavar="FILE", help="where the uploader secret goes: a new file, readable by the author alone")
    registration.add_argument("--answer", type=Path, metavar="FILE", help="save the service's answer here, without the secret")
    registration.set_defaults(handler=_register)

    publishing = commands.add_parser("publish", help="publish the registered draft on the author's word, through the service (its own account, or the token it kept); refused until the certificate is sealed")
    _archive_options(publishing)
    publishing.add_argument("--minor", action="store_true", help="a minor version (the default is a major version)")
    publishing.set_defaults(handler=_publish)

    restrict = commands.add_parser("restrict", help="make the deposit restricted: add the salt file under which every published hash is taken")
    restrict.add_argument("dataset", type=Path)
    restrict.set_defaults(handler=_restrict)

    declare = commands.add_parser("declare", help="declare a dependency: a file fetched from the web, a held file or folder the archive may not hold, or an item computation to spot-check")
    declare.add_argument("dataset", type=Path)
    declare.add_argument("path", help="where the code reads it, under the dependency root (.certified/deps/)")
    declare.add_argument("--items", metavar="FIELD", help="declare PATH as a saved file of one result per item, named by FIELD, for the spot-check (paper S3.2); needs --script and --seed")
    declare.add_argument("--script", metavar="SCRIPT", help="with --items: the script of the dataset that recomputes listed items")
    declare.add_argument("--seed", type=int, dest="item_seed", metavar="N", help="with --items: the seed the saved results were computed under")
    declare.add_argument("--url", help="a fetched dependency: its https address")
    declare.add_argument("--held", type=Path, metavar="FILE", help="a held file: the author's (or the facility's) copy, read only to hash it")
    declare.add_argument("--custodian", help="who keeps a held file: `author` for licensed data, else the facility's name as the archive lists it")
    declare.add_argument("--source", help="the held data's source, as its provider names it")
    declare.add_argument("--version", dest="data_version", help="the held data's version or release")
    declare.add_argument("--held-salt", type=Path, metavar="FILE", help="the held salt file (default: beside the dataset, named after it)")
    declare.set_defaults(handler=_declare)

    closing = commands.add_parser("close", help="close the replication dataset: the two closure runs, the grade, the report, the pack")
    closing.add_argument("dataset", type=Path)
    closing.add_argument("--work", type=Path, help="the working folder (default: <dataset>-certified beside it)")
    closing.add_argument("--target", action="append", default=None, metavar="PATH", help="an entry script, in execution order (repeatable)")
    closing.add_argument("--packed", action="append", default=[], metavar="FOLDER",
                         help="a folder of many small files to hash as one entry (repeatable; certify targets proposes them)")
    closing.add_argument("--gpu", action="store_true",
                         help="the analysis uses a graphics processor: its model, driver and numerical software go into the environment record")
    closing.add_argument("--seed", type=int, default=1, help="the closure seed s0 (default 1)")
    closing.add_argument("--timeout-ms", type=int, help="a cap for every script, instead of three times the longer closure run")
    closing.add_argument("--disclose-t2", action="store_true", help="take the disclosed-T2 route instead of stopping at T2")
    closing.add_argument("--attempt", type=int, default=1, help="how many closure pairs have been attempted, this one included")
    closing.add_argument("--archive", help="the archive's address, to check that it can be reached before closing and to hold the tree to the ceilings it publishes")
    closing.add_argument("--no-registry", action="store_true",
                         help="do not ask the public package registries (PyPI, CRAN) which vendored compiled files they publish; "
                              "every such file is then recorded as matching none")
    _interpreter_option(closing)
    _held_options(closing)
    closing.set_defaults(handler=_close)

    record = commands.add_parser("record", help="run the targets once with service calls sent live and recorded (paper S3.2); "
                                                "the recording goes into the dataset, and every later run answers from it")
    record.add_argument("dataset", type=Path)
    record.add_argument("--target", action="append", default=None, metavar="PATH", help="an entry script, in execution order (repeatable)")
    record.add_argument("--seed", type=int, default=1, help="the seed of the recording run (default 1)")
    record.add_argument("--timeout-ms", type=int, help="a cap for every script")
    record.add_argument("--env-stdin", metavar="NAME", action="append", default=[],
                        help="a variable the scripts read the service's credential from: its value is read from standard input (one line per "
                             "NAME, in order) and set for the recording run alone, never written anywhere (repeatable)")
    _interpreter_option(record)
    record.add_argument("--packed", action="append", default=[], metavar="FOLDER", help="a folder to hash as one entry (repeatable; certify targets proposes them), as certify close takes it (2026-10-21)")
    _held_options(record)
    record.set_defaults(handler=_record)

    deposit = commands.add_parser("deposit", help="send the packed dataset and the closure report; receive the receipt with the seed")
    _work_option(deposit)
    _archive_options(deposit)
    deposit.add_argument("--predecessor", help="the deposit identifier of the version this one revises")
    deposit.set_defaults(handler=_deposit)

    run = commands.add_parser("run", help="the certified run under the receipt's seed, then the spot-checks; writes the certificate")
    _work_option(run)
    _interpreter_option(run)
    _held_options(run)
    run.add_argument("--credential-stdin", action="store_true",
                     help="read one header line (`Name: value`) from standard input: the author's credential for re-sending the sampled service requests live, never recorded")
    run.set_defaults(handler=_certified_run)

    estimates = commands.add_parser("estimates", help="list the estimates the certified run captured, numbered, for the disclosure review")
    _work_option(estimates)
    estimates.set_defaults(handler=_estimates)

    submit = commands.add_parser("submit", help="send the certificate and its evidence; receive the witness or the refusal")
    _work_option(submit)
    _archive_options(submit)
    submit.add_argument("--custody", type=Path, metavar="FILE", help="a secure facility's signed custodian statement (JSON: statement, signatures)")
    release = submit.add_mutually_exclusive_group()
    release.add_argument("--publish-estimates", action="store_true", help="a restricted deposit: publish every captured estimate beside the certificate")
    release.add_argument("--withhold", action="append", default=[], metavar="N[:FIELD]",
                         help="publish the estimates but withhold record N, or its value FIELD (as `certify estimates` names them); repeatable")
    release.add_argument("--no-public-estimates", action="store_true", help="a restricted deposit: publish no estimates")
    submit.set_defaults(handler=_submit)

    status = commands.add_parser("status", help="ask the archive for the submission's state")
    _work_option(status)
    status.add_argument("--archive", required=True, help="the archive's address")
    status.set_defaults(handler=_status)

    build = commands.add_parser("build", help="print this build's version and source hash, the pair the archive recognizes")
    build.set_defaults(handler=_build)
    return parser


def _work_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--work", type=Path, required=True, help="the working folder `certify close` wrote")


def _archive_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--archive", required=True, help="the archive's address")
    # From a file only: a secret on the command line shows in the process list and the shell's history.
    parser.add_argument("--secret-file", type=Path, required=True, help="a file holding the uploader secret, readable by you alone")


def _ceilings_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--archive", help="the archive's address, to hold the tree to the ceilings it publishes (placeholders, the former protocol values, until the archive is determined)")


def _ceilings(args: argparse.Namespace) -> Ceilings:
    """The archive's three ceilings (rulebook.ceilings), read from its health answer when --archive
    names it, which is also the check that it can be reached; placeholders (the former constants)
    until the archive is determined."""
    if getattr(args, "archive", None):
        return ArchiveClient(args.archive).ceilings()
    return Ceilings.former()


def _interpreter_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--interpreter", action="append", default=[], metavar="LANG=PATH",
                        help="the program that runs a language (R=/path/to/Rscript, python=/path/to/python3)")
    parser.add_argument("--image", metavar="IMAGE",
                        help="run every step inside this container image (needs Docker); the certificate records the image's digest, "
                             "and a reader re-executes inside the same image (paper S2.1)")


def _held_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--held", action="append", default=[], metavar="PATH=FILE",
                        help="a declared held file: its declared path and the local file to place there for the run (repeatable)")
    parser.add_argument("--held-salt", type=Path, metavar="FILE", help="the held salt file (default: beside the dataset, named after it)")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    enable_system_certificates()
    try:
        return args.handler(args)
    except ClosingRefused as exc:
        print("Closing stopped. " + " ".join(_sentences(exc.problems)))
        return EXIT_REFUSED
    except ArchiveRefused as exc:
        print(f"The archive refused: {exc.cause}")
        return EXIT_REFUSED
    except CertificateError as exc:
        print(f"No certificate was written: {exc}")
        return EXIT_REFUSED
    except (HeldError, DisclosureError, RunnerError, SpotError, RecordingError) as exc:
        print(f"Cannot {args.command}: {exc}")
        return EXIT_REFUSED
    except ArchiveUnreachable as exc:
        print(f"Cannot reach the archive: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except (ArchiveUnreadable, WorkspaceError, RunError, DeclareError, CaptureError, VendoringError, DiscoveryError, RegistrationError, OSError,
            ValueError) as exc:
        print(f"Cannot {args.command}: {exc}", file=sys.stderr)
        return EXIT_ERROR


def _build(args: argparse.Namespace) -> int:
    tool = tool_build()
    print(f"certify {tool.version}, source hash {tool.hash}")
    return EXIT_OK


def _targets(args: argparse.Namespace) -> int:
    """What closing would do before it runs anything: the languages, the preflight checks, the proposed order."""
    ceilings = _ceilings(args)
    listing = list_tree(args.dataset)
    languages = languages_in(listing)
    print(f"Languages: {', '.join(language.name for language in languages) or 'none found'}.")
    print(f"Limits: the closed folder at most {ceilings.size_bytes} bytes and {ceilings.entries} entries; a file a script writes during a run "
          f"is kept in full up to {ceilings.blob_bytes} bytes, larger ones by fingerprint alone ({ceilings.whose}).")
    problems = preflight(args.dataset, listing, languages, _interpreters(args.interpreter), Path(tempfile.gettempdir()),
                         ContainerRunner(args.image) if args.image else HOST, ceilings=ceilings)
    proposed = propose(listing.keys(), ceiling=ceilings.entries)
    if problems:
        print("Closing would stop. " + " ".join(_sentences(problems)))
        _print_proposal(listing, proposed)                 # a tree over the entry ceiling stops here, and needs the proposal most
        _print_notes(folder_advice(listing))               # the tree is not read before the preflight passes; the listing suffices here
        return EXIT_REFUSED
    tree = read_tree(args.dataset)
    order = default_targets(tree)
    print(f"Closing would run {len(order)} target(s), in this order:")
    for number, target in enumerate(order, 1):
        print(f"  {number}. {target}")
    print("Pass the order you want with --target, one per script, to certify close.")
    _print_proposal(listing, proposed)
    for language, names in unvendored(args.dataset, _interpreters(args.interpreter)).items():
        print(f"The {language} scripts load add-on libraries that are not in the dataset's library root yet: {', '.join(names)}. "
              f"The runs load libraries from {constants.LIBRARY_ROOT} alone; run `certify vendor {args.dataset}` to copy them in with their dependencies.")
    _print_notes([advisory.sentence for advisory in advisories(tree)] + folder_advice(listing) + network_advice(network_isolation(bool(args.image))))
    return EXIT_OK


def _print_notes(notes: list[str]) -> None:
    """Code that cannot work under certification and folders that are not the dataset (2026-10-19): each a repair to propose."""
    for note in notes:
        print(f"Note: {note}")


def _print_proposal(listing: Mapping[str, int], proposed: list[str]) -> None:
    if proposed:
        print(f"Folders holding many files, which closing can hash as one entry each (pass --packed <folder> to certify close): "
              + ", ".join(f"{entry} ({sum(1 for p in listing if p.startswith(entry))} files)" for entry in proposed) + ".")


def _vendor(args: argparse.Namespace) -> int:
    interpreters = _interpreters(args.interpreter)
    ceilings = _ceilings(args)
    discovery = None
    if not args.no_run:
        print("Running the scripts once, against this computer's own libraries, to see what they load.")
        discovery = discover(args.dataset, ClosingOptions(targets=args.target, interpreters=interpreters, every_script_timeout_ms=args.timeout_ms,
                                                          held_sources=_held_sources(args.held), held_salt=args.held_salt or default_held_salt_path(args.dataset),
                                                          packed=args.packed, ceilings=ceilings))
    result = vendor(args.dataset, interpreters, discovery, ceilings)
    for line in describe(result):
        print(line)
    if result.too_large:
        return EXIT_REFUSED
    if not result.copied and not result.missing:
        print("The scripts load no add-on library; nothing to vendor.")
    return EXIT_REFUSED if result.missing else EXIT_OK


def _restrict(args: argparse.Namespace) -> int:
    target = write_salt_file(args.dataset)
    print(f"Restricted: {target} holds the salt file. Every published hash of this dataset's files will be salted under it.")
    print("Keep it with the dataset and never replace it. Declare dependencies after this step, not before.")
    return EXIT_OK


def _declare(args: argparse.Namespace) -> int:
    if args.items:
        if not args.script or args.item_seed is None:
            raise ValueError("--items needs --script and --seed")
        line = declare_items(args.dataset, args.path, args.items, args.item_seed, args.script)
        print(f"Declared item computation: {line}. The spot-check recomputes 100 sampled items with {args.script} at closing and after the certified run.")
        return EXIT_OK
    if (args.url is None) == (args.held is None):
        raise ValueError("declare takes either --url (a fetched dependency) or --held with --custodian, --source and --version (a held file)")
    if args.url is not None:
        line = declare_fetched(args.dataset, args.path, args.url)
        print(f"Declared: {line}")
        return EXIT_OK
    if not (args.custodian and args.source and args.data_version):
        raise ValueError("a held file needs --custodian, --source and --version")
    line, salt_path = declare_held(args.dataset, args.path, args.held, args.custodian, args.source, args.data_version, args.held_salt)
    print(f"Declared: {line}")
    print(f"The held salt file is {salt_path}. It stays with the data, never in the dataset; a reader with the same data needs it to check them.")
    print(f"Place the file for every run with: --held {args.path}={args.held}")
    return EXIT_OK


def _close(args: argparse.Namespace) -> int:
    ceilings = _ceilings(args)                         # the archive reached, and the ceilings it publishes (paper S2.2, preflight)
    work = _working_folder(args.dataset, args.work)
    options = ClosingOptions(targets=args.target, s0=args.seed, interpreters=_interpreters(args.interpreter), disclose_t2=args.disclose_t2,
                             attempts=args.attempt, every_script_timeout_ms=args.timeout_ms, held_sources=_held_sources(args.held),
                             held_salt=args.held_salt or default_held_salt_path(args.dataset), image=args.image,
                             scratch_parent=work if args.image else None,      # a container mounts the working folder, not the system's temporary one
                             registry=None if args.no_registry else PublicRegistries(), packed=args.packed, gpu=args.gpu, ceilings=ceilings)
    try:
        closed = close(args.dataset, options)
    except ClosingRefused as exc:
        if exc.report is not None:
            where = Workspace.create(work).save_report(exc.report)
            print(f"The closure report of the stopped closing is {where}: its files entries give each output's two hashes and gaps.")
        raise
    Workspace.create(work).save_closed(closed)
    print(f"Closed. Tier {closed.tier}; {len(closed.targets)} target(s): {', '.join(closed.targets)}.")
    print(f"H(P*) {closed.package_hash}; closure report {closed.report_hash}.")
    for warning in closed.warnings:
        print(f"Warning: {warning}")
    if closed.restricted:
        _print_public_names(closed)
    print(f"The working folder is {work}. Next: certify deposit --work {work} --archive <url> --secret-file <file>")
    return EXIT_OK


def _print_public_names(closed: Closed) -> None:
    """The disclosure review covers the names the certificate publishes (paper S3.5): the file
    paths and the dependency locators."""
    print("Restricted deposit. The certificate will publish these file names and dependency locators; rename anything that could")
    print("name a person, an organization or a dataset before depositing:")
    for path in sorted(closed.files):
        print(f"  {path}")
    for locator, _digest in closed.external:
        print(f"  {locator}")


def _record(args: argparse.Namespace) -> int:
    options = ClosingOptions(targets=args.target, s0=args.seed, interpreters=_interpreters(args.interpreter), every_script_timeout_ms=args.timeout_ms,
                             held_sources=_held_sources(args.held), held_salt=args.held_salt or default_held_salt_path(args.dataset), image=args.image,
                             scratch_parent=_working_folder(args.dataset, None) if args.image else None, packed=args.packed)
    recorded = record_services(args.dataset, options, _environment_from_stdin(args.env_stdin))
    print(f"Recorded {recorded.calls} service call(s) in {recorded.path}; the closure runs, the certified run and every re-execution answer from it.")
    if recorded.calls == 0:
        print("No request went through the listed web libraries (requests, httpx, urllib.request; R: httr, httr2, curl); "
              "a service called by other means is not recorded.")
    return EXIT_OK


def _environment_from_stdin(names: list[str]) -> dict[str, str]:
    """One line of standard input per named variable: a credential for the recording run, written nowhere."""
    values = {}
    for name in names:
        line = sys.stdin.readline().rstrip("\r\n")
        if not line:
            raise ValueError(f"--env-stdin {name} expects the value on standard input (one line per name, in order)")
        values[name] = line
    return values


def _working_folder(dataset: Path, work: Path | None) -> Path:
    """The folder named, or `<dataset>-certified` beside the dataset; never inside it, as the author's folder is never written to."""
    work = work or dataset.resolve().parent / (dataset.resolve().name + "-certified")
    if work.resolve().is_relative_to(dataset.resolve()):
        raise ValueError(f"the working folder {work} is inside the replication folder, which is never written to; choose one outside it")
    return work


def _register(args: argparse.Namespace) -> int:
    try:
        answer = register(args.service, args.body, args.secret_file, args.answer)
    except ArchiveRefused as exc:
        print(f"The service refused the registration: {exc.cause}")
        return EXIT_REFUSED
    for sentence in describe_registration(answer, args.secret_file):
        print(sentence)
    return EXIT_OK


def _publish(args: argparse.Namespace) -> int:
    try:
        answer = ArchiveClient(args.archive, _secret(args)).publish("minor" if args.minor else "major")
    except ArchiveRefused as exc:
        print(f"The service refused to publish: {exc.cause}")
        return EXIT_REFUSED
    print(f"Publishing requested for {answer.get('dataset_pid')}: the repository runs the publish check and releases the version within about a minute.")
    print(f"Next: {answer.get('next')}")
    return EXIT_OK


def _deposit(args: argparse.Namespace) -> int:
    client = ArchiveClient(args.archive, _secret(args))
    workspace = Workspace(args.work)
    closed = workspace.load_closed()
    _deposit_image(client, workspace, closed)
    answer = client.deposit(closed.packed, closed.report, tool_build(), args.predecessor, held_salt=_held_salt_bytes(closed))
    workspace.save_receipt(answer)
    print(f"Receipt received{' (replayed: these bytes were deposited before)' if answer.get('replayed') else ''}. Seed {answer['seed']}.")
    if (answer.get("dataverse") or {}).get("held_salt_file_id"):
        print("The held salt file is in the draft as a restricted file, for a reader who holds the same data under the same terms.")
    print(f"Receipt fingerprint {answer['receipt_hash']}. Next: certify run --work {workspace.folder}")
    return EXIT_OK


def _held_salt_bytes(closed: Closed) -> bytes | None:
    """The held salt file of a deposit with held files (paper S3.5), when the closing knew it and
    it is still there: it goes with the deposit, for the repository to store as a restricted file."""
    if not closed.held_sources or not closed.held_salt:
        return None
    salt = Path(closed.held_salt)
    return salt.read_bytes() if salt.is_file() else None


def _deposit_image(client: ArchiveClient, workspace: Workspace, closed: Closed) -> None:
    """The container image the closing ran inside, exported and sent before the files (paper S2.1):
    the archive stores it by its id and refuses a deposit whose capsule names an image it does not hold."""
    digest = closed.capsule.get("container_digest")
    if not digest:
        return
    if client.image_record(digest) is not None:
        print(f"Container image {digest[:19]}… is already at the archive.")
        return
    if not closed.image:
        raise RunnerError(f"the capsule names the container image {digest[:19]}…, but the working folder does not say which image to export; "
                          "close again with --image")
    ContainerRunner(closed.image).save(workspace.image_file)
    answer = client.deposit_image(workspace.image_file, digest)
    print(f"Container image {digest[:19]}… deposited ({answer.get('size', 0) // 1_000_000} MB).")


def _certified_run(args: argparse.Namespace) -> int:
    workspace = Workspace(args.work)
    closed = workspace.load_closed()
    receipt = SignedStatement.from_mapping(workspace.load_receipt()["receipt"]).statement
    ceilings = Ceilings.from_receipt(receipt)          # the values the archive applied to this deposit govern the run's blobs
    outcome = run_targets(closed.files, closed.targets, receipt["seed"], interpreters=_interpreters(args.interpreter),
                          timeouts_ms=closed.timeouts_ms, scratch_parent=workspace.folder, fetched=closed.fetched,
                          held=_held_for_run(closed, args), runner=ContainerRunner(args.image) if args.image else HOST,
                          blob_bytes=ceilings.blob_bytes)
    if outcome.completed:
        try:
            _spot_checks(closed, outcome, receipt["seed"], args, workspace.folder)
        except SpotError as exc:
            outcome.failure = str(exc)
    workspace.save_run(outcome)
    if not outcome.completed:
        print(f"The certified run stopped: {outcome.failure}")
        return EXIT_REFUSED
    data = certificate(closed, receipt, outcome)
    workspace.save_certificate(data)
    rows = sensitivity_rows(closed, receipt, outcome)
    if rows is not None:
        workspace.save_sensitivity(rows)
    print(f"Certified run complete: {len(outcome.steps)} step(s), {len(outcome.outputs)} output(s). Certificate fingerprint {sha256_hex(data)}.")
    if closed.restricted:
        print(f"Restricted deposit: review the captured estimates with `certify estimates --work {workspace.folder}` before submitting.")
    print(f"Next: certify submit --work {workspace.folder} --archive <url> --secret-file <file>")
    return EXIT_OK


def _spot_checks(closed: Closed, outcome: RunOutcome, seed: int, args: argparse.Namespace, scratch_parent: Path) -> None:
    """After the final manifest (paper S3.2): the item computations recomputed under s, a mismatch
    stopping certification; the sampled service requests re-sent live with the credential the author
    gave now (--credential-stdin), skipped for a restricted deposit or held files; the record and
    the blobs join the outcome."""
    salt = salt_of(closed.files)
    items = check_items(closed.files, seed, interpreters=_interpreters(args.interpreter), scratch_parent=scratch_parent, fetched=closed.fetched,
                        held=_held_for_run(closed, args), runner=ContainerRunner(args.image) if args.image else HOST)
    refusals = item_refusals(items)
    if refusals:
        raise SpotError("; ".join(refusals))
    credential = _credential_from_stdin() if args.credential_stdin else None
    services = check_services(closed.files, seed, credential, skip=closed.restricted or bool(closed.held_sources))
    outcome.spot_check = spot_record(items, services, salt)
    outcome.blobs.update(spot_blobs(items, services, salt))
    for check in items:
        print(f"Spot-check: {check.declaration.script} reproduced {check.equal} of {len(check.sampled)} sampled items of {check.declaration.saved_file}.")
    for check in services:
        if check.skipped:
            print(f"Spot-check: the {check.count} recorded service requests were not re-sent (a restricted deposit or held files).")
        else:
            print(f"Spot-check: of {len(check.sampled)} recorded service requests re-sent, {check.equal} answered the same and {check.unanswered} went unanswered.")


def _credential_from_stdin() -> tuple[str, str] | None:
    """One header line, `Name: value`, read from standard input and never written anywhere."""
    line = sys.stdin.readline().strip()
    if not line or ":" not in line:
        raise SpotError("--credential-stdin expects one header line on standard input, such as `Authorization: Bearer <key>`")
    name, _, value = line.partition(":")
    return name.strip(), value.strip()


def _held_for_run(closed: Closed, args: argparse.Namespace) -> HeldFiles:
    """The held files for the certified run: the copies named now, else the ones closing recorded."""
    sources = _held_sources(args.held) or {path: Path(source) for path, source in closed.held_sources.items()}
    salt_path = args.held_salt or (Path(closed.held_salt) if closed.held_salt else None)
    salt = salt_path.read_bytes() if salt_path is not None and salt_path.is_file() else None
    return held_files(closed.files, sources, salt)


def _estimates(args: argparse.Namespace) -> int:
    workspace = Workspace(args.work)
    closed = workspace.load_closed()
    capture = capture_of(workspace.load_run(), salt_of(closed.files))
    print(listing(capture.records))
    if closed.restricted and capture.records:
        print("")
        print("Every value above is a candidate for release beside the certificate. At `certify submit` say which: --publish-estimates for all,")
        print("--withhold N or --withhold N:coefficients/<name> (repeatable) to replace values by their hiding commitments, --no-public-estimates for none.")
    return EXIT_OK


def _submit(args: argparse.Namespace) -> int:
    client = ArchiveClient(args.archive, _secret(args))
    workspace = Workspace(args.work)
    closed = workspace.load_closed()
    outcome = workspace.load_run()
    data = workspace.load_certificate()
    estimates = _released_estimates(closed, outcome, args)
    if estimates is not None:
        workspace.save_public_estimates(estimates)
    custody = json.loads(args.custody.read_text()) if args.custody is not None else None
    answer = client.submit(data, outcome.manifests, outcome.transcripts, outcome.blobs, custody=custody, public_estimates=estimates,
                           seed_sensitivity=workspace.load_sensitivity())
    workspace.save_submission(answer)
    print(_state_sentence(answer))
    return _exit_for_state(answer)


def _released_estimates(closed: Closed, outcome: RunOutcome, args: argparse.Namespace) -> bytes | None:
    """What the author's disclosure review released (paper S3.5): required for a restricted
    deposit, meaningless for an ordinary one, whose capture files are public with the evidence."""
    decided = args.publish_estimates or args.withhold or args.no_public_estimates
    if not closed.restricted:
        if decided:
            raise ValueError("this deposit is not restricted: its estimates are public with the evidence set, nothing is published beside the certificate")
        return None
    if not decided:
        raise DisclosureError("a restricted deposit needs the disclosure review's decision: --publish-estimates, --withhold N[:FIELD] (repeatable), "
                              "or --no-public-estimates; `certify estimates` lists the records")
    if args.no_public_estimates:
        return None
    salt = salt_of(closed.files)
    capture = capture_of(outcome, salt)
    withholding = parse_withholding(args.withhold, capture.count)
    released = published_estimates(capture.records, withholding, salt)
    withheld = withheld_count(withholding, capture.records)
    print(f"Publishing {capture.count} estimate record(s) beside the certificate" + (f", {withheld} value(s) withheld as hiding commitments." if withheld else "."))
    return released


def _status(args: argparse.Namespace) -> int:
    answer = ArchiveClient(args.archive).submission(sha256_hex(Workspace(args.work).load_certificate()))
    print(_state_sentence(answer))
    return _exit_for_state(answer)


def _exit_for_state(answer: Mapping[str, Any]) -> int:
    return EXIT_REFUSED if answer["state"] == "refused" else EXIT_OK


def _state_sentence(answer: Mapping[str, Any]) -> str:
    state = answer["state"]
    if state == "refused":
        return f"The archive refused the certificate: {answer.get('refusal')}"
    if state == "submitted":
        return "The certificate is received; the archive is waiting for the receipt's public timestamp before it signs."
    if state == "sealed":
        return f"Sealed: the archive signed the witness. Certificate fingerprint {answer['certificate_hash']}."
    if state == "confirmed":
        return (f"Sealed: the archive signed the witness, and the certificate's public timestamp has since been confirmed. "
                f"Certificate fingerprint {answer['certificate_hash']}.")
    return f"The submission's state is {state}. Certificate fingerprint {answer['certificate_hash']}."


def _secret(args: argparse.Namespace) -> str:
    """The uploader secret, from a file no one else on this computer can read."""
    if os.name != "nt" and args.secret_file.stat().st_mode & 0o077:      # Windows has no mode bits to check; its folders are the account's (2026-10-19)
        raise ValueError(f"{args.secret_file} can be read by other accounts on this computer; "
                         f"make it yours alone with: chmod 600 {args.secret_file}")
    return args.secret_file.read_text().strip()


def _held_sources(pairs: list[str]) -> dict[str, Path]:
    sources: dict[str, Path] = {}
    for pair in pairs:
        path, _, source = pair.partition("=")
        if not path or not source:
            raise ValueError(f"--held takes PATH=FILE (the declared path and the local file), not {pair!r}")
        sources[path] = Path(source)
    return sources


def _interpreters(pairs: list[str]) -> dict[str, str]:
    interpreters: dict[str, str] = {}
    for pair in pairs:
        language, _, path = pair.partition("=")
        if not path:
            raise ValueError(f"--interpreter takes LANG=PATH, not {pair!r}")
        interpreters[language] = path
    return interpreters


def _sentences(problems: list[str]) -> list[str]:
    return [p if p.endswith(".") else p + "." for p in problems]


if __name__ == "__main__":
    sys.exit(main())
