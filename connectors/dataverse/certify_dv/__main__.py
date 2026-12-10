"""Command line for certify-dv.

    python -m certify_dv init          --out config.json
    python -m certify_dv init-archive  --config config.json [--build VERSION HASH ...]
    python -m certify_dv recognize-build --config config.json [--build VERSION HASH ...]   (after a change to the author's program)
    python -m certify_dv serve         --config config.json
    python -m certify_dv register      --config config.json --collection root --title "..."
    python -m certify_dv install       --config config.json --collection root [--whitelist-ip IP]
    python -m certify_dv status        --config config.json --dataset-pid doi:...
    python -m certify_dv events        --config config.json
    python -m certify_dv pass          --config config.json      (the archive's later pass, once)
    python -m certify_dv anchor        --config config.json      (sign a ledger head now)

Tokens are never taken on the command line (other programs can read it). They come from an
environment variable or a hidden prompt.
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from archive_service.keylog import recognized_build
from archive_service.keys import KeyStorageError, generate_root_key, load_root_private, save_root_key
from archive_service.service import Archive, ArchiveError, stand_in_configs
from author_program.build import tool_build

from . import __version__
from .config import Config
from .dataverse import DataverseClient, DataverseError
from .service import CertifyDV
from .tls import enable_system_certificates
from .workflows import GATE_TRIGGER, PUBLICATION_TRIGGER, gate_workflow, publication_workflow, tool_manifest

TSV_PATH = Path(__file__).resolve().parents[1] / "dataverse" / "certification-metadata-block.tsv"


def _secret(env_name: str, prompt: str) -> str:
    value = os.environ.get(env_name)
    if value:
        return value
    return getpass.getpass(prompt)


def _post(url: str, body: dict) -> tuple[int, dict]:
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST", headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=300) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")
    except urllib.error.URLError as exc:
        return 0, {"error": f"could not reach {url}: {exc.reason}. Is the service running?"}


def _get_json(url: str) -> dict | list:
    with urllib.request.urlopen(url, timeout=60) as resp:
        return json.loads(resp.read())


def cmd_init(args: argparse.Namespace) -> int:
    out = Path(args.out)
    if out.exists() and not args.force:
        print(f"{out} exists; use --force to overwrite")
        return 1
    Config().save(out)
    print(f"wrote {out}. Edit dataverse_url and public_url, then: python -m certify_dv init-archive --config {out}")
    return 0


def cmd_init_archive(args: argparse.Namespace) -> int:
    """Make the root key pair and the archive's state folder the settings name."""
    cfg = Config.load(args.config)
    root_dir, state = Path(cfg.root_key_dir), Path(cfg.archive_state_dir)
    try:
        if not (root_dir / "root.key.pem").exists():
            save_root_key(root_dir, generate_root_key())
            print(f"root key pair written to {root_dir} (move the private half offline once the archive runs)")
        root = load_root_private(root_dir)
        since = int(time.time())
        pairs = args.build or cfg.recognized_builds or [tool_build().to_pair()]
        builds = [recognized_build(str(version), str(hash_), since) for version, hash_ in pairs]
        pulse_config, timestamps_config = stand_in_configs(since) if cfg.stand_in_sources else (None, None)
        if pulse_config is None and cfg.pulse_url:
            pulse_config = {"kind": "esplora", "base_url": cfg.pulse_url}
        archive = Archive.initialize(state, cfg.archive_name, root, builds, pulse_config=pulse_config, timestamps_config=timestamps_config)
    except (ArchiveError, KeyStorageError, OSError) as exc:
        print(f"cannot make the archive: {exc}")
        return 1
    print(f"archive '{archive.name}' created in {state}; signing key id {archive.keys.key_id}")
    print("recognized builds: " + ", ".join(f"{v} ({h[:8]}…)" for v, h in pairs))
    if cfg.stand_in_sources:
        print("STAND-IN sources: no live pulse, proofs stay pending. For local trials only.")
    return 0


def cmd_recognize_build(args: argparse.Namespace) -> int:
    """Have the archive recognize a build of the author's program: by default the one installed
    beside this service. Needed after every change to the author's program; restart `serve` after."""
    cfg = Config.load(args.config)
    pairs = args.build or [tool_build().to_pair()]
    try:
        archive = Archive(Path(cfg.archive_state_dir))
        root = load_root_private(Path(cfg.root_key_dir))
        since = int(time.time())
        archive.recognize_builds(root, [recognized_build(str(version), str(hash_), since) for version, hash_ in pairs])
    except (ArchiveError, KeyStorageError, OSError) as exc:
        print(f"cannot recognize the build: {exc}")
        return 1
    print("recognized: " + ", ".join(f"{v} ({h[:8]}…)" for v, h in pairs))
    print("restart `certify-dv serve` so the running service reads the new key-log entry")
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    mode = enable_system_certificates()
    cfg = Config.load(args.config)
    print(f"[certify-dv] certificates: {mode}")
    try:
        app = CertifyDV(cfg)
    except ArchiveError as exc:
        print(f"cannot start: {exc}. Run: python -m certify_dv init-archive --config {args.config}")
        return 1
    app.serve_forever()
    return 0


def cmd_register(args: argparse.Namespace) -> int:
    cfg = Config.load(args.config)
    token = _secret("DATAVERSE_API_TOKEN", "Your Dataverse API token (typing is hidden): ")
    body = {"dataverse_token": token}
    if args.dataset_pid:
        body["dataset_pid"] = args.dataset_pid
    else:
        if not args.collection:
            print("give --dataset-pid (an existing draft) or --collection (to create a new draft)")
            return 1
        body.update({k: v for k, v in {
            "collection": args.collection, "title": args.title, "description": args.description,
            "author_name": args.author, "contact_email": args.email,
        }.items() if v})
    status, resp = _post(f"{cfg.public_url.rstrip('/')}/register", body)
    if status != 200:
        print(f"registration failed ({status}): {resp.get('error', resp)}")
        return 1
    print("Registered.")
    print(f"  dataset:          {resp['dataset_pid']}  ({'new draft' if resp['dataset_created'] else 'existing draft'})")
    print(f"  dataset page:     {resp['dataset_url']}")
    print(f"  archive address:  {resp['archive_url']}")
    print(f"  uploader secret:  {resp['uploader_secret']}   (keep private; put it in a file for --secret-file)")
    print("Then: certify close <folder> --archive <archive address>; certify deposit; certify run; certify submit.")
    return 0


def cmd_install(args: argparse.Namespace) -> int:
    """The administrator's steps on a Dataverse installation, done through the API where the API
    allows it, and printed where it does not."""
    enable_system_certificates()
    cfg = Config.load(args.config)
    admin = DataverseClient(cfg.dataverse_url, _secret("DATAVERSE_ADMIN_TOKEN", "Superuser API token (hidden): "))
    public = cfg.public_url.rstrip("/")
    service = (cfg.service_url_for_dataverse or public).rstrip("/")
    try:
        print(f"Dataverse {admin.version().get('version')} at {cfg.dataverse_url}")
        tsv = Path(args.tsv or TSV_PATH).read_bytes()
        print(f"1. loading metadata block from {args.tsv or TSV_PATH} ...", end=" ")
        print(admin.load_metadata_block(tsv))
        if args.collection:
            current = [b.get("name") for b in admin.collection_metadata_blocks(args.collection) if b.get("name")]
            wanted = sorted(set(current) | {"citation", cfg.metadata_block})
            print(f"2. enabling blocks {wanted} on collection {args.collection} ...", end=" ")
            print(admin.set_collection_metadata_blocks(args.collection, wanted))
        existing = [t for t in admin.list_external_tools() if t.get("toolName") == "certify"]
        if existing:
            print(f"3. external tool already registered (id {existing[0].get('id')})")
        else:
            print("3. registering the external tool ...", end=" ")
            print(admin.add_external_tool(tool_manifest(public)).get("id"))
        for number, trigger, definition in ((4, GATE_TRIGGER, gate_workflow(service)), (5, PUBLICATION_TRIGGER, publication_workflow(service))):
            print(f"{number}. creating the {definition['name']} workflow ...", end=" ")
            workflow = admin.add_workflow(definition)
            print(workflow.get("id"))
            print(f"   setting it as the {trigger} default ...", end=" ")
            print(admin.set_default_workflow(trigger, workflow["id"]))
        if args.whitelist_ip:
            print(f"6. allowing workflow answers from {args.whitelist_ip} ...", end=" ")
            print(admin.workflow_whitelist_add(args.whitelist_ip))
    except DataverseError as exc:
        print(f"\nstopped: {exc}")
        return 1
    print("\nBy hand, on the Dataverse server (no API for these):")
    print(f"  - protect the block:  ./asadmin create-jvm-options "
          f"'-Ddataverse.metadata.block-system-metadata-keys.{cfg.metadata_block}=<long random key>'")
    print("    and put the same key in config.json as system_metadata_key.")
    print("  - store SHA-256 checksums so the gate need not download files:")
    print("      curl -X PUT -d SHA-256 http://localhost:8080/api/admin/settings/:FileFixityChecksumAlgorithm")
    print("  - update the Solr schema for the new fields (see the metadata customization guide).")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    cfg = Config.load(args.config)
    url = f"{cfg.public_url.rstrip('/')}/status/{urllib.parse.quote(args.dataset_pid, safe=':/')}"
    try:
        print(json.dumps(_get_json(url), indent=2))
    except urllib.error.URLError as exc:
        print(f"could not reach the service: {exc}")
        return 1
    return 0


def cmd_events(args: argparse.Namespace) -> int:
    cfg = Config.load(args.config)
    try:
        for event in _get_json(f"{cfg.public_url.rstrip('/')}/events?limit={args.limit}"):
            print(json.dumps(event, ensure_ascii=False))
    except urllib.error.URLError as exc:
        print(f"could not reach the service: {exc}")
        return 1
    return 0


def cmd_pass(args: argparse.Namespace) -> int:
    """The archive's later pass once, through the running service so the fields follow."""
    cfg = Config.load(args.config)
    status, resp = _post(f"{cfg.public_url.rstrip('/')}/admin/pass", {})
    print(json.dumps(resp, indent=2))
    return 0 if status == 200 else 1


def cmd_anchor(args: argparse.Namespace) -> int:
    """Sign a head over the whole ledger now, on the archive's state folder directly."""
    cfg = Config.load(args.config)
    try:
        archive = Archive(Path(cfg.archive_state_dir))
        print(f"a signed head covers all {archive.anchor()} ledger lines (signed now if the size had none)")
    except ArchiveError as exc:
        print(f"cannot anchor: {exc}")
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="certify_dv", description=f"certify-dv {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("init", help="write a settings file to edit")
    p.add_argument("--out", default="config.json")
    p.add_argument("--force", action="store_true")
    p.set_defaults(fn=cmd_init)

    p = sub.add_parser("init-archive", help="make the root key and the archive's state folder named in the settings")
    p.add_argument("--config", required=True)
    p.add_argument("--build", nargs=2, action="append", metavar=("VERSION", "HASH"), default=[],
                   help="a recognized certificate-software build (repeatable); default: the author's program installed here")
    p.set_defaults(fn=cmd_init_archive)

    p = sub.add_parser("recognize-build", help="have the archive recognize a build of the author's program (default: the one installed here)")
    p.add_argument("--config", required=True)
    p.add_argument("--build", nargs=2, action="append", metavar=("VERSION", "HASH"), default=[])
    p.set_defaults(fn=cmd_recognize_build)

    p = sub.add_parser("serve", help="run the service")
    p.add_argument("--config", required=True)
    p.set_defaults(fn=cmd_serve)

    p = sub.add_parser("register", help="bind your Dataverse account and a draft to an uploader secret")
    p.add_argument("--config", required=True)
    p.add_argument("--dataset-pid", help="an existing draft, e.g. doi:10.7910/DVN/ABC123")
    p.add_argument("--collection", help="alias of the collection to create a new draft in")
    p.add_argument("--title")
    p.add_argument("--description")
    p.add_argument("--author")
    p.add_argument("--email")
    p.set_defaults(fn=cmd_register)

    p = sub.add_parser("install", help="administrator: load the block, register the tool, set the two workflows")
    p.add_argument("--config", required=True)
    p.add_argument("--collection", help="collection alias to enable the block on")
    p.add_argument("--tsv", help="metadata block TSV (default: dataverse/certification-metadata-block.tsv)")
    p.add_argument("--whitelist-ip", help="IP address Dataverse should accept workflow answers from")
    p.set_defaults(fn=cmd_install)

    p = sub.add_parser("status", help="what the service knows about one dataset")
    p.add_argument("--config", required=True)
    p.add_argument("--dataset-pid", required=True)
    p.set_defaults(fn=cmd_status)

    p = sub.add_parser("events", help="the service's event log")
    p.add_argument("--config", required=True)
    p.add_argument("--limit", type=int, default=100)
    p.set_defaults(fn=cmd_events)

    for name, fn, help_text in (("pass", cmd_pass, "run the archive's later pass once"), ("anchor", cmd_anchor, "sign a ledger head now, unless the ledger's size already has one")):
        p = sub.add_parser(name, help=help_text)
        p.add_argument("--config", required=True)
        p.set_defaults(fn=fn)

    args = parser.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
