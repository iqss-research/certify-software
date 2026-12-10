"""The reader's check: from a published dataset to a verdict, with no login.

    python scripts/reader_verify.py --dataverse http://localhost:8080 --pid doi:10.5072/FK2/ABCDEF \
        [--work folder] [--root-key archive-root.pub.pem | --archive-key archive.pub.pem] [--archive http://archive.example]

1. Read the version's Replication Certificate fields from Dataverse (public).
2. Follow the certificate link and download the bundle from the archive; check that the
   certificate inside has the fingerprint the field names.
3. Download the packed replication file from Dataverse and check its SHA-256 against the
   field: that is pack(P*), the certified files.
4. Pin the archive's public key: from a file obtained away from the dataset (--archive-key),
   else from the archive's known address (--archive), else, with a warning, from the address
   written in the dataset's own fields.
5. Fetch the archive's newest signed head with a consistency proof from the bundle's head, so
   the check can judge that the ledger was only appended to (finding 10).
6. Run the checker on the bundle against the packed file from Dataverse, and print every finding;
   with --re-execute K, Part 2 follows: K steps drawn, re-run and judged (paper S4.2).
"""
from __future__ import annotations

import argparse
import io
import json
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from rulebook.bundle import read_bundle  # noqa: E402
from rulebook.hashing import sha256_hex  # noqa: E402
from rulebook.reexecute import Plan  # noqa: E402
from rulebook.report import render  # noqa: E402
from rulebook.signatures import ArchiveKey  # noqa: E402
from rulebook.registry import PublicRegistries  # noqa: E402
from rulebook.verify import ReferenceHead, verify_bundle  # noqa: E402

from certify_dv.certificate_fields import certificate_values_from_dataset  # noqa: E402
from certify_dv.dataverse import DataverseClient  # noqa: E402
from certify_dv.tls import enable_system_certificates  # noqa: E402


def fetch(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=300) as resp:
        return resp.read()


def certified_packed_file(dataverse: str, version: dict, tree_hash: str) -> bytes | None:
    """The one file of the version whose SHA-256 is the certified files' fingerprint."""
    for entry in version.get("files") or []:
        datafile = entry.get("dataFile", entry)
        raw = fetch(f"{dataverse}/api/access/datafile/{datafile['id']}?format=original")
        digest = sha256_hex(raw)
        print(f"3. file {datafile.get('filename')}: {len(raw):,} bytes, sha256 {digest[:16]}…")
        if digest == tree_hash:
            return raw
    return None


def reference_head(archive_base: str, bundle_dir: Path) -> ReferenceHead | None:
    """The archive's newest signed head, with the consistency proof from the bundle's newest head."""
    heads = json.loads(fetch(f"{archive_base}/heads"))
    if not heads:
        return None
    newest = max(heads, key=lambda h: h["statement"]["size"])
    bundle_heads = json.loads((bundle_dir / "ledger.json").read_text(encoding="utf-8")).get("heads") or []
    if not bundle_heads:
        return None
    from_size = max(h["statement"]["size"] for h in bundle_heads)
    to_size = newest["statement"]["size"]
    if to_size <= from_size:
        print(f"5. the archive's newest head (size {to_size}) is the bundle's own; nothing newer to check")
        return None
    proof = json.loads(fetch(f"{archive_base}/ledger/consistency?from={from_size}&to={to_size}"))
    print(f"5. newest signed ledger head fetched: size {to_size}, with the consistency proof from size {from_size}")
    return ReferenceHead.from_mapping({**newest, "consistency_proof": {"from_size": from_size, "path": proof["path"]}})


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataverse", default="http://localhost:8080")
    ap.add_argument("--pid", required=True)
    ap.add_argument("--work", default=None)
    ap.add_argument("--root-key", default=None,
                    help="the archive's root public key (PEM) obtained away from the dataset; the signing keys then come from the key log")
    ap.add_argument("--archive-key", default=None,
                    help="PEM file with the archive's public key, obtained from a source the depositor cannot edit (the "
                         "archive's published key log). Required for a dataset whose certificate fields are in ordinary, "
                         "editable fields (an installation without the block).")
    ap.add_argument("--re-execute", type=int, default=0, metavar="K",
                    help="also re-execute K steps drawn at random from the replayable ones (paper S4.2); 0 is the record check alone")
    ap.add_argument("--interpreter", action="append", default=[], metavar="LANGUAGE=PATH",
                    help="the program to run a language with when re-executing (R=..., python=...)")
    ap.add_argument("--fetch", action="store_true", help="when re-executing, fetch the declared dependencies again by their declared hash")
    ap.add_argument("--closure-seed", action="store_true", help="when re-executing, also re-run each drawn step under the closure seed against the closure report")
    ap.add_argument("--registry", action="store_true", help="ask the public package registries about the certificate's recorded registry digests (finding 5.9a)")
    ap.add_argument("--archive", default=None,
                    help="the archive's known address, used for its key and ledger instead of the address written in the dataset's fields")
    args = ap.parse_args()
    enable_system_certificates()
    work = Path(args.work).resolve() if args.work else Path(tempfile.mkdtemp(prefix="reader-"))
    work.mkdir(parents=True, exist_ok=True)

    dv = DataverseClient(args.dataverse)  # no token: the reader has no account
    data = dv.dataset(args.pid)
    version = data.get("latestVersion") or {}
    fields = certificate_values_from_dataset(data)
    print(f"1. {args.pid} version {version.get('versionNumber')}.{version.get('versionMinorNumber')} "
          f"({version.get('versionState')}); certificate fields present: {len(fields)}")
    if not fields.get("certificateURL") or not fields.get("certificateHash") or not fields.get("certificateTreeHash"):
        print("   no complete Replication Certificate fields on this version; nothing to verify")
        return 1

    bundle_url = fields["certificateURL"]
    bundle = fetch(bundle_url)
    bundle_dir = work / "bundle"
    with zipfile.ZipFile(io.BytesIO(bundle)) as zf:
        zf.extractall(bundle_dir)
    certificate_hash = sha256_hex((bundle_dir / "certificate.json").read_bytes())
    same = certificate_hash == fields["certificateHash"].lower()
    print(f"2. bundle from {bundle_url}: {len(bundle):,} bytes; certificate fingerprint "
          f"{'matches' if same else 'DOES NOT MATCH'} the field ({certificate_hash[:16]}…)")
    if not same:
        return 1

    packed = certified_packed_file(args.dataverse, version, fields["certificateTreeHash"].lower())
    if packed is None:
        print("   no file in this version has the certified fingerprint; STOP")
        return 1
    package_path = work / "package.pack"
    package_path.write_bytes(packed)
    print(f"   the certified packed file is in the version; saved as {package_path}")

    # The archive's key is the trust anchor, so it must not come from an address the depositor
    # could have written. Best: a key file from the archive's published key log (--archive-key).
    # Next best: the archive's known address (--archive). Falling back to the address in the
    # dataset's own fields is acceptable only where those fields sit in the protected block.
    archive_base = args.archive.rstrip("/") if args.archive else bundle_url.rsplit("/bundle/", 1)[0]
    root_key, key = None, None
    if args.root_key:
        root_key, key_source = ArchiveKey.from_file(args.root_key), f"the root key file {args.root_key}"
    elif args.archive_key:
        key, key_source = ArchiveKey.from_file(args.archive_key), f"the key file {args.archive_key}"
    else:
        try:
            pem = fetch(f"{archive_base}/rootkey")
            (work / "archive-root.pub.pem").write_bytes(pem)
            root_key, key_source = ArchiveKey.from_pem(pem), f"{archive_base}/rootkey"
        except Exception:  # noqa: BLE001 -- an archive state from before October 2026 serves no root key
            pem = fetch(f"{archive_base}/pubkey")
            (work / "archive.pub.pem").write_bytes(pem)
            key, key_source = ArchiveKey.from_pem(pem), f"{archive_base}/pubkey"
        key_source += "" if args.archive else " (the address in the dataset's own fields)"
    field_key = (fields.get("certificateKeyId") or "").lower()
    if root_key is not None:
        print(f"4. root key from {key_source}: id {root_key.key_id[:16]}…; the signing key named by the fields ({field_key[:16]}…) is taken from the key log it signs")
    else:
        print(f"4. archive key from {key_source}: id {key.key_id[:16]}… ({'matches' if key.key_id == field_key else 'differs from'} the field's key id)")
    if not (args.root_key or args.archive_key or args.archive):
        print("   WARNING: the key was taken from the address written in the dataset. That is only sound where the "
              "certificate fields are protected (the certification block). For a dataset whose fields are ordinary "
              "editable fields, rerun with --root-key <pem> or --archive <known address>.")

    try:
        reference = reference_head(archive_base, bundle_dir)
    except Exception as exc:  # noqa: BLE001 -- the check runs without a reference head; finding 10's consistency stays open
        print(f"5. no reference head available ({exc}); the ledger's consistency with today's head stays unevaluated")
        reference = None

    plan = None
    if args.re_execute:
        interpreters = dict(pair.split("=", 1) for pair in args.interpreter)
        plan = Plan(k=args.re_execute, interpreters=interpreters, fetch=args.fetch, closure_seed=args.closure_seed)
    report = verify_bundle(read_bundle(bundle_dir, package_path), key, reference, root_key=root_key, reexecution=plan,
                           registry=PublicRegistries() if args.registry else None)
    print("6. the checker's report:")
    print(render(report, verbose=True))
    (work / "reader-report.json").write_text(json.dumps(report.to_dict(), indent=2, default=str), encoding="utf-8")
    print(f"   full report: {work / 'reader-report.json'}")
    return 1 if report.failed else 0


if __name__ == "__main__":
    sys.exit(main())
