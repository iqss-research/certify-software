# Certify

Software for replication certification, the protocol in King, Xu and Yang, *Replication
Certification at Publication: Checkable by Anyone, Anywhere, in Seconds, Forever*
(<https://gking.harvard.edu/certify>). An author's replication files are certified once, before
publication, by one recorded run under a seed the archive issues, and anyone can check the
certificate afterwards.

The service is in beta testing at <https://certify.iq.harvard.edu>, where the instructions for
authors, journals and archives and the released program are.

## The parts

| Folder | Package | What it is |
|---|---|---|
| `core/` | `rulebook` 0.2.0, command `rulebook` | The rule book: fingerprints, normalization, the signed objects, the signatures, and the checker (`rulebook verify`). Everything else depends on it. |
| `author/` | `author_program` 0.2.0, command `certify` | The author's program: practice runs, vendoring, packing, closing, the certified run under the archive's seed, submission and publication. |
| `archive/` | `archive_service` 0.1.0, command `archive-service` | The archive service: seeds, receipts, the witness, the ledger with signed heads, timestamps, the key log, public reads. It runs inside a connector. |
| `connectors/shared/` | `certify_shared` 0.1.0 | What every repository connector shares: the certificate field's values and publication document, the citation, the notices, the mail sender, the watcher, the connector's records, the uploader accounts, the evidence reads. |
| `connectors/dataverse/` | `certify_dv` 0.2.0, command `certify-dv` | The Dataverse connector, with the archive service inside it: the Certify page, the deposit and the seal, the certificate on the dataset, the publish gate, the archive's public reads. `connectors/dataverse/dataverse/INSTALL.md` is the installation guide for a Dataverse administrator; `connectors/dataverse/scripts/reader_verify.py` is a reader's check from a published dataset to a verdict. |
| `docs/for-archives/` | | How an archive or data repository offers certification: the duties, derived from the paper, how this software carries them out, and how to write a connector. Start here to add certification to a repository. |
| `docs/schema-v1/` | | The machine-readable half of protocol version 1: the constants, the key names and order of every signed object, the encoding, the hashing, normalization, the packed folder, the signature rules, the capture code. Marked DRAFT until the paper's schema is designated; the paper is authoritative. |
| `docs/design/` | | The three design notes the code refers to: the archive's interface, the re-execution check, the random-number sources. |

Each package has its own README with its commands and its modules.

## Installing the released program

Authors do not build from source. The website releases the author's program and the checker
with every dependency pinned and hashed, and one line installs them:

```
python3 -m venv certify-env && certify-env/bin/pip install --require-hashes --only-binary :all: -r https://certify.iq.harvard.edu/dist/requirements.txt
```

The instructions on the website walk an author through a certification step by step.

## Building from source

Python 3.12 or newer. From this folder:

```
python3 -m venv .venv
./.venv/bin/python -m pip install ./core ./author
```

installs the commands `certify` and `rulebook`;

```
./.venv/bin/python -m pip install ./archive ./connectors/shared ./connectors/dataverse
```

adds the archive service and the Dataverse connector. The archive recognizes a build of the
author's program by its fingerprint: `certify build` prints the version and the source hash, a
hash over the installed source files of `author_program` and `rulebook`
(`author/author_program/build.py`), so two installs of one release hash alike.

## Status

Beta. The spellings marked DRAFT in `docs/schema-v1/` are this implementation's until the
paper's schema is designated. Every duty on the paper's list is in code, the last two since
December 2026: the stored chain of Bitcoin block headers for checks with no network, and renewal
of the stored evidence under a successor hash function. The code is published here with each
release.

## Licence

Harvard's Academic and Non-Commercial Research Use Software License and Terms of Use:
`LICENSE.txt` (also `LICENSE.pdf`). The software is free for academic and non-commercial research
use; commercial use needs a separate licence from Harvard's Office of Technology Development
(otd@harvard.edu).
