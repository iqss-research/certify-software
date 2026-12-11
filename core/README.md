# core: the rule book code and the checker

Package `rulebook`, command `rulebook`. Written from the paper (King, Xu and Yang 2026) and the
schema notes in `docs/schema-v1`.

## How the code is laid out

One job per module, and the same shape for things of the same kind: one module per signed
object, one per bundle layout, one per finding.

| Module | What it is | Paper / schema |
|---|---|---|
| `rulebook/constants.py` | every constant that is a rule, checked by a test against `docs/schema-v1/constants.json` | A; `constants.json` |
| `rulebook/enc.py` | `enc()`, the canonical encoding of every signed record | A.1; `enc.md` |
| `rulebook/hashing.py` | hashes, group hashes, the commitment and `h_x`, the deposit identifier; the registry of hash functions a renewal may use (SHA-256 and the SHA-3 successors) and streaming file digests | 2.1, 3.1, A.1; `hashing.md`, `renewal.md` |
| `rulebook/seeds.py` | the nonce context and nonce, the seed from the nonce, per-step seeds, re-mapped reseeds | 3.1, A.2; `hashing.md` |
| `rulebook/classify.py` | code by extension, the partition into the four groups, outputs by kind, the runtime-cache paths | 2.1, 3.3.1, 4.2 |
| `rulebook/coherence.py` | the coherence window around the receipt; six confirmations; the attestation deadline | 3.1, A.2 |
| `rulebook/merkle.py` | RFC 9162 trees (Certificate Transparency's) with the protocol's wrap, under SHA-256 or a successor function; trace, manifest, ledger and renewal roots; inclusion and consistency proofs; a kept tree for many paths | A.3, 3.2, 3.3.3, S8 |
| `rulebook/pack.py` | `pack()` and `unpack()`, the path rules | 2.1, App. C; `pack.md` |
| `rulebook/normalization.py` | stripping generation noise from outputs (PDF, Stata `.dta`, zip-office formats, logs: Stata's stamps, R's and Stata's timing echoes) | 2.2, App. C; `normalization.md` |
| `rulebook/signatures.py` | Ed25519 over `enc(statement)`, key ids, key files, the pinned archive key | A.2; `signatures.md` |
| `rulebook/tiers.py` | the determinism tiers: the two measures of a pair (the relative difference for T1, the reported difference in units of the fourth significant place for T1-reported), the per-file tier from the recorded gaps, the dataset's tier | Table 1 |
| `rulebook/numbers.py`, `grading.py` | numbers in parsed formats, the two gaps (relative, reported) with the pairs behind them; one file written twice compared: hashes, normalized hashes, gaps, the file's tier (closing grades with it; re-execution compares with it) | 2.2; `closure-report.json` |
| `rulebook/languages.py` | per language: extensions, interpreter and launch flags, the loading line and where it goes, the capture file it loads | App. C; `loading-line.md`, `constants.json` |
| `rulebook/settings.py` | the frozen settings; the process settings and command line of one step; the environment the capsule's probes run under | 2.2, App. C; `constants.json` |
| `rulebook/hooks.py` | the startup hooks written per run outside the tree (a Python site hook, an R profile), their records | `loading-line.md` duty 8 |
| `rulebook/capsule.py` | the environment capsule kappa through each runtime's probe commands | 2.1; `capsule.json` |
| `rulebook/scratch.py` | the scratch copy of a tree, its manifests, and the write-set two manifests define | 3.2 |
| `rulebook/launch.py` | launching one step: its own session, the transcript, the cap that stops the whole group; where it runs, this machine or a container image (the author's run engine and the re-execution check launch through it) | 3.6, S2.1, S3.2, S4.2 |
| `rulebook/fetch.py` | the fetch layer for declared dependencies: https only, under the dependency root, accepted by the declared hash (closing and the re-execution check's `--fetch`) | 2.3, App. C |
| `rulebook/held.py` | held files (confidential data outside the archive): placed for a run as declared, checked under the held salt file; the guard that catches a step changing one (closing, the certified run, the re-execution check's `--held`) | S3.5 |
| `rulebook/reexecute.py`, `judging.py` | the re-execution check (Part 2): the draw, the rebuild from blobs, P* and what the reader supplies, the run, the re-run under the closure seed, Equation S8; and its comparison rules: the write-set, each file and the records at the tier, T2 against the closure report's disclosure | S4.2; `docs/design/reexecution-check-v1.md` |
| `rulebook/closure_report.py` | the closure report: the tier recomputed from it, each recorded gap checked against the pair behind it | 2.2 |
| `rulebook/marks.py` | the exception mark from the tier and the reseed record | 3.6 |
| `rulebook/audit.py` | the dependency audit: reads (the data group, undeclared references), invocations (what the run executes), reseed lines with their form; a draft pattern set from the schema's description | 2.3, App. C; `audit-patterns/README.md` |
| `rulebook/artifacts.py` | the artifact manifest: the compiled files under the library root the audit cannot read, each with its registry digest or null; the checker's comparison of the paths (5.9) and, with the registry asked, of the recorded digests (5.9a) | S2.3, S9 |
| `rulebook/image.py` | an image archive (`docker save`): the ids it vouches for, the configuration's hash and the OCI manifest or index digests `index.json` lists, one of which kappa records as `container_digest`; the archive stores a deposited image under the declared id after this check | S2.1, S3.6 |
| `rulebook/vendored.py` | which vendored package a file under the library root belongs to: a Python distribution by its `.dist-info` record, an R package by its DESCRIPTION; the DCF parser | S2.3, S9 |
| `rulebook/registry.py` | the public package registries (PyPI, CRAN) asked which distribution file they publish for a package, version and platform, by SHA-256; the lookup that matches a vendored file's bytes against it (`sha256:` digests, DRAFT) | S2.3, S9 |
| `rulebook/proofs.py` | reading OpenTimestamps proofs (digest; pending or Bitcoin, with the final digest each Bitcoin attestation reaches), and a renewal's bare timestamp from the digest the reader supplies | A.2, S8 |
| `rulebook/headers.py` | the stored chain of Bitcoin block headers: parsing, hashing, the targets, Bitcoin's difficulty rule, and the walk over a chain file (continuity, the rule, the proof of work, the pinned block) | S8; `headers.md` |
| `rulebook/objects/` | the signed objects as validated data, one module each, each with one `build` that spells its keys: receipt D, witness W, ledger head, ledger entry, key-log entry, ledger snapshot, renewal statement, certificate rho (with step records); shared pieces and field checks | 3.1, 3.3, App. B and C, Fig. 3, S8; `fields/*.json` |
| `rulebook/bundle/` | a certificate folder as one model: `model.py` (the profile and the views), `layout_v1.py` (this project's layout: read, write, and assemble from parts held in memory), `layout_legacy.py` (the earlier implementation's) | 4 |
| `rulebook/verify/` | the ten findings, one module each (`files`, `trace`, `outputs`, `estimates`, `closure`, `receipt`, `witness`, `timestamps`, `ledger`, with finding 2's spot-check part in `spot` and finding 8's part on the renewals under a successor hash function in `renewal`), which key verifies which signature (`keys`: the anchors a reader pins and the key log), the shared context and the proof parts | 4.1, S7.2, S8 |
| `rulebook/report.py`, `rulebook/cli.py` | the report in plain words or JSON, with the re-execution section when asked for; the command (`rulebook verify`, with `--re-execute K [--interpreter L=PATH] [--decline-over S] [--draw-seed N] [--fetch] [--held PATH=FILE --held-salt FILE] [--closure-seed]` for Part 2; `--registry` for 5.9a; `--headers FILE --pin-block HASH` for the dates offline) | 4, S4.2 |
| `rulebook/ceilings.py` | the archive's three ceilings on one deposit: the closed copy's size, its entries, the largest written file kept in full; read from the archive's published values, the former constants assumed without one | S2.1, S3.1, S3.2 |
| `rulebook/packed.py` | packed folders: a folder closed as one entry | S2.1, S3.6, S4.1 |
| `rulebook/spot.py` | spot-checks of saved intermediate files: the sample the rule draws, the item comparison, the service recording | S3.2, S3.6 |
| `rulebook/vrf.py` | the verifiable random function of RFC 9381 behind the receipt's nonce and seed proof | S3.1, S7.2 |
| `rulebook/stata.py`, `stata_log.py` | running a Stata step in batch mode outside the tree; reading its log: the commands echoed, the estimation tables, how the run ended | `loading-line.md` |
| `rulebook/isolation.py`, `syscall_filter.py`, `windows_jobs.py` | run isolation: a step sees the deposited libraries and nothing of the author's installation; the Linux syscall filter that denies every socket but a local one; the Windows job object around a step's process tree | S2.3 |
| `rulebook/declarations.py` | the dependency declaration file inside P*: one entry per line | 2.3 |
| `rulebook/qrecords.py` | the Q records, one JSON object per line with numbers as hexadecimal floating-point text: the parser the author's program and the checker share, and the redaction of a restricted deposit's rows | 3.2; `q-record.json` |
| `rulebook/coverage.py` | re-execution coverage: the steps a reader could re-run from stored starting files, out of n | S3.2 |
| `rulebook/advisories.py` | lines of the author's code that cannot work under certification, named before anything runs | |
| `rulebook/spellings.py` | the spellings a certificate was written under, by the build that sealed it, so a later checker reads it as written | |
| `rulebook/licence.py` | the licence notice the programs print at the end of their help | |

## Install and run

Python 3.12 or newer. From this folder:

```bash
python3 -m venv .venv && ./.venv/bin/python -m pip install -e . truststore
```

Check a certificate bundle against the archive's root key, obtained away from the files being
checked (the signing keys come from the key log the root signs, which the bundle carries), or
against a signing key pinned directly:

```bash
./.venv/bin/rulebook verify ./bundle --root-key archive-root.pub.pem
./.venv/bin/rulebook verify ./bundle --archive-key archive.pub.pem
```

Options: `--verbose` also lists the parts that passed; `--json` prints the report as data;
`--package <file-or-folder>` supplies the closed replication dataset when the bundle does not
carry it; `--reference-head <json>` supplies a newer signed ledger head with a consistency
proof (a ledger snapshot's head) for finding 10; `--re-execute K` draws and re-runs K steps
(Part 2, paper S4.2). Exit status: 0 when no finding failed, 1 when one did, 2 when the folder
or the key could not be read.
