# archive: the archive service

Package `archive_service`, command `archive-service`. Written from the paper's Appendix B and the
rule book in `core/` (package `rulebook`). Its interface for the connector is
`docs/design/archive-interface.md`.

## What it does

The archive's side of certification: it receives the packed replication dataset and the
closure report, hashes them itself, runs the dependency audit to split data from other inputs,
reads the public random value, issues the signed receipt with the seed, and appends the receipt's
ledger line before answering. When the certificate arrives
it runs the checker's own findings as the gate, waits for the receipt's timestamp to confirm
inside the coherence window, signs the witness, appends its line, and submits the certificate's
hash for its timestamp. It keeps the ledger with signed heads and their proofs, the key log
signed by an offline root key, the evidence set in content-addressed storage, and writes each
certificate's bundle in the layout the checker reads. A later pass gathers confirmations,
attaches inclusion proofs, and records each submission's state.

## How the code is laid out

One module per duty.

| Module | Duty | Paper |
|---|---|---|
| `archive_service/clock.py` | the archive's clock (a fixed one for tests) | |
| `archive_service/keys.py` | the signing key and k_arch; the root key; refusal to write keys inside the repository | A.2, App. B |
| `archive_service/keylog.py` | root-signed key-log entries: the live key, rotation, recognized builds | App. B |
| `archive_service/accounts.py` | uploader accounts: hashed secrets, pseudonym, identity assurance | App. B, App. C |
| `archive_service/pulse.py` | the public random value: a stand-in, and an Esplora-style Bitcoin explorer | 3.1 |
| `archive_service/timestamps.py` | the timestamp service: a stand-in, and OpenTimestamps calendars; a block's time from the stored header chain when it reaches the block | A.2 |
| `archive_service/headers.py` | the stored chain of Bitcoin block headers: fetched from the explorer ten blocks a request, checked header by header with the rule book, kept under the state folder, read in place of the explorer, served whole or by range | S8 |
| `archive_service/renewal.py` | renewal under a successor hash function: every stored object hashed under it into a Merkle tree, the signed renewal statement on the ledger (kind R), its digest timestamped bare; the settings, the store, the pass's share, and a bundle's renewal entries | S8 |
| `archive_service/attest.py` | the optional attestor at the deadline (the default, with none, is to start over: `later_pass.py`): a stand-in, and the real one, which broadcasts a transaction from the archive's wallet through the explorer, watches it, replaces it at a higher fee when it lags, and builds the proof once a block holds it | S3.1 |
| `archive_service/wallet.py` | the archive's own Bitcoin wallet: one key under `keys/`, made on first use; the address to fund; the signed transaction carrying a digest in an OP_RETURN output, replaceable | S3.1 |
| `archive_service/blockproof.py` | an OpenTimestamps proof from a transaction's bytes and its block's Merkle path to the block, in the shape a calendar's proof has | A.2, S3.1 |
| `archive_service/operator.py` | the operator's secret for the interface's operator actions | S8 |
| `archive_service/timers.py` | the repeating timer the archive's host runs the later pass and the anchoring with (its own `serve`, or a connector) | S8 |
| `archive_service/storage.py` | durable, content-addressed storage with quarantine; JSON records | App. B |
| `archive_service/images.py` | the store of container images: received into a file, checked to carry the id the deposit declares, kept read-only under it with a record beside, hashed again before serving, quarantined on a mismatch; public once a deposit that is not restricted names it | S2.1, S3.6, App. B |
| `archive_service/worklog.py` | notes of work in progress, for crash recovery | App. B |
| `archive_service/ledger.py` | the append-only ledger, its tree, signed heads, proofs, snapshot | 3.3.3, App. B |
| `archive_service/records.py` | what is remembered about deposits and submissions; the five states | App. B |
| `archive_service/deposit.py` | deposit, then the receipt D; the reissue for cause of a receipt whose proof confirmed outside the window | 3.1 |
| `archive_service/seal.py` | the submission, the gate, the witness W | 3.3.1, App. B |
| `archive_service/later_pass.py` | confirmations, inclusion proofs, findings 7, 8 and 10; the reissue on a late confirmation; the attestation deadline (with no wallet the archive starts over: the receipt is reissued at once and the summary names the pair with its cause; with one, the watch over the archive's own transaction and the graft of its proof) | App. B |
| `archive_service/bundles.py` | the certificate bundle, assembled from the stores and served as a zip | App. B |
| `archive_service/service.py` | the `Archive` object composing the duties over one state folder; rotation, publication, recovery | App. B |
| `archive_service/interface.py` | the interface as functions: request bodies to deposits and submissions, their answers, the public reads by route; used by `http.py` and by the connector, which runs the archive in its own process | App. B |
| `archive_service/http.py` | the interface over HTTP with the standard library's server | App. B |
| `archive_service/cli.py` | the commands | |
| `archive_service/seedchain.py` | the one-way chain beside the seed key: the links handed out one per receipt, the anchor the key log names, the counter of the next link | S7.2 |
| `archive_service/stamping.py` | a receipt's timestamp proof, stamped once | 3.1, App. B |
| `archive_service/readable.py` | the oldest version of the author's program that can read what the archive issues; older ones are turned away at deposit with the word to update | |
| `archive_service/filelock.py` | the lock on the service's state that goes with the process, on Unix and on Windows | |

## Install and run

Python 3.12 or newer (built and tested on 3.13.7). From this folder, with `core/` beside it:

```bash
python3 -m venv .venv && ./.venv/bin/python -m pip install -e ../core -e .
```

Make the root key pair (kept offline in production), create an archive, an uploader account,
and serve. The state folder must be outside the repository or under a folder named `state`.
`--stand-in` makes an archive that touches no live source, for local trials only.

```bash
./.venv/bin/archive-service root-key ~/archive-root
```

```bash
./.venv/bin/archive-service init ~/archive-state --name "IQSS test archive" --root-key ~/archive-root --build 0.1.0 <hash> --stand-in
```

```bash
./.venv/bin/archive-service account ~/archive-state --pseudonym uploader-0001 --assurance account
```

```bash
./.venv/bin/archive-service serve ~/archive-state --port 8910
```

Other commands: `anchor` (sign a head now, unless the ledger's size already has one), `pass` (the later pass once), `snapshot`,
`recognize`, `rotate`, `close-keys`, `oldest-readable-build`, `ceilings`, `headers fetch` and `headers status`, `renew` (a renewal under the successor hash function now, with the service stopped) and `renewal-schedule` (show or set the interval and the function; a year under sha3-256 unless set). A rotation is done with the service stopped (the running service
would keep signing under the retired key; it holds `service.lock` while it runs, and these commands refuse while it is held): `rotate` opens the new key at once and closes the old one only when every statement
signed under it has its public date (a receipt's proof, a witness's covering head, a head's own proof); until then the old key
is "retiring", `/health` lists it, the pass summary says what it waits on, and `close-keys` (with the root key) writes the
closing entry once nothing waits. `rotate --oldest-readable-build VERSION` may set the floor on program versions at the same
time, the oldest certify version that can read what the archive issues (released first); the archive then turns older programs
away at deposit with the word to update (`oldest-readable-build` sets it at any time). Every key has its ML-DSA-87 half and its
one-way chain from its first entry (8 December 2026: a keys folder lacking a part is from before version 1 and is refused at start).
`rotate` saves the new keys under `keys-next` before the key log names them and finishes an interrupted swap at the next
start; a keys folder that is not the log's key in force (copied from elsewhere, or restored from before a rotation) is
refused at start. `ceilings` shows or sets this archive's three ceilings (`--size-bytes`, `--entries`, `--blob-bytes`: the
closed copy's size and entries, the largest written file kept in full; the former protocol constants until set; the
archive's own since 8 December 2026), kept in `archive.json`, published at `/health`, written into every receipt the
service issues from its next start, and enforced at deposit and at submission. `headers fetch` extends the stored chain of
Bitcoin block headers (`headers/headers.bin` under the state folder, 80 bytes a block from the first block; the paper's
duty for checks with no network) from the explorer the archive reads, ten blocks a request with a pause between requests:
the whole chain is about a hundred thousand requests and some hours, and the command resumes where it stopped (`--explorer URL`
names another Esplora-style server for the one-time fetch when the archive's own throttles; the headers are checked the same).
`serve` then keeps the chain current with a timer (`--headers-interval`), the archive reads block hashes and times off it
before asking the explorer, and `GET /headers` serves it to readers (`rulebook verify --headers`). `headers status` prints the tip. `wallet enable <state> --network signet|mainnet [--explorer URL]` turns the archive's own Bitcoin
attestation on (paper S3.1: a transaction of the archive's own twelve hours after a receipt with no block yet), makes the
wallet's key under `keys/` and prints the address to fund; `wallet address` prints it again and `wallet balance` reads the
coins, the fee now and what one attestation needs from the explorer. A key for signet, the test network with free coins,
is a trial; a funded key for Bitcoin itself is the operator's decision.
