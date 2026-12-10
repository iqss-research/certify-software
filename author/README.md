# author: the author's program

Package `author_program`, command `certify`. Written from the paper's sections 2 and 3 and
Appendix C, the schema notes' `capture/`, `audit-patterns/`, `estimation-commands/` and `fields/`
folders, and the rule book in `core/`.

## What it does

This is "the certificate software" of the paper, the build `(v_tool, h_tool)` the archive
recognizes. It closes a replication dataset (the frozen settings, the capture code and its loading
line, the two closure runs and the grade they earn, the closure report, the pack), deposits it
and receives the receipt with the seed, runs the analysis once under that seed with every step
written down, writes the certificate exactly as the schema spells it, and submits it with its
evidence. R, Python and Stata scripts run.

## How the code is laid out

One module per duty.

| Module | Duty | Paper / schema |
|---|---|---|
| `author_program/build.py` | the software's own version and source hash | 3.1 |
| (the rule book) | the launch rules the run engine follows live in the rule book since 6 October 2026: `rulebook/languages.py`, `settings.py`, `hooks.py`, `capsule.py`, `numbers.py`, `grading.py`, `scratch.py`, `launch.py`, `fetch.py`, `held.py` (the re-execution check rebuilds and runs a step by the same rules); since 13 October `packed.py` (packed folders), `spot.py` (the spot-check's sample, item comparison and service recording) and `vrf.py` (the verifiable seed) | |
| `author_program/tree.py` | reading the author's folder; the preflight list | 2.1, App. C |
| `author_program/capture_code.py`, `capture/` | the capture code files for R, Python and Stata (DRAFT canonical files) | 2.2, App. C; `capture/` |
| `author_program/steps.py`, `sampler.py` | the run engine: one process per target, on this machine or inside a container image, transcripts, process observations (through the container runtime when inside one), blobs, step records; what a step leaves running is stopped at its end and recorded | 3.2, S2.1 |
| `author_program/grading.py` | grading the two closure runs with the rule book's file comparison: the dataset's tier; the date-in-path check behind refusal vii | 2.2; `closure-report.json` |
| `author_program/report.py` | the closure report | 2.2; `closure-report.json` |
| `author_program/source_state.py` | the version-control snapshot | 2.3 |
| `author_program/discovery.py` | the discovery run behind `certify vendor`: the scripts run once to see which libraries they load | S2.3 |
| `author_program/vendoring.py` | `certify vendor`: the add-on libraries the scripts load, copied with their dependencies from the author's installation into the dataset's library root, where the runs look for them; `certify targets` names what is not vendored yet | S2.3; schema `library_root` |
| `author_program/vendoring_stata.py` | `certify vendor` for Stata: the add-on commands the scripts load, found through Stata's own record of installed packages and copied into the dataset's library root | S2.3 |
| `author_program/registering.py` | `certify register`: the author's registration with the repository service: the account's API token, given once in the chat and piped in, sent to the service alone (which uses it once and forgets it); the uploader secret filed for the author alone; the rest of the answer saved for the agent | the connector's `/register` route |
| `author_program/declare.py` | the three things written into the author's folder on command: the salt file of a restricted deposit; a fetched or held declaration (a file or a whole folder); an item-computation declaration for the spot-check | 3.5, S2.3, S3.2, S9 |
| `author_program/recording.py` | `certify record`: one live run with the capture code recording every request through the schema's listed web libraries, credentials removed, a credential for the run piped in from the chat; the recording goes into the author's folder, and every later run answers from it | S3.2 |
| `author_program/spotcheck.py` | the spot-checks after a run: the sampled items of each declared item computation recomputed under the declared seed and compared with the saved file (a difference stops); the sampled service requests re-sent live with a credential given now; the record in rho and the blobs in the evidence set | S3.2 |
| `author_program/disclosure.py` | the disclosure review: the numbered list of captured estimates; the standalone or redacted Q from the author's decisions | 3.5, S3.5 |
| `author_program/advice.py` | closing advice: a clock-like number between the two runs; workers sharing one seed; processes a step left running | |
| `author_program/refusals.py` | refusals i, iii and viii from the audit's families | 3.6 |
| `author_program/closing.py` | closing, start to finish | 2.2, 2.3 |
| `author_program/qcapture.py`, `sensitivity.py` | Q from the capture files; the two-seed diagnostic | 3.2, 2.2, App. C |
| `author_program/certificate.py` | rho | 3.3.1; `certificate.json` |
| `author_program/client.py` | the archive's interface, author's side | `docs/design/archive-interface.md` |
| `author_program/tls.py` | trusting the computer's own root certificates when talking to the archive | |
| `author_program/workspace.py`, `cli.py` | the working folder; the commands | |

## Install and run

Python 3.12 or newer (built and tested on 3.13.7), with `core/` beside this folder. R scripts need
`Rscript` on the path (built and tested with R 4.5.1); Stata scripts need Stata, one of `stata-mp`,
`stata-se`, `stata-be` or `stata` on the path, else the newest installation on a Mac or on Windows,
else the one named with `--interpreter stata=PATH`. The program trusts the computer's own root
certificates through `truststore`, so a Python from python.org on a Mac reaches an https archive
without the "Install Certificates" step.

```bash
python3 -m venv .venv && ./.venv/bin/python -m pip install -e ../core -e .
```

Against a repository connector (`connectors/dataverse/`), registration comes first:
`certify register --service <url> --body <file> --secret-file <file> [--answer <file>]` sends the
agent-written body with the author's token, piped in on standard input, in place of `<TOKEN>`, and
files the uploader secret; the connector uses the token once and, with a service account of its
own, forgets it. At the end, `certify publish --archive <url> --secret-file <file>` publishes the
draft on the author's word, through the connector. The bare archive of this walk-through has
neither route; its secret comes from its own configuration.

The four commands, in order, over a working folder that carries the state between them:

```bash
./.venv/bin/certify close ~/paper --work ~/paper-certified
```

```bash
./.venv/bin/certify deposit --work ~/paper-certified --archive http://127.0.0.1:8910 --secret-file ~/uploader-secret.txt
```

```bash
./.venv/bin/certify run --work ~/paper-certified
```

```bash
./.venv/bin/certify submit --work ~/paper-certified --archive http://127.0.0.1:8910 --secret-file ~/uploader-secret.txt
```

`certify vendor ~/paper` copies the add-on libraries the scripts load, with their dependencies,
into `~/paper/.certified/lib/`: the runs load libraries from there and from nowhere else (the
author's own library is out of reach by design), so a script that loads an unvendored package
stops at closing. `certify targets ~/paper` shows, without running anything, the languages found, the preflight
checks and the entry scripts closing would run (the ones nothing else calls, in path order).
`certify close` runs them in that order; `--target` names them in order instead. `--seed` sets the
closure seed, `--timeout-ms` a cap for every script, `--disclose-t2` takes the disclosed route
instead of stopping at T2, `--interpreter LANG=PATH` names a runtime. Closing asks the public
package registries (PyPI, CRAN) which vendored compiled files they publish, so the certificate's
artifact manifest can name the published file each one matches; `--no-registry` skips that and
records every such file as matching none. When the dataset was closed inside a container image
(`--image`), `certify deposit` exports that image (`docker save`) and sends it to the archive
before the files, since the archive refuses a deposit whose capsule names an image it does not
hold; the archive stores it by its id and serves it to readers. `certify status` asks the
archive for the submission's state; `certify build` prints the version and source hash the
archive must recognize.

Confidential data (paper 3.5). `certify restrict ~/paper` adds the salt file that makes the deposit
restricted, before anything else: every published hash of the dataset's files is then salted, and
the certificate carries the sensitivity summary without its per-estimate rows. `certify declare
~/paper PATH --url URL` declares a file fetched from the web; `certify declare ~/paper PATH --held
FILE --custodian author --source S --version V` declares a file the archive may not hold (licensed
data), by its hash under a second salt file kept beside the dataset, never in it; a secure
facility's data take the facility's name as custodian. `close` and `run` then take `--held
PATH=FILE` for each held file. After the certified run, `certify estimates --work DIR` lists every
captured estimate; `certify submit` needs the author's decision for a restricted deposit:
`--publish-estimates`, `--withhold N[:FIELD]` (repeatable), or `--no-public-estimates`; `--custody
FILE` carries a facility's signed statement.

Parallel code and clusters. Worker processes are fine, as many as the machine has cores: workers a
step launches (Python's `spawn`, R's PSOCK clusters, future's multisession) read the run's startup
hook and get the step's seed; workers it forks (R's `mclapply`, Python's `fork`) inherit the parent's
state; neither kind carries a mark. Two things the paper fixes: each process's numerical libraries
run on one thread (every setting on the schema's threading list is 1), so code tuned for
multithreaded math runs slower and the way to use many cores is worker processes; and nothing is
done about graphics processors, whose results pass or fail the two practice runs like any other.
Workers must be seeded apart: R's `RNGkind("L'Ecuyer-CMRG")` before `mclapply`, `clusterSetRNGStream`
for a cluster, a seed per worker in Python (re-mapped like any other); closing warns when it cannot
see that they were. Two cases do not reproduce at all and stop closing at refusal ii: R's default
generator in forked children, which R reseeds from the clock, and Python's `random` module in a
forked child, which Python reseeds from the operating system; numpy's global generator, by
contrast, is inherited by a fork, so unseeded forked workers draw the same numbers twice.
The run observes one machine: code that sends work to other machines (`srun`, `sbatch`, `qsub`,
`mpirun`, `ssh user@host`) is refused at closing (viii); run the whole certification inside one job
on one node instead. The ceilings on a closed dataset's size and number of entries, and on the
largest written file kept in full as a blob (larger ones by hash), are the archive's own since
8 December 2026: `certify targets`, `vendor` and `close` read them from the archive named with
`--archive`; until the archive is determined, the program uses a 1GB cap as a placeholder (with
100,000 entries and 200 MB as the other two placeholders) and says so. The receipt names the values
applied to the deposit, and the certified run keeps blobs by the receipt's value. The per-script cap of three times the longer practice run, never under an hour,
is the protocol's.
