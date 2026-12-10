# The re-execution check (paper S4.2, "Part 2: re-execute sampled steps"): a design

6 October 2026 (plan item E1). The paper's text decides (Supplementary Appendix S4.2, with S3.2
on pre-states and coverage, S2.1 on the capsule, S2.2 on the tiers, the Check part of Section 3.1
on what a pass establishes); the schema fixes spellings; this note says where the pieces go in
our code and what still needs the authors' word. **Status, 8 October 2026: all three phases built**
(section 6), tested on real certified bundles: every drawn step replicates on the machine that
certified it, a forged capsule leaves the step unevaluated, a declined step is named, a record
falsified after the run is caught when its step is drawn, a disclosed-T2 output is reported
against the disclosure while the rest is judged, an approved reader's held file makes its step
replayable, and the re-run under the closure seed agrees with the report; and (8 October) a dataset certified inside
a container image is re-executed inside the same image, and told apart from a machine without it.

## 1. What the paper asks for, in one page

`Verify(rho, P*, theta, k, omega)`: the check takes `k`, the number of steps to re-execute. With
`k = 0` it is the record check we have (findings 1 to 10). With `k > 0` it also establishes that
each drawn step **replicated**: rebuilt from its recorded starting files and run again under the
same settings and seed, it wrote what the record says and captured the same estimates, at the
tier the author earned. The procedure has five parts:

1. **The sample.** A step is replayable when every file of its pre-state is in hand as bytes
   (a stored blob, or a file of P* unchanged since deposit). The reader draws `k` distinct steps
   from the `n_c` replayable ones, uniformly without replacement, with the reader's own
   randomness, never anything in the certificate; `k >= n_c` draws all. A drawn step the reader
   declines is reported unevaluated and not replaced.
2. **The rebuild.** For a drawn step `i`, the tree is rebuilt from `M_i`: every path gets the
   bytes that hash to its recorded value, folders made as needed, including the parent folder of
   every path in the step's write-set. Bytes come from the blobs, from P*, or, for a declared
   external dependency, from fetching the locator again and requiring the declared hash.
3. **The run and its comparison.** The recorded script runs as at certification: its own
   process, the frozen settings, `s` and `i` in the two schema-named settings. Every written
   file is compared with the stored blob at the tier; the set of written paths must equal the
   recorded write-set (`M_{i+1}` against `M_i`, deletions included); a runtime-cache path the
   re-run writes is ignored. A file above `C_blob` is compared by hash only: equal passes at any
   tier; unequal fails at T0 and is unevaluated otherwise. The capture code fires too, and its
   records are compared with Q's records for the step, matched by position: a differing count
   fails, a record differing at the tier fails. At T0 only byte identity passes. At T2, outputs
   and records the closure pair agreed on are judged at T1-reported where parsed and by
   normalized hash otherwise; for an output the pair disagreed on the check reports the fresh
   gap beside the disclosed gap (or the fresh hash beside the two disclosed hashes) and gives no
   verdict. A step ends in the worst state among its outputs and records: **failed**;
   **unevaluated** with a reason code (environment mismatch, declined, oversize at a looser tier
   than T0); **re-executed against the disclosure** (T2 only); **replicated**.
4. **The precondition.** A step is judged only when the re-executing environment matches kappa
   on the schema's numeric-critical fields: operating-system family, processor architecture, the
   language runtime's version, the numerical library's name and version, the C mathematics
   library, the reproducibility switch, and the container image's digest when one is deposited.
   Otherwise the whole step is unevaluated (environment mismatch), never failed. An output the
   schema does not parse, compared by hash, also requires the versions kappa records for every
   add-on library the step loaded and the runtime's exact build; otherwise that output alone is
   unevaluated.
5. **Optionally, a re-run under the closure seed.** The drawn step re-executed under the step
   seed derived from `s0`, its records compared with the closure report's first run, to test that
   the report is a run of these files. Valid when every entry of `M_i` is an entry of `M_0`;
   otherwise the earlier steps are first re-run under `s0` from a fresh copy of P*. A file a later
   step rewrote is unevaluated.

The report carries the per-step states and `(k, n_c, n)`; the chance that a sample catches `m`
faked steps is Equation S8, `1 - C(n_c - m, k) / C(n_c, k)`, an upper bound and information for
the reader, not a verdict. The check has no lenient setting: a failed step fails the check.

## 2. Where the re-run happens

On the reader's machine, in a temporary folder of its own, exactly as the author's program runs a
step today: the reader's interpreters (`--interpreter R=/path`, as `certify` takes them), the
frozen settings, the loading line already inside each target (closing put it there; finding 1
checks it), the capture code already in the tree, the startup hook written outside the tree for
the processes the step launches (loading-line.md duty 8), the step's cap three times its recorded
duration and never under an hour (the closing rule, paper 3.6). No process sampler: the step
record's process list is the author's evidence and is not compared. Stata is not run by this
software, so a drawn Stata step is unevaluated (declined by the software, named as such).

A deposited container image (S2.1) is the way the precondition is met years later. Version 1 of
this design records the digest when the author closes inside an image and treats a reader not
inside the same image as an environment mismatch; running the step inside the image from the
checker (`--image`) is phase 3 below.

## 3. The pieces, and where each rule lives (one place each)

The checker (`rulebook`) must not depend on the author's program, and the launch rules are the
schema's, so they move down into the rule book and the author's program imports them from there.
The author build's fingerprint changes once, at the move.

| Piece | Today | Where it goes |
|---|---|---|
| Languages: extensions, interpreter, launch flags, loading line and its insertion rule | `author_program/languages.py` | `rulebook/languages.py` (schema `R_launch_flags`, `user_startup_skip_flags`, loading-line.md) |
| Frozen settings, the step's process settings (`CERTIFIED_SEED`, `CERTIFIED_STEP`, `PYTHONHASHSEED = s_i`, the search paths) | `author_program/settings.py` | `rulebook/settings.py`; `probe_environment` with it |
| The startup hook texts and the hook folder | `author_program/hooks.py` | `rulebook/hooks.py` (loading-line.md duty 8) |
| The capsule's probes (schema `probe_commands`) and the capsule's composition | `author_program/capsule.py` | `rulebook/capsule.py`; the reader's machine is probed with the same commands for the precondition |
| Parsing numbers from an output and the largest gaps | `author_program/numbers.py` | `rulebook/numbers.py` (the parsed formats are the schema's; `rulebook/tiers.py` already holds the arithmetic) |
| Comparing one file at the tier (hashes, normalized hashes, gaps, the file's tier) | `author_program/grading.py` `compare_file` | `rulebook/grading.py`; the author's `dataset_tier`, clock advice and date-in-path stay in the author's program |
| Comparing two capture records at a tier (by position; coefficients and standard errors under the tier's rule) | nowhere (seed sensitivity pairs by identity, a different question) | `rulebook/qrecords.py` |
| Running one step in a scratch tree and listing what it wrote | `author_program/steps.py` (`_run_step`, manifests) | the step launch itself moves to `rulebook/launch.py`; the author's run engine keeps the sampler, blobs, step records, held files and leftovers on top of it |
| Sampling, rebuilding, comparing, judging, the step states, Equation S8 | nowhere | `rulebook/reexecute.py` (new) |
| The report's Part 2 | nowhere | `rulebook/report.py` gains a re-execution section beside the ten findings; `verify_bundle(..., reexecute=Plan)` |
| The command | `rulebook verify` | `rulebook verify FOLDER --re-execute K [--interpreter NAME=PATH] [--decline-over SECONDS] [--draw-seed N] [--fetch] [--closure-seed]` |

What the checker reads from the bundle it already has: `M_0 .. M_n` (`evidence/manifests.json`),
the blobs, P* when given (`--package`), the step records (script, write-set, duration, the
capture file's hash), kappa (`certificate.environment`), the tier (recomputed by finding 5), the
seed `s` (finding 6), the closure report when the bundle carries it (needed at T2 and for the
closure-seed re-run), the declaration file inside P* (for `--fetch`), and for a restricted
deposit the salt file R inside P* (blobs are named by hiding commitments; the rebuild looks a manifest
entry's hash up directly, so nothing changes but the digest rule).

## 4. The step states and their reason codes (DRAFT spellings, for the schema)

| State | Spelling | Reason codes |
|---|---|---|
| failed | `failed` | `write_set` (a recorded path not written, or a written path the record lacks), `output` (a file differing at the tier), `record_count`, `record` (a capture record differing at the tier), `exit` (the step did not complete), `oversize_t0` (a file above C_blob whose hash differs at T0) |
| unevaluated | `unevaluated` | `environment_mismatch` (with the fields that differ), `declined` (the reader's budget, or Stata), `oversize` (above C_blob, hashes differ, tier looser than T0), `not_rebuilt` (a pre-state byte not in hand after fetching), `no_closure_report` (T2 without the report), `addon_mismatch` (an output compared by hash whose runtime build or add-on library versions differ from kappa's; that output only; built 9 October 2026 with `languages[].build` and `libraries[].language` in kappa) |
| re-executed against the disclosure | `against_disclosure` | per output: the fresh gap and the disclosed gap, or the fresh hash and the two disclosed hashes |
| replicated | `replicated` | |

The step's state is the worst of its outputs' and records' states in the order of the table; the
section's state is the worst of its steps'. A section with no drawn step (`k = 0`) is absent from
the report, so a record check prints as today.

## 5. Tests

The core's unit tests cover the draw (distinct, within `n_c`, `k >= n_c` draws all), the rebuild
from blobs and from P*, the comparison rules at each tier with hand-made bytes, the record
comparison, the states' order and Equation S8. The author's suite, which has R and Python, runs
a real certified bundle through `rulebook verify --re-execute` and expects every step replicated,
then changes one stored blob and expects that step failed with `output`, drops a blob and expects
`not_rebuilt`, and runs with a forged kappa and expects `environment_mismatch`.

## 6. Phases

1. **The core (built 6 October 2026).** The moves of the table in section 3 (also `scratch.py`,
   the manifests and the write-set, and `launch.py`, the one way a step is launched, in a session
   of its own stopped as a group at its cap); `rulebook/reexecute.py` with the draw, the rebuild
   from blobs and P*, the run, the comparison at T0, T0-meta, T1 and T1-reported, the precondition
   on the numeric-critical fields, the states; `rulebook verify --re-execute K [--interpreter
   LANGUAGE=PATH] [--decline-over SECONDS] [--draw-seed N]` and the report's section; the tests of
   section 5 (12 on the rules, 4 on the launcher, 3 end to end). A T2 deposit's drawn steps are
   unevaluated (`disclosure_pending`) until phase 2. Release: a new rule book wheel and a new
   author build.
2. **The rest of the text (built 6 October 2026, the same night).** T2: an output or record the
   closure pair agreed on is judged at T1-reported where parsed and by normalized hash otherwise;
   one the pair disagreed on is reported against the disclosure, the fresh gap beside the disclosed
   gap or the fresh hash beside the two disclosed hashes, with no verdict (`rulebook/judging.py`,
   from the closure report finding 5 read). `--fetch`: the declared dependencies fetched again and
   accepted by their declared hash, so a step reading one too large to store can be drawn.
   `--held PATH=FILE --held-salt FILE`: the held files placed as declared, under the held salt, so
   the steps that read them become replayable for an approved reader; a held file a step does not
   read may be absent from the rebuilt tree, as coverage allows. `--closure-seed`: each drawn step
   re-run under the step seed derived from s0 and compared with the report's first run (records by
   position at the tier; files by the report's raw then normalized hash; a file a later step
   rewrote unevaluated; where the report holds only hashes, a difference within a numeric tier is
   unevaluated, not failed); when earlier steps wrote the step's inputs, they are re-run first from
   a fresh copy of P*. The rules moved from the author's program to the rule book with it:
   `fetch.py`, `held.py`.
3. **The container image (built 8 October 2026).** `rulebook/launch.py` has a `Runner`: this
   machine (`HOST`) or a container image (`ContainerRunner`, Docker's command line): the step's
   folders mounted at their own paths inside, the machine's launch variables left out so the
   image's apply, no network. The author's `certify close --image IMAGE` and `certify run --image
   IMAGE` close and run inside it; kappa records the image's platform (read inside) and its digest
   (the OCI image id, DRAFT: a registry's manifest digest is the other candidate); the preflight
   looks for the runtime inside the image; the processes are observed through `docker top`
   (sampler `docker-top`; the executable's path and hash are not read from outside). The checker's
   `rulebook verify --re-execute K --image IMAGE [--scratch DIR]` probes and re-runs inside the
   image; without the image the step is unevaluated (environment mismatch on the digest and the
   platform). On a Mac the container runtime can mount only the home folder, so the working folder
   is the scratch (the author's program does this itself; the reader passes `--scratch`). Since
   the evening of 8 October the archive stores the image beside P* by the id kappa records and
   serves it (schema `container_image`, DRAFT-1): `certify deposit` exports the image and sends it
   before the files (`POST /images`, the id in `X-Image-Id`; the archive checks that the file
   carries it, `rulebook/image.py`), a deposit or a seal whose capsule names an image the archive
   does not hold is refused (vi), the bundle's `container-image.json` names the route
   (`GET /image/<id>`), and 5.9b's detail says where the archive serves it. A reader brings the
   file back with `docker load` and passes `--image`. Still open: a held image (one a licence
   forbids depositing); the image's files in the manifest and the audit over them; Stata steps,
   when Stata can be run. The reason codes of the closure-seed re-run (`closure_record`,
   `closure_record_count`, `closure_output`, `rewritten_later`, `closure_hash_only`) join section
   4's list for the schema.

## 7. What needs the authors' word (sent with the other schema passages)

- The spellings of section 4: the four states, the reason codes, and the report's keys for Part
  2, so two implementations print the same verdict.
- Settled on 9 October 2026 (the schema's copy carries them): `os_name` is the one spelling; `languages[].build` records the runtime's exact build
  (`R.version$version.string`, `sys.version`) and `libraries[].language` the runtime that loads a
  library, both serving the precondition for outputs compared by hash (`addon_mismatch`); the
  re-run's seed banner is checked (reason `seed`).
