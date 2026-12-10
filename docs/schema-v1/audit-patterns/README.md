STATUS: DRAFT-4 (2026-10-20, this implementation, after a licensed-folder case: a
path under the dependency root named anywhere in a script, in an assignment or a join, is a
read of that declared dependency, whichever call takes the path (`base = ".certified/deps/licensed/corpus"`;
`os.listdir(base)`), and a held folder counts as read when a script names it with or without
its trailing slash or anything under it; the step that reads a held entry the reader lacks is
set aside at re-execution, not run and failed. DRAFT-3 2026-10-19: family 1's
refusal is for a reference that points outside P* (an absolute, home or drive path, an
address, a path climbing above the root) in a script the run executes; a relative
reference that names nothing in P* and that no deposited script writes, or an outside
reference in a script the run never executes, is unresolved, a warning, and the closure
runs decide; a change of working directory (setwd, os.chdir, cd) is read the same way; a
comment-only line is not read by families 1 and 2; a quoted path keeps an apostrophe; a
source() built from a literal prefix (sprintf, paste0, paste, file.path) calls every code
file under the prefix [INVOKE]; what a run loaded is recorded by the capture code's duty 10
and judged at closing, the arbiter the static audit cannot be. DRAFT-2 2026-10-09: the
families as this implementation's audit holds them, exported verbatim in
patterns-iqss-2026-10-09.txt); freeze verbatim copies of the implementation's regex files here at designation, in
the RE2-compatible dialect (constants.json regex_dialect).  The invocation subset (call-graph edges, sm:entry) is
marked [INVOKE].

Runtime roots (exempt from the audit; recorded in kappa) — DRAFT-1:
  R:      R_HOME/library (base and recommended packages only)
  Python: the interpreter's stdlib directory
  Stata:  the BASE sysdir
Everything under a user library path is an add-on and must be VENDORED
inside P* in version 1 (project-local library; .libPaths()/sys.path/
adopath extensions may point only inside the tree).  The fetch layer
serves declared DATA files only (constants.json fetched_dependency_root).

Families 2 and 3 run over EVERY text file of P* and of the deposited image,
whatever its extension (shell, Julia, .ado, .mata, .Rmd, .ipynb, ...), not
only the scripts the code-extension list names (2026-09-07).

Family 1 — reads / search-path extensions (refusal if outside P*); also
[INVOKE] the per-language launches of a separate process naming a deposited
code file (R system/system2, Python subprocess/os.system, Stata shell/!,
with Rscript/python/stata arguments), 2026-09-07, so the launched file is
reachable for family 3 and is not a default target; and a reference, by
name, to a seed setting or a hook variable by author code, recorded as
setting_read and marking the certificate (the paragraph after family 3):
Stata  [INVOKE] ^\s*(cap(ture)?\s+|qui(etly)?\s+|noi(sily)?\s+)*(do|run)\s+"?([^"\r\n,]+?\.do)"?
Stata  use\s+"?([^"\r\n,]+?\.dta)"?          (reads)
Stata  (import delimited|import excel|insheet|infile)\b...\.(csv|tab|txt|xlsx|xls|dat|dta)
Stata  macro expansion: global/local `var' and ${var} spans; forvalues/foreach loop unrolling
R      [INVOKE] source(...);  reads: read.* family, read_spss/parquet/feather/pickle/json, library()
Python [INVOKE] ^\s*(from|import)\s+([A-Za-z_][\w.]*)   (local-module resolution)
Search-path extensions: .libPaths() (R), adopath (Stata), sys.path (Python)

Family 2 — writes (disclosure; refusal if the target is a capture file):
Stata  (save|saveold|export delimited|export excel|outsheet|graph export|graph save|esttab|estout|outreg2?|putexcel|putdocx|tabout)
R      dev.copy2pdf, stargazer, etable, texreg, htmlreg, modelsummary, write.*, saveRDS, ggsave ...
Python open(..., 'w'), to_csv, savefig, ...
Refusal (iii): any deposited script naming the capture file path
(constants.json capture_file_path) or the salt file path.

Family 3 — reseeds and entropy (disclosure; the MASKED forms are re-mapped
by the loading line's duty 5, the UNMASKED forms set or restore a stream it
cannot reach). A pattern matches the call, not its argument. (2026-10-09:
the lists as this implementation's audit holds them, exported verbatim
in patterns-iqss-2026-10-09.txt.)

MASKED (in the step's process and, through the startup hook of duty 8, in
every process it launches)
R      set.seed(, clusterSetRNGStream( (calls base::set.seed), future's
       seed = <number> (the same), .Random.seed <- nextRNGStream( /
       nextRNGSubStream( (a function of the seated stream)
Python random.seed(, random.Random(, numpy.random.seed(,
       numpy.random.default_rng(, numpy.random.RandomState(,
       numpy.random.{PCG64,PCG64DXSM,MT19937,Philox,SFC64}(,
       numpy.random.SeedSequence(, numpy.random.Generator( (no seed of its
       own; its BitGenerator is masked at construction),
       torch.manual_seed(, torch.cuda.manual_seed(, torch.cuda.manual_seed_all(

UNMASKED
R      .Random.seed <- / <<- / = any other value, assign(".Random.seed", ...),
       RNGkind("user..."), registerDoRNG(, %dorng%, RNGseq(,
       trainControl(... seeds =), setSeed(, set.generator(, dqset.seed(
       (RNGkind(<another kind>) is not a reseed: R seeds the new kind from
       a draw of the current stream)
Python random.setstate(, random.SystemRandom(, os.urandom(,
       numpy.random.set_state(, .set_state(, .bit_generator.state =,
       torch.Generator(, torch.set_rng_state(, torch.cuda.set_rng_state(,
       torch.cuda.set_rng_state_all(, jax.random.key(, jax.random.PRNGKey(,
       tf.random.set_seed(, tf.random.Generator(, tf.random.Generator.from_seed(,
       cupy.random.{seed,RandomState,default_rng}(,
       numba.cuda.random.create_xoroshiro128p_states(, randomgen.<generator>(,
       LGBM*( or lightgbm.*( with random_state= or seed=,
       CatBoost*( or catboost.*( with random_seed=
Stata  set seed, set rng, set rngstate, set rngstream, set sortseed, set sortrngstate
       (built-in; cannot be masked), rseed(, Mata's rngstate(state) (2026-11-09),
       seed( on bootstrap / simulate / permute / bsample / boottest / ritest, seeds( on parallel

UNEXECUTED-ONLY (sources of compiled code, which the run never executes as
text; disclosed as `unexecuted`; the compiled file itself sits in the
artifact manifest)
C       srand(, srandom(, srand48(, seed48(, lcong48(, arc4random_stir(
C++     std::mt19937, std::mt19937_64, std::minstd_rand, std::ranlux24,
        std::ranlux48, std::knuth_b, std::default_random_engine,
        std::random_device, std::seed_seq
CUDA    curandCreateGenerator(, curandSetPseudoRandomGeneratorSeed(,
        hiprandCreateGenerator(
Fortran random_seed(
Julia   Random.seed!(, MersenneTwister(, Xoshiro256**(, Random.default_rng(
R/C++   sitmo::

Exception mark "unmasked-reseed": an UNMASKED line counts when (a) it is in
any file the certified run executes -- a target or any file reachable from
one through the [INVOKE] edges, at any nesting, program/function bodies
included -- and (b) it comes after the loading line, whatever the seed's
spelling (literal or macro). A MASKED line never marks; each re-map prints a
framed transcript line `CERTIFIED_RESEED k=<k> seed=<s'>` (a reseed inside a
loop prints once per execution, so the transcript's count is at least the
audit's, never equal by rule). Stata's `certified_seed k`, provided by the
capture file, is not a family-3 form. The reseed list records each match as
[path, line, form] with form one of masked, unmasked, unexecuted,
setting_read.

Family 1's setting_read (2026-10-09): a reference, by name, to a seed
setting (CERTIFIED_SEED, CERTIFIED_STEP, CERTIFIED_DEPTH) or to a variable
that carries the startup hook (R_PROFILE_USER, R_ENVIRON_USER, PYTHONPATH,
PYTHONNOUSERSITE, S_ADO), in any code file the run executes and outside a
comment, is recorded in the reseed list as [path, line, "setting_read"]
(unexecuted in a file the run does not reach) and marks the certificate
unmasked-reseed: once the code has reached the seed value or the hook, the
capture code can no longer vouch that every seed the run used was
re-mapped. The capture code itself, which reads the settings by design, is
exempt.

Known and accepted in version 1, recorded but not matched: NumPy calls
inside numba-compiled functions (numba keeps a generator of its own).

Vendored libraries (constants.json library_root = .certified/lib/) are
exempt from the read families only (2026-09-07): families 2 and 3 run
over the root, a family-3 match there is disclosed like one in a script,
a vendored file whose bytes differ from the registry record for its
package is listed in rho, and a family-2 match (capture-file path) under
the root is a refusal. The
capture files carry their own SHA-256 (pure R; Mata; Python imports
hashlib only after removing the script directory from sys.path).
Previously: files under that path are group u, never
targets, and a search-path line whose target resolves inside it is an
in-package read.

Exemptions: the capture code's own files (certified_capture.*,
certified_seed.py) and their registrations.
Extension matching is bytewise and case-sensitive (constants.json).
