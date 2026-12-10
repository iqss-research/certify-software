# Where random numbers come from: the list for version 1

Every command through which a random seed can enter an analysis, in R, Python and Stata, and
what our program does with it.

Four types:

1. **Replaced.** Our program swaps the author's seed for one derived from the archive's seed and
   the author's number.
2. **Already controlled.** The command draws from the language's generator, which type 1 controls.
3. **Flagged.** Our program cannot reach it; an executed occurrence marks the certificate
   `unmasked-reseed`. The audit matches the command, not its argument.
4. **Not yet detected.**

## R

| Type | Command | Note |
|---|---|---|
| 1 | `set.seed(` | |
| 1 | `set.seed(` in a process the step launches, parallel workers included | reached by the run's startup hook |
| 2 | `boot::boot`, `boot::censboot`, `bootstrap::bootstrap`, `randomForest`, `rsample`, `caret` (default), `RcppArmadillo` (default) | |
| 1 | `clusterSetRNGStream(`, `future.seed = <number>`, future's `seed = <number>` | they call base::set.seed, which is masked (checked 5 October 2026) |
| 1 | `.Random.seed <- nextRNGStream(.Random.seed)` (or `nextRNGSubStream`) | the documented stream advance, a function of the seated stream |
| 2 | `RNGkind(<kind>)` other than a user-supplied kind; `nextRNGStream(` by itself; `future.seed = TRUE`, `seed = TRUE` | R seeds the new kind from a draw of the seated stream (checked 5 October 2026); a pure function; streams made from the seated state |
| 3 | `.Random.seed <-` (any other right-hand side), `assign(".Random.seed", …)` | a saved state restored |
| 3 | `RNGkind("user-supplied")` | a generator of the author's own |
| 3 | `registerDoRNG(`, `%dorng%`, `RNGseq(` | doRNG: not checked here (not installed); likely through set.seed for a single number |
| 3 | `trainControl(… seeds = …)` | |
| 3 | `randtoolbox::setSeed(`, `set.generator(`, `dqrng::dqset.seed(` | generators of their own |
| 3 | `sitmo::` and the other compiled-code generators, where the package's source is in the tree (see Compiled code below) | the source is text the audit reads; the compiled file itself sits in the artifact manifest |
| 4 | a compiled generator whose source is not in the tree | the artifact manifest names the file, with no registry digest yet |

## Python

| Type | Command | Note |
|---|---|---|
| 1 | `random.seed(`, `random.Random(` | |
| 1 | `numpy.random.seed(`, `default_rng(`, `RandomState(` (and its `.seed`), `PCG64(`, `PCG64DXSM(`, `MT19937(`, `Philox(`, `SFC64(`, `SeedSequence(` | a generator object passed in goes through untouched |
| 1 | `torch.manual_seed(`, `torch.cuda.manual_seed(`, `torch.cuda.manual_seed_all(` | |
| 2 | `pandas` `sample(random_state=)`, `scipy` `random_state=`, `scikit-learn` `random_state=` and `check_random_state`, `dask.array.random.default_rng`, `pymc` `random_seed=` (default samplers) | |
| 3 | `random.setstate(`, `random.SystemRandom(`, `os.urandom(` | a saved state; the system's entropy |
| 3 | `numpy.random.set_state(`, `<generator>.set_state(`, `.bit_generator.state =` | a saved state restored |
| 3 | `torch.Generator(`, `torch.set_rng_state(`, `torch.cuda.set_rng_state(` | |
| 3 | `jax.random.key(`, `jax.random.PRNGKey(` | |
| 3 | `tf.random.set_seed(`, `tf.random.Generator(`, `tf.random.Generator.from_seed(` | |
| 3 | `cupy.random.seed(`, `cupy.random.RandomState(`, `cupy.random.default_rng(` | |
| 3 | `numba.cuda.random.create_xoroshiro128p_states(` | |
| 3 | `randomgen.<generator>(` | |
| 3 | `LGBM…(… random_state=` or `seed=`, `CatBoost…(… random_seed=` | generators of their own |
| 4 | NumPy calls inside numba-compiled functions | numba keeps a generator of its own; a two-line idiom (the decorator, then the call) that one-line patterns do not catch |
| 3 | compiled extensions with generators of their own, where the source is in the tree (see Compiled code below) | |
| 4 | compiled extensions whose source is not in the tree | the artifact manifest names the file |

## Stata

Not yet run by our program; its files are scanned.

| Type | Command | Note |
|---|---|---|
| 3 | `set seed`, `set rng`, `set rngstate`, `set rngstream`, `set sortrngstate` | |
| 3 | `rseed(` | Mata, `bayesmh`, `mi impute` |
| 3 | `bootstrap`, `simulate`, `permute`, `boottest`, `ritest` with `seed(`; `parallel` with `seeds(` | |
| 2 | `runiform()`, `rnormal()`, `rbinomial()`, `sample`, `bsample` | |

Types 1 and 3 are what the program does today (author build of 30 September 2026): the masks in `certified_capture.R` and `certified_capture.py`, the patterns in
`core/rulebook/audit.py`.

## Compiled code: C, C++, CUDA, Fortran, Julia (added 7 October 2026, DRAFT)

The reseed family runs over every text file whatever its extension (paper S2.3), so a source
file of compiled code in the tree, or inside a vendored package, is read. These forms name a
generator of their own that no mask reaches; an occurrence is disclosed in the reseed list (as
`unexecuted`, since a compiled file's execution is not an edge of the invocation graph). The
compiled file itself is unaudited and listed in the artifact manifest (paper S2.3), with the
registry digest it matches or null.

| Type | Command | Note |
|---|---|---|
| 3 | `srand(`, `srandom(`, `srand48(`, `seed48(`, `lcong48(`, `arc4random_stir(` | C |
| 3 | `std::mt19937`, `std::mt19937_64`, `std::minstd_rand`, `std::ranlux24/48`, `std::knuth_b`, `std::default_random_engine`, `std::random_device`, `std::seed_seq` | C++ |
| 3 | `curandCreateGenerator(`, `curandSetPseudoRandomGeneratorSeed(`, `hiprandCreateGenerator(` | CUDA, HIP |
| 3 | `random_seed(` | Fortran |
| 3 | `Random.seed!(`, `MersenneTwister(`, `Xoshiro256**(`, `Random.default_rng(` | Julia |
| 3 | `sitmo::` | R packages built on sitmo's engines |

These are our proposal for the schema's family 3 (the audit's patterns are the schema's to fix,
paper S2.3); until the authors speak, they are DRAFT like the rest of the pattern set.

## The registry lookup for the artifact manifest (added 8 October 2026, DRAFT)

The paper fixes what a match is (S9): the file's hash equals the one the schema's per-language
index publishes for the same package, version and platform; a file the index does not list by hash
matches none. The indexes list distribution files by hash, not the files inside them, so the lookup
(`core/rulebook/registry.py`, with `vendored.py` naming the package a file belongs to) works at that
level: it identifies the vendored package (a Python distribution by the `.dist-info` record `pip
install --target` leaves under the library root, its WHEEL tags giving the platform; an R package
by its DESCRIPTION, whose Built line gives the R version and the platform), asks the index for the
distribution file it publishes for that package, version and platform with a SHA-256 (PyPI's JSON
listing of the release; CRAN's PACKAGES listing of the binary index for the platform, which carries
SHA-256 sums for the macOS binaries and none for source packages or Linux builds), fetches it,
checks that it hashes to the published digest, and compares the vendored file byte for byte with
the member at the same path. A match records the published digest of that distribution file,
spelled `sha256:` and the hex digits as registries spell a content digest (DRAFT for the schema;
the field is "registry digest or null"). Anything else records null: another byte sequence (a file
rebuilt locally, as every Linux R binary is), a package the index does not list, an index that
could not be asked (said in the closing's warnings, never a refusal), byte-compiled files, which no
distribution file holds.

The author's program fills the manifest at closing (`certify close`; `--no-registry` declines and
records null throughout). The checker compares the paths offline (5.9) and, when the reader allows
the network (`rulebook verify --registry`), asks the same indexes about the recorded digests (5.9a):
a recorded digest whose distribution file the index still publishes, and whose member holds other
bytes than the deposit, is refuted and the part fails; a recorded digest the index no longer
publishes (CRAN keeps binaries of the current version only, and rebuilds them) leaves the part
unevaluated, since nothing can confirm or refute it; an entry recorded as matching none is never
held against the certificate, but the report says how many such entries would match now. The image
registry is not consulted: the image's files stay with finding 5.9b.
