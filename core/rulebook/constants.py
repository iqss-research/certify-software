"""Every number and string that is a rule of protocol version 1.

Source: docs/schema-v1/constants.json and the paper (Appendix A: "where this specification
names a constant, that value is the rule"). A test checks these values against the schema
file in the repository so the two cannot drift apart silently.
"""

from __future__ import annotations

# ---- Protocol identity -------------------------------------------------------------------
PROTOCOL_VERSION = "1"
# The schema hash is printed only at publication; until then the schema is a draft and any
# finding that needs it reports "unevaluated".
SCHEMA_HASH_PLACEHOLDER: str | None = None

# ---- Domain strings (each ends in exactly one vertical bar) -------------------------------
DOMAIN_SEED = b"certified-runtime-seed-v1|"        # Lambda: seed s from the nonce nu
DOMAIN_STEP = b"certified-step-v1|"                # per-step seed s_i
DOMAIN_RESEED = b"certified-reseed-v1|"            # an author's re-mapped reseed derive(s, k)
DOMAIN_SEED_CHAIN = b"certified-seed-chain-v1|"    # Lambda_chi: the one-way chain whose link enters the seed (paper S7.2, December 2026; DRAFT)
DOMAIN_MERKLE = b"certified-merkle-v1|"            # Sigma: the trace's Merkle root R_T
DOMAIN_MANIFEST = b"certified-manifest-v1|"        # a pre-state manifest's root R_{M_i}
DOMAIN_LEDGER = b"certified-ledger-v1|"            # the ledger's tree
DOMAIN_SPOT = b"certified-spot-v1|"                # Lambda_spot: the spot-check's sample (paper S3.2, 12 October 2026; ours, DRAFT)
DOMAIN_RENEWAL = b"certified-renewal-v1|"          # a renewal's tree over the stored evidence under a successor hash function (paper S8, "Renewal"; 11 December 2026; ours, DRAFT)
ALL_DOMAINS = (DOMAIN_SEED, DOMAIN_STEP, DOMAIN_RESEED, DOMAIN_SEED_CHAIN, DOMAIN_MERKLE, DOMAIN_MANIFEST, DOMAIN_LEDGER, DOMAIN_SPOT, DOMAIN_RENEWAL)

# ---- Seeds ---------------------------------------------------------------------------------
VRF_SUITE = "ECVRF-EDWARDS25519-SHA512-TAI"   # RFC 9381: (nu, phi) = VRF(k_seed,priv, enc(gamma)) (paper S7.2, 12 October 2026)
SEED_MIN = 1
SEED_MAX = 2**31 - 1          # the reduction modulus and the largest seed
SEED_CHAIN_LENGTH = 2**20     # L: the links of a seed key's one-way chain; the l-th receipt under the key carries (l, chi_l), 1 <= l <= L
SEED_CHAIN_LINK_BYTES = 32    # a link is one SHA-256 output

# ---- Ceilings and clocks -------------------------------------------------------------------
# C_size, C_files and C_blob are no longer the protocol's: each archive chooses its own, publishes them and writes them
# into the receipt it signs (ceilings.py; the supplement's revision of 8 December 2026). C_time stays a constant.
UNPACK_CEILING_BYTES = 200_000_000    # a zip or office container whose entries would unpack beyond this is normalized as written (normalization.md): a guard inside a rule that affects what a check computes, so fixed here, no longer tied to C_blob (8 December 2026; DRAFT)
C_TIME_SECONDS = 86_400               # the coherence window around the receipt
TIME_ALLOWANCE_SECONDS = 7_200        # the two-hour allowance at each end of finding 9
ATTESTATION_DEADLINE_SECONDS = 43_200 # the archive's own transaction after twelve hours
ANCHORING_INTERVAL_SECONDS = 3_600
BUILD_RECOGNITION_OVERLAP_DAYS = 90
PROCESS_SAMPLE_MS = 50
MIN_CONFIRMATIONS = 6
PULSE_SOURCE = "bitcoin"

# ---- Cores (paper S2.2 "cores", S9 "frozen settings"): every setting on the schema's threading list is 1 ----
THREADING_VARS = ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS", "VECLIB_MAXIMUM_THREADS", "NUMEXPR_NUM_THREADS",
                  "BLIS_NUM_THREADS")
MKL_REPRODUCIBILITY_SWITCH = ("MKL_CBWR", "COMPATIBLE")       # the library's fixed code path (schema dispatch_vars)

# ---- The cap on one step (paper 3.6; schema timeout_default): three times the longer closure run, never under an hour ----
STEP_CAP_FACTOR = 3
STEP_CAP_FLOOR_MS = 3_600_000

# ---- Files and paths inside the closed replication dataset --------------------------------
PACK_MODE = "644"
CAPSULE_PATH = "environment.json"
TARGET_ORDER_PATH = ".certified/targets.txt"
PACKED_FOLDER_LIST_PATH = ".certified/packed.txt"   # the packed-folder list: one folder per line, its path with the trailing slash (ours, DRAFT)
# Spot-checks of saved intermediate files (paper S3.2, 12 October 2026; the spellings ours, DRAFT): the item-computation
# declaration, the service recording, the sample size, the settings an item script reads, and the web libraries recorded.
ITEM_DECLARATION_PATH = ".certified/item-computations.json"
SERVICE_RECORDING_PATH = ".certified/service-recording.jsonl"
SPOT_SAMPLE_SIZE = 100
ITEMS_ENV_VAR = "CERTIFIED_ITEMS"                   # the sampled item identifiers, a JSON array, handed to the declared script
ITEMS_OUT_ENV_VAR = "CERTIFIED_ITEMS_OUT"           # where the script writes its results: one JSON object per item, in order
RECORD_ENV_VAR = "CERTIFIED_RECORD"                 # set to 1 while the author records service calls before closing
RECORDING_ENV_VAR = "CERTIFIED_RECORDING"           # the recording file's path during recording (else the tree's own)
WEB_LIBRARIES = {"python": ("requests", "httpx", "urllib.request"), "R": ("httr", "httr2", "curl")}
VOLATILE_RESPONSE_KEYS = ("id", "created", "created_at", "request_id", "x-request-id", "system_fingerprint", "usage", "date")
CREDENTIAL_HEADERS = ("authorization", "x-api-key", "api-key", "cookie", "proxy-authorization", "x-auth-token", "set-cookie")
DEPENDENCY_DECLARATION_PATH = ".certified/deps.txt"
DEPENDENCY_ROOT = ".certified/deps/"
LIBRARY_ROOT = ".certified/lib/"
SALT_FILE_PATH = "certified_salt.bin"
# Confidential data the archive may not hold (paper 3.5, S3.5, S9; 2026-10-03 and -05; the spellings
# are ours, DRAFT, until the schema names them): a held file is declared in deps.txt with a locator
# `held:<custodian>/<source>@<version>` and its hash salted under a second salt file, whose own hash P*
# declares in HELD_SALT_HASH_PATH; the custodian "author" means data the author keeps under a licence.
HELD_LOCATOR_PREFIX = "held:"
AUTHOR_CUSTODIAN = "author"
HELD_SALT_HASH_PATH = ".certified/held-salt.sha256"
# A restricted deposit's public bundle: the standalone or redacted Q beside the certificate, and the
# custodian statement of a secure facility (S3.5), both in the bundle's top folder.
PUBLIC_ESTIMATES_FILE = "estimates.json"
CUSTODY_FILE = "custody.json"
CONTAINER_IMAGE_FILE = "container-image.json"   # the archive's note of the container image it stores for a deposit (paper S2.1; optional)
# The salting rule of a restricted deposit (paper S9) salts every per-file hash a public document carries
# under HMAC(R, path). Three hashed things have no path in P*, so their salt is taken under the evidence
# set's own name for them (ours, DRAFT): a transcript, the hook-record file (HOOK_RECORDS_FILE) and the
# standalone Q (PUBLIC_ESTIMATES_FILE). A redacted Q's withheld value is spelled as this prefix and its
# hiding commitment; the per-estimate rows of the seed sensitivity stay in the evidence set under SEED_SENSITIVITY_FILE.
TRANSCRIPT_PATH_PATTERN = "transcripts/step-{i}.txt"
SPOT_RESULTS_PATH_PATTERN = "spot/items-{i}.jsonl"       # the recomputed results of item computation i, a blob of the evidence set (ours, DRAFT)
SPOT_RESPONSES_PATH_PATTERN = "spot/services-{i}.jsonl"  # the fresh responses of service recording i, likewise
SEED_SENSITIVITY_FILE = "seed-sensitivity.json"
REDACTED_VALUE_PREFIX = "redacted:"
# The standalone Q's own salt, published beside it only when the Q is released in full, so that any reader can
# check the Q against the certificate's H(Q) (2026-10-05: nothing is withheld then, and the salt of
# one file says nothing about the salt file or any other file); never beside a redacted Q.
PUBLIC_ESTIMATES_SALT_FILE = "estimates.salt"
CAPTURE_FILE_PATTERN = ".certified/step-{i}.q"
RUNTIME_CACHE_PATHS = ("__pycache__/", ".Rhistory", ".RData", "*.pyc",
                       ".DS_Store", "Thumbs.db", ".Rproj.user/", ".ipynb_checkpoints/")   # the desktop's and the editors' state, written behind the author's back (DRAFT 2026-10-19)
SOURCE_DATE_EPOCH = 1_717_200_000     # 2024-06-01 00:00:00 UTC

# The language of each code extension, in the schema's order. Matched as bytes; case matters; an
# unlisted case variant falls to group u.
LANGUAGE_BY_EXTENSION: dict[str, str] = {".do": "stata", ".R": "R", ".r": "R", ".py": "python"}
CODE_EXTENSIONS = tuple(LANGUAGE_BY_EXTENSION)

KIND_MAP: dict[str, tuple[str, ...]] = {
    "figure": (".pdf", ".png", ".eps", ".svg", ".gph"),
    "table": (".tex", ".rtf", ".doc", ".docx", ".xlsx"),
    "log": (".log", ".txt"),
    "data": (".csv", ".dta", ".tab", ".parquet", ".feather", ".json", ".pkl"),
}
KIND_OTHER = "other"

# ---- The seed banner in a step's transcript ------------------------------------------------
BANNER_FORMAT = "certified-seed-v1 {seed}"
BANNER_OPEN = "<<certified>>"
BANNER_CLOSE = "<</certified>>"
NESTED_BANNER_OPEN = "<<certified-nested>>"
NESTED_BANNER_CLOSE = "<</certified-nested>>"
RESEED_LINE_FORMAT = "CERTIFIED_RESEED k={k} seed={seed}"     # framed like the banner (audit-patterns/README.md)
SEED_ENV_VAR = "CERTIFIED_SEED"
STEP_ENV_VAR = "CERTIFIED_STEP"
LOADING_LINES = {"R": 'source("certified_capture.R")', "stata": 'do "certified_capture.do"', "python": "import certified_capture"}
CAPTURE_CODE_FILES = ("certified_capture.R", "certified_capture.do", "certified_capture.py", "certified_seed.py")   # exempt from the audit
NESTED_DEPTH_ENV_VAR = "CERTIFIED_DEPTH"      # set by the loading line; a launched process frames its banner as nested
# The startup hook's record of the processes it seeded, one line [pid, parent pid, seated seed] per
# process, kept in the evidence set under this name and bound by rho's hook_records_hash (the paper's
# S9 and schema constants.json hook_record; the name and the field are ours, DRAFT, 2026-10-05).
HOOK_RECORDS_FILE = "hook-records.jsonl"
# The capture code's record of what a run loaded (loading-line.md duty 10, 2026-10-19, DRAFT): one line
# [language, name, version, path, priority] per library a process had loaded when it ended, appended to the
# file this setting names, outside the tree; closing refuses a library loaded from outside the deposited
# files as an undeclared external reference (refusal i, observed at run time).
LOADED_ENV_VAR = "CERTIFIED_LOADED"
LOADED_RECORDS_FILE = "loaded-libraries.jsonl"
# ---- Stata (DRAFT, 2026-11-06; loading-line.md's Stata lines) -----------------------------------------------
STEP_SEED_ENV_VAR = "CERTIFIED_STEP_SEED"      # s_i itself, for the capture code of a language that cannot derive it (Stata has no SHA-256)
ROOT_ENV_VAR = "CERTIFIED_ROOT"                # the tree root: a Stata step starts in the hooks folder, so that its batch log stays out of the tree, and its capture file changes to the root
PYTHON_ENV_VAR = "CERTIFIED_PYTHON"            # the certifying program's own Python, which Stata's certified_seed calls for derive(s, k)
SEED_HELPER_ENV_VAR = "CERTIFIED_SEED_HELPER"  # that helper's path, in the hooks folder
ADO_PATH_ENV_VAR = "S_ADO"                     # Stata's ado-path: the hooks folder first (profile.do), then BASE, SITE, the working directory and the vendored ado files
STATA_LIBRARY_ROOT = LIBRARY_ROOT + "stata/"   # the vendored ado files, flat: Stata searches no letter subfolder off a plain ado-path entry
EMIT_FILE_PATTERN = ".certified/step-{i}.emit" # certified_emit's records as Stata writes them (%21x numbers), turned into Q records after the step and removed
EMIT_MARK_FORMAT = "CERTIFIED_EMIT {n}"        # framed like the banner: where in the log an author-emitted record falls

# ---- Tiers, marks, states ------------------------------------------------------------------
TIERS = ("T0", "T0-meta", "T1", "T1-reported", "T2", "TF")
EXCEPTION_MARKS = ("disclosed-T2", "unmasked-reseed", "unhooked-process")   # schema order
IDENTITY_ASSURANCE = ("shared", "account", "orcid")
LEDGER_KINDS = ("D", "W", "K", "P", "R")      # R: a renewal under a successor hash function (11 December 2026; ours, DRAFT)

# ---- Renewal under a successor hash function (paper S8, "Renewal"; RFC 4998's idea; 11 December 2026; the spellings ours, DRAFT) ----
# While SHA-256 still stands, the archive hashes every stored object under a second function of another construction
# (FIPS 202's SHA-3, a sponge, where SHA-2 is a Merkle-Damgard construction), signs the root of a tree over the digests, and
# puts it to the public record; a reader later checks the stored bytes under that function (hashing.py, merkle.py,
# objects/renewal.py, verify/renewal.py). SHA3-512 is admitted by name; its 64-byte digest is the most the calendars take.
SUCCESSOR_HASHES = ("sha3-256", "sha3-512")
DEFAULT_SUCCESSOR_HASH = "sha3-256"
RENEWAL_RECORDS = ("bitcoin",)                # the public record a renewal's timestamp goes into; a successor record would be named here

T1_RELATIVE_TOLERANCE = (1, 1_000_000_000)   # 1e-9 as the integer pair
T1_REPORTED_SIG_FIGS = 4
T1_REPORTED_TOLERANCE_UNITS = (1, 2)          # half a unit in the fourth significant place, as the integer pair
